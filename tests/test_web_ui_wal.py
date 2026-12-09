"""WAL query and recovery HTTP contracts using controlled memory only."""
from contextlib import closing
import http.client
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
import unittest
from unittest.mock import MagicMock, patch

from jizaihou.backends.win32_memory import MockProcessMemoryBackend, ProcessInfo
from jizaihou.bridges.web_ui import JizaiWebWorkbench
from jizaihou.engine import JizaiEngine
from jizaihou.protocol.jrp import Tier0RealityProtocolDriver


class WalUiTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True); self.addCleanup(temp.cleanup)
        env = patch.dict(os.environ, {"JIZAIHOU_DISABLE_PLUGINS": "0", "JIZAIHOU_DISABLED_PLUGINS": "trainer"})
        env.start(); self.addCleanup(env.stop)
        self.engine = JizaiEngine(home=temp.name, load_plugins=False, drivers=[]); self.addCleanup(self.engine.close)
        self.engine.router.set_drivers([Tier0RealityProtocolDriver(self.engine.state_slots)])
        backend = MockProcessMemoryBackend([ProcessInfo(42, "demo.exe")])
        self.memory = backend.add_region(42, 0x1000, struct.pack("<ii", 10, 11))
        self.slot = self.engine.attach_native_pid(42, backend=backend, inspect_only=False)
        self.ui = JizaiWebWorkbench(self.engine, token="admin", read_only_token="reader").start(); self.addCleanup(self.ui.stop)

    def call(self, path, body=None, *, token="admin", arm=None):
        headers = {"Authorization": "Bearer " + token, "Content-Type": "application/json"}
        if arm: headers["X-Jizai-Arm"] = arm
        with closing(http.client.HTTPConnection(self.ui.host, self.ui.port, timeout=3)) as conn:
            conn.request("POST" if body is not None else "GET", "/api/trainer/" + path,
                         json.dumps(body) if body is not None else None, headers)
            with conn.getresponse() as response:
                return response.status, json.loads(response.read())

    def test_query_filters_sources_and_private_paths_are_redacted(self):
        self.slot.mutate(path="0x1000", value=20)
        self.slot.mutate(path="0x1004", value=21, source="freeze")
        row = self.engine.list_native_wal()[0]
        self.engine.kernel.storage.update_write_wal_status(row["wal_id"], "pending", error="/".join(("C:", "Users", "private-person", "private.txt?token=sensitive")))
        code, data = self.call("wal?pending_only=1&limit=1", token="reader")
        self.assertEqual(code, 200)
        self.assertEqual(data["pending_count"], 2)
        self.assertEqual(len(data["records"]), 1)
        self.assertEqual(data["records"][0]["source"], "freeze")
        self.assertNotIn("private-person", json.dumps(data)); self.assertNotIn("sensitive", json.dumps(data))
        for query in ("limit=0", "limit=201", "pending_only=2", "status=invalid", "unknown=1"):
            self.assertEqual(self.call("wal?" + query)[0], 400, query)

    def test_rejected_reason_redacts_absolute_paths_outside_user_directories(self):
        self.slot.mutate(path="0x1000", value=20)
        wid = self.engine.list_native_wal()[0]["wal_id"]
        for private_path in ("C:/projects/research/session.bin", "/srv/research/session.bin",
                             r"\\server\research\session.bin"):
            self.engine.kernel.storage.update_write_wal_status(wid, "failed", error="Could not open " + private_path)
            code, data = self.call("wal?status=rejected")
            self.assertEqual(code, 200)
            self.assertNotIn(private_path, json.dumps(data))
            self.assertNotIn("research", json.dumps(data))

    def test_preview_then_armed_recovery_and_priority_for_reader(self):
        self.slot.mutate(path="0x1000", value=20)
        row = self.engine.list_native_wal()[0]
        body = {"target": self.slot.slot_id, "wal_ids": [row["wal_id"]], "dry_run": True}
        code, preview = self.call("write/recover", body)
        self.assertEqual(code, 200); self.assertTrue(preview["results"][0]["eligible"])
        self.assertEqual(self.slot.inspect("0x1000")["value"], 20)
        self.assertEqual(self.call("write/recover", {**body, "dry_run": False})[0], 409)
        self.assertEqual(self.call("write/recover", body, token="reader"), (403, {"error": "readonly_token"}))
        arm = self.call("write/arm", {"target": self.slot.slot_id})[1]["arm_token"]
        with patch.object(self.ui, "publish_event", wraps=self.ui.publish_event) as publish:
            result = self.call("write/recover", {**body, "dry_run": False}, arm=arm)
            self.assertEqual(result[0], 200); self.assertEqual(result[1]["recovered_count"], 1)
            self.assertIn((self.slot.slot_id, self.slot, self.slot.rev), self.ui._trainer_local_revisions)
            self.assertEqual(publish.call_args.args[1]["kind"], "wal_recovered")
        self.assertEqual(self.slot.inspect("0x1000")["value"], 10)
        self.assertTrue(self.engine.verify_audit()["ok"])

    def test_preview_reasons_and_history_sources(self):
        self.slot.mutate(path="0x1000", value=20, source="freeze")
        self.assertEqual(self.call("write/history?target=" + self.slot.slot_id)[1]["undo"][0]["source"], "freeze")
        struct.pack_into("<i", self.memory, 0, 99)
        code, data = self.call("write/recover", {"target": self.slot.slot_id, "dry_run": True})
        self.assertEqual(code, 200); self.assertEqual(data["results"][0]["reason"], "current_value_mismatch")
        self.slot.inspect_only = True
        self.assertEqual(self.call("write/recover", {"target": self.slot.slot_id, "dry_run": True})[1]["results"][0]["reason"], "readonly_slot")
        for body in ({"dry_run": 1}, {"wal_ids": []}, {"unknown": 1}, {"wal_ids": [False]}):
            self.assertEqual(self.call("write/recover", body)[0], 400, body)

    def test_frontend_warning_source_badges_and_audit_tab(self):
        root = Path(__file__).resolve().parents[1] / "jizaihou/bridges/ui_assets/plugins"
        trainer = (root / "trainer.js").read_text(encoding="utf-8")
        audit = (root / "audit.js").read_text(encoding="utf-8")
        for word in ("pending_count", "未恢复写入", "write/history", "source", "freeze"):
            self.assertIn(word, trainer)
        for word in ("WAL 记录", "拒绝原因", "dry_run", "readonly_token"):
            self.assertIn(word, audit)
        self.assertNotRegex(trainer + audit, r"innerHTML|\bstyle\s*=|setAttribute\(['\"]style|\beval\s*\(|new Function|data:|#[0-9a-fA-F]{3,8}\b")

    def test_selected_records_do_not_preview_unselected_rollbacks(self):
        self.slot.mutate(path="0x1000", value=20)
        old = self.engine.list_native_wal()[0]["wal_id"]
        self.slot.mutate(path="0x1000", value=30)
        new = self.engine.list_native_wal()[0]["wal_id"]
        body = {"target": self.slot.slot_id, "wal_ids": [old], "dry_run": True}
        self.assertEqual(self.call("write/recover", body)[1]["results"][0]["reason"], "current_value_mismatch")
        whole = self.call("write/recover", {"target": self.slot.slot_id, "dry_run": True})[1]
        self.assertTrue(all(row["eligible"] for row in whole["results"]))
        body["wal_ids"] = [old, new]
        self.assertEqual([row["eligible"] for row in self.call("write/recover", body)[1]["results"]], [True, True])
        arm = self.call("write/arm", {"target": self.slot.slot_id})[1]["arm_token"]
        result = self.call("write/recover", {**body, "dry_run": False}, arm=arm)[1]
        self.assertEqual(result["recovered_count"], 2)
        self.assertEqual(self.slot.inspect("0x1000")["value"], 10)

    def test_cross_target_selection_is_rejected_before_any_recovery(self):
        self.slot.mutate(path="0x1000", value=20)
        backend = self.slot._backend
        backend.processes.append(ProcessInfo(43, "other.exe"))
        backend.add_region(43, 0x2000, struct.pack("<i", 30))
        other = self.engine.attach_native_pid(43, backend=backend, inspect_only=False)
        other.mutate(path="0x2000", value=40)
        ids = [row["wal_id"] for row in self.engine.list_native_wal()]
        arm = self.call("write/arm", {"target": self.slot.slot_id})[1]["arm_token"]
        with patch.object(self.engine, "recover_native_wal", wraps=self.engine.recover_native_wal) as recover:
            self.assertEqual(self.call("write/recover", {"target": self.slot.slot_id, "wal_ids": ids}, arm=arm)[0], 403)
            recover.assert_not_called()
        self.assertEqual(other.inspect("0x2000")["value"], 40)

    def test_pinned_preview_does_not_recover_a_later_unreviewed_write(self):
        self.slot.mutate(path="0x1000", value=20)
        preview = self.call("write/recover", {"target": self.slot.slot_id, "dry_run": True})[1]
        ids = [row["wal_id"] for row in preview["results"]]
        self.slot.mutate(path="0x1000", value=30)
        arm = self.call("write/arm", {"target": self.slot.slot_id})[1]["arm_token"]
        result = self.call("write/recover", {"target": self.slot.slot_id, "wal_ids": ids}, arm=arm)[1]
        self.assertEqual(result["recovered_count"], 0)
        self.assertEqual(result["results"][0]["reason"], "current_value_mismatch")
        self.assertEqual(self.slot.inspect("0x1000")["value"], 30)

    def test_recovery_keeps_daemon_provider_then_slot_lock_order(self):
        self.slot.mutate(path="0x1000", value=20)
        arm = self.call("write/arm", {"target": self.slot.slot_id})[1]["arm_token"]
        provider = self.engine._provider_lock
        guarded = MagicMock()
        def enter():
            if not provider._is_owned():
                self.assertFalse(self.slot._lock._is_owned(), "daemon reads hold provider before slot")
            provider.acquire()
        guarded.__enter__.side_effect = enter
        guarded.__exit__.side_effect = lambda *args: provider.release()
        with patch.object(self.engine, "_provider_lock", guarded):
            self.assertEqual(self.call("write/recover", {"target": self.slot.slot_id}, arm=arm)[0], 200)

    @unittest.skipUnless(shutil.which("node"), "Node required for DOM runtime probe")
    def test_dom_warning_readonly_controls_and_pinned_recovery(self):
        root = Path(__file__).resolve().parents[1] / "jizaihou/bridges/ui_assets/plugins"
        script = r'''
import assert from 'node:assert/strict';
import {pathToFileURL} from 'node:url';
const all=root=>[root,...root.children.flatMap(all)];
class Element {
  constructor(tag){this.tagName=tag;this.children=[];this.dataset={};this.value='';this._text='';}
  set textContent(v){this._text=String(v);this.children=[];}
  get textContent(){return this._text+this.children.map(n=>n.textContent).join('');}
  append(...nodes){this.children.push(...nodes);if(this.tagName==='select'&&!this.value)this.value=nodes[0]?.value||'';}
  prepend(...nodes){this.children.unshift(...nodes);}
  replaceChildren(...nodes){this.children=[];this._text='';this.append(...nodes);}
  setAttribute(k,v){assert.notEqual(k,'style');this[k]=v;}
  querySelectorAll(selector){const key=selector.slice(6,-1).replace(/-([a-z])/g,(_,c)=>c.toUpperCase());return all(this).filter(n=>Object.hasOwn(n.dataset,key));}
}
globalThis.document={createElement:tag=>new Element(tag),getElementById:()=>true};
globalThis.window={confirm:()=>true};
const timers=new Set();globalThis.setInterval=fn=>{timers.add(fn);return fn;};globalThis.clearInterval=fn=>timers.delete(fn);
const trainer=await import(pathToFileURL(process.argv[2]).href),audit=await import(pathToFileURL(process.argv[3]).href);
const flush=async()=>{for(let i=0;i<8;i++)await new Promise(resolve=>setImmediate(resolve));};
const button=(root,title)=>all(root).find(n=>n.tagName==='button'&&n.textContent===title);
for(const role of ['read_only','admin']) {
  const panels=new Map(),listeners=new Set(),calls=[],sid='native:42',wid='f'.repeat(32);
  const record={wal_id:wid,target:sid,path:'0x1000',before:10,after:20,source:'freeze',status:'committed',eligible:true,reason:''};
  const ctx={manifest:{auth_role:role,read_only:role==='read_only',plugins:[{id:'wal',status:'active'},{id:'trainer_write',status:'active'}]},
    registerPanel:(id,spec)=>panels.set(id,spec),registerPopout:()=>{},registerTopbarWidget:()=>{},subscribeSSE:()=>()=>{},
    target:{get:()=>sid,onChange:fn=>{listeners.add(fn);return()=>listeners.delete(fn);}},
    api:async(path,options)=>{
      const body=options?.body?JSON.parse(options.body):null;calls.push({path,body});
      if(path.includes('/trainer/slots'))return {slots:[{slot_id:sid,slot_type:'native'}]};
      if(path.includes('/processes'))return {processes:[]};
      if(path.endsWith('/watches'))return {watches:[]};
      if(path.includes('/write/rules'))return {rules:[]};
      if(path.includes('/write/history'))return {undo:[{path:'0x1000',source:'freeze'}],redo:[]};
      if(path.includes('/trainer/wal?'))return {records:[record],pending_count:1,window_limit:1000};
      if(path.endsWith('/write/recover'))return {results:[record]};
      if(path.endsWith('/write/arm'))return {arm_token:'armed',expires_in:60};
      return {ok:true,records:[],receipts:[],skills:[],supported:true,candidates:[],signal_rules:[],ooda_loops:[],candidate_counts:{},audit:{ok:true,count:0}};
    }};
  trainer.activate(ctx);audit.activate(ctx);
  const memory=new Element('main'),review=new Element('main');
  const stopMemory=panels.get('trainer').mount(ctx,memory),stopReview=panels.get('audit').mount(ctx,review);
  await flush();
  assert(memory.textContent.includes('1 条未恢复写入'));assert(memory.textContent.includes('freeze'));assert(review.textContent.includes('WAL 记录'));
  for(const host of [memory,review]) assert(all(host).filter(n=>n.role==='alert').every(n=>!n.textContent),host.textContent);
  if(role==='read_only'){assert(!button(memory,'恢复预览'));assert(!button(review,'执行恢复'));}
  else {
    await button(review,'预览恢复').onclick();await button(review,'布防恢复 60s').onclick();await button(review,'执行恢复').onclick();
    const write=calls.find(c=>c.path.endsWith('/write/recover')&&c.body.dry_run===false);
    assert.deepEqual(write.body.wal_ids,[wid]);assert.equal(write.body.target,sid);
  }
  stopMemory();stopReview();assert.equal(listeners.size,0);assert.equal(timers.size,0);
}
'''
        result = subprocess.run([shutil.which("node"), "--input-type=module", "-", str(root / "trainer.js"), str(root / "audit.js")],
                                input=script, text=True, encoding="utf-8", capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)


if __name__ == "__main__":
    unittest.main()
