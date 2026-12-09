"""Additional armed-write lifecycle, privacy and frontend contracts."""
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
from unittest.mock import patch

from jizaihou.backends.win32_memory import MockProcessMemoryBackend, ProcessInfo
from jizaihou.bridges.web_ui import JizaiWebWorkbench
from jizaihou.engine import JizaiEngine
from jizaihou.protocol.jrp import Tier0RealityProtocolDriver


class TrainerWriteTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(temp.cleanup)
        env = patch.dict(os.environ, {"JIZAIHOU_DISABLE_PLUGINS": "0", "JIZAIHOU_DISABLED_PLUGINS": "trainer"})
        env.start(); self.addCleanup(env.stop)
        self.engine = JizaiEngine(home=temp.name, load_plugins=False, drivers=[])
        self.addCleanup(self.engine.close)
        self.engine.router.set_drivers([Tier0RealityProtocolDriver(self.engine.state_slots)])
        self.backend = MockProcessMemoryBackend([ProcessInfo(42, "demo.exe")])
        self.memory = self.backend.add_region(42, 0x1000, struct.pack("<i", 10))
        self.slot = self.engine.attach_native_pid(42, backend=self.backend, inspect_only=False)
        self.ui = JizaiWebWorkbench(self.engine, token="admin", read_only_token="reader").start()
        self.addCleanup(self.ui.stop)

    def call(self, action, body=None, arm=None, token="admin", method="POST"):
        headers = {"Authorization": "Bearer " + token, "Content-Type": "application/json"}
        if arm: headers["X-Jizai-Arm"] = arm
        with closing(http.client.HTTPConnection(self.ui.host, self.ui.port, timeout=3)) as conn:
            conn.request(method, "/api/trainer/write/" + action, json.dumps(body or {}), headers)
            with conn.getresponse() as response:
                return response.status, json.loads(response.read())

    def test_events_do_not_broadcast_arm_secret_and_stop_reaps_writer(self):
        sid = self.slot.slot_id
        with patch.object(self.ui, "publish_event", wraps=self.ui.publish_event) as publish:
            code, arm = self.call("arm", {"target": sid})
            self.assertEqual(code, 200)
            self.assertEqual(publish.call_args.args[1], dict(kind="armed", target=sid, expires_in=60))
            self.assertNotIn(arm["arm_token"], repr(publish.call_args))
            self.assertEqual(self.call("freeze", {"target": sid, "path": "0x1000", "value": 30, "interval_ms": 1}, arm["arm_token"])[0], 200)
            freezer = self.slot.freezer
            self.ui.stop()
            self.assertFalse(freezer.is_running)
            struct.pack_into("<i", self.memory, 0, 77)
            freezer.tick_once()
            self.assertEqual(self.slot.inspect("0x1000")["value"], 77)

    def test_reattach_does_not_inherit_arm_and_malformed_writes_do_not_reach_engine(self):
        sid = self.slot.slot_id
        arm = self.call("arm", {"target": sid})[1]["arm_token"]
        with patch.object(self.engine, "execute", wraps=self.engine.execute) as execute:
            for extra in ({"dry_run": 1}, {"expected_rev": True}, {"value_type": []}, {"command": "bad"}):
                self.assertEqual(self.call("mutate", {"target": sid, "path": "0x1000", "value": 20, **extra}, arm)[0], 400)
            execute.assert_not_called()
        self.engine.detach_native_pid(sid)
        self.slot = self.engine.attach_native_pid(42, backend=self.backend, inspect_only=False)
        self.assertEqual(self.call("mutate", {"target": sid, "path": "0x1000", "value": 20}, arm),
                         (409, {"error": "not_armed"}))

    def test_stop_preserves_external_rules_and_releases_python_writer(self):
        self.backend.add_region(42, 0x2000, struct.pack("<i", 10))
        external = self.slot.freeze_add("0x2000", value=10, interval_ms=500)["rule"]["rule_id"]
        sid = self.slot.slot_id
        arm = self.call("arm", {"target": sid})[1]["arm_token"]
        self.assertEqual(self.call("freeze", {"target": sid, "path": "0x1000", "value": 30}, arm)[0], 200)
        live = self.engine.register_state_slot("live", {"hp": 10})
        arm = self.call("arm", {"target": "live"})[1]["arm_token"]
        self.assertEqual(self.call("freeze", {"target": "live", "path": "hp", "value": 20}, arm)[0], 200)
        writer = live.freezer
        self.ui.stop()
        self.assertEqual([r["rule_id"] for r in self.slot.freeze_list()["freezes"]], [external])
        self.assertFalse(writer.is_running)
        self.assertIsNot(live.freezer, writer)

    def test_exports_do_not_overwrite_and_junction_root_is_forbidden(self):
        self.engine.kernel.storage.save_trainer_table({"app_name": "demo"})
        body = {"app_name": "demo", "filename": "demo.jct.json"}
        self.assertEqual(self.call("jct/export", body)[0], 200)
        self.assertEqual(self.call("jct/export", body), (409, {"error": "export_exists"}))
        self.assertEqual(self.call("jct/files", token="reader", method="GET")[1]["files"], ["demo.jct.json"])
        with patch.object(Path, "is_junction", autospec=True, side_effect=lambda p: p.name == "exports"):
            self.assertEqual(self.call("jct/import", {"filename": "demo.jct.json"}), (403, {"error": "path_forbidden"}))

    def test_value_type_preserves_table_aliases_and_rejects_conflicting_cast(self):
        self.slot.register_table_entry({"name": "health", "path": "0x1000:i32"})
        sid = self.slot.slot_id
        arm = self.call("arm", {"target": sid})[1]["arm_token"]
        body = {"target": sid, "path": "health", "value": 20, "value_type": "i32"}
        self.assertEqual(self.call("mutate", body, arm)[0], 200)
        self.assertEqual(self.call("mutate", {**body, "value_type": "u32"}, arm)[0], 400)
        self.assertEqual(self.slot.inspect("health")["value"], 20)

    def test_frontend_capabilities_role_badge_and_error_codes(self):
        root = Path(__file__).resolve().parents[1] / "jizaihou/bridges/ui_assets"
        module = (root / "plugins/trainer.js").read_text(encoding="utf-8")
        for word in ("trainer_write", "auth_role", "read_only", "readonly_token", "PANIC", "dry_run", "expected_rev", "布防"):
            self.assertIn(word, module)
        self.assertNotRegex(module, r"innerHTML|\bstyle\s*=|setAttribute\(['\"]style|\beval\s*\(|new Function|data:|#[0-9a-fA-F]{3,8}\b")
        shell = (root / "shell.js").read_text(encoding="utf-8")
        for word in ("ADMIN", "READ-ONLY", "manifest.auth_role", "err.status", "err.code", "response.json()"):
            self.assertIn(word, shell)

    @unittest.skipUnless(shutil.which("node"), "Node required for DOM runtime probe")
    def test_dom_readonly_hidden_preview_before_write_and_cleanup(self):
        module = Path(__file__).resolve().parents[1] / "jizaihou/bridges/ui_assets/plugins/trainer.js"
        script = r'''
import assert from 'node:assert/strict';
import {pathToFileURL} from 'node:url';
const all = root => [root, ...root.children.flatMap(all)];
class Element {
  constructor(tag) { this.tagName=tag; this.children=[]; this.dataset={}; this.value=''; this._text=''; }
  set textContent(v) { this._text=String(v); this.children=[]; }
  get textContent() { return this._text + this.children.map(n=>n.textContent).join(''); }
  append(...nodes) { this.children.push(...nodes); }
  prepend(...nodes) { this.children.unshift(...nodes); }
  replaceChildren(...nodes) { this.children=[]; this._text=''; this.append(...nodes); }
  setAttribute(k,v) { assert.notEqual(k,'style'); this[k]=v; }
  querySelectorAll(selector) { const key=selector.slice(6,-1); return all(this).filter(n=>Object.hasOwn(n.dataset,key)); }
  focus() {}
}
globalThis.document={createElement: tag=>new Element(tag)};
const timers=new Set();
globalThis.setInterval=fn=>{timers.add(fn);return fn;};
globalThis.clearInterval=fn=>timers.delete(fn);
const {activate}=await import(pathToFileURL(process.argv[2]).href);
const flush=async()=>{for(let i=0;i<5;i++) await new Promise(resolve=>setImmediate(resolve));};
const findButton=(root,title)=>all(root).find(n=>n.tagName==='button'&&n.textContent===title);
for (const role of ['read_only','admin']) {
  const panels=new Map(), widgets=new Map(), calls=[];
  let receive, current='native:42', off=0, onTarget;
  const ctx={manifest:{auth_role:role,read_only:role==='read_only',plugins:[{id:'trainer_write',status:'active'}]},
    registerPanel:(id,spec)=>panels.set(id,spec),registerPopout:()=>{},registerTopbarWidget:(id,spec)=>widgets.set(id,spec),
    target:{get:()=>current,set:value=>{current=value;onTarget(value);},onChange:fn=>{onTarget=fn;return()=>off++;}},
    subscribeSSE:(topic,fn)=>{receive=fn;return()=>off++;},
    api:async(path,options)=>{
      const body=options?JSON.parse(options.body):null; calls.push({path,body});
      if(path.endsWith('/slots')) return {slots:[{slot_id:current,slot_type:'native'}]};
      if(path.includes('/processes')) return {processes:[]};
      if(path.endsWith('/watches')) return {watches:[{watch_id:'w',target:current}]};
      if(path.endsWith('/write/arm')) return {arm_token:'secret',expires_in:60};
      if(path.includes('/write/rules?')) return {rules:[]};
      if(path.endsWith('/write/mutate')) return {rev:body.dry_run?1:2,before:10,after:20};
      throw new Error('unexpected '+path);
    }};
  activate(ctx);
  const host=new Element('main'), dispose=panels.get('trainer').mount(ctx,host);
  await flush();
  if(role==='read_only') {
    assert(!widgets.has('trainer-panic')); assert(!findButton(host,'布防 60s'));
    assert(host.textContent.includes('READ-ONLY'));
  } else {
    assert(widgets.has('trainer-panic'));
    await findButton(host,'布防 60s').onclick();
    all(host).find(n=>n['aria-label']==='监视组').value='w';
    receive({kind:'watch_tick',watch_id:'w',target:current,changes:[{path:'0x1000:i32',after:10,before:9,status:'changed'}]});
    const row=all(host).find(n=>n.tagName==='tr'&&n.textContent.includes('0x1000:i32'));
    await row.children[1].ondblclick();
    const input=row.children[1].children[0]; input.value='20';
    await input.onkeydown({key:'Enter',preventDefault(){}});
    assert.equal(calls.filter(c=>c.path.endsWith('/mutate')).length,1);
    assert.equal(calls.at(-1).body.dry_run,true);
    await input.onkeydown({key:'Enter',preventDefault(){}});
    assert.equal(calls.at(-1).body.expected_rev,1); assert.equal(calls.at(-1).body.dry_run,undefined);
    await row.children[1].ondblclick();
    const stale=row.children[1].children[0]; stale.value='20';
    await stale.onkeydown({key:'Enter',preventDefault(){}});
    const before=calls.filter(c=>c.path.endsWith('/mutate')).length;
    ctx.target.set('native:other'); await flush();
    await stale.onkeydown({key:'Enter',preventDefault(){}});
    assert.equal(calls.filter(c=>c.path.endsWith('/mutate')).length,before,'stale editor must not write to a new target');
  }
  dispose(); assert.equal(off,2); assert.equal(timers.size,0);
}
'''
        result = subprocess.run([shutil.which("node"), "--input-type=module", "-", str(module)],
                                input=script, text=True, encoding="utf-8", capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)


if __name__ == "__main__":
    unittest.main()
