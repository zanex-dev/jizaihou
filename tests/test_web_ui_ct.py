"""CT HTTP contracts against temporary SQLite and in-memory state only."""
from contextlib import closing
import http.client
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from jizaihou.backends.win32_memory import MockProcessMemoryBackend, ProcessInfo
from jizaihou.bridges.web_ui import JizaiWebWorkbench
from jizaihou.bridges.web_ui_ct import register_ct_plugin
from jizaihou.bridges.web_ui_trainer_write import register_trainer_write_plugin
from jizaihou.engine import JizaiEngine
from jizaihou.protocol.jrp import Tier0RealityProtocolDriver


class CtTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(temp.cleanup)
        self.engine = JizaiEngine(home=temp.name, load_plugins=False, drivers=[])
        self.addCleanup(self.engine.close)
        self.slot = self.engine.register_state_slot("live", {"hp": 10})
        self.engine.register_state_slot("other", {"hp": 20})
        self.engine.router.set_drivers([Tier0RealityProtocolDriver(self.engine.state_slots)])
        with patch("jizaihou.bridges.web_ui._BUILTIN_UI_PLUGINS", ()):
            self.ui = JizaiWebWorkbench(self.engine, token="admin", read_only_token="reader")
        # Explicit fixture registration also exercises a globally disabled host.
        with patch.object(self.ui, "plugins_disabled", False):
            if not hasattr(self.ui, "_trainer_write_authorize"):
                register_trainer_write_plugin(self.ui)
            register_ct_plugin(self.ui)
        self.ui.start(); self.addCleanup(self.ui.stop)
        self.table = dict(app_name="demo", entries=[dict(entry_id="hp", path="hp", alias="Health", group="Stats", value_type="int")], groups=["Stats"])

    def call(self, path, body=None, *, method=None, reader=False, arm=None):
        headers = {"Authorization": "Bearer " + ("reader" if reader else "admin"), "Content-Type": "application/json"}
        if arm: headers["X-Jizai-Arm"] = arm
        with closing(http.client.HTTPConnection(self.ui.host, self.ui.port, timeout=3)) as conn:
            conn.request(method or ("POST" if body is not None else "GET"), "/api/" + path,
                         json.dumps(body) if body is not None else None, headers)
            with conn.getresponse() as response:
                return response.status, json.loads(response.read())

    def arm(self, target="live"):
        return self.call("trainer/write/arm", {"target": target})[1]["arm_token"]

    def test_crud_groups_aliases_and_missing(self):
        self.assertEqual(self.call("ct/table?app_name=demo"), (404, {"error": "ct_not_found"}))
        self.assertEqual(self.call("ct/tables", self.table)[0], 200)
        table = self.call("ct/table?app_name=demo", reader=True)[1]["table"]
        self.assertEqual(table["entries"], self.table["entries"])
        self.assertEqual(table["groups"], ["Stats"])
        self.assertEqual(self.call("ct/tables?limit=1", reader=True)[1]["limit"], 1)
        self.table["entries"][0]["alias"] = "HP"
        self.assertEqual(self.call("ct/tables", self.table)[0], 200)
        stored = self.engine.kernel.storage.get_trainer_table("demo")["table"]
        self.assertEqual(stored["addresses"][0]["runtime_hint"], "hp")
        self.assertEqual(self.call("ct/tables?app_name=demo", method="DELETE")[0], 200)
        self.assertEqual(self.call("ct/tables", {"app_name": "demo"}, method="DELETE")[0], 404)

    def test_reader_matrix(self):
        self.call("ct/tables", self.table)
        for method, path, body in [("POST", "ct/tables", self.table), ("DELETE", "ct/tables?app_name=demo", None),
                                   ("POST", "ct/apply-entry", {"target": "live", "action": "mutate", "path": "hp", "value": 3})]:
            self.assertEqual(self.call(path, body, method=method, reader=True), (403, {"error": "readonly_token"}))
        self.assertEqual(self.call("ct/bind", {"target": "live", "app_name": "demo"}, reader=True)[0], 200)

    def test_invalid_fields_and_limits(self):
        for body in [{**self.table, "app_name": "../demo"}, {**self.table, "entries": self.table["entries"] * 501},
                     {**self.table, "entries": [{"path": 1}]}, {**self.table, "entries": [{"path": ""}]},
                     {**self.table, "groups": "Stats"}, {**self.table, "extra": True},
                     {**self.table, "entries": [{"path": "hp", "value_type": "bogus"}]}]:
            self.assertEqual(self.call("ct/tables", body)[0], 400, body)
        for limit in ("0", "201", "bad"):
            self.assertEqual(self.call("ct/tables?limit=" + limit)[0], 400)

    def test_bind_partial_failure_and_legacy_table_redaction(self):
        self.table["entries"].append(dict(entry_id="missing", path="absent"))
        self.call("ct/tables", self.table)
        with patch.object(self.slot, "mutate", side_effect=AssertionError("write during bind")):
            code, result = self.call("ct/bind", {"target": "live", "app_name": "demo"}, reader=True)
        self.assertEqual(code, 200)
        self.assertEqual(result["entries"][0]["value"], 10)
        self.assertTrue(result["entries"][0]["resolved"])
        self.assertFalse(result["entries"][1]["resolved"])
        self.engine.kernel.storage.save_trainer_table(dict(app_name="legacy", addresses=[dict(address="old", runtime_hint="hp", source_file="C:/private/demo.py", kind="state", lineno=1)], commands=[], repo_root="C:/private"))
        raw = json.dumps(self.call("ct/tables")[1])
        self.assertNotIn("C:/private", raw)
        self.assertEqual(self.call("ct/bind", {"target": "live", "app_name": "legacy"})[1]["entries"][0]["value"], 10)

    def test_armed_mutate_freeze_unfreeze_audit_and_cleanup(self):
        body = dict(target="live", action="mutate", path="hp", value=30)
        self.assertEqual(self.call("ct/apply-entry", body), (409, {"error": "not_armed"}))
        arm = self.arm()
        self.assertEqual(self.call("ct/apply-entry", {**body, "target": "other"}, arm=arm), (403, {"error": "arm_target_mismatch"}))
        self.assertEqual(self.call("ct/apply-entry", {**body, "dry_run": True}, arm=arm)[0], 200)
        self.assertEqual(self.slot.inspect("hp")["value"], 10)
        self.assertEqual(self.call("ct/apply-entry", body, arm=arm)[0], 200)
        self.assertEqual(self.slot.inspect("hp")["value"], 30)
        self.assertEqual(self.call("ct/apply-entry", {**body, "expected_rev": 0}, arm=arm)[0], 409)
        with patch("jizaihou.state.freezer.StateFreezerEngine._ensure_started_locked"):
            code, result = self.call("ct/apply-entry", {**body, "action": "freeze", "interval_ms": 500}, arm=arm)
        self.assertEqual(code, 200)
        rid = result["rule"]["rule_id"]
        self.assertEqual(self.call("ct/apply-entry", dict(target="live", action="unfreeze", rule_id=rid), arm=arm)[0], 200)
        self.assertTrue(self.engine.kernel.storage.list_audit_events())
        with patch("jizaihou.state.freezer.StateFreezerEngine._ensure_started_locked"):
            self.assertEqual(self.call("ct/apply-entry", {**body, "action": "freeze"}, arm=arm)[0], 200)
        self.ui.stop()
        if self.slot._freezer: self.assertFalse(self.slot._freezer.list_rules()["freezes"])

    def test_native_typed_paths_bind_without_writes(self):
        import struct
        backend = MockProcessMemoryBackend([ProcessInfo(42, "demo.exe")])
        backend.add_region(42, 0x1000, struct.pack("<d", 1.25))
        self.engine.attach_native_pid(42, slot_id="native", backend=backend)
        body = dict(app_name="native", entries=[dict(path="0x1000", value_type="f64")])
        self.assertEqual(self.call("ct/tables", body)[0], 200)
        _, result = self.call("ct/bind", dict(target="native", app_name="native"), reader=True)
        self.assertEqual(result["entries"][0]["value"], 1.25)
        self.assertEqual(result["entries"][0]["path"], "0x1000:f64")
        self.assertEqual(self.call("ct/tables", {**body, "entries": [dict(path="0x1000:i32", value_type="f64")]})[0], 400)

    def test_reused_writer_validation_and_missing_capability(self):
        body = dict(target="live", action="mutate", path="hp", value=3, rule_id="unexpected")
        self.assertEqual(self.call("ct/apply-entry", body, arm=self.arm())[0], 400)
        self.ui.unregister_plugin("trainer_write")
        self.assertEqual(self.call("ct/apply-entry", {k: v for k, v in body.items() if k != "rule_id"})[0], 503)

    def test_readonly_slot_and_apply_validation(self):
        self.slot.inspect_only = True
        body = dict(target="live", action="mutate", path="hp", value=30)
        self.assertEqual(self.call("ct/apply-entry", body, arm=self.arm())[1]["error"], "readonly_slot")
        self.slot.inspect_only = False
        arm = self.arm()
        for fields in ({"action": "command"}, {"dry_run": "false"}, {"expected_rev": True}, {"extra": 1}, {"action": "freeze", "interval_ms": True}):
            self.assertEqual(self.call("ct/apply-entry", {**body, **fields}, arm=arm)[0], 400)

    @unittest.skipUnless(shutil.which('node'), 'Node required for DOM runtime probe')
    def test_wave5_dom_ct_scan_and_launcher_payloads(self):
        root = Path(__file__).parents[1] / 'jizaihou/bridges/ui_assets/plugins'
        script = r'''
import assert from 'node:assert/strict';
import {pathToFileURL} from 'node:url';
class Element {
  constructor(tag) { this.tagName=tag; this.children=[]; this.value=''; this.checked=false; this.dataset={}; this._text=''; this.classList={add(){},remove(){}}; }
  set textContent(v) { this._text=String(v); this.children=[]; }
  get textContent() { return this._text+this.children.map(n=>n.textContent).join(''); }
  append(...nodes) { for(const n of nodes) { this.children.push(n); if(this.tagName==='select'&&this.children.length===1) this.value=n.value; } }
  replaceChildren(...nodes) { this.children=[]; this._text=''; this.append(...nodes); }
  setAttribute(k,v) { assert.notEqual(k,'style'); this[k]=v; }
}
globalThis.document={createElement:tag=>new Element(tag),getElementById:()=>true};
globalThis.Option=class extends Element { constructor(text,value) { super('option'); this.textContent=text; this.value=value; } };
const all=root=>[root,...root.children.flatMap(all)];
const button=(root,title)=>all(root).find(n=>n.tagName==='button'&&n.textContent===title);
const field=(root,title)=>all(root).find(n=>n.tagName==='label'&&n._text===title).children[0];
const flush=async()=>{ for(let i=0;i<6;i++) await new Promise(r=>setImmediate(r)); };
for(const name of ['ct_table','scan_lab','launcher']) {
  const {activate}=await import(pathToFileURL(process.argv[2]+'/'+name+'.js').href);
  for(const role of ['admin','read_only']) {
    const panels=new Map(), calls=[]; let target='native', changed;
    const ctx={manifest:{auth_role:role,read_only:role==='read_only',plugins:[]},registerPanel:(id,p)=>panels.set(id,p),registerCommand:()=>()=>{},
      target:{get:()=>target,onChange:fn=>{changed=fn;return()=>{};}},api:async(path,options)=>{
        const body=options?.body?JSON.parse(options.body):null; calls.push({path,body,headers:options?.headers});
        if(path.endsWith('/ct/tables?limit=200')) return {tables:[{app_name:'demo'}]};
        if(path.includes('/ct/table?')) return {table:{entries:[{entry_id:'hp',path:'0x1000',value_type:'i32'}],groups:[]}};
        if(path.endsWith('/ct/bind')) return {entries:[{entry_id:'hp',resolved:true,value:10}]};
        if(path.includes('/write/rules?')) return {rules:[]};
        if(path.endsWith('/write/arm')) return {arm_token:'arm',expires_in:60};
        if(path.endsWith('/ct/apply-entry')) return {dry_run:body.dry_run,before:10,after:body.value,rev:7};
        if(path.endsWith('/python/processes')) return {processes:[]};
        if(path.endsWith('/python/start')) return {slot_id:'python',access_mode:body.access_mode||'inspect_only'};
        if(path.endsWith('/heap-find')) return {matches:[{class_name:'<img onerror=x>',mount_path:'heap.0'}]};
        if(path.includes('/scan/')) return {candidates:[],candidate_count:0};
        throw new Error('unexpected API '+path);
      }};
    activate(ctx); const host=new Element('main'), dispose=panels.get(name).mount(ctx,host); await flush();
    if(name==='ct_table'&&role==='read_only') assert(!all(host).some(n=>n.className==='jz-ct-more'));
    if(name==='ct_table'&&role==='admin') {
      const more=all(host).find(n=>n.className==='jz-ct-more');
      assert.equal(more.tagName,'details'); assert(!more.open);
      assert(button(more,'编辑') && button(more,'删除条目') && !button(more,'改值'));
      assert(all(more).some(n=>n['aria-label']==='value_type'));
      for(const title of ['interval_ms','rule_id','dry_run 预演','expected_rev（可选）']) assert(field(more,title));
      await button(host,'布防当前目标 60s').onclick();
      field(host,'JSON 值').value='20'; field(host,'dry_run 预演').checked=true; field(host,'expected_rev（可选）').value='7';
      all(host).find(n=>n['aria-label']==='value_type').value='i32';
      await button(host,'改值').onclick();
      assert.deepEqual(calls.at(-1).body,{target:'native',action:'mutate',path:'0x1000',value:20,dry_run:true,value_type:'i32',expected_rev:7});
      assert.equal(calls.at(-1).headers['X-Jizai-Arm'],'arm'); assert(host.textContent.includes('dry_run 预演：'));
      field(host,'interval_ms').value='600'; field(host,'rule_id').value='f1';
      await all(host).find(n=>n['aria-label']?.startsWith('冻结 ')).onchange();
      const freeze=calls.find(c=>c.body?.action==='freeze'); assert.equal(freeze.body.interval_ms,600); assert.equal(freeze.body.rule_id,'f1');
      const before=calls.length; target='other'; changed(); await button(host,'改值').onclick(); assert.equal(calls.length,before);
    }
    if(name==='scan_lab') {
      const mode=all(host).find(n=>n.tagName==='select'); mode.value='utf16le'; field(host,'数值 / 字符串 / AOB').value='Hello';
      field(host,'case_sensitive').checked=false; field(host,'alignment（留空自动）').value='2';
      await button(host,'首次扫描').onclick(); assert.equal(calls.at(-1).body.case_sensitive,false); assert.equal(calls.at(-1).body.alignment,2);
      await button(host,'精确复扫').onclick(); assert.equal(calls.at(-1).body.value,'Hello');
      field(host,'class_name').value='Player'; field(host,'attr_names（逗号分隔）').value='hp,name';
      if(role==='admin') { field(host,'mount_prefix（留空仅探测）').value='found'; field(host,'手输 mount_heap 确认挂载').value='mount_heap'; }
      else assert(field(host,'mount_prefix（留空仅探测）').disabled);
      await button(host,'查找实例 / 确认挂载').onclick(); assert.deepEqual(calls.at(-1).body.attr_names,['hp','name']);
      assert.equal(calls.at(-1).body.mount_prefix,role==='admin'?'found':''); assert(host.textContent.includes('<img onerror=x>'));
    }
    if(name==='launcher'&&role==='admin') {
      field(host,'模块名 / 脚本路径').value='demo'; field(host,'手输 launch 确认启动').value='launch';
      field(host,'读写模式 read_write（高危）').checked=true; field(host,'手输 enable_read_write 二次确认').value='enable_read_write';
      await button(host,'确认启动（默认只读）').onclick();
      const start=calls.find(c=>c.path.endsWith('/python/start')).body;
      assert.equal(start.allow_read_write,true); assert.equal(start.read_write_confirm,'enable_read_write'); assert.equal(start.access_mode,'mutable');
    }
    if(name==='launcher'&&role==='read_only') assert(!button(host,'确认启动（默认只读）'));
    dispose();
  }
}
'''
        result = subprocess.run([shutil.which('node'), '--input-type=module', '-', str(root)], input=script,
                                text=True, encoding='utf-8', capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_wave5_frontend_full_parameter_controls(self):
        root = Path(__file__).parents[1] / 'jizaihou/bridges/ui_assets/plugins'
        expected = {'trainer.js': ('watch-diff', "'commit'", 'watch_path', 'action_args', 'rebind_repo', 'min_confidence', 'author', 'allow_read_write', 'auth_token'),
                    'scan_lab.js': ('heap-find', 'mount_prefix', 'attr_names', 'constructor_expr', 'case_sensitive', 'writable_only', 'alignment'),
                    'launcher.js': ('read_write_confirm', 'enable_read_write', 'allow_read_write'),
                    'ct_table.js': ('expected_rev', 'dry_run', 'interval_ms', 'rule_id', 'value_type')}
        for name, fields in expected.items():
            source = (root / name).read_text(encoding='utf-8')
            for field in fields:
                self.assertIn(field, source, name)

    def test_frontend_contract(self):
        root = Path(__file__).parents[1] / "jizaihou/bridges/ui_assets/plugins"
        source = (root / "ct_table.js").read_text(encoding="utf-8")
        css = (root / "ct_table.css").read_text(encoding="utf-8")
        self.assertNotRegex(source + css, r"innerHTML|\beval\s*\(|\bstyle\s*=|#[0-9a-fA-F]{3,8}\b|data:|blob:")
        for word in ("registerCommand", "read_only", "X-Jizai-Arm", "ct/bind", "apply-entry", "jz-ct-css"):
            self.assertIn(word, source)
        self.assertIn("var(--", css)
