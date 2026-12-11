"""Wave 6 presentation contracts; isolated HTTP and in-memory DOM only."""
import http.client
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from jizaihou import JizaiEngine
from jizaihou.bridges.web_ui import JizaiWebWorkbench


class Wave6UiTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.env = patch.dict(os.environ, {"JIZAIHOU_DISABLE_PLUGINS": "0", "JIZAIHOU_DISABLED_PLUGINS": ""})
        self.env.start()
        self.addCleanup(self.env.stop)
        self.engine = JizaiEngine(home=Path(temporary.name), load_plugins=False, drivers=[])
        self.addCleanup(self.engine.close)
        self.ui = JizaiWebWorkbench(self.engine, token="wave6-test", read_only_token="wave6-reader").start()
        self.addCleanup(self.ui.stop)

    def get(self, path, method="GET", reader=False):
        connection = http.client.HTTPConnection(self.ui.host, self.ui.port, timeout=2)
        try:
            connection.request(method, path, headers={"Authorization": "Bearer " + ("wave6-reader" if reader else "wave6-test")})
            response = connection.getresponse()
            return response.status, response.read()
        finally:
            connection.close()

    def test_static_versions_dir_is_not_served(self):
        from jizaihou.bridges.web_ui import _safe_file
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "_versions").mkdir()
            (root / "_versions" / "shell_v1.js").write_text("x", encoding="utf-8")
            (root / "shell.js").write_text("y", encoding="utf-8")
            self.assertEqual(_safe_file(root, "shell.js").name, "shell.js")
            for rel in ("_versions/shell_v1.js", "%5Fversions/shell_v1.js", "plugins/_versions/a.js"):
                with self.assertRaises(ValueError):
                    _safe_file(root, rel)

    def test_overview_uses_ledger_count_including_broken_chain(self):
        for _ in range(3):
            self.engine.audit_ledger.append("wave6_probe", {})
        for broken in (False, True):
            if broken:
                with self.engine.kernel.storage.transaction() as connection:
                    connection.execute("UPDATE audit_events SET event_hash = 'broken' WHERE seq = 1")
            status = json.loads(self.get("/api/status", reader=True)[1])["status"]
            ledger = json.loads(self.get("/api/audit/verify", reader=True)[1])
            self.assertEqual(status["audit_entries"], ledger["count"])
            self.assertEqual(status["audit_entries"], 3)
            self.assertEqual(status["audit_ok"], not broken)

    def test_empty_state_is_text_only_and_used_by_panels(self):
        assets = Path(__file__).parents[1] / "jizaihou/bridges/ui_assets"
        kit = (assets / "ui_kit.js").read_text(encoding="utf-8")
        self.assertIn("export function emptyState", kit)
        for panel in ("ct_table", "trainer_trace", "approval", "runs", "automation"):
            self.assertIn("ctx.kit.emptyState(", (assets / "plugins" / (panel + ".js")).read_text(encoding="utf-8"))
        script = r'''
import assert from 'node:assert/strict';
globalThis.document = {createElement: tag => ({tagName: tag, textContent: '', className: '',
  children: [], append(...nodes) { this.children.push(...nodes); }, setAttribute(k, v) { this[k] = v; }})};
const {emptyState} = await import('data:text/javascript;base64,' + Buffer.from(SOURCE).toString('base64'));
const malicious = '<img src=x onerror=alert(1)>', result = emptyState(malicious, '选择目标后继续');
assert.equal(result.className, 'jz-empty'); assert.equal(result.role, 'status');
assert.equal(result.children[0].textContent, malicious);
assert.equal(result.children[1].textContent, '选择目标后继续');
assert.equal(result.children[0].children.length, 0);
'''.replace("SOURCE", json.dumps(kit))
        result = subprocess.run([shutil.which("node"), "--input-type=module", "-"], input=script,
                                text=True, encoding="utf-8", capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_empty_panels_and_late_responses_use_real_kit(self):
        assets = Path(__file__).parents[1] / "jizaihou/bridges/ui_assets"
        script = r'''
import assert from 'node:assert/strict';
import {pathToFileURL} from 'node:url';
class E {
  constructor(tag) { this.tagName=tag; this.children=[]; this._text=''; this.value=''; this.classList={add(){},remove(){}}; }
  set textContent(v) { this._text=String(v); this.children=[]; }
  get textContent() { return this._text+this.children.map(n=>n.textContent).join(''); }
  append(...nodes) { this.children.push(...nodes); }
  replaceChildren(...nodes) { this._text=''; this.children=[]; this.append(...nodes); }
  setAttribute(k,v) { assert.notEqual(k,'style'); this[k]=v; }
}
globalThis.document={createElement:tag=>new E(tag),getElementById:()=>true};
globalThis.Option=class extends E { constructor(text,value) { super('option'); this.textContent=text; this.value=value; } };
const timers=new Set(); globalThis.setInterval=fn=>{timers.add(fn);return fn;}; globalThis.clearInterval=fn=>timers.delete(fn);
const root=process.argv[2], kit=await import(pathToFileURL(root+'/ui_kit.js').href);
const flush=async()=>{for(let i=0;i<10;i++)await new Promise(r=>setImmediate(r));};
const all=el=>[el,...el.children.flatMap(all)];
for(const name of ['ct_table','trainer_trace','approval','runs','automation']) {
  const {activate}=await import(pathToFileURL(root+'/plugins/'+name+'.js').href);
  for(const late of [false,true]) {
    let panel; const pending=[], calls=[], host=new E('main');
    const ctx={kit, manifest:{auth_role:'read_only',read_only:true,plugins:[]},registerPanel:(_,p)=>panel=p,registerCommand:()=>()=>{},
      target:{get:()=>'',onChange:()=>()=>{}},subscribeSSE:()=>()=>{},api:(path,options={})=>{
        calls.push(options); assert(!options.method || options.method==='GET');
        const result={tables:[],rules:[],candidates:[],loops:[],runs:[],slots:[],targets:[]};
        return late?new Promise(resolve=>pending.push(()=>resolve(result))):Promise.resolve(result);
      }};
    activate(ctx); const cleanup=panel.mount(ctx,host);
    if(late) { cleanup(); pending.forEach(resolve=>resolve()); await flush(); assert.equal(host.children.length,0,name); }
    else {
      await flush(); assert(all(host).some(el=>el.className==='jz-empty'),name);
      assert(!all(host).some(el=>el.tagName==='button' && /布防|晋升|停止循环/.test(el.textContent)),name);
      cleanup(); assert.equal(host.children.length,0,name);
    }
    assert(calls.every(options=>!options.signal || options.signal.aborted),name);
    assert.equal(timers.size,0,name);
  }
}
'''
        result = subprocess.run([shutil.which("node"), "--input-type=module", "-", str(assets)], input=script,
                                text=True, encoding="utf-8", capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
