"""Between shell and overview contracts using temporary state and a Node DOM."""
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from jizaihou import JizaiEngine
from jizaihou.bridges.web_ui import JizaiWebWorkbench


class BetweenTests(unittest.TestCase):
    def test_presets_append_without_changing_startup(self):
        home = self.enterContext(tempfile.TemporaryDirectory())
        self.enterContext(patch.dict("os.environ", {"JIZAIHOU_DISABLED_PLUGINS": ""}))
        engine = JizaiEngine(home=home, drivers=[], load_plugins=False)
        self.addCleanup(engine.close)
        ui = JizaiWebWorkbench(engine)
        self.addCleanup(ui.stop)
        manifest = ui.manifest()
        pack = next(t for t in manifest["themes"] if t["id"] == "mystes-pack")
        self.assertEqual(manifest["default_preset"], "moss-tactical")
        self.assertEqual(pack["presets"], ["moss-tactical", "endfield-paper", "monet-linen",
                                           "phantom-crimson", "between-light", "between-night"])
        ui.suite_home = None
        self.assertIs(ui.manifest()["suite_configured"], False)
        ui.suite_home = Path(home) / "private-suite"
        self.assertIs(ui.manifest()["suite_configured"], True)
        self.assertNotIn("private-suite", repr(ui.manifest()))

    @unittest.skipUnless(shutil.which("node"), "Node required for DOM runtime probe")
    def test_navigation_bridge_and_disposal(self):
        assets = Path(__file__).parents[1] / "jizaihou/bridges/ui_assets"
        script = r"""
import assert from 'node:assert/strict';
import vm from 'node:vm';
import {readFile} from 'node:fs/promises';
import {pathToFileURL} from 'node:url';
const root=process.argv[2];
const {activate}=await import(pathToFileURL(root+'/plugins/overview.js'));
globalThis.kit=await import(pathToFileURL(root+'/ui_kit.js'));
class E {
  constructor(tag){this.tag=tag;this.children=[];this.dataset={};this.value='';}
  append(...nodes){this.children.push(...nodes);}
  replaceChildren(...nodes){this.children=nodes;}
  get firstElementChild(){return this.children[0];}
  setAttribute(k,v){this[k]=v;}
  addEventListener(k,fn){this[k]=fn;}
  querySelectorAll(){return [];}
  showModal(){this.open=true;}
}
const elements={}, all=e=>[e,...e.children.flatMap(all)];
globalThis.document={documentElement:new E('html'),body:new E('body'),createElement:t=>new E(t),
  getElementById:id=>elements[id]??=new E('div')};
const html=await readFile(root+'/index.html','utf8');
const paths=new Map(Array.from(html.matchAll(/<svg id="(nav-\w+)"[^>]*><path d="([^"]+)"/g),m=>[m[1],m[2]]));
assert.equal(new Set(paths.values()).size,15);
assert(paths.has('nav-analyzer') && paths.has('nav-audit'));
document.getElementById('nav-icons').content={getElementById:id=>paths.has(id)?{id,children:[]}:null};
globalThis.location={origin:'http://localhost',pathname:'/',search:'',hash:''};
globalThis.window={addEventListener(){}};
globalThis.history={replaceState(){}};
globalThis.localStorage=globalThis.sessionStorage={getItem:()=>null,setItem(){}};
globalThis.BroadcastChannel=class{postMessage(){}};
const timers=new Set();
globalThis.setInterval=fn=>timers.add(fn)&&fn;
globalThis.clearInterval=fn=>timers.delete(fn);
const slots=[{slot_id:'live'}], targets=[{target_id:'app',slot_id:'live'},{target_id:'idle'}];
const manifest={plugins:[{id:'bad',status:'failed'}],themes:[{id:'pack',css_url:'/test.css',presets:['between-light']}]};
let pulseRequests=0;
globalThis.fetch=async url=>{
  if(String(url).startsWith('/api/events')) return new Promise(()=>{});
  if(url.pathname==='/api/mystes/pulse') return {ok:true,json:async()=>({connected:++pulseRequests>1,pulse:{private:true}})};
  const data={'/api/ui/manifest':manifest,'/api/targets':{targets,slots},
    '/api/status':{slots,status:{targets:2,audit_entries:37,audit_ok:true}}}[url.pathname];
  assert(data);return {ok:true,json:async()=>data};
};
const src=(await readFile(root+'/shell.js','utf8')).replace(/^import .*ui_kit.*;$/m,'').replace(/export /g,'').replace('boot().catch(report);','');
const {ctx,boot}=vm.runInThisContext(src+';({ctx,boot})');
activate(ctx);
let received;
ctx.registerPanel('observe',{title:'观察',mount(ctx,host,prefill){received=prefill;}});
ctx.registerPanel('trainer',{title:'修改器',mount(){}});
await boot();
const groups=elements.panels.children;
assert.deepEqual(groups.map(g=>g.open),[true,false]);
assert.deepEqual(groups.map(g=>g.children[0].children[2].textContent),['2','1']);
for(const button of all(elements.panels).filter(n=>n.dataset?.panel)) {
  const icon=button.firstElementChild;
  assert.equal(icon['aria-hidden'],'true');
  assert.equal(icon.firstElementChild.id,'nav-'+button.dataset.panel);
  assert.equal(button['aria-label'],button.title);
}
elements.appearance.onclick();assert(elements['appearance-dialog'].open);
assert.equal(elements.preset.children[0].value,'between-light');
assert.equal(elements.preset.children[0].textContent,'映界 · 白昼');
const find=cls=>all(elements.main).find(n=>n.className===cls);
assert.equal(find('jz-windows').children.length,3);
assert.equal(find('jz-shortcuts').children.length,2);
assert.equal(find('jz-metrics').children[2].children[0].textContent,'37');
assert(all(elements.main).some(n=>n.tag==='details'&&n.open));
const bridge=find('jz-bridge');
assert.equal(bridge.dataset.state,'idle');
ctx.target.set('idle');await new Promise(setImmediate);assert.equal(bridge.dataset.state,'linked');
ctx.target.set('app');await new Promise(setImmediate);assert.equal(bridge.dataset.state,'mounted');
assert(ctx.hasPanel('trainer'));assert(!ctx.hasPanel('live-pulse'));
await assert.rejects(ctx.navigate('live-pulse'));assert.equal(timers.size,1);
await find('jz-shortcuts').children[0].onclick();
assert.equal(elements['view-title'].textContent,'观察');assert.equal(timers.size,0);
assert.equal(pulseRequests,0);
const region={roi_hwnd:77,roi:[1,2,3,4],roi_lang:'en-US'};
await ctx.navigate('observe',region);assert.equal(received,region);
await ctx.navigate('observe');assert.equal(received,undefined);
manifest.suite_configured=true;
await ctx.navigate('overview');await new Promise(setImmediate);
const companion=all(elements.main).find(n=>n.textContent==='伴随端未连接 · 重试');
await companion.onclick();
assert.equal(companion.textContent,'伴随端已连接 · 刷新');
assert.equal(pulseRequests,2);
await ctx.navigate('trainer');assert.equal(timers.size,0);
"""
        result = subprocess.run(["node", "--input-type=module", "-", str(assets)], input=script, text=True,
                                encoding="utf-8", capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)

    @unittest.skipUnless(shutil.which("node"), "Node required for DOM runtime probe")
    def test_external_panel_icon_path_validation(self):
        assets = Path(__file__).parents[1] / "jizaihou/bridges/ui_assets"
        script = r"""
import assert from 'node:assert/strict';
import vm from 'node:vm';
import {readFile} from 'node:fs/promises';
import {pathToFileURL} from 'node:url';
const root=process.argv[2];
globalThis.kit=await import(pathToFileURL(root+'/ui_kit.js'));
class E {
  constructor(tag, ns=''){this.tag=tag;this.namespaceURI=ns;this.children=[];this.dataset={};this.value='';this.attrs={};}
  append(...nodes){this.children.push(...nodes);}
  replaceChildren(...nodes){this.children=nodes;}
  get firstElementChild(){return this.children[0];}
  setAttribute(k,v){this.attrs[k]=String(v);this[k]=v;}
  addEventListener(k,fn){this[k]=fn;}
  querySelectorAll(){return [];}
  showModal(){this.open=true;}
}
const elements={}, all=e=>[e,...e.children.flatMap(all)];
globalThis.document={documentElement:new E('html'),body:new E('body'),createElement:t=>new E(t),
  createElementNS:(ns,t)=>new E(t,ns), getElementById:id=>elements[id]??=new E('div')};
document.getElementById('nav-icons').content={
  firstElementChild:{namespaceURI:'svg-mock-ns'},
  getElementById:id=>id==='nav-overview'?{id,children:[]}:null,
};
globalThis.location={origin:'http://localhost',pathname:'/',search:'',hash:''};
globalThis.window={addEventListener(){}};
globalThis.history={replaceState(){}};
globalThis.localStorage=globalThis.sessionStorage={getItem:()=>null,setItem(){}};
globalThis.BroadcastChannel=class{postMessage(){}};
const manifest={plugins:[],themes:[{id:'pack',css_url:'/test.css',presets:['between-light']}]};
globalThis.fetch=async url=>{
  if(String(url).startsWith('/api/events')) return new Promise(()=>{});
  const data={'/api/ui/manifest':manifest,'/api/targets':{targets:[],slots:[]},
    '/api/status':{slots:[],status:{targets:0,audit_entries:0,audit_ok:true}}}[url.pathname];
  assert(data);return {ok:true,json:async()=>data};
};
const src=(await readFile(root+'/shell.js','utf8')).replace(/^import .*ui_kit.*;$/m,'').replace(/export /g,'').replace('boot().catch(report);','');
const {ctx,boot}=vm.runInThisContext(src+';({ctx,boot})');
ctx.registerPanel('overview',{title:'总览',order:0,mount(){}});
ctx.registerPanel('ext_vec',{title:'Ext Vector',icon:'X',iconPath:'M6 6H18V18H6Z',order:50,mount(){}});
ctx.registerPanel('ext_bad',{title:'Ext Bad',icon:'✦',iconPath:'M0 0"><script>',order:51,mount(){}});
await boot();
const buttons=new Map(all(elements.panels).filter(n=>n.dataset?.panel).map(b=>[b.dataset.panel,b]));
const vecIcon=buttons.get('ext_vec').firstElementChild;
assert.equal(vecIcon.firstElementChild.tag,'svg');
assert.equal(vecIcon.firstElementChild.namespaceURI,'svg-mock-ns');
assert.equal(vecIcon.firstElementChild.attrs.viewBox,'0 0 24 24');
assert.equal(vecIcon.firstElementChild.firstElementChild.tag,'path');
assert.equal(vecIcon.firstElementChild.firstElementChild.attrs.d,'M6 6H18V18H6Z');
const badIcon=buttons.get('ext_bad').firstElementChild;
assert.equal(badIcon.children.length,0);
assert.equal(badIcon.textContent,'✦');
"""
        result = subprocess.run(["node", "--input-type=module", "-", str(assets)], input=script, text=True,
                                encoding="utf-8", capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
