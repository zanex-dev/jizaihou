"""Command palette contracts execute in a Node DOM without host input."""
from pathlib import Path
import shutil
import subprocess
import unittest


class PaletteTests(unittest.TestCase):
    def test_static_contract_and_csp(self):
        root = Path(__file__).parents[1] / "jizaihou/bridges/ui_assets"
        text = (root / "shell.js").read_text(encoding="utf-8")
        for word in ("registerCommand", "trainer:recover", "trainer:panic", "trainer:lock-readonly", "ArrowDown", "Escape", "ui_kit.js"):
            self.assertIn(word, text)
        for name in ("shell.js", "ui_kit.js"):
            self.assertNotRegex((root / name).read_text(encoding="utf-8"), r"innerHTML|\bstyle\s*=|\beval\s*\(|data:[\w/+.-]*[,;]")

    @unittest.skipUnless(shutil.which("node"), "Node unavailable")
    def test_node_registration_filter_hotkey_focus_and_cleanup(self):
        source = Path(__file__).parents[1] / "jizaihou/bridges/ui_assets/shell.js"
        script = r'''
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import vm from 'node:vm';
class E {
  constructor(tag='div'){this.tagName=tag.toUpperCase();this.children=[];this.dataset={};this.value='';this.textContent='';}
  append(...v){this.children.push(...v);for(const child of v)child.parentElement=this;}
  after(...v){this.siblings=v;}
  replaceChildren(...v){this.children=v;}
  setAttribute(k,v){this[k]=v;}
  addEventListener(k,fn){this[k]=fn;}
  focus(){document.activeElement=this;}
  showModal(){this.open=true;}
  close(){this.open=false;}
}
const elements=new Map(),listeners=new Map();
globalThis.document={activeElement:new E('button'),documentElement:{dataset:{}},body:new E('body'),
 createElement:tag=>new E(tag),getElementById:id=>{if(!elements.has(id))elements.set(id,new E());return elements.get(id);}};
const originFocus=document.activeElement;
globalThis.location={hash:'',pathname:'/',search:'',origin:'http:'+String.fromCharCode(47,47)+'localhost'};
globalThis.history={replaceState(){}};
globalThis.sessionStorage={getItem:()=>'',setItem(){}};
globalThis.localStorage={getItem:()=>null};
globalThis.BroadcastChannel=class{postMessage(){} close(){}};
globalThis.window={addEventListener:(key,fn)=>listeners.set(key,fn)};
const warnings=[];console.warn=(...v)=>warnings.push(v);
let source=await readFile(process.argv[2],'utf8');
source=source.replace(/^import .*ui_kit.*;$/m,'const kit = {};').replace(/export /g,'').replace('boot().catch(report);','');
vm.runInThisContext(source+';globalThis.testApi={registerCommand,openPalette,closePalette,matchingCommands,ctx,paletteInput,paletteDialog,commands,hotkeys,executeCommand,registerBuiltinCommands,refreshTargets,mountTargetControls,getDialog:()=>targetDialog,setManifest:m=>{manifest=m;}};');
const a=globalThis.testApi;let ran=0;
const remove=a.registerCommand('z',{title:'Zoom target',group:'View',hotkey:'ctrl+j',run:()=>{ran++;}});
a.registerCommand('a',{title:'Alpha',group:'View',hotkey:'CTRL+J',run:()=>{}});
a.registerCommand('hidden',{title:'Hidden',group:'Write',when:()=>false,run:()=>{throw Error('hidden');}});
assert.equal(warnings.length,1);
assert.equal(a.matchingCommands('zt')[0][0],'z');
a.openPalette();assert(a.paletteDialog.open);assert.equal(document.activeElement,a.paletteInput);
a.paletteInput.value='zoom';a.paletteInput.input();
await a.paletteInput.keydown({key:'Enter',preventDefault(){}});
assert.equal(ran,1);assert(!a.paletteDialog.open);assert.equal(document.activeElement,originFocus);
a.openPalette();a.paletteInput.keydown({key:'Escape',preventDefault(){}});
assert(!a.paletteDialog.open);remove();assert(!a.commands.has('z'));
const focused=new E('input');document.activeElement=focused;
listeners.get('keydown')({key:'k',ctrlKey:true,target:focused,preventDefault(){throw Error('input hijacked');}});
assert.throws(()=>a.registerCommand('a',{title:'Duplicate',group:'View',hotkey:'ctrl+g',run(){}}));
assert(!a.hotkeys.has('ctrl+g'));
const calls=[];globalThis.fetch=async(url,options)=>{calls.push({url,options});return {ok:true,json:async()=>({targets:[{target_id:'native',slot_id:'slot'}]})};};
a.setManifest({auth_role:'read_only',read_only:true,plugins:[{id:'trainer_write',status:'active'}]});
a.registerBuiltinCommands();assert(!a.matchingCommands('panic').length);
assert(!a.matchingCommands('').some(([id])=>id.startsWith('targets:')));
a.setManifest({auth_role:'admin',plugins:[{id:'trainer_write',status:'active'}]});
a.ctx.target.set('native');
await a.executeCommand('trainer:lock-readonly');
assert.deepEqual(JSON.parse(calls.at(-1).options.body),{target:'native',writable:false,confirm:'slot'});
calls.length=0;
await a.executeCommand('trainer:panic');assert.equal(calls.length,0);
await a.executeCommand('trainer:panic');assert.equal(calls.length,1);
document.getElementById('target').parentElement=new E('label');
a.mountTargetControls();
let targets=[{target_id:'native',slot_id:'slot'}];
globalThis.fetch=async(url,options)=>{
  calls.push({url,options});let payload={targets};
  if(url.pathname.endsWith('/register')){targets.push({target_id:'new'});payload={target:{target_id:'new'}};}
  if(url.pathname.endsWith('/close')){assert.deepEqual(JSON.parse(options.body),{target_id:'new',confirm:'new'});targets=targets.filter(t=>t.target_id!=='new');payload={ok:true};}
  return {ok:true,json:async()=>payload};
};
await a.refreshTargets();assert(a.commands.has('target:native'));
await a.executeCommand('targets:register');const dialog=a.getDialog();assert(dialog.open);
const fields=dialog.children[1];fields.children[0].children[0].value='new';
await dialog.children[3].onclick();assert(!dialog.open);assert.equal(a.ctx.target.get(),'new');assert(a.commands.has('target:new'));
await a.executeCommand('targets:close');assert(dialog.open);dialog.children[2].children[0].value='new';
await dialog.children[3].onclick();assert.equal(a.ctx.target.get(),'');assert.equal(document.getElementById('target').value,'');assert(!a.commands.has('target:new'));
let finishStale;globalThis.fetch=()=>new Promise(resolve=>{finishStale=resolve;});
const stale=a.refreshTargets('new');await Promise.resolve();
globalThis.fetch=async()=>({ok:true,json:async()=>({targets:[]})});await a.refreshTargets();
finishStale({ok:true,json:async()=>({targets:[{target_id:'new'}]})});await stale;
assert(!a.commands.has('target:new'));assert.equal(a.ctx.target.get(),'');
listeners.get('pagehide')();assert.equal(a.commands.size,0);
'''
        result = subprocess.run([shutil.which("node"), "--input-type=module", "-", str(source)], input=script,
                                text=True, encoding="utf-8", capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
