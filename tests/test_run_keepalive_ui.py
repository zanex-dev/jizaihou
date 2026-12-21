from pathlib import Path
import shutil
import subprocess
import unittest


class StreamPanel(unittest.TestCase):
    @unittest.skipUnless(shutil.which("node"), "Node required for DOM runtime probe")
    def test_controls_and_cleanup(self):
        source = (Path(__file__).parents[1]/"jizaihou/bridges/ui_assets/plugins/runs.js").read_text(encoding="utf-8")
        script = r"""
import {strict as assert} from 'node:assert';
class E {
  constructor(tag){this.tag=tag;this.children=[];this.value='';this.textContent='';this.classList={add(){},remove(){}}}
  append(...e){this.children.push(...e)}
  replaceChildren(...e){this.children=e}
  setAttribute(k,v){this[k]=v}
  all(){return [this,...this.children.flatMap(el=>el.all())]}
}
globalThis.document={createElement:tag=>new E(tag),getElementById:()=>true,hidden:false};
let timer, panel, calls=[], replies=[];
globalThis.setTimeout=fn=>{assert(!timer);timer=fn;return fn};
globalThis.clearTimeout=id=>{if(timer===id)timer=null};
const ctx={manifest:{auth_role:'admin',api_routes:['GET','POST'].map(method=>({method,path:'/api/runs/connection'}))},
  registerPanel(id,spec){panel=spec},kit:{emptyState:()=>new E('div')},
  async api(path,options){
    if (path.includes('/list')) return {runs:[]};
    assert.equal(path,'/api/runs/connection');
    calls.push([options.method,options.body && JSON.parse(options.body),options.signal]);
    assert(replies.length);return replies.shift()
  }};
activate(ctx);
const host=new E('main'),find=title=>host.all().find(el=>el.textContent===title && !el.hidden);
const input=name=>find(name).children[0],tick=()=>new Promise(r=>setImmediate(r));
const poll=async()=>{const check=timer;timer=undefined;assert(check);check();await tick()};
const closed={state:'closed',keepalive_available:true};
const ready={state:'connected',connection_id:'c',run_id:'job',keepalive_available:true,last_response_age_s:3,rtt_ms:9};
const held={...ready,remaining_s:3600};
replies.push(closed);let cleanup=panel.mount(ctx,host);await tick();
assert.equal(calls.length,1);assert.equal(calls[0][0],'GET');
input('远程 run_id').value='job';input('auth_token').value='fixture';
const start=find('连接并保活');
let resolve;replies.push(new Promise(r=>resolve=r));start.onclick();start.onclick();
assert.equal(calls.length,2);
assert.deepEqual(calls.at(-1)[1],{action:'connect',endpoint:'127.0.0.1:9000',run_id:'job',auth_token:'fixture',hold_s:3600,after_seq:0});
resolve(held);await tick();
assert.equal(input('auth_token').value,'');assert(find('开始轮询').disabled);
assert.match(host.all().map(el=>el.textContent).join(' '),/60 分/);
replies.push({...held,events:[{kind:'state_changed',cursor:{epoch:'e',seq:2}}]});
await poll();assert.deepEqual(calls.at(-1)[1],{action:'events',connection_id:'c'});
assert.equal(input('after_seq').value,'2');
document.hidden=true;const n=calls.length;await poll();assert.equal(n,calls.length);document.hidden=false;
replies.push(ready);await find('关闭保活').onclick();
assert.deepEqual(calls.at(-1)[1],{action:'keepalive',connection_id:'c',hold_s:0});
assert(find('保持连接'));cleanup();assert(!timer);assert(calls.at(-1)[2].aborted);
replies.push(held);cleanup=panel.mount(ctx,host);await tick();assert.equal(input('远程 run_id').value,'job');
replies.push(closed);await find('立即断开').onclick();
assert.deepEqual(calls.at(-1)[1],{action:'disconnect',connection_id:'c'});
assert(!find('手动拉取').disabled);cleanup();assert(!timer);
replies.push({...closed,run_id:'job',pending_connection_id:'tail'},
             {...closed,reason:'disconnected',events:[{kind:'finished',state:'finished',cursor:{epoch:'e',seq:3}}]});
cleanup=panel.mount(ctx,host);await tick();
assert.deepEqual(calls.at(-1)[1],{action:'events',connection_id:'tail'});
assert.equal(input('after_seq').value,'3');assert.equal(input('远程 run_id').value,'job');
assert(host.all().some(el=>el.textContent.includes('finished')));
assert(find('任务已完成'));
cleanup();assert(!timer);
ctx.manifest.auth_role='read_only';const count=calls.length;
cleanup=panel.mount(ctx,host);await tick();
assert(!find('连接并保活'));assert.equal(calls.length,count);cleanup();
"""
        result = subprocess.run(["node", "--input-type=module"], input=source+script, encoding="utf-8",
                                capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotRegex(source, r"localStorage|sessionStorage|innerHTML|new WebSocket")
