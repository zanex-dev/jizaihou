from pathlib import Path
import shutil
import subprocess
import unittest

ASSETS = Path(__file__).parents[1] / "jizaihou/bridges/ui_assets/plugins"
SETUP = r"""
import {strict as assert} from 'node:assert';
class Element {
  constructor(tag) { this.tag=tag; this.children=[]; this.textContent=''; this.classList={add(){}, remove(){}}; }
  append(...items) { this.children.push(...items); }
  replaceChildren(...items) { this.children=items; }
  setAttribute() {}
  click() { if (!this.disabled) this.onclick(); }
  all() { return [this,...this.children.flatMap(e=>e.all())]; }
}
globalThis.Option = Element;
globalThis.document={createElement:tag=>new Element(tag), getElementById:()=>true, hidden:false};
let timer, panel, selected='', changed, replies=[], calls=[];
globalThis.setTimeout=fn=>{assert(!timer); timer=fn; return fn};
globalThis.clearTimeout=fn=>{if (timer===fn) timer=undefined};
const host=new Element('main'), ctx={
  registerPanel(id,spec){panel=spec},
  manifest:{auth_role:'admin',api_routes:['status','connection'].map((name,i)=>({
    method:i?'POST':'GET',path:'/api/launcher/cdp/'+name}))},
  target:{get:()=>selected,set(v){selected=v;changed()},onChange(fn){changed=fn;return ()=>{changed=null}}},
  api:async(path,options)=>{
    if(path.endsWith('python/processes')) return {processes:[]};
    calls.push([path, options.body && JSON.parse(options.body),options.signal]);
    assert(replies.length,'unexpected '+path); return replies.shift();
  }
};
activate(ctx);
const mount=()=>panel.mount(ctx,host);
const settle=()=>new Promise(r=>setImmediate(r));
const poll=async()=>{const check=timer;timer=undefined;assert(check);check();await settle()};
const find=label=>host.all().find(e=>e.textContent===label && !e.hidden);
const content=()=>host.all().map(e=>e.textContent).join(' ');
const closed={state:'closed'},pending={state:'pending', connection_id:'c'},
      connected={...pending,state:'connected',keepalive_available:true,last_response_age_s:3,rtt_ms:8};
"""


class PanelTests(unittest.TestCase):
    def script(self, body):
        if not shutil.which("node"):
            self.skipTest("Node required for UI simulation")
        source = (ASSETS/"launcher.js").read_text(encoding="utf-8")
        result = subprocess.run(["node", "--input-type=module"], input=source+SETUP+body,
                                encoding="utf-8", capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_consent_cancel_refusal_and_disposal(self):
        self.script(r"""
replies.push(closed);
const cleanup=mount(); await settle();
assert.deepEqual(calls.map(c=>c[0]),['/api/launcher/cdp/status']);
let resolve; replies.push(new Promise(r=>resolve=r));
const connect=find('连接浏览器');
connect.onclick();connect.onclick();
assert.equal(calls.length,2);assert.deepEqual(calls.at(-1)[1],{action:'connect',port:9222});
resolve(pending);await settle();assert.match(content(),/请在目标浏览器中确认/);
replies.push(closed);await find('取消').onclick();
assert.deepEqual(calls.at(-1)[1],{action:'disconnect',connection_id:'c'});
replies.push(pending,{...closed,reason:'connection_refused'});
await find('连接浏览器').onclick();await poll();assert.match(content(),/拒绝|未获授权/);
const count=calls.length;document.hidden=true;await poll();assert.equal(count,calls.length);
document.hidden=false;replies.push(new Promise(r=>resolve=r));await poll();assert(!timer);
cleanup();resolve(connected);await settle();
assert(!timer);assert(!changed);assert(calls.at(-1)[2].aborted);assert.equal(host.children.length,0);
""")

    def test_lease_mount_unknown_and_expiry(self):
        self.script(r"""
replies.push(connected);
const cleanup=mount(); await settle();assert.match(content(),/8 ms/);
replies.push({...connected, remaining_s:3600});await find('保持连接').onclick();
assert.deepEqual(calls.at(-1)[1],{action:'keepalive',connection_id:'c',hold_s:3600});
assert.match(content(),/60 分/);
replies.push(connected);await find('关闭保活').onclick();
assert.equal(calls.at(-1)[1].hold_s,0);
replies.push({connection_id:'c',targets:[{title:'tab',target_ref:'p'}]},{slot_id:'browser'});
await find('扫描本地 CDP').onclick(); await find('挂为虚拟槽位').onclick();
assert.deepEqual(calls.at(-1)[1],{connection_id:'c',target_ref:'p',slot_id:'browser'});
assert.equal(selected,'browser');
replies.push({...connected,keepalive_available:false},{...connected,state:'suspect'},{...closed,reason:'expired'});
await poll();assert(find('保持连接').disabled);assert(!find('立即断开').disabled);
await poll();assert(find('确认并求值').disabled);assert(find('扫描本地 CDP').disabled);
await poll();assert(!find('挂为虚拟槽位'));assert.equal(selected,'');assert.match(content(),/到期/);
cleanup();
""")

    def test_old_poll_cannot_restore_cancelled_connection(self):
        self.script(r"""
replies.push(pending);let cleanup=mount();await settle();
let resolve;replies.push(new Promise(r=>resolve=r),closed);
await poll();await find('取消').onclick();resolve(connected);await settle();
assert(find('连接浏览器'));assert(!find('立即断开'));cleanup();
ctx.manifest.auth_role='read_only';replies.push({state:'connected'});
cleanup=mount();await settle();assert.match(content(),/已连接/);
assert(!find('连接浏览器'));assert(!find('保持连接'));assert(!find('立即断开'));cleanup();
ctx.manifest.api_routes=[];ctx.manifest.auth_role='admin';
const count=calls.length;cleanup=mount();await settle();
assert(!timer);assert.equal(calls.length,count);assert(!find('连接浏览器'));cleanup();
""")

    def test_page_controls_confirm_close_and_ignore_stale_rows(self):
        self.script(r"""
ctx.manifest.api_routes.push({method:'POST',path:'/api/launcher/cdp/page'});
const list={connection_id:'c',targets:[{title:'tab',target_ref:'p'}]};
replies.push(connected);
const cleanup=mount(); await settle();
replies.push({ok:true,target_ref:'p'},list);
await find('新建窗口').onclick(); await settle();
assert.equal(calls.at(-2)[0],'/api/launcher/cdp/page');
assert.deepEqual(calls.at(-2)[1],{action:'cdp_open',connection_id:'c',
  new_window:true,background:true,url:'about:blank'});
replies.push({slot_id:'browser'});await find('挂为虚拟槽位').onclick();
const stale=find('关闭此页');
replies.push({ok:true},list);
await find('切换到此页').onclick(); await settle();
assert.deepEqual(calls.at(-2)[1],{action:'cdp_activate',connection_id:'c',target_ref:'p'});
const count=calls.length;
globalThis.window={confirm:()=>false};
await find('关闭此页').onclick();
globalThis.window.confirm=()=>true;
await stale.onclick();
assert.equal(calls.length,count);assert.equal(selected,'browser');
replies.push({ok:true},{connection_id:'c',targets:[]});
await find('关闭此页').onclick(); await settle();
assert.deepEqual(calls.at(-2)[1],{action:'cdp_close',connection_id:'c',target_ref:'p'});
assert.equal(selected,'');assert(!find('关闭此页'));
replies.push({ok:false,execution_state:'outcome_unknown'});
await find('新建标签页').onclick();await settle();
assert.equal(calls.at(-1)[1].new_window,false);assert.match(content(),/操作结果未知/);
cleanup();
ctx.manifest.auth_role='read_only';replies.push(connected);
const dispose=mount();await settle();assert(!find('新建窗口'));dispose();
""")

    def test_scoped_responsive(self):
        css = (ASSETS/"launcher.css").read_text(encoding="utf-8")
        self.assertIn("flex-wrap: wrap", css)
        self.assertIn("max-width: 100%", css)
        self.assertNotRegex((ASSETS/"launcher.js").read_text(encoding="utf-8"),
                            r"WebSocket|localStorage|sessionStorage|innerHTML")
