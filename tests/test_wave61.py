"""Wave 6.1 contracts with injected host APIs and memory-only input backends."""
import http.client
import json
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from jizaihou.backends import win32_actuation as win32
from jizaihou.bridges.mcp_stdio import build_jizai_tool_specs
from jizaihou.bridges.engine_daemon import DaemonEngineClient, JizaiEngineDaemon
from jizaihou.bridges.web_ui import JizaiWebWorkbench
from jizaihou.channels.tier3_visual import RgbaFrame, Tier3VisualFallbackDriver
from jizaihou.core.contracts import ActionIntent, ActionReceipt, WindowGeometry
from jizaihou.engine import JizaiEngine
from jizaihou.router import ChannelWaterfallRouter
from jizaihou.security.live_guard import HumanYieldGuard, PreDispatchLiveGuard
from jizaihou.vision.patch_matcher import AnchorCatalog
from jizaihou.vision.workflow_runner import VisualAnchorRunner, VisualStepRule


class IgnoreYieldTests(unittest.TestCase):
    def setUp(self):
        self.probe = SimpleNamespace(get_idle_seconds=Mock(return_value=0),
            get_cursor_pos=Mock(return_value=(50, 50)), get_screen_size=lambda: (100, 100))
        self.human = HumanYieldGuard(input_probe=self.probe)

    def test_idle_opt_in_and_all_corners_always_win(self):
        self.assertFalse(self.human.check_safe_to_act()[0])
        self.probe.get_idle_seconds.reset_mock()
        self.assertTrue(self.human.check_safe_to_act(ignore_idle=True)[0])
        self.probe.get_idle_seconds.assert_not_called()
        for corner in ((0, 0), (99, 0), (0, 99), (99, 99)):
            self.probe.get_cursor_pos.return_value = corner
            self.assertFalse(self.human.check_safe_to_act(ignore_idle=True)[0])
        for invalid in (1, 'false', None):
            self.probe.get_cursor_pos.return_value = (50, 50)
            with self.assertRaises((TypeError, ValueError)):
                self.human.check_safe_to_act(ignore_idle=invalid)

    def test_focus_wait_skips_idle_but_not_corner_or_cancel(self):
        api = SimpleNamespace(IsWindow=lambda hwnd: True, IsIconic=lambda hwnd: False,
            SetForegroundWindow=Mock(), GetForegroundWindow=lambda: 7)
        stop = threading.Event()
        with patch.object(win32, '_load_win32_user32_gdi32', return_value=(api, None)):
            backend = win32.Win32InputBackend()
            result = backend.focus_window(7, await_user_focus_ms=100, human_guard=self.human,
                                          cancel_event=stop, ignore_human_yield=True)
            self.assertTrue(result['focused'])
            self.assertIs(result['ignore_human_yield'], True)
            self.probe.get_idle_seconds.assert_not_called()
            stop.set()
            self.assertFalse(backend.focus_window(7, human_guard=self.human,
                cancel_event=stop, ignore_human_yield=True)['focused'])
            stop.clear(); self.probe.get_cursor_pos.return_value = (0, 0)
            self.assertFalse(backend.focus_window(7, await_user_focus_ms=100,
                human_guard=self.human, ignore_human_yield=True)['focused'])

    def test_single_input_keeps_live_lock_and_global_stop(self):
        geometry = WindowGeometry(7, 1, 'mock', '', 0, 0, 100, 100)
        windows = SimpleNamespace(get_window_geometry=Mock(return_value=geometry))
        backend = SimpleNamespace(type_text=Mock(return_value={}))
        stop = threading.Event()
        driver = Tier3VisualFallbackDriver(input_backend=backend, guard=self.human,
            live_guard=PreDispatchLiveGuard(probe=windows), probe=windows,
            runner=SimpleNamespace(_global_stop=stop))
        intent = ActionIntent('test', 'desktop', 'type_text', params={
            'hwnd': 7, 'text': 'x', 'ignore_human_yield': True})
        receipt = driver.execute(intent)
        self.assertTrue(receipt.ok, receipt.error)
        self.assertIs(receipt.post_diff['ignore_human_yield'], True)
        ledger = Mock()
        self.assertTrue(ChannelWaterfallRouter([driver], audit_ledger=ledger).route(intent).ok)
        self.assertIs(ledger.append.call_args.args[1]['ignore_human_yield'], True)
        backend.type_text.reset_mock()
        moved = WindowGeometry(7, 2, 'mock', '', 20, 0, 100, 100)
        windows.get_window_geometry.side_effect = [geometry, moved]
        self.assertFalse(driver.execute(intent).ok)
        backend.type_text.assert_not_called()
        windows.get_window_geometry.side_effect = None
        stop.set()
        self.assertFalse(driver.execute(intent).ok)
        backend.type_text.assert_not_called()
        for invalid in (1, 'true', None):
            with self.assertRaises((TypeError, ValueError)):
                driver.execute(ActionIntent('bad', 'desktop', 'type_text', params={
                    'hwnd': 7, 'ignore_human_yield': invalid}))
        stop.clear()
        for options in ({'ignore_human_yield': True}, {'ignore_human_yield': False, 'step_ignore': True}):
            with self.assertRaises(ValueError):
                driver.execute(ActionIntent('batch', 'desktop', 'speculative_batch', params={
                    'hwnd': 7, 'ignore_human_yield': options['ignore_human_yield'],
                    'steps': [{'action': 'type_text', 'text': 'x',
                               'ignore_human_yield': options.get('step_ignore', False)}]}))
        backend.type_text.assert_not_called()

    def test_workflow_combo_watch_and_stop(self):
        with TemporaryDirectory() as tmp:
            backend = SimpleNamespace(hotkey=Mock(return_value={}), type_text=Mock(return_value={}))
            capture = SimpleNamespace(capture_window=Mock(return_value=RgbaFrame(1, 1, b'\0\0\0\xff')))
            audit = Mock()
            with VisualAnchorRunner(AnchorCatalog(tmp), capture, backend,
                                    human_guard=self.human, audit_callback=audit) as runner:
                rule = VisualStepRule.from_mapping(dict(hwnd=7, hotkey='ctrl+s', type_text='x', ignore_human_yield=True))
                self.assertIs(rule.to_dict()['ignore_human_yield'], True)
                self.assertTrue(runner.execute_rule(rule)['ok'])
                runner.schedule_watch('watch', rule, interval_sec=.01, max_runs=1)
                runner._jobs['watch'].thread.join(1)
                self.assertFalse(runner._jobs['watch'].thread.is_alive())
                job = runner.list_jobs()[0]
                self.assertIs(job['rule']['ignore_human_yield'], True)
                self.assertIs(job['last_result']['ignore_human_yield'], True)
                self.assertIs(audit.call_args.args[1]['ignore_human_yield'], True)
                backend.hotkey.reset_mock(); backend.type_text.reset_mock()
                self.probe.get_cursor_pos.return_value = (0, 0)
                self.assertFalse(runner.execute_rule(rule)['ok'])
                self.probe.get_cursor_pos.return_value = (50, 50)
                runner._global_stop.set()
                self.assertFalse(runner.execute_rule(rule)['ok'])
                backend.hotkey.assert_not_called(); backend.type_text.assert_not_called()
            with self.assertRaises((TypeError, ValueError)):
                VisualStepRule(hwnd=7, ignore_human_yield='true')

    def test_mcp_schema_and_forwarding(self):
        engine = Mock()
        engine.execute.return_value = ActionReceipt('mock', True)
        specs = {s.name: s for s in build_jizai_tool_specs(engine)}
        act, visual = specs['jizai_act'], specs['jizai_visual_act']
        for schema in (act.input_schema['properties']['params']['properties'], visual.input_schema['properties']):
            self.assertEqual(schema['ignore_human_yield']['type'], 'boolean')
            self.assertIs(schema['ignore_human_yield']['default'], False)
        act.handler(dict(domain='desktop', operation='click', params={'ignore_human_yield': True}))
        self.assertIs(engine.execute.call_args.args[0].params['ignore_human_yield'], True)
        for mode in ('once', 'watch_start'):
            visual.handler(dict(mode=mode, hwnd=7, ignore_human_yield=True))
            self.assertIs(engine.execute.call_args.args[0].params['ignore_human_yield'], True)
        for tool, args in ((act, dict(domain='desktop', operation='click', params={'ignore_human_yield': 'true'})),
                           (visual, dict(hwnd=7, ignore_human_yield=1))):
            with self.assertRaises((TypeError, ValueError)):
                tool.handler(args)

    def test_focus_wait_driver_and_grounding_recheck(self):
        now = [0.]
        api = SimpleNamespace(IsWindow=lambda hwnd: True, IsIconic=lambda hwnd: False,
            SetForegroundWindow=Mock(), GetForegroundWindow=lambda: 7 if now[0] >= .1 else 8)
        geometry = WindowGeometry(7, 1, 'mock', '', 0, 0, 100, 100, is_foreground=True)
        windows = SimpleNamespace(get_window_geometry=Mock(return_value=geometry))
        backend = win32.Win32InputBackend(); backend.click = Mock(return_value={})
        stop = threading.Event()
        driver = Tier3VisualFallbackDriver(input_backend=backend, guard=self.human,
            live_guard=PreDispatchLiveGuard(probe=windows), probe=windows, runner=SimpleNamespace(_global_stop=stop))
        intent = ActionIntent('click', 'desktop', 'click', params={
            'hwnd': 7, 'await_user_focus_ms': 1000, 'ignore_human_yield': True})
        with patch.object(win32, '_load_win32_user32_gdi32', return_value=(api, None)), patch.object(
                win32.time, 'monotonic', side_effect=lambda: now[0]), patch.object(
                win32.time, 'sleep', side_effect=lambda secs: now.__setitem__(0, now[0] + secs)):
            for mutation in ('none', 'corner', 'stop', 'pid', 'drift'):
                now[0] = 0.; stop.clear(); backend.click.reset_mock()
                self.probe.get_cursor_pos.return_value = (50, 50)
                windows.get_window_geometry.return_value = geometry
                def locate(*args, **kwargs):
                    if mutation == 'corner': self.probe.get_cursor_pos.return_value = (0, 0)
                    if mutation == 'stop': stop.set()
                    if mutation in ('pid', 'drift'):
                        windows.get_window_geometry.return_value = WindowGeometry(
                            7, 2 if mutation == 'pid' else 1, 'mock', '', 20, 0, 100, 100, is_foreground=True)
                    return 1, 2
                driver._resolve_click_coords = Mock(side_effect=locate)
                receipt = driver.execute(intent)
                self.assertEqual(receipt.ok, mutation == 'none', (mutation, receipt.error))
                if mutation == 'none': backend.click.assert_called_once()
                else: backend.click.assert_not_called()
                self.assertEqual(now[0], .1)
                self.assertIs(receipt.post_diff['ignore_human_yield'], True)
            now[0] = .2; stop.clear(); windows.get_window_geometry.return_value = geometry
            self.probe.get_cursor_pos.return_value = (50, 50)
            driver._guard = None
            receipt = driver.execute(ActionIntent('focus', 'desktop', 'window_focus', params={
                'hwnd': 7, 'guard': self.human, 'ignore_human_yield': True}))
            self.assertTrue(receipt.ok, receipt.error)
        self.probe.get_idle_seconds.assert_not_called()

    def test_nested_rule_and_workflow_drift_mid_combo_corner(self):
        with TemporaryDirectory() as tmp:
            geometry = WindowGeometry(7, 1, 'mock', '', 0, 0, 100, 100)
            windows = SimpleNamespace(get_window_geometry=Mock(return_value=geometry))
            backend = SimpleNamespace(hotkey=Mock(return_value={}), type_text=Mock(return_value={}))
            capture = SimpleNamespace(capture_window=Mock(return_value=RgbaFrame(1, 1, b'\0\0\0\xff')))
            with VisualAnchorRunner(AnchorCatalog(tmp), capture, backend, human_guard=self.human,
                                    live_guard=PreDispatchLiveGuard(probe=windows)) as runner:
                driver = Tier3VisualFallbackDriver(input_backend=backend, guard=self.human, runner=runner)
                intent = ActionIntent('rule', 'desktop', 'visual_rule', params={
                    'hwnd': 7, 'rule': dict(hotkey='ctrl+s', type_text='x', ignore_human_yield=True)})
                self.assertTrue(driver.execute(intent).ok)
                backend.type_text.reset_mock(); backend.hotkey.reset_mock()
                capture.capture_window.side_effect = lambda hwnd: (
                    setattr(windows.get_window_geometry, 'return_value', WindowGeometry(7, 1, 'mock', '', 20, 0, 100, 100))
                    or RgbaFrame(1, 1, b'\0\0\0\xff'))
                receipt = driver.execute(intent)
                self.assertFalse(receipt.ok); backend.hotkey.assert_not_called()
                self.assertIs(receipt.post_diff['ignore_human_yield'], True)
                windows.get_window_geometry.return_value = geometry
                capture.capture_window.side_effect = None
                backend.hotkey.side_effect = lambda *args: (setattr(self.probe.get_cursor_pos, 'return_value', (0, 0)) or {})
                self.assertFalse(driver.execute(intent).ok)
                backend.type_text.assert_not_called()
                receipt = driver.execute(intent)
                self.assertFalse(receipt.ok)
                self.assertIs(receipt.post_diff['ignore_human_yield'], True)


class Wave61HttpTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory(); self.addCleanup(tmp.cleanup)
        env = patch.dict('os.environ', {'JIZAIHOU_DISABLE_PLUGINS': '0', 'JIZAIHOU_DISABLED_PLUGINS': ''})
        env.start(); self.addCleanup(env.stop)
        self.engine = JizaiEngine(home=tmp.name, load_plugins=False, drivers=[])
        self.addCleanup(self.engine.close)
        self.ui = JizaiWebWorkbench(self.engine, token='admin', read_only_token='reader').start()
        self.addCleanup(self.ui.stop)

    def request(self, path, method='GET', body=None, role='reader', headers=None):
        conn = http.client.HTTPConnection(self.ui.host, self.ui.port, timeout=3)
        try:
            conn.request(method, path, json.dumps(body) if body is not None else None,
                         {'Authorization': 'Bearer ' + role, 'Content-Type': 'application/json', **(headers or {})})
            with conn.getresponse() as response:
                return response.status, json.loads(response.read())
        finally:
            conn.close()

    def test_provider_refresh_auth_and_status(self):
        with patch.object(self.engine, 'refresh_providers', wraps=self.engine.refresh_providers) as refresh:
            self.assertEqual(self.request('/api/providers/refresh', 'POST', {})[0], 403)
            refresh.assert_not_called()
            code, result = self.request('/api/providers/refresh', 'POST', {}, 'admin')
            self.assertEqual(code, 200, result)
            refresh.assert_called_once_with()
            self.assertEqual(result['status']['drivers'], self.engine.status()['drivers'])

    def test_cdp_diagnostics_and_discovery_remain_redacted(self):
        found = [dict(id='page', type='page', title='mock', url='about:blank', discovery='browser_ws',
                      webSocketDebuggerUrl='ws://127.0.0.1:9222/devtools/page/mock'),
                 dict(reason_code='cdp_browser_ws_refused', host_hint='Enable debugging', token='private')]
        with patch('jizaihou.bridges.web_ui_observe.sys.platform', 'win32'), patch.object(
                self.engine, 'discover_cdp_targets', return_value=found):
            code, result = self.request('/api/observe/cdp')
        self.assertEqual(code, 200)
        self.assertEqual(result['targets'][0]['discovery'], 'browser_ws')
        self.assertEqual(result['diagnostics'][0]['reason_code'], 'cdp_browser_ws_refused')
        self.assertEqual(result['diagnostics'][0]['host_hint'], 'Enable debugging')
        self.assertNotIn('private', json.dumps(result))

    def test_refresh_attached_daemon_and_bare_mode(self):
        self.ui.stop()
        for disabled in ('0', '1'):
            with patch.dict('os.environ', {'JIZAIHOU_DISABLE_PLUGINS': disabled}):
                daemon = JizaiEngineDaemon(self.engine, token='owner').start()
                try:
                    with DaemonEngineClient(daemon.url, token='owner') as client:
                        self.ui = JizaiWebWorkbench(client, token='admin', read_only_token='reader').start()
                        try:
                            self.assertEqual(self.request('/api/providers/refresh', 'POST', {})[0], 403)
                            self.assertEqual(self.request('/api/providers/refresh', 'POST', {}, 'admin')[0], 200)
                        finally:
                            self.ui.stop()
                finally:
                    daemon.stop()

    def test_automation_and_vision_forward_strict_options(self):
        self.engine.register_target(target_id='window', hwnd=7)
        for vision in (False, True):
            root = '/api/vision/' if vision else '/api/automation/'
            arm_body = dict(hwnd=7) if vision else dict(scope_key='act:window')
            def act(options):
                arm = self.request(root + 'arm', 'POST', arm_body, 'admin')[1]['arm_token']
                body = dict(hwnd=7, confirm=True, **options) if vision else dict(
                    domain='desktop', operation='click', target='window', params=options,
                    reason='test', confirm='desktop:click:window')
                return self.request(root + 'act', 'POST', body, 'admin', {'X-Jizai-Arm': arm})
            with patch.object(self.engine, 'execute', return_value=ActionReceipt('mock', True)) as execute:
                self.assertEqual(act(dict(ignore_human_yield=True))[0], 200)
                self.assertIs(execute.call_args.args[0].params['ignore_human_yield'], True)
                execute.reset_mock()
                for value in (1, 'true', None):
                    self.assertEqual(act(dict(ignore_human_yield=value))[0], 400)
                execute.assert_not_called()
                if not vision:
                    self.assertEqual(act(dict(ignore_human_yield=True, await_user_focus_ms=1000))[0], 200)
                    self.assertEqual(execute.call_args.args[0].params['await_user_focus_ms'], 1000)
                    for value in (True, -1, 30001, '1000'):
                        self.assertEqual(act(dict(await_user_focus_ms=value))[0], 400)


class Wave61DomTests(unittest.TestCase):
    def test_forms_diagnostics_and_driver_refresh(self):
        assets = Path(__file__).parents[1] / 'jizaihou/bridges/ui_assets'
        script = r'''
import assert from 'node:assert/strict';
import {pathToFileURL} from 'node:url';
class E {
  constructor(tag) { this.tagName=tag; this.children=[]; this._text=''; this.value=''; this.checked=false; this.dataset={}; this.classList={add(){},remove(){}}; }
  set textContent(v) { this._text=String(v); this.children=[]; }
  get textContent() { return this._text+this.children.map(n=>n.textContent).join(''); }
  append(...nodes) { this.children.push(...nodes); }
  prepend(...nodes) { this.children.unshift(...nodes); }
  replaceChildren(...nodes) { this.children=[]; this._text=''; this.append(...nodes); }
  setAttribute(k,v) { assert.notEqual(k,'style'); this[k]=v; }
  get selectedOptions() { return this.children.filter(n=>n.selected); }
  querySelector(q) { return all(this).find(n=>q[0]==='.'?n.className===q.slice(1):q[0]==='['?q.slice(6,-1) in n.dataset:n.tagName===q); }
  getContext() { return {clearRect(){}}; }
}
const all=el=>[el,...el.children.flatMap(all)], panels=new Map(), timers=new Set(), calls=[];
globalThis.document={hidden:false,head:new E('head'),createElement:tag=>new E(tag),getElementById:()=>true};
globalThis.Option=class extends E { constructor(text,value) { super('option'); this.textContent=text; this.value=value; } };
globalThis.setInterval=fn=>{timers.add(fn);return fn;}; globalThis.clearInterval=fn=>timers.delete(fn);
const flush=async()=>{for(let i=0;i<8;i++) await new Promise(r=>setImmediate(r));};
const input=(el,label)=>all(el).find(n=>n.tagName==='label'&&n._text===label).children[0];
const click=async(el,title)=>{const b=all(el).find(n=>n.tagName==='button'&&n._text===title); assert(b,title); await b.onclick(); await flush();};
const state={status:{drivers:[{name:'jrp',tier:'tier0'},{name:'visual',tier:'tier3'}]},slots:[]};
let failFocus=false;
const ctx={manifest:{auth_role:'admin',read_only:false,plugins:[]},registerPanel:(id,p)=>panels.set(id,p),registerPopout(){},registerTopbarWidget(){},
  target:{get:()=> 'window',onChange:()=>()=>{}}, theme:{get:()=>({}),list:()=>[],onChange:()=>()=>{}},subscribeSSE:()=>()=>{},
  kit:{table:(headers,rows)=>{const e=new E('table'); e.textContent=JSON.stringify(rows); return e;},
    tree:(title,data)=>new E('pre'),confirm:(title,fn)=>{const b=new E('button');b.textContent=title;b.onclick=fn;return b;}},
  api:async(path,options={})=>{
    const body=options.body?JSON.parse(options.body):null; calls.push({path,body});
    if(path.endsWith('/arm')) return {arm_token:'arm',expires_in:60};
    if(path==='/api/automation/act') {
      const receipt={post_diff:{needs_user_focus:true,hwnd:7,waited_ms:123,phase:'focus'}};
      if(failFocus) { const err=new Error('policy_denied');err.receipt=receipt;throw err; }
      return {receipt};
    }
    if(path.startsWith('/api/observe/cdp')) return {targets:[{id:'x',discovery:'browser_ws'}],diagnostics:[{reason_code:'cdp_browser_ws_refused',host_hint:'Enable debugging'}]};
    return {...state,skills:[],targets:[],anchors:[],jobs:[],windows:[],ok:true};
  }};
const root=process.argv[2];
for(const name of ['automation','vision','observe','overview']) {
  const {activate}=await import(pathToFileURL(root+'/plugins/'+name+'.js').href); activate(ctx);
}
const label='免微动干扰（可能抢鼠标；甩屏幕四角仍可急停）';
const host=new E('main'), dispose=panels.get('automation').mount(ctx,host); await flush();
const ignore=input(host,label), wait=input(host,'等待点击目标窗口（毫秒 0–30000）');
assert.equal(ignore.type,'checkbox'); assert.equal(ignore.checked,false);
assert.equal(wait.value,'0'); assert.equal(wait.min,'0'); assert.equal(wait.max,'30000');
ignore.checked=true;wait.value='1000';
for(const failure of [false,true]) {
  failFocus=failure;
  await click(host,'填入当前确认内容'); await click(host,'选择当前目标布防作用域');
  await click(host,'布防 60 秒（单次）'); await click(host,'确认执行一次动作试探');
  const call=calls.filter(c=>c.path==='/api/automation/act').at(-1);
  assert.equal(call.body.params.ignore_human_yield,true);assert.equal(call.body.params.await_user_focus_ms,1000);
  assert(all(host).some(n=>n.role==='alert'&&n.textContent.includes('HWND 7')&&n.textContent.includes('123 ms')&&n.textContent.includes('focus')));
}
dispose();
const vision=new E('main'), cleanVision=panels.get('vision').mount(ctx,vision);await flush();
assert.equal(input(vision,label).checked,false);input(vision,label).checked=true;
input(vision,'目标窗口').value='7';
for(const title of ['单次执行连招','启动循环盯防']) {
  await click(vision,'为所选窗口布防 60 秒');input(vision,'确认向所选窗口执行真实鼠标/键盘动作').checked=true;
  await click(vision,title);
  assert(calls.filter(c=>c.path==='/api/vision/act'||c.path==='/api/vision/watch/start').at(-1).body.ignore_human_yield);
}
cleanVision();
const observe=new E('main'), cleanObserve=panels.get('observe').mount(ctx,observe);await flush();
await click(observe,'发现 CDP 目标');
assert(all(observe).some(n=>n.role==='status'&&n.textContent.includes('cdp_browser_ws_refused')&&n.textContent.includes('Enable debugging')));
assert(all(observe).some(n=>n.tagName==='td'&&n.textContent.includes('browser_ws')));cleanObserve();
for(const role of ['admin','read_only']) {
  ctx.manifest.auth_role=role;ctx.manifest.read_only=role==='read_only';
  const overview=new E('main'), cleanOverview=await panels.get('overview').mount(ctx,overview);
  assert(overview.textContent.includes('Tier 0'));assert(overview.textContent.includes('Tier 3'));assert(overview.textContent.includes('未注册'));
  if(role==='admin') { await click(overview,'刷新 Provider');assert.equal(calls.at(-1).path,'/api/providers/refresh'); }
  else assert(!all(overview).some(n=>n.tagName==='button'&&n.textContent==='刷新 Provider'));
  cleanOverview();
}
assert.equal(timers.size,0);
'''
        result = subprocess.run([shutil.which('node'), '--input-type=module', '-', str(assets)],
                                input=script, text=True, encoding='utf-8', capture_output=True, timeout=45)
        self.assertEqual(result.returncode, 0, result.stderr)
        shell = (assets / 'shell.js').read_text(encoding='utf-8')
        self.assertIn('err.receipt = payload.receipt', shell)
