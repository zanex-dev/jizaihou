"""Wave 6 discovery and focus contracts; all host APIs are injected."""
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
import urllib.error

from jizaihou.backends import win32_actuation as win32
from jizaihou.channels.tier3_visual import Tier3VisualFallbackDriver
from jizaihou.channels.tier1_cdp import Tier1CdpDriver
from jizaihou.core.contracts import ActionIntent, ActionReceipt, ChannelTier, WindowGeometry
from jizaihou.engine import JizaiEngine
from jizaihou.protocol.cdp_bridge import CdpPortScanner
from jizaihou.router import ChannelWaterfallRouter
from jizaihou.security.live_guard import HumanYieldGuard
from test_cdp_bridge import _MockCdpServer, _ws_server_recv_frame, _ws_server_send_text


class Wave6DiscoveryTests(unittest.TestCase):
    def test_browser_ws_fallback_mount_and_http_preference(self):
        server = _MockCdpServer(inject_events_per_call=0)
        def serve(conn):
            while frame := _ws_server_recv_frame(conn):
                if frame[0] == 8: break
                req = json.loads(frame[1])
                result = ({'targetInfos': [{'targetId': 'mock-1', 'type': 'page', 'title': 'mock', 'url': 'about:blank'}]}
                          if req['method'] == 'Target.getTargets' else server._eval_mock_js(req['params']['expression']))
                _ws_server_send_text(conn, {'id': req['id'], 'result': result})
        server._serve_ws = serve
        server.start()
        self.addCleanup(server.stop)
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / 'DevToolsActivePort'
            path.write_text(f'{server.port}\n/devtools/browser/mock\n', encoding='utf-8')
            scanner = CdpPortScanner(ports=(server.port,))
            self.assertNotIn('discovery', scanner.scan(devtools_active_port=path)[0])
            error = urllib.error.HTTPError('http://localhost', 404, 'closed', {}, None)
            self.addCleanup(error.close)
            with patch('urllib.request.urlopen', side_effect=error):
                targets = scanner.scan(devtools_active_port=path)
            self.assertEqual(targets[0]['discovery'], 'browser_ws')
            self.assertTrue(targets[0]['webSocketDebuggerUrl'].endswith('/devtools/page/mock-1'))
            with JizaiEngine(home=Path(tmp) / 'engine', load_plugins=False) as engine:
                slot = engine.mount_cdp_slot('browser', targets[0]['webSocketDebuggerUrl'])
                self.assertIn('value', slot.inspect('player.hp'))

    def test_active_port_boundaries_and_refusal(self):
        with TemporaryDirectory() as tmp, patch('urllib.request.urlopen', side_effect=OSError('closed')):
            path = Path(tmp) / 'DevToolsActivePort'
            scanner = CdpPortScanner(ports=(1,), timeout=.01)
            for content in ('2\n/devtools/browser/x', '1\nws://remote/devtools/browser/x', '1\n/devtools/browser/x?bad', 'x' * 4097):
                path.write_text(content, encoding='utf-8')
                with self.subTest(content=content[:40]):
                    result = scanner.scan(devtools_active_port=path)
                    self.assertEqual(result[0]['reason_code'], 'cdp_active_port_invalid')
            path.write_text('1\n/devtools/browser/mock', encoding='utf-8')
            result = scanner.scan(devtools_active_port=path)
            self.assertEqual(result[0]['reason_code'], 'cdp_browser_ws_refused')
            self.assertTrue(result[0]['host_hint'])
            with self.assertRaises(ValueError): scanner.scan(devtools_active_port='https://remote/DevToolsActivePort')

    def test_environment_candidate_and_explicit_precedence(self):
        with TemporaryDirectory() as tmp, patch.dict('os.environ', {'LOCALAPPDATA': tmp}), patch('urllib.request.urlopen', side_effect=OSError('closed')):
            path = Path(tmp) / 'Google/Chrome/User Data/DevToolsActivePort'
            path.parent.mkdir(parents=True)
            path.write_text('1\n/devtools/browser/mock', encoding='utf-8')
            scanner = CdpPortScanner(ports=(1,), timeout=.01)
            self.assertEqual(scanner.scan()[0]['reason_code'], 'cdp_browser_ws_refused')
            missing = scanner.scan(devtools_active_port=Path(tmp) / 'missing')
            self.assertEqual(missing[0]['reason_code'], 'cdp_active_port_invalid')

    def test_browser_response_cannot_forge_target_ids(self):
        with TemporaryDirectory() as tmp, patch('urllib.request.urlopen', side_effect=OSError('closed')):
            path = Path(tmp) / 'DevToolsActivePort'
            path.write_text('1\n/devtools/browser/mock', encoding='utf-8')
            with patch('jizaihou.protocol.cdp_bridge.PersistentCdpSession') as session:
                session.return_value.__enter__.return_value.call.return_value = {'targetInfos': [{'targetId': True}, {'targetId': '../browser/other'}]}
                self.assertEqual(CdpPortScanner(ports=(1,)).scan(devtools_active_port=path), [])


class Wave6FocusTests(unittest.TestCase):
    def setUp(self):
        self.now = 0.
        self.api = SimpleNamespace(IsWindow=Mock(return_value=True), IsIconic=Mock(return_value=False), ShowWindow=Mock(),
                                   SetForegroundWindow=Mock(), GetForegroundWindow=Mock(side_effect=lambda: 7 if self.now >= .1 else 8))
        self.probe = SimpleNamespace(get_idle_seconds=lambda: .8 if self.now >= .2 else 0.,
                                     get_cursor_pos=lambda: (100, 100), get_screen_size=lambda: (1920, 1080))
        self.guard = HumanYieldGuard(input_probe=self.probe)
        self.live = SimpleNamespace(verify_before_dispatch=Mock(return_value=(True, 'safe', None)))
        self.windows = SimpleNamespace(get_window_geometry=lambda hwnd: SimpleNamespace(hwnd=hwnd))
        self.driver = Tier3VisualFallbackDriver(input_backend=win32.Win32InputBackend(), guard=self.guard, live_guard=self.live, probe=self.windows)
        for target, value in (('_load_win32_user32_gdi32', (self.api, None)), ('time.monotonic', lambda: self.now),
                              ('time.sleep', lambda seconds: setattr(self, 'now', self.now + seconds))):
            p = patch('jizaihou.backends.win32_actuation.' + target, **({'return_value': value} if isinstance(value, tuple) else {'side_effect': value}))
            p.start()
            self.addCleanup(p.stop)

    def execute(self, budget=1000, **params):
        return self.driver.execute(ActionIntent('focus', 'desktop', 'window_focus', params={'hwnd': 7, 'await_user_focus_ms': budget, **params}))

    def test_two_phase_focus_and_full_guard_after_idle(self):
        result = self.execute()
        self.assertTrue(result.ok)
        self.assertEqual(result.post_diff['phase'], 'ready')
        self.assertGreaterEqual(result.post_diff['waited_ms'], 200)
        self.assertGreaterEqual(self.now, .2)
        self.live.verify_before_dispatch.assert_called_once()
        self.api.SetForegroundWindow.assert_called_once()
        self.driver._guard = SimpleNamespace(is_corner_failsafe=lambda: False, get_idle_seconds=lambda: .8,
                                             check_safe_to_act=lambda: (False, 'final guard refused'))
        receipt = self.execute()
        self.assertFalse(receipt.ok)
        self.assertIn('final guard refused', receipt.error)

    def test_single_inputs_wait_passively_for_user_focus_and_800ms_idle(self):
        self.probe.get_idle_seconds = lambda: .799 if self.now < .2 else .8
        for operation, params in (('click', {'x': 1, 'y': 2}), ('type_text', {'text': 'x'}),
                                  ('key_press', {'key': 'A'}), ('hotkey', {'chord': 'ctrl+A'})):
            with self.subTest(operation=operation):
                self.now = 0.
                dispatch = Mock(return_value={})
                setattr(self.driver._input_backend, operation, dispatch)
                result = self.driver.execute(ActionIntent(operation, 'desktop', operation, params={
                    'hwnd': 7, 'await_user_focus_ms': 1000, **params}))
                self.assertTrue(result.ok, result.error)
                self.assertEqual(result.post_diff['phase'], 'ready')
                self.assertEqual(self.now, .2)
                dispatch.assert_called_once()
                self.api.SetForegroundWindow.assert_not_called()
                self.api.ShowWindow.assert_not_called()

    def test_only_explicit_focus_can_restore_and_request_foreground(self):
        self.api.IsIconic.return_value = True
        self.api.ShowWindow.side_effect = lambda hwnd, command: setattr(self.api.IsIconic, 'return_value', False)
        self.api.GetForegroundWindow.side_effect = lambda: 8 if self.api.IsIconic.return_value else 7
        self.driver._input_backend.type_text = Mock(return_value={})
        result = self.driver.execute(ActionIntent('text', 'desktop', 'type_text', params={
            'hwnd': 7, 'text': 'x', 'await_user_focus_ms': 150, 'ignore_human_yield': True}))
        self.assertFalse(result.ok)
        self.assertEqual((result.post_diff['phase'], result.post_diff['reason_code']), ('focus', 'foreground_lock'))
        self.assertTrue(result.post_diff['needs_user_focus'])
        self.assertEqual(result.post_diff['waited_ms'], 150)
        self.driver._input_backend.type_text.assert_not_called()
        self.api.ShowWindow.assert_not_called()
        self.api.SetForegroundWindow.assert_not_called()
        self.assertTrue(self.execute().ok)
        self.api.ShowWindow.assert_called_once()
        self.api.SetForegroundWindow.assert_called_once()

    def test_zero_budget_preserves_350ms_idle_threshold_without_waiting(self):
        self.driver._input_backend.type_text = Mock(return_value={})
        intent = ActionIntent('text', 'desktop', 'type_text', params={'hwnd': 7, 'text': 'x'})
        self.probe.get_idle_seconds = lambda: .349
        self.assertFalse(self.driver.execute(intent).ok)
        self.probe.get_idle_seconds = lambda: .35
        self.assertTrue(self.driver.execute(intent).ok)
        self.assertEqual(self.now, 0.)
        self.driver._input_backend.type_text.assert_called_once_with(7, 'x')
        self.api.SetForegroundWindow.assert_not_called()

    def test_timeout_cancel_corner_and_invalid_budget(self):
        default = self.driver._input_backend.focus_window(7)
        self.assertTrue(default['needs_user_focus'])
        self.assertEqual(self.now, 0)
        self.api.GetForegroundWindow.side_effect = lambda: 8
        timeout = self.execute(150)
        self.assertEqual((timeout.post_diff['reason_code'], timeout.post_diff['phase']), ('foreground_lock', 'focus'))
        self.assertLessEqual(timeout.post_diff['waited_ms'], 150)
        stop = threading.Event(); stop.set()
        self.driver._runner = SimpleNamespace(_global_stop=stop)
        self.assertFalse(self.execute().ok)
        stop.clear(); self.probe.get_cursor_pos = lambda: (0, 0)
        self.assertFalse(self.execute().ok)
        for value in (-1, 30001, True, '100'):
            with self.assertRaises(ValueError): self.execute(value)

    def test_idle_timeout_and_foreground_departure(self):
        self.api.GetForegroundWindow.side_effect = lambda: 7
        result = self.execute(100)
        self.assertEqual((result.post_diff['reason_code'], result.post_diff['phase']), ('human_input_active', 'idle'))
        self.api.GetForegroundWindow.side_effect = lambda: 7 if self.now < .15 else 8
        self.assertFalse(self.execute(1000).ok)

    def test_corner_and_cancel_during_wait_and_live_rejection_before_input(self):
        self.api.GetForegroundWindow.side_effect = lambda: 8
        self.probe.get_cursor_pos = lambda: (0, 0) if self.now >= .1 else (100, 100)
        self.assertEqual(self.execute().post_diff['reason_code'], 'human_yield')
        self.now = 0.; self.probe.get_cursor_pos = lambda: (100, 100)
        stop = threading.Event(); self.driver._runner = SimpleNamespace(_global_stop=stop)
        self.api.GetForegroundWindow.side_effect = lambda: (stop.set() or 7) if self.now >= .1 else 7
        self.assertEqual(self.execute().post_diff['reason_code'], 'human_yield')
        stop.clear(); self.now = .2; self.api.GetForegroundWindow.side_effect = lambda: 7
        self.live.verify_before_dispatch.return_value = (False, 'PID changed', None)
        self.driver._input_backend.type_text = Mock(return_value={})
        result = self.driver.execute(ActionIntent('text', 'desktop', 'type_text', params={'hwnd': 7, 'text': 'x', 'await_user_focus_ms': 1000}))
        self.assertFalse(result.ok)
        self.assertIn('PID changed', result.error)
        self.driver._input_backend.type_text.assert_not_called()

    def test_engine_wires_focus_wait_and_dispatches_only_after_idle(self):
        backend = SimpleNamespace(focus_window=Mock(wraps=self.driver._input_backend.focus_window), type_text=Mock(return_value={}))
        windows = SimpleNamespace(get_window_geometry=lambda hwnd: WindowGeometry(hwnd, 1, 'mock', '', 0, 0, 100, 80, is_foreground=self.now >= .1))
        with TemporaryDirectory() as tmp, JizaiEngine(home=tmp, load_plugins=False, probe=windows, input_probe=self.probe,
                                                     input_backend=backend, capture_backend=Mock()) as engine:
            result = engine.execute(ActionIntent('text', 'desktop', 'type_text', params={'hwnd': 7, 'text': 'x', 'await_user_focus_ms': 1000}))
            self.assertTrue(result.ok, result.error)
            self.assertGreaterEqual(self.now, .2)
            backend.type_text.assert_called_once_with(7, 'x')
            backend.focus_window.assert_not_called()
            self.api.GetForegroundWindow.assert_not_called()

    def test_cancel_at_ready_and_idle_probe_budget_overrun_never_dispatch(self):
        self.api.GetForegroundWindow.side_effect = lambda: 7
        stop = threading.Event(); self.driver._runner = SimpleNamespace(_global_stop=stop)
        self.probe.get_idle_seconds = lambda: (stop.set() or .8)
        self.assertFalse(self.execute().ok)
        stop.clear()
        self.probe.get_idle_seconds = lambda: (setattr(self, 'now', self.now + .2) or .8)
        receipt = self.execute(100)
        self.assertFalse(receipt.ok)
        self.assertEqual(receipt.post_diff['reason_code'], 'human_input_active')
        self.probe.get_idle_seconds = lambda: .8
        self.live.verify_before_dispatch.side_effect = lambda *args, **kwargs: (setattr(self, 'now', self.now + .2) or (True, 'safe', None))
        self.assertEqual(self.execute(100).post_diff['phase'], 'guards')

    def test_click_grounding_precedes_final_guards_and_runs_once(self):
        stop = threading.Event(); self.driver._runner = SimpleNamespace(_global_stop=stop)
        backend = self.driver._input_backend; backend.click = Mock(return_value={})
        intent = ActionIntent('click', 'desktop', 'click', params={'hwnd': 7, 'await_user_focus_ms': 100})
        for mutation in ('timeout', 'cancel', 'window', 'corner', 'none'):
            with self.subTest(mutation=mutation):
                self.now = .2; stop.clear(); backend.click.reset_mock()
                self.live.verify_before_dispatch.return_value = (True, 'safe', None)
                self.probe.get_cursor_pos = lambda: (100, 100)
                def locate(*args, **kwargs):
                    if mutation == 'timeout': self.now += .2
                    if mutation == 'cancel': stop.set()
                    if mutation == 'window': self.live.verify_before_dispatch.return_value = (False, 'PID changed', None)
                    if mutation == 'corner': self.probe.get_cursor_pos = lambda: (0, 0)
                    return (1, 2)
                self.driver._resolve_click_coords = Mock(side_effect=locate)
                result = self.driver.execute(intent)
                self.assertEqual(result.ok, mutation == 'none')
                self.driver._resolve_click_coords.assert_called_once()
                if mutation == 'none': backend.click.assert_called_once_with(7, 1, 2, button='left')
                else: backend.click.assert_not_called()
        backend.click.reset_mock()
        self.driver._resolve_click_coords.side_effect = win32.Win32TargetStateError('closed', reason_code='invalid_window', window_state='closed')
        self.assertEqual(self.driver.execute(intent).post_diff['reason_code'], 'invalid_window')
        backend.click.assert_not_called()


class Wave6RouterTests(unittest.TestCase):
    def test_cdp_precedes_visual_regardless_of_registration_order(self):
        visual = SimpleNamespace(name='visual', tier=ChannelTier.TIER_3_VISUAL_GUI, supports=lambda intent: True,
                                 execute=Mock(return_value=ActionReceipt('cdp', True, channel_used=ChannelTier.TIER_3_VISUAL_GUI)))
        client = Mock(); client.get_compact_ax_tree.return_value = []
        cdp = Tier1CdpDriver(client=client)
        result = ChannelWaterfallRouter([visual, cdp]).route(ActionIntent('cdp', 'cdp', 'get_compact_ax_tree',
            target='ws://127.0.0.1:9222/devtools/page/mock', params={'ws_url': 'ws://127.0.0.1:9222/devtools/page/mock', 'process_name': 'chrome.exe'}))
        self.assertEqual(result.channel_used, ChannelTier.TIER_1_PROTOCOL)
        visual.execute.assert_not_called()
        self.assertTrue(ChannelWaterfallRouter([visual, cdp]).route(ActionIntent('desktop', 'desktop', 'click', params={'hwnd': 7})).ok)
        visual.execute.assert_called_once()
