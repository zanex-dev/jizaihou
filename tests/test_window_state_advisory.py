"""Window-state advisories use injected Win32 APIs only."""

import ctypes
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from jizaihou.backends import win32_actuation as win32
from jizaihou.backends.win32_uia import Win32NativeUiaBackend, Win32ComUiaBackend, Win32HybridUiaBackend
from jizaihou.bridges.mcp_stdio import build_jizai_tool_specs
from jizaihou.channels.base import UnsupportedChannelError
from jizaihou.channels.tier2_uia import Tier2SemanticUiaDriver, Win32MessageUiaBackend
from jizaihou.channels.tier3_visual import Tier3VisualFallbackDriver
from jizaihou.core.contracts import ActionIntent, ApprovalTier, ChannelTier, OriginTrust
from jizaihou.engine import JizaiEngine
from jizaihou.router import ChannelWaterfallRouter
from jizaihou.security.taint_gate import TaintPolicyGate


def intent(operation, **params):
    return ActionIntent('window-state', 'desktop', operation, params={'hwnd': 7, **params})


class WindowStateAdvisoryTests(unittest.TestCase):
    def setUp(self):
        def rect(hwnd, ptr):
            ptr._obj.left, ptr._obj.top, ptr._obj.right, ptr._obj.bottom = 0, 0, 100, 80
            return 1
        self.api = SimpleNamespace(
            IsWindow=Mock(return_value=True), IsIconic=Mock(return_value=False),
            GetForegroundWindow=Mock(return_value=77), GetWindowRect=Mock(side_effect=rect),
            IsChild=Mock(return_value=False), WindowFromPoint=Mock(return_value=77),
            ScreenToClient=Mock(return_value=True), PostMessageW=Mock(return_value=True),
            SendInput=Mock(), ShowWindow=Mock(), SetForegroundWindow=Mock(return_value=True))
        loader = patch.object(win32, '_load_win32_user32_gdi32', return_value=(self.api, SimpleNamespace()))
        loader.start()
        self.addCleanup(loader.stop)
        self.backend = win32.Win32InputBackend()
        self.driver = Tier3VisualFallbackDriver(input_backend=self.backend, capture_backend=win32.Win32CaptureBackend())

    def assert_blocked(self, receipt, reason, *, started=False):
        self.assertFalse(receipt.ok)
        self.assertFalse(receipt.pre_guard_passed)
        self.assertEqual(receipt.post_diff['reason_code'], reason)
        self.assertEqual(receipt.post_diff['execution_state'], 'failed' if started else 'not_started')
        self.assertIs(receipt.post_diff['retryable'], not started)
        self.assertFalse(receipt.post_diff['fallback_allowed'])
        self.assertTrue(receipt.post_diff['host_hint'])

    def test_minimized_observe_stops_before_collection_and_visual_fallback(self):
        self.api.IsIconic.return_value = True
        collector = Mock(side_effect=AssertionError('must not collect a minimized tree'))
        native = Win32NativeUiaBackend(user32=self.api, custom_collector=collector)
        com = Win32ComUiaBackend(user32=self.api)
        self.addCleanup(com.close)
        backends = (native, com, Win32HybridUiaBackend(com_backend=com, native_backend=native),
                    Win32MessageUiaBackend(user32=self.api, custom_collector=collector))
        capture = Mock()
        for backend in backends:
            router = ChannelWaterfallRouter([Tier2SemanticUiaDriver(backend), Tier3VisualFallbackDriver(capture_backend=capture)])
            specs = build_jizai_tool_specs(SimpleNamespace(execute=router.route))
            self.assertEqual(len(specs), 26)
            result = next(s for s in specs if s.name == 'jizai_observe').handler({'hwnd': 7})
            self.assertEqual(result['post_diff']['reason_code'], 'window_minimized')
            self.assertEqual(result['channel_used'], ChannelTier.TIER_2_SEMANTIC_AX.value)
            self.assertFalse(result['post_diff']['fallback_allowed'])
            self.assert_blocked(router.route(intent('snapshot', expect={'kind': 'output_equals', 'retries': 1,
                                                                      'fallback_on_fail': True})), 'window_minimized')
        collector.assert_not_called()
        capture.capture_window.assert_not_called()

    def test_capture_and_input_minimized_do_not_restore_or_send(self):
        self.api.IsIconic.return_value = True
        with self.assertRaisesRegex(RuntimeError, 'minimized') as caught:
            win32.Win32CaptureBackend().capture_window(7)
        self.assertIsInstance(caught.exception, win32.Win32TargetStateError)
        for name in ('reason_code', 'window_state', 'host_hint'):
            with self.assertRaises(AttributeError):
                setattr(caught.exception, name, 'changed')
        for op, params in (('capture', {}), ('key_press', {'key': 'A'}),
                           ('click', {'x': 1, 'y': 2, 'background_message': True})):
            self.assert_blocked(self.driver.execute(intent(op, **params)), 'window_minimized')
        self.api.GetWindowRect.assert_not_called()
        self.api.ShowWindow.assert_not_called()
        self.api.SetForegroundWindow.assert_not_called()
        self.api.PostMessageW.assert_not_called()

    def test_foreground_and_occlusion_failures_are_receipts(self):
        for foreground, reason in ((0, 'window_not_foreground'), (77, 'window_not_foreground'), (7, 'window_occluded')):
            self.api.GetForegroundWindow.return_value = foreground
            op, params = ('click', {'x': 1, 'y': 2}) if foreground == 7 else ('key_press', {'key': 'A'})
            with self.assertRaises(RuntimeError) as caught:
                getattr(self.backend, op)(7, **params)
            self.assertIsInstance(caught.exception, win32.Win32TargetStateError)
            self.assertEqual(caught.exception.reason_code, reason)
            self.assert_blocked(self.driver.execute(intent(op, **params)), reason)
        self.api.SendInput.assert_not_called()

    def test_background_override_all_inputs_and_legacy_signature(self):
        specs = build_jizai_tool_specs(SimpleNamespace(execute=ChannelWaterfallRouter([self.driver]).route))
        act = next(s for s in specs if s.name == 'jizai_act').handler
        for op, params in (('click', {'x': 1, 'y': 2}), ('hotkey', {'chord': 'ctrl+A'}),
                           ('key_press', {'key': 'A'}), ('type_text', {'text': 'abc'})):
            self.api.GetForegroundWindow.reset_mock()
            receipt = act({'domain': 'desktop', 'operation': op, 'params': {'hwnd': 7, 'background_message': True, **params}})
            self.assertTrue(receipt['ok'])
            self.assertEqual(receipt['output']['result']['mode'], 'post_message')
            self.api.GetForegroundWindow.assert_not_called()
            self.assert_blocked(self.driver.execute(intent(op, background_message=False, **params)), 'window_not_foreground')
        self.api.PostMessageW.assert_called()
        self.api.SendInput.assert_not_called()
        with self.assertRaises(win32.Win32TargetStateError):
            win32.Win32InputBackend(background_message=True).key_press(7, 'A', background_message=False)
        legacy = Tier3VisualFallbackDriver(input_backend=SimpleNamespace(key_press=lambda hwnd, key: {}))
        self.assertTrue(legacy.execute(intent('key_press', key='A')).ok)
        with self.assertRaises(UnsupportedChannelError):
            legacy.execute(intent('key_press', key='A', background_message=True))
        self.api.IsWindow.return_value = False
        with self.assertRaises(ValueError):
            self.backend.type_text(7, '', background_message=True)

    def test_explicit_window_operations_guards_and_foreground_lock(self):
        self.api.IsIconic.return_value = True
        self.api.ShowWindow.side_effect = lambda hwnd, command: setattr(self.api.IsIconic, 'return_value', False)
        self.assertTrue(self.driver.execute(intent('window_restore')).ok)
        self.assertEqual((self.api.ShowWindow.call_args.args[0].value, self.api.ShowWindow.call_args.args[1]), (7, 9))
        self.api.IsIconic.return_value = True
        self.api.GetForegroundWindow.return_value = 7
        self.assertTrue(self.driver.execute(intent('window_focus')).ok)
        self.assertEqual(self.api.ShowWindow.call_count, 2)
        self.api.GetForegroundWindow.return_value = 77
        locked = self.driver.execute(intent('window_focus'))
        self.assertFalse(locked.ok)
        self.assertEqual(locked.post_diff['reason_code'], 'foreground_lock')
        self.assertTrue(locked.post_diff['host_hint'])
        guarded = Tier3VisualFallbackDriver(input_backend=self.backend, guard=SimpleNamespace(check_safe_to_act=lambda: False))
        self.api.ShowWindow.reset_mock()
        self.assertFalse(guarded.execute(intent('window_restore', guard=None)).ok)
        self.api.ShowWindow.assert_not_called()
        guarded = Tier3VisualFallbackDriver(input_backend=self.backend, guard=SimpleNamespace(verify_before_dispatch=lambda hwnd, action: action['operation'] == 'capture'))
        self.api.SetForegroundWindow.reset_mock()
        spoof = ActionIntent('spoof', 'desktop', 'window_focus', params={'hwnd': 7, 'operation': 'capture'})
        self.assertFalse(guarded.execute(spoof).ok)
        self.assertFalse(guarded.execute(intent('speculative_batch', steps=[{'action': 'window_focus', 'operation': 'capture'}])).ok)
        self.api.SetForegroundWindow.assert_not_called()
        for operation in ('window_restore', 'window_focus', 'WINDOW_FOCUS'):
            for trust, tags in ((OriginTrust.UNTRUSTED_EXTERNAL, ()), (OriginTrust.ASSISTANT, ('external',))):
                verdict = TaintPolicyGate().evaluate(ActionIntent('taint', 'desktop', operation, origin_trust=trust, taint_tags=tags))
                self.assertEqual((verdict.tier, verdict.allowed), (ApprovalTier.L1_APPROVAL, False))
        self.assertEqual(TaintPolicyGate().evaluate(intent('window_focus')).tier, ApprovalTier.L0_SAFE)

    def test_batch_retries_stop_after_completed_input(self):
        for started in (False, True):
            self.api.PostMessageW.reset_mock()
            steps = ([{'action': 'key_press', 'key': 'ENTER', 'background_message': True}] if started else []) + [
                {'action': 'key_press', 'key': 'A'}, {'action': 'window_restore'}]
            receipt = ChannelWaterfallRouter([self.driver]).route(intent('speculative_batch', steps=steps,
                expect={'kind': 'output_equals', 'retries': 1, 'fallback_on_fail': True}))
            self.assert_blocked(receipt, 'window_not_foreground', started=started)
            self.assertEqual(receipt.output['executed_steps'], int(started))
            self.assertEqual(len(receipt.output['results']), int(started))
            self.assertEqual(self.api.PostMessageW.call_count, 2 * int(started))
            self.assertEqual(receipt.post_diff['attempts'], 1 if started else 2)
        locked = ChannelWaterfallRouter([self.driver]).route(intent('speculative_batch', expect={'kind': 'output_equals', 'retries': 1},
            steps=[{'action': 'key_press', 'key': 'ENTER', 'background_message': True}, {'action': 'window_focus'}, {'action': 'window_restore'}]))
        self.assertFalse(locked.ok)
        self.assertEqual(locked.post_diff['reason_code'], 'foreground_lock')
        self.assertEqual(self.api.PostMessageW.call_count, 4)
        self.api.ShowWindow.assert_not_called()

    def test_window_listing_handles_missing_isiconic(self):
        engine = JizaiEngine.__new__(JizaiEngine)
        engine.probe = SimpleNamespace(get_window_geometry=lambda hwnd: SimpleNamespace(to_dict=lambda: {'hwnd': hwnd}))
        self.api.IsWindowVisible = lambda hwnd: True
        self.api.GetWindowTextLengthW = lambda hwnd: 1
        self.api.EnumWindows = lambda callback, _: callback(7, 0)
        with (
            patch('jizaihou.engine.sys.platform', 'win32'),
            patch.object(ctypes, 'windll', SimpleNamespace(user32=self.api), create=True),
            patch.object(ctypes, 'WINFUNCTYPE', lambda *args: (lambda fn: fn), create=True),
        ):
            for minimized in (True, False, None):
                self.api.IsIconic = (lambda hwnd: minimized) if minimized is not None else None
                self.assertIs(engine.list_windows()[0]['is_minimized'], bool(minimized))
        self.assertFalse(win32.is_window_minimized(7, SimpleNamespace()))

    def test_invalid_types_closed_backend_and_missing_optional_api(self):
        for hwnd in (True, None, '7', 0):
            self.assertFalse(self.driver.execute(intent('window_focus', hwnd=hwnd)).ok)
            with self.assertRaises(ValueError):
                self.backend.restore_window(hwnd)
        for operation, params in (('click', {'x': 1, 'y': 2}), ('hotkey', {'chord': 'A'}),
                                  ('key_press', {'key': 'A'}), ('type_text', {'text': ''})):
            with self.assertRaises(TypeError):
                getattr(self.backend, operation)(7, background_message='false', **params)
        with self.assertRaises(ValueError):
            self.driver.execute(intent('key_press', key='A', background_message='false'))
        native = Win32NativeUiaBackend(user32=SimpleNamespace())
        self.assertFalse(native.is_window_minimized(7))
        native.close()
        result = ChannelWaterfallRouter([Tier2SemanticUiaDriver(native), self.driver]).route(intent('snapshot'))
        self.assertFalse(result.ok)
        self.assertEqual(result.post_diff['reason_code'], 'backend_closed')
