"""波次 3 外围接入契约；所有视觉与执行后端均注入替身。"""

import ast
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from jizaihou.vision.signal_source import VisionRoiSignalSource
from jizaihou.vision.roi_reader import RoiReadResult
from jizaihou.compiler.signal_trigger import SignalRuleTrigger, SignalTriggerRule
from jizaihou.engine import JizaiEngine
from jizaihou.bridges.mcp_stdio import build_jizai_tool_specs, JizaiMcpServer
from jizaihou.bridges.rasen import make_signal_probe, JizaiRasenPlugin
from jizaihou.bridges.shinobu import JizaiShinobuPlugin
from jizaihou.bridges.star_panel import JizaiStarPanelPlugin
from jizaihou.signal import LiveSignalSession, SourceCapabilityTier
from jizaihou.core.contracts import ActionReceipt, ChannelTier
from jizaihou.security.taint_gate import CapabilityScope


def packet(**kwargs):
    return dict(phase='SETTLED_DONE', quiet_ms=8000, prompt_detected=False,
                net_waiting=False, sketch='done', top_templates=[
                    {'sample_slots': {'named': {'job': '99'}, 'matched': True}}], **kwargs)


class OuterChassisTests(unittest.TestCase):
    def test_probe_live_session_ignores_elapsed_time_in_default_signature(self):
        from jizaihou.signal import JointSignalDetector, SignalComponentRegistry
        from jizaihou.signal.schema import LogLineEvent, ProcessPulseSample

        class Miner:
            def feed(self, text):
                return 'job=<*>'

            def canonicalize(self, labels):
                return labels[:1]  # 触发真实会话的 last_ts_ms 回退路径。

        for predicate in ({'phase': 'settled'}, {'op': 'changed', 'emit_initial': True},
                          {'op': 'changed'}):
            with self.subTest(predicate=predicate):
                registry = SignalComponentRegistry()
                registry.register('miner', Miner)
                source = Mock(tier=SourceCapabilityTier.OPTIONAL)
                source.capability_status.return_value = {'status': 'active'}
                source.poll.side_effect = [
                    (LogLineEvent(0, 'test', 'job=1'), LogLineEvent(0, 'test', 'job=2'),
                     ProcessPulseSample(0, 123, False, 0, 0, 0, 0, exit_code=0)), (), (),
                    (LogLineEvent(1300, 'test', 'job=3'),)]
                with LiveSignalSession(extra_sources=[source], detector=JointSignalDetector(registry)) as session:
                    ticks = iter((1000, 1100, 1200, 1300))
                    eng = SimpleNamespace(poll_signal_session=lambda sid: session.poll(next(ticks)).to_dict())
                    probe = make_signal_probe(engine=eng)
                    intent = {'predicate': {'session_id': 'live', **predicate}}
                    first, second, third, changed = [probe(intent) for _ in range(4)]
                self.assertEqual(first['facts']['phase'], 'SETTLED_DONE')
                self.assertEqual(first['has_delta'], predicate.get('op') != 'changed' or predicate.get('emit_initial', False))
                self.assertFalse(second['has_delta'])
                self.assertFalse(third['has_delta'])
                self.assertTrue(changed['has_delta'])
                self.assertGreater(second['facts']['quiet_ms'], first['facts']['quiet_ms'])
                self.assertGreater(second['facts']['top_templates'][0]['last_ts_ms'],
                                   first['facts']['top_templates'][0]['last_ts_ms'])

    def test_probe_engine_normalizes_dict_roi_and_optional_conditions(self):
        with tempfile.TemporaryDirectory() as home, JizaiEngine(home=home, drivers=(), load_plugins=False) as eng:
            eng.roi_reader = Mock()
            eng.roi_reader.read_roi.return_value = RoiReadResult(
                text='HP=42 status=READY', numbers=(42.0,), first_number=42.0, roi=(0, 0, 100, 40))
            probe = make_signal_probe(engine=eng)
            result = probe({'predicate': {'roi_hwnd': 1001,
                'roi': {'x': 0, 'y': 0, 'w': 100, 'h': 40}, 'roi_lang': 'en',
                'op': ' EQ ', 'prompt_detected': None, 'net_waiting': None}})
            self.assertTrue(result['has_delta'])
            eng.roi_reader.read_roi.assert_called_once_with(1001, (0, 0, 100, 40), lang='en')
            self.assertTrue(result['facts']['top_templates'])
        eng = Mock()
        eng.poll_signal_session.return_value = packet()
        probe = make_signal_probe(engine=eng)
        intent = {'predicate': {'session_id': 's', 'watch_field': 'quiet_ms', 'op': ' CHANGED '}}
        self.assertFalse(probe(intent)['has_delta'])
        eng.poll_signal_session.return_value = {**packet(), 'quiet_ms': 9000}
        self.assertTrue(probe(intent)['has_delta'])

    def test_shinobu_signal_merges_initialized_slots_and_handles_none_templates(self):
        with tempfile.TemporaryDirectory() as home:
            plugin = JizaiShinobuPlugin(home=home)
            messages = [{'role': 'system', 'content': 'L0'}]
            try:
                with patch.object(plugin, 'build_copilot_snapshot') as build:
                    result = plugin.inject_trailing_copilot_context(messages, signal_snapshot={'text': 'signal'})
                    build.assert_not_called()
                    self.assertEqual(result[-1]['content'], 'signal')
                self.assertIsNone(plugin._engine)
                self.assertFalse(list(Path(home).rglob('*.db')))
                eng = plugin.engine
                slot = Mock(app_name='editor')
                slot.inspect.return_value = {'value': {'hp': 42}}
                eng.state_slots['editor'] = slot
                result = plugin.inject_trailing_copilot_context(messages, signal_snapshot={'text': 'signal'})
                self.assertEqual(result[0], messages[0])
                self.assertIn('42', result[-1]['content'])
                self.assertIn('signal', result[-1]['content'])
                self.assertEqual(result[-1]['metadata']['slot_count'], 1)
                with patch.object(eng, 'poll_signal_session', return_value={**packet(), 'top_templates': None}):
                    snapshot = plugin.build_signal_context_snapshot(session_id='s')
                self.assertEqual(snapshot['packet']['top_templates'], [])
            finally:
                plugin.close()

    def test_trigger_none_quiet_matches_as_zero(self):
        engine = Mock()
        rule = SignalTriggerRule('quiet', 'demo', 'write', 'job')
        data = {**packet(), 'quiet_ms': None}
        self.assertTrue(SignalRuleTrigger([rule], engine=engine).evaluate(data)[0].fired)
        self.assertFalse(SignalRuleTrigger([
            SignalTriggerRule('quiet', 'demo', 'write', 'job', min_quiet_ms=1)], engine=engine
        ).evaluate(data)[0].matched)

    def test_trigger_missing_engine_does_not_consume_edge(self):
        rule = SignalTriggerRule('done', 'demo', 'write', 'job', phases=('settled',))
        trigger = SignalRuleTrigger([rule])
        self.assertEqual(trigger.evaluate(packet(), dry_run=True)[0].skipped_reason, 'dry_run')
        with self.assertRaises(ValueError):
            trigger.evaluate(packet(), now_ms=0)
        engine = Mock()
        self.assertTrue(trigger.evaluate(packet(), engine=engine, now_ms=0)[0].fired)
        engine.execute.assert_called_once()
        self.assertEqual(trigger.evaluate(packet(), now_ms=1)[0].skipped_reason, 'no_edge')

    def test_vision_dedup_degradation_close(self):
        reader = Mock()
        reader.read_roi.side_effect = [SimpleNamespace(text='  job=1\r\nBearer secret  '),
                                       SimpleNamespace(text='job=1\nBearer secret'),
                                       RuntimeError('Bearer hidden'), SimpleNamespace(text='job=2')]
        source = VisionRoiSignalSource(7, (0, 0, 3, 4), roi_reader=reader, lang='en')
        event, = source.poll(1)
        self.assertEqual(event.stream, 'roi_ocr')
        self.assertEqual(event.raw_line, 'job=1\n[REDACTED]')
        self.assertEqual(source.poll(2), ())
        self.assertEqual(source.poll(3), ())
        self.assertEqual(source.capability_status()['status'], 'degraded')
        self.assertNotIn('hidden', source.capability_status()['last_error'])
        self.assertTrue(source.poll(4))
        self.assertEqual(source.capability_status()['status'], 'active')
        source.close()
        source.close()
        self.assertEqual(source.poll(5), ())
        self.assertEqual(source.capability_status()['status'], 'closed')

    def test_engine_sessions_and_snapshot(self):
        with tempfile.TemporaryDirectory() as home, JizaiEngine(home=home, drivers=(), load_plugins=False) as eng:
            eng.roi_reader = Mock()
            eng.roi_reader.read_roi.return_value = SimpleNamespace(text='job=99')
            with patch('jizaihou.signal.capture_signal_snapshot') as capture:
                capture.return_value.to_dict.return_value = packet()
                eng.signal_snapshot(pid=123, log_paths=['job.log'], roi_hwnd=7)
                self.assertEqual(capture.call_args.kwargs['pid'], 123)
                self.assertIsInstance(capture.call_args.kwargs['extra_sources'][0], VisionRoiSignalSource)
            log = Path(home) / 'job.log'
            log.write_text('job=42\n', encoding='utf-8')
            data = eng.signal_snapshot(pid=os.getpid(), log_paths=[log], roi_hwnd=7, enable_recommended=False)
            self.assertTrue(data['vitals']['alive'])
            self.assertTrue(data['capabilities']['optional'])
            self.assertTrue(data['top_templates'])
            sid = eng.open_signal_session(session_id='roi', roi_hwnd=7)
            self.assertEqual(eng.status()['signal_sessions'], 1)
            self.assertIn('sketch', eng.poll_signal_session(sid, ts_ms=1))
            with self.assertRaises(ValueError):
                eng.open_signal_session(session_id=sid, roi_hwnd=7)
            self.assertTrue(eng.close_signal_session(sid))
            self.assertFalse(eng.close_signal_session(sid))
            with self.assertRaises(KeyError):
                eng.poll_signal_session(sid)
            eng.open_signal_session(roi_hwnd=7)
            session = next(iter(eng.signal_sessions.values()))
            eng.close()
            self.assertFalse(eng.signal_sessions)
            with self.assertRaises(ValueError):
                session.poll()

    def test_mcp_roi_and_counts(self):
        eng = Mock()
        eng.signal_snapshot.return_value = packet()
        specs = build_jizai_tool_specs(eng)
        self.assertEqual(len(specs), 26)
        self.assertEqual(len(build_jizai_tool_specs(eng, read_only=True)), 13)
        server = JizaiMcpServer(eng, read_only=True)
        self.assertEqual(len(server.handle_request({'id': 1, 'method': 'tools/list'})['result']['tools']), 13)
        spec = next(s for s in specs if s.name == 'jizai_signal_snapshot')
        spec.handler({'roi_hwnd': 7, 'roi': [1, 2, 3, 4], 'roi_lang': 'en'})
        self.assertEqual(eng.signal_snapshot.call_args.kwargs['roi'], (1, 2, 3, 4))
        self.assertEqual(eng.signal_snapshot.call_args.kwargs['roi_lang'], 'en')
        for args in ({}, {'roi_hwnd': True}, {'roi_hwnd': 7, 'roi': [1, 2, 3]},
                     {'roi_hwnd': 7, 'roi': [1, 2, 0, 4]}, {'roi_hwnd': 7, 'roi_lang': 1}):
            with self.assertRaises(ValueError):
                spec.handler(args)

    def test_mcp_stub_fallback_and_lazy_vision(self):
        reader = Mock()
        reader.read_roi.return_value = SimpleNamespace(text='Bearer secret')
        spec = next(s for s in build_jizai_tool_specs(SimpleNamespace(roi_reader=reader))
                    if s.name == 'jizai_signal_snapshot')
        data = spec.handler({'roi_hwnd': 7})
        self.assertLessEqual(len(data['sketch'].encode()), 512)
        self.assertNotIn('secret', str(data))
        with patch('jizaihou.vision.signal_source.RoiTextReader', side_effect=OSError('headless')) as ctor:
            source = VisionRoiSignalSource(7)
            ctor.assert_not_called()
            self.assertEqual(source.poll(1), ())
            self.assertEqual(source.capability_status()['status'], 'degraded')
        source = VisionRoiSignalSource(7, roi_reader=reader, emit_unchanged=True)
        self.assertTrue(source.poll(1))
        self.assertTrue(source.poll(2))

    def test_probe_matching_and_dedup(self):
        eng = Mock()
        eng.poll_signal_session.return_value = packet()
        probe = make_signal_probe(engine=eng)
        intent = {'pin': {'predicate': dict(session_id='s', phase='settled',
                  prompt_detected=False, min_quiet_ms=5000, slot_key='job', op='eq', value='99')}}
        result = probe(intent)
        self.assertTrue(result['has_delta'])
        self.assertEqual(result['voi'], .85)
        self.assertTrue(result['facts']['read_only'])
        self.assertFalse(probe(intent)['has_delta'])
        eng.poll_signal_session.side_effect = RuntimeError('Bearer secret')
        self.assertFalse(probe(intent)['has_delta'])
        self.assertFalse(probe({})['has_delta'])
        sandbox = Mock()
        JizaiRasenPlugin(timeout=1.5).attach(sandbox)
        self.assertEqual([c.args[0] for c in sandbox.register_probe.call_args_list],
                         ['jrp_state', 'visual_roi', 'signal_phase'])
        self.assertTrue(all(c.kwargs['read_only'] for c in sandbox.register_probe.call_args_list))

    def test_probe_change_ops_conditions_and_factory_cleanup(self):
        eng = Mock()
        eng.poll_signal_session.return_value = packet()
        probe = make_signal_probe(engine=eng)
        intent = SimpleNamespace(pin=SimpleNamespace(predicate={
            'session_id': 's', 'watch_field': 'phase', 'op': 'changed'}))
        self.assertFalse(probe(intent)['has_delta'])
        eng.poll_signal_session.return_value = {**packet(), 'phase': 'STREAMING'}
        self.assertTrue(probe(intent)['has_delta'])
        self.assertFalse(probe(intent)['has_delta'])
        intent.pin.predicate['emit_initial'] = True
        self.assertTrue(make_signal_probe(engine=eng)(intent)['has_delta'])
        for op, value, expected in [('ge', 98, True), ('lt', 98, False),
                                    ('contains', '9', True), ('not_contains', '9', False)]:
            pred = {'session_id': 's', 'slot_key': 'job', 'op': op, 'value': value}
            self.assertEqual(make_signal_probe(engine=eng)({'predicate': pred})['has_delta'], expected)
        for extra in ({'phases': ['prompt']}, {'prompt_detected': True}, {'net_waiting': True},
                      {'min_quiet_ms': 9000}, {'slot_key': 'missing', 'op': 'ne', 'value': '0'}):
            self.assertFalse(make_signal_probe(engine=eng)({'predicate': {'session_id': 's', **extra}})['has_delta'])
        session = Mock()
        session.poll.side_effect = RuntimeError('fail')
        probe = make_signal_probe(session_factory=Mock(return_value=session))
        self.assertFalse(probe({'predicate': {'pid': 123}})['has_delta'])
        session.close.assert_called_once()

    def test_shinobu_lazy_and_trailing(self):
        with tempfile.TemporaryDirectory() as home:
            plugin = JizaiShinobuPlugin(home=home)
            self.assertEqual(len(plugin.register_tools()), 26)
            plugin.register_sensors()
            self.assertFalse(plugin.build_signal_context_snapshot()['has_signal'])
            self.assertIsNone(plugin._engine)
            self.assertFalse(list(Path(home).rglob('*.db')))
            plugin._engine = Mock()
            plugin._engine.poll_signal_session.return_value = packet()
            snap = plugin.build_signal_context_snapshot(session_id='s')
            self.assertTrue(snap['has_signal'])
            self.assertTrue(snap['read_only'])
            messages = [{'role': 'system', 'content': 'L0'}]
            with patch.object(plugin, 'build_copilot_snapshot', return_value={'text': '', 'slot_count': 0}):
                result = plugin.inject_trailing_copilot_context(messages, signal_snapshot=snap)
                self.assertEqual(result[0], messages[0])
                self.assertEqual(result[-1]['role'], 'user')
                self.assertTrue(result[-1]['metadata']['read_only'])
                self.assertEqual(plugin.inject_trailing_copilot_context(messages, signal_snapshot={'text': ''}), messages)
            plugin.close()

    def test_star_panel_read_only_signal(self):
        with tempfile.TemporaryDirectory() as home:
            plugin = JizaiStarPanelPlugin(home=home)
            try:
                vm = plugin.build_console_viewmodel()
                self.assertEqual(vm['signal'], {'active_sessions': 0, 'session_ids': [], 'read_only': True})
            finally:
                plugin.close()
        tree = ast.parse(Path('jizaihou/bridges/star_panel.py').read_text(encoding='utf-8'))
        self.assertFalse(any(isinstance(n, ast.Import) and any(a.name == 'tkinter' for a in n.names)
                             for n in tree.body))

    def test_trigger_edges_cooldown_and_dry_run(self):
        eng = Mock()
        rule = SignalTriggerRule(rule_id='done', domain='demo', operation='write', target='job',
                                 phases=('settled',), slot_key='job', slot_equals='99',
                                 param_template={'job': '${job}', 'quiet': '${quiet_ms}'})
        trigger = SignalRuleTrigger([rule], engine=eng)
        self.assertEqual(trigger.evaluate(packet(), now_ms=0, dry_run=True)[0].skipped_reason, 'dry_run')
        self.assertFalse(eng.execute.called)
        self.assertTrue(trigger.evaluate(packet(), now_ms=0)[0].fired)
        self.assertEqual(eng.execute.call_args.args[0].params, {'job': '99', 'quiet': 8000})
        self.assertFalse(trigger.evaluate(packet(), now_ms=6000)[0].fired)
        off = {**packet(), 'phase': 'STREAMING'}
        trigger.evaluate(off, now_ms=6001)
        self.assertTrue(trigger.evaluate(packet(), now_ms=6002)[0].fired)
        trigger.evaluate(off, now_ms=6003)
        self.assertEqual(trigger.evaluate(packet(), now_ms=6004)[0].skipped_reason, 'cooldown')

    def test_zero_token_macro_replay_policy_audit_hmac_and_breaker(self):
        from jizaihou.signal import JointSignalDetector, SignalComponentRegistry

        class Miner:
            def feed(self, text):
                return 'job=<*> status=<*>'

        registry = SignalComponentRegistry()
        registry.register('miner', Miner)
        reader = Mock()
        reader.read_roi.return_value = SimpleNamespace(text='job=99 status=DONE')
        source = VisionRoiSignalSource(7, roi_reader=reader)
        with tempfile.TemporaryDirectory() as home:
            path = Path(home) / 'events.log'
            path.write_text('job=42 status=RUNNING\n', encoding='utf-8')
            with LiveSignalSession(log_paths=[path], extra_sources=[source],
                                   detector=JointSignalDetector(registry)) as session:
                facts = session.poll(100)
            self.assertEqual(facts.top_templates[0]['sample_slots']['named']['job'], '99')
            calls = []
            driver = Mock(name='deterministic_driver')
            driver.name = 'deterministic'
            driver.tier = ChannelTier.TIER_0_PROGRAMMATIC
            driver.supports.side_effect = lambda intent: intent.operation == 'write'
            def execute(intent):
                calls.append(intent)
                return ActionReceipt(intent_id=intent.intent_id, ok=True, channel_used=driver.tier)
            driver.execute.side_effect = execute
            with JizaiEngine(home=Path(home) / 'engine', drivers=[driver], load_plugins=False) as eng:
                skill = eng.compile_action_macro('on_signal', 'demo', r'demo:write:job', [
                    {'operation': 'write', 'target': 'slot', 'params': {'job': '${job}', 'process': 'worker'}}])
                rule = SignalTriggerRule(rule_id='done', domain='demo', operation='write', target='job',
                    phases=(str(facts.phase),), slot_key='job', slot_equals='99',
                    param_template={'job': '${job}'})
                trigger = SignalRuleTrigger([rule], engine=eng)
                scope = CapabilityScope(allowed_processes=('worker',))
                outcome, = trigger.evaluate(facts, scope=scope, now_ms=0)
                self.assertTrue(outcome.execution_result.ok)
                self.assertTrue(outcome.execution_result.post_diff['replayed_macro'])
                self.assertEqual(calls[0].params['job'], '99')
                self.assertFalse(trigger.evaluate(facts, scope=scope, now_ms=6000)[0].fired)
                self.assertTrue(eng.verify_audit()['ok'])
                self.assertGreater(eng.verify_audit()['count'], 0)
                denied = SignalRuleTrigger([rule], engine=eng).evaluate(facts)[0].execution_result
                self.assertFalse(denied.ok)
                self.assertFalse(denied.pre_guard_passed)
                wrong_scope = CapabilityScope(allowed_processes=('other',))
                denied = SignalRuleTrigger([rule], engine=eng).evaluate(facts, scope=wrong_scope)[0].execution_result
                self.assertFalse(denied.ok)
                self.assertEqual(len(calls), 1)
                # Signature rejection cannot take a compiled fast path.
                with patch.object(eng.compiler, 'verify_signature', return_value=False):
                    denied = SignalRuleTrigger([rule], engine=eng).evaluate(facts, scope=scope)[0].execution_result
                    self.assertFalse(denied.post_diff.get('compiled_fast_path', False))
                for _ in range(3):
                    eng.compiler.record_outcome(skill.skill_id, False)
                self.assertTrue(eng.compiler.is_suspended(skill.skill_id))
                outcome = SignalRuleTrigger([rule], engine=eng).evaluate(facts, scope=scope)[0]
                self.assertFalse(outcome.execution_result.post_diff.get('compiled_fast_path', False))
                self.assertTrue(eng.verify_audit()['ok'])

    def test_peripheral_dependency_boundary_and_lazy_exports(self):
        from jizaihou.vision import VisionRoiSignalSource as exported_source
        from jizaihou.compiler import SignalRuleTrigger as exported_trigger
        self.assertIs(exported_source, VisionRoiSignalSource)
        self.assertIs(exported_trigger, SignalRuleTrigger)
        for path in Path('jizaihou/signal').glob('*.py'):
            for node in ast.walk(ast.parse(path.read_text(encoding='utf-8'))):
                if isinstance(node, ast.ImportFrom):
                    self.assertFalse(any(part in (node.module or '').split('.') for part in
                                         ('engine', 'bridges', 'vision', 'compiler')), str(path))


if __name__ == '__main__':
    unittest.main()
