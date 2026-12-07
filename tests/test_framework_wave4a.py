"""波次 4A：主框架装配、目标生命周期和安全审计回归。"""

from contextlib import redirect_stdout
import ast
import io
import json
from pathlib import Path
import tempfile
import sys
import threading
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from jizaihou.bridges.mcp_stdio import build_jizai_tool_specs
from jizaihou.cli import main as cli_main
from jizaihou.core import ActionIntent, ActionReceipt, ChannelTier, JizaiKernel, OriginTrust
from jizaihou.engine import JizaiEngine
from jizaihou.security.taint_gate import CapabilityScope, TaintPolicyGate
from jizaihou.state import FreezeRule, LiveStateSlot, StateFreezerEngine, WatchTriggerRule
from jizaihou.vision.workflow_runner import VisualAnchorRunner, VisualStepRule


class Driver:
    name = 'wave4a'
    tier = ChannelTier.TIER_0_PROGRAMMATIC

    def supports(self, intent):
        return intent.operation == 'wave4a'

    def execute(self, intent):
        return ActionReceipt(intent_id=intent.intent_id, ok=True, channel_used=self.tier,
                             output={'driver': self.name})


class FrameworkWave4aTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name)

    def engine(self, **kwargs):
        engine = JizaiEngine(home=self.home, load_plugins=False, **kwargs)
        self.addCleanup(engine.close)
        return engine

    def test_bare_kernel_remains_empty(self):
        with JizaiKernel(home=self.home, auto_load_plugins=False) as kernel:
            self.assertTrue(all(not entries for entries in kernel.providers.snapshot().values()))
            kernel.register_plugin(lambda ctx: ctx.register_provider('grounder', 'test', object()),
                                   name='test')
            kernel.unload_plugin('test')
            self.assertIsNone(kernel.providers.get('grounder'))

    def test_register_existing_slot_preserves_identity_and_injects_lazy_audit(self):
        engine = self.engine()
        slot = LiveStateSlot('existing', {'hp': 10}, app_name='demo')
        self.addCleanup(slot.close)
        self.assertIs(engine.register_state_slot(slot), slot)
        self.assertIs(engine.state_slots['existing'], slot)
        self.assertEqual(engine.get_target('existing').app_name, 'demo')
        slot.freeze('hp', value=99, rule_id='f1')
        audit = engine.audit_ledger.verify_chain()
        self.assertTrue(audit['ok'])
        self.assertGreaterEqual(audit['count'], 1)

    def test_register_existing_slot_updates_created_freezer_and_preserves_custom_audit(self):
        engine = self.engine()
        slot = LiveStateSlot('created', {'hp': 10})
        self.addCleanup(slot.close)
        freezer = slot.freezer
        engine.register_state_slot(slot)
        self.assertIs(slot.freezer, freezer)
        slot.freeze('hp', value=99)
        self.assertTrue(engine.audit_ledger.verify_chain()['ok'])
        self.assertEqual(engine.audit_ledger.verify_chain()['count'], 1)
        callback = Mock()
        custom = LiveStateSlot('custom', {'hp': 10}, audit_callback=callback)
        self.addCleanup(custom.close)
        engine.register_state_slot(custom)
        self.assertIs(custom.audit_callback, callback)
        custom.freeze('hp', value=99)
        callback.assert_called_once()

    def test_register_state_slot_keeps_root_calls_and_rejects_ambiguous_input(self):
        engine = self.engine()
        slot = engine.register_state_slot(slot_id='legacy', root={'hp': 10}, app_name='demo')
        self.assertEqual(slot.inspect('hp')['value'], 10)
        self.assertIs(engine.state_slots['legacy'], slot)
        self.assertEqual(slot.app_name, 'demo')
        null_slot = engine.register_state_slot('null', None)
        self.assertIs(engine.state_slots['null'], null_slot)
        with self.assertRaises(TypeError):
            engine.register_state_slot('missing')
        with self.assertRaises(TypeError):
            engine.register_state_slot(slot, {'hp': 20})

    def test_provider_plugin_hot_swap_and_fallback(self):
        engine = self.engine()
        defaults = (engine.policy_gate, engine.compiler, engine.grounder, engine.router.drivers)
        gate = Mock(wraps=engine.policy_gate)
        compiler = Mock(wraps=engine.compiler)
        grounder = object()
        driver = Driver()
        slot = LiveStateSlot('external', {'value': 1})
        self.addCleanup(slot.close)

        def setup(ctx):
            for kind, provider in [('policy_guard', gate), ('skill_compiler', compiler),
                                   ('grounder', grounder), ('channel_driver', driver),
                                   ('state_adapter', slot)]:
                ctx.register_provider(kind, 'wave4a', provider, priority=1)

        self.assertEqual(engine.kernel.register_plugin(setup, name='wave4a').status, 'loaded')
        self.assertIs(engine.policy_gate, gate)
        self.assertIs(engine.router.policy_gate, gate)
        self.assertIs(engine.router.compiler, compiler)
        self.assertIs(engine.grounder, grounder)
        self.assertIs(engine.state_slots['external'], slot)
        self.assertTrue(engine.execute(ActionIntent('swap', 'demo', 'wave4a')).ok)
        gate.evaluate.assert_called()
        compiler.match_skill.assert_called()
        visual = next(d for d in defaults[3] if d.name == 'tier3_visual_fallback')
        self.assertIs(visual._grounder, grounder)
        self.assertEqual(engine.status()['drivers'][0]['name'], driver.name)
        manual = engine.register_state_slot('external', {'value': 2})
        engine.kernel.unload_plugin('wave4a')
        self.assertEqual((engine.policy_gate, engine.compiler, engine.grounder, engine.router.drivers), defaults)
        self.assertIs(engine.state_slots['external'], manual)
        self.assertIs(visual._grounder, defaults[2])

    def test_explicit_drivers_and_direct_registry_changes(self):
        driver = Driver()
        engine = self.engine(drivers=(driver,))
        default = engine.policy_gate
        gate = Mock(wraps=default)
        engine.kernel.providers.register('policy_guard', 'direct', gate, priority=1)
        engine.kernel.providers.register('channel_driver', 'ignored', Driver(), priority=1)
        self.assertIs(engine.router.policy_gate, gate)
        self.assertEqual(engine.router.drivers, (driver,))
        engine.kernel.providers.unregister('policy_guard', 'direct')
        self.assertIs(engine.policy_gate, default)
        self.assertTrue(engine.execute(ActionIntent('explicit', 'demo', 'wave4a')).ok)

    def test_target_merge_and_linked_cleanup(self):
        from jizaihou import TargetHandle
        from jizaihou.core import TargetHandle as CoreTargetHandle

        self.assertIs(TargetHandle, CoreTargetHandle)
        engine = self.engine()
        slot = engine.register_state_slot('slot', {'value': 1})
        target = engine.get_target('slot')
        self.assertEqual(target.slot_id, slot.slot_id)
        engine.register_target(TargetHandle('slot', pid=123, metadata={'one': 1}))
        engine.register_target(target_id='slot', hwnd=42, ws_url='ws://localhost:9222/test',
                               signal_session_id='signal', metadata={'two': 2})
        self.assertEqual(target.pid, 123)
        self.assertEqual(target.hwnd, 42)
        self.assertEqual(target.metadata, {'one': 1, 'two': 2})
        self.assertEqual(json.loads(json.dumps(target.to_dict()))['pid'], 123)
        engine.signal_sessions['signal'] = Mock()
        cdp, proc = Mock(ws_url=target.ws_url), Mock(pid=123)
        engine.cdp_sessions['slot'] = cdp
        engine.managed_processes['slot'] = proc
        result = engine.close_target('slot')
        self.assertTrue(result['ok'])
        self.assertFalse(engine.state_slots)
        self.assertFalse(engine.cdp_sessions)
        self.assertFalse(engine.managed_processes)
        self.assertFalse(engine.signal_sessions)
        cdp.close.assert_called_once()
        proc.terminate.assert_called_once()
        self.assertIsNone(engine.get_target('slot'))

    def test_target_cleanup_failure_isolation_and_unrelated_empty_view(self):
        engine = self.engine()
        empty = engine.register_target(target_id='empty', metadata={'note': 'keep'})
        engine.register_target(target_id='failing', slot_id='bad', signal_session_id='bad',
                               ws_url='ws://localhost:9222/test', pid=123)
        slot, session, proc = Mock(), Mock(), Mock(pid=123)
        slot.close.side_effect = RuntimeError('slot close failed')
        engine.state_slots['bad'] = slot
        engine.signal_sessions['bad'] = session
        engine.managed_processes['bad'] = proc
        result = engine.close_target('failing')
        self.assertFalse(result['ok'])
        session.close.assert_called_once()
        proc.terminate.assert_called_once()
        self.assertIs(engine.get_target('empty'), empty)
        self.assertFalse(engine.close_target('missing')['ok'])

    def test_multiple_slots_and_signal_sessions_do_not_lose_bindings(self):
        engine = self.engine()
        for slot_id in ('a', 'b'):
            proc = Mock(slot_id=slot_id, pid=123, endpoint='jrp://localhost:1', app_name='demo')
            with patch.object(engine.python_launcher, 'launch', return_value=proc):
                engine.launch_python_target(module='demo')
        with patch('jizaihou.signal.LiveSignalSession'):
            engine.open_signal_session(session_id='s1', pid=123)
            engine.open_signal_session(session_id='s2', pid=123)
        self.assertEqual({t['slot_id'] for t in engine.list_targets() if t['slot_id']}, {'a', 'b'})
        self.assertEqual({t['signal_session_id'] for t in engine.list_targets()
                          if t['signal_session_id']}, {'s1', 's2'})

    def test_cdp_policy_taint_and_ssrf(self):
        gate = TaintPolicyGate()
        def intent(trust, url, tier=ChannelTier.TIER_0_PROGRAMMATIC):
            return ActionIntent('cdp', 'cdp', 'evaluate_js', target=url,
                                params={'ws_url': url, 'expression': '1+1'},
                                origin_trust=trust, preferred_tier=tier)
        local = 'ws://127.0.0.1:9222/devtools/page/test'
        self.assertFalse(gate.evaluate(intent(OriginTrust.UNTRUSTED_EXTERNAL, local)).allowed)
        self.assertFalse(gate.evaluate(intent(OriginTrust.UNTRUSTED_EXTERNAL, local,
                                             ChannelTier.TIER_1_PROTOCOL)).allowed)
        self.assertTrue(gate.evaluate(intent(OriginTrust.USER_VERIFIED, local)).allowed)
        self.assertTrue(gate.evaluate(intent(OriginTrust.USER_VERIFIED, 'ws://[::1]:9222/test')).allowed)
        self.assertFalse(gate.evaluate(intent(OriginTrust.USER_VERIFIED, 'ws://8.8.8.8:9222/test')).allowed)
        self.assertFalse(gate.evaluate(intent(OriginTrust.USER_VERIFIED, 'ws://8.8.8.8:9222/test'),
                                       CapabilityScope(allowed_hosts=())).allowed)
        for url in ('ws://[bad', 'ws://localhost:bad/test', 'ws:///missing',
                    'ws://localhost@8.8.8.8:9222/test'):
            with self.subTest(url=url):
                self.assertFalse(gate.evaluate(intent(OriginTrust.USER_VERIFIED, url)).allowed)

    def test_mcp_and_cli_eval_use_execute_and_audit(self):
        engine = self.engine()
        specs = build_jizai_tool_specs(engine)
        self.assertEqual(len(specs), 26)
        self.assertEqual(sum(spec.read_only for spec in specs), 13)
        handler = next(s.handler for s in specs if s.name == 'jizai_cdp_eval')
        with patch.object(engine.cdp_client, 'evaluate_js', return_value={'value': 2}) as evaluate:
            with patch.object(engine, 'execute', wraps=engine.execute) as execute:
                self.assertEqual(handler({'ws_url': 'ws://localhost:9222/test', 'expression': '1+1'}),
                                 {'value': 2})
                execute.assert_called_once()
            denied = handler({'ws_url': 'ws://8.8.8.8:9222/test', 'expression': '1+1'})
            self.assertFalse(denied['ok'])
            self.assertIn('receipt', denied)
            self.assertEqual(evaluate.call_count, 1)
            with redirect_stdout(io.StringIO()):
                with patch.object(engine, 'execute', wraps=engine.execute) as execute:
                    self.assertEqual(cli_main(['cdp', 'eval', '--ws-url', 'ws://localhost:9222/test', '1+1'],
                                              engine=engine), 0)
                    execute.assert_called_once()
            self.assertTrue(engine.verify_audit()['ok'])
            self.assertGreaterEqual(len(engine.kernel.storage.list_audit_events()), 3)
            output = io.StringIO()
            with redirect_stdout(output):
                self.assertEqual(cli_main(['cdp', 'eval', '--ws-url', 'ws://8.8.8.8:9222/test', '1+1'],
                                          engine=engine), 1)
            self.assertFalse(json.loads(output.getvalue())['ok'])
            self.assertEqual(evaluate.call_count, 2)

    def wait_until(self, predicate):
        deadline = time.monotonic() + 2
        while not predicate() and time.monotonic() < deadline:
            time.sleep(0.005)
        self.assertTrue(predicate())

    def test_target_auto_sync_all_engine_operations(self):
        engine = self.engine()
        proc = Mock(slot_id='launched', pid=123, endpoint='jrp://localhost:1', app_name='demo')
        with patch.object(engine.python_launcher, 'launch', return_value=proc):
            self.assertIs(engine.launch_python_target(module='demo'), proc)
        self.assertEqual(engine.get_target('launched').pid, 123)
        attached = SimpleNamespace(slot_id='attached', pid=124, endpoint='jrp://localhost:2', app_name='demo')
        with patch.object(engine.pid_attacher, 'attach', return_value=attached):
            self.assertIs(engine.attach_python_pid(124), attached)
        self.assertEqual(engine.get_target('attached').endpoint, attached.endpoint)
        with patch.object(engine.pid_attacher, 'detach', return_value={'detached': ['attached']}):
            engine.detach_python_pid(124)
        self.assertIsNone(engine.get_target('attached'))
        url = 'ws://localhost:9222/test'
        session = Mock(ws_url=url)
        slot = Mock(slot_id='cdp')
        with patch('jizaihou.engine.PersistentCdpSession', return_value=session), \
                patch('jizaihou.engine.CdpVirtualStateSlot', return_value=slot):
            self.assertIs(engine.mount_cdp_slot('cdp', url), slot)
        self.assertEqual(engine.get_target('cdp').ws_url, url)
        with patch('jizaihou.signal.LiveSignalSession') as factory:
            sid = engine.open_signal_session(session_id='read', pid=123)
            self.assertEqual(engine.get_target('launched').signal_session_id, sid)
            engine.close_signal_session(sid)
            factory.return_value.close.assert_called_once()
        self.assertIsNone(engine.get_target('launched').signal_session_id)
        self.assertEqual(engine.status()['targets'], 2)
        engine.close()
        self.assertEqual(engine.list_targets(), [])

    def test_detach_boolean_result_preserves_public_contract(self):
        engine = self.engine()
        engine.register_target(target_id='attached', slot_id='attached', pid=123, endpoint='jrp://localhost:1')
        result = {'detached': True, 'pid': 123}
        with patch.object(engine.pid_attacher, 'detach', return_value=result):
            self.assertIs(engine.detach_python_pid(123), result)
        self.assertIsNone(engine.get_target('attached'))

    def test_state_adapter_unload_mapping_and_driver_shadow(self):
        engine = self.engine()
        default = engine.router.drivers[0]
        replacement = Driver()
        replacement.name = default.name
        slot = LiveStateSlot('owned', {})
        self.addCleanup(slot.close)
        def plugin(ctx):
            ctx.register_provider('channel_driver', default.name, replacement, priority=1)
            ctx.register_provider('channel_driver', 'alias', replacement, priority=2)
            ctx.register_provider('state_adapter', 'owned', slot)
            ctx.register_provider('state_adapter', 'mapping', {'slot_id': 'mapping'})
        engine.kernel.register_plugin(plugin, name='shadow')
        self.assertIs(engine.router.drivers[0], replacement)
        self.assertEqual(sum(d is replacement for d in engine.router.drivers), 1)
        self.assertNotIn(default, engine.router.drivers)
        self.assertIn('mapping', engine.state_slots)
        engine.kernel.unload_plugin('shadow')
        self.assertIs(engine.router.drivers[0], default)
        self.assertNotIn('owned', engine.state_slots)
        self.assertNotIn('mapping', engine.state_slots)
        self.assertIsNone(engine.get_target('owned'))

    def test_failed_plugin_setup_restores_defaults_and_owned_slots(self):
        engine = self.engine()
        gate = engine.policy_gate
        def setup(ctx):
            ctx.register_provider('policy_guard', 'builtin', Mock(wraps=gate), priority=1)
            ctx.register_provider('state_adapter', 'failed', {'slot_id': 'failed'})
            raise RuntimeError('setup failed')
        self.assertEqual(engine.kernel.register_plugin(setup, name='failed').status, 'failed')
        self.assertIs(engine.policy_gate, gate)
        self.assertIs(engine.router.policy_gate, gate)
        self.assertNotIn('failed', engine.state_slots)
        self.assertIsNone(engine.get_target('failed'))

    def test_visual_watch_audits_success_block_and_exception(self):
        engine = self.engine()
        runner = VisualAnchorRunner(Mock(), Mock(), Mock(), audit_callback=engine.audit_ledger.append)
        self.addCleanup(runner.close)
        results = [dict(ok=False, triggered=False, matched=True, error='private text'),
                   RuntimeError('private exception'), dict(ok=True, triggered=True)]
        with patch.object(runner, 'execute_rule', side_effect=results):
            runner.schedule_watch('audit', VisualStepRule(hwnd=1), interval_sec=0.005, max_runs=1)
            self.wait_until(lambda: runner.list_jobs()[0]['status'] == 'completed')
        entries = [e for e in engine.kernel.storage.list_audit_events() if e['event_type'] == 'visual_watch_trigger']
        self.assertEqual(len(entries), 3)
        self.assertNotIn('private', json.dumps(entries))
        self.assertTrue(engine.verify_audit()['ok'])
        self.assertTrue(engine.kernel.storage.verify_audit_chain()[0])

    def test_visual_watch_audit_callback_failure_isolated(self):
        audit = Mock(side_effect=RuntimeError('audit unavailable'))
        runner = VisualAnchorRunner(Mock(), Mock(), Mock(), audit_callback=audit)
        self.addCleanup(runner.close)
        with patch.object(runner, 'execute_rule', return_value=dict(ok=True, triggered=True)):
            runner.schedule_watch('fault', VisualStepRule(hwnd=1), interval_sec=0.005, max_runs=2)
            self.wait_until(lambda: runner.list_jobs()[0]['status'] == 'completed')
        self.assertEqual(audit.call_count, 2)

    def test_freezer_and_watch_audit_only_writes(self):
        engine = self.engine()
        state = {'hp': 1, 'trigger': True, 'result': 0}
        slot = engine.register_state_slot('audit', state)
        self.assertEqual(slot.audit_callback, engine.audit_ledger.append)
        slot.freeze('hp', value=100, interval_ms=5, rule_id='freeze')
        state['hp'] = 2
        self.wait_until(lambda: state['hp'] == 100)
        slot.unfreeze('freeze')
        slot.watch('trigger', 'eq', True, action_path='result', action_value=1,
                   interval_ms=5, rule_id='watch')
        self.wait_until(lambda: state['result'] == 1)
        slot.freezer.close()
        events = [e for e in engine.kernel.storage.list_audit_events() if e['event_type'] == 'state_freezer_mutate']
        self.assertEqual(len(events), 3)
        self.assertEqual({e['payload']['rule_type'] for e in events}, {'freeze', 'watch'})
        self.assertTrue(all(e['payload']['ok'] for e in events))
        self.assertTrue(engine.verify_audit()['ok'])
        self.assertTrue(engine.kernel.storage.verify_audit_chain()[0])

    def test_freezer_callback_replacement_and_failure_isolated(self):
        callback = Mock(side_effect=RuntimeError('audit unavailable'))
        slot = LiveStateSlot('callback', {'value': 0}, audit_callback=callback)
        self.addCleanup(slot.close)
        slot.freeze('value', value=1, interval_ms=5)
        slot._root['value'] = 0
        self.wait_until(lambda: callback.call_count >= 2)
        self.assertTrue(slot.freezer.is_running)
        replacement = Mock()
        slot.set_audit_callback(replacement)
        slot._root['value'] = 0
        self.wait_until(lambda: replacement.call_count >= 1)
        self.assertTrue(slot.freezer.is_running)

    def test_freezer_audits_failed_write_and_command_watch_and_preserves_callback(self):
        engine = self.engine()
        slot = LiveStateSlot('external', {'value': 0}, audit_callback=Mock())
        self.addCleanup(slot.close)
        callback = slot.audit_callback
        engine.kernel.providers.register('state_adapter', 'external', slot)
        self.assertIs(slot.audit_callback, callback)
        freezer = StateFreezerEngine(slot, audit_callback=engine.audit_ledger.append)
        with patch.object(slot, 'mutate', side_effect=RuntimeError('private text')):
            freezer._apply_freeze_rule(FreezeRule('fixed', 'value', value=1), 0)
            freezer._apply_freeze_rule(FreezeRule('clamp', 'value', min_value=1), 0)
            freezer._apply_watch_rule(WatchTriggerRule('watch', 'value', 'eq', 0,
                                                       action_path='value', action_command='go'), 0)
        events = engine.kernel.storage.list_audit_events()
        self.assertEqual(len(events), 3)
        self.assertTrue(all(not e['payload']['ok'] for e in events))
        self.assertNotIn('private text', json.dumps(events))
        self.assertTrue(engine.audit_ledger.verify_chain()['ok'])
        self.assertTrue(engine.kernel.storage.verify_audit_chain()[0])

    def test_concurrent_background_audit_keeps_tail_metadata(self):
        engine = self.engine()
        original = engine.kernel.storage.append_audit_event
        first_appended = threading.Event()
        second_finished = threading.Event()
        errors = []
        def delayed(*args, **kwargs):
            result = original(*args, **kwargs)
            if args[0] == 'first':
                first_appended.set()
                second_finished.wait(0.1)
            return result
        def write(action):
            try:
                engine.audit_ledger.append(action, {})
            except Exception as exc:
                errors.append(exc)
            finally:
                if action == 'second':
                    second_finished.set()
        with patch.object(engine.kernel.storage, 'append_audit_event', side_effect=delayed):
            first = threading.Thread(target=write, args=('first',))
            second = threading.Thread(target=write, args=('second',))
            first.start()
            self.assertTrue(first_appended.wait(1))
            second.start()
            first.join(2)
            second.join(2)
        self.assertFalse(first.is_alive() or second.is_alive())
        self.assertFalse(errors)
        self.assertTrue(engine.verify_audit()['ok'])

    def test_cdp_gate_blocks_cross_domain_case_non_str_and_other_cdp_ops(self):
        gate = TaintPolicyGate()
        empty_scope = CapabilityScope(allowed_hosts=())
        # Cross-domain bypass (Tier1CdpDriver.supports ignores domain)
        v_browser = gate.evaluate(
            ActionIntent('c1', 'browser', 'evaluate_js', 'ws://8.8.8.8:9222/x',
                         {'ws_url': 'ws://8.8.8.8:9222/x', 'expression': '1'}),
            empty_scope,
        )
        self.assertFalse(v_browser.allowed)
        # Uppercase operation bypass + non-ws scheme
        v_case = gate.evaluate(
            ActionIntent('c2', 'cdp', 'EVALUATE_JS', 'http://localhost:9222/x',
                         {'ws_url': 'http://localhost:9222/x', 'expression': '1'}),
        )
        self.assertFalse(v_case.allowed)
        # Non-string ws_url must return forbidden, never raise AttributeError
        v_nonstr = gate.evaluate(
            ActionIntent('c3', 'cdp', 'evaluate_js', 'ws://127.0.0.1:9222/x',
                         {'ws_url': 123, 'expression': '1'}),
        )
        self.assertFalse(v_nonstr.allowed)
        # Other CDP ws_url operations & non-scheme target host in domain=cdp
        v_call = gate.evaluate(
            ActionIntent('c4', 'browser', 'cdp_call', 'http://localhost:9222/x',
                         {'ws_url': 'http://localhost:9222/x', 'method': 'Runtime.evaluate'}),
            empty_scope,
        )
        self.assertFalse(v_call.allowed)
        v_list = gate.evaluate(
            ActionIntent('c5', 'cdp', 'list_targets', '8.8.8.8:9222', {'port': 9222}),
            empty_scope,
        )
        self.assertFalse(v_list.allowed)
        # Trusted loopback browser evaluate_js remains allowed
        v_ok = gate.evaluate(
            ActionIntent('c6', 'browser', 'evaluate_js', 'ws://127.0.0.1:9222/devtools/page/1',
                         {'expression': '1+1'}, origin_trust=OriginTrust.USER_VERIFIED),
            empty_scope,
        )
        self.assertTrue(v_ok.allowed)

    def test_engine_provider_fallback_closed_slot_no_resurrect_and_replace_keeps_target(self):
        engine = self.engine()
        # Unregistering builtin falls back cleanly without None crash
        engine.kernel.providers.unregister('policy_guard', 'builtin')
        engine.kernel.providers.unregister('skill_compiler', 'builtin')
        engine.kernel.providers.unregister('grounder', 'builtin')
        self.assertIsNotNone(engine.policy_gate)
        self.assertIsNotNone(engine.compiler)
        self.assertIsNotNone(engine.grounder)
        self.assertIn('targets', engine.status())

        # Closed plugin state_adapter must not resurrect on unrelated refresh_providers
        plug_slot = LiveStateSlot('plug_slot', {'x': 1})
        engine.kernel.providers.register('state_adapter', 'plug', plug_slot, priority=50)
        self.assertIn('plug_slot', engine.state_slots)
        engine.close_target('plug_slot')
        self.assertNotIn('plug_slot', engine.state_slots)
        engine.kernel.providers.register('policy_guard', 'other', TaintPolicyGate(), priority=50)
        self.assertNotIn('plug_slot', engine.state_slots)

        # Replacing same slot_id adapter in-place keeps TargetHandle bindings/metadata
        slot_low = LiveStateSlot('swap_slot', {'v': 1})
        slot_high = LiveStateSlot('swap_slot', {'v': 2})
        self.addCleanup(slot_low.close)
        self.addCleanup(slot_high.close)
        engine.kernel.providers.register('state_adapter', 'low', slot_low, priority=50)
        engine.register_target(target_id='swap_slot', pid=4242, metadata={'owner': 'keep'})
        engine.kernel.providers.register('state_adapter', 'high', slot_high, priority=10)
        self.assertIs(engine.state_slots['swap_slot'], slot_high)
        handle = engine.get_target('swap_slot')
        self.assertIsNotNone(handle)
        self.assertEqual(handle.pid, 4242)
        self.assertEqual(handle.metadata.get('owner'), 'keep')

    def test_close_target_and_detach_preserve_shared_resources_and_errors(self):
        engine = self.engine()
        proc = SimpleNamespace(pid=7777, terminate=Mock())
        cdp_sess = SimpleNamespace(ws_url='ws://127.0.0.1:9222/shared', close=Mock())
        engine.managed_processes['shared_proc'] = proc
        engine.cdp_sessions['shared_cdp'] = cdp_sess
        t1 = engine.register_target(target_id='t1', pid=7777, ws_url='ws://127.0.0.1:9222/shared')
        engine.register_target(target_id='t2', pid=7777, ws_url='ws://127.0.0.1:9222/shared', signal_session_id='sig-keep')
        # app_name='composite' must not be dropped when merging from handle
        merged = engine.register_target(t1, app_name='composite')
        self.assertEqual(merged.app_name, 'composite')

        # Closing t1 must not kill shared proc or cdp_session still referenced by t2
        res1 = engine.close_target('t1')
        self.assertTrue(res1['ok'])
        proc.terminate.assert_not_called()
        cdp_sess.close.assert_not_called()

        # detach_python_pid must not clear pid on live t2 holding signal_session_id
        with patch.object(engine.pid_attacher, 'detach', return_value={'detached': True}):
            engine.register_target(target_id='t_orphan', pid=7777, endpoint='http://127.0.0.1:1')
            engine.detach_python_pid(7777)
        self.assertIsNone(engine.get_target('t_orphan'))
        t2_after = engine.get_target('t2')
        self.assertIsNotNone(t2_after)
        self.assertEqual(t2_after.pid, 7777)

        # Multiple matching cdp cleanups must preserve earlier error
        bad_sess = SimpleNamespace(ws_url='ws://127.0.0.1:9222/multi', close=Mock(side_effect=RuntimeError('first fail')))
        ok_sess = SimpleNamespace(ws_url='ws://127.0.0.1:9222/multi', close=Mock())
        engine.cdp_sessions['bad_s'] = bad_sess
        engine.cdp_sessions['ok_s'] = ok_sess
        engine.register_target(target_id='t_multi', ws_url='ws://127.0.0.1:9222/multi')
        res_multi = engine.close_target('t_multi')
        self.assertFalse(res_multi['ok'])
        self.assertFalse(res_multi['cdp_session']['ok'])
        self.assertIn('first fail', res_multi['cdp_session']['error'])

    def test_freezer_watch_early_return_clears_error_and_distinguishes_bool_from_int(self):
        state = {'cond': True, 'flag': 0}
        slot = LiveStateSlot('bool_slot', state)
        self.addCleanup(slot.close)
        freezer = StateFreezerEngine(slot)
        rule = WatchTriggerRule('w_bool', 'cond', 'eq', True, action_path='flag', action_value=False)
        rule.last_error = 'stale error'
        freezer._apply_watch_rule(rule, 0.0)
        self.assertIs(state['flag'], False)
        self.assertIsNone(rule.last_error)
        # Early return when already False must still clear stale last_error
        rule.last_error = 'stale again'
        freezer._apply_watch_rule(rule, 1.0)
        self.assertIsNone(rule.last_error)

    def test_core_boundary_and_changed_modules_use_only_stdlib(self):
        root = Path(__file__).resolve().parents[1]
        modules = ['__init__.py', 'engine.py', 'router.py', 'cli.py', 'bridges/mcp_stdio.py',
                   'security/taint_gate.py', 'state/freezer.py', 'state/live_slot.py',
                   'vision/workflow_runner.py']
        paths = [root / 'jizaihou' / name for name in modules]
        paths += list((root / 'jizaihou/core').glob('*.py'))
        for path in paths:
            with self.subTest(path=path.name):
                tree = ast.parse(path.read_text(encoding='utf-8'))
                for node in ast.walk(tree):
                    names = ([a.name for a in node.names] if isinstance(node, ast.Import)
                             else [node.module or ''] if isinstance(node, ast.ImportFrom) and node.level == 0
                             else [])
                    for name in names:
                        self.assertIn(name.split('.')[0], sys.stdlib_module_names | {'jizaihou'})
                        if path.parent.name == 'core' and name.startswith('jizaihou.'):
                            self.assertTrue(name.startswith('jizaihou.core.'), name)


if __name__ == '__main__':
    unittest.main()
