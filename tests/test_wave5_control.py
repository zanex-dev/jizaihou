"""Wave 5 control-flow regressions; no real GUI input."""
from dataclasses import replace
from types import SimpleNamespace
import queue
import tempfile
import threading
import time
import unittest
from unittest.mock import Mock, patch

from jizaihou.compiler.signal_trigger import SignalRuleTrigger, SignalTriggerRule, SignalTriggerOutcome
from jizaihou.compiler.ooda_loop import OodaController, should_escalate
from jizaihou.core.contracts import ActionReceipt, EscalationDecision, ActionIntent, PolicyPatch
from jizaihou.engine import JizaiEngine
from jizaihou.launcher.bootstrap_python import RuntimeRootSniffer
from jizaihou.protocol.jrp import JrpSlotServer
from jizaihou.state.live_slot import LiveStateSlot


class ControlTests(unittest.TestCase):
    def test_gui_timeout_cancels_queued_callback_without_inline_retry(self):
        for gui in ('tk', 'qt'):
            callbacks, errors = [], []
            fn = Mock()
            tk = SimpleNamespace(after=lambda _, cb: callbacks.append(cb)) if gui == 'tk' else None
            qt = (object(), SimpleNamespace(QTimer=SimpleNamespace(
                singleShot=lambda *args: callbacks.append(args[-1])))) if gui == 'qt' else None
            def dispatch():
                try:
                    RuntimeRootSniffer().dispatch_hook(fn)
                except TimeoutError as exc:
                    errors.append(str(exc))
            with patch('jizaihou.launcher.bootstrap_python._detect_tk_root', return_value=tk), \
                 patch('jizaihou.launcher.bootstrap_python._detect_qt_context', return_value=qt), \
                 patch.object(queue.Queue, 'get', side_effect=queue.Empty):
                t = threading.Thread(target=dispatch); t.start(); t.join(1)
            self.assertEqual(len(errors), 1)
            callbacks[0]()
            fn.assert_not_called()
            self.assertIn('cancelled', errors[0])

    def test_mutable_listener_requires_token_before_binding(self):
        for token in (None, '', '  '):
            server = JrpSlotServer(LiveStateSlot('x', {}), auth_token=token, auto_announce=False)
            with self.assertRaises(ValueError):
                server.start()
            self.assertFalse(server.is_running)
        with JrpSlotServer(LiveStateSlot('ro', {}), access_mode='inspect_only', auto_announce=False):
            pass

    def test_started_gui_timeout_reports_unknown_and_executes_once(self):
        from jizaihou.launcher.bootstrap_python import _dispatch_queued

        started, release = threading.Event(), threading.Event()
        calls, workers = [], []
        def action():
            calls.append(1); started.set(); release.wait(1)
        def schedule(callback):
            t = threading.Thread(target=callback); workers.append(t); t.start()
            self.assertTrue(started.wait(1))
        try:
            with patch.object(queue.Queue, 'get', side_effect=queue.Empty):
                with self.assertRaisesRegex(TimeoutError, 'result unknown'):
                    _dispatch_queued(schedule, action)
        finally:
            release.set()
            for t in workers: t.join(1)
        self.assertEqual(calls, [1])

    def test_stable_incident_is_deduplicated_after_cooldown_and_unload(self):
        with tempfile.TemporaryDirectory() as tmp, JizaiEngine(home=tmp, load_plugins=False) as eng:
            advisor = Mock()
            advisor.advise.side_effect = RuntimeError('stable error')
            eng.escalation_advisor = advisor
            one = eng.step_ooda('s', target_id='t', packet={'phase': 'prompt', 'quiet_ms': 1},
                                now_ms=1, escalation_cooldown_ms=10)
            self.assertTrue(one.escalated)
            self.assertIn('stable error', one.errors[0])
            two = eng.step_ooda('s', target_id='t', packet={'phase': 'prompt', 'quiet_ms': 200},
                                now_ms=200, escalation_cooldown_ms=10)
            self.assertFalse(two.escalated)
            self.assertEqual(advisor.advise.call_count, 1)
            eng.escalation_advisor = None
            self.assertFalse(eng.step_ooda('s', target_id='t', packet={'phase': 'prompt'}).escalated)
            eng.escalation_advisor = advisor
            eng.step_ooda('s', target_id='t', packet={'phase': 'streaming'})
            self.assertTrue(eng.step_ooda('s', target_id='t', packet={'phase': 'prompt'}).escalated)

    def test_rule_update_preserves_unchanged_edges_and_denial_escalates(self):
        rule = SignalTriggerRule('a', 'demo', 'read', 'x', cooldown_ms=0)
        engine = SimpleNamespace(execute=lambda intent, **kw: ActionReceipt(intent.intent_id, False))
        trigger = SignalRuleTrigger([rule], engine=engine)
        first = trigger.evaluate({'phase': 'prompt'})[0]
        self.assertTrue(first.fired)  # fired retains its historical "attempted" meaning
        self.assertFalse(first.succeeded)
        self.assertFalse(first.verified)
        self.assertEqual(first.skipped_reason, 'action_denied')
        self.assertEqual(should_escalate({'phase': 'prompt'}, [first]), 'action_denied')
        trigger.update_rules([rule, replace(rule, rule_id='b')])
        self.assertEqual(trigger.evaluate({})[0].skipped_reason, 'no_edge')
        trigger.update_rules([replace(rule, operation='inspect')])
        self.assertTrue(trigger.evaluate({})[0].fired)
        self.assertNotIn('b', trigger._matched)
        success = SignalTriggerOutcome('a', True, True, execution_result=ActionReceipt(
            'ok', True, post_diff={'verified': True}))
        self.assertTrue(success.succeeded)
        self.assertFalse(success.verified)  # Router's no-expect default is not proof of a postcondition.
        checked = replace(success, execution_result=ActionReceipt(
            'ok', True, post_diff={'verified': True, 'expect_kind': 'equals'}))
        self.assertTrue(checked.verified)

    def test_target_inference_requires_unique_binding(self):
        with tempfile.TemporaryDirectory() as tmp, JizaiEngine(home=tmp, load_plugins=False) as eng:
            with self.assertRaises(ValueError):
                eng.step_ooda('missing', packet={})
            eng.register_target(target_id='a', signal_session_id='s')
            self.assertEqual(eng.step_ooda('s', packet={}).target_id, 'a')
            eng.register_target(target_id='b', signal_session_id='s')
            with self.assertRaises(ValueError):
                eng.step_ooda('s', packet={})

    def test_rule_update_allows_callback_query_and_stop_before_queued_execution(self):
        entered, updating, queried, release = (threading.Event() for _ in range(4))
        stopped = threading.Event()
        errors, stop_results = [], []
        rule = SignalTriggerRule('a', 'demo', 'read', 'x', edge_triggered=False, cooldown_ms=0)
        engine = SimpleNamespace(list_signal_rules=Mock(return_value=[rule]),
                                 poll_signal_session=Mock(return_value={}),
                                 escalation_advisor=None, audit_ledger=Mock())
        controller = OodaController(engine)

        def execute(intent, **kwargs):
            entered.set()
            updating.wait(2)
            controller.list_loops()
            queried.set()
            release.wait(2)
            return ActionReceipt(intent.intent_id, True)

        def step():
            try:
                controller.step('s', target_id='x', loop_key='loop')
            except RuntimeError as exc:
                errors.append(str(exc))

        def stop():
            stop_results.append(controller.stop_loop('loop'))
            stopped.set()

        engine.execute = Mock(side_effect=execute)
        controller.start_loop('loop', 's', target_id='x', interval_sec=60)
        worker = threading.Thread(target=step, daemon=True)
        stopper = threading.Thread(target=stop, daemon=True)
        try:
            self.assertTrue(entered.wait(1))
            trigger = controller._triggers['loop']
            original = trigger.update_rules

            def update(rules):
                updating.set()
                return original(rules)

            with patch.object(trigger, 'update_rules', side_effect=update):
                worker.start()
                self.assertTrue(updating.wait(1))
                stopper.start()
                self.assertTrue(queried.wait(.6), 'callback blocked by Controller/Trigger lock inversion')
                self.assertTrue(stopped.wait(.6), 'stop did not reach its bounded join')
                self.assertEqual(stop_results, ['stopping'])
        finally:
            release.set()
            for thread in (worker, stopper):
                if thread.ident is not None:
                    thread.join(.5)
        self.assertFalse(worker.is_alive())
        self.assertEqual(errors, ['OODA generation stopped'])
        engine.execute.assert_called_once()
        controller.close()

    def test_close_reports_errors_after_releasing_every_resource(self):
        with tempfile.TemporaryDirectory() as tmp:
            eng = JizaiEngine(home=tmp, load_plugins=False)
            source = Mock(tier='optional')
            source.close.side_effect = OSError('source close failed')
            sibling, other = Mock(tier='optional'), Mock(tier='optional')
            eng.open_signal_session(session_id='bad', extra_sources=(source, sibling))
            eng.open_signal_session(session_id='good', extra_sources=(other,))
            slot, cdp, process, visual = (Mock() for _ in range(4))
            slot.close.side_effect = RuntimeError('slot close failed')
            cdp.close.side_effect = OSError('cdp close failed')
            process.terminate.side_effect = OSError('process terminate failed')
            visual.close.side_effect = OSError('visual close failed')
            eng.state_slots['slot'] = slot
            eng.cdp_sessions['cdp'] = cdp
            eng.managed_processes['process'] = process
            eng.visual_runner = visual
            kernel_close = eng.kernel.close

            def close_kernel():
                for resource in (source, sibling, other, slot, cdp, visual):
                    resource.close.assert_called_once()
                process.terminate.assert_called_once()
                kernel_close()
                raise OSError('kernel close failed')

            try:
                with patch.object(eng.kernel, 'close', side_effect=close_kernel) as closed:
                    with self.assertRaises(ExceptionGroup) as raised:
                        eng.close()
                    closed.assert_called_once()
                self.assertEqual([str(exc) for exc in raised.exception.exceptions],
                                 ['source close failed', 'slot close failed', 'cdp close failed',
                                  'process terminate failed', 'visual close failed', 'kernel close failed'])
                for registry in (eng.signal_sessions, eng._signal_guards, eng.state_slots,
                                 eng.cdp_sessions, eng.managed_processes, eng.targets):
                    self.assertEqual(registry, {})
                self.assertFalse(eng.close_signal_session('bad'))
            finally:
                kernel_close()

    def test_slow_session_does_not_block_other_session_and_close_serializes(self):
        entered, release, closed = threading.Event(), threading.Event(), threading.Event()
        class Source:
            tier = 'optional'
            def poll(self, ts):
                entered.set(); release.wait(2); return []
            def capability_status(self): return {}
            def close(self): closed.set()
        with tempfile.TemporaryDirectory() as tmp, JizaiEngine(home=tmp, load_plugins=False) as eng:
            eng.open_signal_session(session_id='slow', extra_sources=(Source(),))
            fast = Source(); fast.poll = lambda ts: []
            eng.open_signal_session(session_id='fast', extra_sources=(fast,))
            t = threading.Thread(target=eng.poll_signal_session, args=('slow',)); t.start()
            self.assertTrue(entered.wait(1))
            done = threading.Event()
            fast_t = threading.Thread(target=lambda: (eng.poll_signal_session('fast'), done.set()))
            fast_t.start()
            try:
                self.assertTrue(done.wait(.5))
                closer = threading.Thread(target=eng.close_signal_session, args=('slow',)); closer.start()
                self.assertFalse(closed.wait(.05))
            finally:
                release.set(); t.join(2); fast_t.join(2)
            closer.join(2)
            with self.assertRaises(KeyError): eng.poll_signal_session('slow')

    def test_background_advisor_single_flight_stop_discards_late_result(self):
        entered, release = threading.Event(), threading.Event()
        calls = []
        class Advisor:
            def advise(self, packet):
                calls.append(packet); entered.set(); release.wait(3)
                return EscalationDecision(packet.packet_id, 'test', intents=(ActionIntent('late', 'demo', 'read', 'x'),))
        with tempfile.TemporaryDirectory() as tmp, JizaiEngine(home=tmp, load_plugins=False) as eng:
            eng.escalation_advisor = Advisor()
            eng.poll_signal_session = Mock(return_value={'phase': 'prompt'})
            eng.execute = Mock()
            eng.start_ooda_loop('loop', 's', target_id='x', interval_sec=.01)
            self.assertTrue(entered.wait(1))
            time.sleep(.08)
            self.assertGreater(eng.poll_signal_session.call_count, 2)
            begin = time.monotonic()
            try:
                self.assertEqual(eng.stop_ooda_loop('loop'), 'stopping')
                self.assertLess(time.monotonic() - begin, .8)
                self.assertFalse(eng.ooda.advisor_available)
            finally:
                release.set()
            deadline = time.monotonic() + 2
            while eng.list_ooda_loops() and time.monotonic() < deadline: time.sleep(.01)
            eng.execute.assert_not_called()
            self.assertEqual(len(calls), 1)
            self.assertEqual(eng.list_ooda_loops(), [])

    def test_dry_run_preserves_completed_async_decision_and_fingerprint(self):
        for failed in (False, True):
            with self.subTest(failed=failed):
                rule = SignalTriggerRule('r', 'demo', 'read', 'x')
                engine = SimpleNamespace(list_signal_rules=Mock(return_value=[]),
                    poll_signal_session=Mock(return_value={'phase': 'prompt'}),
                    escalation_advisor=Mock(), audit_ledger=Mock(), execute=Mock(),
                    save_signal_rule=Mock(), delete_signal_rule=Mock(), get_signal_rule=Mock(return_value=rule))
                def advise(packet):
                    if failed:
                        raise OSError('async failed')
                    return EscalationDecision(packet.packet_id, 'test',
                        intents=(ActionIntent('late', 'demo', 'read', 'x'),),
                        patches=(PolicyPatch('upsert', 'r', rule_payload=rule.to_dict()),
                                 PolicyPatch('delete', 'r', action='delete')))
                engine.escalation_advisor.advise.side_effect = advise
                controller = OodaController(engine)
                try:
                    controller.start_loop('loop', 's', target_id='x', interval_sec=60,
                                          allow_patch_persist=True)
                    deadline = time.monotonic() + 1
                    while controller._inflight is None and time.monotonic() < deadline:
                        time.sleep(.001)
                    flight = controller._inflight
                    self.assertIsNotNone(flight)
                    self.assertTrue(flight['done'].wait(1))
                    fingerprints = dict(controller._fingerprints)
                    options = dict(target_id='x', loop_key='loop', allow_patch_persist=True)
                    preview = controller.step('s', packet={'phase': 'streaming'}, dry_run=True, **options)
                    self.assertIs(controller._inflight, flight)
                    self.assertEqual(controller._fingerprints, fingerprints)
                    self.assertIsNone(preview.escalation_decision)
                    engine.execute.assert_not_called()
                    engine.save_signal_rule.assert_not_called()
                    engine.delete_signal_rule.assert_not_called()
                    result = controller.step('s', packet={'phase': 'prompt'}, **options)
                    self.assertIsNone(controller._inflight)
                    engine.escalation_advisor.advise.assert_called_once()
                    completed = [call.args[1] for call in engine.audit_ledger.append.call_args_list
                                 if call.args[0] == 'ooda_escalation' and call.args[1].get('async_completed')]
                    self.assertEqual(len(completed), 1)
                    self.assertEqual(completed[0]['reason'], 'blocked_yield')
                    if failed:
                        self.assertIn('async failed', completed[0]['errors'][0])
                        self.assertIn('async failed', result.errors[0])
                        engine.execute.assert_not_called()
                    else:
                        self.assertEqual(completed[0]['errors'], [])
                        engine.execute.assert_called_once()
                        engine.save_signal_rule.assert_called_once()
                        engine.delete_signal_rule.assert_called_once_with('r')
                        self.assertEqual(result.applied_patches, ('upsert', 'delete'))
                finally:
                    controller.close()

    def test_stop_during_rule_prevents_remaining_rules_and_advisor(self):
        for mode in ('stop_loop', 'close', 'sync_close'):
            with self.subTest(mode=mode):
                rules = [SignalTriggerRule(name, 'demo', 'read', 'x') for name in ('first', 'second')]
                engine = SimpleNamespace(list_signal_rules=Mock(return_value=rules),
                    poll_signal_session=Mock(return_value={'phase': 'prompt'}),
                    escalation_advisor=Mock(), audit_ledger=Mock())
                controller = OodaController(engine)
                captured = []
                def execute(intent, **kwargs):
                    captured.append(next(iter(controller._triggers.values())))
                    if mode == 'stop_loop':
                        controller.stop_loop('loop')
                    else:
                        controller.close()
                    return ActionReceipt(intent.intent_id, False)
                engine.execute = Mock(side_effect=execute)
                try:
                    if mode == 'sync_close':
                        result = controller.step('s', target_id='x')
                        self.assertEqual(result.errors, ())
                        self.assertEqual(len(result.trigger_outcomes), 1)
                    else:
                        # Keep the lock until the job reference is captured.
                        with controller._lock:
                            controller.start_loop('loop', 's', target_id='x', interval_sec=60)
                            job = controller._loops['loop']
                        job[2].join(1)
                        self.assertFalse(job[2].is_alive())
                        self.assertEqual(job[0]['error_count'], 0)
                    engine.execute.assert_called_once()
                    engine.escalation_advisor.advise.assert_not_called()
                    self.assertIsNone(controller._inflight)
                    self.assertNotIn('second', captured[0]._matched)
                    self.assertNotIn('second', captured[0]._fired_at)
                    self.assertEqual([call.args[0] for call in engine.audit_ledger.append.call_args_list],
                                     ['ooda_rule_fire'])
                finally:
                    controller.close()

    def test_stop_before_dispatch_does_not_reserve_rule_state(self):
        rule = SignalTriggerRule('r', 'demo', 'read', 'x')
        engine = SimpleNamespace(execute=Mock())
        trigger = SignalRuleTrigger([rule], engine=engine)
        self.assertEqual(trigger.evaluate({}, should_stop=Mock(side_effect=[False, True])), [])
        engine.execute.assert_not_called()
        self.assertEqual(trigger._matched, {})
        self.assertEqual(trigger._fired_at, {})


if __name__ == '__main__':
    unittest.main()
