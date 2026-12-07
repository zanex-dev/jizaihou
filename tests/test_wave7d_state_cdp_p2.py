"""Wave 7D-2: real state slots, loopback CDP/JRP, and thread-owned trace cleanup."""
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

from jizaihou.backends.mock_actuation import MockWindowCanvasBackend
from jizaihou.core.contracts import ActionIntent, OriginTrust
from jizaihou.engine import JizaiEngine
from jizaihou.protocol.cdp_bridge import CdpVirtualStateSlot, PersistentCdpSession
from jizaihou.protocol.jrp import JrpLoopbackClient, JrpProtocolError, JrpSlotServer, Tier0RealityProtocolDriver
from jizaihou.router import ChannelWaterfallRouter
from jizaihou.state import LiveStateSlot, ObjectAddressError, ReadOnlyAddressError, WhatWritesTracer
from tests.test_cdp_bridge import _MockCdpServer


class TestWave7dStateCdpP2(unittest.TestCase):
    def test_scan_sentinel_distinguishes_omitted_null_and_scalar(self):
        slot = LiveStateSlot('scan', {'nil': None, 'number': 1, 'flag': True})
        self.addCleanup(slot.close)
        self.assertEqual(slot.scan_first()['count'], 3)
        for value, expected in ((None, 'nil'), (1, 'number'), (True, 'flag')):
            with self.subTest(value=value):
                self.assertEqual([c['path'] for c in slot.scan_first(value=value)['candidates']], [expected])
        slot.scan_first()
        with self.assertRaises(ValueError):
            slot.scan_next()
        self.assertEqual(slot.scan_next(value=None)['candidates'][0]['path'], 'nil')

    def test_integer_key_undo_redo_and_failed_restore_preserve_history(self):
        slot = LiveStateSlot('keys', {'d': {'1': 'string'}})
        self.addCleanup(slot.close)
        slot.mutate(path='d[1]', value='created')
        slot.mutate(path='d[1]', value='changed')
        self.assertTrue(slot.undo()['undone'])
        self.assertEqual(slot.root['d'][1], 'created')
        self.assertTrue(slot.undo()['undone'])
        self.assertEqual(slot.root['d'], {'1': 'string'})
        self.assertTrue(slot.redo()['redone'])
        self.assertEqual(slot.root['d'][1], 'created')
        self.assertTrue(slot.redo()['redone'])
        self.assertEqual(slot.root['d'][1], 'changed')

        class RefusesDelete(dict):
            def __delitem__(self, key):
                raise TypeError('deletion blocked')

        blocked = LiveStateSlot('blocked', {'d': RefusesDelete()})
        self.addCleanup(blocked.close)
        blocked.mutate(path='d[2]', value='keep')
        rev = blocked.rev
        with self.assertRaises((TypeError, ObjectAddressError)):
            blocked.undo()
        self.assertEqual(blocked.rev, rev)
        self.assertTrue(blocked.can_undo)
        self.assertFalse(blocked.can_redo)
        self.assertEqual(blocked.root['d'][2], 'keep')

    def test_promoted_alias_resolves_and_readonly_cannot_be_bypassed(self):
        with tempfile.TemporaryDirectory() as tmp:
            backend = MockWindowCanvasBackend()
            with JizaiEngine(home=tmp, load_plugins=False, capture_backend=backend, input_backend=backend) as engine:
                slot = engine.register_state_slot('world', {'player': {'hp': 10}})
                result = engine.promote_scanned_address('world', 'player.hp', name='health')
                self.assertTrue(result['registered_in_live_slot'])
                self.assertEqual(slot.inspect('@health')['value'], 10)
                slot.mutate(path='health', value=20)
                self.assertEqual(slot.root['player']['hp'], 20)
                engine.promote_scanned_address('world', 'player.hp', name='health', writable=False)
                for path in ('@health', 'player.hp', 'player', '.'):
                    with self.subTest(path=path), self.assertRaises(ReadOnlyAddressError):
                        slot.mutate(path=path, value=0)
                loaded = LiveStateSlot('loaded', slot.root, table={'addresses': [result['entry']]})
                self.addCleanup(loaded.close)
                self.assertEqual(loaded.inspect('@health')['value'], 20)
                loaded.register_table_entry({'name': 'old', 'path': 'player.hp', 'runtime_hint': 'js/node'})
                self.assertEqual(loaded.inspect('@old')['value'], 20)

    def test_cdp_common_state_calls_via_engine_and_jrp(self):
        cdp = _MockCdpServer(inject_events_per_call=0)
        cdp.state['nil'] = None
        cdp.start()
        self.addCleanup(cdp.stop)
        with tempfile.TemporaryDirectory() as tmp:
            backend = MockWindowCanvasBackend()
            with JizaiEngine(home=tmp, load_plugins=False, capture_backend=backend, input_backend=backend) as engine:
                slot = engine.mount_cdp_slot('cdp', cdp.ws_url)
                self.assertEqual(slot.table, {})
                for operation, params, count in (
                    ('state_table', {}, None),
                    ('state_heap_find', {'class_name': 'Actor', 'module_filter': ''}, 2),
                    ('state_heap_find', {'class_name': 'Actor', 'module_filter': 'missing'}, 0),
                    ('state_heap_find', {'class_name': 'Actor', 'module_filter': 'GlobalThis'}, 0),
                    ('state_scan_first', {'min_value': 60, 'max_value': 110, 'value_type': 'NUMBER'}, 1),
                    ('state_scan_first', {'value': None}, 1),
                    ('state_scan_first', {'include_heap_class': 'Actor', 'module_filter': 'globalThis',
                                          'min_value': 60, 'max_value': 130}, 3),
                ):
                    with self.subTest(operation=operation, params=params):
                        receipt = engine.execute(ActionIntent(intent_id='cdp-common', domain='reality',
                                                              operation=operation, target='cdp', params=params))
                        self.assertTrue(receipt.ok, receipt.error)
                        if count is not None:
                            self.assertEqual(receipt.output['count'], count)
                for bad in (True, '60', [], float('nan')):
                    with self.subTest(bound=bad), self.assertRaises((TypeError, ValueError)):
                        slot.scan_first(min_value=bad)
                self.assertEqual(slot.scan_first(min_value=0, max_value=0)['count'], 0)
                self.assertEqual(slot.scan_first(value_type='bool')['candidates'][0]['path'], 'config.godMode')
                self.assertEqual(slot.scan_first(predicate=lambda value: value == 'sword')['count'], 1)
                with self.assertRaises(TypeError):
                    JrpSlotServer(object(), auto_announce=False)
                with JrpSlotServer(slot, auth_token='wave7d', auto_announce=False) as server:
                    client = JrpLoopbackClient()
                    self.assertEqual(client.table(server.endpoint, auth_token='wave7d')['table'], {})
                    self.assertEqual(client.heap_find(server.endpoint, 'Actor', module_filter='missing',
                                                     auth_token='wave7d')['count'], 0)
                    scan = client.scan_first(server.endpoint, min_value=60, max_value=110,
                                             value_type='number', auth_token='wave7d')
                    self.assertEqual([c['path'] for c in scan['candidates']], ['player.hp'])
                    with JrpSlotServer(slot, access_mode='inspect_only', auto_announce=False) as readonly:
                        calls = cdp.call_count
                        with self.assertRaises(JrpProtocolError) as caught:
                            client.heap_find(readonly.endpoint, 'Actor')
                        self.assertEqual(caught.exception.code, -32004)
                        self.assertEqual(cdp.call_count, calls)
                        self.assertEqual(client.scan_first(readonly.endpoint, value=None)['count'], 1)

    def test_heap_scan_write_is_blocked_before_local_and_remote_dispatch(self):
        cdp = _MockCdpServer(inject_events_per_call=0)
        cdp.start()
        self.addCleanup(cdp.stop)
        slot = CdpVirtualStateSlot('guarded', PersistentCdpSession(cdp.ws_url))
        with JrpSlotServer(slot, auth_token='wave7d', auto_announce=False) as server:
            router = ChannelWaterfallRouter((Tier0RealityProtocolDriver(slots={'guarded': slot}),))
            uppercase = router.policy_gate.evaluate(ActionIntent(
                intent_id='uppercase-scan', domain='reality', operation='STATE_SCAN_FIRST',
                origin_trust=OriginTrust.UNTRUSTED_EXTERNAL, params={'include_heap_class': 'Actor'}))
            self.assertFalse(uppercase.allowed)
            for target in ('guarded', server.endpoint):
                for origin, tags in ((OriginTrust.UNTRUSTED_EXTERNAL, ()),
                                     (OriginTrust.USER_VERIFIED, ('external_page',))):
                    for selector in ('Actor', None, False, 0, [], {}):
                        with self.subTest(target=target, origin=origin, selector=selector):
                            protected = {'hp': 999, 'owner': 'existing'}
                            cdp.heap = {'victim_0': protected}
                            calls = cdp.call_count
                            denied = router.route(ActionIntent(
                                intent_id='heap-scan-denied', domain='reality', operation='state_scan_first',
                                target=target, origin_trust=origin, taint_tags=tags,
                                params={'include_heap_class': selector, 'mount_prefix': 'victim',
                                        'min_value': 60, 'auth_token': 'wave7d'}))
                            self.assertFalse(denied.ok)
                            self.assertFalse(denied.pre_guard_passed)
                            self.assertEqual(cdp.call_count, calls)
                            self.assertIs(cdp.heap['victim_0'], protected)
                            self.assertEqual(cdp.heap, {'victim_0': {'hp': 999, 'owner': 'existing'}})
                for params in ({'min_value': 60}, {'include_heap_class': '', 'min_value': 60}):
                    read = router.route(ActionIntent(
                        intent_id='readonly-scan', domain='reality', operation='state_scan_first',
                        target=target, origin_trust=OriginTrust.UNTRUSTED_EXTERNAL,
                        params={**params, 'auth_token': 'wave7d'}))
                    self.assertTrue(read.ok, read.error)
                    self.assertEqual(read.output['count'], 1)
                allowed = router.route(ActionIntent(
                    intent_id='trusted-heap-scan', domain='reality', operation='state_scan_first',
                    target=target, origin_trust=OriginTrust.USER_VERIFIED,
                    params={'include_heap_class': 'Actor', 'mount_prefix': 'authorized',
                            'min_value': 60, 'auth_token': 'wave7d'}))
                self.assertTrue(allowed.ok, allowed.error)
                self.assertEqual(allowed.output['count'], 3)
                self.assertEqual(cdp.heap['victim_0'], {'hp': 999, 'owner': 'existing'})

    def test_profile_timeout_restores_owner_without_touching_timer_profiler(self):
        tracer = WhatWritesTracer()
        previous = sys.getprofile()
        owner_profile = lambda frame, event, arg: None
        timer_profile = lambda frame, event, arg: None
        timer_result = []
        fired = threading.Event()
        original_timeout = tracer._on_timeout

        def timeout(*args):
            sys.setprofile(timer_profile)
            try:
                original_timeout(*args)
                timer_result.append(sys.getprofile())
            finally:
                sys.setprofile(None)
                fired.set()

        try:
            sys.setprofile(owner_profile)
            with patch.object(tracer, '_acquire_monitoring_tool_id', return_value=None), \
                    patch.object(tracer, '_on_timeout', side_effect=timeout):
                tracer.start({'value': 1}, duration_sec=0.05)
                self.assertTrue(fired.wait(2))
                self.assertIs(sys.getprofile(), owner_profile)
                self.assertEqual(timer_result, [timer_profile])
                self.assertFalse(tracer.is_active)
                tracer.stop()
                self.assertIs(sys.getprofile(), owner_profile)
        finally:
            tracer.close()
            sys.setprofile(previous)

    def test_foreign_stop_and_stale_timeout_preserve_profile_ownership(self):
        tracer = WhatWritesTracer()
        previous = sys.getprofile()
        owner_profile = lambda frame, event, arg: None
        foreign_profile = lambda frame, event, arg: None
        observed = []

        def stop_elsewhere():
            sys.setprofile(foreign_profile)
            try:
                tracer.stop()
                observed.append(sys.getprofile())
            finally:
                sys.setprofile(None)

        try:
            sys.setprofile(owner_profile)
            with patch.object(tracer, '_acquire_monitoring_tool_id', return_value=None):
                tracer.start({'value': 1})
                old_deadline = tracer._deadline
                tracer.stop()
                tracer.start({'value': 2})
                tracer._on_timeout(old_deadline)
                self.assertTrue(tracer.is_active)
                worker = threading.Thread(target=stop_elsewhere)
                worker.start()
                worker.join(2)
                self.assertFalse(worker.is_alive())
                self.assertEqual(observed, [foreign_profile])
                self.assertIs(sys.getprofile(), owner_profile)
                self.assertFalse(tracer.is_active)
        finally:
            tracer.close()
            sys.setprofile(previous)

    def test_timeout_during_installation_does_not_revive_hooks(self):
        tracer = WhatWritesTracer()
        self.addCleanup(tracer.close)
        real_start = threading.Timer.start

        def start_and_expire(timer):
            real_start(timer)
            timer.join(2)
            self.assertFalse(timer.is_alive())

        acquire = tracer._acquire_monitoring_tool_id
        for fallback in (False, True):
            with self.subTest(fallback=fallback), patch.object(threading.Timer, 'start', start_and_expire), \
                    patch.object(tracer, '_acquire_monitoring_tool_id', side_effect=lambda: None if fallback else acquire()):
                previous = sys.getprofile()
                started = tracer.start({'value': 1}, duration_sec=0.01)
                self.assertFalse(started['active'])
                self.assertFalse(tracer.is_active)
                self.assertIs(sys.getprofile(), previous)
                if not fallback:
                    self.assertIsNone(sys.monitoring.get_tool(started['tool_id']))


if __name__ == '__main__':
    unittest.main()
