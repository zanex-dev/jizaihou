"""Wave 7E-3: replay permissions, revoked freezes and uncertain/container state."""
import copy
import threading
import unittest
from types import MappingProxyType
from unittest.mock import Mock, patch

from jizaihou.state import (
    HeapScannerEngine, LiveStateSlot, ObjectAddressError, ReadOnlyAddressError,
    RevisionConflictError, WhatWritesTracer,
)


class TestStateConsistency(unittest.TestCase):
    def test_history_rechecks_current_permissions_without_consuming_records(self):
        cases = [
            ({'path': 'cfg.items', 'value': [2]}, 'cfg.items'),
            ({'path': 'cfg.items', 'value': [2]}, None),
            ({'path': 'cfg.items', 'value': [2]}, 'cfg'),
            ({'path': 'cfg.items', 'value': [2]}, "['cfg'].items[-1]"),
            ({'path': '.', 'value': {'cfg': {'items': [2]}}}, 'cfg.items'),
            ({'path': 'cfg.items', 'command': 'clear'}, 'cfg.items[0]'),
            ({'path': 'cfg.new', 'value': 2}, 'cfg.new'),
            ({'path': '@mounted.items', 'value': [2]}, 'heap.mounted.items[0]'),
        ]
        for mutation, locked in cases:
            for replay in ('undo', 'redo'):
                with self.subTest(mutation=mutation, replay=replay):
                    slot = LiveStateSlot('history', {'cfg': {'items': [1]}})
                    self.addCleanup(slot.close)
                    slot.mount_heap_object('mounted', slot.root['cfg'])
                    slot.mutate(**mutation)
                    if replay == 'redo':
                        slot.undo()
                    permission = {'name': 'cfg.items'} if locked is None else {'name': 'lock', 'path': locked}
                    slot.register_table_entry({**permission, 'writable': False})
                    before = copy.deepcopy(slot.root), slot.rev, list(slot._undo_stack), list(slot._redo_stack)
                    with self.assertRaises(ReadOnlyAddressError):
                        getattr(slot, replay)()
                    self.assertEqual((slot.root, slot.rev, list(slot._undo_stack), list(slot._redo_stack)), before)
                    slot.register_table_entry({**permission, 'writable': True})
                    self.assertTrue(getattr(slot, replay)()['ok'])

    def test_revoked_freeze_skips_reads_already_in_flight_and_queued_writes(self):
        for stage in ('read', 'write'):
            for action in ('unfreeze', 'remove_path', 'replace', 'close', 'reopen'):
                with self.subTest(stage=stage, action=action):
                    entered, release = threading.Event(), threading.Event()
                    calls = 0
                    def dispatch(fn):
                        nonlocal calls
                        if threading.current_thread() is not threading.main_thread():
                            calls += 1
                            if calls == (1 if stage == 'read' else 2):
                                entered.set()
                                if not release.wait(3):
                                    raise TimeoutError('freeze dispatch barrier')
                        return fn()
                    audit = Mock()
                    slot = LiveStateSlot('freeze', {'value': 9, 'other': 0},
                                         dispatch_hook=dispatch, audit_callback=audit)
                    self.addCleanup(slot.close)
                    freezer = slot.freezer
                    restart = freezer._ensure_started_locked
                    with patch.object(freezer, '_ensure_started_locked'):
                        # Exercise fixed writes and clamp writes through the same barrier.
                        kwargs = {'value': 9} if stage == 'read' else {'min_value': 9}
                        old = freezer.add_freeze('value', rule_id='same', **kwargs)
                        old._next_run_mono = 0
                        slot.root['value'] = 0
                        worker = threading.Thread(target=freezer.tick_once)
                        worker.start()
                        try:
                            self.assertTrue(entered.wait(3))
                            if action == 'unfreeze':
                                slot.unfreeze('same')
                            elif action == 'remove_path':
                                freezer.remove_freeze('value')
                            elif action == 'replace':
                                freezer.add_freeze('value', value=0, rule_id='same')
                            else:
                                freezer.close()
                                if action == 'reopen':
                                    freezer.add_freeze('other', value=0, rule_id='new')
                                    with patch.object(freezer, '_run_loop'):
                                        with freezer._lock:
                                            restart()
                            rev = slot.rev
                        finally:
                            release.set()
                            worker.join(3)
                        self.assertFalse(worker.is_alive())
                        self.assertFalse(old.active)
                        self.assertEqual((slot.root['value'], slot.rev, old.applied_count), (0, rev, 0))
                        audit.assert_not_called()

    def test_partial_assignment_failure_invalidates_revision_and_preserves_undo(self):
        for error, record in ((RuntimeError('setter failed'), True),
                              (TypeError('partial type failure'), False),
                              (KeyboardInterrupt('interrupted'), False)):
            class Host:
                def __init__(self):
                    self._value = 0
                    self.other = 0
                @property
                def value(self):
                    return self._value
                @value.setter
                def value(self, value):
                    self._value = value
                    raise error
            audit = Mock(side_effect=ValueError('audit failed'))
            slot = LiveStateSlot('setter', Host(), audit_callback=audit)
            self.addCleanup(slot.close)
            slot.mutate(path='other', value=1)
            slot.mutate(path='other', value=2)
            slot.undo()
            undo, rev = list(slot._undo_stack), slot.rev
            slot.mutate(path='value', value=5, dry_run=True)
            self.assertEqual(slot.root.value, 0)
            with self.assertLogs('jizaihou.state.live_slot', level='ERROR') as logs:
                with self.assertRaises(type(error)) as caught:
                    slot.mutate(path='value', value=5, expected_rev=rev, record_undo=record)
            self.assertIs(caught.exception, error)
            self.assertEqual((slot.root.value, slot.rev), (5, rev + 1))
            self.assertEqual(list(slot._undo_stack), undo)
            self.assertFalse(slot.can_redo)
            self.assertIn('uncertain', ' '.join(logs.output))
            self.assertEqual(audit.call_args.args[1]['status'], 'uncertain')
            self.assertIn('Failure audit callback raised ValueError', error.__notes__)
            with self.assertRaises(RevisionConflictError):
                slot.mutate(path='other', value=3, expected_rev=rev)

    def test_container_assignment_failures_are_uncertain(self):
        failure = RuntimeError('partial container write')
        class PartialDict(dict):
            def __setitem__(self, key, value):
                super().__setitem__(key, value)
                raise failure
        class PartialList(list):
            def __setitem__(self, key, value):
                super().__setitem__(key, value)
                raise failure
        for target, path, key in ((PartialDict(a=1), "target['a']", 'a'),
                                  (PartialList([1]), 'target[0]', 0)):
            audit = Mock()
            slot = LiveStateSlot('container', {'target': target}, audit_callback=audit)
            self.addCleanup(slot.close)
            with self.assertLogs('jizaihou.state.live_slot', level='ERROR'):
                with self.assertRaises(RuntimeError) as caught:
                    slot.mutate(path=path, value=2)
            self.assertIs(caught.exception, failure)
            self.assertEqual((target[key], slot.rev, slot.history_depth), (2, 2, 0))
            self.assertEqual(audit.call_args.args[1]['rev'], 2)

    def test_invalid_assignment_never_advances_revision(self):
        audit = Mock()
        slot = LiveStateSlot('invalid', {'items': [1], 'fixed': (1,), 'scalar': 1,
                                       'map': MappingProxyType({'a': 1})}, audit_callback=audit)
        self.addCleanup(slot.close)
        for path in (None, '_private', 'missing.child', 'items[9]', 'fixed[0]', 'map.a', 'scalar.x'):
            with self.subTest(path=path), self.assertRaises((TypeError, ObjectAddressError)):
                slot.mutate(path=path, value=9)
            self.assertEqual(slot.rev, 1)
            self.assertFalse(slot.can_undo)
        audit.assert_not_called()

    def test_scanner_and_live_tracer_detect_in_place_container_changes(self):
        cycle = []
        cycle.append(cycle)
        root = {'items': [1], 'mapping': {'a': 1}, 'cycle': cycle,
                'nested': ({'values': [1]},), 'set': {1}, 'bytes': bytearray(b'a')}
        scanner = HeapScannerEngine()
        scanner.scan_first(root, max_depth=1)
        tracer = WhatWritesTracer()
        self.addCleanup(tracer.close)
        tracer.start(root, watch_paths=[f'root.{key}' for key in root], module_filter=__name__)
        def change():
            root['items'].append(2)
            root['mapping']['a'] = 2
            root['mapping']['b'] = 3
            root['cycle'].append(2)
            root['nested'][0]['values'].append(2)
            root['set'].add(2)
            root['bytes'][0] = 98
        change()
        report = tracer.stop()
        event = next(e for e in report['events'] if e['func_name'] == 'change')
        self.assertEqual(set(event['mutated_paths']), {f'root.{key}' for key in root})
        self.assertEqual(event['mutations']['root.items'], {'before': [1], 'after': [1, 2]})
        changed = scanner.scan_next(root.__getitem__, mode='changed')
        self.assertEqual({c['path'] for c in changed}, set(root))
        self.assertEqual({c['path'] for c in scanner.scan_next(root.__getitem__, mode='unchanged')}, set(root))

    def test_snapshots_bound_large_and_deep_containers(self):
        deep = []
        for _ in range(2000):
            deep = [deep]
        root = {'wide': [list(range(10000))] * 10000, 'deep': deep,
                'bytes': bytearray(10000), 'mapping': {str(i): i for i in range(10000)},
                'set': set(range(10000))}
        scanner = HeapScannerEngine()
        scanner.scan_first(root, max_depth=1)
        tracer = WhatWritesTracer()
        self.addCleanup(tracer.close)
        tracer.start(root, watch_paths=[f'root.{key}' for key in root], module_filter=__name__)
        before = tracer._read_snapshot()
        self.assertLess(len(repr(before)), 20000)
        self.assertEqual(tracer._diff_snapshots(before, tracer._read_snapshot()), {})
        root['wide'][0][0] = -1
        root['deep'].append(1)
        root['bytes'].append(1)
        root['mapping']['0'] = -1
        root['set'].add(-1)
        self.assertEqual(set(tracer._diff_snapshots(before, tracer._read_snapshot())),
                         {f'root.{key}' for key in root})
        tracer.stop()
        self.assertEqual({c['path'] for c in scanner.scan_next(root.__getitem__, mode='changed')}, set(root))


if __name__ == '__main__':
    unittest.main()
