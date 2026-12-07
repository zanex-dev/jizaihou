"""Wave 7C contracts, using event barriers and mock desktop/Blender endpoints."""
import dataclasses
import json
from pathlib import Path
import queue
import socket
import sys
import tempfile
import threading
import time
import types
import unittest
from unittest.mock import Mock, patch

from jizaihou.analyzer import (
    BaseCommandEntry, JizaiTrainerTable, StateAddressEntry,
    export_jct_bundle, load_jct_bundle, rebind_bundle_to_table,
)
from jizaihou.backends.mock_actuation import MockWindowCanvasBackend
from jizaihou.channels.tier3_visual import RgbaFrame
from jizaihou.launcher import JrpAdapterEmitter
from jizaihou.state import LiveStateSlot, RevisionConflictError
from jizaihou.vision.patch_matcher import AnchorCatalog
from jizaihou.vision.workflow_runner import VisualAnchorRunner, VisualStepRule


class TestWave7cStateAndBounds(unittest.TestCase):
    def test_non_string_paths_never_select_root(self):
        slot = LiveStateSlot('paths', {'value': 1})
        self.addCleanup(slot.close)
        for bad in (None, 123, False, [], {}, b'value'):
            for operation in (lambda: slot.mutate(path=bad, value=0),
                              lambda: slot.inspect(bad),
                              lambda: slot.freeze(bad, value=0),
                              lambda: slot.watch('value', 'eq', 1, action_path=bad, action_value=0)):
                with self.subTest(path=bad), self.assertRaises((TypeError, ValueError)):
                    operation()
        self.assertEqual(slot.root, {'value': 1})
        self.assertEqual(slot.rev, 1)
        self.assertIn('None', slot.inspect_many([None])['errors'])
        for root in ('', '.', '  '):
            self.assertEqual(slot.inspect(root)['value'], {'value': 1})
        slot.mutate(path='', value={'value': 2})
        slot.undo()
        self.assertEqual(slot.root, {'value': 1})
        callable_root = Mock()
        with self.assertRaises(ValueError):
            LiveStateSlot('callable', callable_root).mutate(command=' ')
        callable_root.assert_not_called()

    def test_partial_command_failure_invalidates_revision_and_is_audited(self):
        failure = RuntimeError('partial command')
        class Host:
            value = 0
            def fail(self):
                self.value = 1
                raise failure
        callback = Mock()
        slot = LiveStateSlot('failure', Host(), audit_callback=callback)
        self.addCleanup(slot.close)
        for record_undo in (True, False):
            rev = slot.rev
            with self.assertLogs('jizaihou.state.live_slot', level='ERROR') as audit:
                with self.assertRaises(RuntimeError) as caught:
                    slot.mutate(command='fail', expected_rev=rev, record_undo=record_undo)
            self.assertIs(caught.exception, failure)
            self.assertEqual(slot.rev, rev + 1)
            self.assertIn('uncertain', ' '.join(audit.output))
            self.assertEqual(slot.root.value, 1)
            with self.assertRaises(RevisionConflictError):
                slot.mutate(command='fail', expected_rev=rev)
            self.assertEqual(callback.call_args.args[1]['status'], 'uncertain')
            callback.side_effect = ValueError('audit unavailable')
        self.assertIn('Failure audit callback raised ValueError', failure.__notes__)

    def test_watch_removal_and_replacement_during_read_skip_old_write(self):
        for command in (False, True):
            with self.subTest(command=command):
                slot = LiveStateSlot('watch', {'ready': 1, 'value': 0})
                freezer = slot.freezer
                entered, release = threading.Event(), threading.Event()
                inspect = slot.inspect
                def slow_read(path):
                    result = inspect(path)
                    if path == 'ready':
                        entered.set()
                        self.assertTrue(release.wait(3))
                    return result
                with patch.object(freezer, '_ensure_started_locked'):
                    old = freezer.add_watch('ready', 'eq', 1, action_path='' if command else 'value', rule_id='same',
                                            **({'action_command': 'clear'} if command else {'action_value': 9}))
                    try:
                        with patch.object(slot, 'inspect', side_effect=slow_read), patch.object(slot, 'mutate', wraps=slot.mutate) as mutate:
                            worker = threading.Thread(target=freezer.tick_once)
                            worker.start()
                            self.assertTrue(entered.wait(3))
                            if not command:
                                self.assertIs(freezer.remove_watch('same'), old)
                            freezer.add_watch('ready', 'eq', 0, action_path='value', action_value=2, rule_id='same')
                            release.set()
                            worker.join(3)
                            self.assertFalse(worker.is_alive())
                            mutate.assert_not_called()
                        self.assertFalse(old.active)
                        self.assertEqual(old.trigger_count, 0)
                        self.assertEqual(slot.root['value'], 0)
                    finally:
                        release.set()
                        slot.close()

    def test_removed_watch_already_queued_for_slot_dispatch_cannot_write(self):
        pending = queue.Queue()
        def dispatch(fn):
            if threading.current_thread() is threading.main_thread():
                return fn()
            done = queue.Queue()
            pending.put((fn, done))
            return done.get(timeout=3)
        slot = LiveStateSlot('queued-watch', {'ready': 1, 'value': 0}, dispatch_hook=dispatch)
        self.addCleanup(slot.close)
        freezer = slot.freezer
        with patch.object(freezer, '_ensure_started_locked'):
            freezer.add_watch('ready', 'eq', 1, action_path='value', action_value=9, rule_id='queued')
        worker = threading.Thread(target=freezer.tick_once)
        worker.start()
        try:
            for index in range(3):
                fn, done = pending.get(timeout=3)
                if index == 2:
                    freezer.remove_watch('queued')
                done.put(fn())
        finally:
            worker.join(3)
        self.assertFalse(worker.is_alive())
        self.assertEqual(slot.root['value'], 0)
        self.assertEqual(slot.rev, 1)

    def test_visual_cancel_during_capture_or_action_is_honest_and_skips_remaining_actions(self):
        for stage in ('capture_window', 'click', 'hotkey'):
            with self.subTest(stage=stage), tempfile.TemporaryDirectory() as tmp:
                backend = MockWindowCanvasBackend()
                backend.register_window(1, 8, 8)
                catalog = AnchorCatalog(Path(tmp))
                icon = RgbaFrame(2, 2, bytes((255, 255, 255, 255, 0, 0, 0, 255, 255, 0, 0, 255, 0, 255, 0, 255)))
                catalog.register_bytes('target', icon.to_png())
                backend.paste_frame(1, icon, 2, 2)
                runner = VisualAnchorRunner(catalog, backend, backend)
                on_trigger = Mock()
                entered, release = threading.Event(), threading.Event()
                original = getattr(backend, stage)
                def blocked(*args, **kwargs):
                    entered.set()
                    self.assertTrue(release.wait(3))
                    return original(*args, **kwargs)
                try:
                    with patch.object(backend, stage, side_effect=blocked):
                        rule = VisualStepRule(hwnd=1, target_anchor='target', hotkey='ctrl+s', type_text='late')
                        runner.schedule_watch('job', rule, interval_sec=1, on_trigger=on_trigger)
                        self.assertTrue(entered.wait(3))
                        stopped = runner.cancel_job('job', timeout_sec=0)
                        with self.assertRaises(ValueError):
                            runner.schedule_watch('job', rule, interval_sec=1)
                        release.set()
                        final = runner.cancel_job('job')
                    self.assertEqual(stopped['status'], 'stopping')
                    self.assertEqual(final['status'], 'cancelled')
                    expected = {'capture_window': [], 'click': ['click'], 'hotkey': ['click', 'hotkey']}
                    self.assertEqual([e['kind'] for e in backend.events], expected[stage])
                    on_trigger.assert_not_called()
                finally:
                    release.set()
                    runner.close()
                with self.assertRaises(RuntimeError):
                    runner.schedule_watch('job', VisualStepRule(hwnd=1, hotkey='x'), interval_sec=1)
                self.assertFalse(runner.execute_rule(VisualStepRule(hwnd=1, hotkey='x'))['triggered'])

    def load_blender(self):
        bpy = types.ModuleType('bpy')
        bpy.context = types.SimpleNamespace(scene=types.SimpleNamespace(name='scene', value=0))
        bpy.app = types.SimpleNamespace(
            timers=types.SimpleNamespace(
                register=lambda fn, persistent=True: None,
                is_registered=lambda fn: False,
                unregister=lambda fn: None,
            )
        )
        with tempfile.TemporaryDirectory() as tmp:
            source = JrpAdapterEmitter().emit('blender_addon', tmp).read_text(encoding='utf-8')
        namespace = {}
        with patch.dict(sys.modules, {'bpy': bpy}):
            exec(compile(source, '<blender-test>', 'exec'), namespace)
        return source, namespace, bpy.context.scene

    def test_blender_default_readonly_and_explicit_writes_require_token_and_revision(self):
        source, ns, scene = self.load_blender()
        self.assertIn('EXPERIMENTAL', source)
        dispatch = ns['_dispatch']
        self.assertTrue(dispatch('jrp.handshake', {})['inspect_only'])
        for method in ('jrp.mutate', 'jrp.undo', 'jrp.redo', 'jrp.commit', 'jrp.register_entry'):
            with self.subTest(method=method), self.assertRaises(Exception) as error:
                dispatch(method, {'path': 'value', 'value': 9})
            self.assertEqual(error.exception.code, -32004)
        ns['ALLOW_WRITES'] = True
        ns['AUTH_TOKEN'] = 'shared-token'
        with patch.dict(ns, {'_run_on_main_thread': lambda fn: fn()}):
            for token in (None, '', 'SHARED-TOKEN', 1, True):
                with self.subTest(token=token), self.assertRaises(Exception) as error:
                    dispatch('jrp.mutate', {'path': 'value', 'value': 9, 'auth_token': token, 'expected_rev': 0})
                self.assertEqual(error.exception.code, -32001)
            params = {'path': 'value', 'value': 9, 'auth_token': 'shared-token', 'expected_rev': 0}
            for invalid in (None, True, '0', -1):
                with self.subTest(revision=invalid), self.assertRaises(Exception) as error:
                    dispatch('jrp.mutate', {**params, 'expected_rev': invalid})
                self.assertEqual(error.exception.code, -32002)
            dispatch('jrp.mutate', params)
            self.assertEqual(scene.value, 9)
            with self.assertRaises(Exception) as error:
                dispatch('jrp.mutate', params)
            self.assertEqual(error.exception.code, -32002)
            self.assertEqual(ns['_REV'], 1)
            def advance_before_dispatch(fn):
                ns['_REV'] += 1
                return fn()
            with patch.dict(ns, {'_run_on_main_thread': advance_before_dispatch}):
                with self.assertRaises(Exception) as error:
                    dispatch('jrp.mutate', {**params, 'expected_rev': 1, 'value': 10})
                self.assertEqual(error.exception.code, -32002)
                self.assertEqual(scene.value, 9)
            ns['AUTH_TOKEN'] = ''
            with self.assertRaises(Exception) as error:
                dispatch('jrp.undo', {'auth_token': '', 'expected_rev': 1})
            self.assertEqual(error.exception.code, -32001)

    def test_blender_timeout_cancels_queued_and_reports_running_result_unknown(self):
        _, ns, scene = self.load_blender()
        with patch.object(queue.Queue, 'get', side_effect=queue.Empty):
            with self.assertRaisesRegex(TimeoutError, 'cancelled'):
                ns['_run_on_main_thread'](lambda: setattr(scene, 'value', 9))
        ns['_drain_main_queue']()
        self.assertEqual(scene.value, 0)
        entered, release = threading.Event(), threading.Event()
        original_get = queue.Queue.get
        drain = threading.Thread(target=ns['_drain_main_queue'])
        def running():
            entered.set()
            self.assertTrue(release.wait(3))
            scene.value = 9
        def timeout_get(q, block=True, timeout=None):
            if timeout != 5.0:
                return original_get(q, block=block, timeout=timeout)
            drain.start()
            self.assertTrue(entered.wait(3))
            raise queue.Empty
        try:
            with patch.object(queue.Queue, 'get', timeout_get):
                with self.assertRaisesRegex(TimeoutError, 'result unknown'):
                    ns['_run_on_main_thread'](running)
        finally:
            release.set()
            if drain.ident is not None:
                drain.join(3)
        self.assertFalse(drain.is_alive())
        self.assertEqual(scene.value, 9)

    def test_blender_wire_auth_precedence_and_error_codes(self):
        _, ns, scene = self.load_blender()
        ns.update(ALLOW_WRITES=True, AUTH_TOKEN='shared', _run_on_main_thread=lambda fn: fn())
        params = {'path': 'value', 'value': 9, 'expected_rev': 0, 'auth_token': 'shared'}
        requests = [dict(method='jrp.mutate', params=params, auth_token='wrong'),
                    dict(method='jrp.mutate', params={**params, 'expected_rev': True}),
                    dict(method='jrp.mutate', params=params, token='shared')]
        ns['_STOP'].clear()
        t = threading.Thread(target=ns['_serve_loop'], daemon=True)
        t.start()
        try:
            deadline = time.monotonic() + 3.0
            while ns['_SERVER'] is None:
                self.assertLess(time.monotonic(), deadline)
                time.sleep(0.01)
            port = ns['_SERVER'].getsockname()[1]
            with socket.create_connection(('127.0.0.1', port), timeout=3.0) as client:
                responses = []
                buf = b''
                for req in requests:
                    client.sendall((json.dumps(req) + '\n').encode('utf-8'))
                    while b'\n' not in buf:
                        chunk = client.recv(4096)
                        if not chunk:
                            break
                        buf += chunk
                    line, _, buf = buf.partition(b'\n')
                    responses.append(json.loads(line.decode('utf-8')))
        finally:
            ns['unregister']()
            t.join(timeout=3.0)
        self.assertEqual([resp['error']['code'] for resp in responses[:2]], [-32001, -32002])
        self.assertEqual(responses[2]['result']['rev'], 1)
        self.assertEqual(scene.value, 9)

    def test_rebind_permissions_intersect_for_exact_and_fuzzy_matches(self):
        for prefix in ('old', 'new'):
            for source_write, target_write, source_effect, target_effect in (
                (True, False, 'pure', 'external_io'), (False, True, 'external_io', 'pure'),
                (True, True, 'pure', 'memory_only'), (True, False, 'memory_only', 'pure'),
            ):
                with self.subTest(prefix=prefix, writable=(source_write, target_write), effect=(source_effect, target_effect)):
                    address = StateAddressEntry('old.Host.value', 'field', 'host.py', 1, writable=source_write)
                    command = BaseCommandEntry('go', 'old.Host.go', 'mutate', {}, 'host.py', 2, effect=source_effect)
                    source = JizaiTrainerTable('app', '', addresses=(address,), commands=(command,))
                    target = dataclasses.replace(source,
                        addresses=(dataclasses.replace(address, address=f'{prefix}.Host.value', writable=target_write),),
                        commands=(dataclasses.replace(command, call_path=f'{prefix}.Host.go', effect=target_effect),))
                    result, report = rebind_bundle_to_table(load_jct_bundle(export_jct_bundle(source)), target)
                    self.assertEqual(result.addresses[0].writable, source_write and target_write)
                    self.assertEqual(result.commands[0].effect, 'external_io' if 'external_io' in (source_effect, target_effect) else 'memory_only')
                    self.assertIn('writable=', report.matches[0].reason)
                    self.assertIn('effect=', report.matches[1].reason)


if __name__ == '__main__':
    unittest.main()
