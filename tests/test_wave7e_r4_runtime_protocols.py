"""Runtime lifecycle and protocol regressions for audit batch 7E-4."""

import io
import json
import os
from pathlib import Path
import sys
import tempfile
import threading
import unittest
from unittest.mock import Mock, patch

from jizaihou.bridges.mcp_stdio import JizaiMcpServer
from jizaihou.channels.tier1_cdp import CdpProtocolError
from jizaihou.launcher.attach_python import PythonLivePidAttacher, _build_detach_payload
from jizaihou.protocol.cdp_bridge import CdpVirtualStateSlot
from jizaihou.protocol.discovery import SlotDiscoveryRegistry
from jizaihou.state.live_slot import ObjectAddressError
from jizaihou.vision.workflow_runner import VisualAnchorRunner, VisualStepRule


class RuntimeProtocolRegressions(unittest.TestCase):
    def test_watch_reserves_name_before_start_even_after_pending_cancel(self):
        for cancel_pending in (False, True):
            with self.subTest(cancel_pending=cancel_pending):
                runner = VisualAnchorRunner(Mock(), Mock(), Mock())
                ready, release, barrier = threading.Event(), threading.Event(), threading.Barrier(2)
                loser_done = threading.Event()
                original_start = threading.Thread.start
                threads, outcomes = [], []

                def delayed_start(thread):
                    if thread.name.startswith('jizaihou-watch-'):
                        threads.append(thread)
                        ready.set()
                        self.assertTrue(release.wait(3))
                    return original_start(thread)

                def schedule():
                    barrier.wait(3)
                    try:
                        outcomes.append(runner.schedule_watch('same', VisualStepRule(hwnd=1), interval_sec=1))
                    except ValueError as exc:
                        outcomes.append(exc)
                        loser_done.set()

                workers = [threading.Thread(target=schedule) for _ in range(2)]
                with patch.object(runner, 'execute_rule', return_value={'triggered': False}) as execute, \
                        patch.object(threading.Thread, 'start', delayed_start):
                    try:
                        workers[0].start()
                        workers[1].start()
                        self.assertTrue(ready.wait(3))
                        if cancel_pending:
                            runner.cancel_job('same', timeout_sec=0)
                            with self.assertRaises(ValueError):
                                runner.schedule_watch('same', VisualStepRule(hwnd=1), interval_sec=1)
                        self.assertTrue(loser_done.wait(3))
                    finally:
                        release.set()
                        for worker in workers:
                            worker.join(3)
                        runner.close()
                        for thread in threads:
                            thread.join(3)
                    self.assertTrue(all(not t.is_alive() for t in workers + threads))
                    self.assertEqual(sum(isinstance(item, dict) for item in outcomes), 1)
                    self.assertEqual(sum(isinstance(item, ValueError) for item in outcomes), 1)
                    self.assertEqual(len(threads), 1)
                    if cancel_pending:
                        execute.assert_not_called()

    def test_watch_start_failure_releases_reservation_and_closed_runner_stays_closed(self):
        runner = VisualAnchorRunner(Mock(), Mock(), Mock())
        with patch.object(threading.Thread, 'start', side_effect=RuntimeError('start failed')):
            with self.assertRaisesRegex(RuntimeError, 'start failed'):
                runner.schedule_watch('retry', VisualStepRule(hwnd=1), interval_sec=1)
        self.assertEqual(runner.list_jobs(), [])
        with patch.object(runner, 'execute_rule', return_value={'triggered': False}):
            runner.schedule_watch('retry', VisualStepRule(hwnd=1), interval_sec=1)
            runner.close()
        with self.assertRaises(RuntimeError):
            runner.schedule_watch('retry', VisualStepRule(hwnd=1), interval_sec=1)

    def test_cdp_failed_undo_and_redo_preserve_both_stacks_and_revision(self):
        session = Mock()
        slot = CdpVirtualStateSlot('remote', session)
        session.evaluate_json.return_value = {'ok': True, 'before': 1, 'after': 2}
        slot.mutate(path='value', value=2)
        session.evaluate_json.return_value = {'ok': True, 'before': 2, 'after': 3}
        slot.mutate(path='value', value=3)
        for action in ('undo', 'redo'):
            for response in (CdpProtocolError('connection lost'), {'ok': False, 'error': 'rejected'}):
                with self.subTest(action=action, response=response):
                    before = (list(slot._undo_stack), list(slot._redo_stack), slot.rev)
                    session.evaluate_json.side_effect = response if isinstance(response, Exception) else None
                    session.evaluate_json.return_value = response
                    with self.assertRaises((CdpProtocolError, ObjectAddressError)) as caught:
                        getattr(slot, action)()
                    self.assertEqual((list(slot._undo_stack), list(slot._redo_stack), slot.rev), before)
                    if isinstance(response, Exception):
                        self.assertIs(caught.exception, response)
                        self.assertIn('unconfirmed', ' '.join(caught.exception.__notes__))
            session.evaluate_json.side_effect = None
            session.evaluate_json.return_value = {'ok': True}
            result = getattr(slot, action)()
            self.assertEqual((result['undo_depth'], result['redo_depth']),
                             (1, 1) if action == 'undo' else (2, 0))

    def test_detach_timeout_keeps_discovery_then_retries_on_confirmation(self):
        with tempfile.TemporaryDirectory() as tmp:
            attacher = PythonLivePidAttacher(home=tmp)
            attacher.registry.announce('attached', 'app', '127.0.0.1:1234', pid=os.getpid())
            with patch('jizaihou.launcher.attach_python.is_pid_alive', return_value=True), \
                    patch('jizaihou.launcher.attach_python.sys.remote_exec'):
                result = attacher.detach(os.getpid(), wait_timeout=0)
            self.assertFalse(result['detached'])
            self.assertIn('timeout', result['reason'].lower())
            self.assertIsNotNone(attacher.registry.resolve('attached'))
            self.assertEqual(result['slots'][0]['slot_id'], 'attached')

            def confirm(_pid, payload):
                Path(payload).with_suffix('.done').write_text('1', encoding='utf-8')

            with patch('jizaihou.launcher.attach_python.sys.remote_exec', side_effect=confirm):
                self.assertTrue(attacher.detach(os.getpid())['detached'])
            self.assertIsNone(attacher.registry.resolve('attached'))
            self.assertEqual(list(attacher.staging_dir.iterdir()), [])

    def test_remote_stop_failure_preserves_ownership_handle(self):
        with tempfile.TemporaryDirectory() as tmp:
            server = Mock()
            server.stop.side_effect = RuntimeError('stop failed')
            marker = Path(tmp) / 'done'
            payload = _build_detach_payload(package_root='', home_dir=tmp,
                                            slot_ids=['attached'], done_marker=str(marker))
            with patch.object(sys, '_jizaihou_attached_server', server, create=True), \
                    patch.object(sys, '_jizaihou_attached_home', tmp, create=True):
                exec(compile(payload, '<detach-test>', 'exec'), {})
                self.assertIs(sys._jizaihou_attached_server, server)
                self.assertEqual(sys._jizaihou_attached_home, tmp)
            self.assertFalse(marker.exists())

    def test_detach_confirms_exit_even_without_discovery(self):
        with tempfile.TemporaryDirectory() as tmp:
            attacher = PythonLivePidAttacher(home=tmp)
            for liveness in (False, [True, False]):
                with self.subTest(liveness=liveness), \
                        patch('jizaihou.launcher.attach_python.is_pid_alive',
                              **({'side_effect': liveness} if isinstance(liveness, list)
                                 else {'return_value': liveness})), \
                        patch('jizaihou.launcher.attach_python.sys.remote_exec'):
                    self.assertTrue(attacher.detach(os.getpid())['detached'])

    def test_mcp_params_reject_non_mapping_and_keep_serving(self):
        server = JizaiMcpServer(Mock(), framing='ndjson')
        requests = [{'id': i, 'method': 'tools/call', 'params': value}
                    for i, value in enumerate(([], [1], 'bad', '', 3, False))]
        requests += [{'id': 10, 'method': 'tools/list', 'params': None}]
        output = io.BytesIO()
        server.serve_stdio(io.BytesIO(b''.join(json.dumps(r).encode() + b'\n' for r in requests)), output)
        responses = [json.loads(line) for line in output.getvalue().splitlines()]
        self.assertEqual([r['error']['code'] for r in responses[:-1]], [-32602] * 6)
        self.assertEqual(len(responses[-1]['result']['tools']), 26)
        self.assertEqual(len(JizaiMcpServer(Mock(), read_only=True).tool_names), 13)

    def test_mcp_invalid_lengths_stop_unless_frame_boundary_is_known(self):
        request = json.dumps({'id': 7, 'method': 'tools/list'}).encode()
        valid = f'Content-Length: {len(request)}\r\n\r\n'.encode() + request
        for length in (b'bad', b'-1', b'999999999999999999', b'+2', b'0'):
            with self.subTest(length=length):
                output = io.BytesIO()
                JizaiMcpServer(Mock(), framing='ndjson').serve_stdio(
                    io.BytesIO(b'cOnTeNt-LeNgTh: ' + length + b'\r\nX-Test: yes\r\n\r\n' + valid), output)
                responses = [json.loads(line) for line in output.getvalue().splitlines()]
                self.assertEqual(responses[0]['error']['code'], -32700)
                self.assertEqual(len(responses), 2 if length == b'0' else 1)
                if length == b'0':
                    self.assertEqual(responses[-1]['id'], 7)
                    self.assertEqual(len(responses[-1]['result']['tools']), 26)

    def test_mcp_oversize_body_is_discarded_in_bounded_chunks_before_recovery(self):
        rejected = b' ' * 8388609 + b'{"id": 7, "method": "tools/list"}\n'
        request = b'{"id": 8, "method": "tools/list"}'
        valid = f'Content-Length: {len(request)}\r\n\r\n'.encode() + request
        for complete in (True, False):
            with self.subTest(complete=complete):
                wire = (f'Content-Length: {len(rejected)}\r\n\r\n'.encode()
                        + (rejected if complete else rejected[-64:]) + valid)
                source, output = Mock(wraps=io.BytesIO(wire)), io.BytesIO()
                server = JizaiMcpServer(Mock(), framing='ndjson')
                with patch.object(server, 'handle_request', wraps=server.handle_request) as dispatch:
                    server.serve_stdio(source, output)
                self.assertEqual([call.args[0]['id'] for call in dispatch.call_args_list],
                                 [8] if complete else [])
                responses = [json.loads(line) for line in output.getvalue().splitlines()]
                self.assertEqual(responses[0]['error']['code'], -32700)
                self.assertEqual(len(responses), 2 if complete else 1)
                sizes = [call.args[0] for call in source.read.call_args_list]
                self.assertGreater(len(sizes), 1)
                self.assertTrue(all(0 < size <= 65536 for size in sizes))

    def test_mcp_ambiguous_headers_and_oversize_lines_terminate_without_dispatch(self):
        request = b'{"id": 7, "method": "tools/list"}\n'
        for prefix in (b'Content-Length: 1\r\nContent-Length: 2\r\n\r\n',
                       b'Content-Length: 0\r\n',
                       b'Content-Length: 0\r\nX-Test: ' + b'x' * 65536 + b'\r\n\r\n',
                       b' ' * 8388609):
            with self.subTest(prefix=prefix[:40]):
                server, output = JizaiMcpServer(Mock(), framing='ndjson'), io.BytesIO()
                with patch.object(server, 'handle_request', wraps=server.handle_request) as dispatch:
                    server.serve_stdio(io.BytesIO(prefix + request), output)
                dispatch.assert_not_called()
                responses = [json.loads(line) for line in output.getvalue().splitlines()]
                self.assertEqual(len(responses), 1)
                self.assertEqual(responses[0]['error']['code'], -32700)

    def test_discovery_collisions_and_legacy_identity_checks(self):
        with tempfile.TemporaryDirectory() as tmp:
            registry = SlotDiscoveryRegistry(home=tmp)
            pid = os.getpid()
            encoded_prefix = registry._announcement_path('a:b', pid).stem.rsplit('__', 1)[0]
            names = ('a:b', 'a?b', 'A:B', 'a_b', 'a', 'A', encoded_prefix)
            for slot in names:
                registry.announce(slot, 'app', '127.0.0.1:1234', pid=pid)
            self.assertEqual(len(list(registry.slots_dir.glob('*.json'))), len(names))
            for slot in names:
                self.assertEqual(registry.resolve(slot).slot_id, slot)
            self.assertEqual(registry._announcement_path('a', pid).name, f'a__{pid}.json')
            self.assertTrue(registry.withdraw('a:b', pid=pid))
            self.assertIsNotNone(registry.resolve('a?b'))
            self.assertIsNotNone(registry.resolve('A:B'))
            legacy = registry.slots_dir / f'a_b__{pid}.json'
            raw = registry.resolve('a?b').to_dict()
            registry.withdraw('a_b', pid=pid)
            legacy.write_text(json.dumps(raw), encoding='utf-8')
            registry._announcement_path('a?b', pid).unlink()
            self.assertFalse(registry.withdraw('a:b', pid=pid))
            self.assertTrue(legacy.exists())
            self.assertEqual(registry.resolve('a?b').pid, pid)
            self.assertTrue(registry.withdraw('a?b', pid=pid))
            self.assertFalse(legacy.exists())

    def test_discovery_rejects_content_with_wrong_slot_or_pid(self):
        with tempfile.TemporaryDirectory() as tmp:
            registry = SlotDiscoveryRegistry(home=tmp)
            pid = os.getpid()
            for changes in ({'slot_id': 'other'}, {'slot_id': ' owned '}, {'pid': pid + 1}, {'pid': True}):
                with self.subTest(changes=changes):
                    raw = registry.announce('owned', 'app', '127.0.0.1:1234', pid=pid).to_dict()
                    path = registry._announcement_path('owned', pid)
                    raw.update(changes)
                    path.write_text(json.dumps(raw), encoding='utf-8')
                    with patch('jizaihou.protocol.discovery.is_pid_alive', return_value=True):
                        self.assertEqual(registry.list_active(), [])
                    self.assertFalse(registry.withdraw('owned', pid=pid))
                    self.assertTrue(path.exists())
