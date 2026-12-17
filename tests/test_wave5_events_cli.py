"""Local event transport, crash recovery, and controlled CLI handoff."""
import json
from pathlib import Path
import socket
import tempfile
import time
import unittest
from unittest.mock import patch
from unittest.mock import Mock
import threading
import subprocess
import sys

from jizaihou.core.storage import JizaiSQLiteHub
from jizaihou.protocol.jrp import JrpSlotServer, JrpLoopbackClient, JRP_METHODS
from jizaihou.state.live_slot import LiveStateSlot
from jizaihou.protocol.run_events import RunEventBridge, render_run_card
from jizaihou.launcher.cli_runner import ControlledCliRunner


class EventCliTests(unittest.TestCase):
    def test_handshake_reports_only_configured_run_methods(self):
        run_methods = {'jrp.listen', 'jrp.snapshot', 'jrp.respond'}
        client = JrpLoopbackClient(timeout=2)
        with JizaiSQLiteHub(':memory:') as hub:
            bridge = RunEventBridge(hub)
            bridge.create('r', target_id='t', cwd='.')
            reader = RunEventBridge(hub, readonly=True)
            for mode, events, advertised in (
                ('inspect_only', None, set()),
                ('mutable', None, set()),
                ('inspect_only', reader, {'jrp.listen', 'jrp.snapshot'}),
                ('inspect_only', bridge, run_methods),
            ):
                with self.subTest(mode=mode, advertised=advertised), JrpSlotServer(
                    LiveStateSlot('demo', {}), access_mode=mode, auth_token='local-secret',
                    auto_announce=False, event_bridge=events,
                ) as server:
                    hs = client.handshake(server.endpoint, auth_token='local-secret')
                    self.assertEqual(hs['methods'], sorted((JRP_METHODS - run_methods) | advertised))
                    self.assertEqual(hs['access_mode'], mode)
                    if 'jrp.snapshot' in advertised:
                        snap = client.call(server.endpoint, 'jrp.snapshot', {'run_id': 'r'},
                                           auth_token='local-secret')
                        self.assertEqual(snap['run_id'], 'r')

    def test_response_revision_choices_idempotency_and_recovery(self):
        with JizaiSQLiteHub(':memory:') as hub:
            bridge = RunEventBridge(hub, event_limit=2)
            bridge.create('r', target_id='t', cwd='.')
            pending = bridge.require_decision('r', choices=('accept', 'reject'), prompt='Accept result?')
            args = dict(run_id='r', decision_id=pending['pending']['decision_id'],
                        expected_revision=pending['revision'])
            for bad in ('ACCEPT', 'accept; echo hacked', True, {'command': 'yes'}):
                self.assertEqual(bridge.respond(**args, answer=bad)['status'], 'rejected')
            self.assertEqual(bridge.respond(**{**args, 'expected_revision': True}, answer='accept')['status'], 'rejected')
            self.assertEqual(bridge.respond(**args, answer='accept')['status'], 'applied')
            self.assertEqual(bridge.respond(**args, answer='accept')['status'], 'already_applied')
            self.assertEqual(bridge.respond(**args, answer='reject')['status'], 'stale')
            old = {'epoch': bridge.epoch, 'seq': 0}
            self.assertEqual(bridge.events_after('r', old)[0]['kind'], 'resync_required')
            bridge.create('crash', target_id='t', cwd='.')
            bridge.update('crash', state='review_starting', stage='review')
            recovered = RunEventBridge(hub)
            self.assertNotEqual(bridge.epoch, recovered.epoch)
            self.assertEqual(recovered.snapshot('crash')['state'], 'unknown')
            self.assertEqual(recovered.events_after('r', old)[0]['kind'], 'resync_required')

    def test_ndjson_listen_push_reconnect_and_legacy_client(self):
        with JizaiSQLiteHub(':memory:') as hub:
            bridge = RunEventBridge(hub)
            bridge.create('r', target_id='t', cwd='.')
            server = JrpSlotServer(LiveStateSlot('events', {}), access_mode='inspect_only',
                                   auth_token='local-secret', auto_announce=False, event_bridge=bridge)
            with server:
                client = JrpLoopbackClient(timeout=1)
                self.assertEqual(len(JRP_METHODS), 23)
                self.assertEqual(client.handshake(server.endpoint, auth_token='local-secret')['version'], '1.1')
                with socket.create_connection(('127.0.0.1', server.port), timeout=2) as sock:
                    with sock.makefile('rb') as stream:
                        request = dict(jsonrpc='2.0', id=1, method='jrp.listen',
                                       auth_token='local-secret', params={'run_id': 'r', 'after': None})
                        sock.sendall((json.dumps(request)+'\n').encode())
                        cursor = json.loads(stream.readline())['result']['cursor']
                        bridge.update('r', progress='next')
                        frame = json.loads(stream.readline())
                        self.assertEqual(frame['method'], 'jrp.event')
                        self.assertEqual(frame['params']['kind'], 'state_changed')
                        self.assertNotIn('local-secret', json.dumps(frame))
                self.assertEqual(bridge.events_after('r', cursor)[0]['kind'], 'state_changed')
                self.assertEqual(client.call(server.endpoint, 'jrp.snapshot', {'run_id': 'r'},
                                             auth_token='local-secret')['progress'], 'next')
                # Reconnect over a new socket and replay only events after the saved cursor.
                with socket.create_connection(('127.0.0.1', server.port), timeout=2) as sock:
                    with sock.makefile('rb') as stream:
                        request['params']['after'] = cursor
                        sock.sendall((json.dumps(request)+'\n').encode())
                        self.assertIn('result', json.loads(stream.readline()))
                        self.assertEqual(json.loads(stream.readline())['params']['kind'], 'state_changed')
            with self.assertRaises(ValueError):
                JrpSlotServer(LiveStateSlot('noauth', {}), access_mode='inspect_only',
                              auto_announce=False, event_bridge=bridge).start()

    def test_controlled_pair_drains_stderr_and_deduplicates_handoff(self):
        with tempfile.TemporaryDirectory() as tmp, JizaiSQLiteHub(':memory:') as hub:
            bridge = RunEventBridge(hub)
            runner = ControlledCliRunner(bridge)
            try:
                rid = runner.start_demo(Path(tmp), run_id='demo')
                deadline = time.monotonic()+10
                while bridge.snapshot(rid)['state'] not in ('waiting', 'failed', 'unknown') and time.monotonic()<deadline:
                    time.sleep(.02)
                snap = bridge.snapshot(rid)
                self.assertEqual(snap['state'], 'waiting', snap)
                self.assertEqual(snap['stage'], 'review')
                self.assertEqual(len(snap['result']['commit_sha']), 40)
                self.assertEqual(len(snap['result']['patch_sha256']), 64)
                self.assertLessEqual(len(snap['log_tail'].encode()), 8192)
                self.assertEqual(hub.list_run_handoffs(rid)[0]['stage'], 'review')
                self.assertFalse(runner.start_review(rid, snap['result_revision']))
                self.assertEqual(len(hub.list_run_handoffs(rid)), 1)
                card = render_run_card(snap)
                self.assertEqual(len(card.splitlines()), 5)
                pending = snap['pending']
                bridge.respond(rid, pending['decision_id'], snap['revision'], 'accept')
                self.assertEqual(bridge.snapshot(rid)['state'], 'finished')
            finally:
                runner.close()

    def test_crash_after_handoff_reservation_never_respawns(self):
        with tempfile.TemporaryDirectory() as tmp, JizaiSQLiteHub(':memory:') as hub:
            bridge = RunEventBridge(hub)
            bridge.create('r', target_id='t', cwd=tmp)
            result = bridge.update('r', state='implementation_done', result={'commit_sha': 'a'*40, 'patch_sha256': 'b'*64})
            runner = ControlledCliRunner(bridge)
            with patch('jizaihou.launcher.cli_runner.subprocess.Popen', side_effect=RuntimeError('simulated owner crash')) as popen:
                with self.assertRaisesRegex(RuntimeError, 'simulated owner crash'):
                    runner.start_review('r', result['revision'])
                self.assertEqual(popen.call_count, 1)
            self.assertEqual(bridge.snapshot('r')['state'], 'review_starting')
            reboot = RunEventBridge(hub)
            self.assertEqual(reboot.snapshot('r')['state'], 'unknown')
            with patch('jizaihou.launcher.cli_runner.subprocess.Popen') as popen:
                self.assertFalse(ControlledCliRunner(reboot).start_review('r', result['revision']))
                popen.assert_not_called()

    def test_cancel_unexited_child_late_decision_and_shared_pid_are_not_success(self):
        with JizaiSQLiteHub(':memory:') as hub:
            bridge = RunEventBridge(hub)
            bridge.create('r', target_id='t', cwd='.')
            bridge.update('r', pid=123, process_created=55, state='running')
            pending = bridge.require_decision('r', choices=('accept',), prompt='host decision')
            runner = ControlledCliRunner(bridge)
            owned = Mock()
            runner._jobs['r'] = dict(process=owned, cancel=threading.Event(), thread=Mock())
            self.assertEqual(runner.cancel('r'), 'cancelling')
            owned.terminate.assert_called_once()
            self.assertEqual(bridge.snapshot('r')['state'], 'cancelling')
            self.assertEqual(bridge.respond('r', pending['pending']['decision_id'],
                                           pending['revision'], 'accept')['status'], 'stale')
            bridge.create('shared', target_id='other', cwd='.')
            bridge.update('shared', pid=123, process_created=55)
            self.assertEqual(runner.cancel('shared'), 'unknown')
            owned.terminate.assert_called_once()
            bridge.update('r', kind='finished', state='cancelled')
            with self.assertRaises(ValueError): bridge.update('r', state='running')
            runner.close()
            with self.assertRaises(RuntimeError): runner.start_demo('.')

    def test_restart_checks_pid_creation_identity_and_invalidates_approval(self):
        with JizaiSQLiteHub(':memory:') as hub:
            bridge = RunEventBridge(hub)
            bridge.create('r', target_id='t', cwd='.')
            bridge.update('r', state='running', pid=123, process_created=55)
            pending = bridge.require_decision('r', choices=('accept',), prompt='host decision')
            with patch('jizaihou.protocol.run_events.process_identity', return_value=56) as probe:
                restart = RunEventBridge(hub)
            probe.assert_called_once_with(123)
            self.assertFalse(restart.snapshot('r')['process_confirmed'])
            self.assertEqual(restart.snapshot('r')['state'], 'unknown')
            self.assertEqual(restart.respond('r', pending['pending']['decision_id'],
                                            pending['revision'], 'accept')['status'], 'stale')

    def test_cli_demo_and_card_reads_only_persisted_cache(self):
        from contextlib import redirect_stdout
        import io
        from jizaihou.cli import main

        with tempfile.TemporaryDirectory() as tmp:
            result = subprocess.run([sys.executable, '-m', 'jizaihou.cli', '--home', tmp,
                                     'run', 'demo', '--answer', 'accept', '--run-id', 'test-demo'],
                                    capture_output=True, text=True, encoding='utf-8', timeout=15)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn('review / finished', result.stdout)
            with patch('jizaihou.protocol.run_events.process_identity', side_effect=AssertionError('no sampling')), \
                 patch('jizaihou.signal.LiveSignalSession', side_effect=AssertionError('no sampling')), \
                 redirect_stdout(io.StringIO()) as output:
                self.assertEqual(main(['--home', tmp, 'run', 'card', 'test-demo']), 0)
            self.assertEqual(len(output.getvalue().splitlines()), 5)
            with JizaiSQLiteHub(home=tmp) as hub:
                bridge = RunEventBridge(hub)
                runner = ControlledCliRunner(bridge)
                with self.assertRaises(ValueError): runner.start_demo(Path(tmp)/'escape', run_id='../escape')
                self.assertFalse((Path(tmp)/'escape').exists())

    def test_documented_embedding_example_runs_with_real_signatures(self):
        from contextlib import redirect_stdout
        import io
        import os
        import re

        spec = (Path(__file__).parents[1] / 'docs' / 'JRP_SPEC.md').read_text(encoding='utf-8')
        snippet = re.search(r'```python\n(from jizaihou import mount_reality_slot.*?)```', spec, re.S).group(1)
        namespace = {}
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, {'JIZAIHOU_HOME': tmp, 'JRP_AUTH_TOKEN': 'example-secret'}):
            try:
                with redirect_stdout(io.StringIO()) as output:
                    exec(compile(snippet, 'JRP_SPEC.md', 'exec'), namespace)
                self.assertNotIn('example-secret', output.getvalue())
                server = namespace['server']
                self.assertTrue(server.is_running)
                self.assertEqual(JrpLoopbackClient().inspect(server.endpoint, 'config.theme',
                                                           auth_token='example-secret')['value'], 'dark')
            finally:
                if 'server' in namespace: namespace['server'].stop()

    def test_concurrent_respond_and_handoff_are_atomic(self):
        with JizaiSQLiteHub(':memory:') as hub:
            bridge = RunEventBridge(hub)
            bridge.create('r', target_id='t', cwd='.')
            result = bridge.update('r', state='implementation_done', result={'patch_sha256': 'a'*64})
            reserved = []
            threads = [threading.Thread(target=lambda: reserved.append(bridge.reserve_review('r', result['revision']))) for _ in range(2)]
            for t in threads: t.start()
            for t in threads: t.join(1)
            self.assertEqual(sorted(reserved), [False, True])
            self.assertEqual(len(hub.list_run_handoffs('r')), 1)
            pending = bridge.require_decision('r', choices=('accept', 'reject'), prompt='host choice')
            answers = []
            threads = [threading.Thread(target=lambda answer=answer: answers.append(bridge.respond(
                'r', pending['pending']['decision_id'], pending['revision'], answer)['status'])) for answer in ('accept', 'reject')]
            for t in threads: t.start()
            for t in threads: t.join(1)
            self.assertEqual(sorted(answers), ['applied', 'stale'])

    def test_revision_compare_and_swap_across_sqlite_connections(self):
        with tempfile.TemporaryDirectory() as tmp, JizaiSQLiteHub(home=tmp) as one, JizaiSQLiteHub(home=tmp) as two:
            bridge = RunEventBridge(one)
            bridge.create('r', target_id='t', cwd='.')
            for _ in range(20):
                old = one.get_run('r')
                new = {**old, 'revision': old['revision'] + 1}
                barrier, results = threading.Barrier(2), []
                def save(hub):
                    barrier.wait(2)
                    results.append(hub.save_run(new, expected_revision=old['revision']))
                threads = [threading.Thread(target=save, args=(hub,)) for hub in (one, two)]
                for t in threads: t.start()
                for t in threads: t.join(2)
                self.assertEqual(sorted(results), [False, True])

    def test_live_external_owner_coexists_and_dead_owner_recovers(self):
        script = '''
import json, sys
from jizaihou.core.storage import JizaiSQLiteHub
from jizaihou.protocol.run_events import RunEventBridge
with JizaiSQLiteHub(home=sys.argv[1]) as hub:
    bridge = RunEventBridge(hub)
    bridge.create('external', target_id='t', cwd='.')
    print(json.dumps(bridge.require_decision('external', choices=('accept',), prompt='host choice')), flush=True)
    sys.stdin.readline()
    print(json.dumps(bridge.update('external', progress='still alive')), flush=True)
    sys.stdin.readline()
'''
        with tempfile.TemporaryDirectory() as tmp, JizaiSQLiteHub(home=tmp) as hub:
            before = RunEventBridge(hub)
            child = subprocess.Popen([sys.executable, '-B', '-u', '-c', script, tmp],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                text=True, encoding='utf-8')
            try:
                pending = json.loads(child.stdout.readline())
                observer = RunEventBridge(hub)
                self.assertEqual(hub.get_run('external'), pending)
                self.assertEqual(pending['owner_pid'], child.pid)
                self.assertIsNotNone(pending['owner_created'])
                with self.assertRaisesRegex(ValueError, 'run_id already exists'):
                    before.create('external', target_id='other', cwd='.')
                self.assertEqual(hub.get_run('external'), pending)
                observer.create('local', target_id='other', cwd='.')
                child.stdin.write('update\n'); child.stdin.flush()
                latest = json.loads(child.stdout.readline())
                snap = observer.snapshot('external')
                self.assertEqual(snap['revision'], latest['revision'])
                self.assertEqual(snap['progress'], 'still alive')
                self.assertEqual(snap['pending'], pending['pending'])
                self.assertEqual(snap['cursor'], {'epoch': observer.epoch, 'seq': 1})
                child.stdin.write('exit\n'); child.stdin.flush()
                self.assertEqual(child.wait(timeout=5), 0)
                recovered = RunEventBridge(hub).snapshot('external')
                self.assertEqual(recovered['state'], 'unknown')
                self.assertEqual(recovered['revision'], latest['revision'] + 1)
                self.assertIsNone(recovered['pending'])
            finally:
                if child.poll() is None:
                    child.terminate()
                    child.wait(timeout=5)
                for stream in (child.stdin, child.stdout, child.stderr):
                    stream.close()

    def test_reused_external_owner_pid_invalidates_pending_decision(self):
        with JizaiSQLiteHub(':memory:') as hub:
            bridge = RunEventBridge(hub)
            bridge.create('r', target_id='t', cwd='.')
            bridge.update('r', owner_pid=123, owner_created=55)
            pending = bridge.require_decision('r', choices=('accept',), prompt='host choice')
            with patch('jizaihou.protocol.run_events.process_identity', return_value=56) as probe:
                restart = RunEventBridge(hub)
            probe.assert_called_once_with(123)
            snap = restart.snapshot('r')
            self.assertEqual(snap['state'], 'unknown')
            self.assertEqual(snap['revision'], pending['revision'] + 1)
            self.assertIsNone(snap['pending'])


if __name__ == '__main__': unittest.main()
