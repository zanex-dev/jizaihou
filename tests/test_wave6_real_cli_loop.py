"""Real Git task pairs, observational signals and subscribed approvals."""
from contextlib import redirect_stdout
from io import BytesIO, StringIO
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from threading import Event
import time
import typing
import unittest
from unittest.mock import Mock, patch

from jizaihou.core.storage import JizaiSQLiteHub
from jizaihou.launcher.cli_runner import ControlledCliRunner, ControlledRunProfile, load_run_profile
from jizaihou.protocol.jrp import JRP_METHODS, JrpLoopbackClient, JrpSlotServer, JrpProtocolError, _redact_auth
from jizaihou.protocol.run_events import RunEventBridge, TERMINAL_STATES, render_run_card
from jizaihou.state.live_slot import LiveStateSlot
from jizaihou.compiler.signal_trigger import SignalRuleTrigger
from jizaihou.cli import main


class RealCliTests(unittest.TestCase):
    def repo(self, root):
        repo = root / 'repo'; repo.mkdir()
        for args in (('init', '-q'), ('config', 'core.autocrlf', 'false')):
            subprocess.run(['git', *args], cwd=repo, check=True, capture_output=True)
        (repo / 'a.txt').write_text('before\n', encoding='utf-8')
        subprocess.run(['git', 'add', '.'], cwd=repo, check=True, capture_output=True)
        subprocess.run(['git', '-c', 'user.name=Test', '-c', 'user.email=test@example.invalid',
                        '-c', 'commit.gpgsign=false', 'commit', '-qm', 'base'], cwd=repo, check=True, capture_output=True)
        return repo

    def profile(self, impl=None, timeout=None):
        impl = impl or "from pathlib import Path; import os,time; assert 'JIZAIHOU_JRP_TOKEN' not in os.environ; Path('a.txt').write_text('after\\n'); Path('new.txt').write_text('new'); print('Bearer secret123 Continue? [y/N]', flush=True); time.sleep(.3)"
        review = "import hashlib,json,os; from pathlib import Path; p=Path.cwd(); s=json.loads((p/'snapshot.json').read_text()); assert str(p)==os.environ['JIZAI_FROZEN_DIR']; assert all(hashlib.sha256((p/f).read_bytes()).hexdigest()==s[k] for f,k in [('change.patch','patch_sha256'),('status.txt','status_sha256')]); assert s['untracked_files']==['new.txt']; print('review passed')"
        return ControlledRunProfile('real', (sys.executable, '-c', impl), (sys.executable, '-c', review),
                                    env_allowlist=('jizaihou_jrp_token',), timeout_sec=timeout)

    def wait(self, bridge, rid):
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            snap = bridge.snapshot(rid)
            if snap['state'] in TERMINAL_STATES | {'waiting'}:
                return snap
            time.sleep(.02)
        self.fail(bridge.snapshot(rid))

    def test_real_freeze_signals_and_explicit_approval(self):
        with tempfile.TemporaryDirectory() as tmp, JizaiSQLiteHub(':memory:') as hub:
            root = Path(tmp); repo = self.repo(root); bridge = RunEventBridge(hub)
            runner = ControlledCliRunner(bridge)
            try:
                with patch.dict(os.environ, {'JIZAIHOU_JRP_TOKEN': 'must-not-inherit'}):
                    rid = runner.start_profile(repo, self.profile(), run_id='real')
                deadline = time.monotonic() + 5
                while 'Continue?' not in (live := bridge.snapshot(rid))['log_tail'] and time.monotonic() < deadline:
                    time.sleep(.01)
                self.assertEqual(live['state'], 'running', live); self.assertIsNone(live['pending']); self.assertTrue(live['signal_phase'])
                self.assertIn('[REDACTED]', live['log_tail']); self.assertNotIn('secret123', live['signal_sketch'])
                snap = self.wait(bridge, rid)
                self.assertEqual(snap['state'], 'waiting', snap)
                frozen = repo / '.git' / 'jizai-review' / rid
                result = json.loads((frozen / 'snapshot.json').read_text())
                self.assertEqual(result['base_commit'], result['commit_sha']); self.assertIn('a.txt', result['changed_files'])
                self.assertEqual(subprocess.check_output(['git', 'status', '--porcelain=v1'], cwd=repo), (frozen/'status.txt').read_bytes())
                self.assertIn(b'after', (frozen/'change.patch').read_bytes()); self.assertFalse((frozen/'change.patch').stat().st_mode & 0o200)
                self.assertTrue(snap['signal_phase']); self.assertTrue(snap['signal_sketch'])
                self.assertLessEqual(len(snap['signal_sketch'].encode()), 512); self.assertNotIn('secret123', json.dumps(hub.get_run(rid)))
                self.assertEqual(len(render_run_card(snap).splitlines()), 5); self.assertEqual(len(hub.list_run_handoffs(rid)), 1)
                self.assertFalse(runner.start_review(rid, snap['result_revision']))
                self.assertEqual(bridge.respond(rid, snap['pending']['decision_id'], snap['revision'], 'accept')['status'], 'applied')
                with self.assertRaises(ValueError): bridge.update(rid, state='running')
            finally:
                runner.close()
            with self.assertRaises(RuntimeError): runner.start_profile(repo, self.profile())

    def test_timeout_failure_and_profile_boundaries(self):
        with tempfile.TemporaryDirectory() as tmp, JizaiSQLiteHub(':memory:') as hub:
            root = Path(tmp); repo = self.repo(root); bridge = RunEventBridge(hub); runner = ControlledCliRunner(bridge)
            try:
                for rid, impl, timeout, state in [('timeout', "import time; print('Continue? [y/N]', flush=True); time.sleep(30)", .15, 'cancelled'), ('failure', 'raise SystemExit(7)', None, 'failed')]:
                    runner.start_profile(repo, self.profile(impl, timeout), run_id=rid)
                    terminal = self.wait(bridge, rid)
                    self.assertEqual(terminal['state'], state)
                    if timeout:
                        self.assertEqual(terminal['stop_reason'], 'timeout')
                        self.assertFalse(terminal['signal_phase'])
                    else:
                        self.assertEqual(terminal['exit_code'], 7)
                        self.assertIsNone(terminal['stop_reason'])
                    self.assertEqual(hub.list_run_handoffs(rid), [])
                for kwargs in ({'timeout_sec': True}, {'timeout_sec': float('inf')}, {'impl_argv': ['x']}, {'review_choices': ('x', 'x')}, {'env_allowlist': ('X=Y',)}):
                    with self.assertRaises(ValueError): ControlledRunProfile(**{'name':'x', 'impl_argv':('x',), 'review_argv':('x',), **kwargs})
                for cwd, rid, frozen in ((root, 'outside', None), (repo, '../escape', None), (repo, '', None), (repo, 'pollution', repo/'freeze')):
                    with self.assertRaises(ValueError): runner.start_profile(cwd, self.profile(), run_id=rid, frozen_root=frozen)
                path = root/'profile.json'; path.write_text('{"name":"x","impl_argv":[],"review_argv":["x"],"shell":true}')
                with self.assertRaises(ValueError): load_run_profile(path)
                self.assertTrue(typing.get_type_hints(SignalRuleTrigger.evaluate)); self.assertEqual(len(JRP_METHODS), 23)
            finally:
                runner.close()

    def test_worktree_subdirectory_and_external_frozen_root(self):
        with tempfile.TemporaryDirectory() as tmp, JizaiSQLiteHub(':memory:') as hub:
            root = Path(tmp).resolve(); repo = self.repo(root); linked = root/'linked'
            subprocess.run(['git', 'worktree', 'add', '--detach', str(linked), 'HEAD'], cwd=repo, check=True, capture_output=True)
            bridge = RunEventBridge(hub); runner = ControlledCliRunner(bridge)
            try:
                for index, tree in enumerate((linked, repo)):
                    cwd = tree/'subdir'; cwd.mkdir()
                    frozen_root = root/'frozen' if index else None
                    profile = self.profile("from pathlib import Path; Path('../a.txt').write_text('after\\n'); Path('../new.txt').write_text('new')")
                    rid = runner.start_profile(cwd, profile, frozen_root=frozen_root)
                    snap = self.wait(bridge, rid)
                    self.assertEqual(snap['state'], 'waiting', snap)
                    expected = frozen_root or Path(subprocess.check_output(['git', 'rev-parse', '--absolute-git-dir'], cwd=cwd).decode().strip())/'jizai-review'
                    self.assertEqual(Path(snap['result']['frozen_dir']).resolve(), (expected/rid).resolve())
                    self.assertEqual(snap['result']['changed_files'], ['a.txt']); self.assertEqual(snap['result']['untracked_files'], ['new.txt'])
            finally:
                runner.close()

    def test_subscription_resync_live_events_and_cli(self):
        with tempfile.TemporaryDirectory() as tmp, JizaiSQLiteHub(':memory:') as hub:
            bridge = RunEventBridge(hub, event_limit=2); bridge.create('r', target_id='r', cwd='.')
            client = JrpLoopbackClient(timeout=2)
            with JrpSlotServer(LiveStateSlot('events', {}), access_mode='inspect_only', auth_token='local-secret', auto_announce=False, event_bridge=bridge) as server:
                for _ in range(2):
                    bridge.update('r', progress='Bearer secret123')
                events = client.iter_run_events(server.endpoint, 'r', after={'epoch':bridge.epoch,'seq':0}, auth_token='local-secret', max_events=2)
                event = next(events)
                self.assertEqual(event['kind'], 'resync_required')
                self.assertEqual(event['snapshot']['progress'], '[REDACTED]')
                pending = bridge.require_decision('r', choices=('accept',), prompt='choice')
                self.assertEqual(next(events)['kind'], 'decision_required'); events.close()
                bridge.create('watch', target_id='t', cwd='.')
                command = [sys.executable, '-m', 'jizaihou.cli', 'run', 'watch', '--endpoint', server.endpoint, '--run-id', 'watch', '--after-epoch', 'old', '--after-seq', '0', '--json']
                env = {**os.environ, 'JIZAIHOU_JRP_TOKEN':'local-secret', 'PYTHONIOENCODING':'utf-8'}
                with subprocess.Popen(command, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, encoding='utf-8') as watcher:
                    try:
                        out = watcher.stdout.readline()
                        pending_watch = bridge.require_decision('watch', choices=('accept',), prompt='choice')
                        out += ''.join(watcher.stdout.readline() for _ in range(7))
                        bridge.respond('watch', pending_watch['pending']['decision_id'], pending_watch['revision'], 'accept')
                        tail, err = watcher.communicate(timeout=10)
                    finally:
                        if watcher.poll() is None: watcher.terminate(); watcher.wait(timeout=2)
                self.assertEqual(watcher.returncode, 0, err); self.assertIn('implementation / finished', out+tail)
                self.assertIn('resync_required', out+tail); self.assertIn('decision_required', out+tail)
                self.assertIn('jizai run respond', out+tail); self.assertNotIn('local-secret', out+tail+err)
                self.assertEqual(client.run_respond(server.endpoint, 'r', pending['pending']['decision_id'], pending['revision'], 'accept', auth_token='local-secret')['status'], 'applied'); self.assertEqual(client.run_snapshot(server.endpoint, 'r', auth_token='local-secret')['state'], 'finished')
                final = list(client.iter_run_events(server.endpoint, 'r', after={'epoch':'old','seq':0}, auth_token='local-secret'))
                self.assertEqual(len(final), 1); self.assertEqual(final[0]['snapshot']['state'], 'finished')
            root = Path(tmp); repo = self.repo(root); path = root/'profile.json'
            from dataclasses import asdict
            path.write_text(json.dumps(asdict(self.profile())), encoding='utf-8')
            executed = subprocess.run([sys.executable, '-m', 'jizaihou.cli', '--home', str(root/'home'), 'run', 'exec', '--cwd', str(repo), '--profile-file', str(path), '--answer', 'accept'], env=env, capture_output=True, text=True, encoding='utf-8', timeout=15)
            self.assertEqual(executed.returncode, 0, executed.stderr); self.assertIn('endpoint', json.loads(executed.stdout.splitlines()[0])); self.assertIn('review / finished', executed.stdout)

    def test_client_redacts_reflected_token_in_results_and_errors(self):
        client = JrpLoopbackClient()
        with patch('jizaihou.protocol.jrp.socket.create_connection') as connect:
            stream = connect.return_value.__enter__.return_value.makefile.return_value.__enter__.return_value
            stream.readline.return_value = b'{"jsonrpc":"2.0","id":1,"result":{"reflected":"local-secret","pre-local-secret-post":{"local-secret":[{"xlocal-secret":"value"}]}}}\n'
            self.assertNotIn('local-secret', str(client.run_snapshot('127.0.0.1:1234', 'r', auth_token='local-secret')))
            stream.readline.return_value = b'{"jsonrpc":"2.0","id":2,"error":{"code":-32001,"message":"local-secret","data":{"pre-local-secret-post":{"local-secret":"local-secret"}}}}\n'
            with self.assertRaises(JrpProtocolError) as caught:
                client.run_respond('127.0.0.1:1234', 'r', 'd', 1, 'accept', auth_token='local-secret')
            self.assertNotIn('local-secret', str(caught.exception)); self.assertNotIn('local-secret', str(caught.exception.data))
            stream.readline.return_value = b'{"jsonrpc":"2.0","id":3,"result":{"reflected":"1","revision":1}}\n'
            self.assertEqual(client.run_snapshot('127.0.0.1:1234', 'r', auth_token='1'), {'reflected':'[redacted]', 'revision':1})
            from types import MappingProxyType
            self.assertEqual(_redact_auth(MappingProxyType({'local-secret':({'pre-local-secret-post':'local-secret'},)}), 'local-secret'), {'[redacted]':[{'pre-[redacted]-post':'[redacted]'}]})
            stream.readline.side_effect = [b'{"method":"jrp.event","params":{"snapshot":null,"nested":{"pre-local-secret-post":{"local-secret":"value"}}}}\n', b'']
            events = list(client.iter_run_events('127.0.0.1:1234', 'r', auth_token='local-secret'))
            self.assertEqual(len(events), 1); self.assertNotIn('local-secret', repr(events))
            stream.readline.side_effect = None
            for err in ({'code':'local-secret','message':'local-secret'}, {'code':True,'message':'local-secret'}, 'local-secret'):
                stream.readline.side_effect = lambda size: (json.dumps({
                    'jsonrpc': '2.0', 'id': json.loads(connect.return_value.__enter__.return_value.sendall.call_args.args[0])['id'],
                    'error': err})+'\n').encode()
                for mode in ('call', 'listen'):
                    with self.assertRaises(JrpProtocolError) as caught:
                        client.run_snapshot('127.0.0.1:1234', 'r', auth_token='local-secret') if mode == 'call' else list(client.iter_run_events('127.0.0.1:1234', 'r', auth_token='local-secret'))
                    self.assertEqual(caught.exception.code, -32603); self.assertNotIn('local-secret', str(caught.exception)+repr(vars(caught.exception)))

    def test_watch_consumes_failure_after_decision(self):
        snap = dict(stage='review', state='running', cursor={}, pending=None)
        events = (dict(kind=kind, snapshot=value) for kind, value in (
            ('decision_required', {**snap, 'state':'waiting', 'revision':1, 'pending':{'decision_id':'d', 'choices':['accept']}}),
            ('finished', {**snap, 'state':'failed'})))
        with patch('jizaihou.protocol.jrp.JrpLoopbackClient') as client, redirect_stdout(StringIO()) as output:
            client.return_value.run_snapshot.return_value = snap; client.return_value.iter_run_events.return_value = events
            self.assertEqual(main(['run','watch','--endpoint','127.0.0.1:1234','--run-id','r']), 1)
        self.assertIn('jizai run respond', output.getvalue()); self.assertIn('review / failed', output.getvalue())

    def test_protocol_key_tokens_preserve_result_error_and_subscription(self):
        with JizaiSQLiteHub(':memory:') as hub:
            bridge = RunEventBridge(hub); bridge.create('r', target_id='t', cwd='.')
            for token in ('result', 'error', 'params', 'message'):
                with self.subTest(token=token), JrpSlotServer(LiveStateSlot('events', {}), access_mode='inspect_only', auth_token=token, auto_announce=False, event_bridge=bridge) as server:
                    client = JrpLoopbackClient(timeout=1)
                    self.assertEqual(client.run_snapshot(server.endpoint, 'r', auth_token=token)['state'], 'starting')
                    with self.assertRaises(JrpProtocolError) as caught: client.run_snapshot(server.endpoint, 'missing', auth_token=token)
                    self.assertEqual(caught.exception.code, -32602)
                    events = list(client.iter_run_events(server.endpoint, 'r', after={'epoch':'old','seq':0}, auth_token=token, max_events=1))
                    self.assertEqual(events[0]['kind'], 'resync_required'); self.assertEqual(events[0]['snapshot']['state'], 'starting')
                    if token == 'result': self.assertNotIn('result', events[0]['snapshot'])

    def test_exited_process_is_not_cancelled_by_elapsed_timeout(self):
        with JizaiSQLiteHub(':memory:') as hub:
            bridge = RunEventBridge(hub); bridge.create('edge', target_id='t', cwd='.'); bridge.update('edge', result={}); runner = ControlledCliRunner(bridge)
            proc = Mock(pid=os.getpid(), stdout=BytesIO(), stderr=BytesIO()); proc.poll.return_value = 0
            with patch.object(runner, 'cancel') as cancel:
                runner._observe('edge', 'review', dict(process=proc, profile=self.profile(timeout=1e-12), started=0, cancel=Event())); cancel.assert_not_called(); self.assertEqual(bridge.snapshot('edge')['state'], 'waiting')

    def test_watch_terminal_event_survives_listener_shutdown(self):
        with JizaiSQLiteHub(':memory:') as hub:
            bridge = RunEventBridge(hub); bridge.create('r', target_id='t', cwd='.')
            with JrpSlotServer(LiveStateSlot('events', {}), access_mode='inspect_only', auth_token='local-secret', auto_announce=False, event_bridge=bridge) as server:
                client = JrpLoopbackClient(timeout=1); snapshot, listen = client.run_snapshot, client.iter_run_events
                def query(*args, **kwargs):
                    if queries.call_count > 1: server.stop()
                    return snapshot(*args, **kwargs)
                def events(*args, **kwargs):
                    bridge.update('r', kind='finished', stage='review', state='finished'); return listen(*args, **kwargs)
                args = ['run','watch','--endpoint',server.endpoint,'--run-id','r']
                with patch.dict(os.environ, {'JIZAIHOU_JRP_TOKEN':'local-secret'}), patch('jizaihou.protocol.jrp.JrpLoopbackClient', return_value=client), patch.object(client, 'run_snapshot', side_effect=query) as queries, patch.object(client, 'iter_run_events', side_effect=events), redirect_stdout(StringIO()) as output: self.assertEqual(main(args), 0)
                self.assertEqual(len(output.getvalue().splitlines()), 5); self.assertIn('review / finished', output.getvalue())
                with patch('jizaihou.protocol.jrp.JrpLoopbackClient') as factory, redirect_stdout(StringIO()) as output:
                    factory.return_value.run_snapshot.return_value = bridge.snapshot('r'); self.assertEqual(main(args), 0); factory.return_value.iter_run_events.assert_not_called()
