"""Wave 7A control-chain regressions using real runners, storage and controllers."""
import hashlib
import json
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import Mock, patch

from jizaihou.channels.tier1_cdp import CdpProtocolError, LoopbackCdpClient, Tier1CdpDriver
from jizaihou.core.contracts import ActionIntent, EscalationDecision, PolicyPatch
from jizaihou.core.storage import JizaiSQLiteHub
from jizaihou.engine import JizaiEngine
from jizaihou.launcher.cli_runner import ControlledCliRunner, ControlledRunProfile
from jizaihou.protocol.run_events import RunEventBridge, TERMINAL_STATES
from jizaihou.router import ChannelWaterfallRouter
from jizaihou.security.taint_gate import CapabilityScope


class Wave7aTests(unittest.TestCase):
    def wait(self, predicate):
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            value = predicate()
            if value:
                return value
            time.sleep(.01)
        self.fail('timed out')

    def repo(self, root):
        repo = root / 'repo'
        repo.mkdir()
        for args in (('init', '-q'), ('config', 'user.name', 'Test'),
                     ('config', 'user.email', 'test@example.invalid'),
                     ('config', 'commit.gpgsign', 'false'), ('config', 'core.autocrlf', 'false')):
            subprocess.run(['git', *args], cwd=repo, check=True, capture_output=True)
        (repo / 'a.txt').write_bytes(b'before\n')
        subprocess.run(['git', 'add', '.'], cwd=repo, check=True, capture_output=True)
        subprocess.run(['git', 'commit', '-qm', 'base'], cwd=repo, check=True, capture_output=True)
        return repo

    def test_freeze_self_commit_and_untracked_bytes(self):
        with tempfile.TemporaryDirectory() as tmp, JizaiSQLiteHub(':memory:') as hub:
            repo = self.repo(Path(tmp))
            base = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=repo).decode().strip()
            impl = "from pathlib import Path; import subprocess; Path('a.txt').write_bytes(b'committed\\n'); subprocess.run(['git','commit','-qam','implementation'],check=True); Path('nested').mkdir(); Path('nested/new.bin').write_bytes(bytes(range(256)))"
            profile = ControlledRunProfile('freeze', (sys.executable, '-c', impl),
                                           (sys.executable, '-c', 'print("review")'), env_allowlist=('PATH',))
            bridge = RunEventBridge(hub)
            runner = ControlledCliRunner(bridge)
            try:
                rid = runner.start_profile(repo, profile)
                self.wait(lambda: bridge.snapshot(rid)['state'] in TERMINAL_STATES | {'waiting'})
                snap = bridge.snapshot(rid)
                self.assertEqual(snap['state'], 'waiting', snap)
                result = snap['result']; frozen = Path(result['frozen_dir'])
                self.assertEqual(result['base_commit'], base)
                self.assertNotEqual(result['commit_sha'], base)
                self.assertIn(b'+committed', (frozen / 'change.patch').read_bytes())
                self.assertIn('a.txt', result['changed_files'])
                artifact = frozen / 'untracked/nested/new.bin'
                self.assertEqual(artifact.read_bytes(), bytes(range(256)))
                self.assertEqual(result['untracked_sha256'], {'nested/new.bin': hashlib.sha256(artifact.read_bytes()).hexdigest()})
                self.assertTrue(all(not p.stat().st_mode & stat.S_IWUSR for p in (frozen, *frozen.rglob('*'))))
                (repo / 'nested/new.bin').write_bytes(b'changed later')
                self.assertEqual(artifact.read_bytes(), bytes(range(256)))
            finally:
                runner.close()

    def test_unsafe_untracked_path_is_unknown(self):
        for name in ('../escape', '/absolute', 'C:/escape', 'link'):
            with self.subTest(name=name), tempfile.TemporaryDirectory() as tmp, JizaiSQLiteHub(':memory:') as hub:
                repo = self.repo(Path(tmp)); bridge = RunEventBridge(hub)
                runner = ControlledCliRunner(bridge)
                original = subprocess.check_output
                def git_output(argv, **kwargs):
                    if argv[1] == 'ls-files':
                        return name.encode() + b'\0'
                    return original(argv, **kwargs)
                try:
                    with patch('jizaihou.launcher.cli_runner.subprocess.check_output', side_effect=git_output), patch.object(Path, 'is_symlink', autospec=True, side_effect=lambda p: p.name == 'link'):
                        profile = ControlledRunProfile('unsafe', (sys.executable, '-c', 'pass'), (sys.executable, '-c', 'pass'))
                        rid = runner.start_profile(repo, profile)
                        self.wait(lambda: bridge.snapshot(rid)['state'] in TERMINAL_STATES | {'waiting'})
                        self.assertEqual(bridge.snapshot(rid)['state'], 'unknown')
                        self.assertIn('ValueError', bridge.snapshot(rid)['waiting_reason'])
                finally:
                    runner.close()

    def test_observer_failure_retains_live_process_for_cancel_and_close(self):
        for close in (False, True):
            with self.subTest(close=close), tempfile.TemporaryDirectory() as tmp, JizaiSQLiteHub(':memory:') as hub:
                repo = self.repo(Path(tmp)); bridge = RunEventBridge(hub)
                runner = ControlledCliRunner(bridge)
                profile = ControlledRunProfile('sleep', (sys.executable, '-c', 'import time; time.sleep(60)'), (sys.executable, '-c', 'pass'))
                try:
                    with patch('jizaihou.signal.kernel.SignalStreamKernel.feed', side_effect=RuntimeError('probe failed')):
                        rid = runner.start_profile(repo, profile)
                        job = runner._jobs[rid]
                        self.wait(lambda: bridge.snapshot(rid)['state'] == 'unknown')
                        job['thread'].join(1)
                    self.assertIs(runner._jobs.get(rid), job)
                    self.assertEqual(bridge.snapshot(rid)['pid'], job['process'].pid)
                    self.assertIsNotNone(bridge.snapshot(rid)['process_created'])
                    (runner.close() if close else runner.cancel(rid))
                    self.assertIsNotNone(job['process'].poll())
                    self.assertNotIn(rid, runner._jobs)
                    with self.assertRaises(ValueError):
                        bridge.update(rid, state='running')
                finally:
                    runner.close()
                    if job['process'].poll() is None:
                        job['process'].terminate()
                        job['process'].wait(timeout=2)

    def test_readonly_bypass_and_external_revision_cas(self):
        with JizaiSQLiteHub(':memory:') as hub:
            owner = RunEventBridge(hub)
            owner.create('r', target_id='t', cwd='.')
            before = hub.get_run('r')
            readonly = RunEventBridge(hub, readonly=True)
            observer = RunEventBridge(hub, recover_on_init=False)
            self.assertEqual(hub.get_run('r'), before)
            for method, args, kwargs in (
                    ('create', ('other',), dict(target_id='t', cwd='.')),
                    ('update', ('r',), dict(state='running')),
                    ('reserve_review', ('r', 1), {}),
                    ('require_decision', ('r',), dict(choices=('yes',), prompt='approve')),
                    ('respond', ('r', 'd', 1, 'yes'), {})):
                with self.assertRaises(PermissionError):
                    getattr(readonly, method)(*args, **kwargs)
            cursor = observer.snapshot('r')['cursor']
            self.assertEqual(observer.events_after('r', cursor), [])
            pending = owner.require_decision('r', choices=('yes',), prompt='approve')
            self.assertEqual(readonly.snapshot('r')['revision'], pending['revision'])
            event = observer.events_after('r', cursor)[0]
            self.assertEqual(event['kind'], 'resync_required')
            self.assertEqual(observer.events_after('r', event['cursor']), [])
            self.assertEqual(observer.events_after('r', dict(epoch=observer.epoch, seq=observer._seq + 1))[0]['kind'], 'resync_required')
            args = ('r', pending['pending']['decision_id'], pending['revision'], 'yes')
            for bad in (True, 'YES', {'answer': 'yes'}):
                self.assertEqual(observer.respond(*args[:3], bad)['status'], 'rejected')
            with patch.object(hub, 'save_run', return_value=False):
                self.assertEqual(observer.respond(*args)['status'], 'stale')
            self.assertEqual(observer.respond(*args)['status'], 'applied')
            self.assertEqual(owner.respond(*args)['status'], 'already_applied')
            self.assertEqual(owner.events_after('r', pending['cursor'])[0]['kind'], 'resync_required')

    def test_cross_process_response_reads_latest_snapshot(self):
        script = '''
import os, sys
from jizaihou.core.storage import JizaiSQLiteHub
from jizaihou.protocol.run_events import RunEventBridge
with JizaiSQLiteHub(home=sys.argv[1]) as hub:
    bridge = RunEventBridge(hub, recover_on_init=False)
    bridge.update('r', owner_pid=os.getpid())
    bridge.require_decision('r', choices=('yes',), prompt='approve')
    bridge.create('late', target_id='t', cwd='.')
    bridge.require_decision('late', choices=('yes',), prompt='approve')
'''
        with tempfile.TemporaryDirectory() as tmp, JizaiSQLiteHub(home=tmp) as hub:
            owner = RunEventBridge(hub)
            owner.create('r', target_id='t', cwd='.')
            observer = RunEventBridge(hub, recover_on_init=False)
            cursor = observer.snapshot('r')['cursor']
            subprocess.run([sys.executable, '-B', '-c', script, tmp], check=True, capture_output=True, timeout=10)
            self.assertEqual(observer.events_after('r', cursor)[0]['kind'], 'resync_required')
            for rid in ('r', 'late'):
                pending = hub.get_run(rid)
                self.assertEqual(observer.respond(rid, pending['pending']['decision_id'], pending['revision'], 'yes')['status'], 'applied')

    def test_async_decision_dropped_after_context_change(self):
        for completed, change in ((done, kind) for done in (False, True) for kind in ('settled', 'fingerprint', 'scope', 'persist', 'target', 'advisor')):
            with self.subTest(completed=completed, change=change), tempfile.TemporaryDirectory() as tmp, JizaiEngine(home=tmp, load_plugins=False) as engine:
                entered, release = threading.Event(), threading.Event()
                def advise(packet):
                    entered.set(); release.wait(3)
                    return EscalationDecision(packet.packet_id, 'test',
                        intents=(ActionIntent('late', 'demo', 'read', 'x'),),
                        patches=(PolicyPatch('patch', 'r', rule_payload={'rule_id': 'r', 'domain': 'demo', 'operation': 'read', 'target': 'x'}),))
                advisor = engine.escalation_advisor = Mock()
                advisor.advise.side_effect = advise
                engine.poll_signal_session = Mock(return_value={'phase': 'prompt'})
                controller = engine.ooda
                controller.start_loop('loop', 's', target_id='x', interval_sec=60, allow_patch_persist=True)
                self.assertTrue(entered.wait(2))
                flight = controller._inflight
                if completed:
                    release.set(); self.assertTrue(flight['done'].wait(2))
                packet = {'phase': 'settled_done'} if change == 'settled' else {'phase': 'prompt'}
                if change == 'fingerprint': packet['slots'] = {'new': 'incident'}
                if change == 'advisor': engine.escalation_advisor = Mock()
                try:
                    with patch.object(engine, 'execute', wraps=engine.execute) as execute, patch.object(engine, 'save_signal_rule', wraps=engine.save_signal_rule) as save:
                        out = controller.step('s', loop_key='loop', target_id='other' if change == 'target' else 'x', packet=packet,
                            advisor_scope=CapabilityScope() if change == 'scope' else None, allow_patch_persist=change != 'persist')
                        if not completed:
                            cancelled = flight['cancel'].is_set()
                            self.assertIs(controller._inflight, flight)
                            self.assertFalse(controller.advisor_available)
                            engine.escalation_advisor = advisor
                            controller.step('s', loop_key='loop', target_id='x', packet={'phase': 'prompt'}, allow_patch_persist=True)
                            advisor.advise.assert_called_once()
                            self.assertIs(controller._inflight, flight)
                            release.set(); self.assertTrue(flight['done'].wait(2))
                            controller.step('s', loop_key='loop', target_id='x', packet={'phase': 'prompt'},
                                            allow_patch_persist=True, escalation_cooldown_ms=10**12)
                        execute.assert_not_called(); save.assert_not_called()
                        if not completed:
                            self.assertTrue(cancelled)
                finally:
                    release.set()
                    self.assertTrue(flight['done'].wait(2))
                self.assertEqual(out.errors, ())
                self.assertIsNone(engine.get_signal_rule('r'))
                self.assertEqual(sum(bool(e['payload'].get('stale_dropped')) for e in engine.kernel.storage.list_audit_events()), 1)

    def test_macro_outer_expect_is_required(self):
        with tempfile.TemporaryDirectory() as tmp, JizaiEngine(home=tmp, load_plugins=False) as engine:
            target = Path(tmp) / 'input.txt'; target.write_text('value', encoding='utf-8')
            skill = engine.compiler.compile_action_macro('macro', 'fs', r'fs:macro:',
                [ActionIntent('read', 'fs', 'read_text', str(target))])
            intent = ActionIntent('outer', 'fs', 'macro', str(target), params={'expect': {'kind': 'output_equals', 'value': 'wrong'}})
            result = engine.execute(intent)
            self.assertFalse(result.ok)
            self.assertTrue(result.post_diff['replayed_macro'])
            self.assertTrue(result.post_diff['compiled_fast_path'])
            self.assertFalse(result.post_diff['verified'])
            self.assertTrue(result.output['replayed_steps'][0]['ok'])
            self.assertEqual(engine.kernel.storage.get_skill_runtime_state(skill.skill_id)['consecutive_failures'], 1)
            self.assertFalse(engine.kernel.storage.list_audit_events()[0]['payload']['ok'])

    def test_cdp_js_exception_is_failure(self):
        for operation, method in (('evaluate_js', 'Runtime.evaluate'), ('cdp_call', 'Runtime.evaluate'), ('cdp_call', 'Runtime.getHeapUsage')):
            for details in ({'text': 'Uncaught', 'exception': {'description': 'Error: broken'}}, {}):
                with self.subTest(operation=operation, method=method, details=details):
                    result = {'result': {'value': 42}, 'exceptionDetails': details}
                    frames = [(1, json.dumps({'id': n, 'result': result}).encode()) for n in (1, 2)]
                    client = LoopbackCdpClient()
                    router = ChannelWaterfallRouter([Tier1CdpDriver(client=client)])
                    url = 'ws://127.0.0.1:9222/x'
                    params = {'expression': 'throw Error()'} if method == 'Runtime.evaluate' else {}
                    intent = ActionIntent('js', 'cdp', operation, url,
                        params=params if operation == 'evaluate_js' else {'method': method, 'params': params})
                    failed = method == 'Runtime.evaluate' and bool(details)
                    with patch('jizaihou.channels.tier1_cdp.socket.create_connection') as connect, patch('jizaihou.channels.tier1_cdp._ws_handshake', return_value=bytearray()), patch('jizaihou.channels.tier1_cdp._ws_send_frame'), patch('jizaihou.channels.tier1_cdp._ws_recv_message', side_effect=frames):
                        receipt = router.route(intent)
                        self.assertTrue(receipt.pre_guard_passed)
                        self.assertIsNotNone(receipt.channel_used)
                        self.assertEqual(receipt.ok, not failed)
                        if failed:
                            self.assertIn('CdpProtocolError: Runtime.evaluate failed: Uncaught: Error: broken', receipt.error)
                            with self.assertRaisesRegex(CdpProtocolError, 'Uncaught: Error: broken'):
                                client.call_method(url, method, params)
                        else:
                            self.assertEqual(receipt.output, result)
                            self.assertEqual(client.call_method(url, method, params), result)
                        self.assertEqual(connect.return_value.close.call_count, 2)
