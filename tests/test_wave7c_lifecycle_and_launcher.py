from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, redirect_stdout
import io
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import Mock, patch

from jizaihou.cli import main
from jizaihou.engine import JizaiEngine
from jizaihou.launcher import ManagedTargetProcess, PythonZeroPatchLauncher
from jizaihou.protocol.cdp_bridge import CdpVirtualStateSlot, PersistentCdpSession
from jizaihou.protocol.discovery import SlotDiscoveryRegistry, is_pid_alive
from jizaihou.state import LiveStateSlot

class LifecycleAndLauncherTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.home = self.root / 'home'
        self.processes = []
        original = ManagedTargetProcess.__init__
        def track(handle, *args, **options):
            original(handle, *args, **options)
            self.addCleanup(handle.terminate)
            self.processes.append(handle)
        self.enterContext(patch.object(ManagedTargetProcess, '__init__', track))

    def script(self, name, body):
        path = self.root / name
        path.write_text(body, encoding='utf-8')
        return path

    def reap(self, process):
        if process.poll() is None:
            process.kill()
        process.wait(timeout=5)
        for stream in (process.stdout, process.stderr):
            if stream is not None:
                stream.close()

    def wait_until(self, predicate, timeout=5):
        deadline = time.monotonic() + timeout
        while not predicate():
            self.assertLess(time.monotonic(), deadline)
            time.sleep(.01)

    def test_named_targets_adopt_only_automatic_session_placeholders(self):
        for mode in ('automatic', 'explicit', 'annotated', 'active'):
            explicit = mode != 'automatic'
            with self.subTest(mode=mode), JizaiEngine(home=self.home, load_plugins=False) as engine:
                if mode == 'explicit':
                    engine.register_target(target_id='s', signal_session_id='s')
                engine.open_signal_session(session_id='s', log_paths=(self.script('session.log', 'ready\n'),))
                original = engine.get_target('s')
                if mode == 'annotated':
                    original.metadata['note'] = 'keep'
                if mode == 'active':
                    engine.start_ooda_loop('s-loop', 's', target_id='s')
                session = engine.signal_sessions['s']
                engine.register_target(target_id='a', signal_session_id='s')
                self.assertIs(engine.get_target('s'), original if explicit else None)
                engine.register_target(target_id='b', signal_session_id='s')
                engine.close_target('a')
                self.assertFalse(session._closed)
                engine.close_target('b')
                self.assertEqual(session._closed, not explicit)
                if explicit:
                    engine.close_target('s')
                self.assertTrue(session._closed)
                self.assertEqual(engine.signal_sessions, {})
                self.assertEqual(engine.list_ooda_loops(), [])

    def test_implicit_ws_and_pid_aliases_are_removed_on_last_close(self):
        for mode in ('cdp', 'pid'):
            with self.subTest(mode=mode), JizaiEngine(home=self.home, load_plugins=False) as engine:
                cdp = PersistentCdpSession('ws://127.0.0.1:9222/shared')
                handles = [Mock(pid=7777), Mock(pid=7777)]
                for key, handle in zip(('a', 'b'), handles):
                    if mode == 'cdp':
                        engine.state_slots[key] = CdpVirtualStateSlot(key, session=cdp)
                        engine.cdp_sessions[key] = cdp
                    else:
                        engine.managed_processes[key] = handle
                    engine.register_target(target_id=key, slot_id=key)
                with patch.object(cdp, 'close', wraps=cdp.close) as close_cdp:
                    self.assertTrue(engine.close_target('a')['ok'])
                    close_cdp.assert_not_called()
                    for handle in handles:
                        handle.terminate.assert_not_called()
                    registry = engine.state_slots if mode == 'cdp' else engine.managed_processes
                    self.assertEqual(set(registry), {'a', 'b'})
                    self.assertTrue(engine.close_target('b')['ok'])
                for registry in (engine.state_slots, engine.cdp_sessions, engine.managed_processes):
                    self.assertEqual(registry, {})

    def test_shared_resources_aliases_and_session_registration_race(self):
        engine = JizaiEngine(home=self.home, load_plugins=False)
        self.addCleanup(engine.close)
        slot = LiveStateSlot('a', {'value': 1})
        engine.kernel.providers.register('state_adapter', 'shared', slot, priority=1)
        process = engine.python_launcher.launch(
            script=self.script('shared.py', 'import time\ntime.sleep(30)\n'),
            access_mode='inspect_only')
        engine.managed_processes['a'] = process
        engine.register_target(target_id='a', pid=process.pid)
        sid = engine.open_signal_session(session_id='shared', pid=process.pid,
                                         enable_recommended=False)
        session = engine.signal_sessions[sid]
        engine.register_target(target_id='b', slot_id='a', signal_session_id=sid)
        engine.start_ooda_loop('b-loop', sid, target_id='b')
        with patch.object(slot, 'close', wraps=slot.close) as close_slot, \
                patch.object(session, 'close', wraps=session.close) as close_session:
            self.assertTrue(engine.close_target('a')['ok'])
            close_slot.assert_not_called()
            slot.mutate(path='value', value=2)
            self.assertEqual(slot.inspect('value')['value'], 2)
            self.assertTrue(process.is_alive())
            self.assertIs(engine.state_slots['a'], slot)
            self.assertIs(engine.managed_processes['a'], process)
            self.assertIs(engine.signal_sessions[sid], session)
            self.assertEqual([x['loop_id'] for x in engine.list_ooda_loops()], ['b-loop'])
            engine.state_slots['alias'] = slot
            engine.signal_sessions['alias-s'] = session
            engine.register_target(target_id='c', slot_id='alias', signal_session_id='alias-s')
            self.assertEqual(set(engine.state_slots), {'a', 'alias'})
            self.assertEqual(set(engine.signal_sessions), {sid, 'alias-s'})
            self.assertTrue(engine.close_target('b')['ok'])
            close_slot.assert_not_called()
            close_session.assert_not_called()
            self.assertTrue(engine.close_target('c')['ok'])
            close_slot.assert_called_once()
            close_session.assert_called_once()
        self.assertFalse(process.is_alive())
        self.assertTrue(session._closed)
        self.assertEqual(engine.list_ooda_loops(), [])
        for registry in (engine.state_slots, engine.signal_sessions, engine.managed_processes):
            self.assertEqual(registry, {})
        self.assertEqual(engine._signal_guards, {})
        engine.refresh_providers()
        self.assertNotIn('a', engine.state_slots)

        cdp = PersistentCdpSession('ws://127.0.0.1:9222/shared')
        engine.cdp_sessions['cdp'] = cdp
        engine.state_slots['cdp'] = CdpVirtualStateSlot('cdp', session=cdp)
        engine.register_target(target_id='cdp', slot_id='cdp')
        engine.register_target(target_id='ws-only', ws_url=cdp.ws_url)
        with patch.object(cdp, 'close', wraps=cdp.close) as close_cdp:
            engine.close_target('cdp')
            close_cdp.assert_not_called()
            self.assertIn('cdp', engine.state_slots)
            self.assertIn('cdp', engine.cdp_sessions)
            engine.close_target('ws-only')
            close_cdp.assert_called_once()
        self.assertEqual(engine.cdp_sessions, {})
        self.assertEqual(engine.state_slots, {})
        with ThreadPoolExecutor() as pool:
            engine.open_signal_session(session_id='s', log_paths=(self.script('race.log', 'ready\n'),))
            session = engine.signal_sessions['s']
            close_session = engine.close_signal_session
            def late_reference(sid, **options):
                engine.register_target(target_id='b', signal_session_id=sid)
                return close_session(sid, **options)
            with patch.object(engine, 'close_signal_session', side_effect=late_reference):
                self.assertTrue(engine.close_target('s')['ok'])
            self.assertIs(engine.signal_sessions.get('s'), session)
            self.assertIsNotNone(engine.get_target('b'))
            close = session.close
            def while_closing():
                with self.assertRaisesRegex(RuntimeError, 'closing'):
                    pool.submit(engine.register_target, target_id='late', signal_session_id='s').result(1)
                pool.submit(engine.register_target, target_id='unrelated').result(1)
                close()
            with patch.object(session, 'close', side_effect=while_closing):
                self.assertTrue(engine.close_target('b')['ok'])
            self.assertTrue(session._closed)
            self.assertIsNone(engine.get_target('late'))

    def test_cli_launch_outlives_owned_engine_but_injected_engine_keeps_ownership(self):
        gate, done = self.root / 'go', self.root / 'done'
        script = self.script('detached.py',
            "import sys, time\nfrom pathlib import Path\n"
            f"while not Path({str(gate)!r}).exists(): time.sleep(.01)\n"
            "print('o' * 250000, flush=True)\n"
            "print('e' * 250000, file=sys.stderr, flush=True)\n"
            f"Path({str(done)!r}).touch()\ntime.sleep(30)\n")
        owned = JizaiEngine(home=self.home, load_plugins=False)
        self.addCleanup(owned.close)
        argv = ['--home', str(self.home), 'trainer', 'launch', '--script', str(script),
                '--access-mode', 'inspect_only']
        output = io.StringIO()
        with patch('jizaihou.cli.JizaiEngine', return_value=owned), redirect_stdout(output):
            self.assertEqual(main(argv), 0)
        self.assertEqual(json.loads(output.getvalue())['pid'], self.processes[0].pid)
        self.assertTrue(owned.kernel.storage.closed)
        self.assertTrue(self.processes[0].is_alive())
        self.processes[0].terminate()
        with JizaiEngine(home=self.home, load_plugins=False) as engine:
            with redirect_stdout(io.StringIO()):
                self.assertEqual(main(argv, engine=engine), 0)
            self.assertTrue(self.processes[-1].is_alive())
            self.assertIn(self.processes[-1], engine.managed_processes.values())
        self.assertFalse(self.processes[-1].is_alive())
        registry = SlotDiscoveryRegistry(home=self.home)
        def stop_targets():
            for ann in registry.list_active():
                try:
                    os.kill(ann.pid, signal.SIGTERM)
                except ProcessLookupError:
                    continue
                self.wait_until(lambda: not is_pid_alive(ann.pid))
        self.addCleanup(stop_targets)
        process = subprocess.Popen([sys.executable, '-m', 'jizaihou.cli', *argv],
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        self.addCleanup(self.reap, process)
        output, errors = process.communicate(timeout=10)
        self.assertEqual(process.returncode, 0, errors)
        pid = json.loads(output)['pid']
        self.assertTrue(is_pid_alive(pid))
        gate.touch()
        self.wait_until(done.exists)
        self.assertTrue(is_pid_alive(pid))

    def test_both_pipes_are_drained_with_bounded_tails_and_closed_at_eof(self):
        script = self.script('noisy.py',
            "import sys, time\ntime.sleep(.3)\n"
            "print('o' * 250000 + 'stdout-end', flush=True)\n"
            "print('e' * 250000 + 'stderr-end', file=sys.stderr, flush=True)\n")
        for inherited in (False, True):
            with self.subTest(inherited=inherited), ExitStack() as resources:
                if inherited:
                    pipes = [os.pipe(), os.pipe()]
                    writers = [resources.enter_context(os.fdopen(w, 'wb')) for _, w in pipes]
                    child = subprocess.Popen([sys.executable, '-B', str(script)],
                                             stdout=writers[0], stderr=writers[1])
                    self.addCleanup(self.reap, child)
                    child.stdout, child.stderr = [os.fdopen(r, 'r') for r, _ in pipes]
                    process = ManagedTargetProcess(child, None, home=self.home)
                else:
                    process = PythonZeroPatchLauncher(home=self.home).launch(script=script, access_mode='inspect_only')
                self.assertEqual(process.process.wait(timeout=8), 0)
                if inherited:
                    self.assertEqual(process.terminate(timeout=.05), 0)
                    self.assertTrue(process.process.stdout.closed and process.process.stderr.closed)
                self.wait_until(
                    lambda: (
                        process.process.stdout.closed
                        and process.process.stderr.closed
                        and all(not thread.is_alive() for thread in process._drainers)
                    ),
                    2,
                )
                tails = process.output_tail
                self.assertTrue(tails['stdout'].endswith('stdout-end\n'))
                self.assertTrue(tails['stderr'].endswith('stderr-end\n'))
                self.assertTrue(all(len(value) <= 8192 for value in tails.values()))
                self.assertTrue(all(not thread.is_alive() for thread in process._drainers))

    def test_startup_failure_and_timeout_drain_and_reap_real_children(self):
        launcher = PythonZeroPatchLauncher(home=self.home)
        for body, timeout, error, pattern in (
            ("import sys\nsys.stderr.write('x' * 250000)\nraise RuntimeError('startup-marker')\n",
             5, RuntimeError, 'startup-marker'),
            ('import time\ntime.sleep(30)\n', .2, TimeoutError, 'Timed out'),
        ):
            with self.subTest(error=error.__name__), \
                    patch.object(launcher._registry, 'list_active', return_value=[]):
                with self.assertRaisesRegex(error, pattern):
                    launcher.launch(script=self.script('startup.py', body),
                                    access_mode='inspect_only', wait_timeout=timeout)
            self.assertIsNotNone(self.processes[-1].process.poll())
            self.assertTrue(self.processes[-1].process.stdout.closed and self.processes[-1].process.stderr.closed)
        with self.assertRaises(TypeError):
            launcher.launch(module='unused', detached='false')
