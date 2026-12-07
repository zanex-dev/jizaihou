"""Executable regressions for the eight wave 7F audit residuals."""

from concurrent.futures import ThreadPoolExecutor
import io
import json
import os
from pathlib import Path
import socket
import sys
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from jizaihou.bridges.mcp_stdio import JizaiMcpServer, build_jizai_tool_specs
from jizaihou.compiler.weaver import JizaishikiCompiler
from jizaihou.core.contracts import ActionIntent
from jizaihou.core.storage import JizaiSQLiteHub
from jizaihou.engine import JizaiEngine
from jizaihou.launcher.adapter_emitter import _render_blender_addon
from jizaihou.launcher.attach_python import PythonLivePidAttacher
from jizaihou.protocol.cdp_bridge import CdpVirtualStateSlot
from jizaihou.protocol.jrp import JrpLoopbackClient, JrpSlotServer, Tier0RealityProtocolDriver
from jizaihou.state.live_slot import LiveStateSlot, ObjectAddressError


class AuditResidualTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.home = Path(self.tmp.name)

    def test_mcp_all_writes_validate_and_forward_revision(self):
        slot = LiveStateSlot('slot', {'value': 0})
        self.addCleanup(slot.close)
        driver = Tier0RealityProtocolDriver(slots={'slot': slot})
        handler = next(s.handler for s in build_jizai_tool_specs(SimpleNamespace(execute=driver.execute))
                       if s.name == 'jizai_state_mutate')
        for action in (' MuTaTe ', 'UNDO', 'redo', 'commit'):
            args = dict(target='slot', action=action, path='value', value=9)
            for invalid in (True, False, 1.0, '1'):
                with self.subTest(action=action, invalid=invalid), self.assertRaises((TypeError, ValueError)):
                    handler({**args, 'expected_rev': invalid})
            self.assertFalse(handler({**args, 'expected_rev': -1})['ok'])
        for action in ('mutate', 'undo', 'redo', 'commit'):
            self.assertTrue(handler(dict(target='slot', action=action, path='value', value=9,
                                         expected_rev=slot.rev))['ok'])
        self.assertEqual(slot.root['value'], 9)

    def test_slot_revision_types_rejected_before_any_write_or_preflight(self):
        session = Mock()
        slots = (LiveStateSlot('python', {'value': 0}), CdpVirtualStateSlot('js', session))
        for slot in slots:
            self.addCleanup(slot.close)
            for invalid in (True, False, 1.0, '1'):
                for kwargs in ({'path': 'value', 'value': 9}, {'command': 'change', 'dry_run': True}):
                    with self.subTest(slot=slot.slot_id, invalid=invalid, kwargs=kwargs):
                        with self.assertRaises((TypeError, ValueError)):
                            slot.mutate(expected_rev=invalid, **kwargs)
            self.assertEqual(slot.rev, 1)
        session.evaluate_json.assert_not_called()
        slots[0].mutate(path='value', value=9, expected_rev=None)
        session.evaluate_json.return_value = {'ok': True, 'before': 0, 'after': 9}
        self.assertEqual(slots[1].mutate(path='value', value=9, expected_rev=1)['rev'], 2)

    def test_history_partial_setter_failure_invalidates_revision_and_redo(self):
        failure = RuntimeError('partial setter failure')
        class Partial:
            fail = False
            _value = 0
            @property
            def value(self):
                return self._value
            @value.setter
            def value(self, value):
                self._value = value
                if self.fail:
                    raise failure
        for action, value in (('undo', 0), ('redo', 2)):
            root, audit = Partial(), Mock()
            slot = LiveStateSlot(action, root, audit_callback=audit)
            self.addCleanup(slot.close)
            slot.mutate(path='value', value=1)
            slot.mutate(path='value', value=2)
            slot.undo()
            revision = slot.rev
            root.fail = True
            with self.assertLogs('jizaihou.state.live_slot', level='ERROR'):
                with self.assertRaises(RuntimeError) as caught:
                    getattr(slot, action)()
            self.assertIs(caught.exception, failure)
            self.assertEqual((root.value, slot.rev, slot.can_redo), (value, revision + 1, False))
            self.assertEqual(audit.call_args.args[1]['status'], 'uncertain')
            self.assertEqual(audit.call_args.args[1]['rev'], slot.rev)
        slot = LiveStateSlot('preflight', {'items': [0]})
        self.addCleanup(slot.close)
        slot.mutate(path='items[0]', value=1)
        slot.root['items'] = (1,)
        with self.assertRaises(ObjectAddressError):
            slot.undo()
        self.assertEqual((slot.rev, slot.history_depth), (2, 1))

    def test_history_command_restore_failure_preserves_original_exception(self):
        failure = RuntimeError('partial restore')
        class PartialDict(dict):
            fail = False
            def __setitem__(self, key, value):
                super().__setitem__(key, value)
                if self.fail:
                    raise failure
        for action in ('undo', 'redo'):
            root = PartialDict(value=0)
            root['change'] = lambda: root.update(value=1)
            audit = Mock(side_effect=ValueError('audit failed'))
            slot = LiveStateSlot(action, root, audit_callback=audit)
            self.addCleanup(slot.close)
            slot.mutate(command='change')
            if action == 'redo':
                slot.undo()
            revision = slot.rev
            root.fail = True
            with self.assertLogs('jizaihou.state.live_slot', level='ERROR'):
                with self.assertRaises(RuntimeError) as caught:
                    getattr(slot, action)()
            self.assertIs(caught.exception, failure)
            self.assertEqual((slot.rev, slot.can_redo), (revision + 1, False))
            self.assertIn('Failure audit callback raised ValueError', failure.__notes__)

    def test_skill_toggles_preserve_concurrent_outcomes(self):
        with JizaiSQLiteHub(home=self.home) as hub, JizaiSQLiteHub(home=self.home) as writer:
            compiler = JizaishikiCompiler(hub)
            skill = compiler.compile_action_macro('counter', 'demo', 'never', [ActionIntent('a', 'demo', 'query')])
            transaction = hub.transaction
            with ThreadPoolExecutor(max_workers=1) as pool:
                def before_transaction(**kwargs):
                    pool.submit(writer.record_skill_outcome, skill.skill_id, False,
                                max_consecutive_failures=3, error='concurrent').result(timeout=3)
                    return transaction(**kwargs)
                for action in ('disable_skill', 'enable_skill'):
                    before = writer.get_skill_runtime_state(skill.skill_id)['total_runs']
                    with patch.object(hub, 'transaction', side_effect=before_transaction):
                        self.assertIsNotNone(getattr(compiler, action)(skill.skill_id))
                    state = writer.get_skill_runtime_state(skill.skill_id)
                    self.assertEqual(state['total_runs'], before + 1)
                    self.assertEqual(state['consecutive_failures'], 1 if action == 'disable_skill' else 0)
                    self.assertEqual(state['suspended'], action == 'disable_skill')
                    self.assertEqual(state['last_error'], 'concurrent' if state['suspended'] else '')
                self.assertEqual(compiler.record_outcome(skill.skill_id, False)['total_runs'], 3)
            self.assertIsNone(compiler.enable_skill('missing'))

    def test_slot_replacement_closes_only_unshared_instances(self):
        with JizaiEngine(home=self.home, load_plugins=False, drivers=[]) as engine:
            for shared in (False, True):
                old = engine.register_state_slot('slot', {'value': 0})
                self.addCleanup(old.close)
                old.freeze('value', value=1)
                thread = old.freezer._thread
                self.assertIs(engine.register_state_slot(old), old)
                self.assertTrue(thread.is_alive())
                if shared:
                    engine.state_slots['alias'] = old
                    engine.register_target(target_id='alias', slot_id='alias')
                new = engine.register_state_slot('slot', {'value': 2})
                self.assertIs(engine.state_slots['slot'], new)
                self.assertEqual(thread.is_alive(), shared)
                if shared:
                    self.assertTrue(engine.close_target('alias')['ok'])
                    self.assertFalse(thread.is_alive())
                    self.assertIs(engine.state_slots['slot'], new)
            adapter = {'slot_id': 'provider'}
            engine.kernel.providers.register('state_adapter', 'metadata', adapter)
            engine.register_state_slot('provider', {})
            engine.close_target('provider')
            engine.refresh_providers()
            self.assertNotIn('provider', engine.state_slots)

    def test_same_slot_registration_allows_setter_target_lookup(self):
        with JizaiEngine(home=self.home, load_plugins=False, drivers=[]) as engine, ThreadPoolExecutor(max_workers=1) as pool:
            entered = threading.Event()
            inject = engine._inject_slot_audit
            registration = None
            def audit(slot):
                entered.set()
                inject(slot)
            def setter(root, value):
                nonlocal registration
                registration = pool.submit(engine.register_state_slot, slot)
                self.assertTrue(entered.wait(2))
                acquired = engine._target_lock.acquire(timeout=1)
                try:
                    self.assertTrue(acquired, 'registry lock held while waiting for slot')
                    self.assertIsNotNone(engine.get_target('slot'))
                finally:
                    if acquired:
                        engine._target_lock.release()
                root.__dict__['value'] = value
            class Root:
                value = property(lambda root: root.__dict__.get('value', 0), setter)
            slot = engine.register_state_slot('slot', Root())
            with patch.object(engine, '_inject_slot_audit', side_effect=audit):
                slot.mutate(path='value', value=1)
                self.assertIs(registration.result(timeout=2), slot)
            self.assertEqual(slot.inspect('value')['value'], 1)

    def test_detach_preserves_shared_host_announcement(self):
        attacher = PythonLivePidAttacher(home=self.home)
        client = JrpLoopbackClient()
        host = JrpSlotServer(LiveStateSlot('host', {}), home=self.home, access_mode='inspect_only').start()
        self.addCleanup(host.stop)
        def remote(_pid, payload):
            exec(compile(Path(payload).read_text(encoding='utf-8'), '<detach>', 'exec'), {})
        with patch.object(sys, '_jizaihou_attached_server', None, create=True), \
                patch.object(sys, '_jizaihou_attached_home', str(self.home), create=True), \
                patch.object(sys, 'remote_exec', side_effect=remote, create=True):
            self.assertTrue(attacher.attach(os.getpid(), allow_self=True).reused)
            result = attacher.detach(os.getpid())
            self.assertFalse(result['detached'])
            self.assertIsNotNone(attacher.registry.resolve('host'))
            self.assertEqual(client.handshake(host.endpoint)['slot_id'], 'host')
            owned = JrpSlotServer(LiveStateSlot('injected', {}), home=self.home, access_mode='inspect_only').start()
            self.addCleanup(owned.stop)
            sys._jizaihou_attached_server = owned
            self.assertTrue(attacher.detach(os.getpid())['detached'])
            self.assertFalse(owned.is_running)
            self.assertIsNone(attacher.registry.resolve('injected'))
            self.assertIsNotNone(attacher.registry.resolve('host'))
            sys._jizaihou_attached_server = None
            sys._jizaihou_attached_home = str(self.home)
        self.assertEqual(list(attacher.staging_dir.iterdir()), [])

    def test_stdio_surrogates_rejected_and_response_encoding_survives(self):
        engine = SimpleNamespace(list_windows=lambda: ['\ud800'])
        for framing in ('ndjson', 'content-length'):
            requests = [{'id': '\ud800', 'method': 'tools/list'},
                        {'id': 2, 'method': 'tools/list', 'params': {'nested': [{'\udfff': 'x'}]}},
                        {'id': 3, 'method': 'tools/call', 'params': {'name': 'jizai_windows'}},
                        {'id': '\U0001f600', 'method': 'tools/list'}]
            bodies = [json.dumps(r).encode() for r in requests]
            wire = b''.join((f'Content-Length: {len(b)}\r\n\r\n'.encode() + b)
                            if framing == 'content-length' else b + b'\n' for b in bodies)
            output = io.BytesIO()
            server = JizaiMcpServer(engine, framing=framing)
            with patch.object(server, 'handle_request', wraps=server.handle_request) as dispatch:
                server.serve_stdio(io.BytesIO(wire), output)
            stream, responses = io.BytesIO(output.getvalue()), []
            while line := stream.readline():
                if framing == 'content-length':
                    size = int(line.split(b':')[1])
                    self.assertEqual(stream.readline(), b'\r\n')
                    line = stream.read(size)
                responses.append(json.loads(line))
            self.assertEqual([r['error']['code'] for r in responses[:2]], [-32700, -32700])
            self.assertIn('result', responses[2])
            self.assertEqual(responses[-1]['id'], '\U0001f600')
            self.assertEqual(dispatch.call_count, 2)

    def test_blender_unregister_releases_idle_and_pending_connections(self):
        bpy = SimpleNamespace(app=SimpleNamespace(timers=Mock()))
        namespace = {}
        with patch.dict(sys.modules, {'bpy': bpy}):
            exec(compile(_render_blender_addon('test', 0), '<blender>', 'exec'), namespace)
        namespace['unregister']()
        for pending in (False, True):
            accepted, accept = threading.Event(), socket.socket.accept
            def accept_connection(sock):
                connection = accept(sock)
                accepted.set()
                return connection
            with patch.object(socket.socket, 'accept', accept_connection):
                namespace['register']()
                deadline = time.monotonic() + 2
                while namespace['_SERVER'] is None:
                    self.assertLess(time.monotonic(), deadline)
                    time.sleep(.005)
                conn = socket.create_connection(namespace['_SERVER'].getsockname(), timeout=2)
                self.addCleanup(conn.close)
                self.assertTrue(accepted.wait(2))
            self.addCleanup(namespace['unregister'])
            listener, thread = namespace['_SERVER'], namespace['_THREAD']
            with conn:
                if pending:
                    conn.sendall(b'{"id":1,"method":"jrp.inspect","params":{"path":"value"}}\n')
                deadline = time.monotonic() + 2
                while pending and namespace['_MAIN_QUEUE'].empty():
                    self.assertLess(time.monotonic(), deadline)
                    time.sleep(.005)
                namespace['unregister']()
                self.assertFalse(thread.is_alive())
                self.assertEqual(listener.fileno(), -1)
                self.assertTrue(namespace['_MAIN_QUEUE'].empty())
            namespace['_drain_main_queue']()
            self.assertTrue(namespace['_MAIN_QUEUE'].empty())
        namespace['register']()
        thread = namespace['_THREAD']
        namespace['unregister']()
        self.assertFalse(thread.is_alive())
        self.assertEqual(namespace['_SERVER'].fileno(), -1)

    def test_slot_replacement_preserves_shared_cdp_and_cleans_unshared(self):
        ws_url = 'ws://127.0.0.1:9222/shared-slot'
        with JizaiEngine(home=self.home, load_plugins=False, drivers=[]) as engine:
            cdp_slot = engine.mount_cdp_slot('s', ws_url)
            shared_session = cdp_slot._session
            engine.register_target(target_id='other', ws_url=ws_url)
            with patch.object(shared_session, 'close', wraps=shared_session.close) as close_spy:
                replacement = engine.register_state_slot('s', {'value': 1})
                self.assertIs(engine.state_slots['s'], replacement)
                close_spy.assert_not_called()
                self.assertIs(engine.cdp_sessions.get('s'), shared_session)
                self.assertTrue(engine.close_target('s')['ok'])
                close_spy.assert_not_called()
                self.assertTrue(engine.close_target('other')['ok'])
                close_spy.assert_called_once()
            self.assertEqual(engine.cdp_sessions, {})

            unshared_slot = engine.mount_cdp_slot('solo', 'ws://127.0.0.1:9222/solo')
            unshared_session = unshared_slot._session
            with patch.object(unshared_session, 'close', wraps=unshared_session.close) as solo_close:
                engine.register_state_slot('solo', {'value': 2})
                solo_close.assert_called_once()
            self.assertNotIn('solo', engine.cdp_sessions)
