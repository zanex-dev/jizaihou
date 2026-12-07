import json
import os
import queue
import shutil
import subprocess
import sys
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from jizaihou.backends.win32_actuation import Win32InputBackend, _POINT, _load_win32_user32_gdi32
from jizaihou.launcher.adapter_emitter import JrpAdapterEmitter
from jizaihou.protocol.jrp import JRP_WRITE_METHODS, JrpLoopbackClient, JrpProtocolError, JrpSlotServer, Tier0RealityProtocolDriver
from jizaihou.state.live_slot import LiveStateSlot, RevisionConflictError


def source(kind):
    with tempfile.TemporaryDirectory() as tmp:
        return JrpAdapterEmitter().emit(kind, tmp).read_text(encoding='utf-8')


def request(method, **params):
    return dict(jsonrpc='2.0', id=1, method=method, params=params)


class TestAdapterGates(unittest.TestCase):
    def node_responses(self, requests, *, writes=False, token='shared'):
        node = shutil.which('node')
        if node is None:
            self.skipTest('Node.js unavailable')
        script = source('node_preload')
        if writes:
            script = script.replace('const ALLOW_WRITES = false;', 'const ALLOW_WRITES = true;')
        script += '\n' + '''
server.ref();
await new Promise(resolve => server.on('listening', resolve));
const responses = [];
for (const req of REQUESTS) {
  responses.push(await new Promise((resolve, reject) => {
    const socket = net.createConnection(server.address().port, '127.0.0.1');
    let received = '';
    socket.on('error', reject);
    socket.on('connect', () => socket.write(JSON.stringify(req) + '\\n'));
    socket.on('data', chunk => {
      received += chunk.toString('utf8');
      if (received.includes('\\n')) { socket.end(); resolve(JSON.parse(received)); }
    });
  }));
}
server.close();
console.log(JSON.stringify(responses));
'''.replace('REQUESTS', json.dumps(requests))
        result = subprocess.run([node, '--input-type=module', '-'], input=script,
                                capture_output=True, text=True, encoding='utf-8', timeout=15,
                                env={**os.environ, 'JIZAIHOU_AUTH_TOKEN': token})
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(result.stdout)

    def test_node_default_readonly_covers_all_write_methods(self):
        reads = [request('jrp.' + method) for method in ('handshake', 'inspect', 'table')]
        reads += [request('jrp.inspect_many', paths=['process.pid']),
                  request('jrp.inspect_batch', paths=['process.pid'])]
        writes = [request(method, path='process.title', value='changed', expected_rev=0,
                          auth_token='shared') for method in sorted(JRP_WRITE_METHODS)]
        responses = self.node_responses(reads + writes)
        self.assertTrue(responses[0]['result']['inspect_only'])
        self.assertTrue(all('result' in row for row in responses[:len(reads)]))
        self.assertTrue(all(row['error']['code'] == -32004 for row in responses[len(reads):]))

    def test_node_explicit_writes_require_token_and_cas_on_every_write(self):
        bad_auth = [request('jrp.mutate', path='process.title', value='changed', expected_rev=0,
                            auth_token=token) for token in (None, '', 'SHARED', True, 1)]
        bad_auth += [{**request('jrp.mutate', auth_token='shared', expected_rev=0),
                      'auth_token': 'wrong'}]
        bad_revs = [request('jrp.commit', auth_token='shared', expected_rev=rev)
                    for rev in (None, True, '0', -1, 0.5)]
        valid = [request('jrp.mutate', path='process.title', value='changed', expected_rev=0),
                 request('jrp.undo', expected_rev=0), request('jrp.undo', expected_rev=1),
                 request('jrp.redo', expected_rev=2), request('jrp.commit', expected_rev=3)]
        valid = [{**req, 'token': 'shared'} for req in valid]
        responses = self.node_responses(bad_auth + bad_revs + valid, writes=True)
        self.assertEqual([r['error']['code'] for r in responses[:len(bad_auth)]], [-32001] * len(bad_auth))
        self.assertEqual([r['error']['code'] for r in responses[len(bad_auth):-5]], [-32002] * len(bad_revs))
        self.assertEqual(responses[-4]['error']['code'], -32002)
        self.assertEqual([responses[i]['result']['rev'] for i in (-5, -3, -2, -1)], [1, 2, 3, 3])
        self.assertEqual(self.node_responses([request('jrp.commit', expected_rev=0,
                                                     auth_token='')], writes=True, token='')[0]['error']['code'], -32001)

    def test_godot_security_and_byte_stream_contract(self):
        script = source('godot_autoload')
        for marker in ('EXPERIMENTAL', 'const ALLOW_WRITES := false', 'inspect_only',
                       'constant_time_compare', 'TYPE_STRING', 'TYPE_INT', 'TYPE_FLOAT',
                       '-32004', '-32001', '-32002', 'expected_rev', 'JIZAIHOU_AUTH_TOKEN',
                       'jrp.inspect_many', 'jrp.inspect_batch', 'PackedByteArray',
                       'MAX_FRAME_BYTES', '.find(10)', '.slice(0, newline).get_string_from_utf8()',
                       '.slice(newline + 1)', 'STATUS_DISCONNECTED', 'STATUS_ERROR',
                       '_buffers.erase(peer)', '_peers.erase(peer)', 'func _exit_tree()',
                       '_buffers.clear()', '_peers.clear()', '_server.stop()'):
            with self.subTest(marker=marker):
                self.assertIn(marker, script)
        self.assertNotIn('peer.get_utf8_string', script)
        self.assertIn('mini(available, MAX_FRAME_BYTES + 1 - buffer.size())', script)
        self.assertLess(script.index('buffer.size() > MAX_FRAME_BYTES'), script.index('_buffers[peer] = buffer'))
        gate = script[script.index('func _dispatch'):script.index('if method == "jrp.handshake"')]
        self.assertIn('method not in READ_METHODS', gate)
        self.assertLess(gate.index('not ALLOW_WRITES'), gate.index('constant_time_compare'))
        self.assertLess(gate.index('constant_time_compare'), gate.index('expected_rev'))
        self.assertIn('params["auth_token"] = parsed[key]', script)

    def test_node_generated_source_is_experimental_and_uses_constant_time_auth(self):
        script = source('node_preload')
        for marker in ('EXPERIMENTAL', 'const ALLOW_WRITES = false;', 'timingSafeEqual',
                       'Number.isSafeInteger(params.expected_rev)', 'inspect_only'):
            self.assertIn(marker, script)

    def test_node_registration_does_not_publish_shared_credentials(self):
        responses = self.node_responses([
            request('jrp.register_entry', alias='title', path='process.title', expected_rev=0, auth_token='shared'),
            request('jrp.table'), request('jrp.commit', expected_rev=0, auth_token='shared')], writes=True)
        self.assertEqual(responses[1]['result']['table']['title'], {'alias': 'title', 'path': 'process.title'})
        self.assertEqual(responses[2]['error']['code'], -32002)

    def test_node_secret_is_absent_from_single_batch_and_parent_reads(self):
        paths = ['process.env.JIZAIHOU_AUTH_TOKEN', 'process.env', 'process', '.']
        probes = [request('jrp.inspect', path=path) for path in paths]
        probes += [request('jrp.' + method, paths=paths[:2]) for method in ('inspect_batch', 'inspect_many')]
        token = 'wave7e-private-token-73'
        responses = self.node_responses(probes + [request('jrp.mutate', path='process.title',
            value='73', expected_rev=0)], writes=True, token=token)
        self.assertFalse(any(token in json.dumps(row) for row in responses), 'Shared token escaped via a read')
        self.assertTrue(all('result' in row for row in responses[-3:-1]))
        self.assertEqual(responses[-1]['error']['code'], -32001)


class TestClientRevision(unittest.TestCase):
    def test_history_cas_rejects_stale_and_invalid_revisions_without_side_effects(self):
        root, committed = {'value': 0}, []
        slot = LiveStateSlot('cas', root, commit_hook=lambda value: committed.append(value['value']))
        client = JrpLoopbackClient()
        with JrpSlotServer(slot, auth_token='shared', auto_announce=False) as server:
            client.mutate(server.endpoint, path='value', value=9, auth_token='shared')
            for method in ('undo', 'redo', 'commit'):
                before = (root.copy(), slot.rev, len(committed))
                for invalid in (-123, True, str(slot.rev), float(slot.rev)):
                    with self.subTest(method=method, revision=invalid):
                        with self.assertRaises(JrpProtocolError) as error:
                            getattr(client, method)(server.endpoint, expected_rev=invalid, auth_token='shared')
                        self.assertEqual(error.exception.code, -32002)
                        self.assertEqual((root, slot.rev, len(committed)), before)
                result = getattr(client, method)(server.endpoint, expected_rev=slot.rev, auth_token='shared')
                self.assertTrue(result[{'undo': 'undone', 'redo': 'redone', 'commit': 'committed'}[method]])
            self.assertEqual((root['value'], committed), (9, [9]))

    def test_history_cas_is_checked_inside_gui_dispatch(self):
        pending = queue.Queue()
        def dispatch(fn):
            if threading.current_thread() is threading.main_thread():
                return fn()
            done = queue.Queue()
            pending.put((fn, done))
            ok, payload = done.get(timeout=3)
            if ok:
                return payload
            raise payload
        slot = LiveStateSlot('queued-cas', {'value': 0}, dispatch_hook=dispatch)
        slot.mutate(path='value', value=9)
        client = JrpLoopbackClient(timeout=3)
        with JrpSlotServer(slot, auth_token='shared', auto_announce=False) as server:
            responses = []
            def undo(revision):
                try:
                    responses.append(client.undo(server.endpoint, expected_rev=revision, auth_token='shared'))
                except JrpProtocolError as error:
                    responses.append(error.code)
            for revision in (2, 3):
                worker = threading.Thread(target=undo, args=(revision,))
                worker.start()
                try:
                    fn, done = pending.get(timeout=3)
                    if revision == 2:
                        slot.mutate(path='value', value=10)
                    try:
                        outcome = (True, fn())
                    except Exception as error:
                        outcome = (False, error)
                    done.put(outcome)
                finally:
                    worker.join(4)
                self.assertFalse(worker.is_alive())
            self.assertEqual(responses[0], -32002)
            self.assertEqual(responses[1]['rev'], 4)
            self.assertEqual((slot.root['value'], slot.rev), (9, 4))

    def test_shared_native_and_cdp_slots_serialize_cas_across_servers(self):
        from jizaihou.protocol.cdp_bridge import CdpVirtualStateSlot, PersistentCdpSession
        from tests.test_cdp_bridge import _MockCdpServer
        cdp = _MockCdpServer(inject_events_per_call=0)
        cdp.start()
        self.addCleanup(cdp.stop)
        client = JrpLoopbackClient(timeout=3)
        for slot in (LiveStateSlot('shared', {'player': {'hp': 100}}),
                     CdpVirtualStateSlot('cdp-cas', PersistentCdpSession(cdp.ws_url))):
            with JrpSlotServer(slot, auth_token='shared', auto_announce=False) as first, \
                    JrpSlotServer(slot, auth_token='shared', auto_announce=False) as second:
                revision = client.mutate(first.endpoint, path='player.hp', value=9, auth_token='shared')['rev']
                barrier, results = threading.Barrier(2), []
                def undo(endpoint):
                    barrier.wait(timeout=3)
                    try:
                        results.append(client.undo(endpoint, expected_rev=revision, auth_token='shared')['rev'])
                    except JrpProtocolError as error:
                        results.append(error.code)
                workers = [threading.Thread(target=undo, args=(endpoint,)) for endpoint in (first.endpoint, second.endpoint)]
                for worker in workers:
                    worker.start()
                for worker in workers:
                    worker.join(4)
                self.assertTrue(all(not worker.is_alive() for worker in workers))
                self.assertCountEqual(results, [revision + 1, -32002])
                self.assertEqual(client.inspect(first.endpoint, 'player.hp', auth_token='shared')['value'], 100)

    def test_local_history_uses_the_same_revision_gate(self):
        slot = LiveStateSlot('local-cas', {'value': 0})
        self.addCleanup(slot.close)
        slot.mutate(path='value', value=9)
        driver = Tier0RealityProtocolDriver(slots={'local-cas': slot})
        for method in ('undo', 'redo', 'commit'):
            with self.subTest(method=method):
                with self.assertRaises(RevisionConflictError) as error:
                    driver._execute_local(slot, 'state_' + method, {'expected_rev': -123})
                self.assertEqual(error.exception.actual_rev, 2)
        self.assertEqual(slot.root['value'], 9)

    def test_revision_params_cross_real_loopback_and_omit_none(self):
        client = JrpLoopbackClient()
        with JrpSlotServer(LiveStateSlot('wire', {'value': 0}), auth_token='shared',
                           auto_announce=False) as server:
            with patch.object(server, '_dispatch', wraps=server._dispatch) as dispatch:
                for method in ('undo', 'redo', 'commit'):
                    for rev in (None, server.slot.rev):
                        getattr(client, method)(server.endpoint, expected_rev=rev, auth_token='shared')
                        self.assertEqual(dispatch.call_args.args,
                                         ('jrp.' + method, {} if rev is None else {'expected_rev': rev}))
                    getattr(client, method)(server.endpoint, auth_token='shared')
                    self.assertEqual(dispatch.call_args.args[1], {})

    def test_blender_dispatch_accepts_client_revision_params(self):
        scene = SimpleNamespace(name='scene', value=0)
        with patch.dict(sys.modules, {'bpy': SimpleNamespace(context=SimpleNamespace(scene=scene))}):
            namespace = {}
            exec(compile(source('blender_addon'), '<blender>', 'exec'), namespace)
        namespace.update(ALLOW_WRITES=True, AUTH_TOKEN='shared', _run_on_main_thread=lambda fn: fn())
        client = JrpLoopbackClient()
        with JrpSlotServer(LiveStateSlot('wire', {}), auth_token='shared', auto_announce=False) as server:
            with patch.object(server, '_dispatch', side_effect=lambda method, params:
                              namespace['_dispatch'](method, {**params, 'auth_token': 'shared'})):
                client.mutate(server.endpoint, path='value', value=9, expected_rev=0, auth_token='shared')
                for method, rev, expected in (('undo', 1, 2), ('redo', 2, 3), ('commit', 3, 3)):
                    result = getattr(client, method)(server.endpoint, expected_rev=rev, auth_token='shared')
                    self.assertEqual(result['rev'], expected)
                self.assertEqual(scene.value, 9)


class TestClickBoundary(unittest.TestCase):
    def setUp(self):
        def rectangle(hwnd, pointer):
            rect = pointer._obj
            rect.left, rect.top, rect.right, rect.bottom = 100, 200, 900, 700
            return 1
        self.user32 = SimpleNamespace(IsWindow=lambda hwnd: 1, GetForegroundWindow=lambda: 100,
            GetWindowRect=rectangle, IsChild=lambda parent, child: parent.value == 100 and child.value == 101,
            WindowFromPoint=Mock(return_value=100), SendInput=Mock(side_effect=lambda count, *args: count),
            GetSystemMetrics=lambda index: {76: 0, 77: 0, 78: 1920, 79: 1080}[index],
            ScreenToClient=lambda *args: 1, PostMessageW=Mock(return_value=1))
        loader = patch('jizaihou.backends.win32_actuation._load_win32_user32_gdi32', return_value=(self.user32, None))
        loader.start()
        self.addCleanup(loader.stop)

    def test_outside_coordinates_and_invalid_types_emit_nothing(self):
        for background in (False, True):
            backend = Win32InputBackend(background_message=background)
            for x, y in ((1200, 10), (-1, 0), (0, -1), (800, 0), (0, 500)):
                with self.subTest(background=background, point=(x, y)), self.assertRaises(ValueError):
                    backend.click(100, x, y)
            for x, y in ((True, 0), (0, 1.5), ('1', 0)):
                with self.assertRaises(TypeError):
                    backend.click(100, x, y)
        self.user32.SendInput.assert_not_called()
        self.user32.PostMessageW.assert_not_called()
        self.user32.WindowFromPoint.assert_not_called()

    def test_hit_must_be_target_or_its_descendant_and_legacy_mock_still_works(self):
        backend = Win32InputBackend()
        for hit in (0, 200, 102):
            self.user32.WindowFromPoint.return_value = hit
            with self.subTest(hit=hit), self.assertRaises((RuntimeError, ValueError)):
                backend.click(100, 10, 10)
        self.user32.SendInput.assert_not_called()
        for hit in (100, 101):
            self.user32.WindowFromPoint.return_value = hit
            self.assertEqual(backend.click(100, 799, 499)['events_sent'], 3)
            point = self.user32.WindowFromPoint.call_args.args[0]
            self.assertEqual((point.x, point.y), (899, 699))
        del self.user32.WindowFromPoint
        self.assertEqual(backend.click(100, 0, 0)['events_sent'], 3)

    @unittest.skipUnless(sys.platform == 'win32', 'WinDLL binding verification')
    def test_window_from_point_binding_preserves_hwnd_width(self):
        user32, _ = _load_win32_user32_gdi32()
        from ctypes import wintypes
        self.assertEqual(list(user32.WindowFromPoint.argtypes), [_POINT])
        self.assertIs(user32.WindowFromPoint.restype, wintypes.HWND)


if __name__ == '__main__':
    unittest.main()
