"""Real loopback handshakes. The browser is simulated and never opens the desktop."""
import base64
import hashlib
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

from jizaihou.bridges.mcp_stdio import JizaiMcpServer
from jizaihou.engine import JizaiEngine
from jizaihou.protocol.cdp_bridge import PersistentCdpSession
from test_cdp_bridge import _WS_GUID
from test_cdp_connections import wait_open
from test_cdp_reuse_flow import Browser
from test_managed_cdp_mcp import tool


class ApprovalBrowser(Browser):
    grant = '31cf6ed0-043b-4bb9-b077-d7d60feb1701'

    def __init__(self):
        super().__init__()
        self.received = []
        self.issue = self.grant
        self.reject = False
        self.invalid = False
        self.ended = threading.Event()

    def _handle_conn(self, conn):
        with conn:
            conn.settimeout(2)
            raw = b''
            while b'\r\n\r\n' not in raw:
                data = conn.recv(4096)
                if not data:
                    return
                raw += data
            headers = dict(line.lower().split(': ', 1) for line in raw.decode().split('\r\n')[1:] if ': ' in line)
            self.received.append(headers.get('x-devtools-auth-token'))
            self.pending.set()
            if not self.allow.wait(2):
                return
            if self.reject:
                conn.sendall(b'HTTP/1.1 403 Forbidden\r\n\r\n')
                return
            key = raw.split(b'Sec-WebSocket-Key: ')[1].split(b'\r\n')[0]
            accept = base64.b64encode(hashlib.sha1(key + _WS_GUID.encode()).digest())
            if self.invalid:
                accept = b'invalid'
            reply = (b'HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n'
                     b'Connection: Upgrade\r\nSec-WebSocket-Accept: ' + accept + b'\r\n')
            if self.issue:
                reply += b'x-DevTools-AUTH-Token: ' + self.issue.encode() + b'\r\n'
            try:
                conn.sendall(reply + b'\r\n')
                self.ws_connections += 1
                try:
                    self._serve_ws(conn)
                finally:
                    self.ended.set()
            except OSError:
                return  # Client cancelled or rejected the handshake.


class ApprovalTests(unittest.TestCase):
    def setUp(self):
        self.browser = ApprovalBrowser()
        self.browser.start()
        self.addCleanup(self.browser.stop)
        self.addCleanup(self.browser.allow.set)
        self.tmp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.dict(os.environ, LOCALAPPDATA=str(self.tmp)))
        self.marker = self.tmp / 'Google/Chrome/User Data/DevToolsActivePort'
        self.marker.parent.mkdir(parents=True)
        self.port = self.browser.port
        self.marker.write_text(f'{self.port}\n/devtools/browser/unit', encoding='ascii')
        self.engine = self.enterContext(JizaiEngine(home=self.tmp/'home', load_plugins=False, cdp_reuse=True))
        self.m = self.engine.cdp_connections
        self.s = JizaiMcpServer(self.engine)

    def connect(self, client=None):
        client = client or self.s
        cid = tool(client, 'trainer_attach', action='cdp_connect', port=self.port)['connection_id']
        status = wait_open(client._engine.cdp_connections, client.cdp_owner)
        self.assertNotIn(self.browser.grant, str(status))
        return cid

    def cycle(self, client=None):
        client = client or self.s
        cid = self.connect(client)
        tool(client, 'trainer_attach', action='cdp_disconnect', connection_id=cid)
        return cid

    def fail_open(self):
        self.m.connect(self.s.cdp_owner, self.port)
        end = time.monotonic() + 2
        while self.m.status(self.s.cdp_owner)['state'] == 'pending' and time.monotonic() < end:
            time.sleep(.01)
        self.assertEqual(self.m.status(self.s.cdp_owner)['reason'], 'connection_refused')

    def test_native_reconnect_without_renewal_and_refusal(self):
        first = self.cycle()
        self.browser.issue = None  # A recognized token need not be reissued.
        self.assertNotEqual(first, self.cycle())
        self.browser.reject = True
        self.fail_open()
        self.browser.reject = False
        self.cycle()
        self.assertEqual(self.browser.received, [None, self.browser.grant, self.browser.grant, None])

    def test_scoped_to_owner_and_browser_instance(self):
        self.cycle()
        self.cycle(JizaiMcpServer(self.engine))
        self.cycle()
        with PersistentCdpSession(f'ws://127.0.0.1:{self.port}/devtools/browser/unit'):
            pass
        self.marker.write_text(f'{self.port}\n/devtools/browser/restarted', encoding='ascii')
        self.cycle()
        self.assertEqual(self.browser.received, [None, None, self.browser.grant, None, None])

    def test_invalid_upgrade_or_ambiguous_grant_is_not_cached(self):
        self.browser.invalid = True
        self.fail_open()
        self.browser.invalid = False
        self.browser.issue += '\r\nX-DevTools-Auth-Token: another'
        self.cycle()
        self.browser.issue = None
        self.cycle()
        self.assertEqual(self.browser.received, [None, None, None])

    def test_replacing_marker_invalidates_cached_grant_even_on_same_port(self):
        self.cycle()
        updated = self.marker.with_suffix('.new')
        updated.write_bytes(self.marker.read_bytes())
        updated.replace(self.marker)
        self.cycle()
        self.assertEqual(self.browser.received, [None, None])

    def test_release_forgets_grant(self):
        self.cycle()
        self.m.release(self.s.cdp_owner)
        self.cycle()
        self.assertEqual(self.browser.received, [None, None])

    @unittest.skipUnless(os.name == 'nt', 'Windows named pipes')
    def test_shared_keepalive_and_non_replay(self):
        self.browser.issue = None
        self.m.enable_sharing(self.s.cdp_owner, secrets.token_hex(32))
        self.m._background = False
        self.m.clock = lambda: 0
        self.engine.kernel.commands.register("connection.keepalive.plan",
            lambda **kwargs: dict(action='probe', timeout_s=1, after_s=0))
        cid = self.connect()
        self.m.set_hold(self.s.cdp_owner, cid, 30)
        self.m.clock = lambda: 10
        self.m.tick()
        self.assertEqual(self.browser.pings, 1)
        self.assertEqual(self.m.status(self.s.cdp_owner)['remaining_s'], 20)
        ref = self.m.pages(self.s.cdp_owner, cid)[0]['target_ref']
        page = self.m.bind(self.s.cdp_owner, cid, ref)
        with self.m.scope(self.s.cdp_owner), self.assertRaisesRegex(RuntimeError, 'disconnected'):
            page.call('Input.dispatchMouseEvent')
        self.m.tick()
        self.assertEqual(self.m.status(self.s.cdp_owner)['state'], 'closed')
        self.assertEqual(sum(r['method']=='Input.dispatchMouseEvent' for r in self.browser.calls), 1)
        self.assertEqual(self.browser.received, [None])

    @unittest.skipUnless(os.name == 'nt', 'Windows named pipes')
    def test_cancel_pending_does_not_leave_a_grant(self):
        self.browser.allow.clear()
        self.m.enable_sharing(self.s.cdp_owner, secrets.token_hex(32))
        cid = self.m.connect(self.s.cdp_owner, self.port)['connection_id']
        self.assertTrue(self.browser.pending.wait(2))
        self.m.disconnect(self.s.cdp_owner, cid)
        self.assertEqual(self.m.status(self.s.cdp_owner)['state'], 'closed')
        self.browser.allow.set()
        self.browser.issue = None
        self.cycle()
        self.assertEqual(self.browser.received, [None, None])

    def cli(self, key):
        env = dict(os.environ, JIZAIHOU_CDP_SHARE_KEY=key, JIZAIHOU_DISABLE_PLUGINS='1',
                   JIZAIHOU_HOME=str(self.tmp / 'clients'), PYTHONUTF8='1')
        proc = subprocess.Popen([sys.executable, '-B', '-m', 'jizaihou.cli', 'mcp', '--cdp-reuse'],
                                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                encoding='utf-8', env=env, creationflags=subprocess.CREATE_NO_WINDOW)

        def finish():
            try:
                _, err = proc.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.communicate()
                raise
            self.assertEqual(proc.returncode, 0, err)
            self.assertNotIn(key, err)
        self.addCleanup(finish)

        def request(name='trainer_attach', **args):
            message = dict(id=1, method='tools/call', params=dict(name='jizai_'+name, arguments=args))
            print(json.dumps(message), file=proc.stdin, flush=True)
            raw = proc.stdout.readline()
            self.assertNotIn(key, raw)
            self.assertNotIn(self.browser.grant, raw)
            result = json.loads(raw)
            if 'error' in result:
                raise RuntimeError(result['error']['message'])
            return json.loads(result['result']['content'][0]['text'])
        return request

    def ready(self, request):
        end = time.monotonic() + 5
        while time.monotonic() < end:
            status = request('cdp_targets', status_only=True)
            if status['state'] != 'pending':
                self.assertEqual(status['state'], 'connected', status)
                return status['connection_id']
            time.sleep(.02)
        self.fail('Connection still pending')

    @unittest.skipUnless(os.name == 'nt', 'Windows named pipes')
    def test_two_real_mcp_processes_share_only_the_live_browser(self):
        self.browser.issue = None  # Chrome 159
        key = secrets.token_hex(32)
        a, b = self.cli(key), self.cli(key)
        a(action='cdp_connect', port=self.port)
        first = self.ready(a)
        self.assertEqual(b('cdp_targets', status_only=True)['state'], 'closed')
        b(action='cdp_connect', port=self.port)
        second = self.ready(b)
        self.assertNotEqual(first, second)
        self.assertEqual(self.browser.received, [None])
        with self.assertRaises(RuntimeError):
            b('cdp_targets', connection_id=first)
        ref_a = a('cdp_targets', connection_id=first)['targets'][0]['target_ref']
        ref_b = b('cdp_targets', connection_id=second)['targets'][1]['target_ref']
        with self.assertRaises(RuntimeError):
            b(action='mount_cdp', connection_id=second, target_ref=ref_a, slot_id='demo')
        for client, cid, ref in ((a, first, ref_a), (b, second, ref_b)):
            client(action='mount_cdp', connection_id=cid, target_ref=ref, slot_id='demo')
        a(action='cdp_disconnect', connection_id=first)
        self.assertEqual(b('cdp_eval', slot_id='demo', expression='1 + 1')['result']['value'], 2)
        self.assertEqual(self.browser.calls[-1]['sessionId'], 'session-mock-2')
        b(action='cdp_disconnect', connection_id=second)
        self.assertEqual(len(self.browser.received), 1)
        self.assertTrue(self.browser.ended.wait(2))

    def closed(self, request):
        end = time.monotonic() + 3
        while time.monotonic() < end:
            status = request('cdp_targets', status_only=True)
            if status['state'] == 'closed':
                return status['reason']
            time.sleep(.05)
        self.fail(f'Unexpected connection state {status}')

    @unittest.skipUnless(os.name == 'nt', 'Windows named pipes')
    def test_overlapping_consent_and_peer_revocation(self):
        self.browser.issue = None
        self.browser.allow.clear()
        key = secrets.token_hex(32)
        a, b = self.cli(key), self.cli(key)
        for client in (a, b):
            self.assertEqual(client(action='cdp_connect', port=self.port)['state'], 'pending')
        self.assertTrue(self.browser.pending.wait(3))
        self.browser.allow.set()
        self.assertNotEqual(self.ready(a), self.ready(b))
        self.assertEqual(self.browser.received, [None])
        self.browser.peer.sendall(b'\x88\x00')
        self.browser.peer.shutdown(socket.SHUT_WR)
        for client in (a, b):
            self.assertEqual(self.closed(client), 'disconnected')
        self.assertEqual(self.browser.received, [None])

    @unittest.skipUnless(os.name == 'nt', 'Windows named pipes')
    def test_separate_group_requires_own_connection(self):
        self.browser.issue = None
        for client in (self.cli(secrets.token_hex(32)), self.cli(secrets.token_hex(32))):
            client(action='cdp_connect', port=self.port)
            self.ready(client)
        self.assertEqual(self.browser.received, [None, None])

    @unittest.skipUnless(os.name == 'nt', 'Windows named pipes')
    def test_cross_process_native_reconnect_then_forget_refusal(self):
        key = secrets.token_hex(32)
        a, b = self.cli(key), self.cli(key)
        for client in (a, b):
            client(action='cdp_connect', port=self.port)
            cid = self.ready(client)
            self.browser.ended.clear()
            client(action='cdp_disconnect', connection_id=cid)
            self.assertTrue(self.browser.ended.wait(2))
            self.browser.issue = None
        self.browser.reject = True
        b(action='cdp_connect', port=self.port)
        self.assertEqual(self.closed(b), 'connection_refused')
        self.browser.reject = False
        a(action='cdp_connect', port=self.port)
        self.ready(a)
        self.assertEqual(self.browser.received, [None, self.browser.grant, self.browser.grant, None])
