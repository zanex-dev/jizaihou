import json
import socket
import threading
import unittest
from test_cdp_bridge import _MockCdpServer, _ws_server_recv_frame as recv, _ws_server_send_text as send
from jizaihou.protocol.cdp_bridge import CdpProtocolError, PersistentCdpSession


class TransportTests(unittest.TestCase):
    def setup_peer(self, peer, managed=True):
        server = _MockCdpServer()
        server._serve_ws = peer
        server.start()
        self.addCleanup(server.stop)
        s = PersistentCdpSession(server.ws_url, managed=managed)
        self.addCleanup(s.close)
        return server, s

    def test_terminal_loss(self):
        for frame in (b'', b'\x88\x00'):
            def peer(c):
                recv(c)
                c.sendall(frame)
                c.shutdown(socket.SHUT_WR)
            server, s = self.setup_peer(peer)
            with self.assertRaises(CdpProtocolError):
                s.call('first')
            s.connect()
            with self.assertRaises(CdpProtocolError):
                s.call('first')
            self.assertFalse(s.connected)
            self.assertEqual(s.probe(1), 'closed')
            with self.assertRaises(CdpProtocolError):
                s.call('second')
            with self.assertRaises(CdpProtocolError):
                s.connect()
            self.assertEqual(server.ws_connections, 1)

    def test_legacy_eof(self):
        server = _MockCdpServer()
        server._serve_ws = lambda c: (recv(c), c.shutdown(socket.SHUT_WR))
        server.start()
        self.addCleanup(server.stop)
        with PersistentCdpSession(server.ws_url) as s:
            with self.assertRaises(CdpProtocolError):
                s.call('first')
            self.assertFalse(s.connected)

    def test_probe_interleaving(self):
        def peer(c):
            _, ping = recv(c)
            c.sendall(b'\x01\x04{"me' + bytes([138,len(ping)]) + ping + b'\x80\x0athod":"X"}')
            req = json.loads(recv(c)[1])
            send(c, dict(id=req['id'], sessionId='other', result={'ok':False}))
            send(c, dict(id=req['id'], sessionId=req['sessionId'], result={'ok':True}))
            recv(c)
        _, s = self.setup_peer(peer)
        s.connect()
        self.assertEqual(s.probe(1), 'ok')
        self.assertTrue(s.call('Page.enable',session_id='a')['ok'])
        self.assertEqual(s.drain_events()[0]['method'],'X')

    def test_mismatched_pong_and_resumption(self):
        def peer(c):
            _, old = recv(c)
            c.sendall(b'\x8a\x01x')
            _, new = recv(c)
            c.sendall(bytes([138,len(old)])+old+bytes([138,len(new)])+new)
            recv(c)
        server, s = self.setup_peer(peer)
        s.connect()
        self.assertEqual(s.probe(.07),'timeout')
        self.assertEqual(s.probe(1),'ok')
        self.assertEqual(server.ws_connections,1)

    def test_busy_and_cancellation(self):
        entered = threading.Event()
        def peer(c):
            recv(c)
            entered.set()
            recv(c)
        _, s = self.setup_peer(peer)
        s.connect()
        def request():
            with self.assertRaises(CdpProtocolError):
                s.call('Wait')
        worker = threading.Thread(target=request)
        worker.start()
        self.assertTrue(entered.wait(2))
        self.assertEqual(s.probe(1),'busy')
        s.close()
        worker.join(1)
        self.assertFalse(worker.is_alive())
