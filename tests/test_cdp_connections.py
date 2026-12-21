from contextlib import nullcontext
from threading import Event
from types import SimpleNamespace
import time
import unittest

from jizaihou.cdp_connections import CdpConnections, ConnectionOwner
from jizaihou.core.kernel import CommandRegistry, HookBus
from test_browser_cdp import FakeRoot


class StubSocket(FakeRoot):
    def __init__(self):
        super().__init__()
        self.outcome = 'ok'
        self.probes = 0
        self.allow = Event()
        self.allow.set()

    def connect(self, **kw):
        self.allow.wait(1)
        return self

    def poll_open(self):
        return self.connected

    def probe(self, timeout_s):
        self.probes += 1
        return self.outcome


def wait_open(manager, owner):
    end = time.monotonic()+2
    while time.monotonic() < end:
        state = manager.status(owner)
        if state['state'] != 'pending':
            assert state['state']=='connected', state
            return state
        time.sleep(.005)
    raise AssertionError("connection pending")


class Fixture:
    def setUp(self):
        self.kernel=SimpleNamespace(commands=CommandRegistry(), hooks=HookBus())
        self.now=0
        self.sock=StubSocket()
        self.owner=ConnectionOwner()
        self.m=CdpConnections(self.kernel, clock=lambda:self.now, background=False,
            resolver=lambda port:self.sock.ws_url, factory=lambda *a,**kw:self.sock)
        self.addCleanup(self.m.close)

    def start(self):
        self.cid=self.m.connect(self.owner,1234)['connection_id']
        wait_open(self.m,self.owner)


class Lifecycle(Fixture,unittest.TestCase):
    def test_monitor_ends_after_last_client_and_restarts(self):
        self.m._background = True
        self.start()
        monitor = self.m._timer
        self.m.release(self.owner)
        monitor.join(1.5)
        self.assertFalse(monitor.is_alive())
        self.sock = StubSocket()
        self.start()
        self.assertTrue(self.m._timer.is_alive())

    def test_late_confirmation_and_failed_lookups_do_not_renew(self):
        self.sock.allow.clear()
        self.m.connect(self.owner, 1234)
        self.now = 61
        self.sock.allow.set()
        for worker in tuple(self.m._workers):
            worker.join(1)
        self.assertEqual(self.m.status(self.owner)["reason"], "consent_timeout")
        self.sock = StubSocket()
        self.start()
        self.now += 280
        with self.assertRaises(ValueError):
            self.m.bind(self.owner, self.cid, "not-a-page")
        self.assertEqual(self.m.status(self.owner)["last_response_age_s"], 280)
        self.now += 21
        self.m.tick()
        self.assertFalse(self.sock.connected)

    def test_wait_cancel_duplicate(self):
        self.sock.allow.clear()
        first=self.m.connect(self.owner,1234)
        self.assertEqual(first['state'],'pending')
        self.assertEqual(self.m.connect(self.owner,1234)['connection_id'],first['connection_id'])
        with self.assertRaises(ValueError):
            self.m.connect(self.owner,5555)
        self.m.disconnect(self.owner,first['connection_id'])
        self.sock.allow.set()
        self.assertEqual(self.m.status(self.owner)['state'],'closed')
        self.assertFalse(self.sock.connected)

    def test_identity_and_expiry(self):
        self.start()
        with self.assertRaises(PermissionError):
            self.m.pages(ConnectionOwner(),self.cid)
        with self.assertRaises(PermissionError):
            self.m.status('user')
        page=self.m.pages(self.owner,self.cid)[0]
        bound=self.m.bind(self.owner,self.cid,page['target_ref'])
        with self.assertRaises(PermissionError):
            bound.evaluate_json('ok')
        with self.m.scope(self.owner):
            self.assertEqual(bound.evaluate_json('ok'),'s-a')
        self.now=301
        self.m.tick()
        self.assertFalse(self.sock.connected)
        self.sock=StubSocket()
        self.start()
        with self.assertRaises(ValueError):
            self.m.bind(self.owner,self.cid,page['target_ref'])
        self.assertTrue(self.sock.connected)

    def test_no_plugin(self):
        self.start()
        with self.assertRaises(LookupError):
            self.m.set_hold(self.owner,self.cid,3600)
        self.assertNotIn('ws://',str(self.m.status(self.owner)))
