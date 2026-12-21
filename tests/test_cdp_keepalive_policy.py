import unittest
import threading
from jizaihou.cdp_connections import ConnectionOwner
from test_cdp_connections import StubSocket, wait_open
from test_cdp_connections import Fixture


class LifetimePolicy(Fixture, unittest.TestCase):
    def setUp(self):
        super().setUp()
        def policy(*,quiet_s,busy,misses):
            return dict(action='stop' if misses>=2 else 'probe', after_s=0, timeout_s=5)
        self.kernel.commands.register('connection.keepalive.plan',policy)
        self.start()
        self.m.set_hold(self.owner,self.cid,3600)

    def test_absolute_cap(self):
        self.now=2700
        self.m.tick()
        self.assertEqual(len(self.m.pages(self.owner,self.cid)),2)
        self.assertEqual(self.m.status(self.owner)['remaining_s'],900)
        self.now=3600
        self.m.tick()
        self.assertFalse(self.sock.connected)
        self.assertEqual(self.sock.probes,1)

    def test_unload(self):
        self.kernel.commands.unregister('connection.keepalive.plan')
        self.m.tick()
        self.assertEqual(self.sock.probes,0)
        self.assertIsNone(self.m.status(self.owner)['remaining_s'])
        self.now=301
        self.m.tick()
        self.assertFalse(self.sock.connected)

    def test_busy_first_loss_recovery_and_timeout(self):
        def probe(result):
            self.now+=31
            self.sock.outcome=result
            self.m.tick()
            return self.m.status(self.owner)['state']
        self.assertEqual(probe('busy'),'connected')
        self.assertEqual(probe('timeout'),'suspect')
        with self.assertRaises(ValueError):
            self.m.pages(self.owner,self.cid)
        self.assertEqual(probe('ok'),'connected')
        self.assertEqual(probe('timeout'),'suspect')
        self.assertEqual(probe('timeout'),'closed')
        self.assertEqual(self.sock.probes,5)

    def test_stop_hold(self):
        self.now=1000
        self.m.set_hold(self.owner,self.cid,0)
        self.now=1120
        self.m.tick()
        self.assertTrue(self.sock.connected)
        self.now=1301
        self.m.tick()
        self.assertFalse(self.sock.connected)

    def test_overdue_response_cannot_replace_a_new_hold(self):
        def busy_policy(**sample):
            self.m.set_hold(self.owner, self.cid, 0)
            self.m.set_hold(self.owner, self.cid, 45)
            return dict(action="stop", after_s=0, timeout_s=0)
        self.kernel.commands.unregister("connection.keepalive.plan")
        self.kernel.commands.register("connection.keepalive.plan", busy_policy)
        self.m.tick()
        self.assertEqual(self.m.status(self.owner)["remaining_s"], 45)

    def test_unloading_cannot_extend_short_deadline(self):
        self.m.set_hold(self.owner, self.cid, 45)
        self.now = 30
        self.kernel.commands.unregister("connection.keepalive.plan")
        self.m.tick()
        self.now = 45
        self.m.tick()
        self.assertEqual(self.m.status(self.owner)["reason"], "expired")
        self.assertEqual(self.sock.probes, 0)

    def test_one_silent_browser_cannot_delay_another_expiry(self):
        entered, release, finished = threading.Event(), threading.Event(), threading.Event()
        other = ConnectionOwner()
        first = self.sock
        self.sock = StubSocket()
        self.m.connect(other, 1234)
        wait_open(self.m, other)
        def slow(timeout_s):
            entered.set()
            release.wait(3)
            return "timeout"
        first.probe = slow
        self.now = 301
        self.m._background = True
        thread = threading.Thread(target=lambda: (self.m.tick(), finished.set()))
        thread.start()
        try:
            self.assertTrue(entered.wait(1))
            self.assertTrue(finished.wait(.5))
            self.assertEqual(self.m.status(other)["state"], "closed")
        finally:
            release.set()
            thread.join(2)
