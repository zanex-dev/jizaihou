import json
import socket
import threading
import time
import unittest
from unittest.mock import patch

from jizaihou.connections import ConnectionOwner
from jizaihou.engine import JizaiEngine
from jizaihou.protocol.jrp import JrpProtocolError, JrpSlotServer
from jizaihou.protocol.jrp_subscription import JrpRunSubscription
from jizaihou.protocol.run_events import RunEventBridge
from jizaihou.state.live_slot import LiveStateSlot
from tempfile import TemporaryDirectory


def start_server(test, *, cdp_reuse=False):
    home = test.enterContext(TemporaryDirectory())
    test.engine = test.enterContext(JizaiEngine(home=home, load_plugins=False, drivers=[], cdp_reuse=cdp_reuse))
    test.bridge = RunEventBridge(test.engine.kernel.storage, event_limit=3)
    test.initial = test.bridge.create("job", target_id="example", cwd=".")
    test.server = test.enterContext(JrpSlotServer(
        LiveStateSlot("local", {}), access_mode="inspect_only", auth_token="fixture-secret",
        auto_announce=False, event_bridge=test.bridge))
    test.manager = test.engine.connections
    test.manager._background = False
    test.now = 0
    test.manager.clock = lambda: test.now
    test.engine.kernel.commands.register("connection.keepalive.plan", lambda *, quiet_s, busy, misses:
        dict(action="probe" if quiet_s >= (5 if misses else 30) and not busy else "wait",
             timeout_s=.5, after_s=0))


class JrpKeepalive(unittest.TestCase):
    def setUp(self):
        start_server(self)
        self.owner = ConnectionOwner()

    def subscribe(self, **kwargs):
        sub = JrpRunSubscription(self.server.endpoint, "job", auth_token="fixture-secret", **kwargs)
        self.addCleanup(sub.close)
        self.manager.attach(self.owner, sub, hold_s=3600)
        return sub

    def test_single_connection_push_and_expiry(self):
        self.assertIsNone(self.engine.cdp_connections)
        with patch("socket.create_connection", wraps=socket.create_connection) as opened, \
             patch.object(self.server, "_dispatch", wraps=self.server._dispatch) as seen:
            sub = self.subscribe()
            self.assertEqual(sub.initial["run_id"], "job")
            self.now = 30
            self.manager.tick()
            self.assertEqual([c.args[0] for c in seen.call_args_list],
                             ["jrp.snapshot", "jrp.listen", "jrp.handshake"])
            self.bridge.update("job", state="running")
            self.assertEqual(sub.next_event(timeout=1)["state"], "running")
            self.now = 59
            self.manager.tick()
            self.now = 60
            self.manager.tick()
            self.assertEqual(seen.call_count, 3)
            self.now = 2700
            self.manager.tick()
            self.assertEqual(sub.snapshot()["state"], "running")
            self.assertEqual(self.manager.status(self.owner)["remaining_s"], 900)
            self.now = 3600
            self.manager.tick()
            self.assertEqual(self.manager.status(self.owner)["reason"], "expired")
            self.assertFalse(sub.poll_open())
            self.assertFalse(sub._reader.is_alive())
            self.assertEqual(opened.call_count, 1)

    def test_resync_uses_existing_socket(self):
        with patch("socket.create_connection", wraps=socket.create_connection) as opened:
            sub = self.subscribe(after={"epoch":"previous", "seq":3})
            event = sub.next_event(timeout=2)
            self.assertEqual(event["kind"], "resync_required")
            self.assertEqual(event["snapshot"]["cursor"], self.initial["cursor"])
            self.assertEqual(opened.call_count, 1)

    def test_loopback_auth_and_cleanup(self):
        with patch("socket.create_connection", side_effect=AssertionError):
            for endpoint in ("example.invalid:1234", "tcp://127.0.0.1:1234/private", "127.0.0.1:3?x=1"):
                with self.assertRaises(ValueError):
                    JrpRunSubscription(endpoint, "job")
        with self.assertRaises(JrpProtocolError) as err:
            JrpRunSubscription(self.server.endpoint, "job", auth_token="bad-secret")
        self.assertNotIn("bad-secret", str(err.exception))
        sub = self.subscribe()
        self.server.stop()
        sub._reader.join(2)
        self.manager.tick()
        self.assertEqual(self.manager.status(self.owner)["reason"], "disconnected")
        self.assertFalse(sub._reader.is_alive())

    def test_disconnect_interrupts_consumer(self):
        sub = self.subscribe()
        waiting = []
        thread = threading.Thread(target=lambda: waiting.append(sub.next_event()))
        thread.start()
        self.manager.release(self.owner)
        thread.join(2)
        self.assertEqual(waiting, [None])


class Interleaving(unittest.TestCase):
    def peer(self, behavior):
        a, b = socket.socketpair()
        self.addCleanup(b.close)
        self.addCleanup(a.close)
        cursor = dict(epoch="e", seq=0)
        def server():
            try:
                with b, b.makefile("rb") as stream:
                    read = lambda: json.loads(stream.readline())
                    send = lambda obj: b.sendall((json.dumps(dict(jsonrpc="2.0", **obj))+"\n").encode())
                    for result in [dict(run_id="job",state="running",cursor=cursor), dict(cursor=cursor)]:
                        send(dict(id=read()["id"], result=result))
                    behavior(read, send)
                    stream.readline()
            except OSError:
                return
        thread = threading.Thread(target=server, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 2)
        with patch("socket.create_connection", return_value=a):
            sub = JrpRunSubscription("127.0.0.1:9", "job")
        self.addCleanup(sub.close)
        return sub

    def test_wrong_and_late_pong_do_not_satisfy_probe(self):
        def peer(read, send):
            first = read()
            result = dict(protocol="JRP", version="1.1", methods=["jrp.listen"])
            send(dict(id=first["id"]+100, result=result))
            second = read()
            send(dict(id=first["id"], result=result))
            send(dict(method="jrp.event", params=dict(kind="state_changed", state="running",
                      run_id="job", cursor=dict(epoch="e", seq=1))))
            send(dict(id=second["id"], result=result))
        sub = self.peer(peer)
        self.assertEqual(sub.probe(.1), "timeout")
        self.assertEqual(sub.probe(1), "ok")
        self.assertEqual(sub.next_event(timeout=1)["cursor"]["seq"], 1)
        self.assertEqual(sub.drain(), [])

    def test_invalid_run_event_and_protocol(self):
        def peer(read, send):
            req = read()
            send(dict(method="jrp.event", params=dict(kind="state_changed", run_id="wrong",
                      cursor=dict(epoch="e", seq=1))))
            send(dict(id=req["id"], result={}))
        sub = self.peer(peer)
        self.assertEqual(sub.probe(1), "closed")
        self.assertEqual(sub.drain(), [])

    def test_event_cannot_supply_own_snapshot(self):
        def peer(read, send):
            send(dict(method="jrp.event", params=dict(kind="state_changed", run_id="job", state="running",
                      cursor=dict(epoch="e", seq=1), snapshot={"state":"finished"})))
        sub = self.peer(peer)
        event = sub.next_event(timeout=1)
        self.assertEqual(event["state"], "running")
        self.assertNotIn("snapshot", event)

    def test_resync_retries_and_ignores_notifications_covered_by_snapshot(self):
        def peer(read, send):
            def notify(kind, seq):
                send(dict(method="jrp.event", params=dict(kind=kind, run_id="job", state="running",
                          cursor=dict(epoch="e", seq=seq))))
            notify("resync_required", 2)
            read()  # First snapshot times out.
            req = read()
            send(dict(id=req["id"], result=dict(run_id="job", state="running", cursor=dict(epoch="e", seq=4))))
            notify("state_changed", 3)
            notify("state_changed", 5)
        sub = self.peer(peer)
        sub._timeout = .15
        with self.assertRaises(TimeoutError):
            sub.next_event(timeout=1)
        sub._timeout = 1
        retry = sub.next_event(timeout=.2)
        self.assertIsNotNone(retry)
        self.assertEqual(retry["snapshot"]["cursor"]["seq"], 4)
        self.assertEqual(sub.next_event(timeout=1)["cursor"]["seq"], 5)

    def test_slow_reader_resynchronizes_instead_of_dropping_events(self):
        def peer(read, send):
            for seq in range(1, 130):
                send(dict(method="jrp.event", params=dict(kind="state_changed", run_id="job", state="running",
                          cursor=dict(epoch="e", seq=seq))))
            req = read()
            send(dict(id=req["id"], result=dict(protocol="JRP", methods=["jrp.listen"])))
            req = read()
            send(dict(id=req["id"], result=dict(run_id="job", state="running", cursor=dict(epoch="e", seq=129))))
        sub = self.peer(peer)
        self.assertEqual(sub.probe(2), "ok")
        events = sub.drain()
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["kind"], "resync_required")
        self.assertEqual(events[0]["snapshot"]["cursor"]["seq"], 129)
