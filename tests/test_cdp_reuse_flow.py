import concurrent.futures
import json
import os
from pathlib import Path
import socket
from tempfile import TemporaryDirectory
import threading
import time
import unittest
from unittest.mock import patch

from jizaihou.bridges.mcp_stdio import JizaiMcpServer
from jizaihou.core.contracts import ActionIntent
from jizaihou.engine import JizaiEngine
from test_cdp_bridge import _MockCdpServer, _ws_server_recv_frame as recv, _ws_server_send_text as send
from test_cdp_connections import wait_open
from test_launcher_connections import workbench
from test_managed_cdp_mcp import tool
import test_web_ui_launcher as launcher_http


class Browser(_MockCdpServer):
    def __init__(self):
        super().__init__()
        self.requests = []
        self.calls = []
        self.pings = 0
        self.legacy = False
        self.pending = threading.Event()
        self.allow = threading.Event()
        self.allow.set()
        self.peer = None
        self.wrong_pong = False

    def _handle_conn(self, conn):
        with conn:
            conn.settimeout(2)
            head = conn.recv(4096, socket.MSG_PEEK)
            self.requests.append(head.split(b'\r\n')[0])
            if not self.legacy and not head.startswith(b'GET /devtools/browser/mock '):
                return
            self.pending.set()
            if self.allow.wait(2):
                super()._handle_conn(conn)

    def _serve_ws(self, conn):
        self.peer = conn
        conn.settimeout(12)
        while (frame := recv(conn)) and frame[0] != 8:
            op, data = frame
            if op == 9:
                self.pings += 1
                payload = b'wrong' if self.wrong_pong else data
                conn.sendall(bytes([138, len(payload)]) + payload)
                continue
            req = json.loads(data)
            method = req["method"]
            self.calls.append(req)
            reply = dict(id=req["id"])
            if "sessionId" in req:
                reply["sessionId"] = req["sessionId"]
            if method == "Target.getTargets":
                reply["result"] = {"targetInfos": [dict(targetId="mock-"+i, title="tab "+i, type="page")
                                                   for i in ("1", "2")]}
            elif method == "Target.attachToTarget":
                reply["result"] = dict(sessionId="session-"+req["params"]["targetId"])
            elif method == "Runtime.evaluate":
                reply["result"] = self._eval_mock_js(req["params"]["expression"])
            elif method == "Input.dispatchMouseEvent":
                conn.shutdown(socket.SHUT_WR)
                break
            else:
                reply["result"] = {}
            send(conn, reply)


class Journey(unittest.TestCase):
    call = launcher_http.LauncherTests.call
    arm = launcher_http.LauncherTests.arm

    def setUp(self):
        self.server = Browser()
        self.server.start()
        self.addCleanup(self.server.stop)
        self.addCleanup(self.server.allow.set)
        folder = self.enterContext(TemporaryDirectory())
        self.enterContext(patch.dict(os.environ, LOCALAPPDATA=folder))
        self.port = self.server.port
        path = Path(folder)/"Google/Chrome/User Data/DevToolsActivePort"
        path.parent.mkdir(parents=True)
        path.write_text(f"{self.port}\n/devtools/browser/mock\n", encoding="utf-8")
        self.home = Path(folder)/"home"
        self.now = 0

    def managed(self):
        self.engine = self.enterContext(JizaiEngine(home=self.home, load_plugins=False, cdp_reuse=True))
        self.m = self.engine.cdp_connections
        self.m._background = False
        self.m.clock = lambda: self.now
        self.ui = workbench(self.engine)
        self.addCleanup(self.ui.stop)
        self.s = JizaiMcpServer(self.engine, cdp_owner=self.ui.cdp_owner)

    def connect(self):
        return tool(self.s, "trainer_attach", action="cdp_connect", port=self.port)["connection_id"]

    def mount(self, cid, n=0):
        pages = tool(self.s, "cdp_targets", connection_id=cid)["targets"]
        return tool(self.s, "trainer_attach", action="mount_cdp", slot_id=f"demo{n}",
                    connection_id=cid, target_ref=pages[n]["target_ref"])["slot_id"]

    def status(self):
        return tool(self.s, "cdp_targets", status_only=True)

    def hold(self, cid, seconds):
        return tool(self.s, "trainer_attach", action="cdp_keepalive", connection_id=cid, hold_s=seconds)

    def test_legacy_five_handshakes(self):
        self.server.legacy = True
        engine = self.enterContext(JizaiEngine(home=self.home, load_plugins=False))
        s = JizaiMcpServer(engine)
        with patch("urllib.request.urlopen", side_effect=OSError("mock HTTP unavailable")):
            for _ in range(2):
                row = tool(s, "cdp_targets", ports=[self.port])["targets"][0]
                self.assertEqual(row["discovery"], "browser_ws")
        self.assertEqual(self.server.ws_connections, 2)
        slot = engine.mount_cdp_slot("demo", self.server.ws_url)
        for _ in range(2):
            self.assertEqual(slot.inspect("player.hp")["value"], 100)
        self.assertEqual(self.server.ws_connections, 3)
        for _ in range(2):
            self.assertEqual(tool(s, "cdp_eval", ws_url=self.server.ws_url,
                                  expression="1 + 1")["result"]["value"], 2)
        self.assertEqual(slot.inspect("player.hp")["value"], 100)
        self.assertEqual(self.server.ws_connections, 5)

    def test_browser_one_handshake_and_fixed_expiry(self):
        self.managed()
        with patch("urllib.request.urlopen", side_effect=OSError("mock HTTP unavailable")):
            for _ in range(2):
                row = tool(self.s, "cdp_targets", ports=[self.port])["targets"][0]
                self.assertEqual(row["reason_code"], "cdp_connect_required")
        self.assertEqual(self.server.requests, [])
        self.server.allow.clear()
        with concurrent.futures.ThreadPoolExecutor(2) as pool:
            first, second = [pool.submit(self.connect) for _ in range(2)]
            cid = first.result(2)
            self.assertEqual(second.result(2), cid)
        self.assertEqual(self.status()["state"], "pending")
        self.server.allow.set()
        wait_open(self.m, self.s.cdp_owner)
        with self.assertRaises(RuntimeError):
            tool(JizaiMcpServer(self.engine), "cdp_targets", connection_id=cid)
        self.assertEqual(len(tool(self.s, "cdp_targets", connection_id=cid)["targets"]), 2)
        slot = self.mount(cid)
        for _ in range(2):
            self.assertTrue(tool(self.s, "state_inspect", target=slot, path="player.hp")["ok"])
        for _ in range(2):
            self.assertEqual(tool(self.s, "cdp_eval", slot_id=slot, expression="1 + 1")["result"]["value"], 2)
        self.assertTrue(tool(self.s, "state_inspect", target=slot, path="player.hp")["ok"])
        body = dict(target=slot, confirm=slot, expression="1 + 1")
        self.assertEqual(self.call("launcher/cdp/eval", body, arm=self.arm(slot))[0], 200)
        second = self.mount(cid, 1)
        self.assertEqual(tool(self.s, "cdp_eval", slot_id=second, expression="1 + 1")["result"]["value"], 2)
        self.assertEqual(self.server.calls[-1]["sessionId"], "session-mock-2")
        self.assertEqual(len(self.server.requests), 1)
        self.assertEqual(self.server.ws_connections, 1)

        self.engine.kernel.commands.register("connection.keepalive.plan", self.policy)
        self.hold(cid, 3600)
        for self.now in range(30, 2701, 30):
            self.m.tick()
        self.assertEqual(self.server.pings, 90)
        self.assertEqual(self.status()["remaining_s"], 900)
        self.assertTrue(tool(self.s, "state_inspect", target=slot, path="player.hp")["ok"])
        self.assertEqual(self.server.calls[-1]["sessionId"], "session-mock-1")
        self.now = 3599
        self.m.tick()
        self.assertEqual(self.call("launcher/cdp/status")[1]["remaining_s"], 1)
        self.now = 3600
        self.m.tick()
        self.assertEqual(self.status()["reason"], "expired")
        self.assertFalse(tool(self.s, "state_inspect", target=slot, path="player.hp")["ok"])
        self.assertEqual(len(self.server.requests), 1)
        self.assertNotEqual(self.connect(), cid)
        wait_open(self.m, self.s.cdp_owner)
        tool(self.s, "cdp_targets", connection_id=self.status()["connection_id"])
        self.assertEqual(self.server.ws_connections, 2)

    @staticmethod
    def policy(*, quiet_s, busy, misses):
        return dict(action="probe", timeout_s=.1, after_s=0)

    def test_cancel_from_ui(self):
        self.managed()
        self.server.allow.clear()
        cid = self.connect()
        self.assertTrue(self.server.pending.wait(2))
        result = self.call("launcher/cdp/connection", dict(action="disconnect", connection_id=cid))
        self.assertEqual(result[1]["state"], "closed")
        self.server.allow.set()
        self.assertEqual(self.status()["state"], "closed")
        self.assertEqual(len(self.server.requests), 1)

    def test_wrong_pong_and_recheck(self):
        self.managed()
        cid = self.connect()
        wait_open(self.m, self.s.cdp_owner)
        self.engine.kernel.commands.register("connection.keepalive.plan", self.policy)
        self.hold(cid, 3600)
        self.server.wrong_pong = True
        for self.now, expected in [(30, "suspect"), (35, "closed")]:
            self.m.tick()
            self.assertEqual(self.status()["state"], expected)
        self.assertEqual(self.server.pings, 2)
        self.assertEqual(self.status()["reason"], "probe_timeout")
        self.assertEqual(len(self.server.requests), 1)

    def test_no_replay_on_eof(self):
        self.managed()
        cid = self.connect()
        wait_open(self.m, self.s.cdp_owner)
        slot = self.mount(cid)
        with self.engine.cdp_scope(self.s.cdp_owner):
            result = self.engine.execute(ActionIntent("a", "cdp", "dispatch_click", slot, dict(x=2, y=2)))
        self.assertFalse(result.ok)
        self.assertEqual(result.output["execution_state"], "outcome_unknown")
        self.m.tick()
        self.assertEqual(self.status()["state"], "closed")
        self.assertEqual(sum(r["method"] == "Input.dispatchMouseEvent" for r in self.server.calls), 1)
        self.assertEqual(len(self.server.requests), 1)

    def test_idle_revocation(self):
        self.managed()
        cid = self.connect()
        wait_open(self.m, self.s.cdp_owner)
        self.mount(cid)
        self.server.peer.sendall(b'\x88\x00')
        self.server.peer.shutdown(socket.SHUT_WR)
        deadline = time.monotonic() + 1
        while self.status()["state"] != "closed" and time.monotonic() < deadline:
            self.m.tick()
            time.sleep(.01)
        self.assertEqual(self.status()["state"], "closed")
        self.assertEqual(self.server.pings, 0)
        self.assertEqual(len(self.server.requests), 1)
