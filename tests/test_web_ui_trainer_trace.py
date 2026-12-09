"""Trace/radar UI uses mock tracers and controlled slots exclusively."""
from contextlib import closing
import http.client
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import MagicMock, patch

from jizaihou.backends.win32_memory import MockProcessMemoryBackend, ProcessInfo
from jizaihou.bridges.web_ui import JizaiWebWorkbench
from jizaihou.engine import JizaiEngine
from jizaihou.protocol.jrp import Tier0RealityProtocolDriver


class TraceUiTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True); self.addCleanup(temp.cleanup)
        env = patch.dict(os.environ, {"JIZAIHOU_DISABLE_PLUGINS": "0"}); env.start(); self.addCleanup(env.stop)
        self.engine = JizaiEngine(home=temp.name, load_plugins=False, drivers=[]); self.addCleanup(self.engine.close)
        self.slot = self.engine.register_state_slot("live", {"x": 1})
        self.engine.router.set_drivers([Tier0RealityProtocolDriver(self.engine.state_slots)])
        self.timers = []
        def timer(delay, fn, args=()):
            mock = MagicMock(); self.timers.append((mock, fn, args)); return mock
        timer_patch = patch("jizaihou.bridges.web_ui_trainer_trace.threading.Timer", side_effect=timer)
        timer_patch.start(); self.addCleanup(timer_patch.stop)
        self.ui = JizaiWebWorkbench(self.engine, token="admin", read_only_token="reader").start(); self.addCleanup(self.ui.stop)
        self.start = patch.object(self.slot, "trace_start", return_value={"active": True}).start()
        self.addCleanup(patch.stopall)
        self.events = [{"timestamp": 1.0, "call_path": "demo.update", "source_file": "C:/projects/private/demo.py", "lineno": 5}]
        self.stop = patch.object(self.slot, "trace_stop", return_value={"active": False, "events": self.events}).start()

    def call(self, action, body=None, reader=False, arm=None):
        headers = {"Authorization": "Bearer " + ("reader" if reader else "admin"), "Content-Type": "application/json"}
        if arm: headers["X-Jizai-Arm"] = arm
        with closing(http.client.HTTPConnection(self.ui.host, self.ui.port, timeout=3)) as conn:
            conn.request("POST" if body is not None else "GET", "/api/trainer/" + action,
                         json.dumps(body) if body is not None else None, headers)
            with conn.getresponse() as response: return response.status, json.loads(response.read())

    def arm(self):
        return self.call("write/arm", {"target": "live"})[1]["arm_token"]

    def test_trace_gate_deadline_hits_and_redaction(self):
        body = {"target": "live", "path": "x", "max_hits": 10, "duration_s": 1}
        self.assertEqual(self.call("trace/start", body)[0], 409)
        self.assertEqual(self.call("trace/start", body, reader=True), (403, {"error": "readonly_token"}))
        code, _ = self.call("trace/start", body, arm=self.arm()); self.assertEqual(code, 200)
        self.start.assert_called_once()
        timer, fn, args = self.timers[-1]; fn(*args)
        self.stop.assert_called_once()
        code, result = self.call("trace/hits?target=live&after=0", reader=True)
        self.assertEqual(code, 200); self.assertEqual(len(result["events"]), 1)
        self.assertNotIn("C:/projects/private", json.dumps(result))
        self.assertEqual(self.call("trace/hits?target=live&after=1")[1]["events"], [])
        self.ui.stop(); timer.cancel.assert_called()

    def test_native_and_limits_and_stop_only_owned_trace(self):
        backend = MockProcessMemoryBackend([ProcessInfo(42, "demo.exe")]); backend.add_region(42, 0x1000, bytes(8))
        self.engine.attach_native_pid(42, slot_id="native", backend=backend)
        self.assertEqual(self.call("trace/start", {"target": "native", "path": "x"})[0], 400)
        for body in ({"max_hits": True}, {"max_hits": 501}, {"duration_s": 61}, {"duration_s": False}, {"unknown": 1}):
            self.assertEqual(self.call("trace/start", {"target": "live", "path": "x", **body}, arm=self.arm())[0], 400)
        self.assertEqual(self.call("trace/start", {"target": "live", "path": "x"}, arm=self.arm())[0], 200)
        self.ui.stop()
        self.stop.assert_called_once()
        for timer, _, _ in self.timers: timer.cancel.assert_called()

    def test_radar_uses_write_gate_and_promotion_requires_confirmation(self):
        arm = self.arm()
        with patch.object(self.slot, "find_heap_instances", return_value={"matches": [{"mount_path": "heap0"}], "count": 1}) as find:
            self.assertEqual(self.call("radar/find", {"target": "live", "type_name": "Demo", "limit": 2}, arm=arm)[0], 200)
            find.assert_called_once()
            self.assertEqual(self.call("radar/find", {"target": "live", "type_name": "Demo", "limit": False}, arm=arm)[0], 400)
        body = {"target": "live", "path": "x", "name": "watched_x"}
        with patch.object(self.engine, "promote_scanned_address", return_value={"ok": True}) as promote:
            self.assertEqual(self.call("radar/promote", body, arm=arm)[0], 400)
            self.assertEqual(self.call("radar/promote", {**body, "confirm": "live"}, arm=arm)[0], 200)
            promote.assert_called_once()
        self.assertEqual(self.call("trace/stop", {"target": "live"}, reader=True)[0], 403)

    def test_external_trace_replacement_is_neither_read_nor_stopped(self):
        self.assertEqual(self.call("trace/start", {"target": "live", "path": "x"}, arm=self.arm())[0], 200)
        self.slot._tracer._deadline += 1
        _, callback, args = self.timers[-1]
        callback(*args)
        self.stop.assert_not_called()
        result = self.call("trace/hits?target=live")[1]
        self.assertFalse(result["active"]); self.assertEqual(result["events"], [])

    def test_slot_replacement_after_authorization_is_rejected(self):
        from jizaihou.state.live_slot import LiveStateSlot
        authorize = self.ui._trainer_write_authorize
        replacement = LiveStateSlot("live", {"x": 2})
        arm = self.arm()
        def replace(request, target):
            result = authorize(request, target)
            self.engine.state_slots["live"] = replacement
            return result
        with patch.object(self.ui, "_trainer_write_authorize", side_effect=replace), patch.object(replacement, "trace_start") as start:
            self.assertEqual(self.call("trace/start", {"target": "live", "path": "x"}, arm=arm)[0], 409)
            start.assert_not_called()

    def test_late_deadline_cannot_stop_a_new_trace_generation(self):
        body = {"target": "live", "path": "x"}
        arm = self.arm()
        self.assertEqual(self.call("trace/start", body, arm=arm)[0], 200)
        _, old_callback, args = self.timers[-1]
        self.assertEqual(self.call("trace/stop", {"target": "live"}, arm=arm)[0], 200)
        self.assertEqual(self.call("trace/start", body, arm=arm)[0], 200)
        self.stop.reset_mock()
        old_callback(*args)
        self.stop.assert_not_called()
        self.assertTrue(self.call("trace/hits?target=live")[1]["active"])

    def test_new_cdp_slot_trace_and_live_hits_without_existing_flag(self):
        from jizaihou.protocol.cdp_bridge import CdpVirtualStateSlot
        session = MagicMock()
        def evaluate(expression):
            if "__ui_owner" in expression: return True
            if expression.startswith("(globalThis"): return [{"method": "update", "timestamp": 2}]
            return {"ok": True, "wrapped_methods": ["update"], "events": []}
        session.evaluate_json.side_effect = evaluate
        slot = CdpVirtualStateSlot("cdp", session)
        self.engine.state_slots["cdp"] = slot
        arm = self.call("write/arm", {"target": "cdp"})[1]["arm_token"]
        self.assertEqual(self.call("trace/start", {"target": "cdp", "path": "."}, arm=arm)[0], 200)
        result = self.call("trace/hits?target=cdp")[1]
        self.assertTrue(result["active"]); self.assertEqual(result["events"][0]["method"], "update")
        self.assertEqual(self.call("trace/stop", {"target": "cdp"}, arm=arm)[0], 200)

    def test_frontend_csp_timeline_and_native_notice(self):
        source = (Path(__file__).parents[1] / "jizaihou/bridges/ui_assets/plugins/trainer_trace.js").read_text(encoding="utf-8")
        for word in ("native", "read_only", "X-Jizai-Arm", "trace/hits", "radar/promote", "details"):
            self.assertIn(word, source)
        self.assertNotRegex(source, r"innerHTML|\bstyle\s*=|\beval\s*\(|data:")
