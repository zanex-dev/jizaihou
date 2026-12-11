"""Launcher HTTP tests: no browsers, sockets to CDP, or child processes."""
from contextlib import closing
import http.client
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import MagicMock, patch

from jizaihou.bridges.web_ui import JizaiWebWorkbench
from jizaihou.bridges.web_ui_launcher import register_launcher_plugin
from jizaihou.bridges.web_ui_trainer_write import register_trainer_write_plugin
from jizaihou.core.contracts import ActionReceipt, ChannelTier
from jizaihou.engine import JizaiEngine
from jizaihou.protocol.cdp_bridge import CdpVirtualStateSlot


class LauncherTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True); self.addCleanup(temp.cleanup)
        self.engine = JizaiEngine(home=temp.name, load_plugins=False, drivers=[]); self.addCleanup(self.engine.close)
        self.engine.register_state_slot("live", {"hp": 1})
        self.session = MagicMock(); self.session.ws_url = "ws://127.0.0.1:9222/devtools/page/1"
        self.slot = CdpVirtualStateSlot("cdp", self.session)
        self.engine.state_slots["cdp"] = self.slot; self.engine.cdp_sessions["cdp"] = self.session
        with patch("jizaihou.bridges.web_ui._BUILTIN_UI_PLUGINS", ()):
            self.ui = JizaiWebWorkbench(self.engine, token="admin", read_only_token="reader")
        with patch.object(self.ui, "plugins_disabled", False):
            if not hasattr(self.ui, "_trainer_write_authorize"): register_trainer_write_plugin(self.ui)
            register_launcher_plugin(self.ui)
        self.ui.start(); self.addCleanup(self.ui.stop)

    def call(self, path, body=None, *, reader=False, arm=None):
        headers = {"Authorization": "Bearer " + ("reader" if reader else "admin"), "Content-Type": "application/json"}
        if arm: headers["X-Jizai-Arm"] = arm
        with closing(http.client.HTTPConnection(self.ui.host, self.ui.port, timeout=3)) as conn:
            conn.request("POST" if body is not None else "GET", "/api/" + path, json.dumps(body) if body is not None else None, headers)
            with conn.getresponse() as response: return response.status, json.loads(response.read())

    def arm(self, target="cdp"):
        return self.call("trainer/write/arm", {"target": target})[1]["arm_token"]

    def launch_mock(self, **kwargs):
        sid = "python-" + str(len(self.engine.managed_processes))
        proc = MagicMock(); proc.slot_id = sid; proc.pid = 100 + len(self.engine.managed_processes)
        proc.app_name = "demo"; proc.endpoint = "127.0.0.1:32100"; proc.is_alive.return_value = True
        self.engine.managed_processes[sid] = proc
        self.engine.register_target(target_id=sid, kind="python", slot_id=sid, pid=proc.pid, app_name="demo", endpoint=proc.endpoint)
        return proc

    def test_wave5_mutable_start_requires_admin_and_second_confirmation(self):
        base = dict(module='demo', confirm='launch', access_mode='mutable')
        with patch.object(self.engine, 'launch_python_target', side_effect=self.launch_mock) as launch:
            self.assertEqual(self.call('launcher/python/start', base)[0], 403)
            launch.assert_not_called()
            self.assertEqual(self.call('launcher/python/start', {**base, 'allow_read_write': True}, reader=True)[0], 403)
            code, data = self.call('launcher/python/start', {**base, 'allow_read_write': True, 'read_write_confirm': 'enable_read_write'})
            self.assertEqual(code, 200, data)
            self.assertEqual(launch.call_args.kwargs['access_mode'], 'mutable')
            self.assertIsInstance(launch.call_args.kwargs['auth_token'], str)
            self.assertGreaterEqual(len(launch.call_args.kwargs['auth_token']), 32)
            self.assertEqual(data['access_mode'], 'mutable')
            self.assertEqual(self.call('launcher/python/processes')[1]['processes'][0]['access_mode'], 'mutable')
            self.assertNotIn(launch.call_args.kwargs['auth_token'], json.dumps(self.call('launcher/python/processes')[1]))

    def test_reader_matrix(self):
        for action in ("cdp/mount", "cdp/eval", "python/start", "python/stop", "trace/distill"):
            self.assertEqual(self.call("launcher/" + action, {}, reader=True), (403, {"error": "readonly_token"}))
        with patch.object(self.engine, "discover_cdp_targets", return_value=[]):
            self.assertEqual(self.call("launcher/cdp/targets", reader=True)[0], 200)
        self.assertEqual(self.call("launcher/python/processes", reader=True)[1], {"processes": []})

    def test_mount_loopback_validation_and_event(self):
        for url in ("ws://example.com:9222/a", "http://127.0.0.1:9222/a", "wss://localhost/a", "ws://localhost@evil/a", "ws://127.0.0.1:99999/a", "ws://localhost/a\r\nx:1"):
            with patch.object(self.engine, "mount_cdp_slot") as mount:
                self.assertIn(self.call("launcher/cdp/mount", {"slot_id": "new", "ws_url": url})[0], (400, 403))
                mount.assert_not_called()
        for url in ("ws://127.0.0.1:9222/a", "ws://LOCALHOST:9222/a", "ws://[::1]:9222/a"):
            with patch.object(self.engine, "mount_cdp_slot", return_value=self.slot) as mount, patch.object(self.ui, "publish_event") as event:
                self.assertEqual(self.call("launcher/cdp/mount", {"slot_id": "new", "ws_url": url})[0], 200)
                mount.assert_called_once(); event.assert_called_with("trainer", dict(kind="slot_attached", target="new", slot_id="new"))

    def test_discovery_bounded_and_redacted(self):
        targets = [{"title": "Local", "webSocketDebuggerUrl": self.session.ws_url, "auth_token": "private"},
                   {"webSocketDebuggerUrl": "ws://remote/a"}, {"webSocketDebuggerUrl": "ws://localhost/a?token=private"}]
        with patch.object(self.engine, "discover_cdp_targets", return_value=targets) as scan:
            code, result = self.call("launcher/cdp/targets?ports=9222,9229&timeout=0.2", reader=True)
            self.assertEqual(code, 200); scan.assert_called_once_with([9222, 9229], timeout=0.2)
            self.assertEqual(len(result["targets"]), 1); self.assertNotIn("private", json.dumps(result))
            for query in ("ports=0", "timeout=nan", "timeout=2", "ports=" + ",".join(["9222"] * 17)):
                self.assertEqual(self.call("launcher/cdp/targets?" + query)[0], 400)

    def test_discovery_refusal_is_diagnostic_and_cannot_be_mounted(self):
        diagnostic = dict(reason_code='cdp_browser_ws_refused', host_hint='Approve debugging in browser', port=9222)
        with patch.object(self.engine, 'discover_cdp_targets', return_value=[diagnostic]):
            code, result = self.call('launcher/cdp/targets', reader=True)
        self.assertEqual(code, 200)
        self.assertEqual(result['targets'], [])
        self.assertEqual(result['diagnostics'], [diagnostic])

    def test_eval_arm_confirmation_type_and_redaction_limit(self):
        body = dict(target="cdp", expression="1+1", confirm="cdp")
        self.assertEqual(self.call("launcher/cdp/eval", body)[0], 409)
        arm = self.arm()
        self.assertEqual(self.call("launcher/cdp/eval", {**body, "confirm": ""}, arm=arm)[0], 400)
        self.assertEqual(self.call("launcher/cdp/eval", {**body, "target": "live"}, arm=self.arm("live"))[0], 400)
        receipt = ActionReceipt("test", True, ChannelTier.TIER_1_PROTOCOL, output={"token": "secretvalue", "echo": "secretvalue", "data": "x" * 40000})
        with patch.object(self.engine, "execute", return_value=receipt) as execute:
            code, result = self.call("launcher/cdp/eval", body, arm=arm)
            self.assertEqual(code, 200); self.assertLessEqual(len(json.dumps(result).encode()), 32768)
            self.assertNotIn("secretvalue", json.dumps(result))
            intent = execute.call_args.args[0]; self.assertEqual((intent.domain, intent.operation), ("cdp", "evaluate_js"))
            self.assertEqual(intent.params["ws_url"], self.session.ws_url)
        self.session.ws_url = "ws://remote/a"
        self.assertEqual(self.call("launcher/cdp/eval", body, arm=arm)[0], 403)

    def test_launch_enforced_readonly_limit_and_stop_cleanup(self):
        with patch.object(self.engine, "launch_python_target", side_effect=self.launch_mock) as launch:
            self.assertEqual(self.call("launcher/python/start", {"module": "demo"})[0], 400)
            ids = []
            for _ in range(4):
                code, result = self.call("launcher/python/start", {"module": "demo", "confirm": "launch"})
                self.assertEqual(code, 200); ids.append(result["launch_id"])
            self.assertEqual(launch.call_args.kwargs["access_mode"], "inspect_only")
            self.assertIs(launch.call_args.kwargs["detached"], False)
            self.assertEqual(self.call("launcher/python/start", {"module": "demo", "confirm": "launch"})[0], 429)
            processes = list(self.engine.managed_processes.values())
            self.assertEqual(len(self.call("launcher/python/processes", reader=True)[1]["processes"]), 4)
            self.assertEqual(self.call("launcher/python/stop", {"launch_id": ids[0]})[0], 200)
            self.assertEqual(self.call("launcher/python/stop", {"launch_id": ids[0]})[0], 404)
            self.ui.stop()
            for proc in processes: proc.terminate.assert_called_once()
            self.assertFalse(self.engine.managed_processes)

    def test_launch_path_validation_and_no_unrequested_fields(self):
        with patch.object(self.engine, "launch_python_target") as launch:
            for fields in ({"script": "../bad.py"}, {"cwd": ".."}, {"cwd": "\x00"}, {"args": ["x"] * 33},
                           {"args": "--x"}, {"wait_timeout": True}, {"wait_timeout": 16}, {"access_mode": "mutable"}, {"detached": True}):
                self.assertEqual(self.call("launcher/python/start", {"module": "demo", "confirm": "launch", **fields})[0],
                                 403 if fields == {'access_mode': 'mutable'} else 400, fields)
            launch.assert_not_called()

    def test_distill_gate_and_storage(self):
        body = dict(target="live", call_path="player.heal", name="heal")
        self.assertEqual(self.call("launcher/trace/distill", body)[0], 409)
        code, result = self.call("launcher/trace/distill", body, arm=self.arm("live"))
        self.assertEqual(code, 200)
        self.assertTrue(self.engine.kernel.storage.get_trainer_table(result["app_name"])["table"]["commands"])
        self.assertTrue(self.engine.kernel.storage.list_audit_events())

    def test_owned_stop_preserves_replaced_resource_and_foreign_launch(self):
        with patch.object(self.engine, "launch_python_target", side_effect=self.launch_mock):
            _, result = self.call("launcher/python/start", {"module": "demo", "confirm": "launch"})
        sid = result["slot_id"]; owned = self.engine.managed_processes[sid]
        foreign = MagicMock(); foreign.pid = 999
        self.engine.managed_processes[sid] = foreign
        replacement = self.engine.register_state_slot(sid, {"hp": 999})
        self.assertEqual(self.call("launcher/python/stop", {"launch_id": result["launch_id"]})[0], 200)
        owned.terminate.assert_called_once(); foreign.terminate.assert_not_called()
        self.assertIs(self.engine.managed_processes[sid], foreign)
        self.assertIs(self.engine.state_slots[sid], replacement)

    def test_missing_writer_and_slot_replaced_during_authorization(self):
        arm = self.arm(); authorize = self.ui._trainer_write_authorize
        def replaced(request, target):
            result = authorize(request, target)
            self.engine.state_slots["cdp"] = self.engine.state_slots["live"]
            return result
        with patch.object(self.ui, "_trainer_write_authorize", side_effect=replaced), patch.object(self.engine, "execute") as execute:
            self.assertEqual(self.call("launcher/cdp/eval", dict(target="cdp", expression="1", confirm="cdp"), arm=arm)[0], 409)
            execute.assert_not_called()
        del self.ui._trainer_write_lock
        self.assertEqual(self.call("launcher/trace/distill", dict(target="live", call_path="heal"))[0], 503)

    def test_frontend_contract(self):
        root = Path(__file__).parents[1] / "jizaihou/bridges/ui_assets/plugins"
        source = (root / "launcher.js").read_text(encoding="utf-8")
        css = (root / "launcher.css").read_text(encoding="utf-8")
        self.assertNotRegex(source + css, r"innerHTML|\beval\s*\(|\bstyle\s*=|#[0-9a-fA-F]{3,8}\b|data:|blob:")
        for word in ("read_only", "X-Jizai-Arm", "python/start", "trace/distill", "cdp/mount", "jz-launcher-css"):
            self.assertIn(word, source)
        self.assertIn("var(--", css)
