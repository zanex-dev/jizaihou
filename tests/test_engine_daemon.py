"""Offline shared-engine transport and lifecycle contracts."""

import http.client
from contextlib import closing
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from jizaihou.bridges.engine_daemon import DaemonEngineClient, JizaiEngineDaemon
from jizaihou.bridges.mcp_stdio import JizaiMcpServer
from jizaihou.bridges.web_ui import JizaiWebWorkbench
from jizaihou.cli import main
from jizaihou.core.contracts import ActionIntent, OriginTrust
from jizaihou.engine import JizaiEngine


class EngineDaemonTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name)
        self.engine = JizaiEngine(home=self.home, load_plugins=False)
        self.addCleanup(self.engine.close)
        self.env = patch.dict(os.environ, {"JIZAIHOU_DISABLE_PLUGINS": "1"})
        self.env.start()
        self.addCleanup(self.env.stop)

    def start(self):
        daemon = JizaiEngineDaemon(self.engine).start()
        self.addCleanup(daemon.stop)
        return daemon

    def request(self, daemon, payload=None, token=None, method="POST", path="/rpc"):
        with closing(http.client.HTTPConnection("127.0.0.1", daemon.port, timeout=3)) as conn:
            headers = {"Content-Type": "application/json"}
            if token is not None:
                headers["Authorization"] = "Bearer " + token
            conn.request(method, path, json.dumps(payload or {}), headers)
            response = conn.getresponse()
            return response.status, json.loads(response.read())

    def test_auth_whitelist_and_loopback_boundaries(self):
        for host in ("0.0.0.0", "localhost", "127.0.0.1.evil.invalid", None):
            with self.assertRaises(ValueError):
                JizaiEngineDaemon(self.engine, host=host)
        for options in ({"port": True}, {"token": ""}, {"token": "bad\ntoken"}):
            with self.assertRaises(ValueError):
                JizaiEngineDaemon(self.engine, **options)
        daemon = self.start()
        for token in (None, "wrong"):
            self.assertEqual(self.request(daemon, {"method": "status"}, token)[0], 401)
        self.assertEqual(self.request(daemon, {"method": "__dict__"}, daemon.token)[0], 400)
        self.assertEqual(self.request(daemon, token=daemon.token, path="/unknown")[0], 404)
        self.assertEqual(self.request(daemon, token=daemon.token, method="GET")[0], 405)
        with self.assertRaises(ValueError):
            DaemonEngineClient("http://127.0.0.1.evil.invalid:80", token=daemon.token)
        with self.assertRaises(PermissionError):
            DaemonEngineClient(daemon.url, token="wrong")

    def test_single_writer_stale_discovery_and_owned_cleanup(self):
        discovery = self.home / "daemon.json"
        discovery.write_text(json.dumps({"pid": 2147483647}), encoding="utf-8")
        daemon = self.start()
        record = json.loads(discovery.read_text(encoding="utf-8"))
        self.assertEqual(record["pid"], os.getpid())
        self.assertEqual(record["url"], daemon.url)
        duplicate = JizaiEngineDaemon(self.engine)
        with self.assertRaisesRegex(RuntimeError, "daemon"):
            duplicate.start()
        self.assertEqual(json.loads(discovery.read_text(encoding="utf-8")), record)
        daemon.stop()
        self.assertFalse(discovery.exists())
        replacement = JizaiEngineDaemon(self.engine).start()
        self.addCleanup(replacement.stop)
        daemon.stop()
        self.assertTrue(discovery.exists())

    def test_live_pid_record_refuses_takeover_and_foreign_record_survives(self):
        discovery = self.home / "daemon.json"
        for content in ("{}", "{broken", "[]"):
            with self.subTest(content=content):
                discovery.write_text(content, encoding="utf-8")
                invalid = JizaiEngineDaemon(self.engine)
                self.addCleanup(invalid.stop)
                with self.assertRaises(ValueError):
                    invalid.start()
                self.assertIsNone(invalid._lease)
                self.assertIsNone(invalid._server)
                self.assertEqual(discovery.read_text(encoding="utf-8"), content)
        discovery.write_text(json.dumps({"pid": os.getpid()}), encoding="utf-8")
        with self.assertRaisesRegex(RuntimeError, "daemon"):
            JizaiEngineDaemon(self.engine).start()
        discovery.unlink()
        daemon = self.start()
        record = json.loads(discovery.read_text(encoding="utf-8"))
        record["instance_id"] = "other-instance"
        discovery.write_text(json.dumps(record), encoding="utf-8")
        daemon.stop()
        self.assertTrue(discovery.exists())

    def test_clients_share_state_and_preserve_policy_gate(self):
        root = {"hp": 100}
        self.engine.register_state_slot("demo", root)
        daemon = self.start()
        first = DaemonEngineClient(home=self.home)
        second = DaemonEngineClient(daemon.url, token=daemon.token)
        self.assertEqual(first.home, self.home.resolve())
        self.assertEqual(set(first.state_slots), {"demo"})
        self.assertEqual(first.list_targets()[0]["slot_id"], "demo")
        self.assertEqual(first.get_target("demo").slot_id, "demo")
        self.assertIsNone(first.get_target("missing"))
        write = first.execute(ActionIntent("write", "reality", "state_mutate", "demo",
                                           {"path": "hp", "value": 70}))
        self.assertTrue(write.ok, write.error)
        self.assertEqual(root["hp"], 70)
        read = second.execute(ActionIntent("read", "reality", "state_inspect", "demo", {"path": "hp"}))
        self.assertEqual(read.output["value"], 70)
        blocked = first.execute(ActionIntent("blocked", "shell", "exec", "cmd",
                                            {"command": "echo never"},
                                            origin_trust=OriginTrust.UNTRUSTED_EXTERNAL))
        self.assertFalse(blocked.ok)
        self.assertTrue(second.verify_audit()["ok"])
        with self.assertRaises(NotImplementedError):
            first.unsupported_method()
        first.close()
        self.assertIn("demo", second.state_slots)

    def test_mcp_all_tools_share_registered_slots_and_real_receipts(self):
        self.engine.register_state_slot("demo", {"hp": 12})
        daemon = self.start()
        client = DaemonEngineClient(home=self.home)
        mcp = JizaiMcpServer(client)
        self.assertEqual(len(mcp.tool_names), 26)
        def call(name, arguments):
            result = mcp.handle_request({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                                         "params": {"name": name, "arguments": arguments}})
            self.assertNotIn("error", result, result)
            return json.loads(result["result"]["content"][0]["text"])
        self.assertIn("demo", {row["slot_id"] for row in call("jizai_trainer_slots", {})["slots"]})
        self.assertEqual(call("jizai_state_inspect", {"target": "demo", "path": "hp"})["output"]["value"], 12)
        self.assertEqual(call("jizai_trainer_ct", {"action": "list"}), {"tables": []})
        readonly = JizaiMcpServer(client, read_only=True)
        denied = readonly.handle_request({"id": 1, "method": "tools/call",
                                         "params": {"name": "jizai_act", "arguments": {}}})
        self.assertIn("error", denied)
        daemon.stop()
        with self.assertRaises((ConnectionError, OSError)):
            client.status()

    def test_signal_session_changes_are_visible_between_clients(self):
        daemon = self.start()
        first, second = DaemonEngineClient(home=self.home), DaemonEngineClient(home=self.home)
        log = self.home / "events.log"
        log.write_text("INFO ready\n", encoding="utf-8")
        sid = first.open_signal_session(session_id="shared", log_paths=[str(log)])
        self.assertEqual(second.status()["signal_sessions"], 1)
        self.assertIsInstance(second.poll_signal_session(sid), dict)
        self.assertTrue(second.close_signal_session(sid))
        self.assertEqual(first.status()["signal_sessions"], 0)

    def test_ui_with_mcp_stdout_and_eof_cleanup(self):
        request = b'{"jsonrpc":"2.0","id":1,"method":"tools/list"}\n'
        source = io.TextIOWrapper(io.BytesIO(request), encoding="utf-8")
        output = io.TextIOWrapper(io.BytesIO(), encoding="utf-8")
        self.addCleanup(source.close)
        self.addCleanup(output.close)
        errors, instances = io.StringIO(), []
        def construct(*args, **kwargs):
            ui = JizaiWebWorkbench(*args, **kwargs)
            instances.append(ui)
            return ui
        with patch("sys.stdin", source), patch("sys.stdout", output), patch("sys.stderr", errors), \
                patch("jizaihou.bridges.web_ui.JizaiWebWorkbench", side_effect=construct):
            self.assertEqual(main(["ui", "--with-mcp", "--no-browser"], engine=self.engine), 0)
        output.flush()
        lines = output.buffer.getvalue().splitlines()
        self.assertEqual(len(lines), 1)
        self.assertEqual(len(json.loads(lines[0])["result"]["tools"]), 26)
        self.assertIn("http://127.0.0.1:", errors.getvalue())
        self.assertTrue(instances[0]._stopped.is_set())
        self.assertFalse(instances[0]._thread.is_alive())

    def test_attach_offline_does_not_create_isolated_engine(self):
        with patch("jizaihou.cli.JizaiEngine") as factory:
            with self.assertRaises(FileNotFoundError):
                main(["--home", str(self.home), "mcp", "--attach-daemon"])
            factory.assert_not_called()

    def test_subprocess_mcp_attaches_to_same_engine(self):
        root = {"hp": 5}
        self.engine.register_state_slot("shared", root)
        self.start()
        messages = [
            {"id": 1, "method": "initialize"},
            {"id": 2, "method": "tools/list"},
            {"id": 3, "method": "tools/call", "params": {
                "name": "jizai_state_mutate", "arguments": {
                    "action": "mutate", "target": "shared", "path": "hp", "value": 8}}},
        ]
        proc = subprocess.run([sys.executable, "-B", "-W", "error::ResourceWarning", "-m",
                               "jizaihou.cli", "--home", str(self.home), "mcp", "--attach-daemon"],
                              input=b"\n".join(json.dumps(row).encode() for row in messages) + b"\n",
                              capture_output=True, timeout=10)
        self.assertEqual(proc.returncode, 0, proc.stderr.decode("utf-8", errors="replace"))
        responses = [json.loads(line) for line in proc.stdout.splitlines()]
        self.assertEqual(len(responses[1]["result"]["tools"]), 26)
        self.assertTrue(json.loads(responses[2]["result"]["content"][0]["text"])["ok"])
        self.assertEqual(root["hp"], 8)
        self.assertNotIn(b"ResourceWarning", proc.stderr)

    def test_daemon_with_ui_hosts_same_engine_and_cleans_on_interrupt(self):
        instances, output = [], io.StringIO()
        def construct(*args, **kwargs):
            ui = JizaiWebWorkbench(*args, **kwargs)
            instances.append(ui)
            return ui
        def interrupt(daemon):
            self.assertIs(daemon.engine, instances[0].engine)
            self.assertTrue((self.home / "daemon.json").exists())
            raise KeyboardInterrupt
        with patch.object(JizaiEngineDaemon, "wait", autospec=True, side_effect=interrupt), \
                patch("jizaihou.bridges.web_ui.JizaiWebWorkbench", side_effect=construct), \
                patch("sys.stdout", output):
            self.assertEqual(main(["daemon", "--with-ui"], engine=self.engine), 0)
        self.assertIn("ui", json.loads(output.getvalue()))
        self.assertFalse((self.home / "daemon.json").exists())
        self.assertFalse(instances[0]._thread.is_alive())


if __name__ == "__main__":
    unittest.main()
