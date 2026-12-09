"""Offline workbench contracts; no host input or external services."""

import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import queue
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

from jizaihou.bridges import JizaiWebWorkbench
from jizaihou.cli import build_parser, main
from jizaihou.engine import JizaiEngine


class WebUiTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.env = patch.dict(os.environ, {"JIZAIHOU_DISABLE_PLUGINS": "0",
                                         "JIZAIHOU_DISABLED_PLUGINS": "",
                                         "JIZAIHOU_SUITE_HOME": "", "SHINOBU_SUITE_HOME": ""})
        self.env.start()
        self.addCleanup(self.env.stop)
        self.engine = JizaiEngine(home=self.root / "home", load_plugins=False, drivers=[])
        self.addCleanup(self.engine.close)
        self.windows = patch.object(self.engine, "list_windows", return_value=[])
        self.windows.start()
        self.addCleanup(self.windows.stop)

    def start(self, **kwargs):
        ui = JizaiWebWorkbench(self.engine, token="test-secret", **kwargs).start()
        self.addCleanup(ui.close)
        return ui

    def request(self, ui, path, method="GET", headers=None, auth=True):
        conn = http.client.HTTPConnection(ui.host, ui.port, timeout=2)
        self.addCleanup(conn.close)
        fields = {"Authorization": "Bearer test-secret"} if auth else {}
        fields.update(headers or {})
        conn.request(method, path, headers=fields)
        response = conn.getresponse()
        body = response.read()
        return response.status, dict(response.getheaders()), body

    def plugin(self, name, **manifest):
        root = self.root / name
        root.mkdir()
        (root / "jizai-ui-plugin.json").write_text(json.dumps(manifest), encoding="utf-8")
        (root / "entry.js").write_text("export function activate(ctx) {}", encoding="utf-8")
        (root / "entry.css").write_text(":root { --bg: white; }", encoding="utf-8")
        (root / "hidden.py").write_text("raise RuntimeError('never execute')", encoding="utf-8")
        return root

    def test_auth_host_origin_and_read_only_snapshot(self):
        ui = self.start()
        status, _, body = self.request(ui, "/health", auth=False)
        self.assertEqual(status, 200)
        self.assertEqual(set(json.loads(body)), {"ok", "service", "version"})
        for path in ("/api/status", "/api/events", "/api/status?token=test-secret"):
            self.assertEqual(self.request(ui, path, auth=False)[0], 401)
        self.assertEqual(self.request(ui, "/api/status", headers={"Authorization": "Bearer wrong"})[0], 401)
        for headers in ({"Host": "evil.invalid"}, {"Origin": "http://evil.invalid"},
                        {"Host": "localhost@evil.invalid"}, {"Origin": "null"},
                        {"Host": "localhost:bad"}, {"Origin": "http://127.0.0.1.evil.invalid"}):
            self.assertEqual(self.request(ui, "/api/status", headers=headers)[0], 403)
        self.assertEqual(self.request(ui, "/api/status", headers={"Origin": "http://LOCALHOST:80"})[0], 200)
        self.engine.register_state_slot("demo", {"hp": 100})
        self.engine.register_target(target_id="demo", metadata={"AUTH_TOKEN": "private-value"})
        for path in ("/api/status", "/api/targets"):
            code, _, body = self.request(ui, path)
            self.assertEqual(code, 200)
            self.assertNotIn(b"private-value", body)
            self.assertNotIn(b"test-secret", body)
        self.assertEqual(json.loads(self.request(ui, "/api/targets")[2])["slots"][0]["slot_id"], "demo")
        for host in ("0.0.0.0", "127.1", "evil.invalid", None):
            with self.assertRaises(ValueError):
                JizaiWebWorkbench(self.engine, host=host)
        for kwargs in ({"port": True}, {"token": ""}, {"token": "bad\x00token"}):
            with self.assertRaises(ValueError):
                JizaiWebWorkbench(self.engine, **kwargs)

    def test_static_boundaries_head_ranges_and_themes(self):
        ui = self.start()
        for path in ("/../cli.py", "/%2e%2e/cli.py", "/missing.js", "/%5c..%5ccli.py",
                     "/v1", "/state", "/mcp", "/api/../shell.js"):
            code, _, body = self.request(ui, path)
            self.assertEqual(code, 403)
            self.assertEqual(json.loads(body), {"error": "unsafe_or_missing_static_file"})
        code, headers, body = self.request(ui, "/shell.js")
        self.assertEqual(code, 200)
        self.assertEqual(headers["Content-Type"], "text/javascript; charset=utf-8")
        code, head, empty = self.request(ui, "/shell.js", "HEAD")
        self.assertEqual((code, empty, int(head["Content-Length"])), (200, b"", len(body)))
        for value, expected in (("bytes=0-9", body[:10]), ("bytes=-5", body[-5:]), ("bytes=10-", body[10:])):
            code, headers, part = self.request(ui, "/shell.js", headers={"Range": value})
            self.assertEqual((code, part), (206, expected))
            self.assertIn("Content-Range", headers)
        for value in ("bytes=999999-", "bytes=5-1", "bytes=0-1,3-4", "bytes=-0"):
            self.assertEqual(self.request(ui, "/shell.js", headers={"Range": value})[0], 416)
        manifest = json.loads(self.request(ui, "/manifest.json")[2])
        self.assertEqual(manifest, {"schema_version": 1, "active": True,
                                    "entry": "index.html", "name": "jizai-workbench"})
        for theme in ("bare-default", "mystes-pack"):
            self.assertEqual(self.request(ui, f"/themes/{theme}.css")[0], 200)
        css = self.request(ui, "/themes/mystes-pack.css")[2].decode()
        for preset in ("moss-tactical", "endfield-paper", "monet-linen", "phantom-crimson"):
            self.assertIn(f'data-preset="{preset}"', css)

    def test_hook_registration_atomic_unload_and_core_protection(self):
        def inject(*, workbench):
            workbench.register_api_route("GET", "/api/custom", lambda request: {"custom": True}, plugin_name="Extra")
            workbench.register_ui_plugin("extra", title="Extra", module_url="/extra.js", plugin_name="Extra")
            workbench.register_theme("extra-theme", title="Extra", css_url="/extra.css", plugin_name="Extra")
        self.engine.kernel.hooks.register("workbench.init", inject, plugin_name="Extra")
        ui = self.start()
        self.assertEqual(self.request(ui, "/api/custom", auth=False)[0], 401)
        self.assertEqual(json.loads(self.request(ui, "/api/custom")[2]), {"custom": True})
        manifest = json.loads(self.request(ui, "/api/ui/manifest")[2])
        self.assertIn("extra", [p["id"] for p in manifest["plugins"]])
        self.assertIn("extra-theme", [p["id"] for p in manifest["themes"]])
        for method, path in (("GET", "/api/status"), ("POST", "/api/events"), ("GET", "/health")):
            with self.assertRaises(ValueError):
                ui.register_api_route(method, path, lambda request: {})
        for url in ("https://evil.invalid/x.js", "//evil.invalid/x.js", "/api/../x.js"):
            with self.assertRaises(ValueError):
                ui.register_ui_plugin("unsafe", title="Bad", module_url=url)
        with self.assertRaises(ValueError):
            ui.register_ui_plugin("bad", title="Bad", module_url="/bad.js", order=True)
        for popouts in ([None], [{"id": "live-pulse", "title": "collision"}]):
            with self.assertRaises(ValueError):
                ui.register_ui_plugin("bad", title="Bad", module_url="/bad.js", popouts=popouts)
        ui.unregister_plugin("extra")
        self.assertEqual(self.request(ui, "/api/custom")[0], 404)
        manifest = json.loads(self.request(ui, "/api/ui/manifest")[2])
        self.assertNotIn("extra", [p["id"] for p in manifest["plugins"]])
        self.assertEqual(manifest["default_theme"], "mystes-pack")
        with patch.dict(os.environ, {"JIZAIHOU_DISABLED_PLUGINS": "EXTRA"}):
            disabled = self.start()
        self.assertEqual(self.request(disabled, "/api/custom")[0], 404)
        self.assertEqual(next(p["status"] for p in disabled.manifest()["plugins"] if p["id"] == "extra"), "skipped")
        disabled.register_api_route("GET", "/api/disabled", lambda request: {}, plugin_name=" ExTrA ")
        self.assertEqual(self.request(disabled, "/api/disabled")[0], 404)
        ui.unregister_plugin("builtin")
        self.assertEqual(self.request(ui, "/api/ui/manifest")[0], 200)
        ui.close()
        with self.assertRaises(RuntimeError):
            ui.start()
        self.assertEqual(self.engine.status()["state_slots"], [])
        with self.assertRaises(RuntimeError):
            ui.register_theme("closed", title="Closed", css_url="/closed.css")

    def test_external_static_disabled_and_failed_isolation(self):
        panel = self.plugin("panel", id="external", title="External", kind="panel", entry="entry.js")
        theme = self.plugin("theme", id="external-theme", title="Theme", kind="theme", entry="entry.css", presets=["custom"])
        bad = self.plugin("bad", id="bad", title="Bad", kind="panel", entry="../entry.js")
        malformed = self.plugin("malformed", id="malformed")
        (malformed / "jizai-ui-plugin.json").write_text("[]", encoding="utf-8")
        ui = self.start(plugin_dirs=[panel, theme, bad, malformed])
        manifest = json.loads(self.request(ui, "/api/ui/manifest")[2])
        records = {p["id"]: p["status"] for p in manifest["plugins"]}
        self.assertEqual((records["external"], records["external-theme"], records["bad"], records["malformed"]),
                         ("active", "active", "failed", "failed"))
        self.assertEqual(self.request(ui, "/ext/external/entry.js")[0], 200)
        for path in ("/ext/external/hidden.py", "/ext/external/%2e%2e/entry.js", "/ext/external/missing.js"):
            self.assertEqual(self.request(ui, path)[0], 403)
        outside = self.root / "outside.js"
        outside.write_text("secret", encoding="utf-8")
        try:
            (panel / "escape.js").symlink_to(outside)
        except OSError:
            pass  # Windows may not grant symlink creation; traversal checks still run.
        else:
            self.assertEqual(self.request(ui, "/ext/external/escape.js")[0], 403)
        ui.unregister_plugin("external")
        self.assertEqual(self.request(ui, "/ext/external/entry.js")[0], 403)
        with patch.dict(os.environ, {"JIZAIHOU_DISABLED_PLUGINS": "ExTeRnAl; mystes-pack"}):
            ui2 = self.start(plugin_dirs=[panel])
        manifest = json.loads(self.request(ui2, "/api/ui/manifest")[2])
        self.assertEqual(next(p["status"] for p in manifest["plugins"] if p["id"] == "external"), "skipped")
        self.assertEqual(manifest["default_theme"], "bare-default")
        with patch.dict(os.environ, {"JIZAIHOU_DISABLE_PLUGINS": "1"}):
            with patch.object(self.engine.kernel.hooks, "emit") as emit:
                ui3 = self.start(plugin_dirs=[panel])
                emit.assert_not_called()
        manifest = json.loads(self.request(ui3, "/api/ui/manifest")[2])
        self.assertTrue(manifest["plugins_disabled"])
        self.assertIn("overview", [p["id"] for p in manifest["plugins"] if p["status"] == "active"])
        self.assertEqual(self.request(ui3, "/ext/external/entry.js")[0], 403)

    def test_hook_failure_rolls_back_its_slots_and_keeps_other_plugins(self):
        def broken(*, workbench):
            workbench.register_ui_plugin("partial", title="Partial", module_url="/partial.js", plugin_name="broken")
            raise RuntimeError("failed initialization")
        self.engine.kernel.hooks.register("workbench.init", broken, plugin_name="broken")
        with self.assertLogs("jizaihou.core.kernel", level="WARNING"):
            ui = self.start()
        records = {p["id"]: p["status"] for p in ui.manifest()["plugins"]}
        self.assertNotIn("partial", records)
        self.assertEqual((records["broken"], records["overview"]), ("failed", "active"))
        self.engine.kernel.hooks.unregister_plugin("broken")
        other = self.start()
        ui.close()
        self.assertEqual(self.request(other, "/api/status")[0], 200)

    def test_sse_bounded_broadcast_filter_and_stop(self):
        ui = self.start()
        conn = http.client.HTTPConnection(ui.host, ui.port, timeout=2)
        self.addCleanup(conn.close)
        conn.request("GET", "/api/events?topic=system", headers={"Authorization": "Bearer test-secret"})
        response = conn.getresponse()
        self.addCleanup(response.close)
        self.assertEqual(response.getheader("Content-Type"), "text/event-stream")
        self.assertEqual(response.readline(), b"event: hello\n")
        self.assertIn(b"status", response.readline())
        self.assertEqual(response.readline(), b"\n")
        ui.publish_event("other", {"hidden": True})
        ui.publish_event("system", {"ping": 1})
        self.assertEqual(response.readline(), b"event: system\n")
        self.assertEqual(json.loads(response.readline()[6:]), {"ping": 1})
        with self.assertRaises(ValueError):
            ui.publish_event("system\nevent: forged", {})
        started = time.monotonic()
        ui.stop()
        self.assertLess(time.monotonic() - started, 1.5)
        self.assertEqual(response.read(), b"\n")
        self.assertFalse(ui._subscribers)
        bounded = queue.Queue(maxsize=2)
        running = self.start()
        running._subscribers.add((bounded, "system"))
        try:
            for i in range(100):
                running.publish_event("system", {"sequence": i})
            self.assertEqual(bounded.qsize(), 2)
            self.assertIn(b'"sequence": 98', bounded.get_nowait())
        finally:
            running._subscribers.remove((bounded, "system"))
        ui.publish_event("system", {"after_stop": True})
        self.assertFalse(ui._subscribers)

    def test_pulse_standalone_and_loopback_only(self):
        ui = self.start(suite_home=self.root)
        self.assertEqual(json.loads(self.request(ui, "/api/mystes/pulse")[2]),
                         {"connected": False, "mode": "standalone"})
        endpoint = self.root / "shinobu" / "runtime" / "endpoint.json"
        endpoint.parent.mkdir(parents=True)
        for data in ({"host": "example.invalid", "port": 80}, {"url": "http://example.invalid/api/pulse"},
                     {"host": "127.0.0.1", "port": True}, []):
            endpoint.write_text(json.dumps(data), encoding="utf-8")
            with patch("socket.getaddrinfo", side_effect=AssertionError("no external DNS")):
                self.assertFalse(ui._pulse()["connected"])

    def test_pulse_limits_status_redaction_and_read_deadline(self):
        class Pulse(BaseHTTPRequestHandler):
            mode = "ok"
            def log_message(self, *args):
                return
            def do_GET(self):
                body = b'{"ok":true,"token":"hidden"}'
                self.send_response(401 if self.mode == "unauthorized" else 200)
                if self.mode != "slow":
                    self.send_header("Content-Length", str(1024 * 1024 + 1 if self.mode == "large" else len(body)))
                self.end_headers()
                try:
                    if self.mode == "slow":
                        for byte in body:
                            self.wfile.write(bytes([byte]))
                            self.wfile.flush()
                            time.sleep(0.05)
                    else:
                        self.wfile.write(b" " * (1024 * 1024 + 1) if self.mode == "large" else body)
                except OSError:
                    return  # The workbench deliberately aborts expired reads.
        server = ThreadingHTTPServer(("127.0.0.1", 0), Pulse)
        server.daemon_threads = True
        worker = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
        worker.start()
        self.addCleanup(worker.join)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        endpoint = self.root / "shinobu/runtime/endpoint.json"
        endpoint.parent.mkdir(parents=True)
        endpoint.write_text(json.dumps({"host": "localhost", "port": server.server_port}), encoding="utf-8")
        ui = self.start(suite_home=self.root)
        self.assertEqual(ui._pulse(), {"connected": True, "pulse": {"ok": True}})
        for mode in ("unauthorized", "large", "slow"):
            Pulse.mode = mode
            started = time.monotonic()
            self.assertFalse(ui._pulse()["connected"])
            self.assertLess(time.monotonic() - started, 0.9)

    def test_cli_parser_and_no_browser_lifecycle(self):
        args = build_parser().parse_args(["ui", "--port", "0", "--no-browser", "--theme", "bare-default",
                                          "--preset", "moss-tactical", "--ui-plugin-dir", "ext_dir"])
        self.assertEqual((args.port, args.no_browser, args.theme, args.ui_plugin_dir), (0, True, "bare-default", ["ext_dir"]))
        with patch("jizaihou.bridges.web_ui.JizaiWebWorkbench") as cls, patch("builtins.print") as output:
            cls.return_value.__enter__.return_value = cls.return_value
            cls.return_value.url = "http://127.0.0.1:1/"
            cls.return_value.token = "cli-secret"
            cls.return_value.wait.side_effect = KeyboardInterrupt
            self.assertEqual(main(["ui", "--no-browser", "--token", "cli-secret"], engine=self.engine), 0)
            self.assertIn("#token=cli-secret&theme=mystes-pack&preset=moss-tactical", output.call_args.args[0])


if __name__ == "__main__":
    unittest.main()
