"""Offline workbench contracts; no host input or external services."""

import http.client
import io
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import queue
import re
import tempfile
import threading
import time
import unittest
from unittest.mock import Mock, patch
from types import SimpleNamespace
from email.message import Message

from jizaihou.bridges import JizaiWebWorkbench
from jizaihou.cli import build_parser, main
from jizaihou.engine import JizaiEngine


class TargetLifecycleTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True); self.addCleanup(temp.cleanup)
        self.engine = JizaiEngine(home=temp.name, load_plugins=False, drivers=[]); self.addCleanup(self.engine.close)
        with patch("jizaihou.bridges.web_ui._BUILTIN_UI_PLUGINS", ()):
            self.ui = JizaiWebWorkbench(self.engine, token="admin", read_only_token="reader")
        self.addCleanup(self.ui.stop)

    def call(self, action, body=None, reader=False):
        from jizaihou.bridges.web_ui import _Handler
        request = _Handler.__new__(_Handler)
        request.command = "POST" if body is not None else "GET"
        request.path = "/api/targets" + ("/" + action if action else "")
        request.headers = Message(); request.headers["Host"] = "localhost"
        request.headers["Authorization"] = "Bearer " + ("reader" if reader else "admin")
        raw = json.dumps(body).encode() if body is not None else b""
        request.headers["Content-Length"] = str(len(raw))
        request.rfile = io.BytesIO(raw); request.connection = Mock(); request.server = SimpleNamespace(workbench=self.ui)
        request._send = Mock(); request._dispatch()
        return request._send.call_args.args[:2]

    def test_target_admin_gate_registration_close_and_audit(self):
        for action in ("register", "close"):
            self.assertEqual(self.call(action, {}, reader=True), (403, {"error": "readonly_token"}))
        self.assertEqual(self.call("", reader=True)[0], 200)
        body = dict(target_id="fixture", kind="python", app_name="Demo", pid=123, endpoint="[::1]:9000", metadata={"auth_token": "private"})
        code, result = self.call("register", body)
        self.assertEqual(code, 200); self.assertEqual(result["target"]["target_id"], "fixture")
        self.assertNotIn("private", json.dumps(result))
        self.assertEqual(self.call("close", dict(target_id="fixture"))[0], 400)
        self.assertEqual(self.call("close", dict(target_id="missing", confirm=True))[0], 404)
        self.assertEqual(self.call("close", dict(target_id="fixture", confirm="fixture")), (200, dict(target_id="fixture", ok=True)))
        self.assertIsNone(self.engine.get_target("fixture")); self.assertEqual(self.call("", reader=True)[1]["targets"], [])
        events = self.engine.kernel.storage.list_audit_events()
        self.assertEqual(len(events), 2); self.assertNotIn("private", json.dumps(events))

    def test_target_types_urls_and_unknown_fields_rejected_before_registration(self):
        with patch.object(self.engine, "register_target") as register:
            for body in ({"pid": True}, {"pid": 0}, {"hwnd": -1}, {"kind": []}, {"metadata": []}, {"extra": 1},
                         {"target_id": " "}, {"endpoint": "tcp://localhost:9/path"}, {"endpoint": "localhost:bad"},
                         {"endpoint": "127.0.0.1.evil.invalid:9"}, {"endpoint": "tcp://user@localhost:9"},
                         {"endpoint": "127.0.0.1:9?"}, {"endpoint": "127.0.0.1:9#"},
                         {"ws_url": "ws://evil.invalid:9/"}, {"ws_url": "ws://localhost:9/?auth_token=secret"},
                         {"ws_url": "ws://localhost:9/\n"}):
                self.assertEqual(self.call("register", body)[0], 400, body)
            register.assert_not_called()

    def test_disabled_plugins_attached_daemon_forwards_core_target_routes(self):
        remote = SimpleNamespace(engine_mode="attached_daemon", open_web_client=Mock(), close_web_client=Mock(),
                                 web_request=Mock(return_value={"target": {"target_id": "remote"}}))
        with patch.dict(os.environ, {"JIZAIHOU_DISABLE_PLUGINS": "1"}):
            self.ui = JizaiWebWorkbench(remote, token="admin", read_only_token="reader")
        self.addCleanup(self.ui.stop)
        self.assertEqual(self.call("register", dict(target_id="remote"), reader=True)[0], 403)
        remote.web_request.assert_not_called()
        self.assertEqual(self.call("register", dict(target_id="remote")), (200, {"target": {"target_id": "remote"}}))
        remote.open_web_client.assert_called_once(); remote.web_request.assert_called_once()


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

    def test_public_favicon_preserves_api_auth_and_security_headers(self):
        from jizaihou.bridges.web_ui import _CSP
        ui = self.start()
        for method in ("GET", "HEAD"):
            code, headers, body = self.request(ui, "/favicon.ico", method, auth=False)
            self.assertEqual((code, body), (204, b""))
            self.assertEqual(headers["Content-Security-Policy"], _CSP)
            self.assertEqual(headers["X-Content-Type-Options"], "nosniff")
            self.assertEqual(headers["Cache-Control"], "no-store")
        for path in ("/api/status", "/api/events", "/api/favicon.ico"):
            self.assertEqual(self.request(ui, path, auth=False)[0], 401)
        self.assertEqual(self.request(ui, "/api/status", headers={"Origin": "null"})[0], 403)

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

    def test_strict_csp_and_static_assets(self):
        ui = self.start()
        policy = "default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; object-src 'none'; frame-ancestors 'none'"
        for path in ("/", "/shell.js", "/shell.css", "/health", "/api/ui/manifest", "/missing", "/api/missing"):
            self.assertEqual(self.request(ui, path)[1].get("Content-Security-Policy"), policy, path)
        assets = Path(__file__).resolve().parents[1] / "jizaihou/bridges/ui_assets"
        for path in [assets / "index.html", assets / "shell.js", assets / "shell.css",
                     *assets.glob("themes/*.css"), *assets.glob("plugins/*.js")]:
            text = path.read_text(encoding="utf-8")
            self.assertNotRegex(text, r"(?i)<style\b|\bstyle\s*=|data:[\w/+.-]*[,;]|https?://|(?<!:)//[a-z]+\.")
            if path.suffix == ".html":
                for script in re.findall(r"<script\b([^>]*)>(.*?)</script>", text, re.S | re.I):
                    self.assertIn('src="/', script[0])
                    self.assertFalse(script[1].strip())

    def test_trainer_disable_is_lazy_and_has_no_routes(self):
        for env in ({"JIZAIHOU_DISABLE_PLUGINS": "1"}, {"JIZAIHOU_DISABLED_PLUGINS": " TrAiNeR "}):
            with patch.dict(os.environ, env), patch("importlib.import_module", wraps=__import__("importlib").import_module) as load:
                ui = self.start()
            self.assertEqual(self.request(ui, "/api/trainer/slots")[0], 404)
            self.assertFalse(any(c.args[0] == "jizaihou.bridges.web_ui_trainer" for c in load.call_args_list))
            records = [p for p in ui.manifest()["plugins"] if p["id"] == "trainer"]
            self.assertEqual(records[0]["status"] if records else None,
                             None if "JIZAIHOU_DISABLE_PLUGINS" in env else "skipped")

    def test_assembled_panels_and_external_example(self):
        example = Path(__file__).resolve().parents[1] / "examples/web_ui_plugin_hello"
        ui = self.start(plugin_dirs=[example])
        records = {p["id"]: p for p in ui.manifest()["plugins"]}
        for name in ("signal", "trainer", "observe", "audit", "hello"):
            self.assertEqual(records[name]["status"], "active", name)
        self.assertEqual(records["observe"]["order"], 25)
        self.assertEqual(len(records["observe"]["icon"]), 1)
        self.assertEqual(self.request(ui, "/ext/hello/hello.js")[0], 200)
        with patch.dict(os.environ, {"JIZAIHOU_DISABLE_PLUGINS": "1"}), patch(
                "importlib.import_module", wraps=__import__("importlib").import_module) as load:
            bare = self.start()
        for name, path in (("observe", "/api/observe/windows"), ("audit", "/api/audit/verify")):
            self.assertEqual(self.request(bare, path)[0], 404)
            self.assertFalse(any(c.args[0] == "jizaihou.bridges.web_ui_" + name for c in load.call_args_list))

    def test_wave4_assembly_manifest_routes_and_reader_gate(self):
        from jizaihou.bridges.web_ui import _BUILTIN_UI_PLUGINS
        ui = self.start(read_only_token="reader-secret")
        manifest = json.loads(self.request(ui, "/api/ui/manifest")[2])
        self.assertEqual(len(_BUILTIN_UI_PLUGINS), 18)
        self.assertTrue(all(p["status"] == "active" for p in manifest["plugins"]))
        panels = {p["id"] for p in manifest["plugins"] if p.get("kind") == "panel"} - {"daemon", "evidence"}
        self.assertEqual(panels, {"overview", "signal", "observe", "trainer", "scan_lab",
                                 "trainer_trace", "audit", "approval", "ct_table", "launcher",
                                 "vision", "analyzer", "signal_lab", "runs", "automation"})
        for plugin in manifest["plugins"]:
            if plugin.get("module_url"):
                self.assertEqual(self.request(ui, plugin["module_url"])[0], 200, plugin["id"])
        reader = {"Authorization": "Bearer reader-secret"}
        for path in ("/api/ct/tables", "/api/launcher/python/processes", "/api/vision/anchors",
                     "/api/analyzer/adapters", "/api/signal-lab/jobs", "/api/runs/list",
                     "/api/automation/skills/status"):
            self.assertEqual(self.request(ui, path, headers=reader)[0], 200, path)
        for path in ("/api/ct/apply-entry", "/api/launcher/python/start", "/api/vision/anchors/register",
                     "/api/analyzer/adapters/emit", "/api/signal-lab/record", "/api/runs/start-demo",
                     "/api/automation/arm"):
            self.assertEqual(self.request(ui, path, "POST", headers=reader)[0], 403, path)
            self.assertEqual(self.request(ui, path, "POST", auth=False)[0], 401, path)
        ui.stop()
        self.assertFalse(ui._stop_hooks)
        self.assertFalse(ui._subscribers)

    def test_wave4_bare_and_selective_disable_are_lazy(self):
        from jizaihou.bridges.web_ui import _BUILTIN_UI_PLUGINS
        wave4 = {"ct_table", "launcher", "vision", "analyzer", "signal_lab", "runs", "automation"}
        for env in ({"JIZAIHOU_DISABLE_PLUGINS": "1"},
                    {"JIZAIHOU_DISABLED_PLUGINS": "; ".join(name.upper() for name in wave4)}):
            with patch.dict(os.environ, env), patch("importlib.import_module", wraps=__import__("importlib").import_module) as load:
                ui = self.start()
            records = ui.manifest()["plugins"]
            modules = {module for name, module, _ in _BUILTIN_UI_PLUGINS if name in wave4}
            self.assertFalse(modules.intersection(call.args[0] for call in load.call_args_list))
            if "JIZAIHOU_DISABLE_PLUGINS" in env:
                self.assertEqual({p["id"] for p in records}, {"overview", "bare-default", "mystes-pack"})
            else:
                self.assertEqual({p["id"] for p in records if p["status"] == "skipped"}, wave4)
            for path in ("/api/ct/tables", "/api/launcher/python/processes", "/api/vision/anchors",
                         "/api/analyzer/adapters", "/api/signal-lab/jobs", "/api/runs/list",
                         "/api/automation/skills/status"):
                self.assertEqual(self.request(ui, path)[0], 404, path)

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

    def test_stop_hooks_reverse_isolation_unload_and_terminal(self):
        ui = self.start()
        calls = []
        ui.register_stop_hook(lambda: calls.append("first"))
        def broken():
            self.assertTrue(ui._stopped.is_set())
            calls.append("broken")
            raise RuntimeError("stop failure")
        ui.register_stop_hook(broken)
        ui.register_stop_hook(lambda: calls.append("removed"), plugin_name=" Extra ")
        ui.unregister_plugin("EXTRA")
        self.engine.kernel.hooks.register("workbench.stop", lambda **kw: calls.append("emit"))
        with self.assertLogs("jizaihou.bridges.web_ui", level="ERROR"):
            ui.stop()
        ui.stop()
        self.assertEqual(calls, ["broken", "first", "emit"])
        with self.assertRaises(RuntimeError):
            ui.register_stop_hook(lambda: None)
        for callback, owner in ((None, "x"), (lambda: None, ""), (lambda: None, None)):
            with self.assertRaises(ValueError):
                ui.register_stop_hook(callback, plugin_name=owner)
        with patch.dict(os.environ, {"JIZAIHOU_DISABLE_PLUGINS": "1"}):
            bare = self.start()
        with patch.object(self.engine.kernel.hooks, "emit") as emit:
            bare.stop()
            emit.assert_not_called()

    def test_subscriber_probe_exact_and_all_topics(self):
        ui = self.start()
        self.assertFalse(ui.has_subscribers())
        entry = (queue.Queue(), "signal")
        with ui._condition:
            ui._subscribers.add(entry)
        self.assertTrue(ui.has_subscribers("signal"))
        self.assertTrue(ui.has_subscribers(""))
        self.assertFalse(ui.has_subscribers("Signal"))
        with ui._condition:
            ui._subscribers.remove(entry)
            ui._subscribers.add((entry[0], ""))
        self.assertTrue(ui.has_subscribers("other"))
        with ui._condition:
            ui._subscribers.clear()

    def test_bounded_json_reader_and_http_error_mapping(self):
        from jizaihou.bridges.web_ui import HttpJsonError, read_json_body, send_json
        from email.message import Message
        for length, body, expected in ((None, b"", {}), ("0", b"", {}), ("7", b'{"a":1}', {"a": 1})):
            headers = Message()
            if length is not None:
                headers["Content-Length"] = length
            self.assertEqual(read_json_body(SimpleNamespace(headers=headers, rfile=io.BytesIO(body))), expected)
        for length, body, code in (("3", b"bad", 400), ("2", b"[]", 400), ("2", b"\xff\xff", 400),
                                   ("-1", b"", 400), ("+1", b"", 400), ("1.0", b"", 400),
                                   ("9", b"", 413), ("7", b"{}", 400)):
            headers = Message()
            headers["Content-Length"] = length
            with self.subTest(length=length, body=body), self.assertRaises(HttpJsonError) as raised:
                read_json_body(SimpleNamespace(headers=headers, rfile=io.BytesIO(body)), max_bytes=8)
            self.assertEqual(raised.exception.status, code)
        for values in (("Content-Length", "2", "2"), ("Transfer-Encoding", "chunked", None)):
            headers = Message()
            headers[values[0]] = values[1]
            if values[2] is not None:
                headers[values[0]] = values[2]
            with self.assertRaises(HttpJsonError):
                read_json_body(SimpleNamespace(headers=headers, rfile=io.BytesIO(b"{}")))
        ui = self.start()
        ui.register_api_route("POST", "/api/json", lambda h: send_json(h, 201, read_json_body(h)))
        conn = http.client.HTTPConnection(ui.host, ui.port, timeout=2)
        self.addCleanup(conn.close)
        conn.request("POST", "/api/json", body=b"[]", headers={"Authorization": "Bearer test-secret"})
        with conn.getresponse() as response:
            self.assertEqual((response.status, json.loads(response.read())), (400, {"error": "invalid_json"}))
        conn.request("POST", "/api/json", body=b"{}", headers={"Authorization": "Bearer test-secret"})
        with conn.getresponse() as response:
            self.assertEqual(response.status, 201)
            self.assertEqual(response.getheader("Cache-Control"), "no-store")
            self.assertEqual(response.getheader("Content-Type"), "application/json; charset=utf-8")
            self.assertEqual(response.read(), b"{}")
        conn.request("POST", "/api/json", body=b"x" * 65537, headers={"Authorization": "Bearer test-secret"})
        with conn.getresponse() as response:
            self.assertEqual((response.status, json.loads(response.read())), (413, {"error": "payload_too_large"}))

    def test_builtin_disable_lazy_import_rollback_and_external_id_collision(self):
        root = self.plugin("collision", id="overview", title="Duplicate", kind="panel", entry="entry.js")
        for env in ({}, {"JIZAIHOU_DISABLE_PLUGINS": "1"}, {"JIZAIHOU_DISABLED_PLUGINS": " SiGnAl "}):
            with patch.dict(os.environ, env):
                with patch("importlib.import_module", wraps=__import__("importlib").import_module) as load:
                    ui = self.start(plugin_dirs=[root])
            records = ui.manifest()["plugins"]
            self.assertEqual(len(records), len({p["id"] for p in records}))
            if env:
                self.assertEqual(self.request(ui, "/api/signal/sessions")[0], 404)
                self.assertFalse(any(c.args[0] == "jizaihou.bridges.web_ui_signal" for c in load.call_args_list))
                if "JIZAIHOU_DISABLED_PLUGINS" in env:
                    self.assertEqual(next(p["status"] for p in records if p["id"] == "signal"), "skipped")
        def fail(workbench):
            workbench.register_api_route("GET", "/api/partial", lambda h: {}, plugin_name="signal")
            workbench.register_stop_hook(lambda: self.fail("orphan hook"), plugin_name="signal")
            raise RuntimeError("failed signal registration")
        with patch("importlib.import_module", return_value=SimpleNamespace(register_signal_plugin=fail)):
            failed = self.start()
        self.assertEqual(self.request(failed, "/api/partial")[0], 404)
        self.assertEqual(next(p["status"] for p in failed.manifest()["plugins"] if p["id"] == "signal"), "failed")
        failed.stop()
        distinct = self.plugin("overview", id="distinct", title="Distinct", kind="panel", entry="entry.js")
        self.assertIn("distinct", [p["id"] for p in self.start(plugin_dirs=[distinct]).manifest()["plugins"]])


if __name__ == "__main__":
    unittest.main()
