"""Analyzer HTTP contracts; static fixtures, no application execution."""
from contextlib import closing
import http.client
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from jizaihou.bridges.web_ui import JizaiWebWorkbench
from jizaihou.bridges.web_ui_analyzer import register_analyzer_plugin
from jizaihou.engine import JizaiEngine


class AnalyzerTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.repo = self.root / "repo"; self.repo.mkdir()
        (self.repo / "game.py").write_text("raise RuntimeError('source must never execute')\nhealth = 100\ndef heal(amount):\n    return amount + health\n", encoding="utf-8")
        self.engine = JizaiEngine(home=self.root / "home", load_plugins=False, drivers=[])
        self.addCleanup(self.engine.close)
        with patch("jizaihou.bridges.web_ui._BUILTIN_UI_PLUGINS", ()):
            self.ui = JizaiWebWorkbench(self.engine, token="admin", read_only_token="reader")
        with patch.object(self.ui, "plugins_disabled", False): register_analyzer_plugin(self.ui)
        self.ui.start(); self.addCleanup(self.ui.stop)

    def call(self, action, body=None, *, reader=False):
        with closing(http.client.HTTPConnection(self.ui.host, self.ui.port, timeout=3)) as conn:
            conn.request("POST" if body is not None else "GET", "/api/analyzer/" + action,
                         json.dumps(body) if body is not None else None,
                         {"Authorization": "Bearer " + ("reader" if reader else "admin"), "Content-Type": "application/json"})
            with conn.getresponse() as response: return response.status, json.loads(response.read())

    def test_reader_matrix_and_static_scan_save(self):
        body = dict(repo_root=str(self.repo), app_name="fixture")
        code, result = self.call("scan", body, reader=True)
        self.assertEqual(code, 200); self.assertIn("entries", result)
        self.assertIsNone(self.engine.kernel.storage.get_trainer_table("fixture"))
        self.assertEqual(self.call("scan", {**body, "save_to_ct": True}, reader=True), (403, {"error": "readonly_token"}))
        self.assertEqual(self.call("scan", {**body, "save_to_ct": True})[0], 200)
        self.assertIsNotNone(self.engine.kernel.storage.get_trainer_table("fixture"))
        self.assertEqual(self.call("dig", dict(repo_root=str(self.repo), goal="heal health"), reader=True)[0], 200)
        self.assertEqual(len(self.call("adapters", reader=True)[1]["adapters"]), 4)
        self.assertEqual(self.call("adapters/emit", {}, reader=True)[0], 403)

    def test_parameter_types_paths_and_sensitive_roots(self):
        base = dict(repo_root=str(self.repo))
        for fields in ({"max_files": 151}, {"max_files": True}, {"save_to_ct": "false"},
                       {"force_rescan": 1}, {"repo_root": str(self.root / "missing")},
                       {"repo_root": "../repo"}, {"repo_root": str(Path.home())},
                       {"repo_root": str(Path(self.root.anchor))}, {"repo_root": "x\x00"}):
            self.assertEqual(self.call("scan", {**base, **fields})[0], 400, fields)
        for fields in ({"top_k": 11}, {"top_k": False}, {"goal": "x" * 501}):
            self.assertEqual(self.call("dig", {**base, "goal": "heal", **fields})[0], 400)
        with patch.object(self.engine, "scan_trainer_table") as scan:
            link = self.repo / "escape"
            with patch.object(Path, "is_symlink", lambda p: p == link):
                link.mkdir()
                self.assertEqual(self.call("scan", base)[0], 400)
                scan.assert_not_called()

    def test_emit_locked_path_no_overwrite_and_preview(self):
        for fields in ({"kind": "bad"}, {"port": True}, {"port": 65536}, {"app_name": "../escape"}, {"output_dir": ".."}):
            self.assertEqual(self.call("adapters/emit", dict(kind="python_embed", app_name="demo") | fields)[0], 400)
        for kind in ("node_preload", "blender_addon", "godot_autoload", "python_embed"):
            code, result = self.call("adapters/emit", dict(kind=kind, app_name="demo", port=0))
            self.assertEqual(code, 200, result)
            target = self.root / "home/exports/adapters" / result["filename"]
            self.assertTrue(target.is_file()); original = target.read_bytes()
            self.assertLessEqual(len(result["preview"].splitlines()), 120)
            self.assertNotIn(str(self.root), json.dumps(result))
            self.assertEqual(self.call("adapters/emit", dict(kind=kind, app_name="demo"))[0], 409)
            self.assertEqual(target.read_bytes(), original)
        self.assertEqual(len(self.call("adapters")[1]["files"]), 4)

    def test_bounded_dig_and_redaction(self):
        from jizaihou.analyzer.trainer_table import DeepSlice
        slices = (DeepSlice("heal", str(self.repo / "game.py"), 1, 2, 3.0, "goal", "secret='privatevalue'\n" + "中" * 5000),)
        with patch.object(self.engine, "dig_deeper", return_value=slices):
            code, result = self.call("dig", dict(repo_root=str(self.repo), goal="heal"))
        self.assertEqual(code, 200)
        item = result["slices"][0]
        self.assertEqual(item["source_file"], "game.py")
        self.assertLessEqual(len(item["snippet"].encode()), 4096)
        self.assertNotIn("privatevalue", json.dumps(result))

    def test_export_symlink_and_stopped_handler(self):
        exports = self.root / "home/exports"
        with patch.object(Path, "is_symlink", lambda p: p == exports):
            self.assertEqual(self.call("adapters/emit", dict(kind="python_embed", app_name="demo"))[0], 400)
        handler = self.ui._routes[("GET", "/api/analyzer/adapters")][1]
        self.ui.stop()
        from jizaihou.bridges.web_ui import HttpJsonError
        with self.assertRaises(HttpJsonError) as error:
            handler(type("Request", (), {"path": "/api/analyzer/adapters", "command": "GET"})())
        self.assertEqual(error.exception.status, 503)

    def test_frontend_contract(self):
        root = Path(__file__).parents[1] / "jizaihou/bridges/ui_assets/plugins"
        js = (root / "analyzer.js").read_text(encoding="utf-8")
        css = (root / "analyzer.css").read_text(encoding="utf-8")
        self.assertNotRegex(js + css, r"innerHTML|\beval\s*\(|\bstyle\s*=|#[0-9a-fA-F]{3,8}\b|(?:rgb|hsl)a?\s*\(|data:|blob:")
        for word in ("read_only", "save_to_ct", "analyzer/scan", "analyzer/dig", "adapters/emit", "AbortController"):
            self.assertIn(word, js)
        self.assertIn("var(--", css)
