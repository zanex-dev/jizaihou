"""Evidence export is an in-memory, redacted, checksummed attachment."""
from contextlib import closing
import getpass
import hashlib
import http.client
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from jizaihou.bridges.web_ui import JizaiWebWorkbench
from jizaihou.engine import JizaiEngine


class EvidenceTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True); self.addCleanup(temp.cleanup)
        env = patch.dict(os.environ, {"JIZAIHOU_DISABLE_PLUGINS": "0"}); env.start(); self.addCleanup(env.stop)
        self.engine = JizaiEngine(home=temp.name, drivers=[], load_plugins=False); self.addCleanup(self.engine.close)
        self.windows = patch.object(self.engine, "list_windows", return_value=[]); self.windows.start(); self.addCleanup(self.windows.stop)
        self.ui = JizaiWebWorkbench(self.engine, token="admin-secret", read_only_token="reader-secret").start(); self.addCleanup(self.ui.stop)

    def export(self, body):
        with closing(http.client.HTTPConnection(self.ui.host, self.ui.port, timeout=3)) as conn:
            conn.request("POST", "/api/evidence/export", json.dumps(body),
                         {"Authorization": "Bearer reader-secret", "Content-Type": "application/json"})
            with conn.getresponse() as response:
                return response.status, dict(response.getheaders()), json.loads(response.read())

    def test_sections_hashes_attachment_and_zero_export_files(self):
        root = Path(self.engine.kernel.home)
        before = {p.relative_to(root) for p in root.rglob("*")}
        code, headers, package = self.export({"sections": ["status", "signal", "trainer", "observe", "audit", "wal"]})
        self.assertEqual(code, 200)
        self.assertIn("attachment; filename=jizai-evidence-", headers["Content-Disposition"])
        self.assertTrue(package["host_redacted"]); self.assertEqual(package["schema_version"], 1)
        self.assertEqual(set(package["sections"]), {"status", "signal", "trainer", "observe", "audit", "wal"})
        for key, value in package["sections"].items():
            digest = hashlib.sha256(json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()).hexdigest()
            self.assertEqual(package["manifest"][key], digest)
        self.assertEqual({p.relative_to(root) for p in root.rglob("*")}, before)

    def test_missing_optional_sections_and_sensitive_values(self):
        synthetic = "/".join(("C:", "projects", getpass.getuser(), "secret.log"))
        with patch.object(self.engine, "list_native_wal", None), patch.object(self.engine, "list_windows",
                return_value=[{"path": synthetic, "title": "Bearer admin-secret", "user": getpass.getuser()}]):
            code, _, package = self.export({"sections": ["wal", "observe"], "note": "token=reader-secret", "window_ms": 1000})
        self.assertEqual(code, 200); self.assertNotIn("wal", package["sections"])
        text = json.dumps(package)
        for secret in (synthetic, "admin-secret", "reader-secret", getpass.getuser()): self.assertNotIn(secret, text)

    def test_mapping_keys_and_attached_ui_credentials_are_redacted(self):
        from jizaihou.bridges.engine_daemon import DaemonEngineClient, JizaiEngineDaemon
        private_path = "C:/projects/research/session.bin"
        with patch.object(self.engine, "list_windows", return_value=[{private_path: "value"}]):
            with JizaiEngineDaemon(self.engine) as daemon:
                with DaemonEngineClient(daemon.url, token=daemon.token) as client:
                    with JizaiWebWorkbench(client, token="local-ui-bare-token", read_only_token="reader-secret") as ui:
                        previous = self.ui
                        try:
                            self.ui = ui
                            code, headers, package = self.export({"sections": ["observe"], "note": "echo local-ui-bare-token " + daemon.token})
                        finally:
                            self.ui = previous
        self.assertEqual(code, 200)
        self.assertNotIn(private_path, json.dumps(package))
        self.assertNotIn("local-ui-bare-token", json.dumps(package))
        self.assertNotIn(daemon.token, json.dumps(package))
        self.assertIn("Content-Disposition", headers)
        value = package["sections"]["observe"]
        self.assertEqual(package["manifest"]["observe"], hashlib.sha256(json.dumps(
            value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()).hexdigest())

    def test_validation_and_download_frontend(self):
        for body in ({"sections": []}, {"sections": ["status", "status"]}, {"sections": ["unknown"]},
                     {"sections": ["status"], "window_ms": True}, {"sections": ["status"], "note": "x" * 501},
                     {"sections": ["status"], "unknown": 1}):
            self.assertEqual(self.export(body)[0], 400)
        source = (Path(__file__).parents[1] / "jizaihou/bridges/ui_assets/plugins/evidence.js").read_text(encoding="utf-8")
        for word in ("registerTopbarWidget", "Blob", "createObjectURL", "revokeObjectURL", "download"):
            self.assertIn(word, source)
        self.assertNotRegex(source, r"innerHTML|\bstyle\s*=|\beval\s*\(|data:")
