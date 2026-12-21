"""First-run checks for the CLI and packaged workbench."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import tomllib
import unittest


ROOT = Path(__file__).resolve().parents[1]


class FirstRunTests(unittest.TestCase):
    def test_demo_uses_isolated_state_and_no_external_endpoint(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "user-home"
            command = [sys.executable, "-B", "-m", "jizaihou.cli", "--home", str(home),
                       "trainer", "demo"]
            result = subprocess.run(command, cwd=ROOT, capture_output=True, encoding="utf-8", timeout=15)
            self.assertEqual(result.returncode, 0, result.stderr)
            out = json.loads(result.stdout)
            self.assertEqual((out["protocol"], out["access_mode"]), ("JRP/1.1", "inspect_only"))
            self.assertEqual(out["changed_count"], 1)
            time_field, stock = out["changes"]
            self.assertEqual((time_field["status"], time_field["after"]), ("unchanged", 740))
            self.assertEqual((stock["path"], stock["before"], stock["after"], stock["delta"]),
                             ("stock.bait", 10, 13, 3))
            bad = subprocess.run([*command, "--endpoint", "invalid"], cwd=ROOT, capture_output=True, timeout=15)
            self.assertEqual(bad.returncode, 2)
            self.assertFalse(home.exists())

    def test_workbench_assets_are_declared_and_backups_excluded(self):
        config = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["tool"]["setuptools"]
        base = ROOT / "jizaihou" / "bridges"
        patterns = config["package-data"]["jizaihou.bridges"]
        included = {path for pattern in patterns for path in base.glob(pattern) if path.is_file()}
        expected = {path for path in (base / "ui_assets").rglob("*")
                    if path.is_file() and "_versions" not in path.parts
                    and path.suffix in {".css", ".html", ".js", ".json"}}
        self.assertIn(base / "ui_assets" / "index.html", included)
        self.assertEqual(included, expected)
        self.assertFalse(config["packages"]["find"]["namespaces"])
        self.assertIn("*._versions", config["packages"]["find"]["exclude"])
