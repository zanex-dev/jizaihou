"""Exercise the symbol-map CLI in an isolated checkout."""

import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest


BEGIN = "<!-- BEGIN GENERATED SYMBOL MAP -->"
END = "<!-- END GENERATED SYMBOL MAP -->"


class SymbolMapTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        self.package = root / "jizaihou"
        self.package.mkdir()
        self.script = root / "tools" / "update_symbol_map.py"
        self.script.parent.mkdir()
        shutil.copyfile(Path(__file__).resolve().parents[1] / "tools" / self.script.name, self.script)
        self.guide = root / "AGENTS.md"
        self.prefix = f"# 手写内容\r\n\r\n{BEGIN}\r\n"
        self.suffix = f"{END}\r\n\r\n## 保留原文"
        self.guide.write_bytes((self.prefix + "old\r\n" + self.suffix).encode())

    def run_map(self, *args, expected=0):
        result = subprocess.run(
            [sys.executable, "-B", "-W", "error::ResourceWarning", self.script, *args],
            cwd=self.script.parent, capture_output=True, encoding="utf-8", timeout=10,
        )
        output = result.stdout + result.stderr
        self.assertEqual(result.returncode, expected, output)
        return output

    def test_threshold_discovery_ast_and_preservation(self):
        (self.package / "small.py").write_text("#\n" * 500, encoding="utf-8")
        (self.package / "page.py").write_text("#\n" * 499 + "\f#\n", encoding="utf-8")
        (self.package / "z.py").write_text("#\n" * 500 + "class Last: pass", encoding="utf-8")
        (self.package / "a.py").write_text(
            "raise RuntimeError()\n@decorator\nasync def first():\n    def inner(): pass\n" + "#\n" * 497,
            encoding="utf-8",
        )
        for name in ("_versions", "__pycache__", ".pytest_cache"):
            path = self.package / "sub" / name / "ignored.py"
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("#\n" * 500 + "invalid syntax", encoding="utf-8")
        self.run_map()
        rows = (
            "- `jizaihou/a.py` (`501L`): `first` L3.\r\n"
            "- `jizaihou/z.py` (`501L`): `Last` L501.\r\n"
        )
        self.assertEqual(self.guide.read_bytes(), (self.prefix + rows + self.suffix).encode())

    def test_check_reports_drift_without_writing_and_update_is_idempotent(self):
        source = self.package / "module.py"
        source.write_text("#\n" * 500 + "def run(): pass\n", encoding="utf-8")
        original = self.guide.read_bytes()
        self.assertIn("jizaihou/module.py", self.run_map("--check", expected=1))
        self.assertEqual(self.guide.read_bytes(), original)
        self.run_map()
        os.utime(self.guide, (1000000000, 1000000000))
        mtime = self.guide.stat().st_mtime_ns
        self.run_map("--check")
        self.run_map()
        self.assertEqual(self.guide.stat().st_mtime_ns, mtime)
        source.write_text("#\n" * 500, encoding="utf-8")
        self.assertIn("- `jizaihou/module.py`", self.run_map("--check", expected=1))
        self.run_map()
        self.assertEqual(self.guide.read_bytes(), (self.prefix + self.suffix).encode())

    def test_curated_symbols_use_the_first_definition_and_follow_line_changes(self):
        source = self.package / "engine.py"
        code = (
            "def _run_backup(): pass\nclass JizaiEngine:\n"
            "    @property\n    def backup_manager(self): pass\n"
            "    @backup_manager.setter\n    def backup_manager(self, value): pass\n"
            "    async def execute(self): pass\n" + "#\n" * 500
        )
        source.write_text(code, encoding="utf-8")
        self.run_map()
        text = self.guide.read_text(encoding="utf-8")
        self.assertIn("`_run_backup` L1", text)
        self.assertIn("`JizaiEngine` L2", text)
        self.assertIn("`backup_manager` L4", text)
        self.assertEqual(text.count("`backup_manager`"), 1)
        source.write_text("\n" + code, encoding="utf-8")
        self.assertIn("`execute` L8", self.run_map("--check", expected=1))

    def test_longest_public_definitions_keep_source_order_and_short_landmarks(self):
        (self.package / "busy.py").write_text(
            "class GUID: pass\ndef tiny(): pass\n"
            "def first():\n    pass\ndef second():\n    x = 1\n    return x\n"
            "class Last:\n    pass\ndef _private():\n    x = 1\n    return x\n" + "#\n" * 500,
            encoding="utf-8",
        )
        self.run_map()
        self.assertIn(
            "`GUID` L1, `first` L3, `second` L5, `Last` L8.",
            self.guide.read_text(encoding="utf-8"),
        )

    def test_source_errors_leave_map_intact(self):
        original = self.guide.read_bytes()
        (self.package / "broken.py").write_text("#\n" * 500 + "def broken(", encoding="utf-8")
        self.assertIn("broken.py", self.run_map(expected=2))
        self.assertEqual(self.guide.read_bytes(), original)
        self.package.rename(self.package.with_name("renamed"))
        self.run_map(expected=2)
        self.assertEqual(self.guide.read_bytes(), original)

    def test_refuses_missing_duplicate_reversed_or_misplaced_markers(self):
        for content in ("notes", f"{END}\n{BEGIN}", f"{BEGIN}\n{BEGIN}\n{END}",
                        f"{BEGIN}\n## Handwritten\n{END}"):
            with self.subTest(content=content):
                self.guide.write_bytes(content.encode())
                self.run_map(expected=2)
                self.assertEqual(self.guide.read_bytes(), content.encode())
