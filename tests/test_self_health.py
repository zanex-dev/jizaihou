"""Unit tests for read-only self-health telemetry and opt-in top resource process radar."""

from __future__ import annotations

import ast
from contextlib import redirect_stdout
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

from jizaihou.cli import main as cli_main
from jizaihou.core.storage import JizaiSQLiteHub
from jizaihou.engine import JizaiEngine
from jizaihou.security.self_health import (
    DEFAULT_WAL_WARNING_BYTES,
    collect_self_health,
    sample_top_resource_processes,
)


class TestSelfHealthCollector(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name) / "health_home"
        self.home.mkdir(parents=True, exist_ok=True)

    def test_collect_self_health_metrics_and_wal_warning(self) -> None:
        db_path = self.home / "jizaihou.db"
        with JizaiSQLiteHub(db_path) as hub:
            hub.set_meta("health_probe", "x" * 2048)
            info = collect_self_health(hub=hub, active_sessions=3)
            self.assertEqual(info["pid"], os.getpid())
            self.assertGreaterEqual(info["thread_count"], 1)
            self.assertEqual(info["db_mode"], "file")
            self.assertGreater(info["db_bytes"], 0)
            self.assertGreaterEqual(info["wal_bytes"], 0)
            self.assertGreaterEqual(info["shm_bytes"], 0)
            self.assertEqual(info["active_sessions"], 3)
            self.assertFalse(info["wal_warning"])
            self.assertEqual(info["wal_warning_threshold_bytes"], DEFAULT_WAL_WARNING_BYTES)
            if os.name == "nt":
                self.assertIsInstance(info["rss_bytes"], int)
                self.assertGreater(info["rss_bytes"], 0)

            # Force WAL warning via low threshold or oversized WAL file
            wal_path = Path(f"{db_path}-wal")
            self.assertTrue(wal_path.exists())
            warned = collect_self_health(hub=hub, active_sessions={"signal": 1, "cdp": 2}, wal_warning_bytes=1)
            self.assertTrue(warned["wal_warning"])
            self.assertEqual(warned["status"], "warn")
            self.assertEqual(warned["active_sessions"], {"signal": 1, "cdp": 2})
            self.assertTrue(any("WAL" in msg for msg in warned["warnings"]))

        # In-memory hub and home-only read-only paths
        with JizaiSQLiteHub(":memory:") as mem_hub:
            mem_info = collect_self_health(hub=mem_hub)
            self.assertEqual(mem_info["db_mode"], "memory")
            self.assertEqual(mem_info["db_bytes"], 0)
            self.assertEqual(mem_info["wal_bytes"], 0)
            self.assertFalse(mem_info["wal_warning"])

        missing_home = self.home / "never_created"
        ro_info = collect_self_health(home=missing_home)
        self.assertFalse(missing_home.exists())
        self.assertEqual(ro_info["db_bytes"], 0)
        self.assertEqual(ro_info["wal_bytes"], 0)

        # Validation errors
        with self.assertRaises(ValueError):
            collect_self_health(wal_warning_bytes=0)
        with self.assertRaises(ValueError):
            collect_self_health(active_sessions=-1)
        with self.assertRaises(TypeError):
            collect_self_health(active_sessions="bad")  # type: ignore[arg-type]

    def test_sample_top_resource_processes_mock_sorting_anomalies_and_timeouts(self) -> None:
        self_pid = os.getpid()
        samples = [
            {"pid": 1001, "name": "idle.exe", "cpu_percent": 1.2, "cpu_sec": 2.0, "rss_bytes": 16 * 1024 * 1024, "io_bytes": 1024, "threads": 2},
            {"pid": 2002, "name": "cpu_hog.exe", "cpu_percent": 96.5, "cpu_sec": 800.0, "rss_bytes": 256 * 1024 * 1024, "io_bytes": 10 * 1024 * 1024, "threads": 16},
            {"pid": 3003, "name": "io_storm.exe", "cpu_percent": 15.0, "cpu_sec": 30.0, "rss_bytes": 128 * 1024 * 1024, "io_read_bytes": 600 * 1024 * 1024, "io_write_bytes": 400 * 1024 * 1024, "threads": 8},
            {"pid": 4004, "name": "mem_giant.exe", "cpu_percent": 5.0, "cpu_sec": 12.0, "rss_bytes": 2 * 1024 * 1024 * 1024, "io_bytes": 4096, "threads": 12},
            {"pid": self_pid, "name": "python.exe", "cpu_percent": 2.0, "cpu_sec": 1.5, "rss_bytes": 48 * 1024 * 1024, "io_bytes": 8192, "threads": 4},
            {"pid": 0, "name": "invalid_pid"},
            "not-a-mapping",
        ]
        result = sample_top_resource_processes(limit=4, probe=lambda: samples)  # type: ignore[arg-type]
        self.assertTrue(result["ok"])
        self.assertEqual(result["source"], "injected_probe")
        self.assertEqual(result["total_scanned"], 5)
        self.assertEqual(len(result["processes"]), 4)
        self.assertEqual(result["anomalous_count"], 3)

        # Top 3 must be the 3 anomalous processes with explicit anomaly tags
        top_by_pid = {item["pid"]: item for item in result["processes"]}
        self.assertEqual(result["processes"][0]["pid"], 2002)
        self.assertIn("high_cpu", top_by_pid[2002]["anomalies"])
        self.assertIn("high_io", top_by_pid[3003]["anomalies"])
        self.assertIn("high_rss", top_by_pid[4004]["anomalies"])
        self.assertEqual(top_by_pid[3003]["io_bytes"], 1000 * 1024 * 1024)

        full = sample_top_resource_processes(limit=8, probe=lambda: samples)  # type: ignore[arg-type]
        self_entry = next(item for item in full["processes"] if item["pid"] == self_pid)
        self.assertTrue(self_entry["is_self"])
        self.assertEqual(self_entry["anomalies"], [])

        # Timeout and probe errors degrade gracefully without raising
        def _timeout_probe():
            raise subprocess.TimeoutExpired(cmd=["probe"], timeout=1.0)

        timeout_res = sample_top_resource_processes(probe=_timeout_probe)
        self.assertFalse(timeout_res["ok"])
        self.assertIn("timeout", str(timeout_res["error"]))
        self.assertEqual(timeout_res["processes"], [])

        def _boom_probe():
            raise RuntimeError("permission denied")

        boom_res = sample_top_resource_processes(probe=_boom_probe)
        self.assertFalse(boom_res["ok"])
        self.assertIn("permission denied", str(boom_res["error"]))

        # Parameter validation
        for bad_kwargs in (
            {"limit": 0},
            {"limit": 65},
            {"limit": True},
            {"sample_sec": -0.1},
            {"sample_sec": 9.0},
            {"sample_sec": True},
            {"timeout_sec": 0.05},
            {"probe": 123},
        ):
            with self.subTest(bad_kwargs=bad_kwargs), self.assertRaises((ValueError, TypeError)):
                sample_top_resource_processes(**bad_kwargs)  # type: ignore[arg-type]

    def test_lazy_exports_and_static_safety_boundaries(self) -> None:
        import jizaihou

        for symbol, expected in (
            ("collect_self_health", collect_self_health),
            ("sample_top_resource_processes", sample_top_resource_processes),
        ):
            self.assertIn(symbol, jizaihou.__all__)
            self.assertIs(getattr(jizaihou, symbol), expected)

        repo_root = Path(__file__).resolve().parents[1]
        src_path = repo_root / "jizaihou" / "security" / "self_health.py"
        text = src_path.read_text(encoding="utf-8")
        # Never open or read foreign process memory
        for forbidden_api in ("OpenProcess", "ReadProcessMemory", "WriteProcessMemory", "VirtualQueryEx"):
            self.assertNotIn(forbidden_api, text)

        tree = ast.parse(text, filename=str(src_path))
        stdlib = set(sys.stdlib_module_names)
        forbidden_signal = {
            "jizaihou.signal.kernel",
            "jizaihou.signal.benchmark",
            "jizaihou.signal.collector",
            "jizaihou.signal.recorder",
        }
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                names = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                names = [node.module]
            else:
                continue
            for name in names:
                top = name.split(".", 1)[0]
                self.assertTrue(top in stdlib or top == "jizaihou", f"Forbidden import: {name}")
                self.assertNotIn(name, forbidden_signal)


class TestEngineAndCliSelfHealth(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name) / "engine_health"
        self.home.mkdir(parents=True, exist_ok=True)

    def test_engine_status_has_self_health_and_never_runs_top_process_probe(self) -> None:
        with JizaiEngine(home=self.home, load_plugins=False, drivers=()) as engine:
            with patch(
                "jizaihou.security.self_health.sample_top_resource_processes",
                side_effect=AssertionError("status() must never call sample_top_resource_processes"),
            ):
                t0 = time.perf_counter()
                st = engine.status()
                elapsed_ms = (time.perf_counter() - t0) * 1000.0
            self.assertIn("self_health", st)
            self.assertNotIn("top_processes", st)
            sh = st["self_health"]
            self.assertEqual(sh["pid"], os.getpid())
            self.assertGreaterEqual(sh["thread_count"], 1)
            self.assertGreater(sh["db_bytes"], 0)
            self.assertEqual(sh["active_sessions"], 0)
            self.assertFalse(sh["wal_warning"])
            self.assertLess(elapsed_ms, 500.0)

    def test_cli_status_default_vs_top_processes_opt_in(self) -> None:
        # 1. Default `jizai status --json` includes self_health and never calls sample_top_resource_processes
        buf = io.StringIO()
        with patch(
            "jizaihou.security.self_health.sample_top_resource_processes",
            side_effect=AssertionError("default status must not sample top processes"),
        ), redirect_stdout(buf):
            rc = cli_main(["--home", str(self.home), "status", "--json"])
        self.assertEqual(rc, 0)
        default_payload = json.loads(buf.getvalue())
        self.assertIn("self_health", default_payload)
        self.assertNotIn("top_processes", default_payload)

        # 2. Explicit `jizai status --top-processes --json` attaches sampled radar snapshot
        fake_top = {
            "ok": True,
            "source": "mock_radar",
            "sampled_at": "2026-12-25T00:00:00+00:00",
            "sample_sec": 0.0,
            "limit": 8,
            "total_scanned": 1,
            "anomalous_count": 1,
            "processes": [
                {
                    "pid": 9999,
                    "name": "runaway.exe",
                    "cpu_sec": 900.0,
                    "cpu_percent": 99.0,
                    "rss_bytes": 2 * 1024 * 1024 * 1024,
                    "io_bytes": 1024,
                    "threads": 10,
                    "is_self": False,
                    "anomaly_score": 300.0,
                    "anomalies": ["high_cpu", "high_rss"],
                }
            ],
            "error": None,
        }
        buf2 = io.StringIO()
        with patch(
            "jizaihou.security.self_health.sample_top_resource_processes",
            return_value=fake_top,
        ) as mock_radar, redirect_stdout(buf2):
            rc2 = cli_main(["--home", str(self.home), "status", "--top-processes", "--json"])
        self.assertEqual(rc2, 0)
        mock_radar.assert_called_once()
        top_payload = json.loads(buf2.getvalue())
        self.assertIn("self_health", top_payload)
        self.assertEqual(top_payload["top_processes"], fake_top)

    def test_disable_plugins_isolation_for_self_health_and_cli_status(self) -> None:
        script = """
import io, json, sys
from contextlib import redirect_stdout
from jizaihou.cli import main

buf = io.StringIO()
with redirect_stdout(buf):
    rc = main(["--home", sys.argv[1], "status", "--json"])
assert rc == 0
data = json.loads(buf.getvalue())
assert "self_health" in data
assert "top_processes" not in data
for mod in (
    "jizaihou.signal.benchmark",
    "jizaihou.signal.collector",
    "jizaihou.signal.recorder",
    "jizaihou.bridges.web_ui_audit",
):
    assert mod not in sys.modules, f"Unexpected import under DISABLE_PLUGINS=1: {mod}"
"""
        env = dict(os.environ, JIZAIHOU_DISABLE_PLUGINS="1", PYTHONIOENCODING="utf-8")
        proc = subprocess.run(
            [sys.executable, "-B", "-W", "error::ResourceWarning", "-c", script, str(self.home)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=20,
            env=env,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)


if __name__ == "__main__":
    unittest.main()
