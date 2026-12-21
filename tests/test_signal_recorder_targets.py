"""双轨录制、受控故障靶子与明文导入的无头验收。"""

from __future__ import annotations

import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

from jizaihou.signal.recorder import NativeProcessVitalProbe, ScopeFlightRecorder
from jizaihou.signal.sanitizer import SignalSanitizer
from jizaihou.signal.schema import (
    ProcessPulseSample, SignalPhase, load_episode_bundle, validate_episode_bundle,
)
from jizaihou.signal.targets import TIER_C_SCENARIOS, build_target_spec


class RecorderTargetTests(unittest.TestCase):
    def record(self, argv, **kwargs):
        options = dict(
            episode_id="sample", tier="C", track="test", software="python",
            log_format="text", sample_interval_ms=10, timeout_sec=2,
        )
        options.update(kwargs)
        return ScopeFlightRecorder().record_command(argv, **options)

    def test_command_truth_uses_confirmed_exit_before_cleanup(self):
        for code in (7, 0):
            with self.subTest(code=code):
                bundle = self.record([sys.executable, "-I", "-B", "-c", f"raise SystemExit({code})"])
                self.assertEqual(bundle.truth.exit_code, code)
                expected = SignalPhase.STALLED_DRIFT if code else SignalPhase.SETTLED_DONE
                self.assertEqual(bundle.truth.final_phase, expected)
                self.assertEqual(bundle.meta.expected_phase, expected)
                self.assertEqual(bundle.truth.settled_at_ms, None if code else bundle.pulses[-1].ts_ms)
                self.assertGreaterEqual(bundle.meta.duration_ms, bundle.pulses[-1].ts_ms)

    def test_command_manual_annotations_take_precedence(self):
        bundle = self.record([sys.executable, "-I", "-B", "-c", "raise SystemExit(7)"],
                             expected_phase="BLOCKED_YIELD", extra_truth={"blocked_at_ms": 1})
        self.assertEqual(bundle.truth.final_phase, SignalPhase.BLOCKED_YIELD)
        self.assertEqual(bundle.truth.blocked_at_ms, 1)
        self.assertEqual(bundle.truth.exit_code, 7)

    def test_all_25_fast_targets(self):
        started = time.monotonic()
        for scenario in TIER_C_SCENARIOS:
            for perturbation in range(5):
                with self.subTest(scenario=scenario, perturbation=perturbation):
                    spec = build_target_spec(scenario, perturbation, fast=True)
                    bundle = self.record(
                        spec["argv"], expected_phase=spec["expected_phase"],
                        timeout_sec=spec["timeout_sec"],
                        extra_truth={"deep_compute_windows": spec["deep_compute_windows"]},
                    )
                    self.assertEqual(validate_episode_bundle(bundle), [])
                    self.assertEqual(bundle.truth.final_phase, spec["expected_phase"])
                    self.assertTrue(bundle.logs)
                    self.assertFalse(bundle.pulses[-1].alive)
                    self.assertEqual(sum(not p.alive for p in bundle.pulses), 1)
                    self.assertEqual(bundle.truth.exit_code, bundle.pulses[-1].exit_code)
                    if scenario == "burst_settle":
                        self.assertTrue(any(e.is_carriage_update and "\r" in e.raw_line
                                            for e in bundle.logs))
                    elif scenario == "deep_compute_settle":
                        live = [p for p in bundle.pulses if p.alive]
                        self.assertGreater(max(p.cpu_total_ms for p in live), 0)
                        self.assertTrue(any(b.cpu_total_ms > a.cpu_total_ms
                                            for a, b in zip(live, live[1:])))
                        self.assertLessEqual(len(bundle.logs), 3)
                    elif scenario == "multiline_crash_traceback":
                        self.assertNotEqual(bundle.truth.exit_code, 0)
                        self.assertIn("Traceback", "".join(e.raw_line for e in bundle.logs))
                        self.assertTrue(any(e.stream == "stderr" for e in bundle.logs))
                    else:
                        self.assertTrue(bundle.meta.long_lived)
                        self.assertTrue(bundle.truth.key_variables["timed_out"])
        self.assertLess(time.monotonic() - started, 8, "25 组 --fast 必须在 8 秒内完成")

    def test_fast_targets_start_without_package_or_bytecode_cache(self):
        with tempfile.TemporaryDirectory() as cache, patch.dict(os.environ, {
            'PYTHONPYCACHEPREFIX': cache, 'PYTHONDONTWRITEBYTECODE': '1',
        }):
            for scenario in ('stdin_blocked_yield', 'silent_stall_hang'):
                with self.subTest(scenario=scenario):
                    spec = build_target_spec(scenario, 0, fast=True)
                    timeout_sec = max(spec['timeout_sec'], 1.5) if os.environ.get('CI') else spec['timeout_sec']
                    bundle = self.record(spec['argv'], timeout_sec=timeout_sec,
                                         expected_phase=spec['expected_phase'])
                    self.assertTrue(bundle.logs)
                    self.assertTrue(bundle.truth.key_variables['timed_out'])
                    self.assertFalse(bundle.pulses[-1].alive)

    def test_chunked_unicode_carriage_crlf_and_sanitization(self):
        script = (
            "import os,time; "
            "os.write(1,b'\\xe4'); time.sleep(.025); "
            "os.write(1,b'\\xb8\\xad\\r'); time.sleep(.025); "
            "os.write(1,b'next\\r'); time.sleep(.025); "
            "os.write(1,b'\\nlast'); os.write(2,b'Bearer secret\\n')"
        )
        bundle = self.record([sys.executable, "-u", "-c", script])
        stdout = [e for e in bundle.logs if e.stream == "stdout"]
        self.assertEqual([e.raw_line for e in stdout], ["中\r", "next\r\n", "last"])
        self.assertEqual([e.is_carriage_update for e in stdout], [True, False, False])
        self.assertEqual(SignalSanitizer().audit_clean_room(bundle), [])
        self.assertIn("[REDACTED]", "".join(e.raw_line for e in bundle.logs))

    def test_stdin_roundtrip_and_injected_probe(self):
        class Probe:
            def __init__(self):
                self.calls = []

            def sample(self, pid, ts_ms):
                self.calls.append((pid, ts_ms))
                return ProcessPulseSample(ts_ms, pid, True, 2, 123, 4, 5)

        probe = Probe()
        recorder = ScopeFlightRecorder(probe=probe)
        bundle = recorder.record_command(
            [sys.executable, "-u", "-c", "import sys; print(sys.stdin.read())"],
            episode_id="stdin", tier="C", track="test", software="python",
            log_format="text", stdin_text="hello中", sample_interval_ms=5,
        )
        self.assertTrue(probe.calls)
        self.assertIn("hello中", "".join(e.raw_line for e in bundle.logs))
        self.assertEqual(bundle.pulses[0].child_count, 2)
        self.assertEqual(bundle.pulses[-1].cpu_total_ms, 123)
        self.assertFalse(bundle.pulses[-1].alive)

    def test_restricted_probe_degrades(self):
        class RestrictedProbe:
            def sample(self, pid, ts_ms):
                raise PermissionError("restricted")

        bundle = ScopeFlightRecorder(probe=RestrictedProbe()).record_command(
            [sys.executable, "-c", "print('done')"], episode_id="limited", tier="C",
            track="test", software="python", log_format="text",
        )
        self.assertEqual(bundle.truth.exit_code, 0)
        self.assertEqual(validate_episode_bundle(bundle), [])

    def test_native_probe_self_and_missing_process(self):
        probe = NativeProcessVitalProbe()
        sample = probe.sample(os.getpid(), 7)
        self.assertTrue(sample.alive)
        self.assertGreater(sample.cpu_total_ms, 0)
        self.assertEqual(sample.ts_ms, 7)
        self.assertFalse(probe.sample(2147483647, 8).alive)

    def test_native_probe_counts_descendant(self):
        child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(2)"])
        try:
            self.assertGreaterEqual(NativeProcessVitalProbe().sample(os.getpid(), 0).child_count, 1)
        finally:
            child.terminate()
            child.wait(timeout=2)

    def test_descendants_ignores_older_processes_on_pid_reuse(self):
        probe = NativeProcessVitalProbe()
        parents = {
            500: 100,   # 当前受管进程（复用到了历史死父 PID 500）
            600: 500,   # 更早启动的无关孤儿进程
            601: 600,   # 无关孤儿进程的子进程
            700: 500,   # 真正的子进程
            701: 700,   # 真正的孙进程
            800: 500,   # 无法读取创建时间的进程
        }
        created = {
            500: 2000,
            600: 1000,
            601: 1005,
            700: 2005,
            701: 2010,
            800: None,
        }
        with patch.object(probe, "_parents", return_value=parents), \
             patch.object(probe, "_creation_time", side_effect=lambda pid: created.get(pid)):
            self.assertEqual(probe._descendants(500), [700, 701])
            self.assertEqual(probe._descendants(999999), [])

    def test_stop_prefers_job_object_and_guards_fallback_by_creation_time(self):
        class FakeKernel:
            def __init__(self, *, job_ok: bool):
                self.job_ok = job_ok
                self.job_terminated: list[int] = []
                self.terminated: list[int] = []
                self.closed: list[int] = []

            def TerminateJobObject(self, job, code):
                self.job_terminated.append(job)
                return self.job_ok

            def OpenProcess(self, access, inherit, pid):
                return pid * 10

            def TerminateProcess(self, handle, code):
                self.terminated.append(handle)
                return True

            def CloseHandle(self, handle):
                self.closed.append(handle)
                return True

        class FakeProc:
            pid = 500

            def __init__(self):
                self.terminated = False

            def poll(self):
                return None

            def terminate(self):
                self.terminated = True

        probe = NativeProcessVitalProbe()
        with patch("jizaihou.signal.recorder.os.name", "nt"):
            # 1. Job Object 优先路径：不扫描裸 PID，不调 OpenProcess/TerminateProcess。
            kernel_job = FakeKernel(job_ok=True)
            proc1 = FakeProc()
            with patch.object(probe, "_kernel", kernel_job), \
                 patch.object(probe, "_descendants", side_effect=AssertionError("Job 生效时不应按 PID 扫描")):
                ScopeFlightRecorder._stop(proc1, probe, job=77, root_created=2000)
            self.assertEqual(kernel_job.job_terminated, [77])
            self.assertEqual(kernel_job.terminated, [])
            self.assertTrue(proc1.terminated)

            # 2. 降级路径二次核验：同一内核句柄上 CreationTime 早于根进程的绝不误杀。
            kernel_fb = FakeKernel(job_ok=False)
            proc2 = FakeProc()
            handle_times = {6000: 1000, 7000: 2005}
            with patch.object(probe, "_kernel", kernel_fb), \
                 patch.object(probe, "_descendants", return_value=[600, 700]), \
                 patch.object(probe, "_handle_creation_time", side_effect=lambda h: handle_times.get(h)):
                ScopeFlightRecorder._stop(proc2, probe, job=None, root_created=2000)
            self.assertEqual(kernel_fb.terminated, [7000])
            self.assertEqual(sorted(kernel_fb.closed), [6000, 7000])
            self.assertTrue(proc2.terminated)

    def test_import_limits_delimiters_truth_and_save(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "input.LOG"
            source.write_bytes("one\rtwo\r\n三\nignored\n".encode())
            bundle = ScopeFlightRecorder().ingest_log_file(
                source, episode_id="imported", tier="B", track="test", software="tool",
                log_format="text", expected_phase=SignalPhase.BLOCKED_YIELD,
                max_lines=3, long_lived=True, out_dir=Path(directory) / "corpus",
                extra_truth={"key_variables": {"token": "Bearer abc"}},
            )
            self.assertEqual([e.raw_line for e in bundle.logs], ["one\r", "two\r\n", "三\n"])
            self.assertEqual(bundle.pulses, ())
            self.assertTrue(bundle.meta.long_lived)
            self.assertEqual(bundle.meta.line_count, 3)
            self.assertEqual(bundle.truth.final_phase, SignalPhase.BLOCKED_YIELD)
            self.assertEqual(SignalSanitizer().audit_clean_room(bundle), [])
            self.assertEqual(load_episode_bundle(Path(directory) / "corpus/imported.json"), bundle)

    def test_media_and_unknown_suffix_rejected_before_open(self):
        for suffix in (".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp", ".mp3",
                       ".wav", ".mp4", ".mov", ".avi", ".mkv", ".pdf", ".bin", ""):
            with self.subTest(suffix=suffix), patch.object(Path, "open") as opened:
                with self.assertRaises(ValueError):
                    ScopeFlightRecorder().ingest_log_file(
                        Path("forbidden" + suffix), episode_id="no", tier="C", track="test",
                        software="tool", log_format="text", expected_phase="SETTLED_DONE",
                    )
                opened.assert_not_called()

    def test_all_plaintext_suffixes_and_disguised_binary(self):
        with tempfile.TemporaryDirectory() as directory:
            for suffix in (".log", ".txt", ".jsonl", ".json", ".out", ".err", ".csv"):
                source = Path(directory) / ("input" + suffix)
                source.write_text("ok", encoding="utf-8")
                bundle = ScopeFlightRecorder().ingest_log_file(
                    source, episode_id="ok", tier="B", track="test", software="tool",
                    log_format="text", expected_phase="SETTLED_DONE",
                )
                self.assertEqual(bundle.logs[0].raw_line, "ok")
            source.write_bytes(b"binary\x00payload")
            with self.assertRaises(ValueError):
                ScopeFlightRecorder().ingest_log_file(
                    source, episode_id="no", tier="B", track="test", software="tool",
                    log_format="text", expected_phase="SETTLED_DONE",
                )

    def test_target_validation(self):
        with self.assertRaises(ValueError):
            build_target_spec("unknown", 0)
        for value in (-1, 5, True, 1.5):
            with self.assertRaises(ValueError):
                build_target_spec("burst_settle", value)

    def test_invalid_recording_options_do_not_launch(self):
        with patch("subprocess.Popen") as launched:
            for options in ({"sample_interval_ms": 0}, {"timeout_sec": 0},
                            {"timeout_sec": float("nan")}, {"episode_id": "../escape"},
                            {"expected_phase": "invalid"}):
                with self.subTest(options=options), self.assertRaises(ValueError):
                    self.record([sys.executable, "-c", "pass"], **options)
            launched.assert_not_called()


if __name__ == "__main__":
    unittest.main()
