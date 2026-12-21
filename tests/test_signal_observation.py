"""Process lifecycle evidence and replay clocks at the signal boundaries."""
from io import BytesIO
from pathlib import Path
import tempfile
import threading
import time
import unittest
from unittest.mock import Mock, patch

from jizaihou.core.storage import JizaiSQLiteHub
from jizaihou.launcher.cli_runner import ControlledCliRunner, ControlledRunProfile
from jizaihou.protocol.run_events import RunEventBridge
from jizaihou.signal.detector import JointSignalDetector
from jizaihou.signal.recorder import ScopeFlightRecorder
from jizaihou.signal.schema import LogLineEvent, ProcessPulseSample, SignalPhase
from jizaihou.signal.sources import LiveSignalSession, PidAttachSource, SourceCapabilityTier


class ProcessObservationTests(unittest.TestCase):
    def session(self, exit_at, code, lines=()):
        probe = Mock()
        probe.creation_time.return_value = 123
        probe.descendants.return_value = {42}
        probe.capability_status.return_value = {"status": "active"}
        probe.sample.side_effect = lambda ms: ProcessPulseSample(
            ms, 42, ms < exit_at, 0, 10, 20, 30, None if ms < exit_at else code)
        pid = PidAttachSource(42, probe=probe, enable_recommended=False)
        log = Mock(tier=SourceCapabilityTier.OPTIONAL)
        log.capability_status.return_value = {"status": "active"}
        log.poll.side_effect = lambda ms: [LogLineEvent(ms, "stdout", line)
                                           for at, line in lines if at == ms]
        return self.enterContext(LiveSignalSession(pid_source=pid, extra_sources=[log], window_size=8))

    def test_one_exit_pulse_with_a_live_log_tail(self):
        session = self.session(200, 0, [(300, "drained")])
        session.poll(0)
        session.poll(200)
        for ms in range(300, 10300, 100):
            packet = session.poll(ms)
        self.assertEqual((packet.ts_ms, packet.settled_at_ms), (10200, 200))
        self.assertEqual(session.kernel.snapshot().settled_events_ms, (200,))
        self.assertEqual(packet.vitals["exit_code"], 0)
        self.assertEqual(packet.top_templates[0]["last_ts_ms"], 300)

    def test_prompt_cannot_survive_confirmed_exit_or_reappear_after_quiet(self):
        for at, code, final in [(200, 0, SignalPhase.SETTLED_DONE),
                                (1300, 0, SignalPhase.SETTLED_DONE),
                                (1300, 7, SignalPhase.STALLED_DRIFT)]:
            with self.subTest(at=at, code=code):
                session = self.session(at, code, [(100, "Continue? [Y/n]")])
                session.poll(0)
                session.poll(100)
                if at > 1000:
                    self.assertEqual(session.poll(1000).phase, SignalPhase.BLOCKED_YIELD)
                for ms in (at, 5000):
                    packet = session.poll(ms)
                    self.assertEqual(packet.phase, final)
                    self.assertFalse(packet.prompt_detected)
                    self.assertEqual(packet.settled_at_ms, at if code == 0 else None)
                    self.assertTrue(packet.sketch.startswith(f"phase={final};"))

    def test_unavailable_exit_is_never_a_completion(self):
        session = self.session(100, None)
        session.poll(0)
        for ms in (100, 1000, 2000):
            packet = session.poll(ms)
            self.assertEqual(packet.phase, SignalPhase.STALLED_DRIFT)
            self.assertIsNone(packet.settled_at_ms)
        self.assertEqual(session.kernel.snapshot().settled_events_ms, ())

    def test_zero_exit_does_not_erase_an_unrecovered_error(self):
        session = self.session(1000, 0, [(10, "ERROR failed"), (20, "Continue? [Y/n]")])
        session.poll(0)
        session.poll(10)
        session.poll(20)
        self.assertEqual(session.poll(1000).phase, SignalPhase.STALLED_DRIFT)

    def observe(self, code, *, timeout=False, cancel=False):
        hub = self.enterContext(JizaiSQLiteHub(":memory:"))
        bridge = RunEventBridge(hub)
        bridge.create("r", target_id="t", cwd=".")
        bridge.update("r", state="running", result={})
        runner = ControlledCliRunner(bridge)
        proc = Mock(pid=42, stdout=BytesIO(b"Continue? [Y/n]"), stderr=BytesIO())
        proc.poll.return_value = code
        profile = ControlledRunProfile("stub", ("tool",), ("tool",), timeout_sec=1)
        job = dict(process=proc, profile=profile, started=time.monotonic()-8, cancel=threading.Event())
        runner._jobs["r"] = job
        if timeout:
            proc.poll.side_effect = [None, code, code]
        elif cancel:
            runner.cancel("r")
        with patch("jizaihou.signal.sources._NativePidProbe", side_effect=OSError):
            runner._observe("r", "review", job)
        return bridge.snapshot("r")

    def test_cli_review_ends_prompt_but_still_requires_approval(self):
        ok = self.observe(0)
        self.assertEqual((ok["state"], ok["signal_phase"]), ("waiting", "SETTLED_DONE"))
        self.assertIsNotNone(ok["pending"])
        fail = self.observe(7)
        self.assertEqual((fail["state"], fail["signal_phase"]), ("failed", "STALLED_DRIFT"))

    def test_cli_timeout_and_user_cancel_have_distinct_reasons_even_on_zero_exit(self):
        for cause in ("timeout", "cancel"):
            with self.subTest(cause=cause):
                snap = self.observe(0, **{cause: True})
                self.assertEqual(snap["state"], "cancelled")
                self.assertEqual(snap["stop_reason"], cause)
                self.assertNotIn(snap["signal_phase"], {"SETTLED_DONE", "BLOCKED_YIELD"})
                self.assertIsNone(snap["pending"])


class ImportedClockTests(unittest.TestCase):
    def ingest(self, lines, **options):
        folder = self.enterContext(tempfile.TemporaryDirectory())
        path = Path(folder) / "task.log"
        path.write_text("\n".join(lines), encoding="utf-8")
        return ScopeFlightRecorder().ingest_log_file(
            path, episode_id="task", tier="A", track="logs", software="fixture",
            log_format="text", expected_phase="SETTLED_DONE", **options)

    def test_log_recovery_uses_elapsed_time_and_preserves_raw_lines(self):
        lines = ["2026-12-21T08:59:59.950Z ERROR retry",
                 "2026-12-21T17:00:02.950+08:00 INFO success",
                 "2026-12-21T17:00:02.951+08:00 INFO flushed",
                 "2026-12-21T17:00:02.952+08:00 INFO done"]
        episode = self.ingest(lines)
        self.assertEqual([v.ts_ms for v in episode.logs], [0, 3000, 3001, 3002])
        self.assertEqual(episode.meta.duration_ms, 3002)
        self.assertEqual(episode.truth.key_variables["time_basis"], "iso8601")
        self.assertIn("ERROR retry", episode.logs[0].raw_line)
        self.assertEqual(JointSignalDetector().predict(episode).final_phase, SignalPhase.SETTLED_DONE)
        failed = self.ingest(lines[:2])
        self.assertEqual(JointSignalDetector().predict(failed).final_phase, SignalPhase.STALLED_DRIFT)

    def test_json_ms_and_exit_code_stay_separate_from_predictions(self):
        episode = self.ingest(['{"ts_ms":800,"level":"INFO"}', '{"ts_ms":985,"level":"INFO"}'],
                              exit_code=7)
        self.assertEqual([v.ts_ms for v in episode.logs], [0, 185])
        self.assertEqual(episode.truth.key_variables["time_basis"], "ts_ms")
        self.assertEqual(episode.truth.exit_code, 7)
        self.assertFalse(episode.pulses)
        with self.assertRaises(ValueError):
            self.ingest(["done"], exit_code=True)

    def test_missing_ambiguous_or_reversed_timestamps_mark_the_whole_import(self):
        for lines in (["plain", "text"], ["2026-01-01 00:00:00 INFO ready", "untimed"],
                      ['{"ts_ms":5}', '{"ts_ms":2}'], ['{"ts_ms":true}', '{"ts_ms":2}'],
                      ["2026-01-01 00:00:00 INFO x", "2026-01-01T00:00:05Z INFO y"],
                      ["2026-14-42 00:00:00 INFO x", "2026-01-02 00:00:05 INFO y"]):
            with self.subTest(lines=lines):
                episode = self.ingest(lines)
                self.assertEqual([e.ts_ms for e in episode.logs], [0, 1])
                self.assertEqual(episode.truth.key_variables["time_basis"], "ordinal")
