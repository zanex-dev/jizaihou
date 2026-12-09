"""Signal lab uses injected recorders and scoring; never starts a process."""
from concurrent.futures import CancelledError, ThreadPoolExecutor
from contextlib import closing
import http.client
import io
import json
from pathlib import Path
import tempfile
import threading
import time
import unittest
from unittest.mock import Mock, patch

from jizaihou.bridges.web_ui import JizaiWebWorkbench
from jizaihou.bridges.web_ui_signal_lab import register_signal_lab_plugin, _CancellationProbe
from jizaihou.engine import JizaiEngine
from jizaihou.signal.schema import EpisodeBundle, EpisodeMeta, EpisodeTruth, SignalPhase
from jizaihou.signal.recorder import ScopeFlightRecorder


class SignalLabTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True); self.addCleanup(temp.cleanup)
        self.home = Path(temp.name)
        self.engine = JizaiEngine(home=self.home, load_plugins=False, drivers=[]); self.addCleanup(self.engine.close)
        with patch("jizaihou.bridges.web_ui._BUILTIN_UI_PLUGINS", ()):
            self.ui = JizaiWebWorkbench(self.engine, token="admin", read_only_token="reader")
        self.collector = Mock()
        self.collector.audit_corpus.return_value = dict(ok=True, schema_valid=True, clean_room_valid=True, episode_count=1, line_count=3, total_bytes=50, schema_errors=[], clean_room_findings=[])
        self.runner = Mock(); self.runner.run.return_value = dict(elapsed_ms=1, within_budget=True)
        self.benchmark = Mock(return_value=self.runner)
        self.recorder = Mock()
        self.bundle = EpisodeBundle(EpisodeMeta("fixture", "A", "logs", "demo", "plain", False, SignalPhase.SETTLED_DONE, 1, 0, "log_file"), (), (), EpisodeTruth(SignalPhase.SETTLED_DONE))
        self.recorder.ingest_log_file.return_value = self.bundle
        self.recorder.record_command.return_value = self.bundle
        self.collector.recorder = self.recorder
        self.factory = Mock(return_value=self.recorder)
        with patch.object(self.ui, "plugins_disabled", False):
            register_signal_lab_plugin(self.ui, collector=self.collector, benchmark_factory=self.benchmark, recorder_factory=self.factory)
        self.ui.start(); self.addCleanup(self.ui.stop)
        self.meta = dict(episode_id="fixture", tier="A", track="logs", software="demo", log_format="plain")

    def call(self, action, body=None, *, reader=False):
        with closing(http.client.HTTPConnection(self.ui.host, self.ui.port, timeout=3)) as conn:
            conn.request("POST" if body is not None else "GET", "/api/signal-lab/" + action, json.dumps(body) if body is not None else None,
                         {"Authorization": "Bearer " + ("reader" if reader else "admin"), "Content-Type": "application/json"})
            with conn.getresponse() as response: return response.status, json.loads(response.read())

    def record(self, **fields):
        return self.call("record", self.meta | dict(argv=["mock-command"], confirm="record") | fields)

    def wait_job(self, job_id):
        deadline = time.monotonic() + 2
        while time.monotonic() < deadline:
            job = self.call("jobs?job_id=" + job_id)[1]["job"]
            if job["status"] in ("completed", "failed", "cancelled"): return job
            threading.Event().wait(0.01)
        self.fail("mock recording did not finish")

    def test_reader_matrix_and_audit_contract(self):
        for action in ("ingest", "record", "jobs/cancel"):
            self.assertEqual(self.call(action, {}, reader=True), (403, {"error": "readonly_token"}))
        for action in ("audit", "bench"):
            self.assertEqual(self.call(action, {}, reader=True)[0], 200)
        self.assertEqual(self.call("jobs", reader=True)[0], 200)
        report = self.call("audit", {})[1]
        self.assertEqual(report["total_lines"], 3); self.assertTrue(report["ok"])

    def test_bench_single_flight_and_unlock_after_failure(self):
        entered, release = threading.Event(), threading.Event()
        def slow(*args, **kwargs):
            entered.set(); self.assertTrue(release.wait(2)); return dict(elapsed_ms=1)
        with ThreadPoolExecutor(max_workers=1) as pool:
            self.runner.run.side_effect = slow
            first = pool.submit(self.call, "bench", {})
            self.assertTrue(entered.wait(1))
            try: self.assertEqual(self.call("bench", {}), (409, {"error": "bench_in_progress"}))
            finally: release.set()
            self.assertEqual(first.result()[0], 200)
        self.runner.run.side_effect = ValueError("bad corpus")
        self.assertEqual(self.call("bench", {})[0], 400)
        self.runner.run.side_effect = None
        self.assertEqual(self.call("bench", {})[0], 200)
        for fields in ({"settle_tolerance_ms": 49}, {"budget_ms": 10001}, {"budget_ms": True}, {"corpus_dir": "../bad"}):
            self.assertEqual(self.call("bench", fields)[0], 400)

    def test_ingest_validation_isolation_and_no_overwrite(self):
        (self.home / "good.log").write_text("hello\n", encoding="utf-8")
        (self.home / "binary.log").write_bytes(b"a\x00b")
        (self.home / "image.png").write_bytes(b"not an image")
        for value in ("missing.log", "binary.log", "image.png", "../outside.log", "nul\x00.log"):
            self.assertEqual(self.call("ingest", self.meta | dict(log_path=value))[0], 400, value)
        self.recorder.ingest_log_file.assert_not_called()
        self.assertEqual(self.call("ingest", self.meta | dict(log_path="good.log"))[0], 200)
        self.collector._save.assert_called_once_with(self.bundle, self.home / "signal_lab_corpus", "A")
        self.assertTrue(self.engine.kernel.storage.list_audit_events())
        target = self.home / "signal_lab_corpus/tier_a/fixture.json"; target.parent.mkdir(parents=True); target.write_text("preserve", encoding="utf-8")
        self.assertEqual(self.call("ingest", self.meta | dict(log_path="good.log"))[0], 409)

    def test_record_validation_async_limit_cancel_and_stop(self):
        for fields in ({"confirm": ""}, {"timeout_sec": 31}, {"timeout_sec": True}, {"sample_interval_ms": 49},
                       {"argv": "shell"}, {"argv": ["x"] * 17}, {"episode_id": "../bad"}, {"tier": True}):
            self.assertEqual(self.record(**fields)[0], 400, fields)
        entered = [threading.Event(), threading.Event()]
        def factory(cancel):
            recorder = Mock()
            def record(*args, **kwargs):
                index = 0 if kwargs["episode_id"] == "one" else 1
                entered[index].set()
                if not cancel.wait(3): raise RuntimeError("mock cancellation timed out")
                raise CancelledError()
            recorder.record_command.side_effect = record
            return recorder
        self.factory.side_effect = factory
        one = self.record(episode_id="one"); two = self.record(episode_id="two")
        self.assertEqual(one[0], 202); self.assertEqual(two[0], 202)
        self.assertTrue(all(event.wait(1) for event in entered))
        self.assertEqual(self.record(episode_id="three")[0], 429)
        self.assertEqual(self.call("jobs/cancel", {"job_id": one[1]["job_id"]})[0], 200)
        self.ui.stop()
        self.assertFalse(any(t.name.startswith("signal-lab") for t in threading.enumerate()))

    def test_completed_jobs_metadata_error_redaction_and_history(self):
        code, result = self.record(argv=["mock-command", ""]); self.assertEqual(code, 202)
        job = self.wait_job(result["job_id"])
        self.assertEqual(self.recorder.record_command.call_args.args[0], ["mock-command", ""])
        self.assertEqual(job["status"], "completed"); self.assertIn("elapsed_ms", job)
        self.assertNotIn("argv", job)
        self.recorder.record_command.side_effect = RuntimeError("password=privatevalue " + str(self.home))
        code, result = self.record(episode_id="error"); self.assertEqual(code, 202)
        job = self.wait_job(result["job_id"])
        self.assertEqual(job["status"], "failed"); self.assertNotIn("privatevalue", json.dumps(job)); self.assertNotIn(str(self.home), json.dumps(job))
        self.recorder.record_command.side_effect = None
        for i in range(33):
            code, result = self.record(episode_id="history" + str(i)); self.assertEqual(code, 202)
            self.wait_job(result["job_id"])
        self.assertLessEqual(len(self.call("jobs")[1]["jobs"]), 32)

    def test_cancellation_probe_never_touches_host_after_cancel(self):
        event = threading.Event(); event.set()
        with patch("jizaihou.bridges.web_ui_signal_lab.NativeProcessVitalProbe.__init__", return_value=None):
            probe = _CancellationProbe(event)
        with patch("jizaihou.bridges.web_ui_signal_lab.NativeProcessVitalProbe.sample") as sample:
            with self.assertRaises(CancelledError): probe.sample(1, 0)
            sample.assert_not_called()

    def test_real_recorder_cancellation_reaps_mock_process_and_pipes(self):
        event = threading.Event(); event.set()
        proc = Mock(); proc.poll.return_value = None
        proc.stdin, proc.stdout, proc.stderr = io.BytesIO(), io.BytesIO(), io.BytesIO()
        with patch("jizaihou.bridges.web_ui_signal_lab.NativeProcessVitalProbe.__init__", return_value=None):
            probe = _CancellationProbe(event)
        with patch("jizaihou.signal.recorder.subprocess.Popen", return_value=proc), \
             patch.object(ScopeFlightRecorder, "_attach_job", return_value=None), \
             patch.object(probe, "_creation_time", return_value=None), \
             patch.object(ScopeFlightRecorder, "_stop", side_effect=lambda *a, **kw: setattr(proc.poll, "return_value", 0)) as stop:
            with self.assertRaises(CancelledError):
                ScopeFlightRecorder(probe=probe).record_command(["mock"], **self.meta)
            stop.assert_called_once(); proc.wait.assert_called_once()
        self.assertTrue(all(stream.closed for stream in (proc.stdin, proc.stdout, proc.stderr)))

    def test_bench_episode_metrics_are_bounded(self):
        def score(path, *, detector):
            for _ in range(205): detector.predict(self.bundle)
            return dict(elapsed_ms=1, within_budget=True)
        self.runner.run.side_effect = score
        code, result = self.call("bench", {}, reader=True)
        self.assertEqual(code, 200); self.assertEqual(len(result["episodes"]), 200)
        self.assertIn("phase", result["episodes"][0])

    def test_path_links_unknown_jobs_and_frontend(self):
        with patch.object(Path, "is_junction", lambda p: p == self.home / "signal_lab_corpus"):
            self.assertEqual(self.call("audit", {})[0], 400)
        self.assertEqual(self.call("jobs?job_id=missing")[0], 404)
        root = Path(__file__).parents[1] / "jizaihou/bridges/ui_assets/plugins"
        js = (root / "signal_lab.js").read_text(encoding="utf-8"); css = (root / "signal_lab.css").read_text(encoding="utf-8")
        self.assertNotRegex(js + css, r"innerHTML|\beval\s*\(|\bstyle\s*=|#[0-9a-fA-F]{3,8}\b|(?:rgb|hsl)a?\s*\(|data:|blob:")
        self.assertIn("var(--", css)
        for word in ("read_only", "signal-lab/audit", "signal-lab/bench", "signal-lab/record", "jobs/cancel", "AbortController"):
            self.assertIn(word, js)
