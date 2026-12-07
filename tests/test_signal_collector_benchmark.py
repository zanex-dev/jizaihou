"""三梯队采集与评分的离线回归；所有语料均在临时目录中。"""

from dataclasses import replace
import csv
import io
import json
import os
from pathlib import Path
from time import perf_counter
import tempfile
import unittest
from unittest.mock import Mock, patch

from jizaihou.signal.benchmark import (
    BaselineStubDetector, EpisodePrediction, SignalBenchmarkRunner,
)
from jizaihou.signal.collector import (
    CORPUS_MAX_BYTES, LOGHUB_2K_DATASETS, SignalCorpusCollector, parse_loghub_2k_pair,
)
from jizaihou.signal.recorder import ScopeFlightRecorder
from jizaihou.signal.sanitizer import SignalSanitizer
from jizaihou.signal.schema import (
    EpisodeBundle, EpisodeMeta, EpisodeTruth, LogLineEvent, ProcessPulseSample,
    SignalPhase, load_episode_bundle, save_episode_bundle,
)
from jizaihou.signal.targets import TIER_C_SCENARIOS


def episode(name="sample", *, tier="A", phase=SignalPhase.SETTLED_DONE,
            lines=("ready", "done"), settled=100, exit_code=0, windows=()):
    return EpisodeBundle(
        EpisodeMeta(name, tier, "dual", "fixture", "text", False, phase,
                    100, len(lines), "fixture"),
        (ProcessPulseSample(0, 1, True, 0, 0, 0, 0),
         ProcessPulseSample(100, 1, False, 0, 1, 0, 0, exit_code)),
        tuple(LogLineEvent(i, "stdout", text) for i, text in enumerate(lines)),
        EpisodeTruth(phase, exit_code, settled, deep_compute_windows=windows),
    )


def csv_labels(ids, templates=None):
    stream = io.StringIO()
    writer = csv.writer(stream)
    writer.writerow(("LineId", "Content", "EventId", "EventTemplate"))
    for i, event_id in enumerate(ids):
        writer.writerow((i + 1, f"message {i}", event_id,
                         templates[i] if templates else f"template {event_id}"))
    return stream.getvalue()


class ChildOnlyProbe:
    def sample(self, pid, ts_ms):
        return ProcessPulseSample(ts_ms, pid, True, 0, float(ts_ms), 0, 0)


class SignalCollectorTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="signal_corpus_test_")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.corpus = self.root / "corpus"
        self.collector = SignalCorpusCollector()

    def test_loghub_constants_and_parse_alignment(self):
        self.assertEqual(LOGHUB_2K_DATASETS, (
            "Windows", "Linux", "Apache", "Spark", "HDFS", "Proxifier", "Android",
            "BGL", "Hadoop", "HealthApp", "HPC", "Mac", "OpenSSH", "OpenStack", "Zookeeper",
        ))
        rows = csv_labels(["E1", "E2", "E1"], ["loaded <*> , ok", "started", "loaded <*> , ok"])
        # CSV 顺序不同也必须按 LineId 对齐。
        parts = rows.splitlines()
        bundle = parse_loghub_2k_pair("Linux", "loaded 1\nstarted\nloaded 2\n",
                                      "\n".join((parts[0], parts[3], parts[1], parts[2])))
        self.assertEqual(bundle.meta.tier, "B")
        self.assertEqual(bundle.meta.line_count, 3)
        self.assertFalse(bundle.pulses)
        self.assertEqual([r["EventId"] for r in bundle.truth.template_ground_truth], ["E1", "E2", "E1"])
        self.assertEqual(bundle.truth.template_ground_truth[0]["EventTemplate"], "loaded <*> , ok")

    def test_loghub_rejects_invalid_pairs(self):
        for raw, structured in (
            ("x\ny", csv_labels(["E1"])),
            ("x", "LineId,EventId,EventTemplate\n1,E1,x\n1,E1,x"),
            ("x", "LineId,EventId,EventTemplate\n2,E1,x"),
            ("x", "LineId,EventId,EventTemplate\nx,E1,x"),
            ("x", "LineId,EventId,EventTemplate\n1,,x"),
            ("x", "EventId,EventTemplate\nE1,x"),
            ("", csv_labels([])),
        ):
            with self.subTest(raw=raw, structured=structured):
                with self.assertRaises(ValueError):
                    parse_loghub_2k_pair("Linux", raw, structured)
        with self.assertRaises(ValueError):
            parse_loghub_2k_pair("../unknown", "x", csv_labels(["E1"]))

    def test_loghub_sanitizes_labels_and_raw_lines(self):
        sanitizer = SignalSanitizer(extra_secrets=["fixture-secret"])
        bundle = parse_loghub_2k_pair("Linux", "Bearer fakecredential fixture-secret",
                                      csv_labels(["E1"], ["fixture-secret"]), sanitizer=sanitizer)
        self.assertEqual(bundle.truth.template_ground_truth[0]["EventTemplate"], "[REDACTED]")
        self.assertEqual(sanitizer.audit_clean_room(bundle), [])
        self.assertNotIn("fakecredential", bundle.logs[0].raw_line)

    @patch("jizaihou.signal.collector.urlopen", side_effect=AssertionError("单测禁止联网"))
    def test_tier_b_prefers_local_and_defaults_offline(self, network):
        source = self.root / "loghub" / "Linux"
        source.mkdir(parents=True)
        (source / "Linux_2k.log").write_text("message 1\nmessage 2\n", encoding="utf-8")
        (source / "Linux_2k.log_structured.csv").write_text(csv_labels(["E1", "E1"]), encoding="utf-8")
        paths = self.collector.collect_tier_b(self.corpus, source_dir=source.parent,
                                               datasets=["Linux"], download=True)
        self.assertEqual(len(paths), 1)
        self.assertEqual(load_episode_bundle(paths[0]).meta.software, "Linux")
        with self.assertRaises(FileNotFoundError):
            self.collector.collect_tier_b(self.corpus, datasets=["Apache"])
        network.assert_not_called()
        for names in (["Linux", "Linux"], ["../Linux"]):
            with self.assertRaises(ValueError):
                self.collector.collect_tier_b(self.corpus, datasets=names)

    def test_tier_b_optional_download_is_bounded_and_mocked(self):
        log = Mock()
        log.__enter__ = Mock(return_value=Mock(read=Mock(return_value=b"hello\n")))
        log.__exit__ = Mock(return_value=False)
        structured = Mock()
        structured.__enter__ = Mock(return_value=Mock(read=Mock(return_value=csv_labels(["E1"]).encode())))
        structured.__exit__ = Mock(return_value=False)
        with patch("jizaihou.signal.collector.urlopen", side_effect=[log, structured]) as network:
            paths = self.collector.collect_tier_b(self.corpus, datasets=["Linux"], download=True, timeout_sec=3)
        self.assertEqual(len(paths), 1)
        self.assertEqual(network.call_count, 2)
        self.assertEqual(network.call_args.kwargs["timeout"], 3)
        self.assertIn("/logpai/loghub/master/Linux/Linux_2k.log_structured.csv", network.call_args.args[0])
        log.__enter__.return_value.read.assert_called_once_with(10_000_001)

    def test_fast_tier_c_records_all_25_real_child_targets(self):
        collector = SignalCorpusCollector(recorder=ScopeFlightRecorder(probe=ChildOnlyProbe()))
        paths = collector.collect_tier_c(self.corpus, fast=True)
        self.assertEqual(len(paths), 25)
        self.assertEqual(len(set(paths)), 25)
        observed = {}
        for path in paths:
            bundle = load_episode_bundle(path)
            scenario = bundle.truth.key_variables["scenario"]
            observed[scenario] = observed.get(scenario, 0) + 1
            self.assertTrue(bundle.pulses)
            self.assertTrue(bundle.logs)
            self.assertEqual(path.parent.name, "tier_c")
            if scenario == "stdin_blocked_yield":
                self.assertEqual(bundle.truth.final_phase, SignalPhase.BLOCKED_YIELD)
                self.assertTrue(bundle.truth.key_variables["timed_out"])
            elif scenario == "silent_stall_hang":
                self.assertEqual(bundle.truth.final_phase, SignalPhase.STALLED_DRIFT)
            elif scenario == "multiline_crash_traceback":
                self.assertNotEqual(bundle.truth.exit_code, 0)
                self.assertIn("Traceback", "".join(line.raw_line for line in bundle.logs))
            elif scenario == "deep_compute_settle":
                self.assertTrue(bundle.truth.deep_compute_windows)
        self.assertEqual(observed, dict.fromkeys(TIER_C_SCENARIOS, 5))
        audit = collector.audit_corpus(self.corpus)
        self.assertTrue(audit["ok"], audit)
        self.assertEqual(audit["counts"], {"A": 0, "B": 0, "C": 25})
        report = SignalBenchmarkRunner().run(self.corpus)
        self.assertEqual(report.episode_count, 25)
        self.assertEqual(report.support["crash_stall"], 10)
        self.assertEqual(report.support["blocked"], 5)
        self.assertLess(report.elapsed_ms, 2000)
        self.assertTrue(report.within_budget)

    def test_tier_a_whitelist_commands_with_mock_recorder(self):
        recorder = Mock()
        recorder.record_command.side_effect = lambda argv, **kw: episode(kw["episode_id"])
        collector = SignalCorpusCollector(recorder=recorder)
        with patch("jizaihou.signal.collector.shutil.which", side_effect=lambda name: name):
            result = collector.collect_tier_a_commands(self.corpus, fast=True)
        self.assertEqual(len(result["collected"]), 7)
        self.assertEqual(result["skipped"], [])
        calls = recorder.record_command.call_args_list
        ffmpeg = calls[0].args[0]
        self.assertIn("-nostdin", ffmpeg)
        self.assertIn("testsrc=duration=1", ffmpeg)
        self.assertEqual(ffmpeg[-3:], ["-f", "null", "-"])
        unittest_argv = calls[-2].args[0]
        self.assertEqual(unittest_argv[1:5], ["-m", "unittest", "discover", "-s"])
        self.assertIn("engine_done", calls[-1].args[0][-1])
        self.assertTrue(all(call.kwargs["stdin_text"] == "" for call in calls))
        self.assertTrue(collector.audit_corpus(self.corpus)["ok"])

    def test_missing_optional_commands_are_reported(self):
        recorder = Mock()
        recorder.record_command.side_effect = lambda argv, **kw: episode(kw["episode_id"])
        with patch("jizaihou.signal.collector.shutil.which", return_value=None):
            result = SignalCorpusCollector(recorder=recorder).collect_tier_a_commands(self.corpus)
        self.assertEqual(len(result["collected"]), 2)
        self.assertEqual(len(result["skipped"]), 5)

    def test_explicit_tier_a_log_import_is_sanitized_and_not_overwritten(self):
        log = self.root / "explicit.log"
        log.write_text("Bearer fakecredential\njob done\n", encoding="utf-8")
        spec = dict(log_path=log, episode_id="imported", track="log", software="fixture",
                    log_format="text", expected_phase=SignalPhase.SETTLED_DONE)
        paths = self.collector.ingest_tier_a_logs(self.corpus, [spec])
        self.assertEqual(len(paths), 1)
        bundle = load_episode_bundle(paths[0])
        self.assertEqual(bundle.meta.tier, "A")
        self.assertNotIn("fakecredential", paths[0].read_text(encoding="utf-8"))
        self.assertTrue(self.collector.audit_corpus(self.corpus)["ok"])
        with self.assertRaises(FileExistsError):
            self.collector.ingest_tier_a_logs(self.corpus, [spec])
        with self.assertRaises(ValueError):
            self.collector.ingest_tier_a_logs(self.corpus, [dict(spec, out_dir=self.root)])

    def test_audit_counts_schema_leaks_and_size(self):
        for tier in "ABC":
            save_episode_bundle(episode(tier=tier), self.corpus / f"tier_{tier.lower()}" / "sample.json")
        audit = self.collector.audit_corpus(self.corpus)
        self.assertEqual(audit["counts"], dict.fromkeys("ABC", 1))
        self.assertEqual(audit["line_count"], 6)
        self.assertTrue(audit["ok"])
        path = self.corpus / "tier_a" / "sample.json"
        save_episode_bundle(episode(lines=("Bearer fakecredential",)), path)
        audit = self.collector.audit_corpus(self.corpus)
        self.assertFalse(audit["clean_room_valid"])
        self.assertNotIn("fakecredential", str(audit))
        path.write_text("{}", encoding="utf-8")
        self.assertFalse(self.collector.audit_corpus(self.corpus)["schema_valid"])
        path.write_text(" " * CORPUS_MAX_BYTES, encoding="utf-8")
        audit = self.collector.audit_corpus(self.corpus)
        self.assertFalse(audit["under_size_limit"])
        self.assertFalse(audit["ok"])

    def test_audit_rejects_mismatched_tier_and_unexpected_files(self):
        path = self.corpus / "tier_c" / "sample.json"
        save_episode_bundle(episode(), path)
        self.assertFalse(self.collector.audit_corpus(self.corpus)["schema_valid"])
        path.with_suffix(".txt").write_text("unexpected", encoding="utf-8")
        self.assertFalse(self.collector.audit_corpus(self.corpus)["schema_valid"])

    def test_json_escapes_are_audited_as_semantic_text(self):
        lines = ("\\".join(("", "Device", "HarddiskVolumeShadowCopy2", "Users", "default", "ntuser.dat")),
                 "/".join(("C:", "Users", "")) + "\n")
        bundle = self.collector.sanitizer.sanitize_bundle(episode(lines=lines))
        path = save_episode_bundle(bundle, self.corpus / "tier_a" / "sample.json")
        self.assertTrue(self.collector.audit_corpus(self.corpus)["ok"])
        # 磁盘篡改仍须检测真实字符串、JSON 转义凭据和嵌套键。
        for secret in ("ghp_diskSecret", "\\".join(("E:", "Users", "example", "file"))):
            with self.subTest(secret=secret):
                dirty = replace(bundle, truth=replace(bundle.truth, key_variables={secret: "value"}))
                save_episode_bundle(dirty, path)
                audit = self.collector.audit_corpus(self.corpus)
                self.assertFalse(audit["clean_room_valid"])
                self.assertNotIn(secret, str(audit))
        save_episode_bundle(episode(lines=("ghp_diskSecret",)), path)
        path.write_text(path.read_text(encoding="utf-8").replace("ghp_", "\\u0067hp_"), encoding="utf-8")
        self.assertFalse(self.collector.audit_corpus(self.corpus)["clean_room_valid"])
        path.write_text('{"unknown": "Bearer diskSecret"}', encoding="utf-8")
        audit = self.collector.audit_corpus(self.corpus)
        self.assertFalse(audit["schema_valid"])
        self.assertFalse(audit["clean_room_valid"])
        path.write_text('{ broken ghp_diskSecret', encoding="utf-8")
        self.assertFalse(self.collector.audit_corpus(self.corpus)["clean_room_valid"])

    def test_download_limit_is_independent_of_corpus_limit(self):
        from jizaihou.signal import LOGHUB_MAX_FILE_BYTES
        self.assertEqual(LOGHUB_MAX_FILE_BYTES, 10_000_000)
        self.assertEqual(CORPUS_MAX_BYTES, 30_000_000)
        response = Mock()
        response.__enter__ = Mock(return_value=Mock(read=Mock(return_value=b"x" * (LOGHUB_MAX_FILE_BYTES + 1))))
        response.__exit__ = Mock(return_value=False)
        with patch("jizaihou.signal.collector.urlopen", return_value=response):
            with self.assertRaises(ValueError):
                self.collector.collect_tier_b(self.corpus, datasets=["Linux"], download=True)
        response.__enter__.return_value.read.assert_called_once_with(LOGHUB_MAX_FILE_BYTES + 1)


class SignalBenchmarkTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="signal_benchmark_test_")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def save(self, bundle):
        save_episode_bundle(bundle, self.root / f"tier_{str(bundle.meta.tier).lower()}" / f"{bundle.meta.episode_id}.json")

    def test_four_metric_groups_with_known_predictions_and_hidden_truth(self):
        self.save(parse_loghub_2k_pair("Linux", "a 1\na 2\nb\nb", csv_labels(["E1", "E1", "E2", "E2"])))
        self.save(episode("settled", windows=((0, 50),)))
        self.save(episode("blocked", lines=("input required",), phase=SignalPhase.BLOCKED_YIELD, settled=None))
        self.save(episode("crashed", lines=("Traceback",), exit_code=1))
        self.save(episode("stalled", lines=("waiting",), phase=SignalPhase.STALLED_DRIFT, settled=None))

        class Detector:
            def predict(inner, observation):
                self.assertEqual(observation.truth, EpisodeTruth(SignalPhase.STREAMING))
                self.assertEqual(observation.meta.expected_phase, SignalPhase.STREAMING)
                self.assertEqual(observation.meta.episode_id, "observation")
                lines = tuple(event.raw_line for event in observation.logs)
                if len(lines) == 4:
                    return EpisodePrediction(template_ids=("x", "x", "y", "y"), cold_start_sketch="ok")
                if lines[0] == "input required":
                    return EpisodePrediction(SignalPhase.BLOCKED_YIELD)
                if lines[0] in {"Traceback", "waiting"}:
                    return EpisodePrediction(SignalPhase.STALLED_DRIFT)
                return EpisodePrediction(SignalPhase.SETTLED_DONE, 125, cold_start_sketch="sketch")

        report = SignalBenchmarkRunner().run(self.root, Detector())
        self.assertEqual(report.template_compression_ratio, 2)
        self.assertEqual(report.grouping_f1, 1)
        # 非零崩溃只计入 crash_stall，两个评分集合互斥。
        self.assertEqual(report.support["settled"], 1)
        self.assertEqual(report.support["crash_stall"], 2)
        self.assertEqual(report.settle_capture_accuracy, 1)
        self.assertEqual(report.settle_median_latency_ms, 25)
        self.assertEqual(report.deep_compute_false_positive_rate, 0)
        self.assertEqual(report.blocked_yield_recall, 1)
        self.assertEqual(report.crash_stall_recall, 1)
        self.assertEqual(report.cold_start_sketch_max_tokens, 6)
        self.assertTrue(report.within_budget)
        self.assertLess(report.elapsed_ms, 2000)

    def test_pairwise_f1_partial_errors_and_missing_templates(self):
        self.save(parse_loghub_2k_pair("Linux", "a\na\nb\nb", csv_labels(["E1", "E1", "E2", "E2"])))
        detector = Mock()
        detector.predict.return_value = EpisodePrediction(template_ids=("x", "x", "x", "x"))
        report = SignalBenchmarkRunner().run(self.root, detector)
        self.assertEqual(report.template_compression_ratio, 4)
        self.assertEqual(report.grouping_f1, 0.5)
        detector.predict.return_value = EpisodePrediction()
        self.assertEqual(SignalBenchmarkRunner().run(self.root, detector).grouping_f1, 0)

    def test_deep_compute_false_positive_and_settle_miss(self):
        self.save(episode(windows=((0, 50), (60, 80))))
        detector = Mock()
        detector.predict.return_value = EpisodePrediction(SignalPhase.SETTLED_DONE, 10)
        report = SignalBenchmarkRunner(settle_tolerance_ms=20).run(self.root, detector)
        self.assertEqual(report.deep_compute_false_positive_rate, 0.5)
        self.assertEqual(report.settle_capture_accuracy, 0)
        self.assertEqual(report.settle_median_latency_ms, -90)

    def test_empty_support_is_zero_and_budget_is_measured(self):
        with patch("jizaihou.signal.benchmark.perf_counter", side_effect=[0, 3]):
            report = SignalBenchmarkRunner().run(self.root)
        self.assertEqual(report.episode_count, 0)
        self.assertEqual(report.grouping_f1, 0)
        self.assertEqual(report.settle_capture_accuracy, 0)
        self.assertIsNone(report.settle_median_latency_ms)
        self.assertFalse(report.within_budget)
        self.assertEqual(report.elapsed_ms, 3000)

    def test_rejects_dirty_corpus_and_invalid_predictions(self):
        self.save(episode(lines=("Bearer fakecredential",)))
        detector = Mock()
        with self.assertRaises(ValueError):
            SignalBenchmarkRunner().run(self.root, detector)
        detector.predict.assert_not_called()
        self.save(episode())
        for prediction in (
            None, EpisodePrediction(template_ids=("one",)),
            EpisodePrediction(settled_at_ms=-1), EpisodePrediction(final_phase="invalid"),
        ):
            detector.predict.return_value = prediction
            with self.subTest(prediction=prediction):
                with self.assertRaises((ValueError, TypeError)):
                    SignalBenchmarkRunner().run(self.root, detector)

    def test_baseline_uses_observed_exit_and_log_text(self):
        detector = BaselineStubDetector()
        prediction = detector.predict(episode(lines=("frame 1", "frame 2")))
        self.assertEqual(prediction.final_phase, SignalPhase.SETTLED_DONE)
        self.assertEqual(len(set(prediction.template_ids)), 1)
        self.assertEqual(detector.predict(episode(exit_code=2)).final_phase, SignalPhase.STALLED_DRIFT)
        blocked = episode(lines=("input required",))
        blocked = replace(blocked, pulses=())
        self.assertEqual(detector.predict(blocked).final_phase, SignalPhase.BLOCKED_YIELD)

    def test_blank_lines_have_stable_nonempty_templates(self):
        bundle = episode(lines=("", " \t\r\n", "frame 12"))
        self.assertEqual(BaselineStubDetector().predict(bundle).template_ids,
                         ("<EMPTY>", "<EMPTY>", "frame <*>"))
        self.save(bundle)
        self.assertTrue(SignalBenchmarkRunner().run(self.root).within_budget)

    def test_large_corpus_is_read_once_and_finishes_within_budget(self):
        # 70 组、33,695 行；同时覆盖超过旧 10 MB 红线的缩进 JSON。
        for i in range(70):
            count = 482 if i < 25 else 481
            lines = tuple("worker event " + str(j) + " " + "x" * 330 if j % 20 else ""
                          for j in range(count))
            bundle = episode(f"fixture_{i}", tier="A" if i < 30 else "B" if i < 45 else "C", lines=lines)
            labels = [{"EventId": "E1", "EventTemplate": "worker event <*>"} for _ in lines]
            self.save(replace(bundle, truth=replace(bundle.truth, template_ground_truth=labels)))
        self.assertGreater(sum(path.stat().st_size for path in self.root.rglob("*.json")), 10_000_000)
        real_read = Path.read_text
        reads = []

        def read(path, *args, **kwargs):
            reads.append(path)
            return real_read(path, *args, **kwargs)

        budget_ms = 5000 if os.environ.get("CI") else 2000
        started = perf_counter()
        with patch.object(Path, "read_text", read), patch("jizaihou.signal.schema.json.loads", wraps=json.loads) as parse:
            report = SignalBenchmarkRunner(budget_ms=budget_ms).run(self.root)
        self.assertEqual(parse.call_count, 70)
        self.assertEqual(len(reads), 70)
        self.assertEqual(len(set(reads)), 70)
        self.assertEqual(report.episode_count, 70)
        self.assertEqual(report.support["templates"], 33_695)
        self.assertTrue(report.within_budget, report.elapsed_ms)
        self.assertLess(perf_counter() - started, budget_ms / 1000)

    def test_bad_or_oversize_corpus_never_calls_detector(self):
        self.save(episode())
        path = self.root / "tier_a" / "sample.json"
        for payload in ("{", " " * CORPUS_MAX_BYTES):
            path.write_text(payload, encoding="utf-8")
            detector = Mock()
            with self.assertRaises(ValueError):
                SignalBenchmarkRunner().run(self.root, detector)
            detector.predict.assert_not_called()


if __name__ == "__main__":
    unittest.main()
