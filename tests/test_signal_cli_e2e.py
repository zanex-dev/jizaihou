"""信号 CLI 的离线端到端回归；所有产物均写入临时目录。"""

from contextlib import redirect_stdout
from io import StringIO
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import jizaihou
from jizaihou.cli import main
from jizaihou.signal import load_episode_bundle


class SignalCliE2ETests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory(prefix="signal_cli_")
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.corpus = self.root / "corpus"

    def run_cli(self, *args):
        output = StringIO()
        with patch("jizaihou.cli.JizaiEngine") as engine, redirect_stdout(output):
            code = main(["signal", *args, "--corpus", str(self.corpus)])
        engine.assert_not_called()
        return code, json.loads(output.getvalue())

    def metadata(self, episode_id):
        return ["--episode-id", episode_id, "--track", "dual",
                "--software", "python", "--log-format", "text"]

    def test_ingest_observed_exit_code_and_clock(self):
        path = self.root / "export.log"
        path.write_text('{"ts_ms":200}\n{"ts_ms":3300}\n', encoding="utf-8")
        code, data = self.run_cli("ingest", str(path), *self.metadata("export"),
                                  "--expected-phase", "STALLED_DRIFT", "--exit-code", "7")
        self.assertEqual(code, 0)
        self.assertEqual(data["truth"]["exit_code"], 7)
        self.assertEqual(data["truth"]["key_variables"]["time_basis"], "ts_ms")
        self.assertEqual(data["meta"]["duration_ms"], 3100)

    def test_public_exports(self):
        import jizaihou.signal as signal

        names = ("ScopeFlightRecorder", "NativeProcessVitalProbe", "ProcessVitalProbe",
                 "SignalCorpusCollector", "SignalBenchmarkRunner", "BenchmarkReport",
                 "EpisodePrediction", "SignalAlgorithmProtocol", "BaselineStubDetector",
                 "TIER_C_SCENARIOS", "build_target_spec", "LOGHUB_2K_DATASETS",
                 "CORPUS_MAX_BYTES", "parse_loghub_2k_pair", "corpus_episode_paths")
        for name in signal.__all__:
            self.assertIs(getattr(jizaihou, name), getattr(signal, name), name)
            self.assertIn(name, jizaihou.__all__)
        for name in names:
            self.assertIn(name, signal.__all__)
        self.assertEqual(jizaihou.__all__, sorted(jizaihou.__all__))

    def test_record_subprocess_preserves_child_options_and_json_stdout(self):
        result = subprocess.run(
            [sys.executable, "-m", "jizaihou.cli", "signal", "record",
             *self.metadata("recorded"), "--corpus", str(self.corpus), "--timeout", "5",
             "--", sys.executable, "-u", "-c",
             "import sys; print('done'); print('detail', file=sys.stderr); print(sys.argv[1:])",
             "--fast", "--tier", "C"],
            capture_output=True, text=True, encoding="utf-8", timeout=15,
            env=dict(os.environ, PYTHONIOENCODING="utf-8"),
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        payload = json.loads(result.stdout)
        self.assertEqual(payload["meta"]["episode_id"], "recorded")
        self.assertEqual(payload["meta"]["tier"], "A")
        bundle = load_episode_bundle(self.corpus / "tier_a" / "recorded.json")
        self.assertEqual(bundle.truth.exit_code, 0)
        self.assertTrue(any("--fast" in line.raw_line for line in bundle.logs))
        self.assertEqual({line.stream for line in bundle.logs}, {"stdout", "stderr"})

    def test_ingest_then_audit_and_bench(self):
        log = self.root / "service.log"
        log.write_text("input required>\n", encoding="utf-8")
        code, payload = self.run_cli(
            "ingest", str(log), *self.metadata("imported"), "--tier", "B",
            "--expected-phase", "BLOCKED_YIELD", "--long-lived",
        )
        self.assertEqual(code, 0)
        self.assertTrue(payload["meta"]["long_lived"])
        self.assertEqual(payload["truth"]["final_phase"], "BLOCKED_YIELD")
        self.assertTrue((self.corpus / "tier_b" / "imported.json").is_file())
        code, audit = self.run_cli("audit")
        self.assertEqual(code, 0)
        self.assertTrue(audit["ok"])
        self.assertEqual(audit["counts"], {"A": 0, "B": 1, "C": 0})
        code, report = self.run_cli("bench")
        self.assertEqual(code, 0)
        self.assertEqual(report["episode_count"], 1)
        for metric in ("grouping_f1", "settle_capture_accuracy", "blocked_yield_recall",
                       "cold_start_sketch_max_tokens", "deep_compute_false_positive_rate"):
            self.assertIn(metric, report)

    def test_collect_c_runs_all_controlled_targets(self):
        code, payload = self.run_cli("collect-c", "--fast")
        self.assertEqual(code, 0)
        self.assertEqual(len(payload["collected"]), 25)
        code, audit = self.run_cli("audit")
        self.assertEqual(code, 0, audit)
        self.assertEqual(audit["counts"]["C"], 25)
        code, report = self.run_cli("bench")
        self.assertEqual(code, 0)
        self.assertEqual(report["episode_count"], 25)
        for path in (self.corpus / "tier_c").glob("*.json"):
            bundle = load_episode_bundle(path)
            self.assertFalse(any("RuntimeWarning" in line.raw_line for line in bundle.logs))

    def test_bench_detector_selection(self):
        for selection in ((), ('--detector', 'joint'), ('--detector', 'baseline')):
            code, report = self.run_cli('bench', *selection)
            self.assertEqual(code, 0)
            self.assertEqual(report['episode_count'], 0)
            self.assertIn('within_budget', report)
        with patch('jizaihou.signal.JointSignalDetector') as joint:
            self.run_cli('bench')
        joint.assert_called_once_with()
        with patch('jizaihou.signal.BaselineStubDetector') as baseline:
            self.run_cli('bench', '--detector', 'baseline')
        baseline.assert_called_once_with()

    def test_collect_b_offline_csv_selection(self):
        source = self.root / "source"
        source.mkdir()
        (source / "Apache_2k.log").write_text("ready 1\nready 2\n", encoding="utf-8")
        (source / "Apache_2k.log_structured.csv").write_text(
            "LineId,EventId,EventTemplate\n1,E1,ready <*>\n2,E1,ready <*>\n",
            encoding="utf-8",
        )
        with patch("jizaihou.signal.collector.urlopen") as network:
            code, payload = self.run_cli("collect-b", "--source-dir", str(source),
                                         "--datasets", " Apache ")
        network.assert_not_called()
        self.assertEqual(code, 0)
        self.assertEqual(len(payload["collected"]), 1)
        code, report = self.run_cli("bench")
        self.assertEqual(code, 0)
        self.assertEqual(report["support"]["templates"], 2)

    def test_collect_b_download_flag(self):
        with patch("jizaihou.signal.SignalCorpusCollector.collect_tier_b", return_value=[]) as collect:
            code, _ = self.run_cli("collect-b", "--download", "--datasets", "Apache,Linux")
        self.assertEqual(code, 0)
        self.assertTrue(collect.call_args.kwargs["download"])
        self.assertEqual(collect.call_args.kwargs["datasets"], ["Apache", "Linux"])

    def test_collect_a_portable_commands_and_explicit_ingest(self):
        log = self.root / "engine.log"
        log.write_text("engine ready\n", encoding="utf-8")
        spec = self.root / "ingest.json"
        spec.write_text(json.dumps([{
            "log_path": str(log), "episode_id": "engine_log", "track": "log",
            "software": "engine", "log_format": "text", "expected_phase": "STREAMING",
            "long_lived": True,
        }]), encoding="utf-8")
        with patch("jizaihou.signal.collector.shutil.which", return_value=None):
            code, payload = self.run_cli("collect-a", "--fast", "--ingest-spec", str(spec))
        self.assertEqual(code, 0)
        self.assertEqual(len(payload["collected"]), 3)
        self.assertEqual(len(payload["skipped"]), 5)
        code, audit = self.run_cli("audit")
        self.assertEqual(code, 0, audit)
        self.assertEqual(audit["counts"]["A"], 3)

    def test_audit_and_bench_reject_corruption_and_leaks(self):
        folder = self.corpus / "tier_a"
        folder.mkdir(parents=True)
        broken = folder / "broken.json"
        broken.write_text("{}", encoding="utf-8")
        code, audit = self.run_cli("audit")
        self.assertEqual(code, 1)
        self.assertFalse(audit["schema_valid"])
        code, payload = self.run_cli("bench")
        self.assertEqual(code, 1)
        self.assertFalse(payload["ok"])
        # 拼接测试文本，避免仓库中出现宿主路径或私有包导入。
        leak = "C:" + "/".join(("", "Users", "example", "private.log"))
        broken.write_text(json.dumps({"leak": leak}), encoding="utf-8")
        code, audit = self.run_cli("audit")
        self.assertEqual(code, 1)
        self.assertFalse(audit["clean_room_valid"])

    def test_invalid_inputs_return_json_and_nonzero(self):
        for args in (("collect-b", "--datasets", "invalid"),
                     ("ingest", str(self.root / "missing.log"), *self.metadata("missing"),
                      "--expected-phase", "STREAMING")):
            with self.subTest(args=args):
                code, payload = self.run_cli(*args)
                self.assertEqual(code, 1)
                self.assertFalse(payload["ok"])
                self.assertIn("error", payload)

    def test_home_controls_default_corpus_without_engine(self):
        output = StringIO()
        with patch("jizaihou.cli.JizaiEngine") as engine, redirect_stdout(output):
            code = main(["--home", str(self.root), "signal", "audit"])
        engine.assert_not_called()
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(output.getvalue())["episode_count"], 0)
        self.assertFalse((self.root / "jizaihou.sqlite3").exists())


if __name__ == "__main__":
    unittest.main()
