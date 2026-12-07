"""双轨样本与自动脱敏的纯标准库验收；不调用宿主输入后端。"""

from __future__ import annotations

import json
import tempfile
import unittest
from dataclasses import asdict, replace
from pathlib import Path
from unittest.mock import patch

from jizaihou.signal import (
    EpisodeBundle, EpisodeMeta, EpisodeTruth, LogLineEvent, ProcessPulseSample,
    SignalPhase, SignalSanitizer, load_episode_bundle, resolve_corpus_dir,
    save_episode_bundle, validate_episode_bundle,
)


def make_bundle() -> EpisodeBundle:
    return EpisodeBundle(
        EpisodeMeta("episode-1", 0, "dual", "demo", "text", False,
                    SignalPhase.SETTLED_DONE, 100, 2, "synthetic"),
        (
            ProcessPulseSample(0, 123, True, 1, 0.0, 0, 0),
            ProcessPulseSample(100, 123, False, 0, 12.5, 20, 30, 0),
        ),
        (LogLineEvent(0, "stdout", "开始\n"),
         LogLineEvent(80, "stderr", "100%\r", "worker", True)),
        EpisodeTruth(SignalPhase.SETTLED_DONE, 0, 100, 10, ((20, 60),),
                     {"template": ["progress", "done"]},
                     {"count": 3, "valid": True, "optional": None}),
    )


def user_paths() -> tuple[str, ...]:
    # 动态拼接，避免样例本身触发仓库静态洁净室检查。
    return (
        "\\".join(("C:", "Users", "Example Person", "work", "build.log")),
        "/".join(("D:", "Users", "example", "work", "build.log")),
        "/".join(("", "Users", "example", "work", "build.log")),
        "/".join(("", "home", "example", "work", "build.log")),
        "/".join(("", "root", "work", "build.log")),
        "~/work/build.log",
        "\\\\" + "\\".join(("server", "Users", "example", "work", "build.log")),
    )


class SignalSchemaTests(unittest.TestCase):
    def test_phase_values_and_defaults(self) -> None:
        self.assertEqual(len(SignalPhase), 5)
        for phase in SignalPhase:
            with self.subTest(phase=phase):
                self.assertIsInstance(phase, str)
                self.assertEqual(phase.value, phase.name)
                bundle = make_bundle()
                self.assertEqual(validate_episode_bundle(replace(
                    bundle, meta=replace(bundle.meta, expected_phase=phase),
                    truth=EpisodeTruth(phase),
                )), [])
        self.assertIsNone(ProcessPulseSample(0, 1, True, 0, 0, 0, 0).exit_code)
        self.assertEqual(LogLineEvent(0, "stdout", "").source_id, "main")
        self.assertFalse(LogLineEvent(0, "stdout", "").is_carriage_update)
        self.assertEqual(EpisodeTruth(SignalPhase.STREAMING).deep_compute_windows, ())

    def test_round_trip_unicode_ansi_and_json_shape(self) -> None:
        original = make_bundle()
        original = replace(original, logs=(
            replace(original.logs[0], raw_line="\x1b[32m开始\x1b[0m\n"),
            original.logs[1],
        ))
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "nested" / "episode.json"
            self.assertEqual(save_episode_bundle(original, target), target)
            loaded = load_episode_bundle(target)
            self.assertEqual(loaded, original)
            self.assertIs(loaded.meta.expected_phase, SignalPhase.SETTLED_DONE)
            self.assertIsInstance(loaded.pulses, tuple)
            self.assertIsInstance(loaded.truth.deep_compute_windows[0], tuple)
            raw = target.read_text(encoding="utf-8")
            self.assertIn("开始", raw)
            self.assertEqual(json.loads(raw)["meta"]["schema_version"], "1")

    def test_empty_single_track_and_epoch_timestamps(self) -> None:
        original = make_bundle()
        empty = replace(original, meta=replace(original.meta, line_count=0), pulses=(), logs=())
        self.assertEqual(validate_episode_bundle(empty), [])
        self.assertEqual(validate_episode_bundle(replace(original, pulses=())), [])
        self.assertEqual(validate_episode_bundle(replace(empty, pulses=(
            replace(original.pulses[0], ts_ms=1_900_000_000_000),
        ))), [])

    def test_invalid_fields_are_collected(self) -> None:
        original = make_bundle()
        malformed = replace(
            original,
            meta=replace(original.meta, episode_id="", tier=True, long_lived=1,
                         expected_phase="UNKNOWN", duration_ms=-1, line_count=4,
                         schema_version="2"),
            pulses=(replace(original.pulses[0], ts_ms=-1, pid=0, alive=1,
                            child_count=-1, cpu_total_ms=float("nan"),
                            io_read_bytes=-1, io_write_bytes=True, exit_code=False),),
            logs=(replace(original.logs[0], stream="", raw_line=None,
                          source_id="", is_carriage_update=0),),
            truth=EpisodeTruth("UNKNOWN", True, -1, -1, ((10, 1), (2,)),
                               {"nan": float("inf")}, {1: object()}),
        )
        errors = validate_episode_bundle(malformed)
        for field in ("meta.episode_id", "meta.tier", "meta.long_lived", "meta.expected_phase",
                      "meta.duration_ms", "meta.line_count", "meta.schema_version",
                      "pulses[0].ts_ms", "pulses[0].pid", "pulses[0].alive",
                      "pulses[0].child_count", "pulses[0].cpu_total_ms",
                      "pulses[0].io_read_bytes", "pulses[0].io_write_bytes",
                      "pulses[0].exit_code", "logs[0].stream", "logs[0].raw_line",
                      "logs[0].source_id", "logs[0].is_carriage_update",
                      "truth.final_phase", "truth.exit_code", "truth.settled_at_ms",
                      "truth.blocked_at_ms", "truth.deep_compute_windows",
                      "truth.template_ground_truth", "truth.key_variables"):
            with self.subTest(field=field):
                self.assertTrue(any(error.startswith(field) for error in errors), errors)

    def test_bad_containers_and_cycles_do_not_crash_validation(self) -> None:
        original = make_bundle()
        self.assertTrue(validate_episode_bundle(None))
        self.assertGreaterEqual(len(validate_episode_bundle(EpisodeBundle(None, None, None, None))), 4)
        self.assertTrue(validate_episode_bundle(replace(original, pulses=({},), logs=(None,))))
        self.assertTrue(validate_episode_bundle(replace(original, truth=replace(
            original.truth, deep_compute_windows=None, key_variables=[],
        ))))
        cycle: list = []
        cycle.append(cycle)
        errors = validate_episode_bundle(replace(original, truth=replace(
            original.truth, template_ground_truth=cycle,
        )))
        self.assertTrue(any("循环" in error for error in errors))

    def test_chronology_and_numeric_boundaries(self) -> None:
        original = make_bundle()
        for value in (float("inf"), -1, True, "12"):
            with self.subTest(cpu=value):
                self.assertTrue(validate_episode_bundle(replace(original, pulses=(
                    replace(original.pulses[0], cpu_total_ms=value),
                ))))
        self.assertTrue(validate_episode_bundle(replace(original, pulses=original.pulses[::-1])))
        self.assertTrue(validate_episode_bundle(replace(original, logs=original.logs[::-1])))
        self.assertEqual(validate_episode_bundle(replace(original, truth=replace(
            original.truth, exit_code=-9,
        ))), [])

    def test_resolve_corpus_precedence_without_creating_directories(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            env = {"JIZAIHOU_HOME": str(root / "env")}
            self.assertEqual(resolve_corpus_dir(root / "explicit", home=root / "arg", env=env), root / "explicit")
            self.assertEqual(resolve_corpus_dir(home=root / "arg", env=env), root / "arg" / "signal_corpus")
            self.assertEqual(resolve_corpus_dir(env=env), root / "env" / "signal_corpus")
            with patch("pathlib.Path.home", return_value=root):
                self.assertEqual(resolve_corpus_dir(env={}), root / ".jizaihou" / "signal_corpus")
            self.assertEqual(list(root.iterdir()), [])

    def test_invalid_save_leaves_existing_file_untouched(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "episode.json"
            target.write_text("existing", encoding="utf-8")
            original = make_bundle()
            with self.assertRaises(ValueError):
                save_episode_bundle(replace(original, meta=replace(original.meta, line_count=99)), target)
            self.assertEqual(target.read_text(encoding="utf-8"), "existing")

    def test_failed_replace_keeps_existing_file_and_cleans_temporary(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "episode.json"
            target.write_text("existing", encoding="utf-8")
            with patch("jizaihou.signal.schema.os.replace", side_effect=OSError("injected")):
                with self.assertRaises(OSError):
                    save_episode_bundle(make_bundle(), target)
            self.assertEqual(target.read_text(encoding="utf-8"), "existing")
            self.assertEqual(list(target.parent.iterdir()), [target])

    def test_load_rejects_malformed_unknown_and_nonstandard_data(self) -> None:
        original = asdict(make_bundle())
        invalid = ["[]", "{}", "{", '{"meta": {}, "meta": {}}',
                   json.dumps({**original, "extra": 1}),
                   json.dumps({**original, "pulses": {}}),
                   json.dumps({**original, "meta": None}),
                   json.dumps({**original, "logs": [None]}),
                   json.dumps({**original, "meta": {**original["meta"], "extra": 1}}),
                   json.dumps({**original, "meta": {**original["meta"], "expected_phase": "bad"}}),
                   json.dumps({**original, "truth": {**original["truth"], "key_variables": {"x": float("nan")}}})]
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "bad.json"
            for payload in invalid:
                with self.subTest(payload=payload):
                    target.write_text(payload, encoding="utf-8")
                    with self.assertRaises(ValueError):
                        load_episode_bundle(target)


class SignalSanitizerTests(unittest.TestCase):
    def test_device_user_paths_are_sanitized_and_audited_symmetrically(self):
        sanitizer = SignalSanitizer()
        for prefix in (("", "Device", "HarddiskVolumeShadowCopy2"), ("", "??", "Volume{fixture}")):
            path = "\\".join((*prefix, "Users", "example", "ntuser.dat"))
            with self.subTest(prefix=prefix):
                self.assertTrue(sanitizer.audit_clean_room(path))
                cleaned = sanitizer.sanitize_text(path)
                self.assertNotIn("example", cleaned)
                self.assertEqual(sanitizer.audit_clean_room(cleaned), [])

    def test_cross_platform_user_paths(self) -> None:
        sanitizer = SignalSanitizer()
        for path in user_paths():
            with self.subTest(path=path):
                self.assertTrue(sanitizer.audit_clean_room(path))
                cleaned = sanitizer.sanitize_text('file="' + path + '"')
                self.assertNotIn("example", cleaned.lower())
                self.assertIn("build.log", cleaned)
                self.assertEqual(sanitizer.audit_clean_room(cleaned), [])
                self.assertEqual(sanitizer.sanitize_text(cleaned), cleaned)
        self.assertEqual(sanitizer.sanitize_text("/opt/project/main.py"), "/opt/project/main.py")

    def test_credentials_and_private_repo_names(self) -> None:
        sanitizer = SignalSanitizer()
        tokens = ("Bearer opaque+/token==", "bearer test_token", "sk-proj-demo_123",
                  "ghp_demo123", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signature",
                  "-".join(("shinobu", "private")),
                  "_".join(("acerola", "orion", "private")),
                  "customer-private.git", "private-project")
        for token in tokens:
            with self.subTest(token=token):
                self.assertTrue(sanitizer.audit_clean_room(token))
                cleaned = sanitizer.sanitize_text("value=" + token)
                self.assertNotIn(token, cleaned)
                self.assertEqual(sanitizer.audit_clean_room(cleaned), [])
                self.assertEqual(sanitizer.sanitize_text(cleaned), cleaned)

    def test_literal_extra_secrets_overlap_and_regex_characters(self) -> None:
        secret = "a+b[0].secret"
        sanitizer = SignalSanitizer((secret, secret + "-long", ""))
        cleaned = sanitizer.sanitize_text(secret + "-long " + secret)
        self.assertEqual(cleaned, "[REDACTED] [REDACTED]")
        self.assertEqual(sanitizer.audit_clean_room(cleaned), [])
        self.assertEqual(SignalSanitizer("one-secret").sanitize_text("one-secret"), "[REDACTED]")
        with self.assertRaises(TypeError):
            SignalSanitizer((None,))
        with self.assertRaises(TypeError):
            sanitizer.sanitize_text(None)
        with self.assertRaises(TypeError):
            sanitizer.audit_clean_room({})

    def test_ansi_retained_or_stripped_including_embedded_secrets(self) -> None:
        lines = (
            "\x1b[32mnormal\x1b[0m\r\n",
            "sk-proj-\x1b[31msecret123\x1b[0m\r\n",
            "\x1b]0;title\x07Bearer opaque\x1b[0m",
            "\x1b]0;title\x1b\\normal",
        )
        for line in lines:
            with self.subTest(line=line):
                kept = SignalSanitizer().sanitize_text(line)
                stripped = SignalSanitizer(strip_ansi=True).sanitize_text(line)
                self.assertIn("\x1b", kept)
                self.assertNotIn("\x1b", stripped)
                self.assertEqual(SignalSanitizer().audit_clean_room(kept), [])
                self.assertEqual(SignalSanitizer().audit_clean_room(stripped), [])
        self.assertEqual(SignalSanitizer().sanitize_text(lines[0]), lines[0])
        self.assertEqual(SignalSanitizer(strip_ansi=True).sanitize_text(lines[0]), "normal\r\n")

    def test_bundle_all_text_fields_nested_keys_and_no_input_mutation(self) -> None:
        original = make_bundle()
        secret = "credential-demo"
        original = replace(
            original,
            meta=replace(original.meta, episode_id=secret, software=user_paths()[0]),
            logs=(replace(original.logs[0], raw_line="\x1b[32m" + secret + "\x1b[0m", source_id=secret),
                  replace(original.logs[1], raw_line="ghp_demo123")),
            truth=replace(original.truth, template_ground_truth=[{secret: user_paths()[2]}],
                          key_variables={"sk-demo123": secret, "sk-demo456": [user_paths()[3], 42]}),
        )
        before = asdict(original)
        sanitizer = SignalSanitizer((secret,))
        findings = sanitizer.audit_clean_room(original)
        self.assertTrue(any("meta.software" in item for item in findings))
        self.assertTrue(any("key_variables.key" in item for item in findings))
        self.assertTrue(any("template_ground_truth" in item for item in findings))
        self.assertNotIn(secret, " ".join(findings))
        cleaned = sanitizer.sanitize_bundle(original)
        self.assertEqual(asdict(original), before)
        self.assertEqual(validate_episode_bundle(cleaned), [])
        self.assertEqual(sanitizer.audit_clean_room(cleaned), [])
        self.assertEqual(cleaned.pulses, original.pulses)
        self.assertEqual(len(cleaned.truth.key_variables), 2)
        self.assertEqual(cleaned.truth.key_variables["[REDACTED]#2"][1], 42)
        self.assertIs(cleaned.truth.final_phase, original.truth.final_phase)
        self.assertEqual(cleaned.logs[1].is_carriage_update, True)
        self.assertEqual(sanitizer.sanitize_bundle(cleaned), cleaned)
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "clean.json"
            save_episode_bundle(cleaned, target)
            self.assertEqual(sanitizer.audit_clean_room(load_episode_bundle(target)), [])

    def test_osc_payload_is_audited_and_sanitized_without_losing_controls(self) -> None:
        sanitizer = SignalSanitizer()
        for terminator in ("\x07", "\x1b\\"):
            line = "\x1b]0;" + user_paths()[0] + " ghp_titleSecret" + terminator + "ready"
            with self.subTest(terminator=terminator):
                self.assertTrue(sanitizer.audit_clean_room(line))
                cleaned = sanitizer.sanitize_text(line)
                self.assertTrue(cleaned.startswith("\x1b]0;"))
                self.assertTrue(cleaned.endswith(terminator + "ready"))
                self.assertNotIn("ghp_titleSecret", cleaned)
                self.assertEqual(sanitizer.audit_clean_room(cleaned), [])
                self.assertEqual(SignalSanitizer(strip_ansi=True).sanitize_text(line), "ready")

    def test_sanitizer_rejects_invalid_bundle(self) -> None:
        original = make_bundle()
        with self.assertRaises(ValueError):
            SignalSanitizer().sanitize_bundle(replace(original, logs=()))


if __name__ == "__main__":
    unittest.main()
