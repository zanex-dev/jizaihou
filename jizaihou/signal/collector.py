"""三梯队离线优先采集与语料审计；只访问调用方指定的语料和日志。"""

from __future__ import annotations

import csv
import io
import math
from pathlib import Path
import shutil
import sys
import tempfile
from urllib.request import urlopen

from .recorder import ScopeFlightRecorder
from .sanitizer import SignalSanitizer
from .schema import (
    EpisodeBundle, EpisodeMeta, EpisodeTruth, LogLineEvent, SignalPhase,
    _parse_episode_bundle, save_episode_bundle,
)
from .targets import TIER_C_SCENARIOS, build_target_spec


LOGHUB_2K_DATASETS = (
    "Windows", "Linux", "Apache", "Spark", "HDFS", "Proxifier", "Android",
    "BGL", "Hadoop", "HealthApp", "HPC", "Mac", "OpenSSH", "OpenStack", "Zookeeper",
)
LOGHUB_MAX_FILE_BYTES = 10_000_000
CORPUS_MAX_BYTES = 30_000_000


def parse_loghub_2k_pair(dataset_name, log_text, structured_csv_text, *, sanitizer=None):
    """按一基 LineId 对齐原始日志与官方 CSV，拒绝缺行、重复及空标签。"""
    if dataset_name not in LOGHUB_2K_DATASETS:
        raise ValueError("未知 Loghub-2k 数据集")
    lines = log_text.splitlines()
    reader = csv.DictReader(io.StringIO(structured_csv_text.lstrip("\ufeff")))
    if not {"LineId", "EventId", "EventTemplate"}.issubset(reader.fieldnames or ()):
        raise ValueError("Loghub CSV 缺少 LineId/EventId/EventTemplate")
    truth = {}
    for row in reader:
        try:
            line_id = int(row["LineId"])
        except (ValueError, TypeError) as exc:
            raise ValueError("Loghub LineId 无效") from exc
        if (line_id in truth or not 1 <= line_id <= len(lines)
                or not row.get("EventId") or not row.get("EventTemplate")
                or None in row):
            raise ValueError("Loghub 行号重复、越界或标签无效")
        truth[line_id] = {"LineId": line_id, "EventId": row["EventId"],
                          "EventTemplate": row["EventTemplate"]}
    if not lines or set(truth) != set(range(1, len(lines) + 1)):
        raise ValueError("Loghub 原始日志与 CSV 行数不匹配")
    phase = SignalPhase.STREAMING
    bundle = EpisodeBundle(
        EpisodeMeta(f"loghub_{dataset_name}", "B", "log", dataset_name, "loghub-2k",
                    True, phase, len(lines) - 1, len(lines), "loghub"),
        (), tuple(LogLineEvent(i, "file", line, dataset_name) for i, line in enumerate(lines)),
        EpisodeTruth(phase, template_ground_truth=[truth[i] for i in sorted(truth)]),
    )
    return (sanitizer or SignalSanitizer()).sanitize_bundle(bundle)


def corpus_episode_paths(corpus_dir):
    """仅遍历约定的平面目录；不跟随语料目录中的符号链接。"""
    root = Path(corpus_dir)
    if root.is_symlink():
        raise ValueError("语料根目录不得为符号链接")
    paths = []
    for tier in ("a", "b", "c"):
        folder = root / f"tier_{tier}"
        if folder.is_symlink():
            raise ValueError("梯队目录不得为符号链接")
        if not folder.exists():
            continue
        for path in sorted(folder.iterdir()):
            if path.is_symlink() or not path.is_file() or path.suffix != ".json":
                raise ValueError("语料目录仅允许普通 JSON 样本文件")
            paths.append(path)
    return paths


class SignalCorpusCollector:
    def __init__(self, recorder=None, sanitizer=None):
        self.sanitizer = sanitizer if sanitizer is not None else SignalSanitizer()
        self.recorder = recorder if recorder is not None else ScopeFlightRecorder(sanitizer=self.sanitizer)

    def _save(self, bundle, corpus_dir, tier):
        bundle = self.sanitizer.sanitize_bundle(bundle)
        ScopeFlightRecorder._episode_id(bundle.meta.episode_id)
        root = Path(corpus_dir)
        folder = root / f"tier_{tier.lower()}"
        if root.is_symlink() or folder.is_symlink():
            raise ValueError("语料输出目录不得为符号链接")
        target = folder / f"{bundle.meta.episode_id}.json"
        if target.exists() or target.is_symlink():
            raise FileExistsError("样本已存在，拒绝覆盖")
        return save_episode_bundle(bundle, target)

    def collect_tier_c(self, corpus_dir, *, fast=False):
        paths = []
        for scenario in TIER_C_SCENARIOS:
            for perturbation in range(5):
                spec = build_target_spec(scenario, perturbation, fast=fast)
                windows = spec.pop("deep_compute_windows")
                argv = spec.pop("argv")
                bundle = self.recorder.record_command(
                    argv, episode_id=f"{scenario}_{perturbation}", tier="C", track="dual",
                    software="python-target", log_format="text", sample_interval_ms=10 if fast else 50,
                    extra_truth={"deep_compute_windows": windows,
                                 "key_variables": {"scenario": scenario, "perturbation": perturbation}},
                    **spec,
                )
                paths.append(self._save(bundle, corpus_dir, "C"))
        return paths

    def collect_tier_b(self, corpus_dir, *, source_dir=None, download=False,
                       datasets=None, timeout_sec=20.0):
        selected = tuple(LOGHUB_2K_DATASETS if datasets is None else datasets)
        if len(set(selected)) != len(selected) or any(d not in LOGHUB_2K_DATASETS for d in selected):
            raise ValueError("数据集必须是无重复的官方名称")
        if not math.isfinite(timeout_sec) or timeout_sec <= 0:
            raise ValueError("timeout_sec 必须为有限正数")
        paths = []
        for dataset in selected:
            texts = []
            for suffix in (".log", ".log_structured.csv"):
                name = f"{dataset}_2k{suffix}"
                candidates = [] if source_dir is None else [
                    Path(source_dir) / dataset / name, Path(source_dir) / name,
                ]
                local = next((p for p in candidates if p.is_file()), None)
                if local is not None:
                    texts.append(local.read_text(encoding="utf-8-sig"))
                elif download:
                    url = f"https://raw.githubusercontent.com/logpai/loghub/master/{dataset}/{name}"
                    with urlopen(url, timeout=timeout_sec) as response:
                        data = response.read(LOGHUB_MAX_FILE_BYTES + 1)
                    if len(data) > LOGHUB_MAX_FILE_BYTES:
                        raise ValueError("Loghub 单文件超出下载大小上限")
                    texts.append(data.decode("utf-8-sig"))
                else:
                    raise FileNotFoundError(f"缺少本地 Loghub 文件：{name}；下载未启用")
            paths.append(self._save(parse_loghub_2k_pair(dataset, *texts, sanitizer=self.sanitizer),
                                    corpus_dir, "B"))
        return paths

    def collect_tier_a_commands(self, corpus_dir, *, fast=False):
        """运行固定白名单；缺少可选程序时返回 skipped，不伪造样本。"""
        collected, skipped = [], []
        commands = (
            ("ffmpeg", ["-nostdin", "-hide_banner", "-f", "lavfi", "-i", "testsrc=duration=1", "-f", "null", "-"]),
            ("git", ["--version"]), ("uv", ["--version"]),
            ("node", ["--version"]), ("dotnet", ["--version"]),
        )

        def record(name, argv):
            bundle = self.recorder.record_command(
                argv, episode_id=f"command_{name}", tier="A", track="dual", software=name,
                log_format="jsonl" if name == "portable_engine" else "text",
                timeout_sec=5.0 if fast else 30.0, stdin_text="",
            )
            collected.append(self._save(bundle, corpus_dir, "A"))

        for name, args in commands:
            executable = shutil.which(name)
            if executable is None:
                skipped.append({"software": name, "reason": "executable_not_found"})
                continue
            record(name, [executable, *args])
        # 独立临时测试，不会发现或执行当前仓库的测试、插件和用户代码。
        with tempfile.TemporaryDirectory(prefix="signal_unittest_") as directory:
            Path(directory, "test_portable.py").write_text(
                "import unittest\nclass Portable(unittest.TestCase):\n"
                "    def test_sum(self):\n        self.assertEqual(sum(range(10)), 45)\n",
                encoding="utf-8",
            )
            record("python_unittest", [sys.executable, "-m", "unittest", "discover", "-s", directory, "-v"])
        record("portable_engine", [sys.executable, "-u", "-c",
               "import json; [print(json.dumps({'event': e, 'frame': i}), flush=True) "
               "for i, e in enumerate(('engine_start', 'frame_ready', 'engine_done'))]"])
        return {"collected": collected, "skipped": skipped}

    def ingest_tier_a_logs(self, corpus_dir, specs):
        """specs 为含 log_path 与录制器关键字参数的映射序列；不自动搜寻日志。"""
        paths = []
        for item in specs:
            spec = dict(item)
            if {"tier", "out_dir"} & spec.keys():
                raise ValueError("导入梯队与输出目录由采集器管理")
            bundle = self.recorder.ingest_log_file(tier="A", **spec)
            paths.append(self._save(bundle, corpus_dir, "A"))
        return paths

    def audit_corpus(self, corpus_dir):
        audit, _ = self._load_and_audit_corpus(corpus_dir)
        return audit

    def _load_and_audit_corpus(self, corpus_dir):
        """一次读盘、解析和准入审计；返回报告与供评分复用的样本。"""
        episodes = []
        counts = dict.fromkeys(("A", "B", "C"), 0)
        lines = size = 0
        schema_errors, leaks = [], []
        try:
            paths = corpus_episode_paths(corpus_dir)
        except (ValueError, OSError):
            paths = []
            schema_errors.append("语料目录结构无效或不可读")
        for path in paths:
            label = self.sanitizer.sanitize_text(f"{path.parent.name}/{path.name}")
            try:
                size += path.stat().st_size
                raw = path.read_text(encoding="utf-8")
                try:
                    bundle = _parse_episode_bundle(raw)
                except (ValueError, TypeError):
                    leaks.extend(f"{label}: {finding}" for finding in self.sanitizer.audit_clean_room(raw))
                    raise
                leaks.extend(f"{label}: {finding}" for finding in self.sanitizer.audit_clean_room(bundle))
                tier = path.parent.name[-1].upper()
                if bundle.meta.tier != tier or path.stem != bundle.meta.episode_id:
                    raise ValueError("样本梯队或标识与路径不一致")
                counts[tier] += 1
                lines += len(bundle.logs)
                episodes.append(bundle)
            except (ValueError, TypeError, OSError, UnicodeError):
                schema_errors.append(f"{label}: 样本结构无效或不可读")
        return {
            "counts": counts, "episode_count": sum(counts.values()), "line_count": lines,
            "total_bytes": size, "total_mb": size / 1_000_000,
            "under_size_limit": size < CORPUS_MAX_BYTES,
            "schema_valid": not schema_errors, "clean_room_valid": not leaks,
            "schema_errors": schema_errors, "clean_room_findings": leaks,
            "ok": not schema_errors and not leaks and size < CORPUS_MAX_BYTES,
        }, episodes
