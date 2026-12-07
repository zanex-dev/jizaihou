"""双轨样本的数据契约、JSON 读写与结构校验。"""

from __future__ import annotations

import json
import math
import os
import tempfile
from collections.abc import Mapping
from dataclasses import asdict, dataclass, replace
from enum import StrEnum
from pathlib import Path
from typing import Any

from ..core.storage import resolve_jizai_home


class SignalPhase(StrEnum):
    STREAMING = "STREAMING"
    DEEP_COMPUTING = "DEEP_COMPUTING"
    BLOCKED_YIELD = "BLOCKED_YIELD"
    SETTLED_DONE = "SETTLED_DONE"
    STALLED_DRIFT = "STALLED_DRIFT"


@dataclass(frozen=True, slots=True)
class ProcessPulseSample:
    ts_ms: int
    pid: int
    alive: bool
    child_count: int
    cpu_total_ms: float
    io_read_bytes: int
    io_write_bytes: int
    exit_code: int | None = None
    rss_bytes: int | None = None
    net_active: bool | None = None
    window_responding: bool | None = None
    window_title: str | None = None


@dataclass(frozen=True, slots=True)
class LogLineEvent:
    ts_ms: int
    stream: str
    raw_line: str
    source_id: str = "main"
    is_carriage_update: bool = False


@dataclass(frozen=True, slots=True)
class EpisodeMeta:
    episode_id: str
    tier: str | int
    track: str
    software: str
    log_format: str
    long_lived: bool
    expected_phase: SignalPhase
    duration_ms: int
    line_count: int
    source_kind: str
    schema_version: str = "1"


@dataclass(frozen=True, slots=True)
class EpisodeTruth:
    final_phase: SignalPhase
    exit_code: int | None = None
    settled_at_ms: int | None = None
    blocked_at_ms: int | None = None
    deep_compute_windows: tuple[tuple[int, int], ...] = ()
    template_ground_truth: Any = None
    key_variables: dict[str, Any] | None = None


@dataclass(frozen=True, slots=True)
class EpisodeBundle:
    meta: EpisodeMeta
    pulses: tuple[ProcessPulseSample, ...]
    logs: tuple[LogLineEvent, ...]
    truth: EpisodeTruth


def resolve_corpus_dir(
    corpus_dir: str | Path | None = None,
    *,
    home: str | Path | None = None,
    env: Mapping[str, str] | None = None,
) -> Path:
    """显式目录优先，否则沿用项目主目录；解析本身不创建目录。"""
    if corpus_dir is not None:
        return Path(corpus_dir).expanduser().resolve()
    return resolve_jizai_home(home, env=env) / "signal_corpus"


def validate_episode_bundle(bundle: EpisodeBundle) -> list[str]:
    """收集结构错误；时间戳允许相对时间或绝对时间。"""
    errors: list[str] = []

    def check(condition: bool, path: str, requirement: str) -> None:
        if not condition:
            errors.append(f"{path}: {requirement}")

    def integer(value: Any, path: str, minimum: int | None = 0) -> None:
        check(
            type(value) is int and (minimum is None or value >= minimum),
            path,
            "须为整数" if minimum is None else f"须为不小于 {minimum} 的整数",
        )

    def string(value: Any, path: str, *, empty: bool = False) -> None:
        check(
            isinstance(value, str) and (empty or bool(value.strip())),
            path, "须为字符串" if empty else "须为非空字符串",
        )

    def phase(value: Any, path: str) -> None:
        check(
            isinstance(value, str) and value in SignalPhase._value2member_map_,
            path, "须为有效 SignalPhase",
        )

    def json_value(value: Any, path: str, ancestors: frozenset[int] = frozenset()) -> None:
        if value is None or isinstance(value, (str, bool)) or type(value) is int:
            return
        if type(value) is float:
            check(math.isfinite(value), path, "须为有限 JSON 数值")
            return
        if isinstance(value, (dict, list)):
            if id(value) in ancestors:
                errors.append(f"{path}: 不得包含循环引用")
                return
            parents = ancestors | {id(value)}
            items = value.items() if isinstance(value, dict) else enumerate(value)
            for i, (key, item) in enumerate(items):
                if isinstance(value, dict):
                    check(isinstance(key, str), path, "JSON 对象键须为字符串")
                json_value(item, f"{path}[{i}]", parents)
            return
        errors.append(f"{path}: 须为 JSON 数据")

    if not isinstance(bundle, EpisodeBundle):
        return ["bundle: 须为 EpisodeBundle"]
    meta = bundle.meta
    if not isinstance(meta, EpisodeMeta):
        errors.append("meta: 须为 EpisodeMeta")
    else:
        for name in ("episode_id", "track", "software", "log_format", "source_kind"):
            string(getattr(meta, name), f"meta.{name}")
        check(
            (type(meta.tier) is int and meta.tier >= 0)
            or (isinstance(meta.tier, str) and bool(meta.tier.strip())),
            "meta.tier", "须为非负整数或非空字符串",
        )
        check(type(meta.long_lived) is bool, "meta.long_lived", "须为布尔值")
        phase(meta.expected_phase, "meta.expected_phase")
        integer(meta.duration_ms, "meta.duration_ms")
        integer(meta.line_count, "meta.line_count")
        check(meta.schema_version == "1", "meta.schema_version", "仅支持版本 1")

    for name, sample_type in (("pulses", ProcessPulseSample), ("logs", LogLineEvent)):
        samples = getattr(bundle, name)
        if not isinstance(samples, (tuple, list)):
            errors.append(f"{name}: 须为样本序列")
            continue
        if name == "logs" and isinstance(meta, EpisodeMeta):
            check(meta.line_count == len(samples), "meta.line_count", "须等于日志事件数")
        previous_ts = -1
        for i, sample in enumerate(samples):
            prefix = f"{name}[{i}]"
            if not isinstance(sample, sample_type):
                errors.append(f"{prefix}: 须为 {sample_type.__name__}")
                continue
            integer(sample.ts_ms, f"{prefix}.ts_ms")
            if type(sample.ts_ms) is int and sample.ts_ms >= 0:
                check(sample.ts_ms >= previous_ts, f"{prefix}.ts_ms", "须按时间非递减排列")
                previous_ts = sample.ts_ms
            if isinstance(sample, ProcessPulseSample):
                integer(sample.pid, f"{prefix}.pid", 1)
                for field in ("child_count", "io_read_bytes", "io_write_bytes"):
                    integer(getattr(sample, field), f"{prefix}.{field}")
                cpu = sample.cpu_total_ms
                check(
                    type(cpu) in (int, float) and cpu >= 0
                    and (type(cpu) is int or math.isfinite(cpu)),
                    f"{prefix}.cpu_total_ms", "须为非负有限数值",
                )
                check(type(sample.alive) is bool, f"{prefix}.alive", "须为布尔值")
                if sample.exit_code is not None:
                    integer(sample.exit_code, f"{prefix}.exit_code", None)
                if sample.rss_bytes is not None:
                    integer(sample.rss_bytes, f"{prefix}.rss_bytes")
                for field in ("net_active", "window_responding"):
                    value = getattr(sample, field)
                    if value is not None:
                        check(type(value) is bool, f"{prefix}.{field}", "须为布尔值")
                if sample.window_title is not None:
                    string(sample.window_title, f"{prefix}.window_title", empty=True)
            else:
                string(sample.stream, f"{prefix}.stream")
                string(sample.raw_line, f"{prefix}.raw_line", empty=True)
                string(sample.source_id, f"{prefix}.source_id")
                check(type(sample.is_carriage_update) is bool, f"{prefix}.is_carriage_update", "须为布尔值")

    truth = bundle.truth
    if not isinstance(truth, EpisodeTruth):
        errors.append("truth: 须为 EpisodeTruth")
    else:
        phase(truth.final_phase, "truth.final_phase")
        for name in ("exit_code", "settled_at_ms", "blocked_at_ms"):
            value = getattr(truth, name)
            if value is not None:
                integer(value, f"truth.{name}", None if name == "exit_code" else 0)
        if not isinstance(truth.deep_compute_windows, (tuple, list)):
            errors.append("truth.deep_compute_windows: 须为时间窗口序列")
        else:
            for i, window in enumerate(truth.deep_compute_windows):
                path = f"truth.deep_compute_windows[{i}]"
                if not isinstance(window, (tuple, list)) or len(window) != 2:
                    errors.append(f"{path}: 须为起止时间二元组")
                    continue
                integer(window[0], f"{path}[0]")
                integer(window[1], f"{path}[1]")
                if all(type(t) is int for t in window):
                    check(window[0] <= window[1], path, "起始时间不得晚于结束时间")
        json_value(truth.template_ground_truth, "truth.template_ground_truth")
        check(truth.key_variables is None or isinstance(truth.key_variables, dict), "truth.key_variables", "须为 JSON 对象或 None")
        json_value(truth.key_variables, "truth.key_variables")
    return errors


def _require_valid(bundle: EpisodeBundle) -> None:
    errors = validate_episode_bundle(bundle)
    if errors:
        raise ValueError("无效信号样本：" + "; ".join(errors))


def save_episode_bundle(bundle: EpisodeBundle, path: str | Path) -> Path:
    """校验后原子写入 UTF-8 JSON，返回目标路径。"""
    _require_valid(bundle)
    payload = json.dumps(asdict(bundle), ensure_ascii=False, allow_nan=False, indent=2) + "\n"
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    temporary: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", newline="\n", dir=target.parent,
            prefix=f".{target.name}.", suffix=".tmp", delete=False,
        ) as handle:
            temporary = Path(handle.name)
            handle.write(payload)
        os.replace(temporary, target)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)
    return target


def load_episode_bundle(path: str | Path) -> EpisodeBundle:
    """读取并校验样本，恢复枚举与元组，拒绝未知字段和非标准 JSON。"""
    return _parse_episode_bundle(Path(path).read_text(encoding="utf-8"))


def _parse_episode_bundle(raw: str) -> EpisodeBundle:
    """解析已读取的 JSON，使审计与评分复用同一份磁盘快照。"""
    def unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("JSON 对象包含重复字段")
            result[key] = value
        return result

    def reject_constant(value: str) -> None:
        raise ValueError(f"无效 JSON 数值：{value}")

    data = json.loads(
        raw,
        object_pairs_hook=unique_object, parse_constant=reject_constant,
    )
    if not isinstance(data, dict) or set(data) != {"meta", "pulses", "logs", "truth"}:
        raise ValueError("样本须包含且仅包含 meta、pulses、logs、truth")
    try:
        if not isinstance(data["pulses"], list) or not isinstance(data["logs"], list):
            raise ValueError("pulses 与 logs 须为 JSON 数组")
        meta = EpisodeMeta(**data["meta"])
        truth = EpisodeTruth(**data["truth"])
        bundle = EpisodeBundle(
            meta, tuple(ProcessPulseSample(**p) for p in data["pulses"]),
            tuple(LogLineEvent(**line) for line in data["logs"]), truth,
        )
    except TypeError as exc:
        raise ValueError("样本字段缺失、未知或类型错误") from exc
    _require_valid(bundle)
    return replace(
        bundle,
        meta=replace(meta, expected_phase=SignalPhase(meta.expected_phase)),
        truth=replace(
            truth, final_phase=SignalPhase(truth.final_phase),
            deep_compute_windows=tuple(tuple(w) for w in truth.deep_compute_windows),
        ),
    )
