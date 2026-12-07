"""确定性的离线评分台；四组指标分别衡量模板、收敛、安全状态与冷启动。"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, replace
import math
import re
from statistics import median
from time import perf_counter

from .collector import SignalCorpusCollector
from .schema import EpisodeBundle, EpisodeTruth, SignalPhase


from .contracts import EpisodePrediction, SignalAlgorithmProtocol


@dataclass(frozen=True, slots=True)
class BenchmarkReport:
    template_compression_ratio: float
    grouping_f1: float
    settle_capture_accuracy: float
    settle_median_latency_ms: float | None
    deep_compute_false_positive_rate: float
    blocked_yield_recall: float
    crash_stall_recall: float
    cold_start_sketch_max_tokens: int
    elapsed_ms: float
    episode_count: int
    within_budget: bool
    # 无样本的分母必须显式暴露，避免把空语料误解为高分。
    support: dict[str, int]


class BaselineStubDetector:
    """仅用于连通评分管线的朴素基线，不读取标签和场景名称。"""

    def predict(self, episode):
        templates = tuple(re.sub(r"\b\d+\b", "<*>", line.raw_line.strip()) or "<EMPTY>"
                          for line in episode.logs)
        text = "\n".join(line.raw_line for line in episode.logs)
        last = episode.pulses[-1] if episode.pulses else None
        settled = None
        if last is not None and not last.alive:
            phase = SignalPhase.STALLED_DRIFT if last.exit_code else SignalPhase.SETTLED_DONE
            if phase == SignalPhase.SETTLED_DONE:
                settled = last.ts_ms
        elif re.search(r"input required|confirmation|password.*:", text, re.I):
            phase = SignalPhase.BLOCKED_YIELD
        else:
            phase = SignalPhase.STREAMING
        return EpisodePrediction(phase, settled, templates, "\n".join(dict.fromkeys(templates))[:256])


def _pairs(count):
    return count * (count - 1) // 2


class SignalBenchmarkRunner:
    """本地 2 秒目标台；预算包含读盘、准入审计、预测和评分的总耗时。"""

    def __init__(self, *, settle_tolerance_ms=200, budget_ms=2000):
        if type(settle_tolerance_ms) is not int or settle_tolerance_ms < 0:
            raise ValueError("settle_tolerance_ms 必须为非负整数")
        if not math.isfinite(budget_ms) or budget_ms <= 0:
            raise ValueError("budget_ms 必须为有限正数")
        self.settle_tolerance_ms = settle_tolerance_ms
        self.budget_ms = budget_ms

    def run(self, corpus_dir, detector=None):
        started = perf_counter()
        audit, episodes = SignalCorpusCollector()._load_and_audit_corpus(corpus_dir)
        if not audit["ok"]:
            raise ValueError("语料审计失败，拒绝评分")
        detector = detector if detector is not None else BaselineStubDetector()
        support = dict.fromkeys(("templates", "settled", "deep_windows", "blocked", "crash_stall"), 0)
        tp = predicted_pairs = actual_pairs = groups = template_lines = 0
        captured = deep_fp = blocked_hits = crash_hits = max_tokens = count = 0
        latencies = []
        for episode in episodes:
            # 名称、来源和软件可能包含场景标签，保留格式与时间这些观测属性。
            observation = replace(
                episode, meta=replace(episode.meta, episode_id="observation", software="unknown",
                                      source_kind="observation", expected_phase=SignalPhase.STREAMING),
                truth=EpisodeTruth(SignalPhase.STREAMING),
            )
            prediction = detector.predict(observation)
            self._validate_prediction(prediction, len(episode.logs))
            count += 1
            # UTF-8 字节数是保守 token 上界，不依赖外部分词器。
            max_tokens = max(max_tokens, len(prediction.cold_start_sketch.encode("utf-8")))
            truth = episode.truth
            labels = truth.template_ground_truth
            if labels is not None:
                if not isinstance(labels, list) or len(labels) != len(episode.logs):
                    raise ValueError("模板真值必须逐行对齐")
                try:
                    actual = [label["EventId"] for label in labels]
                    if any(not isinstance(label, str) or not label for label in actual):
                        raise ValueError("EventId 必须为非空字符串")
                except (KeyError, TypeError) as exc:
                    raise ValueError("模板真值缺少 EventId") from exc
                predicted = prediction.template_ids
                # 未输出模板等同于逐行独立分组，不会静默跳过失败样本。
                if not predicted:
                    predicted = tuple(f"line:{i}" for i in range(len(actual)))
                tp += sum(_pairs(n) for n in Counter(zip(actual, predicted)).values())
                predicted_pairs += sum(_pairs(n) for n in Counter(predicted).values())
                actual_pairs += sum(_pairs(n) for n in Counter(actual).values())
                groups += len(set(predicted))
                template_lines += len(actual)
                support["templates"] += len(actual)
            forced_stop = (truth.key_variables or {}).get("timed_out", False)
            crashed = (truth.exit_code not in (None, 0) and not forced_stop
                       and truth.final_phase != SignalPhase.BLOCKED_YIELD)
            if (not crashed and truth.final_phase == SignalPhase.SETTLED_DONE
                    and truth.settled_at_ms is not None):
                support["settled"] += 1
                if prediction.final_phase == SignalPhase.SETTLED_DONE and prediction.settled_at_ms is not None:
                    delta = prediction.settled_at_ms - truth.settled_at_ms
                    captured += abs(delta) <= self.settle_tolerance_ms
                    latencies.append(delta)
            events = prediction.settled_events_ms
            if not events and prediction.settled_at_ms is not None:
                events = (prediction.settled_at_ms,)
            for start, end in truth.deep_compute_windows:
                support["deep_windows"] += 1
                deep_fp += any(start <= event <= end for event in events)
            if truth.final_phase == SignalPhase.BLOCKED_YIELD:
                support["blocked"] += 1
                blocked_hits += prediction.final_phase == SignalPhase.BLOCKED_YIELD
            # 录制器为收回等待输入/挂起靶子而终止进程，产生的退出码不是崩溃证据。
            if truth.final_phase == SignalPhase.STALLED_DRIFT or crashed:
                support["crash_stall"] += 1
                crash_hits += prediction.final_phase == SignalPhase.STALLED_DRIFT
        elapsed = (perf_counter() - started) * 1000

        def rate(numerator, key):
            return numerator / support[key] if support[key] else 0.0

        denominator = predicted_pairs + actual_pairs
        return BenchmarkReport(
            # 压缩比 = 日志行数 / 模板组数；分组 F1 使用成对 micro F1。
            template_lines / groups if groups else 0.0,
            2 * tp / denominator if denominator else float(bool(template_lines)),
            rate(captured, "settled"), median(latencies) if latencies else None,
            rate(deep_fp, "deep_windows"), rate(blocked_hits, "blocked"),
            rate(crash_hits, "crash_stall"), max_tokens, elapsed, count,
            elapsed <= self.budget_ms, support,
        )

    @staticmethod
    def _validate_prediction(prediction, line_count):
        if not isinstance(prediction, EpisodePrediction):
            raise TypeError("检测器必须返回 EpisodePrediction")
        if prediction.final_phase not in SignalPhase._value2member_map_:
            raise ValueError("预测阶段无效")
        times = (*prediction.settled_events_ms, prediction.settled_at_ms)
        if any(t is not None and (type(t) is not int or t < 0) for t in times):
            raise ValueError("预测时间必须为非负整数")
        if not isinstance(prediction.cold_start_sketch, str):
            raise ValueError("冷启动摘要必须为字符串")
        if prediction.template_ids and len(prediction.template_ids) != line_count:
            raise ValueError("模板预测必须逐行对齐")
        if any(not isinstance(label, str) or not label for label in prediction.template_ids):
            raise ValueError("预测模板标识必须为非空字符串")
