"""进程与日志双轨信号契约及洁净室脱敏工具。"""

from importlib import import_module as _import_module

from .sanitizer import SignalSanitizer
from .schema import (
    EpisodeBundle,
    EpisodeMeta,
    EpisodeTruth,
    LogLineEvent,
    ProcessPulseSample,
    SignalPhase,
    load_episode_bundle,
    resolve_corpus_dir,
    save_episode_bundle,
    validate_episode_bundle,
)

_LAZY_EXPORTS = {
    "SourceCapabilityTier": "sources",
    "SignalSourceProtocol": "sources",
    "PidAttachSource": "sources",
    "FileTailSource": "sources",
    "SignalFactPacket": "sources",
    "LiveSignalSession": "sources",
    "capture_signal_snapshot": "sources",
    "JointSignalDetector": "detector",
    "SignalStreamKernel": "kernel",
    "SignalComponentRegistry": "contracts",
    "LogAdapterProtocol": "contracts",
    "TemplateMinerProtocol": "contracts",
    "PhaseRuleProtocol": "contracts",
    "SketchBuilderProtocol": "contracts",
    "UniversalLogAdapter": "adapters",
    "MultilineStackAdapter": "adapters",
    "OnlineTemplateMiner": "templates",
    "ExtractedSlots": "templates",
    "extract_template_slots": "templates",
    "JointPhaseRule": "phases",
    "ColdStartSketchBuilder": "sketch",

    "BaselineStubDetector": "benchmark",
    "BenchmarkReport": "benchmark",
    "CORPUS_MAX_BYTES": "collector",
    "EpisodePrediction": "benchmark",
    "LOGHUB_2K_DATASETS": "collector",
    "LOGHUB_MAX_FILE_BYTES": "collector",
    "NativeProcessVitalProbe": "recorder",
    "ProcessVitalProbe": "recorder",
    "ScopeFlightRecorder": "recorder",
    "SignalAlgorithmProtocol": "benchmark",
    "SignalBenchmarkRunner": "benchmark",
    "SignalCorpusCollector": "collector",
    "TIER_C_SCENARIOS": "targets",
    "build_target_spec": "targets",
    "corpus_episode_paths": "collector",
    "parse_loghub_2k_pair": "collector",
}


def __getattr__(name: str):
    # 靶子通过 -m 独立运行，避免包初始化提前加载 targets 并污染日志。
    if name not in _LAZY_EXPORTS:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    value = getattr(_import_module(f".{_LAZY_EXPORTS[name]}", __name__), name)
    globals()[name] = value
    return value


__all__ = [
    "SourceCapabilityTier",
    "SignalSourceProtocol",
    "PidAttachSource",
    "FileTailSource",
    "SignalFactPacket",
    "LiveSignalSession",
    "capture_signal_snapshot",
    "JointSignalDetector",
    "SignalStreamKernel",
    "SignalComponentRegistry",
    "LogAdapterProtocol",
    "TemplateMinerProtocol",
    "PhaseRuleProtocol",
    "SketchBuilderProtocol",
    "UniversalLogAdapter",
    "MultilineStackAdapter",
    "OnlineTemplateMiner",
    "ExtractedSlots",
    "extract_template_slots",
    "JointPhaseRule",
    "ColdStartSketchBuilder",

    "BaselineStubDetector",
    "BenchmarkReport",
    "CORPUS_MAX_BYTES",
    "EpisodeBundle",
    "EpisodeMeta",
    "EpisodePrediction",
    "EpisodeTruth",
    "LOGHUB_2K_DATASETS",
    "LOGHUB_MAX_FILE_BYTES",
    "LogLineEvent",
    "NativeProcessVitalProbe",
    "ProcessPulseSample",
    "ProcessVitalProbe",
    "ScopeFlightRecorder",
    "SignalAlgorithmProtocol",
    "SignalBenchmarkRunner",
    "SignalCorpusCollector",
    "SignalPhase",
    "SignalSanitizer",
    "TIER_C_SCENARIOS",
    "build_target_spec",
    "corpus_episode_paths",
    "load_episode_bundle",
    "parse_loghub_2k_pair",
    "resolve_corpus_dir",
    "save_episode_bundle",
    "validate_episode_bundle",
]
