"""Live in-memory state slot engine for Jizaihou (lazy-loaded)."""

from __future__ import annotations

from importlib import import_module as _import_module

_LAZY_EXPORTS: dict[str, str] = {
    "FreezeRule": "freezer",
    "StateFreezerEngine": "freezer",
    "WatchTriggerRule": "freezer",
    "LiveStateSlot": "live_slot",
    "ObjectAddressError": "live_slot",
    "ObjectGraphResolver": "live_slot",
    "ReadOnlyAddressError": "live_slot",
    "RevisionConflictError": "live_slot",
    "VALID_COMMAND_EFFECTS": "live_slot",
    "NativeProcessSlot": "native_slot",
    "HeapInstanceMatch": "scanner",
    "HeapScannerEngine": "scanner",
    "ScanCandidate": "scanner",
    "DistilledCommandCandidate": "tracer",
    "TracedCallEvent": "tracer",
    "WhatWritesTracer": "tracer",
}


def __getattr__(name: str):
    submod = _LAZY_EXPORTS.get(name)
    if submod is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    value = getattr(_import_module(f".{submod}", __name__), name)
    globals()[name] = value
    return value


def __dir__() -> list[str]:
    return sorted(set(globals()) | set(__all__))


__all__ = [
    "DistilledCommandCandidate",
    "FreezeRule",
    "HeapInstanceMatch",
    "HeapScannerEngine",
    "LiveStateSlot",
    "NativeProcessSlot",
    "ObjectAddressError",
    "ObjectGraphResolver",
    "ReadOnlyAddressError",
    "RevisionConflictError",
    "ScanCandidate",
    "StateFreezerEngine",
    "TracedCallEvent",
    "VALID_COMMAND_EFFECTS",
    "WatchTriggerRule",
    "WhatWritesTracer",
]
