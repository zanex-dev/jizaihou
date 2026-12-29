"""Zero-patch target launcher and polyglot single-file JRP/1.1 adapter emitter (lazy-loaded)."""

from __future__ import annotations

from importlib import import_module as _import_module

_LAZY_EXPORTS: dict[str, str] = {
    "ADAPTER_TARGETS": "adapter_emitter",
    "JrpAdapterEmitter": "adapter_emitter",
    "AttachedTargetHandle": "attach_python",
    "PythonLivePidAttacher": "attach_python",
    "ManagedTargetProcess": "bootstrap_python",
    "PythonZeroPatchLauncher": "bootstrap_python",
    "RuntimeRootSniffer": "bootstrap_python",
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
    "ADAPTER_TARGETS",
    "AttachedTargetHandle",
    "JrpAdapterEmitter",
    "ManagedTargetProcess",
    "PythonLivePidAttacher",
    "PythonZeroPatchLauncher",
    "RuntimeRootSniffer",
]
