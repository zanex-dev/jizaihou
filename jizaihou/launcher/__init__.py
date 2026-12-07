"""Zero-patch target launcher and polyglot single-file JRP/1.0 adapter emitter."""

from jizaihou.launcher.adapter_emitter import ADAPTER_TARGETS, JrpAdapterEmitter
from jizaihou.launcher.attach_python import (
    AttachedTargetHandle,
    PythonLivePidAttacher,
)
from jizaihou.launcher.bootstrap_python import (
    ManagedTargetProcess,
    PythonZeroPatchLauncher,
    RuntimeRootSniffer,
)

__all__ = [
    "ADAPTER_TARGETS",
    "AttachedTargetHandle",
    "JrpAdapterEmitter",
    "ManagedTargetProcess",
    "PythonLivePidAttacher",
    "PythonZeroPatchLauncher",
    "RuntimeRootSniffer",
]
