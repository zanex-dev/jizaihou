"""Capture and actuation backends (production Win32 ctypes and zero-syscall mock canvas, lazy-loaded)."""

from __future__ import annotations

from importlib import import_module as _import_module

_LAZY_EXPORTS: dict[str, str] = {
    "MockWindowCanvasBackend": "mock_actuation",
    "HotkeyChord": "win32_actuation",
    "SM_CXVIRTUALSCREEN": "win32_actuation",
    "SM_CYVIRTUALSCREEN": "win32_actuation",
    "SM_XVIRTUALSCREEN": "win32_actuation",
    "SM_YVIRTUALSCREEN": "win32_actuation",
    "Win32CaptureBackend": "win32_actuation",
    "Win32InputBackend": "win32_actuation",
    "bgra_to_rgba": "win32_actuation",
    "normalize_virtual_desk_coords": "win32_actuation",
    "parse_hotkey_chord": "win32_actuation",
    "resolve_virtual_key": "win32_actuation",
    "Win32ComUiaBackend": "win32_uia",
    "Win32HybridUiaBackend": "win32_uia",
    "Win32NativeUiaBackend": "win32_uia",
    "map_win32_class_to_role": "win32_uia",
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
    "HotkeyChord",
    "MockWindowCanvasBackend",
    "SM_CXVIRTUALSCREEN",
    "SM_CYVIRTUALSCREEN",
    "SM_XVIRTUALSCREEN",
    "SM_YVIRTUALSCREEN",
    "Win32CaptureBackend",
    "Win32InputBackend",
    "Win32NativeUiaBackend",
    "Win32ComUiaBackend",
    "Win32HybridUiaBackend",
    "bgra_to_rgba",
    "map_win32_class_to_role",
    "normalize_virtual_desk_coords",
    "parse_hotkey_chord",
    "resolve_virtual_key",
]
