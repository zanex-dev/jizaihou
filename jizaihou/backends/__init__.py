"""Capture and actuation backends (production Win32 ctypes and zero-syscall mock canvas)."""

from __future__ import annotations

from jizaihou.backends.mock_actuation import MockWindowCanvasBackend
from jizaihou.backends.win32_actuation import (
    HotkeyChord,
    SM_CXVIRTUALSCREEN,
    SM_CYVIRTUALSCREEN,
    SM_XVIRTUALSCREEN,
    SM_YVIRTUALSCREEN,
    Win32CaptureBackend,
    Win32InputBackend,
    bgra_to_rgba,
    normalize_virtual_desk_coords,
    parse_hotkey_chord,
    resolve_virtual_key,
)
from jizaihou.backends.win32_uia import (
    Win32ComUiaBackend,
    Win32HybridUiaBackend,
    Win32NativeUiaBackend,
    map_win32_class_to_role,
)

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
