"""Win32 DPI lock, 1ms pre-dispatch drift guard, and 0ms human-yield guard."""

from __future__ import annotations

import ctypes
from ctypes import wintypes
import sys
from typing import Protocol

from jizaihou.core.contracts import WindowGeometry

_DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 = -4
_SM_CXSCREEN = 0
_SM_CYSCREEN = 1
_PROCESS_QUERY_LIMITED_INFORMATION = 0x1000


class _RECT(ctypes.Structure):
    _fields_ = [
        ("left", ctypes.c_long),
        ("top", ctypes.c_long),
        ("right", ctypes.c_long),
        ("bottom", ctypes.c_long),
    ]


class _POINT(ctypes.Structure):
    _fields_ = [
        ("x", ctypes.c_long),
        ("y", ctypes.c_long),
    ]


class _LASTINPUTINFO(ctypes.Structure):
    _fields_ = [
        ("cbSize", ctypes.c_uint),
        ("dwTime", ctypes.c_uint),
    ]


class WindowProbe(Protocol):
    """Injectable probe for DPI awareness locking and live window geometry."""

    def lock_dpi_awareness(self) -> str: ...

    def get_window_geometry(self, hwnd: int) -> WindowGeometry | None: ...


class InputProbe(Protocol):
    """Injectable probe for human input idle time and cursor failsafe checks."""

    def get_idle_seconds(self) -> float: ...

    def get_cursor_pos(self) -> tuple[int, int]: ...

    def get_screen_size(self) -> tuple[int, int]: ...


class Win32WindowProbe:
    """Default Win32 ctypes implementation of WindowProbe (read-only queries)."""

    def lock_dpi_awareness(self) -> str:
        if sys.platform != "win32":
            return "unsupported"
        user32 = ctypes.windll.user32
        try:
            set_ctx = user32.SetProcessDpiAwarenessContext
            set_ctx.argtypes = [ctypes.c_void_p]
            set_ctx.restype = wintypes.BOOL
            if set_ctx(ctypes.c_void_p(_DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2)):
                return "per_monitor_v2"
        except (AttributeError, OSError):
            pass
        try:
            shcore = ctypes.windll.shcore
            if shcore.SetProcessDpiAwareness(2) == 0:
                return "per_monitor_v1"
        except (AttributeError, OSError):
            pass
        try:
            if user32.SetProcessDPIAware():
                return "system_aware"
        except (AttributeError, OSError):
            pass
        return "unchanged"

    def get_window_geometry(self, hwnd: int) -> WindowGeometry | None:
        if sys.platform != "win32" or hwnd <= 0:
            return None
        user32 = ctypes.windll.user32
        if not user32.IsWindow(wintypes.HWND(hwnd)):
            return None

        rect = _RECT()
        if not user32.GetWindowRect(wintypes.HWND(hwnd), ctypes.byref(rect)):
            return None

        pid = wintypes.DWORD(0)
        user32.GetWindowThreadProcessId(wintypes.HWND(hwnd), ctypes.byref(pid))
        pid_val = int(pid.value)
        process_name = self._query_process_name(pid_val)

        length = int(user32.GetWindowTextLengthW(wintypes.HWND(hwnd)))
        title = ""
        if length > 0:
            buf = ctypes.create_unicode_buffer(length + 1)
            user32.GetWindowTextW(wintypes.HWND(hwnd), buf, length + 1)
            title = buf.value

        fg_hwnd = int(user32.GetForegroundWindow() or 0)
        dpi_scale = 1.0
        try:
            dpi = int(user32.GetDpiForWindow(wintypes.HWND(hwnd)))
            if dpi > 0:
                dpi_scale = round(dpi / 96.0, 4)
        except (AttributeError, OSError):
            dpi_scale = 1.0

        width = max(0, int(rect.right - rect.left))
        height = max(0, int(rect.bottom - rect.top))
        return WindowGeometry(
            hwnd=hwnd,
            pid=pid_val,
            process_name=process_name,
            title=title,
            left=int(rect.left),
            top=int(rect.top),
            width=width,
            height=height,
            dpi_scale=dpi_scale,
            is_foreground=(fg_hwnd == hwnd),
        )

    @staticmethod
    def _query_process_name(pid: int) -> str:
        if pid <= 0 or sys.platform != "win32":
            return ""
        try:
            kernel32 = ctypes.windll.kernel32
            open_proc = kernel32.OpenProcess
            open_proc.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
            open_proc.restype = wintypes.HANDLE
            query_name = kernel32.QueryFullProcessImageNameW
            query_name.argtypes = [
                wintypes.HANDLE,
                wintypes.DWORD,
                wintypes.LPWSTR,
                ctypes.POINTER(wintypes.DWORD),
            ]
            query_name.restype = wintypes.BOOL
            close_handle = kernel32.CloseHandle
            close_handle.argtypes = [wintypes.HANDLE]
            close_handle.restype = wintypes.BOOL

            handle = open_proc(_PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
            if not handle:
                return ""
            try:
                size = wintypes.DWORD(2048)
                buf = ctypes.create_unicode_buffer(size.value)
                if query_name(handle, 0, buf, ctypes.byref(size)):
                    return buf.value.rsplit("\\", 1)[-1].rsplit("/", 1)[-1]
            finally:
                close_handle(handle)
        except (AttributeError, OSError):
            return ""
        return ""


class Win32InputProbe:
    """Default Win32 ctypes implementation of InputProbe (read-only queries)."""

    def get_idle_seconds(self) -> float:
        if sys.platform != "win32":
            return 0.0
        user32 = ctypes.windll.user32
        kernel32 = ctypes.windll.kernel32
        info = _LASTINPUTINFO()
        info.cbSize = ctypes.sizeof(_LASTINPUTINFO)
        if not user32.GetLastInputInfo(ctypes.byref(info)):
            return 0.0
        now_ms = int(kernel32.GetTickCount()) & 0xFFFFFFFF
        elapsed_ms = (now_ms - int(info.dwTime)) & 0xFFFFFFFF
        return elapsed_ms / 1000.0

    def get_cursor_pos(self) -> tuple[int, int]:
        if sys.platform != "win32":
            return (0, 0)
        pt = _POINT()
        if not ctypes.windll.user32.GetCursorPos(ctypes.byref(pt)):
            return (0, 0)
        return (int(pt.x), int(pt.y))

    def get_screen_size(self) -> tuple[int, int]:
        if sys.platform != "win32":
            return (0, 0)
        user32 = ctypes.windll.user32
        return (
            int(user32.GetSystemMetrics(_SM_CXSCREEN)),
            int(user32.GetSystemMetrics(_SM_CYSCREEN)),
        )


class PreDispatchLiveGuard:
    """DPI awareness locker and 1ms pre-dispatch window drift guard."""

    def __init__(self, probe: WindowProbe | None = None) -> None:
        self._probe: WindowProbe = probe if probe is not None else Win32WindowProbe()

    def lock_dpi_awareness(self) -> str:
        """Lock process DPI awareness (Per-Monitor V2 via SetProcessDpiAwarenessContext(-4))."""
        return self._probe.lock_dpi_awareness()

    def verify_before_dispatch(
        self,
        expected: WindowGeometry,
        *,
        max_drift_px: int = 12,
        require_foreground: bool = False,
    ) -> tuple[bool, str, WindowGeometry | None]:
        """Verify live window geometry, PID, and foreground state immediately before dispatch."""
        if max_drift_px < 0:
            raise ValueError("max_drift_px must be >= 0")

        actual = self._probe.get_window_geometry(expected.hwnd)
        if actual is None:
            return False, f"Target window hwnd={expected.hwnd} not found or closed", None

        if expected.pid and actual.pid != expected.pid:
            return (
                False,
                f"Window PID mismatch for hwnd={expected.hwnd}: expected {expected.pid}, got {actual.pid}",
                actual,
            )

        if require_foreground and not actual.is_foreground:
            return (
                False,
                f"Target window hwnd={expected.hwnd} is not foreground",
                actual,
            )

        drift = max(
            abs(actual.left - expected.left),
            abs(actual.top - expected.top),
            abs(actual.width - expected.width),
            abs(actual.height - expected.height),
        )
        if drift > max_drift_px:
            return (
                False,
                f"Window geometry drifted by {drift}px (max allowed {max_drift_px}px)",
                actual,
            )

        return True, f"Window geometry verified (drift={drift}px)", actual


class HumanYieldGuard:
    """0ms human-input yield guard with screen-corner failsafe."""

    def __init__(
        self,
        input_probe: InputProbe | None = None,
        *,
        corner_margin_px: int = 4,
    ) -> None:
        if corner_margin_px < 0:
            raise ValueError("corner_margin_px must be >= 0")
        self._probe: InputProbe = input_probe if input_probe is not None else Win32InputProbe()
        self._corner_margin_px = corner_margin_px

    def get_idle_seconds(self) -> float:
        """Return seconds elapsed since the last human keyboard/mouse input."""
        return max(0.0, float(self._probe.get_idle_seconds()))

    def is_corner_failsafe(self) -> bool:
        """Return True if the cursor is within <=4px of any of the four screen corners."""
        x, y = self._probe.get_cursor_pos()
        width, height = self._probe.get_screen_size()
        if width <= 0 or height <= 0:
            return False
        m = self._corner_margin_px
        near_left = x <= m
        near_right = x >= (width - 1 - m)
        near_top = y <= m
        near_bottom = y >= (height - 1 - m)
        return (near_left or near_right) and (near_top or near_bottom)

    def check_safe_to_act(self, *, min_idle_sec: float = 0.35, ignore_idle: bool = False) -> tuple[bool, str]:
        """Check corner failsafe and human idle threshold before any actuation."""
        if self.is_corner_failsafe():
            return False, "Corner failsafe triggered: cursor is in screen corner"
        if type(ignore_idle) is not bool:
            raise TypeError("ignore_idle must be a boolean")
        if min_idle_sec < 0.0:
            raise ValueError("min_idle_sec must be >= 0.0")
        if ignore_idle:
            return True, "Safe to act (human idle check explicitly ignored; corner failsafe active)"
        idle = self.get_idle_seconds()
        if idle < min_idle_sec:
            return (
                False,
                f"Human input active: idle={idle:.3f}s < min_idle_sec={min_idle_sec:.3f}s",
            )
        return True, f"Safe to act (idle={idle:.3f}s)"
