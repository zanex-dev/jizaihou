"""Pure-stdlib Win32 ctypes capture & actuation backends with multi-monitor virtual desktop math."""

from __future__ import annotations

from collections.abc import Sequence
import ctypes
from ctypes import wintypes
from dataclasses import dataclass
import struct
import sys
import time
from typing import Any

from jizaihou.channels.tier3_visual import RgbaFrame

_USER_FOCUS_IDLE_SECONDS = 0.8

# Virtual desktop system metrics (multi-monitor, may include negative left/top)
SM_XVIRTUALSCREEN = 76
SM_YVIRTUALSCREEN = 77
SM_CXVIRTUALSCREEN = 78
SM_CYVIRTUALSCREEN = 79

# PrintWindow / GDI capture constants
_PW_RENDERFULLCONTENT = 0x00000002
_SRCCOPY = 0x00CC0020
_BI_RGB = 0
_DIB_RGB_COLORS = 0

# SendInput constants
_INPUT_MOUSE = 0
_INPUT_KEYBOARD = 1

_MOUSEEVENTF_MOVE = 0x0001
_MOUSEEVENTF_LEFTDOWN = 0x0002
_MOUSEEVENTF_LEFTUP = 0x0004
_MOUSEEVENTF_RIGHTDOWN = 0x0008
_MOUSEEVENTF_RIGHTUP = 0x0010
_MOUSEEVENTF_MIDDLEDOWN = 0x0020
_MOUSEEVENTF_MIDDLEUP = 0x0040
_MOUSEEVENTF_VIRTUALDESK = 0x4000
_MOUSEEVENTF_ABSOLUTE = 0x8000

_KEYEVENTF_EXTENDEDKEY = 0x0001
_KEYEVENTF_KEYUP = 0x0002
_KEYEVENTF_UNICODE = 0x0004

# Background window message constants
_WM_KEYDOWN = 0x0100
_WM_KEYUP = 0x0101
_WM_CHAR = 0x0102
_WM_LBUTTONDOWN = 0x0201
_WM_LBUTTONUP = 0x0202
_WM_LBUTTONDBLCLK = 0x0203
_WM_RBUTTONDOWN = 0x0204
_WM_RBUTTONUP = 0x0205
_WM_RBUTTONDBLCLK = 0x0206
_WM_MBUTTONDOWN = 0x0207
_WM_MBUTTONUP = 0x0208
_WM_MBUTTONDBLCLK = 0x0209

_MK_LBUTTON = 0x0001
_MK_RBUTTON = 0x0002
_MK_MBUTTON = 0x0010

_ULONG_PTR = ctypes.c_size_t


WINDOW_STATE_HOST_HINT = (
    "Windows OS limits rendering and input for minimized, background or occluded windows. "
    "Restore the target and keep it visible in the foreground, even at a small visible size. "
    "Explicitly use window_restore/window_focus, or try params.background_message=True "
    "if the application supports background window messages, or a Tier 0/1 protocol channel."
)


class Win32TargetStateError(RuntimeError):
    def __init__(self, message: str, *, reason_code: str, window_state: str,
                 host_hint: str = WINDOW_STATE_HOST_HINT) -> None:
        super().__init__(message)
        self._reason_code, self._window_state, self._host_hint = reason_code, window_state, host_hint

    @property
    def reason_code(self) -> str:
        return self._reason_code

    @property
    def window_state(self) -> str:
        return self._window_state

    @property
    def host_hint(self) -> str:
        return self._host_hint


def is_window_minimized(hwnd: int, user32: Any = None) -> bool:
    hwnd = _validate_hwnd(hwnd)
    if user32 is None:
        user32, _ = _load_win32_user32_gdi32()
    is_iconic = getattr(user32, "IsIconic", None)
    return bool(is_iconic(wintypes.HWND(hwnd))) if callable(is_iconic) else False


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


class _BITMAPINFOHEADER(ctypes.Structure):
    _fields_ = [
        ("biSize", wintypes.DWORD),
        ("biWidth", wintypes.LONG),
        ("biHeight", wintypes.LONG),
        ("biPlanes", wintypes.WORD),
        ("biBitCount", wintypes.WORD),
        ("biCompression", wintypes.DWORD),
        ("biSizeImage", wintypes.DWORD),
        ("biXPelsPerMeter", wintypes.LONG),
        ("biYPelsPerMeter", wintypes.LONG),
        ("biClrUsed", wintypes.DWORD),
        ("biClrImportant", wintypes.DWORD),
    ]


class _BITMAPINFO(ctypes.Structure):
    _fields_ = [
        ("bmiHeader", _BITMAPINFOHEADER),
        ("bmiColors", wintypes.DWORD * 3),
    ]


class _MOUSEINPUT(ctypes.Structure):
    _fields_ = [
        ("dx", wintypes.LONG),
        ("dy", wintypes.LONG),
        ("mouseData", wintypes.DWORD),
        ("dwFlags", wintypes.DWORD),
        ("time", wintypes.DWORD),
        ("dwExtraInfo", _ULONG_PTR),
    ]


class _KEYBDINPUT(ctypes.Structure):
    _fields_ = [
        ("wVk", wintypes.WORD),
        ("wScan", wintypes.WORD),
        ("dwFlags", wintypes.DWORD),
        ("time", wintypes.DWORD),
        ("dwExtraInfo", _ULONG_PTR),
    ]


class _HARDWAREINPUT(ctypes.Structure):
    _fields_ = [
        ("uMsg", wintypes.DWORD),
        ("wParamL", wintypes.WORD),
        ("wParamH", wintypes.WORD),
    ]


class _INPUT_UNION(ctypes.Union):
    _fields_ = [
        ("mi", _MOUSEINPUT),
        ("ki", _KEYBDINPUT),
        ("hi", _HARDWAREINPUT),
    ]


class _INPUT(ctypes.Structure):
    _fields_ = [
        ("type", wintypes.DWORD),
        ("union", _INPUT_UNION),
    ]


_KEY_ALIASES: dict[str, str] = {
    "control": "ctrl",
    "menu": "alt",
    "option": "alt",
    "super": "win",
    "meta": "win",
    "cmd": "win",
    "lwin": "win",
    "return": "enter",
    "escape": "esc",
    "spacebar": "space",
    "bs": "backspace",
    "back": "backspace",
    "del": "delete",
    "ins": "insert",
    "pgup": "pageup",
    "pgdn": "pagedown",
    "caps": "capslock",
    "prtsc": "printscreen",
    "equals": "equal",
    "dot": "period",
    "backtick": "grave",
    "-": "minus",
    "=": "equal",
    "+": "plus",
    ",": "comma",
    ".": "period",
    "/": "slash",
    "\\": "backslash",
    ";": "semicolon",
    "'": "quote",
    "[": "lbracket",
    "]": "rbracket",
    "`": "grave",
}

_VK_TABLE: dict[str, int] = {
    # Modifiers
    "ctrl": 0x11,
    "lctrl": 0xA2,
    "rctrl": 0xA3,
    "shift": 0x10,
    "lshift": 0xA0,
    "rshift": 0xA1,
    "alt": 0x12,
    "lalt": 0xA4,
    "ralt": 0xA5,
    "win": 0x5B,
    "rwin": 0x5C,
    # Control / Navigation
    "backspace": 0x08,
    "tab": 0x09,
    "enter": 0x0D,
    "pause": 0x13,
    "capslock": 0x14,
    "esc": 0x1B,
    "space": 0x20,
    "pageup": 0x21,
    "pagedown": 0x22,
    "end": 0x23,
    "home": 0x24,
    "left": 0x25,
    "up": 0x26,
    "right": 0x27,
    "down": 0x28,
    "printscreen": 0x2C,
    "insert": 0x2D,
    "delete": 0x2E,
    "numlock": 0x90,
    "scrolllock": 0x91,
    # OEM punctuation
    "semicolon": 0xBA,
    "equal": 0xBB,
    "plus": 0xBB,
    "comma": 0xBC,
    "minus": 0xBD,
    "period": 0xBE,
    "slash": 0xBF,
    "grave": 0xC0,
    "lbracket": 0xDB,
    "backslash": 0xDC,
    "rbracket": 0xDD,
    "quote": 0xDE,
}

# Function keys F1..F24
for _fn_idx in range(1, 25):
    _VK_TABLE[f"f{_fn_idx}"] = 0x6F + _fn_idx

# Digits 0..9 and letters a..z
for _digit in "0123456789":
    _VK_TABLE[_digit] = ord(_digit)
for _letter in "abcdefghijklmnopqrstuvwxyz":
    _VK_TABLE[_letter] = ord(_letter.upper())

_MODIFIER_VKS: frozenset[int] = frozenset(
    {0x10, 0x11, 0x12, 0x5B, 0x5C, 0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5}
)

_EXTENDED_VKS: frozenset[int] = frozenset(
    {
        0x21,  # pageup
        0x22,  # pagedown
        0x23,  # end
        0x24,  # home
        0x25,  # left
        0x26,  # up
        0x27,  # right
        0x28,  # down
        0x2C,  # printscreen
        0x2D,  # insert
        0x2E,  # delete
        0x5B,  # lwin
        0x5C,  # rwin
        0xA3,  # rctrl
        0xA5,  # ralt
    }
)


@dataclass(frozen=True, slots=True)
class HotkeyChord:
    """Parsed hotkey chord with ordered Win32 virtual key down/up dispatch sequence."""

    tokens: tuple[str, ...]
    vk_codes: tuple[int, ...]
    modifiers: tuple[int, ...]
    primary_vk: int
    sequence: tuple[tuple[int, bool], ...]


def resolve_virtual_key(key: str) -> tuple[str, int]:
    """Normalize a key name and resolve its Win32 virtual key (VK) code."""
    if not isinstance(key, str):
        raise TypeError("key must be a string")
    raw = key.strip().lower()
    if not raw:
        raise ValueError("key token cannot be empty")
    canonical = _KEY_ALIASES.get(raw, raw)
    vk = _VK_TABLE.get(canonical)
    if vk is None:
        raise ValueError(f"Unsupported virtual key token: {key!r}")
    return canonical, vk


def parse_hotkey_chord(chord: str | Sequence[str]) -> HotkeyChord:
    """Parse a hotkey specification (e.g. 'ctrl+shift+s' or ['alt', 'f4']) into a dispatch sequence."""
    raw_tokens: list[str]
    if isinstance(chord, str):
        stripped = chord.strip()
        if not stripped:
            raise ValueError("hotkey chord cannot be empty")
        if stripped == "+":
            raw_tokens = ["plus"]
        else:
            if stripped.endswith("++"):
                stripped = stripped[:-2] + "+plus"
            raw_tokens = [part.strip() for part in stripped.split("+")]
            if any(not tok for tok in raw_tokens):
                raise ValueError(f"Invalid empty key token in hotkey chord: {chord!r}")
    elif isinstance(chord, Sequence) and not isinstance(chord, (bytes, bytearray)):
        if not chord:
            raise ValueError("hotkey chord sequence cannot be empty")
        raw_tokens = []
        for item in chord:
            if not isinstance(item, str) or not item.strip():
                raise ValueError(f"Invalid key token in hotkey chord: {item!r}")
            raw_tokens.append(item.strip())
    else:
        raise TypeError("chord must be a str or a sequence of str")

    mod_tokens: list[str] = []
    mod_vks: list[int] = []
    seen_mods: set[int] = set()
    primary_tokens: list[str] = []
    primary_vks: list[int] = []

    for tok in raw_tokens:
        canonical, vk = resolve_virtual_key(tok)
        if vk in _MODIFIER_VKS:
            if vk not in seen_mods:
                seen_mods.add(vk)
                mod_tokens.append(canonical)
                mod_vks.append(vk)
        else:
            primary_tokens.append(canonical)
            primary_vks.append(vk)

    if len(primary_vks) > 1:
        raise ValueError(
            f"Hotkey chord may contain at most one non-modifier primary key, got: {primary_tokens}"
        )

    if len(primary_vks) == 1:
        held_mods = tuple(mod_vks)
        primary_vk = primary_vks[0]
        ordered_tokens = tuple(mod_tokens + primary_tokens)
        ordered_vks = tuple(mod_vks + primary_vks)
    else:
        # Modifier-only chord: hold preceding modifiers and tap the final modifier
        held_mods = tuple(mod_vks[:-1])
        primary_vk = mod_vks[-1]
        ordered_tokens = tuple(mod_tokens)
        ordered_vks = tuple(mod_vks)

    seq: list[tuple[int, bool]] = []
    for vk in held_mods:
        seq.append((vk, False))
    seq.append((primary_vk, False))
    seq.append((primary_vk, True))
    for vk in reversed(held_mods):
        seq.append((vk, True))

    return HotkeyChord(
        tokens=ordered_tokens,
        vk_codes=ordered_vks,
        modifiers=held_mods,
        primary_vk=primary_vk,
        sequence=tuple(seq),
    )


def normalize_virtual_desk_coords(
    screen_x: int,
    screen_y: int,
    virtual_left: int,
    virtual_top: int,
    virtual_width: int,
    virtual_height: int,
) -> tuple[int, int]:
    """Map absolute screen pixel coordinates onto Win32 virtual desktop [0..65535] space.

    Supports multi-monitor layouts where secondary screens sit at negative left/top coordinates.
    """
    for name, val in (
        ("screen_x", screen_x),
        ("screen_y", screen_y),
        ("virtual_left", virtual_left),
        ("virtual_top", virtual_top),
        ("virtual_width", virtual_width),
        ("virtual_height", virtual_height),
    ):
        if isinstance(val, bool) or not isinstance(val, int):
            raise TypeError(f"{name} must be an integer")

    if virtual_width <= 0 or virtual_height <= 0:
        raise ValueError("virtual_width and virtual_height must be positive")

    if virtual_width == 1:
        nx = 0
    else:
        nx = round(((screen_x - virtual_left) * 65535) / (virtual_width - 1))

    if virtual_height == 1:
        ny = 0
    else:
        ny = round(((screen_y - virtual_top) * 65535) / (virtual_height - 1))

    nx = max(0, min(65535, int(nx)))
    ny = max(0, min(65535, int(ny)))
    return (nx, ny)


def bgra_to_rgba(
    bgra: bytes | bytearray | memoryview,
    *,
    force_opaque: bool = False,
) -> bytes:
    """Convert a 32-bit BGRA pixel buffer to RGBA by swapping B and R channels in-place."""
    if not isinstance(bgra, (bytes, bytearray, memoryview)):
        raise TypeError("bgra must be a bytes-like object")
    buf = bytearray(bgra)
    if len(buf) % 4 != 0:
        raise ValueError("BGRA buffer length must be a multiple of 4")
    buf[0::4], buf[2::4] = buf[2::4], buf[0::4]
    if force_opaque:
        buf[3::4] = b"\xff" * (len(buf) // 4)
    return bytes(buf)


def _validate_hwnd(hwnd: int) -> int:
    if isinstance(hwnd, bool) or not isinstance(hwnd, int) or hwnd <= 0:
        raise ValueError("hwnd must be a positive integer")
    return hwnd


def _validate_button(button: str) -> str:
    if not isinstance(button, str):
        raise TypeError("button must be a string")
    norm = button.strip().lower()
    if norm not in {"left", "right", "middle"}:
        raise ValueError(f"Unsupported mouse button: {button!r}")
    return norm


def _make_lparam(x: int, y: int) -> int:
    return ((int(y) & 0xFFFF) << 16) | (int(x) & 0xFFFF)


def _build_key_input(vk: int, *, is_up: bool = False) -> _INPUT:
    flags = 0
    if vk in _EXTENDED_VKS:
        flags |= _KEYEVENTF_EXTENDEDKEY
    if is_up:
        flags |= _KEYEVENTF_KEYUP
    inp = _INPUT()
    inp.type = _INPUT_KEYBOARD
    inp.union.ki.wVk = vk
    inp.union.ki.wScan = 0
    inp.union.ki.dwFlags = flags
    inp.union.ki.time = 0
    inp.union.ki.dwExtraInfo = 0
    return inp


def _build_unicode_input(code_unit: int, *, is_up: bool = False) -> _INPUT:
    flags = _KEYEVENTF_UNICODE | (_KEYEVENTF_KEYUP if is_up else 0)
    inp = _INPUT()
    inp.type = _INPUT_KEYBOARD
    inp.union.ki.wVk = 0
    inp.union.ki.wScan = code_unit
    inp.union.ki.dwFlags = flags
    inp.union.ki.time = 0
    inp.union.ki.dwExtraInfo = 0
    return inp


def _build_mouse_input(dx: int, dy: int, flags: int) -> _INPUT:
    inp = _INPUT()
    inp.type = _INPUT_MOUSE
    inp.union.mi.dx = dx
    inp.union.mi.dy = dy
    inp.union.mi.mouseData = 0
    inp.union.mi.dwFlags = flags
    inp.union.mi.time = 0
    inp.union.mi.dwExtraInfo = 0
    return inp


def _load_win32_user32_gdi32() -> tuple[Any, Any]:
    if sys.platform != "win32":
        raise RuntimeError("Win32 actuation backends require Windows (sys.platform == 'win32')")

    user32 = ctypes.WinDLL("user32", use_last_error=True)
    gdi32 = ctypes.WinDLL("gdi32", use_last_error=True)

    user32.IsWindow.argtypes = [wintypes.HWND]
    user32.IsWindow.restype = wintypes.BOOL

    for name, args in (("IsIconic", [wintypes.HWND]), ("ShowWindow", [wintypes.HWND, ctypes.c_int]),
                       ("SetForegroundWindow", [wintypes.HWND])):
        fn = getattr(user32, name, None)
        if fn is not None:
            fn.argtypes, fn.restype = args, wintypes.BOOL

    user32.GetForegroundWindow.argtypes = []
    user32.GetForegroundWindow.restype = wintypes.HWND

    user32.IsChild.argtypes = [wintypes.HWND, wintypes.HWND]
    user32.IsChild.restype = wintypes.BOOL

    user32.GetWindowRect.argtypes = [wintypes.HWND, ctypes.POINTER(_RECT)]
    user32.GetWindowRect.restype = wintypes.BOOL

    user32.WindowFromPoint.argtypes = [_POINT]
    user32.WindowFromPoint.restype = wintypes.HWND

    user32.GetWindowDC.argtypes = [wintypes.HWND]
    user32.GetWindowDC.restype = wintypes.HDC

    user32.ReleaseDC.argtypes = [wintypes.HWND, wintypes.HDC]
    user32.ReleaseDC.restype = ctypes.c_int

    user32.PrintWindow.argtypes = [wintypes.HWND, wintypes.HDC, wintypes.UINT]
    user32.PrintWindow.restype = wintypes.BOOL

    user32.GetSystemMetrics.argtypes = [ctypes.c_int]
    user32.GetSystemMetrics.restype = ctypes.c_int

    user32.ScreenToClient.argtypes = [wintypes.HWND, ctypes.POINTER(_POINT)]
    user32.ScreenToClient.restype = wintypes.BOOL

    user32.SendInput.argtypes = [wintypes.UINT, ctypes.POINTER(_INPUT), ctypes.c_int]
    user32.SendInput.restype = wintypes.UINT

    user32.PostMessageW.argtypes = [
        wintypes.HWND,
        wintypes.UINT,
        wintypes.WPARAM,
        wintypes.LPARAM,
    ]
    user32.PostMessageW.restype = wintypes.BOOL

    gdi32.CreateCompatibleDC.argtypes = [wintypes.HDC]
    gdi32.CreateCompatibleDC.restype = wintypes.HDC

    gdi32.CreateCompatibleBitmap.argtypes = [wintypes.HDC, ctypes.c_int, ctypes.c_int]
    gdi32.CreateCompatibleBitmap.restype = wintypes.HBITMAP

    gdi32.SelectObject.argtypes = [wintypes.HDC, wintypes.HGDIOBJ]
    gdi32.SelectObject.restype = wintypes.HGDIOBJ

    gdi32.BitBlt.argtypes = [
        wintypes.HDC,
        ctypes.c_int,
        ctypes.c_int,
        ctypes.c_int,
        ctypes.c_int,
        wintypes.HDC,
        ctypes.c_int,
        ctypes.c_int,
        wintypes.DWORD,
    ]
    gdi32.BitBlt.restype = wintypes.BOOL

    gdi32.GetDIBits.argtypes = [
        wintypes.HDC,
        wintypes.HBITMAP,
        wintypes.UINT,
        wintypes.UINT,
        ctypes.c_void_p,
        ctypes.POINTER(_BITMAPINFO),
        wintypes.UINT,
    ]
    gdi32.GetDIBits.restype = ctypes.c_int

    gdi32.DeleteObject.argtypes = [wintypes.HGDIOBJ]
    gdi32.DeleteObject.restype = wintypes.BOOL

    gdi32.DeleteDC.argtypes = [wintypes.HDC]
    gdi32.DeleteDC.restype = wintypes.BOOL

    return user32, gdi32


class Win32CaptureBackend:
    """HWND-scoped Win32 capture backend using PrintWindow(PW_RENDERFULLCONTENT) with BitBlt fallback."""

    def __init__(self, *, force_opaque: bool = False) -> None:
        self._force_opaque = bool(force_opaque)

    def capture_window(self, hwnd: int) -> RgbaFrame:
        hwnd_val = _validate_hwnd(hwnd)
        user32, gdi32 = _load_win32_user32_gdi32()
        hwnd_arg = wintypes.HWND(hwnd_val)

        if not user32.IsWindow(hwnd_arg):
            raise ValueError(f"Window handle does not exist: {hwnd_val}")

        if is_window_minimized(hwnd_val, user32):
            raise Win32TargetStateError(f"Window {hwnd_val} is minimized", reason_code="window_minimized", window_state="minimized")

        rect = _RECT()
        if not user32.GetWindowRect(hwnd_arg, ctypes.byref(rect)):
            raise RuntimeError(f"GetWindowRect failed for hwnd={hwnd_val}")

        width = int(rect.right - rect.left)
        height = int(rect.bottom - rect.top)
        if width <= 0 or height <= 0:
            raise RuntimeError(f"Window {hwnd_val} has non-positive dimensions ({width}x{height})")

        window_dc = None
        mem_dc = None
        bitmap = None
        old_obj = None
        try:
            window_dc = user32.GetWindowDC(hwnd_arg)
            if not window_dc:
                raise RuntimeError(f"GetWindowDC failed for hwnd={hwnd_val}")

            mem_dc = gdi32.CreateCompatibleDC(window_dc)
            if not mem_dc:
                raise RuntimeError(f"CreateCompatibleDC failed for hwnd={hwnd_val}")

            bitmap = gdi32.CreateCompatibleBitmap(window_dc, width, height)
            if not bitmap:
                raise RuntimeError(f"CreateCompatibleBitmap failed for hwnd={hwnd_val}")

            old_obj = gdi32.SelectObject(mem_dc, bitmap)
            if not old_obj:
                raise RuntimeError(f"SelectObject failed for hwnd={hwnd_val}")

            captured = bool(user32.PrintWindow(hwnd_arg, mem_dc, _PW_RENDERFULLCONTENT))
            if not captured:
                captured = bool(
                    gdi32.BitBlt(mem_dc, 0, 0, width, height, window_dc, 0, 0, _SRCCOPY)
                )
            if not captured:
                raise RuntimeError(f"Both PrintWindow and BitBlt failed for hwnd={hwnd_val}")

            bmi = _BITMAPINFO()
            bmi.bmiHeader.biSize = ctypes.sizeof(_BITMAPINFOHEADER)
            bmi.bmiHeader.biWidth = width
            bmi.bmiHeader.biHeight = -height  # top-down DIB
            bmi.bmiHeader.biPlanes = 1
            bmi.bmiHeader.biBitCount = 32
            bmi.bmiHeader.biCompression = _BI_RGB
            bmi.bmiHeader.biSizeImage = width * height * 4

            buf = bytearray(width * height * 4)
            c_buf = (ctypes.c_char * len(buf)).from_buffer(buf)
            scanlines = int(
                gdi32.GetDIBits(
                    mem_dc,
                    bitmap,
                    0,
                    height,
                    ctypes.byref(c_buf),
                    ctypes.byref(bmi),
                    _DIB_RGB_COLORS,
                )
            )
            if scanlines <= 0:
                raise RuntimeError(f"GetDIBits failed for hwnd={hwnd_val}")

            # Swap B and R channels in-place on the captured 32-bit BGRA buffer
            buf[0::4], buf[2::4] = buf[2::4], buf[0::4]
            if self._force_opaque:
                buf[3::4] = b"\xff" * (width * height)
            return RgbaFrame(width=width, height=height, rgba_bytes=bytes(buf))
        finally:
            if mem_dc and old_obj:
                gdi32.SelectObject(mem_dc, old_obj)
            if bitmap:
                gdi32.DeleteObject(bitmap)
            if mem_dc:
                gdi32.DeleteDC(mem_dc)
            if window_dc:
                user32.ReleaseDC(hwnd_arg, window_dc)


def wait_for_user_focus(
    hwnd: int, *, started: float, await_user_focus_ms: int, human_guard: Any,
    cancel_event: Any, ignore_human_yield: bool = False, probe: Any = None, user32: Any = None,
) -> dict[str, Any]:
    """Observe foreground and idle time without activating or restoring the target."""
    if not all(callable(getattr(human_guard, name, None)) for name in ("is_corner_failsafe", "get_idle_seconds")):
        raise ValueError("await_user_focus_ms requires a human-input guard")
    if probe is None and user32 is None:
        user32, _ = _load_win32_user32_gdi32()
    metadata = {"ignore_human_yield": True} if ignore_human_yield else {}
    deadline = started + await_user_focus_ms / 1000
    phase = "focus"
    while True:
        if human_guard.is_corner_failsafe() or (cancel_event is not None and cancel_event.is_set()):
            reason = "human_yield"
            break
        if time.monotonic() >= deadline:
            reason = "human_input_active" if phase == "idle" else "foreground_lock"
            break
        if probe is None:
            foreground = user32.GetForegroundWindow()
            focused = int(getattr(foreground, "value", foreground) or 0) == hwnd and not is_window_minimized(hwnd, user32)
        else:
            geometry = probe.get_window_geometry(hwnd)
            focused = geometry is not None and geometry.is_foreground
        if phase == "idle" and not focused:
            reason = "foreground_lock"
            break
        if focused:
            phase = "idle"
            if (ignore_human_yield or human_guard.get_idle_seconds() >= _USER_FOCUS_IDLE_SECONDS) and time.monotonic() < deadline:
                return {"hwnd": hwnd, "focused": True, "waited_ms": (time.monotonic() - started) * 1000, "phase": "ready", **metadata}
        remaining = deadline - time.monotonic()
        if remaining > 0:
            time.sleep(min(0.1, remaining))
    return {"hwnd": hwnd, "focused": False, "needs_user_focus": True, "reason_code": reason,
            "host_hint": "Focus wait stopped; bring the target to the foreground and leave input idle, then retry",
            "waited_ms": min(await_user_focus_ms, (time.monotonic() - started) * 1000), "phase": phase,
            "retryable": False, "fallback_allowed": False, **metadata}


class Win32InputBackend:
    """Production Win32 input backend supporting SendInput virtual-desktop math and PostMessageW."""

    def __init__(self, *, background_message: bool = False) -> None:
        self._background_message = bool(background_message)

    @property
    def background_message(self) -> bool:
        return self._background_message

    @staticmethod
    def _verify_send_input_target(
        user32: Any,
        hwnd_val: int,
        hwnd_arg: wintypes.HWND,
    ) -> None:
        """Verify target HWND exists and matches the foreground window (or child/parent of it)."""
        if not user32.IsWindow(hwnd_arg):
            raise ValueError(f"Window handle does not exist: {hwnd_val}")

        if is_window_minimized(hwnd_val, user32):
            raise Win32TargetStateError(f"Window {hwnd_val} is minimized", reason_code="window_minimized", window_state="minimized")

        raw_fg = user32.GetForegroundWindow()
        if hasattr(raw_fg, "value"):
            raw_fg = raw_fg.value
        fg = int(raw_fg or 0)
        if fg <= 0:
            raise Win32TargetStateError(
                f"Refusing SendInput to hwnd={hwnd_val}: no active foreground window (foreground={fg})",
                reason_code="window_not_foreground", window_state="background",
            )

        if fg == hwnd_val:
            return

        is_child_fn = getattr(user32, "IsChild", None)
        if callable(is_child_fn):
            fg_arg = wintypes.HWND(fg)
            if bool(is_child_fn(fg_arg, hwnd_arg)) or bool(is_child_fn(hwnd_arg, fg_arg)):
                return

        raise Win32TargetStateError(
            f"Refusing SendInput to non-foreground hwnd={hwnd_val} (foreground={fg})",
            reason_code="window_not_foreground", window_state="background",
        )

    def restore_window(self, hwnd: int) -> dict[str, Any]:
        hwnd_val = _validate_hwnd(hwnd)
        user32, _ = _load_win32_user32_gdi32()
        hwnd_arg = wintypes.HWND(hwnd_val)
        if not user32.IsWindow(hwnd_arg):
            raise ValueError(f"Window handle does not exist: {hwnd_val}")
        show = getattr(user32, "ShowWindow", None)
        if not callable(show):
            raise RuntimeError("ShowWindow is unavailable")
        show(hwnd_arg, 9)  # SW_RESTORE; return value reports prior visibility, not success.
        return {"hwnd": hwnd_val, "restored": not is_window_minimized(hwnd_val, user32)}

    def focus_window(self, hwnd: int, *, await_user_focus_ms: int = 0, human_guard: Any = None, cancel_event: Any = None, ignore_human_yield: bool = False) -> dict[str, Any]:
        if type(ignore_human_yield) is not bool:
            raise ValueError("ignore_human_yield must be a boolean")
        if type(await_user_focus_ms) is not int or not 0 <= await_user_focus_ms <= 30000:
            raise ValueError("await_user_focus_ms must be an integer between 0 and 30000")
        if await_user_focus_ms and not all(callable(getattr(human_guard, name, None)) for name in ("is_corner_failsafe", "get_idle_seconds")):
            raise ValueError("await_user_focus_ms requires a human-input guard")
        if ignore_human_yield and not callable(getattr(human_guard, "is_corner_failsafe", None)):
            raise ValueError("ignore_human_yield requires a human-input guard")
        metadata = {"ignore_human_yield": True} if ignore_human_yield else {}
        started = time.monotonic()
        hwnd_val = _validate_hwnd(hwnd)
        user32, _ = _load_win32_user32_gdi32()
        hwnd_arg = wintypes.HWND(hwnd_val)
        if not user32.IsWindow(hwnd_arg):
            raise ValueError(f"Window handle does not exist: {hwnd_val}")
        if (await_user_focus_ms or ignore_human_yield) and (human_guard.is_corner_failsafe() or (cancel_event is not None and cancel_event.is_set())):
            return {"hwnd": hwnd_val, "focused": False, "needs_user_focus": True, "reason_code": "human_yield",
                    "host_hint": "Focus wait cancelled or corner failsafe triggered", "waited_ms": 0, "phase": "focus", **metadata}
        if is_window_minimized(hwnd_val, user32):
            self.restore_window(hwnd_val)
        focus = getattr(user32, "SetForegroundWindow", None)
        if callable(focus):
            focus(hwnd_arg)
        if await_user_focus_ms:
            return wait_for_user_focus(hwnd_val, started=started, await_user_focus_ms=await_user_focus_ms,
                human_guard=human_guard, cancel_event=cancel_event, ignore_human_yield=ignore_human_yield, user32=user32)
        foreground = user32.GetForegroundWindow()
        focused = int(getattr(foreground, "value", foreground) or 0) == hwnd_val
        if ignore_human_yield and (human_guard.is_corner_failsafe() or (cancel_event is not None and cancel_event.is_set())):
            return {"hwnd": hwnd_val, "focused": False, "reason_code": "human_yield",
                    "host_hint": "Focus cancelled or corner failsafe triggered", **metadata}
        return {"hwnd": hwnd_val, "focused": focused, **metadata, **({} if focused else {
            "reason_code": "foreground_lock", "needs_user_focus": True, "host_hint": "Windows OS foreground lock blocked focus; manually bring the target to the foreground."})}

    def _dispatch_inputs(self, user32: Any, inputs: list[_INPUT]) -> int:
        if not inputs:
            return 0
        arr = (_INPUT * len(inputs))(*inputs)
        sent = int(user32.SendInput(len(inputs), arr, ctypes.sizeof(_INPUT)))
        if sent != len(inputs):
            err = ctypes.get_last_error()
            raise RuntimeError(
                f"SendInput dispatched {sent}/{len(inputs)} events (win32_error={err})"
            )
        return sent

    def click(
        self,
        hwnd: int,
        x: int,
        y: int,
        *,
        button: str = "left",
        double: bool = False,
        background_message: bool | None = None,
    ) -> dict[str, Any]:
        """Click at physical pixel offset (x, y) relative to hwnd's top-left corner."""
        hwnd_val = _validate_hwnd(hwnd)
        if isinstance(x, bool) or not isinstance(x, int):
            raise TypeError("x must be an integer")
        if isinstance(y, bool) or not isinstance(y, int):
            raise TypeError("y must be an integer")
        button_norm = _validate_button(button)
        if background_message is not None and not isinstance(background_message, bool):
            raise TypeError("background_message must be a boolean or None")

        user32, _ = _load_win32_user32_gdi32()
        hwnd_arg = wintypes.HWND(hwnd_val)
        background_message = self._background_message if background_message is None else background_message
        if background_message:
            if not user32.IsWindow(hwnd_arg):
                raise ValueError(f"Window handle does not exist: {hwnd_val}")
            if is_window_minimized(hwnd_val, user32):
                raise Win32TargetStateError(f"Window {hwnd_val} is minimized", reason_code="window_minimized", window_state="minimized")
        else:
            self._verify_send_input_target(user32, hwnd_val, hwnd_arg)

        rect = _RECT()
        if not user32.GetWindowRect(hwnd_arg, ctypes.byref(rect)):
            raise RuntimeError(f"GetWindowRect failed for hwnd={hwnd_val}")

        if not (0 <= x < rect.right - rect.left and 0 <= y < rect.bottom - rect.top):
            raise ValueError(f"Click offset ({x}, {y}) is outside hwnd={hwnd_val}")

        screen_x = int(rect.left) + x
        screen_y = int(rect.top) + y

        if background_message:
            pt = _POINT(screen_x, screen_y)
            if user32.ScreenToClient(hwnd_arg, ctypes.byref(pt)):
                client_x, client_y = int(pt.x), int(pt.y)
            else:
                client_x, client_y = x, y
            lparam = _make_lparam(client_x, client_y)
            msg_map = {
                "left": (_WM_LBUTTONDOWN, _WM_LBUTTONUP, _WM_LBUTTONDBLCLK, _MK_LBUTTON),
                "right": (_WM_RBUTTONDOWN, _WM_RBUTTONUP, _WM_RBUTTONDBLCLK, _MK_RBUTTON),
                "middle": (_WM_MBUTTONDOWN, _WM_MBUTTONUP, _WM_MBUTTONDBLCLK, _MK_MBUTTON),
            }
            down_msg, up_msg, dbl_msg, wparam_down = msg_map[button_norm]
            sequence = (
                [(down_msg, wparam_down), (up_msg, 0), (dbl_msg, wparam_down), (up_msg, 0)]
                if double
                else [(down_msg, wparam_down), (up_msg, 0)]
            )
            for msg, wp in sequence:
                if not user32.PostMessageW(hwnd_arg, msg, wp, lparam):
                    err = ctypes.get_last_error()
                    raise RuntimeError(f"PostMessageW failed for msg=0x{msg:04X} (win32_error={err})")
            return {
                "mode": "post_message",
                "hwnd": hwnd_val,
                "x": x,
                "y": y,
                "client_x": client_x,
                "client_y": client_y,
                "button": button_norm,
                "double": bool(double),
                "events_sent": len(sequence),
            }

        window_from_point = getattr(user32, "WindowFromPoint", None)
        if callable(window_from_point):
            hit = window_from_point(_POINT(screen_x, screen_y))
            if hasattr(hit, "value"):
                hit = hit.value
            hit = int(hit or 0)
            is_child = getattr(user32, "IsChild", None)
            if hit != hwnd_val and not (hit and callable(is_child) and is_child(hwnd_arg, wintypes.HWND(hit))):
                raise Win32TargetStateError(f"Refusing SendInput to hwnd={hwnd_val}: click hits hwnd={hit}",
                                            reason_code="window_occluded", window_state="occluded")

        v_left = int(user32.GetSystemMetrics(SM_XVIRTUALSCREEN))
        v_top = int(user32.GetSystemMetrics(SM_YVIRTUALSCREEN))
        v_width = int(user32.GetSystemMetrics(SM_CXVIRTUALSCREEN))
        v_height = int(user32.GetSystemMetrics(SM_CYVIRTUALSCREEN))
        norm_x, norm_y = normalize_virtual_desk_coords(
            screen_x,
            screen_y,
            v_left,
            v_top,
            v_width,
            v_height,
        )

        btn_flags = {
            "left": (_MOUSEEVENTF_LEFTDOWN, _MOUSEEVENTF_LEFTUP),
            "right": (_MOUSEEVENTF_RIGHTDOWN, _MOUSEEVENTF_RIGHTUP),
            "middle": (_MOUSEEVENTF_MIDDLEDOWN, _MOUSEEVENTF_MIDDLEUP),
        }
        down_flag, up_flag = btn_flags[button_norm]
        abs_flags = _MOUSEEVENTF_ABSOLUTE | _MOUSEEVENTF_VIRTUALDESK

        inputs: list[_INPUT] = [
            _build_mouse_input(norm_x, norm_y, _MOUSEEVENTF_MOVE | abs_flags),
            _build_mouse_input(norm_x, norm_y, down_flag | abs_flags),
            _build_mouse_input(norm_x, norm_y, up_flag | abs_flags),
        ]
        if double:
            inputs.append(_build_mouse_input(norm_x, norm_y, down_flag | abs_flags))
            inputs.append(_build_mouse_input(norm_x, norm_y, up_flag | abs_flags))

        sent = self._dispatch_inputs(user32, inputs)
        return {
            "mode": "send_input",
            "hwnd": hwnd_val,
            "x": x,
            "y": y,
            "screen_x": screen_x,
            "screen_y": screen_y,
            "norm_x": norm_x,
            "norm_y": norm_y,
            "button": button_norm,
            "double": bool(double),
            "events_sent": sent,
        }

    def hotkey(self, hwnd: int, chord: str | Sequence[str], *, background_message: bool | None = None) -> dict[str, Any]:
        """Dispatch a modifier+key chord (modifiers down -> primary down/up -> modifiers up reversed)."""
        hwnd_val = _validate_hwnd(hwnd)
        if background_message is not None and not isinstance(background_message, bool):
            raise TypeError("background_message must be a boolean or None")
        parsed = parse_hotkey_chord(chord)
        user32, _ = _load_win32_user32_gdi32()
        hwnd_arg = wintypes.HWND(hwnd_val)

        if (self._background_message if background_message is None else background_message):
            if not user32.IsWindow(hwnd_arg):
                raise ValueError(f"Window handle does not exist: {hwnd_val}")
            for vk, is_up in parsed.sequence:
                msg = _WM_KEYUP if is_up else _WM_KEYDOWN
                lparam = 0xC0000001 if is_up else 0x00000001
                if not user32.PostMessageW(hwnd_arg, msg, vk, lparam):
                    err = ctypes.get_last_error()
                    raise RuntimeError(f"PostMessageW failed for vk=0x{vk:02X} (win32_error={err})")
            return {
                "mode": "post_message",
                "hwnd": hwnd_val,
                "chord": "+".join(parsed.tokens),
                "tokens": parsed.tokens,
                "vk_codes": parsed.vk_codes,
                "events_sent": len(parsed.sequence),
            }

        self._verify_send_input_target(user32, hwnd_val, hwnd_arg)
        inputs = [_build_key_input(vk, is_up=is_up) for vk, is_up in parsed.sequence]
        sent = self._dispatch_inputs(user32, inputs)
        return {
            "mode": "send_input",
            "hwnd": hwnd_val,
            "chord": "+".join(parsed.tokens),
            "tokens": parsed.tokens,
            "vk_codes": parsed.vk_codes,
            "events_sent": sent,
        }

    def key_press(self, hwnd: int, key: str, *, background_message: bool | None = None) -> dict[str, Any]:
        """Press a single key (or chord string) via the configured Win32 transport."""
        return self.hotkey(hwnd, key, background_message=background_message)

    def type_text(self, hwnd: int, text: str, *, background_message: bool | None = None) -> dict[str, Any]:
        """Type arbitrary Unicode text via KEYEVENTF_UNICODE (or WM_CHAR in background mode)."""
        hwnd_val = _validate_hwnd(hwnd)
        if not isinstance(text, str):
            raise TypeError("text must be a string")
        if background_message is not None and not isinstance(background_message, bool):
            raise TypeError("background_message must be a boolean or None")

        encoded = text.encode("utf-16-le")
        unit_count = len(encoded) // 2
        code_units = struct.unpack(f"<{unit_count}H", encoded) if unit_count else ()

        user32, _ = _load_win32_user32_gdi32()
        hwnd_arg = wintypes.HWND(hwnd_val)

        if (self._background_message if background_message is None else background_message):
            if not user32.IsWindow(hwnd_arg):
                raise ValueError(f"Window handle does not exist: {hwnd_val}")
            if not code_units:
                return {
                    "mode": "post_message",
                    "hwnd": hwnd_val,
                    "length": 0,
                    "code_units": 0,
                    "events_sent": 0,
                }
            for unit in code_units:
                if not user32.PostMessageW(hwnd_arg, _WM_CHAR, unit, 0):
                    err = ctypes.get_last_error()
                    raise RuntimeError(f"PostMessageW(WM_CHAR) failed (win32_error={err})")
            return {
                "mode": "post_message",
                "hwnd": hwnd_val,
                "length": len(text),
                "code_units": unit_count,
                "events_sent": unit_count,
            }

        self._verify_send_input_target(user32, hwnd_val, hwnd_arg)
        if not code_units:
            return {
                "mode": "send_input",
                "hwnd": hwnd_val,
                "length": 0,
                "code_units": 0,
                "events_sent": 0,
            }

        inputs: list[_INPUT] = []
        for unit in code_units:
            inputs.append(_build_unicode_input(unit, is_up=False))
            inputs.append(_build_unicode_input(unit, is_up=True))
        sent = self._dispatch_inputs(user32, inputs)
        return {
            "mode": "send_input",
            "hwnd": hwnd_val,
            "length": len(text),
            "code_units": unit_count,
            "events_sent": sent,
        }


__all__ = [
    "HotkeyChord",
    "SM_CXVIRTUALSCREEN",
    "SM_CYVIRTUALSCREEN",
    "SM_XVIRTUALSCREEN",
    "SM_YVIRTUALSCREEN",
    "Win32CaptureBackend",
    "Win32InputBackend",
    "Win32TargetStateError",
    "is_window_minimized",
    "bgra_to_rgba",
    "normalize_virtual_desk_coords",
    "parse_hotkey_chord",
    "resolve_virtual_key",
]
