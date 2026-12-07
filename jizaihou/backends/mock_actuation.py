"""Zero-syscall in-memory window canvas backend implementing CaptureBackend, InputBackend, and WindowProbe."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from jizaihou.backends.win32_actuation import parse_hotkey_chord
from jizaihou.channels.tier3_visual import RgbaFrame
from jizaihou.core.contracts import WindowGeometry


def _validate_rgba(rgba: tuple[int, int, int, int]) -> bytes:
    if len(rgba) != 4:
        raise ValueError("rgba must be a 4-tuple (r, g, b, a)")
    vals: list[int] = []
    for channel in rgba:
        if isinstance(channel, bool) or not isinstance(channel, int) or not (0 <= channel <= 255):
            raise ValueError(f"RGBA channel must be an integer in 0..255, got {channel!r}")
        vals.append(channel)
    return bytes(vals)


@dataclass(slots=True)
class _MockWindowSurface:
    geometry: WindowGeometry
    pixels: bytearray


class MockWindowCanvasBackend:
    """Deterministic, zero-syscall emulator for visual capture, input recording, and window probing."""

    def __init__(self, *, dpi_mode: str = "mock_per_monitor_v2") -> None:
        self._dpi_mode = dpi_mode
        self.dpi_locked = False
        self._windows: dict[int, _MockWindowSurface] = {}
        self.events: list[dict[str, Any]] = []

    def register_window(
        self,
        hwnd: int,
        width: int,
        height: int,
        *,
        background_rgba: tuple[int, int, int, int] = (20, 24, 32, 255),
        left: int = 0,
        top: int = 0,
        pid: int = 1000,
        process_name: str = "mock_app.exe",
        title: str = "Mock Window",
        dpi_scale: float = 1.0,
        is_foreground: bool = True,
    ) -> WindowGeometry:
        """Create or replace an in-memory window canvas and its WindowGeometry metadata."""
        if isinstance(hwnd, bool) or not isinstance(hwnd, int) or hwnd <= 0:
            raise ValueError("hwnd must be a positive integer")
        if isinstance(width, bool) or not isinstance(width, int) or width <= 0:
            raise ValueError("width must be a positive integer")
        if isinstance(height, bool) or not isinstance(height, int) or height <= 0:
            raise ValueError("height must be a positive integer")

        bg_pixel = _validate_rgba(background_rgba)
        pixels = bytearray(bg_pixel * (width * height))
        geometry = WindowGeometry(
            hwnd=hwnd,
            pid=pid,
            process_name=process_name,
            title=title,
            left=left,
            top=top,
            width=width,
            height=height,
            dpi_scale=dpi_scale,
            is_foreground=is_foreground,
        )
        self._windows[hwnd] = _MockWindowSurface(geometry=geometry, pixels=pixels)
        return geometry

    def unregister_window(self, hwnd: int) -> None:
        """Remove a registered mock window (simulates window close)."""
        self._windows.pop(hwnd, None)

    def set_frame(self, hwnd: int, frame: RgbaFrame) -> None:
        """Replace a registered window's entire RGBA pixel buffer."""
        surface = self._require_surface(hwnd)
        surface.pixels = bytearray(frame.rgba_bytes)
        if frame.width != surface.geometry.width or frame.height != surface.geometry.height:
            g = surface.geometry
            surface.geometry = WindowGeometry(
                hwnd=g.hwnd,
                pid=g.pid,
                process_name=g.process_name,
                title=g.title,
                left=g.left,
                top=g.top,
                width=frame.width,
                height=frame.height,
                dpi_scale=g.dpi_scale,
                is_foreground=g.is_foreground,
            )

    def paste_frame(
        self,
        hwnd: int,
        patch: RgbaFrame,
        x: int,
        y: int,
        *,
        alpha_blend: bool = False,
    ) -> None:
        """Blit an RgbaFrame icon/patch onto the in-memory window canvas at (x, y)."""
        if isinstance(x, bool) or not isinstance(x, int):
            raise TypeError("x must be an integer")
        if isinstance(y, bool) or not isinstance(y, int):
            raise TypeError("y must be an integer")

        surface = self._require_surface(hwnd)
        canvas_w = surface.geometry.width
        canvas_h = surface.geometry.height

        dst_x0 = max(0, x)
        dst_y0 = max(0, y)
        dst_x1 = min(canvas_w, x + patch.width)
        dst_y1 = min(canvas_h, y + patch.height)
        if dst_x0 >= dst_x1 or dst_y0 >= dst_y1:
            return

        src_x0 = dst_x0 - x
        src_y0 = dst_y0 - y
        copy_w = dst_x1 - dst_x0
        copy_h = dst_y1 - dst_y0

        dst_stride = canvas_w * 4
        src_stride = patch.width * 4

        if not alpha_blend:
            row_bytes = copy_w * 4
            for row in range(copy_h):
                dst_off = (dst_y0 + row) * dst_stride + dst_x0 * 4
                src_off = (src_y0 + row) * src_stride + src_x0 * 4
                surface.pixels[dst_off : dst_off + row_bytes] = patch.rgba_bytes[
                    src_off : src_off + row_bytes
                ]
            return

        for row in range(copy_h):
            dst_row = (dst_y0 + row) * dst_stride
            src_row = (src_y0 + row) * src_stride
            for col in range(copy_w):
                d_idx = dst_row + (dst_x0 + col) * 4
                s_idx = src_row + (src_x0 + col) * 4
                sa = patch.rgba_bytes[s_idx + 3]
                if sa == 0:
                    continue
                if sa == 255:
                    surface.pixels[d_idx : d_idx + 4] = patch.rgba_bytes[s_idx : s_idx + 4]
                else:
                    inv = 255 - sa
                    surface.pixels[d_idx] = (
                        patch.rgba_bytes[s_idx] * sa + surface.pixels[d_idx] * inv
                    ) // 255
                    surface.pixels[d_idx + 1] = (
                        patch.rgba_bytes[s_idx + 1] * sa + surface.pixels[d_idx + 1] * inv
                    ) // 255
                    surface.pixels[d_idx + 2] = (
                        patch.rgba_bytes[s_idx + 2] * sa + surface.pixels[d_idx + 2] * inv
                    ) // 255
                    surface.pixels[d_idx + 3] = min(
                        255, sa + (surface.pixels[d_idx + 3] * inv) // 255
                    )

    def fill_rect(
        self,
        hwnd: int,
        x: int,
        y: int,
        width: int,
        height: int,
        rgba: tuple[int, int, int, int],
    ) -> None:
        """Fill a rectangular area on the in-memory canvas with a solid RGBA color."""
        if width <= 0 or height <= 0:
            raise ValueError("width and height must be positive")
        pixel = _validate_rgba(rgba)
        patch = RgbaFrame(width=width, height=height, rgba_bytes=pixel * (width * height))
        self.paste_frame(hwnd, patch, x, y)

    def update_window(
        self,
        hwnd: int,
        *,
        left: int | None = None,
        top: int | None = None,
        pid: int | None = None,
        process_name: str | None = None,
        title: str | None = None,
        dpi_scale: float | None = None,
        is_foreground: bool | None = None,
    ) -> WindowGeometry:
        """Update window geometry/metadata in-memory (e.g. simulate drift or focus loss)."""
        surface = self._require_surface(hwnd)
        g = surface.geometry
        updated = WindowGeometry(
            hwnd=g.hwnd,
            pid=g.pid if pid is None else pid,
            process_name=g.process_name if process_name is None else process_name,
            title=g.title if title is None else title,
            left=g.left if left is None else left,
            top=g.top if top is None else top,
            width=g.width,
            height=g.height,
            dpi_scale=g.dpi_scale if dpi_scale is None else dpi_scale,
            is_foreground=g.is_foreground if is_foreground is None else is_foreground,
        )
        surface.geometry = updated
        return updated

    def clear_events(self) -> None:
        """Clear all recorded input events."""
        self.events.clear()

    def _require_surface(self, hwnd: int) -> _MockWindowSurface:
        surface = self._windows.get(hwnd)
        if surface is None:
            raise KeyError(f"Unknown mock window handle: {hwnd}")
        return surface

    # --- WindowProbe protocol ---
    def lock_dpi_awareness(self) -> str:
        self.dpi_locked = True
        return self._dpi_mode

    def get_window_geometry(self, hwnd: int) -> WindowGeometry | None:
        surface = self._windows.get(hwnd)
        return None if surface is None else surface.geometry

    # --- CaptureBackend protocol ---
    def capture_window(self, hwnd: int) -> RgbaFrame:
        surface = self._require_surface(hwnd)
        return RgbaFrame(
            width=surface.geometry.width,
            height=surface.geometry.height,
            rgba_bytes=bytes(surface.pixels),
        )

    # --- InputBackend protocol (+ hotkey & double-click) ---
    def click(
        self,
        hwnd: int,
        x: int,
        y: int,
        *,
        button: str = "left",
        double: bool = False,
    ) -> dict[str, Any]:
        if isinstance(x, bool) or not isinstance(x, int):
            raise TypeError("x must be an integer")
        if isinstance(y, bool) or not isinstance(y, int):
            raise TypeError("y must be an integer")
        button_norm = button.strip().lower()
        if button_norm not in {"left", "right", "middle"}:
            raise ValueError(f"Unsupported mouse button: {button!r}")

        event: dict[str, Any] = {
            "kind": "click",
            "hwnd": hwnd,
            "x": x,
            "y": y,
            "button": button_norm,
            "double": bool(double),
            "backend": "mock_canvas",
        }
        surface = self._windows.get(hwnd)
        if surface is not None:
            event["screen_x"] = surface.geometry.left + x
            event["screen_y"] = surface.geometry.top + y
        self.events.append(event)
        return dict(event)

    def type_text(self, hwnd: int, text: str) -> dict[str, Any]:
        if not isinstance(text, str):
            raise TypeError("text must be a string")
        event: dict[str, Any] = {
            "kind": "type_text",
            "hwnd": hwnd,
            "text": text,
            "length": len(text),
            "backend": "mock_canvas",
        }
        self.events.append(event)
        return dict(event)

    def key_press(self, hwnd: int, key: str) -> dict[str, Any]:
        parsed = parse_hotkey_chord(key)
        event: dict[str, Any] = {
            "kind": "key_press",
            "hwnd": hwnd,
            "key": key,
            "tokens": parsed.tokens,
            "vk_codes": parsed.vk_codes,
            "sequence": parsed.sequence,
            "backend": "mock_canvas",
        }
        self.events.append(event)
        return dict(event)

    def hotkey(self, hwnd: int, chord: str | Sequence[str]) -> dict[str, Any]:
        parsed = parse_hotkey_chord(chord)
        event: dict[str, Any] = {
            "kind": "hotkey",
            "hwnd": hwnd,
            "chord": "+".join(parsed.tokens),
            "tokens": parsed.tokens,
            "vk_codes": parsed.vk_codes,
            "sequence": parsed.sequence,
            "backend": "mock_canvas",
        }
        self.events.append(event)
        return dict(event)


__all__ = ["MockWindowCanvasBackend"]
