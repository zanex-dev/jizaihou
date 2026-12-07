"""Zero-syscall unit tests for Win32 coordinate/hotkey math, MockWindowCanvasBackend, and process name lookup."""

from __future__ import annotations

import ctypes
import os
import sys
from types import SimpleNamespace
import unittest
from unittest import mock

from jizaihou.backends import (
    HotkeyChord,
    MockWindowCanvasBackend,
    Win32CaptureBackend,
    Win32InputBackend,
    bgra_to_rgba,
    normalize_virtual_desk_coords,
    parse_hotkey_chord,
    resolve_virtual_key,
)
from jizaihou.backends.win32_actuation import _INPUT
from jizaihou.channels.tier3_visual import CaptureBackend, InputBackend, RgbaFrame
from jizaihou.security.live_guard import PreDispatchLiveGuard, Win32WindowProbe


class TestVirtualDesktopNormalization(unittest.TestCase):
    def test_primary_single_monitor_corners_and_center(self) -> None:
        self.assertEqual(normalize_virtual_desk_coords(0, 0, 0, 0, 1920, 1080), (0, 0))
        self.assertEqual(
            normalize_virtual_desk_coords(1919, 1079, 0, 0, 1920, 1080),
            (65535, 65535),
        )
        nx, ny = normalize_virtual_desk_coords(960, 540, 0, 0, 1920, 1080)
        self.assertAlmostEqual(nx, 32785, delta=1)
        self.assertAlmostEqual(ny, 32798, delta=1)

    def test_negative_coordinate_secondary_monitor(self) -> None:
        # Left monitor [-1920..-1] + primary monitor [0..1919], total width = 3840
        v_left, v_top, v_width, v_height = -1920, -1080, 3840, 2160
        self.assertEqual(
            normalize_virtual_desk_coords(-1920, -1080, v_left, v_top, v_width, v_height),
            (0, 0),
        )
        self.assertEqual(
            normalize_virtual_desk_coords(1919, 1079, v_left, v_top, v_width, v_height),
            (65535, 65535),
        )
        # Window on negative secondary monitor at (-1500, -500) + relative click (120, 80)
        screen_x, screen_y = -1500 + 120, -500 + 80
        nx, ny = normalize_virtual_desk_coords(screen_x, screen_y, v_left, v_top, v_width, v_height)
        expected_x = round(((screen_x - v_left) * 65535) / (v_width - 1))
        expected_y = round(((screen_y - v_top) * 65535) / (v_height - 1))
        self.assertEqual((nx, ny), (expected_x, expected_y))
        self.assertGreater(nx, 0)
        self.assertLess(nx, 32768)

    def test_clamping_and_edge_cases(self) -> None:
        self.assertEqual(normalize_virtual_desk_coords(-5000, -5000, -1920, 0, 3840, 1080), (0, 0))
        self.assertEqual(
            normalize_virtual_desk_coords(99999, 99999, -1920, 0, 3840, 1080),
            (65535, 65535),
        )
        self.assertEqual(normalize_virtual_desk_coords(10, 20, 10, 20, 1, 1), (0, 0))

        with self.assertRaises(ValueError):
            normalize_virtual_desk_coords(0, 0, 0, 0, 0, 1080)
        with self.assertRaises(ValueError):
            normalize_virtual_desk_coords(0, 0, 0, 0, 1920, -10)
        with self.assertRaises(TypeError):
            normalize_virtual_desk_coords(True, 0, 0, 0, 1920, 1080)  # type: ignore[arg-type]


class TestHotkeyChordParser(unittest.TestCase):
    def test_ctrl_shift_s_sequence(self) -> None:
        chord = parse_hotkey_chord("ctrl+shift+s")
        self.assertIsInstance(chord, HotkeyChord)
        self.assertEqual(chord.tokens, ("ctrl", "shift", "s"))
        self.assertEqual(chord.vk_codes, (0x11, 0x10, 0x53))
        self.assertEqual(chord.modifiers, (0x11, 0x10))
        self.assertEqual(chord.primary_vk, 0x53)
        self.assertEqual(
            chord.sequence,
            (
                (0x11, False),
                (0x10, False),
                (0x53, False),
                (0x53, True),
                (0x10, True),
                (0x11, True),
            ),
        )

    def test_alt_f4_sequence_and_aliases(self) -> None:
        chord_str = parse_hotkey_chord("ALT + F4")
        chord_seq = parse_hotkey_chord(["menu", "f4"])
        self.assertEqual(chord_str, chord_seq)
        self.assertEqual(chord_str.tokens, ("alt", "f4"))
        self.assertEqual(chord_str.vk_codes, (0x12, 0x73))
        self.assertEqual(
            chord_str.sequence,
            (
                (0x12, False),
                (0x73, False),
                (0x73, True),
                (0x12, True),
            ),
        )

    def test_single_key_plus_and_dedup_modifiers(self) -> None:
        enter = parse_hotkey_chord("return")
        self.assertEqual(enter.tokens, ("enter",))
        self.assertEqual(enter.modifiers, ())
        self.assertEqual(enter.primary_vk, 0x0D)
        self.assertEqual(enter.sequence, ((0x0D, False), (0x0D, True)))

        ctrl_plus = parse_hotkey_chord("ctrl++")
        self.assertEqual(ctrl_plus.tokens, ("ctrl", "plus"))
        self.assertEqual(ctrl_plus.primary_vk, 0xBB)

        dedup = parse_hotkey_chord("control+ctrl+s")
        self.assertEqual(dedup.tokens, ("ctrl", "s"))
        self.assertEqual(dedup.modifiers, (0x11,))

        mod_only = parse_hotkey_chord("ctrl+shift")
        self.assertEqual(mod_only.modifiers, (0x11,))
        self.assertEqual(mod_only.primary_vk, 0x10)
        self.assertEqual(
            mod_only.sequence,
            ((0x11, False), (0x10, False), (0x10, True), (0x11, True)),
        )

        self.assertEqual(resolve_virtual_key("escape"), ("esc", 0x1B))

    def test_invalid_chords_rejected(self) -> None:
        for bad in ("", "   ", "ctrl+", "+s", "ctrl+unknown_key", "a+b", []):
            with self.assertRaises(ValueError):
                parse_hotkey_chord(bad)  # type: ignore[arg-type]


class TestPixelAndStructHelpers(unittest.TestCase):
    def test_bgra_to_rgba_in_place_swap(self) -> None:
        # 2 pixels in BGRA: (B=10, G=20, R=30, A=40), (B=1, G=2, R=3, A=0)
        bgra = bytes([10, 20, 30, 40, 1, 2, 3, 0])
        rgba = bgra_to_rgba(bgra)
        self.assertEqual(rgba, bytes([30, 20, 10, 40, 3, 2, 1, 0]))

        rgba_opaque = bgra_to_rgba(bgra, force_opaque=True)
        self.assertEqual(rgba_opaque, bytes([30, 20, 10, 255, 3, 2, 1, 255]))

        with self.assertRaises(ValueError):
            bgra_to_rgba(b"\x00\x01\x02")

    def test_win32_input_struct_size_and_protocol_surface(self) -> None:
        # Win32 INPUT struct is 28 bytes on x86 and 40 bytes on x64 (Windows LLP64);
        # on POSIX LP64, ctypes.c_ulong is 8 bytes so sizeof(_INPUT) is larger.
        if sys.platform == "win32":
            self.assertIn(ctypes.sizeof(_INPUT), (28, 40))
        else:
            self.assertGreaterEqual(ctypes.sizeof(_INPUT), 28)
        # Verify production classes expose the expected methods without instantiating Win32InputBackend
        self.assertTrue(hasattr(Win32CaptureBackend, "capture_window"))
        self.assertTrue(hasattr(Win32InputBackend, "click"))
        self.assertTrue(hasattr(Win32InputBackend, "hotkey"))
        self.assertTrue(hasattr(Win32InputBackend, "key_press"))
        self.assertTrue(hasattr(Win32InputBackend, "type_text"))


class TestMockWindowCanvasBackend(unittest.TestCase):
    def test_protocol_conformance_and_live_guard_integration(self) -> None:
        canvas = MockWindowCanvasBackend()
        self.assertIsInstance(canvas, CaptureBackend)
        self.assertIsInstance(canvas, InputBackend)

        geom = canvas.register_window(
            hwnd=5001,
            width=64,
            height=48,
            left=-1000,
            top=100,
            pid=4321,
            process_name="demo_ui.exe",
            title="Demo Canvas",
            dpi_scale=1.5,
        )
        self.assertEqual(canvas.get_window_geometry(5001), geom)
        self.assertIsNone(canvas.get_window_geometry(9999))

        guard = PreDispatchLiveGuard(canvas)
        self.assertEqual(guard.lock_dpi_awareness(), "mock_per_monitor_v2")
        self.assertTrue(canvas.dpi_locked)
        ok, reason, actual = guard.verify_before_dispatch(geom)
        self.assertTrue(ok, reason)
        self.assertEqual(actual, geom)

        # Simulate window drift and verify live guard rejects
        canvas.update_window(5001, left=-800)
        ok_drift, _, _ = guard.verify_before_dispatch(geom)
        self.assertFalse(ok_drift)

    def test_canvas_icon_pasting_and_snapshot_immutability(self) -> None:
        canvas = MockWindowCanvasBackend()
        canvas.register_window(hwnd=101, width=8, height=6, background_rgba=(10, 20, 30, 255))

        icon = RgbaFrame(
            width=2,
            height=2,
            rgba_bytes=bytes([255, 0, 0, 255, 0, 255, 0, 255, 0, 0, 255, 255, 255, 255, 0, 255]),
        )
        canvas.paste_frame(101, icon, 3, 2)
        snap1 = canvas.capture_window(101)
        self.assertEqual((snap1.width, snap1.height), (8, 6))

        # Verify pasted 2x2 patch via ROI crop matches icon verbatim
        cropped = snap1.crop_roi((3, 2, 2, 2))
        self.assertEqual(cropped.rgba_bytes, icon.rgba_bytes)

        # Background outside pasted region remains intact
        bg_corner = snap1.crop_roi((0, 0, 1, 1))
        self.assertEqual(bg_corner.rgba_bytes, bytes([10, 20, 30, 255]))

        # Alpha-blended semi-transparent overlay and clipping near edge
        overlay = RgbaFrame(width=4, height=4, rgba_bytes=bytes([200, 100, 50, 128]) * 16)
        canvas.paste_frame(101, overlay, 6, 4, alpha_blend=True)
        snap2 = canvas.capture_window(101)
        self.assertNotEqual(snap1.rgba_bytes, snap2.rgba_bytes)
        # Verify earlier snapshot was not mutated
        self.assertEqual(snap1.crop_roi((7, 5, 1, 1)).rgba_bytes, bytes([10, 20, 30, 255]))

        canvas.unregister_window(101)
        with self.assertRaises(KeyError):
            canvas.capture_window(101)

    def test_input_recording_zero_syscalls(self) -> None:
        canvas = MockWindowCanvasBackend()
        canvas.register_window(hwnd=202, width=100, height=80, left=-1920, top=50)

        r_click = canvas.click(202, 25, 30, button="left", double=True)
        self.assertEqual(r_click["screen_x"], -1895)
        self.assertEqual(r_click["screen_y"], 80)
        self.assertTrue(r_click["double"])

        r_key = canvas.key_press(202, "enter")
        self.assertEqual(r_key["vk_codes"], (0x0D,))

        r_hot = canvas.hotkey(202, "ctrl+shift+s")
        self.assertEqual(r_hot["chord"], "ctrl+shift+s")
        self.assertEqual(
            r_hot["sequence"],
            (
                (0x11, False),
                (0x10, False),
                (0x53, False),
                (0x53, True),
                (0x10, True),
                (0x11, True),
            ),
        )

        r_text = canvas.type_text(202, "Hello, 世界!")
        self.assertEqual(r_text["length"], len("Hello, 世界!"))

        self.assertEqual([e["kind"] for e in canvas.events], ["click", "key_press", "hotkey", "type_text"])
        canvas.clear_events()
        self.assertEqual(canvas.events, [])


class TestWin32WindowProbeProcessName(unittest.TestCase):
    def test_query_process_name_extracts_basename_and_closes_handle(self) -> None:
        closed_handles: list[int] = []

        def _fake_open(access: int, inherit: bool, pid: int) -> int:
            assert access == 0x1000
            assert inherit is False
            return 0x1234 if pid == 777 else 0

        def _fake_query(handle: int, flags: int, buf: object, size_ptr: object) -> int:
            assert handle == 0x1234
            assert flags == 0
            buf.value = "\\Device\\HarddiskVolume1\\Apps\\Demo\\target_app.exe"  # type: ignore[attr-defined]
            return 1

        def _fake_close(handle: int) -> int:
            closed_handles.append(int(handle))
            return 1

        fake_kernel32 = SimpleNamespace(
            OpenProcess=mock.MagicMock(side_effect=_fake_open),
            QueryFullProcessImageNameW=mock.MagicMock(side_effect=_fake_query),
            CloseHandle=mock.MagicMock(side_effect=_fake_close),
        )
        fake_windll = SimpleNamespace(kernel32=fake_kernel32)
        with mock.patch.object(sys, "platform", "win32"), mock.patch.object(
            ctypes, "windll", fake_windll, create=True
        ):
            self.assertEqual(Win32WindowProbe._query_process_name(777), "target_app.exe")
            self.assertEqual(closed_handles, [0x1234])
            # OpenProcess returns 0 -> graceful fallback to ""
            self.assertEqual(Win32WindowProbe._query_process_name(999), "")
            self.assertEqual(Win32WindowProbe._query_process_name(0), "")

        # Verify OSError falls back cleanly to ""
        broken_kernel32 = SimpleNamespace(
            OpenProcess=mock.MagicMock(side_effect=OSError("access denied")),
            QueryFullProcessImageNameW=mock.MagicMock(),
            CloseHandle=mock.MagicMock(),
        )
        with mock.patch.object(sys, "platform", "win32"), mock.patch.object(
            ctypes, "windll", SimpleNamespace(kernel32=broken_kernel32), create=True
        ):
            self.assertEqual(Win32WindowProbe._query_process_name(777), "")

    def test_query_process_name_live_readonly_current_pid_on_windows(self) -> None:
        if sys.platform != "win32":
            self.skipTest("Windows-only read-only process name query check")
        name = Win32WindowProbe._query_process_name(os.getpid())
        self.assertTrue(name.lower().endswith(".exe"), f"Unexpected process name: {name!r}")


if __name__ == "__main__":
    unittest.main()
