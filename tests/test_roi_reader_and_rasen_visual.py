"""Unit tests for RoiTextReader, pixel diffing, and Rasen visual_roi probe."""

from __future__ import annotations

import unittest
from typing import Any

from jizaihou.bridges.rasen import JizaiRasenPlugin, create_plugin, make_visual_roi_probe
from jizaihou.channels.tier3_visual import RgbaFrame
from jizaihou.vision import (
    OcrBackend,
    RoiReadResult,
    RoiTextReader,
    WinRtOcrBackend,
    compute_roi_pixel_diff,
)


def _solid_frame(width: int, height: int, rgba: tuple[int, int, int, int]) -> RgbaFrame:
    return RgbaFrame(width=width, height=height, rgba_bytes=bytes(rgba) * (width * height))


class _FakeCaptureBackend:
    def __init__(self, frame: RgbaFrame) -> None:
        self.frame = frame
        self.calls: list[int] = []

    def capture_window(self, hwnd: int) -> RgbaFrame:
        self.calls.append(hwnd)
        return self.frame


class _FakeOcrBackend:
    def __init__(self, responses: list[str]) -> None:
        self._responses = list(responses)
        self.calls: list[tuple[bytes, str]] = []

    def recognize_png(self, png_bytes: bytes, *, lang: str = "") -> str:
        self.calls.append((png_bytes, lang))
        if len(self._responses) > 1:
            return self._responses.pop(0)
        return self._responses[0] if self._responses else ""


class _FakeGrounder:
    def __init__(self, sequence: list[Any]) -> None:
        self._sequence = list(sequence)
        self.calls: list[str] = []

    def ground(self, frame: RgbaFrame, anchor_id: str) -> Any:
        self.calls.append(anchor_id)
        if len(self._sequence) > 1:
            return self._sequence.pop(0)
        return self._sequence[0] if self._sequence else None


class _FakeSandbox:
    def __init__(self) -> None:
        self.registered: dict[str, tuple[Any, bool]] = {}

    def register_probe(self, name: str, fn: Any, *, read_only: bool = False) -> None:
        self.registered[name] = (fn, read_only)


class TestRoiTextReaderAndPixelDiff(unittest.TestCase):
    def test_roi_reader_crops_and_parses_numbers(self) -> None:
        frame = _solid_frame(20, 10, (10, 20, 30, 255))
        cap = _FakeCaptureBackend(frame)
        ocr = _FakeOcrBackend(["HP: 1,234.5 / -42.0 (99%)"])
        self.assertIsInstance(ocr, OcrBackend)

        reader = RoiTextReader(cap, ocr_backend=ocr)
        res = reader.read_roi(1001, roi=(2, 2, 8, 4), lang="en-US")

        self.assertIsInstance(res, RoiReadResult)
        self.assertEqual(cap.calls, [1001])
        self.assertEqual(len(ocr.calls), 1)
        self.assertTrue(ocr.calls[0][0].startswith(b"\x89PNG\r\n\x1a\n"))
        self.assertEqual(ocr.calls[0][1], "en-US")
        self.assertEqual(res.text, "HP: 1,234.5 / -42.0 (99%)")
        self.assertEqual(res.numbers, (1234.5, -42.0, 99.0))
        self.assertEqual(res.first_number, 1234.5)
        self.assertEqual(res.roi, (2, 2, 8, 4))

    def test_roi_reader_handles_non_numeric_text(self) -> None:
        cap = _FakeCaptureBackend(_solid_frame(8, 8, (0, 0, 0, 255)))
        ocr = _FakeOcrBackend(["  READY  "])
        reader = RoiTextReader(cap, ocr_backend=ocr)

        res = reader.read_roi(42)
        self.assertEqual(res.text, "READY")
        self.assertEqual(res.numbers, ())
        self.assertIsNone(res.first_number)
        self.assertIsNone(res.roi)

    def test_winrt_backend_rejects_non_windows_without_spawning(self) -> None:
        backend = WinRtOcrBackend(platform="linux")
        with self.assertRaises(RuntimeError):
            backend.recognize_png(b"\x89PNG\r\n\x1a\n")

    def test_compute_roi_pixel_diff(self) -> None:
        black = _solid_frame(10, 10, (0, 0, 0, 255))
        white = _solid_frame(10, 10, (255, 255, 255, 255))

        self.assertEqual(compute_roi_pixel_diff(black, black), 0.0)
        self.assertAlmostEqual(compute_roi_pixel_diff(black, white), 1.0, places=6)

        # Paint only top-left 4x4 region white on a black background
        buf = bytearray(black.rgba_bytes)
        for y in range(4):
            for x in range(4):
                idx = (y * 10 + x) * 4
                buf[idx : idx + 4] = bytes((255, 255, 255, 255))
        partial = RgbaFrame(width=10, height=10, rgba_bytes=bytes(buf))

        self.assertAlmostEqual(compute_roi_pixel_diff(black, partial, roi=(0, 0, 4, 4)), 1.0, places=6)
        self.assertEqual(compute_roi_pixel_diff(black, partial, roi=(5, 5, 5, 5)), 0.0)

        with self.assertRaises(ValueError):
            compute_roi_pixel_diff(black, _solid_frame(5, 5, (0, 0, 0, 255)))


class TestRasenVisualRoiProbe(unittest.TestCase):
    def test_visual_roi_numeric_threshold_and_dedup(self) -> None:
        cap = _FakeCaptureBackend(_solid_frame(16, 16, (20, 20, 20, 255)))
        ocr = _FakeOcrBackend(["HP 80", "HP 25", "HP 25", "HP 60", "HP 20"])
        reader = RoiTextReader(cap, ocr_backend=ocr)
        probe = make_visual_roi_probe(roi_reader=reader)

        intent = {
            "intent_id": "low-hp",
            "pin": {
                "predicate": {
                    "hwnd": 777,
                    "roi": [0, 0, 8, 8],
                    "op": "le",
                    "threshold": 30,
                }
            },
        }

        r1 = probe(intent)  # 80 <= 30 -> False
        self.assertFalse(r1["has_delta"])
        self.assertEqual(r1["facts"]["first_number"], 80.0)

        r2 = probe(intent)  # 25 <= 30 -> True (first trigger)
        self.assertTrue(r2["has_delta"])
        self.assertGreater(r2["voi"], 0.0)
        self.assertTrue(r2["facts"]["read_only"])

        r3 = probe(intent)  # 25 <= 30 -> deduplicated
        self.assertFalse(r3["has_delta"])

        r4 = probe(intent)  # 60 <= 30 -> False (resets dedup)
        self.assertFalse(r4["has_delta"])

        r5 = probe(intent)  # 20 <= 30 -> True (re-triggers)
        self.assertTrue(r5["has_delta"])
        self.assertEqual(r5["facts"]["first_number"], 20.0)

    def test_visual_roi_text_contains(self) -> None:
        cap = _FakeCaptureBackend(_solid_frame(10, 10, (0, 0, 0, 255)))
        ocr = _FakeOcrBackend(["Compiling...", "Build Succeeded"])
        reader = RoiTextReader(cap, ocr_backend=ocr)
        probe = make_visual_roi_probe(roi_reader=reader)

        intent = {
            "intent_id": "build-done",
            "pin": {
                "predicate": {
                    "hwnd": 99,
                    "op": "contains",
                    "threshold": "Succeeded",
                }
            },
        }
        self.assertFalse(probe(intent)["has_delta"])
        r2 = probe(intent)
        self.assertTrue(r2["has_delta"])
        self.assertEqual(r2["facts"]["text"], "Build Succeeded")

    def test_visual_roi_anchor_appear_and_disappear(self) -> None:
        cap = _FakeCaptureBackend(_solid_frame(12, 12, (0, 0, 0, 255)))
        grounder = _FakeGrounder([None, {"matched": True, "score": 0.96}, {"matched": True, "score": 0.96}, None])
        probe = make_visual_roi_probe(grounder=grounder, capture_backend=cap)

        appear_intent = {
            "intent_id": "popup-appear",
            "pin": {"predicate": {"hwnd": 55, "anchor_id": "confirm_btn", "op": "appear"}},
        }
        self.assertFalse(probe(appear_intent)["has_delta"])
        r2 = probe(appear_intent)
        self.assertTrue(r2["has_delta"])
        self.assertTrue(r2["facts"]["present"])
        self.assertFalse(probe(appear_intent)["has_delta"])  # dedup

        disappear_intent = {
            "intent_id": "popup-gone",
            "pin": {"predicate": {"hwnd": 55, "anchor_id": "confirm_btn", "op": "disappear"}},
        }
        r4 = probe(disappear_intent)
        self.assertTrue(r4["has_delta"])
        self.assertFalse(r4["facts"]["present"])

    def test_plugin_attach_registers_both_read_only_probes_and_keeps_legacy_signature(self) -> None:
        legacy_plugin = JizaiRasenPlugin(timeout=1.5)
        sandbox = _FakeSandbox()
        self.assertTrue(legacy_plugin.attach(sandbox))
        self.assertIn("jrp_state", sandbox.registered)
        self.assertIn("visual_roi", sandbox.registered)
        self.assertTrue(sandbox.registered["jrp_state"][1])
        self.assertTrue(sandbox.registered["visual_roi"][1])

        cap = _FakeCaptureBackend(_solid_frame(8, 8, (0, 0, 0, 255)))
        ocr = _FakeOcrBackend(["42"])
        plugin = create_plugin(timeout=1.0, roi_reader=RoiTextReader(cap, ocr_backend=ocr))
        sandbox2 = _FakeSandbox()
        self.assertTrue(plugin.attach(sandbox2))
        visual_fn = sandbox2.registered["visual_roi"][0]
        res = visual_fn(
            {
                "intent_id": "check-42",
                "pin": {"predicate": {"hwnd": 1, "op": "eq", "threshold": 42}},
            }
        )
        self.assertTrue(res["has_delta"])


if __name__ == "__main__":
    unittest.main()
