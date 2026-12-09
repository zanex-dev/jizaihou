"""Vision HTTP contracts using memory captures/OCR and an isolated anchor catalog."""
import base64
from contextlib import closing
import hashlib
import http.client
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import MagicMock, patch

from jizaihou.bridges.web_ui import JizaiWebWorkbench, _CSP
from jizaihou.bridges.web_ui_vision import register_vision_plugin
from jizaihou.channels.tier3_visual import RgbaFrame
from jizaihou.engine import JizaiEngine
from jizaihou.vision.patch_matcher import AnchorCatalog, PatchMatchResult, decode_png_to_rgba
from jizaihou.vision.roi_reader import RoiTextReader, WinRtOcrBackend


class VisionTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True); self.addCleanup(temp.cleanup)
        env = patch.dict(os.environ, {"JIZAIHOU_DISABLE_VISION": "0"}); env.start(); self.addCleanup(env.stop)
        self.home = Path(temp.name)
        self.frame = RgbaFrame(4, 3, bytes(range(48)))
        self.capture = MagicMock(); self.capture.capture_window.return_value = self.frame
        self.ocr = MagicMock(); self.ocr.recognize_png.return_value = "HP 42"
        self.engine = JizaiEngine(home=temp.name, load_plugins=False, drivers=[], capture_backend=self.capture,
                                 input_backend=MagicMock(), uia_backend=MagicMock(), probe=MagicMock(), ocr_backend=self.ocr)
        self.addCleanup(self.engine.close)
        self.ui = self.workbench(); self.ui.start(); self.addCleanup(self.ui.stop)

    def workbench(self):
        with patch("jizaihou.bridges.web_ui._BUILTIN_UI_PLUGINS", ()):
            ui = JizaiWebWorkbench(self.engine, token="admin", read_only_token="reader")
        with patch.object(ui, "plugins_disabled", False): register_vision_plugin(ui)
        return ui

    def call(self, action, body=None, *, reader=False, ui=None):
        ui = ui or self.ui
        headers = {"Authorization": "Bearer " + ("reader" if reader else "admin"), "Content-Type": "application/json"}
        with closing(http.client.HTTPConnection(ui.host, ui.port, timeout=3)) as conn:
            conn.request("POST" if body is not None else "GET", "/api/vision/" + action,
                         json.dumps(body) if body is not None else None, headers)
            with conn.getresponse() as response: return response.status, json.loads(response.read())

    def register(self):
        return self.call("anchors/register", dict(hwnd=7, anchor_id="health", roi=[1, 1, 2, 1], threshold=0.9, offset=[1, 0]))

    def test_disabled_all_routes_for_both_roles_without_capture(self):
        with patch.dict(os.environ, {"JIZAIHOU_DISABLE_VISION": "1"}):
            ui = self.workbench(); ui.start()
            try:
                for reader in (False, True):
                    for action, body in (("anchors", None), ("frame", {"hwnd": 7}), ("roi-text", {"hwnd": 7}),
                                         ("locate", {"hwnd": 7, "anchor_id": "health"}),
                                         ("anchors/register", {"hwnd": 7, "anchor_id": "health", "roi": [0, 0, 1, 1]})):
                        self.assertEqual(self.call(action, body, reader=reader, ui=ui), (404, {"error": "vision_disabled"}))
            finally: ui.stop()
        self.capture.capture_window.assert_not_called()

    def test_reader_matrix_and_no_automatic_capture(self):
        self.capture.capture_window.assert_not_called()
        self.assertEqual(self.call("anchors", reader=True), (200, {"anchors": []}))
        self.capture.capture_window.assert_not_called()
        self.assertEqual(self.call("frame", {"hwnd": 7}, reader=True)[0], 200)
        self.assertEqual(self.call("roi-text", {"hwnd": 7, "roi": [1, 1, 2, 1]}, reader=True)[0], 200)
        with patch.object(self.engine, "locate_anchor", return_value=dict(found=False)):
            self.assertEqual(self.call("locate", {"hwnd": 7, "anchor_id": "health"}, reader=True)[0], 200)
        self.assertEqual(self.call("anchors/register", dict(hwnd=7, anchor_id="health", roi=[0, 0, 1, 1]), reader=True),
                         (403, {"error": "readonly_token"}))

    def test_frame_exact_pixels_hash_and_no_files_or_pixel_audit(self):
        before = {p.relative_to(self.home) for p in self.home.rglob("*")}
        with patch.object(RgbaFrame, "to_png", side_effect=AssertionError("preview must stay RGBA")):
            code, result = self.call("frame", {"hwnd": 7}, reader=True)
        self.assertEqual(code, 200)
        self.assertEqual(base64.b64decode(result["rgba_base64"], validate=True), self.frame.rgba_bytes)
        self.assertEqual((result["width"], result["height"], result["scale_x"], result["scale_y"]), (4, 3, 1, 1))
        self.assertEqual(result["frame_sha256"], hashlib.sha256(self.frame.rgba_bytes).hexdigest()[:12])
        self.assertEqual(before, {p.relative_to(self.home) for p in self.home.rglob("*")})
        self.assertFalse(self.engine.anchor_catalog.list_anchors())
        events = self.engine.kernel.storage.list_audit_events()
        raw = json.dumps(events)
        self.assertNotIn(result["rgba_base64"], raw)
        self.assertNotIn("rgba_base64", raw)
        self.assertNotIn("png_bytes", raw)
        self.assertIn(result["frame_sha256"], raw)

    def test_frame_downsampling_bounds_coordinates_and_rgba_length(self):
        pixels = b"".join(bytes((x % 256, y % 256, 5, 255)) for y in range(501) for x in range(1001))
        self.capture.capture_window.return_value = RgbaFrame(1001, 501, pixels)
        _, result = self.call("frame", {"hwnd": 7, "max_dim": 240})
        self.assertEqual((result["orig_width"], result["orig_height"]), (1001, 501))
        self.assertEqual((result["width"], result["height"]), (240, 120))
        self.assertAlmostEqual(result["scale_x"], 1001 / 240)
        self.assertAlmostEqual(result["scale_y"], 501 / 120)
        rgba = base64.b64decode(result["rgba_base64"], validate=True)
        self.assertEqual(len(rgba), 240 * 120 * 4)
        self.assertEqual(rgba[4:8], bytes((4, 0, 5, 255)))
        _, largest = self.call("frame", {"hwnd": 7})
        self.assertLessEqual(max(largest["width"], largest["height"]), 960)

    def test_explicit_anchor_only_persists_crop_and_reloads(self):
        encode_png = RgbaFrame.to_png
        with patch.object(self.engine.anchor_catalog, "register_bytes", wraps=self.engine.anchor_catalog.register_bytes) as save, \
                patch.object(RgbaFrame, "to_png", autospec=True, side_effect=encode_png) as encode:
            code, _ = self.register()
        self.assertEqual(code, 200)
        self.capture.capture_window.assert_called_once_with(7)
        save.assert_called_once()
        encode.assert_called_once()
        self.assertIsNot(encode.call_args.args[0], self.frame)
        self.assertEqual(decode_png_to_rgba(save.call_args.args[1]), self.frame.crop_roi((1, 1, 2, 1)))
        anchors = self.call("anchors", reader=True)[1]["anchors"]
        self.assertEqual(anchors, [dict(anchor_id="health", width=2, height=1, threshold=0.9, offset=[1, 0], roi_hint=[1, 1, 2, 1])])
        directory = self.engine.anchor_catalog.anchor_dir
        files = sorted(directory.iterdir())
        self.assertEqual(sorted(p.suffix for p in files), [".json", ".png"])
        persisted = decode_png_to_rgba(next(p for p in files if p.suffix == ".png").read_bytes())
        self.assertEqual((persisted.width, persisted.height), (2, 1))
        self.assertEqual(AnchorCatalog(directory).get("health").to_frame(), persisted)
        self.assertNotIn(base64.b64encode(persisted.rgba_bytes).decode(), json.dumps(self.engine.kernel.storage.list_audit_events()))

    def test_invalid_registration_rejected_before_capture_and_outside_roi(self):
        base = dict(hwnd=7, anchor_id="health", roi=[0, 0, 1, 1])
        for fields in ({"anchor_id": "../escape"}, {"anchor_id": []}, {"roi": None}, {"roi": [-1, 0, 1, 1]},
                       {"roi": [0, 0, 513, 1]}, {"roi": [0, 0, 1, 513]}, {"roi": [False, 0, 1, 1]},
                       {"roi": [0, 0, 0, 1]}, {"offset": [True, 0]}, {"threshold": True}, {"threshold": 0.49}, {"extra": 1}):
            self.assertEqual(self.call("anchors/register", {**base, **fields})[0], 400, fields)
        self.capture.capture_window.assert_not_called()
        self.assertEqual(self.call("anchors/register", {**base, "roi": [3, 2, 2, 1]})[0], 400)
        self.assertFalse(self.engine.anchor_catalog.anchor_dir.exists())

    def test_roi_text_and_locate_real_engine_consumers_in_memory(self):
        self.register(); self.capture.reset_mock()
        with patch.object(self.engine, "read_window_roi", wraps=self.engine.read_window_roi) as read:
            code, result = self.call("roi-text", dict(hwnd=7, roi=[1, 1, 2, 1], lang="en-US"), reader=True)
        self.assertEqual(code, 200)
        self.assertEqual(result, dict(hwnd=7, roi=[1, 1, 2, 1], text="HP 42", numbers=[42.0], first_number=42.0))
        read.assert_called_once_with(7, roi=(1, 1, 2, 1), lang="en-US")
        self.ocr.recognize_png.assert_called_once()
        self.assertEqual(decode_png_to_rgba(self.ocr.recognize_png.call_args.args[0]), self.frame.crop_roi((1, 1, 2, 1)))
        match = PatchMatchResult(True, 0.95, 2, 1, (1, 1), (2, 1), 1.0)
        with patch.object(self.engine.patch_matcher, "locate_patch", return_value=match) as locate:
            code, result = self.call("locate", dict(hwnd=7, anchor_id="health", roi=[0, 0, 4, 3]), reader=True)
        self.assertEqual(code, 200)
        self.assertEqual((result["found"], result["top_left"], result["score"]), (True, [1, 1], 0.95))
        self.assertEqual(locate.call_args.kwargs["roi"], (0, 0, 4, 3))
        self.assertEqual(locate.call_args.kwargs["offset"], (1, 0))
        for event in self.engine.kernel.storage.list_audit_events():
            if event["event_type"].startswith("vision_"):
                self.assertLessEqual(event["payload"].keys(), {"hwnd", "roi", "width", "height", "frame_sha256"})
                if "frame_sha256" in event["payload"]: self.assertRegex(event["payload"]["frame_sha256"], r"^[a-f0-9]{12}$")

    def test_disk_ocr_is_rejected_before_capture_including_full_frame(self):
        self.engine.roi_reader = RoiTextReader(self.capture, ocr_backend=WinRtOcrBackend(platform="win32"))
        for body in ({"hwnd": 7}, {"hwnd": 7, "roi": [0, 0, 2, 1]}):
            self.assertEqual(self.call("roi-text", body), (503, {"error": "ocr_requires_memory_backend"}))
        self.capture.capture_window.assert_not_called()

    def test_memory_ocr_override_and_responses_never_relay_pixel_fields(self):
        class MemoryOcr(WinRtOcrBackend):
            def recognize_png(self, png_bytes, *, lang=""):
                return "MP 5"
        self.engine.roi_reader = RoiTextReader(self.capture, ocr_backend=MemoryOcr())
        code, result = self.call("roi-text", {"hwnd": 7}, reader=True)
        self.assertEqual((code, result["text"]), (200, "MP 5"))
        with patch.object(self.engine, "locate_anchor", return_value=dict(found=False, rgba_base64="private-pixels")):
            self.assertNotIn("private-pixels", json.dumps(self.call("locate", {"hwnd": 7, "anchor_id": "health"})[1]))

    def test_error_boundaries_missing_backend_and_unknown_anchor(self):
        for action, body in (("frame", {"hwnd": True}), ("frame", {"hwnd": 0}), ("frame", {"hwnd": 7, "max_dim": 961}),
                             ("frame", {"hwnd": 7, "max_dim": False}), ("roi-text", {"hwnd": 7, "roi": [0, 0, 1.5, 1]}),
                             ("locate", {"hwnd": 7, "anchor_id": "a", "unexpected": 1})):
            self.assertEqual(self.call(action, body)[0], 400)
        self.assertEqual(self.call("locate", {"hwnd": 7, "anchor_id": "missing"})[0], 404)
        self.capture.capture_window.assert_not_called()
        self.engine.capture_backend = None
        self.assertEqual(self.call("frame", {"hwnd": 7})[0], 503)
        self.engine.capture_backend = self.capture
        self.capture.capture_window.side_effect = OSError("mock capture unavailable")
        self.assertEqual(self.call("frame", {"hwnd": 7})[0], 503)
        self.capture.capture_window.side_effect = ValueError("mock invalid window")
        self.assertEqual(self.call("frame", {"hwnd": 7})[0], 400)

    def test_frontend_csp_tokens_lifecycle_and_unchanged_policy(self):
        root = Path(__file__).parents[1] / "jizaihou/bridges/ui_assets/plugins"
        source = (root / "vision.js").read_text(encoding="utf-8")
        css = (root / "vision.css").read_text(encoding="utf-8")
        self.assertNotRegex(source + css, r"innerHTML|\beval\s*\(|\bstyle\s*=|#[0-9a-fA-F]{3,8}\b|createObjectURL|data:|blob:|<img|createElement\(['\"]img")
        for word in ("putImageData", "Uint8ClampedArray", "read_only", "pointerdown", "pointerup", "clearRect", "fill(0)", "scale_x", "jz-vision-css"):
            self.assertIn(word, source)
        self.assertIn("var(--", css)
        self.assertEqual(_CSP, "default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; object-src 'none'; frame-ancestors 'none'")
