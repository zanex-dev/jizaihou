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
from jizaihou.channels.tier3_visual import RgbaFrame, Tier3VisualFallbackDriver
from jizaihou.core.contracts import ChannelTier
from jizaihou.engine import JizaiEngine
from jizaihou.vision.patch_matcher import AnchorCatalog, PatchMatchResult, decode_png_to_rgba
from jizaihou.vision.roi_reader import RoiTextReader, WinRtOcrBackend
from jizaihou.vision.workflow_runner import VisualAnchorRunner


class VisionTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True); self.addCleanup(temp.cleanup)
        env = patch.dict(os.environ, {"JIZAIHOU_DISABLE_VISION": "0"}); env.start(); self.addCleanup(env.stop)
        self.home = Path(temp.name)
        self.frame = RgbaFrame(4, 3, bytes(range(48)))
        self.capture = MagicMock(); self.capture.capture_window.return_value = self.frame
        self.ocr = MagicMock(); self.ocr.supports_in_memory = True; self.ocr.requires_temp_file = False
        self.ocr.recognize_png.return_value = "HP 42"
        self.engine = JizaiEngine(home=temp.name, load_plugins=False, drivers=[], capture_backend=self.capture,
                                 input_backend=MagicMock(), uia_backend=MagicMock(), probe=MagicMock(), ocr_backend=self.ocr)
        self.addCleanup(self.engine.close)
        self.ui = self.workbench(); self.ui.start(); self.addCleanup(self.ui.stop)

    def workbench(self):
        with patch("jizaihou.bridges.web_ui._BUILTIN_UI_PLUGINS", ()):
            ui = JizaiWebWorkbench(self.engine, token="admin", read_only_token="reader")
        with patch.object(ui, "plugins_disabled", False): register_vision_plugin(ui)
        return ui

    def call(self, action, body=None, *, reader=False, ui=None, arm=None):
        ui = ui or self.ui
        headers = {"Authorization": "Bearer " + ("reader" if reader else "admin"), "Content-Type": "application/json"}
        if arm is not None: headers["X-Jizai-Arm"] = arm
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
        for backend in (MagicMock(), type("DiskOcr", (), {"supports_in_memory": True, "requires_temp_file": True})()):
            self.engine.roi_reader = RoiTextReader(self.capture, ocr_backend=backend)
            for body in ({"hwnd": 7}, {"hwnd": 7, "roi": [0, 0, 2, 1]}):
                self.assertEqual(self.call("roi-text", body), (503, {"error": "ocr_requires_memory_backend"}))
        self.capture.capture_window.assert_not_called()

    def test_default_winrt_is_allowed_without_files_or_ocr_audit_content(self):
        self.engine.roi_reader = RoiTextReader(self.capture, ocr_backend=WinRtOcrBackend(platform="win32"))
        with patch("subprocess.run", return_value=type("Completed", (), {"returncode": 0, "stdout": '{"text":"private 42"}'})()):
            self.assertEqual(self.call("roi-text", {"hwnd": 7})[1]["text"], "private 42")
        self.assertNotIn("private", json.dumps(self.engine.kernel.storage.list_audit_events()))

    def arm(self, hwnd=7):
        code, result = self.call("arm", {"hwnd": hwnd})
        self.assertEqual(code, 200, result)
        return result["arm_token"]

    def test_write_roles_confirm_target_expiry_and_single_use(self):
        with patch.object(self.engine, "execute") as execute:
            for action in ("arm", "act", "watch/start", "watch/cancel"):
                self.assertEqual(self.call(action, {"hwnd": 7}, reader=True), (403, {"error": "readonly_token"}))
            self.assertEqual(self.call("watch", reader=True), (200, {"jobs": []}))
            self.assertEqual(self.call("act", {"hwnd": 7, "confirm": True})[0], 409)
            token = self.arm()
            self.assertEqual(self.call("act", {"hwnd": 7, "confirm": "true"}, arm=token)[0], 400)
            self.assertEqual(self.call("act", {"hwnd": 8, "confirm": True}, arm=token)[0], 403)
            with patch("jizaihou.bridges.web_ui_vision.time.monotonic", return_value=10): token = self.arm()
            with patch("jizaihou.bridges.web_ui_vision.time.monotonic", return_value=70):
                self.assertEqual(self.call("act", {"hwnd": 7, "confirm": True}, arm=token)[0], 409)
            execute.assert_not_called()
        self.capture.capture_window.assert_not_called()

    def test_rule_strict_validation_and_scoped_engine_route(self):
        self.register()
        body = dict(hwnd=7, confirm=True, require_anchors=["health"], forbid_anchors=[], target_anchor="health",
                    button="right", double=True, hotkey="CTRL+A", type_text="hello", wait_timeout_sec=99,
                    max_drift_px=9, require_foreground=True, min_idle_sec=0.5, scales=[1, 1.25])
        with patch.object(self.engine, "execute") as execute:
            for change in ({"double": "false"}, {"require_foreground": 1}, {"scales": [True]}, {"min_idle_sec": float("nan")},
                           {"require_anchors": "health"}, {"target_anchor": "missing"}, {"wait_timeout_sec": -1}, {"offset": [3, 2]},
                           {"rule": {"hwnd": 99}}, {"button": "bad"}, {"max_drift_px": True}):
                self.assertIn(self.call("act", {**body, **change}, arm=self.arm())[0], (400, 404), change)
            execute.assert_not_called()
            execute.return_value.to_dict.return_value = dict(ok=True, intent_id="test", output={})
            token = self.arm()
            self.assertEqual(self.call("act", body, arm=token)[0], 200)
            intent = execute.call_args.args[0]; scope = execute.call_args.kwargs["scope"]
            self.assertEqual((intent.domain, intent.operation, intent.target), ("desktop", "visual_rule", "7"))
            self.assertEqual(intent.params["wait_timeout_sec"], 15)
            self.assertEqual(intent.params["type_text"], "hello")
            self.assertEqual(scope.allowed_operations, ("visual_rule",))
            self.assertEqual(scope.allowed_paths, (str(self.home.resolve()),))
            self.assertEqual(scope.max_tier, ChannelTier.TIER_3_VISUAL_GUI)
            self.assertEqual(self.call("act", body, arm=token)[0], 409)
        events = self.engine.kernel.storage.list_audit_events()
        self.assertTrue(any(e["event_type"] == "vision_act" for e in events))
        self.assertNotIn("hello", json.dumps(events))

    def test_watch_real_driver_cancel_binding_redaction_and_owned_stop(self):
        self.register()
        self.engine.router._drivers = [Tier3VisualFallbackDriver(self.capture, self.engine.input_backend, runner=self.engine.visual_runner)]
        runner = self.engine.visual_runner
        with patch.object(runner, "execute_rule", return_value=dict(ok=True, triggered=True, type_text="private", rgba_base64="pixels")):
            body = dict(hwnd=7, confirm=True, job_id="ui-job", require_anchors=["health"], target_anchor="health", interval_sec=60, max_runs=10)
            self.assertEqual(self.call("watch/start", body, arm=self.arm())[0], 200)
            jobs = self.call("watch", reader=True)[1]["jobs"]
            self.assertEqual(jobs[0]["hwnd"], 7)
            self.assertNotIn("private", json.dumps(jobs)); self.assertNotIn("pixels", json.dumps(jobs))
            self.assertEqual(self.call("watch/cancel", dict(hwnd=8, confirm=True, job_id="ui-job"), arm=self.arm(8))[0], 403)
            self.assertEqual(self.call("watch/cancel", dict(hwnd=7, confirm=True, job_id="ui-job"), arm=self.arm())[0], 200)
            self.assertFalse(runner._jobs["ui-job"].thread.is_alive())
            self.assertEqual(self.call("watch/start", body, arm=self.arm())[0], 200)
            from jizaihou.vision.workflow_runner import VisualStepRule
            runner.schedule_watch("other", VisualStepRule(hwnd=7), interval_sec=60)
            self.ui.stop()
            self.assertFalse(runner._jobs["ui-job"].thread.is_alive())
            self.assertTrue(runner._jobs["other"].thread.is_alive())

    def test_nonzero_offset_register_reload_locate_and_rule_click(self):
        self.capture.capture_window.return_value = RgbaFrame(12, 10, b"".join(bytes(((i * 53) % 256, (i * 71) % 256, (i * 97) % 256, 255)) for i in range(120)))
        self.assertEqual(self.call("anchors/register", dict(hwnd=7, anchor_id="shifted", roi=[4, 3, 4, 4], offset=[-1, 1]))[0], 200)
        spec = AnchorCatalog(self.engine.anchor_catalog.anchor_dir).get("shifted")
        self.assertEqual(spec.offset, (-1, 1))
        code, located = self.call("locate", dict(hwnd=7, anchor_id="shifted"))
        self.assertEqual(code, 200)
        self.assertTrue(located["found"])
        self.assertEqual((located["x"], located["y"]), (5, 6))
        backend = MagicMock(); backend.click.return_value = {"ok": True}
        runner = VisualAnchorRunner(self.engine.anchor_catalog, self.capture, backend)
        self.addCleanup(runner.close)
        self.engine.router._drivers = [Tier3VisualFallbackDriver(self.capture, backend, runner=runner)]
        body = dict(hwnd=7, confirm=True, require_anchors=["shifted"], target_anchor="shifted", require_foreground=False)
        self.assertTrue(self.call("act", body, arm=self.arm())[1]["ok"])
        backend.click.assert_called_once_with(7, 5, 6, button="left")

    def test_duplicate_arm_header_and_unknown_watch_fields_fail_before_execute(self):
        token = self.arm()
        with patch.object(self.engine, "execute") as execute:
            with closing(http.client.HTTPConnection(self.ui.host, self.ui.port, timeout=3)) as conn:
                body = json.dumps(dict(hwnd=7, confirm=True))
                conn.putrequest("POST", "/api/vision/act")
                for key, value in (("Authorization", "Bearer admin"), ("Content-Type", "application/json"),
                                   ("Content-Length", str(len(body))), ("X-Jizai-Arm", token), ("X-Jizai-Arm", token)):
                    conn.putheader(key, value)
                conn.endheaders(body.encode())
                with conn.getresponse() as response:
                    self.assertEqual(response.status, 409); response.read()
            for change in ({"interval_sec": True}, {"interval_sec": 0}, {"max_runs": False}, {"max_runs": 0}, {"wait_timeout_sec": 1}):
                body = dict(hwnd=7, confirm=True, job_id="job", **change)
                self.assertEqual(self.call("watch/start", body, arm=self.arm())[0], 400)
            execute.assert_not_called()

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
        for word in ("/api/vision/watch", "X-Jizai-Arm", "confirm: true", "offset.join", "item.offset[0]", "item.offset[1]",
                     "require_anchors", "forbid_anchors", "require_foreground", "max_runs", "watch/cancel", "expires"):
            self.assertIn(word, source)
        self.assertEqual(_CSP, "default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; object-src 'none'; frame-ancestors 'none'")
