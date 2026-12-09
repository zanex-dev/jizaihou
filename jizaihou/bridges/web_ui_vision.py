"""On-demand memory-only previews; only explicitly registered anchor crops persist."""
import base64
import hashlib
import math
import os
import re
import sys
import threading
from urllib.parse import urlsplit

from jizaihou.bridges.web_ui import HttpJsonError, _redact, read_json_body
from jizaihou.channels.tier3_visual import RgbaFrame
from jizaihou.vision.roi_reader import WinRtOcrBackend


def register_vision_plugin(workbench):
    engine = workbench.engine
    lock = threading.RLock()
    disabled = os.environ.get("JIZAIHOU_DISABLE_VISION") == "1"

    def integer(value, low, high, name):
        if type(value) is not int or not low <= value <= high:
            raise HttpJsonError(400, "invalid_" + name)
        return value

    def roi(value, *, required=False):
        if value is None and not required: return None
        if not isinstance(value, list) or len(value) != 4:
            raise HttpJsonError(400, "invalid_roi")
        return tuple(integer(v, 0 if i < 2 else 1, 2**31 - 1, "roi") for i, v in enumerate(value))

    def anchor_id(value):
        if not isinstance(value, str) or not re.fullmatch(r"[\w.-]{1,128}", value) or ".." in value:
            raise HttpJsonError(400, "invalid_anchor_id")
        return value

    def summary(spec):
        return dict(anchor_id=spec.anchor_id, width=spec.width, height=spec.height,
                    threshold=spec.threshold, offset=list(spec.offset),
                    roi_hint=list(spec.roi_hint) if spec.roi_hint is not None else None)

    def capture(hwnd):
        if engine.capture_backend is None: raise HttpJsonError(503, "capture_unavailable")
        frame = engine.capture_backend.capture_window(hwnd)
        if not isinstance(frame, RgbaFrame): raise HttpJsonError(503, "invalid_capture_frame")
        return frame

    def dispatch(action, body):
        if action == "anchors":
            return dict(anchors=[summary(spec) for spec in engine.anchor_catalog.list_anchors()])
        hwnd = integer(body.get("hwnd"), 1, sys.maxsize, "hwnd")
        if action == "frame":
            maximum = integer(body.get("max_dim", 960), 240, 960, "max_dim")
            frame = capture(hwnd)
            ratio = min(1, maximum / max(frame.width, frame.height))
            width, height = max(1, int(frame.width * ratio)), max(1, int(frame.height * ratio))
            scale_x, scale_y = frame.width / width, frame.height / height
            pixels = frame.rgba_bytes
            if (width, height) != (frame.width, frame.height):
                reduced = bytearray(width * height * 4)
                for y in range(height):
                    row = int(y * scale_y) * frame.width
                    for x in range(width):
                        src, dst = (row + int(x * scale_x)) * 4, (y * width + x) * 4
                        reduced[dst:dst + 4] = pixels[src:src + 4]
                pixels = reduced
            digest = hashlib.sha256(frame.rgba_bytes).hexdigest()[:12]
            engine.audit_ledger.append("vision_frame", dict(hwnd=hwnd, width=frame.width, height=frame.height, frame_sha256=digest))
            return dict(hwnd=hwnd, orig_width=frame.width, orig_height=frame.height, width=width, height=height,
                        scale_x=scale_x, scale_y=scale_y, frame_sha256=digest, encoding="rgba_b64",
                        rgba_base64=base64.b64encode(pixels).decode("ascii"))
        region = roi(body.get("roi"), required=action == "anchors/register")
        if action == "roi-text":
            lang = body.get("lang", "")
            if not isinstance(lang, str) or len(lang) > 64 or "\x00" in lang:
                raise HttpJsonError(400, "invalid_lang")
            # The shipped WinRT backend writes PNG temporaries, including whole frames when ROI is absent.
            # This route accepts the engine's memory OCR injection without changing shared engine services.
            if engine.roi_reader is None: raise HttpJsonError(503, "ocr_unavailable")
            if getattr(type(engine.roi_reader.ocr_backend), "recognize_png", None) is WinRtOcrBackend.recognize_png:
                raise HttpJsonError(503, "ocr_requires_memory_backend")
            result = engine.read_window_roi(hwnd, roi=region, lang=lang)
            engine.audit_ledger.append("vision_roi_text", dict(hwnd=hwnd, roi=region))
            return _redact(dict(hwnd=hwnd, **{key: result.get(key) for key in ("roi", "text", "numbers", "first_number")}))
        aid = anchor_id(body.get("anchor_id"))
        if action == "locate":
            result = engine.locate_anchor(hwnd, aid, roi=region)
            engine.audit_ledger.append("vision_locate", dict(hwnd=hwnd, roi=region))
            return dict(hwnd=hwnd, anchor_id=aid, **{key: result.get(key) for key in
                        ("found", "score", "threshold", "x", "y", "top_left", "size", "scale")})
        if region[2] > 512 or region[3] > 512: raise HttpJsonError(400, "anchor_too_large")
        threshold = body.get("threshold", 0.88)
        if type(threshold) not in (float, int) or not math.isfinite(threshold) or not 0.5 <= threshold <= 1:
            raise HttpJsonError(400, "invalid_threshold")
        offset = body.get("offset", [0, 0])
        if not isinstance(offset, list) or len(offset) != 2: raise HttpJsonError(400, "invalid_offset")
        offset = tuple(integer(v, -(2**31), 2**31 - 1, "offset") for v in offset)
        frame = capture(hwnd)
        if region[0] + region[2] > frame.width or region[1] + region[3] > frame.height:
            raise HttpJsonError(400, "roi_outside_frame")
        patch = frame.crop_roi(region)
        # register_bytes persists this explicit crop and metadata; the complete frame is never encoded or stored.
        spec = engine.anchor_catalog.register_bytes(aid, patch.to_png(), threshold=threshold, offset=offset, roi_hint=region)
        engine.audit_ledger.append("vision_anchor_registered", dict(hwnd=hwnd, roi=region, width=patch.width, height=patch.height,
                                   frame_sha256=hashlib.sha256(patch.rgba_bytes).hexdigest()[:12]))
        return dict(anchor=summary(spec))

    allowed = {"anchors": set(), "frame": {"hwnd", "max_dim"}, "roi-text": {"hwnd", "roi", "lang"},
               "locate": {"hwnd", "anchor_id", "roi"}, "anchors/register": {"hwnd", "anchor_id", "roi", "threshold", "offset"}}

    def handle(request):
        if disabled: raise HttpJsonError(404, "vision_disabled")
        action = urlsplit(request.path).path.removeprefix("/api/vision/")
        body = {} if request.command == "GET" else read_json_body(request)
        if body.keys() - allowed[action]: raise HttpJsonError(400, "unknown_field")
        try:
            with lock:
                return dispatch(action, body)
        except HttpJsonError:
            raise
        except PermissionError:
            raise HttpJsonError(403, "vision_permission_denied") from None
        except KeyError:
            raise HttpJsonError(404, "anchor_not_found") from None
        except (ValueError, TypeError, OverflowError):
            raise HttpJsonError(400, "invalid_vision_request") from None
        except (OSError, RuntimeError):
            raise HttpJsonError(503, "vision_backend_unavailable") from None

    workbench.register_ui_plugin("vision", title="视觉与 ROI", module_url="/plugins/vision.js", order=27, icon="V", plugin_name="vision")
    for action in allowed:
        # A disabled plugin exposes only 404 handlers, including to authenticated readers.
        workbench.register_api_route("GET" if action == "anchors" else "POST", "/api/vision/" + action,
                handle, plugin_name="vision", read_only=disabled or action != "anchors/register")
