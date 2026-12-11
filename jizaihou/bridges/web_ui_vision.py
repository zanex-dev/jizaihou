"""On-demand memory-only previews; only explicitly registered anchor crops persist."""
import base64
import hashlib
import hmac
import math
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import threading
import time
from urllib.parse import urlsplit

from jizaihou.bridges.web_ui import HttpJsonError, _redact, read_json_body
from jizaihou.channels.tier3_visual import RgbaFrame
from jizaihou.core.contracts import ActionIntent, ChannelTier
from jizaihou.security.taint_gate import CapabilityScope
from jizaihou.vision.workflow_runner import VisualStepRule


def register_vision_plugin(workbench):
    engine = workbench.engine
    lock = threading.RLock()
    disabled = os.environ.get("JIZAIHOU_DISABLE_VISION") == "1"
    arm, closed = None, False
    owned_jobs = {}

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

    def number(value, low, high, name, *, clamp=False):
        if type(value) not in (int, float) or not math.isfinite(value) or value < low or (not clamp and value > high):
            raise HttpJsonError(400, "invalid_" + name)
        return min(value, high)

    def jobs():
        if engine.visual_runner is None: raise HttpJsonError(503, "visual_runner_unavailable")
        # Rules and last_result can contain typed text, backend errors or image bytes.
        return [dict(**{key: job.get(key) for key in ("job_id", "interval_sec", "max_runs", "created_at", "status",
                     "checks", "runs", "last_checked_at", "last_triggered_at")}, hwnd=job["rule"]["hwnd"],
                     ignore_human_yield=job["rule"].get("ignore_human_yield", False))
                for job in engine.visual_runner.list_jobs()]

    def rule_params(body, hwnd):
        params = {"hwnd": hwnd}
        for key in ("require_anchors", "forbid_anchors"):
            values = body.get(key, [])
            if not isinstance(values, list) or len(values) > 64: raise HttpJsonError(400, "invalid_" + key)
            params[key] = [anchor_id(value) for value in values]
        target = body.get("target_anchor")
        params["target_anchor"] = None if target is None else anchor_id(target)
        for aid in [*params["require_anchors"], *params["forbid_anchors"], *([target] if target is not None else [])]:
            engine.anchor_catalog.get(aid)
        for key, default in (("double", False), ("require_foreground", True), ("ignore_human_yield", False)):
            params[key] = body.get(key, default)
            if type(params[key]) is not bool: raise HttpJsonError(400, "invalid_" + key)
        for key, default, limit in (("button", "left", 16), ("hotkey", "", 128), ("type_text", "", 4096)):
            value = body.get(key, default)
            if not isinstance(value, str) or len(value) > limit or "\x00" in value: raise HttpJsonError(400, "invalid_" + key)
            params[key] = value
        params["max_drift_px"] = integer(body.get("max_drift_px", 12), 0, 4096, "max_drift_px")
        params["min_idle_sec"] = number(body.get("min_idle_sec", 0.35), 0, 60, "min_idle_sec")
        scales = body.get("scales", [1.0])
        if not isinstance(scales, list) or not 1 <= len(scales) <= 16: raise HttpJsonError(400, "invalid_scales")
        params["scales"] = [number(value, 0.1, 4, "scales") for value in scales]
        return VisualStepRule(**params).to_dict()

    def dispatch(request, action, body):
        nonlocal arm
        if action == "anchors":
            return dict(anchors=[summary(spec) for spec in engine.anchor_catalog.list_anchors()])
        if action == "watch": return _redact(dict(jobs=jobs()))
        hwnd = integer(body.get("hwnd"), 1, sys.maxsize, "hwnd")
        if action == "arm":
            arm = dict(hwnd=hwnd, token=secrets.token_hex(32), expires=time.monotonic() + 60)
            engine.audit_ledger.append("vision_arm", dict(hwnd=hwnd))
            return dict(hwnd=hwnd, arm_token=arm["token"], expires_in=60)
        if action in ("act", "watch/start", "watch/cancel"):
            if body.get("confirm") is not True: raise HttpJsonError(400, "confirm_required")
            headers = request.headers.get_all("X-Jizai-Arm", [])
            token = headers[0] if len(headers) == 1 else ""
            if arm is None or not hmac.compare_digest(token.encode(), arm["token"].encode()): raise HttpJsonError(409, "not_armed")
            if time.monotonic() >= arm["expires"]:
                arm = None
                raise HttpJsonError(409, "arm_expired")
            if hwnd != arm["hwnd"]: raise HttpJsonError(403, "arm_target_mismatch")
            operation = "visual_rule" if action == "act" else "anchor_watch"
            if action == "watch/cancel":
                job_id = anchor_id(body.get("job_id"))
                job = next((job for job in jobs() if job["job_id"] == job_id), None)
                if job is None: raise HttpJsonError(404, "watch_not_found")
                if job["hwnd"] != hwnd: raise HttpJsonError(403, "watch_target_mismatch")
                params = dict(hwnd=hwnd, job_id=job_id, watch_action="cancel")
            else:
                params = rule_params(body, hwnd)
                if action == "act":
                    params["wait_timeout_sec"] = number(body.get("wait_timeout_sec", 0), 0, 15, "wait_timeout_sec", clamp=True)
                else:
                    params.update(watch_action="start", job_id=anchor_id(body.get("job_id")),
                                  interval_sec=number(body.get("interval_sec", 1), 0.1, 3600, "interval_sec"))
                    maximum = body.get("max_runs")
                    params["max_runs"] = None if maximum is None else integer(maximum, 1, 100000, "max_runs")
            arm = None  # One-shot, including failed dispatches.
            metadata = {"ignore_human_yield": True} if params.get("ignore_human_yield", False) else {}
            engine.audit_ledger.append("vision_" + action.replace("/", "_"), dict(hwnd=hwnd, operation=operation, **metadata))
            scope = CapabilityScope(allowed_paths=(str(Path(engine.kernel.home).resolve()),), allowed_operations=(operation,),
                                    max_tier=ChannelTier.TIER_3_VISUAL_GUI)
            receipt = engine.execute(ActionIntent("vision-" + secrets.token_hex(8), "desktop", operation, str(hwnd), params), scope=scope)
            if action == "watch/start" and receipt.ok:
                runner = engine.visual_runner
                with runner._lock: owned_jobs[params["job_id"]] = runner._jobs[params["job_id"]]
            result = receipt.to_dict()
            return _redact({key: result.get(key) for key in ("ok", "intent_id", "channel_used", "pre_guard_passed", "error")} | metadata)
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
            if engine.roi_reader is None: raise HttpJsonError(503, "ocr_unavailable")
            backend = engine.roi_reader.ocr_backend
            if getattr(backend, "supports_in_memory", False) is not True or getattr(backend, "requires_temp_file", False) is not False:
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
    rule_fields = {"require_anchors", "forbid_anchors", "target_anchor", "button", "double", "hotkey", "type_text",
                   "max_drift_px", "require_foreground", "min_idle_sec", "scales", "hwnd", "confirm", "ignore_human_yield"}
    allowed.update({"watch": set(), "arm": {"hwnd"}, "act": rule_fields | {"wait_timeout_sec"},
                    "watch/start": rule_fields | {"job_id", "interval_sec", "max_runs"}, "watch/cancel": {"hwnd", "job_id", "confirm"}})

    def handle(request):
        if disabled: raise HttpJsonError(404, "vision_disabled")
        action = urlsplit(request.path).path.removeprefix("/api/vision/")
        body = {} if request.command == "GET" else read_json_body(request)
        if body.keys() - allowed[action]: raise HttpJsonError(400, "unknown_field")
        try:
            with lock:
                if closed: raise HttpJsonError(409, "vision_closed")
                return dispatch(request, action, body)
        except HttpJsonError:
            raise
        except PermissionError:
            raise HttpJsonError(403, "vision_permission_denied") from None
        except KeyError:
            raise HttpJsonError(404, "anchor_not_found") from None
        except (ValueError, TypeError, OverflowError):
            raise HttpJsonError(400, "invalid_vision_request") from None
        except (OSError, RuntimeError, subprocess.TimeoutExpired):
            raise HttpJsonError(503, "vision_backend_unavailable") from None

    def stop():
        nonlocal arm, closed
        with lock:
            closed, arm = True, None
            runtimes = list(owned_jobs.values())
            owned_jobs.clear()
            for runtime in runtimes: runtime.stop_event.set()
        for runtime in runtimes:
            runtime.thread.join(timeout=2)
            if runtime.thread.is_alive(): raise RuntimeError("Vision watch did not stop")

    workbench.register_ui_plugin("vision", title="视觉与 ROI", module_url="/plugins/vision.js", order=27, icon="V", plugin_name="vision")
    for action in allowed:
        # A disabled plugin exposes only 404 handlers, including to authenticated readers.
        workbench.register_api_route("GET" if action in ("anchors", "watch") else "POST", "/api/vision/" + action,
                handle, plugin_name="vision", read_only=disabled or action in ("anchors", "watch", "frame", "roi-text", "locate"))
    workbench.register_stop_hook(stop, plugin_name="vision")
