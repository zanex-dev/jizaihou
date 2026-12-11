"""Deterministic visual precondition guard, target-anchor actuation combo, and 0-token watch scheduler."""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
import math
import threading
import time
from typing import Any

from jizaihou.channels.tier3_visual import CaptureBackend, InputBackend, RgbaFrame
from jizaihou.core.contracts import WindowGeometry
from jizaihou.security.live_guard import HumanYieldGuard, PreDispatchLiveGuard
from jizaihou.vision.patch_matcher import (
    AnchorCatalog,
    AnchorSpec,
    PatchMatchResult,
    PatchTemplateMatcher,
)

_VALID_BUTTONS: frozenset[str] = frozenset({"left", "right", "middle"})


def _utc_now() -> str:
    return datetime.now(UTC).isoformat()


def _normalize_anchor_tuple(value: Sequence[str], field_name: str) -> tuple[str, ...]:
    if isinstance(value, (str, bytes, bytearray)) or not isinstance(value, Sequence):
        raise TypeError(f"{field_name} must be a sequence of anchor IDs")
    cleaned: list[str] = []
    for item in value:
        if not isinstance(item, str) or not item.strip():
            raise ValueError(f"Each item in {field_name} must be a non-empty string")
        cleaned.append(item.strip())
    return tuple(cleaned)


def _normalize_scales(scales: Sequence[float]) -> tuple[float, ...]:
    if isinstance(scales, (str, bytes, bytearray)) or not isinstance(scales, Sequence):
        raise TypeError("scales must be a sequence of positive finite floats")
    result: list[float] = []
    for raw in scales:
        if isinstance(raw, bool) or not isinstance(raw, (int, float)):
            raise TypeError("Each scale must be a positive finite float")
        val = float(raw)
        if not math.isfinite(val) or val <= 0.0:
            raise ValueError(f"Each scale must be a positive finite float, got {raw!r}")
        result.append(val)
    if not result:
        raise ValueError("scales must be non-empty")
    return tuple(result)


def _match_to_dict(anchor_id: str, spec: AnchorSpec, result: PatchMatchResult) -> dict[str, Any]:
    return {
        "anchor_id": anchor_id,
        "found": result.found,
        "score": round(result.score, 6),
        "threshold": spec.threshold,
        "x": result.x,
        "y": result.y,
        "top_left": result.top_left,
        "size": result.size,
        "scale": result.scale,
    }


def _dispatch_hotkey(input_backend: InputBackend, hwnd: int, chord: str) -> dict[str, Any]:
    hotkey_fn = getattr(input_backend, "hotkey", None)
    if callable(hotkey_fn):
        return dict(hotkey_fn(hwnd, chord))
    return dict(input_backend.key_press(hwnd, chord))


@dataclass(frozen=True, slots=True)
class VisualStepRule:
    """Declarative visual rule combining precondition anchors, target click, hotkey, and text input."""

    hwnd: int
    require_anchors: tuple[str, ...] = ()
    forbid_anchors: tuple[str, ...] = ()
    target_anchor: str | None = None
    button: str = "left"
    hotkey: str = ""
    type_text: str = ""
    max_drift_px: int = 12
    double: bool = False
    require_foreground: bool = False
    min_idle_sec: float = 0.35
    scales: tuple[float, ...] = (1.0,)
    ignore_human_yield: bool = False

    def __post_init__(self) -> None:
        if type(self.ignore_human_yield) is not bool:
            raise TypeError("ignore_human_yield must be a boolean")
        if isinstance(self.hwnd, bool) or not isinstance(self.hwnd, int) or self.hwnd <= 0:
            raise ValueError("hwnd must be a positive integer")
        req = _normalize_anchor_tuple(self.require_anchors, "require_anchors")
        forb = _normalize_anchor_tuple(self.forbid_anchors, "forbid_anchors")

        target: str | None
        if self.target_anchor is None:
            target = None
        elif isinstance(self.target_anchor, str):
            stripped = self.target_anchor.strip()
            target = stripped if stripped else None
        else:
            raise TypeError("target_anchor must be a string or None")

        if not isinstance(self.button, str):
            raise TypeError("button must be a string")
        button_norm = self.button.strip().lower()
        if button_norm not in _VALID_BUTTONS:
            raise ValueError(f"Unsupported mouse button: {self.button!r}")

        if not isinstance(self.hotkey, str):
            raise TypeError("hotkey must be a string")
        hotkey_norm = self.hotkey.strip()

        if not isinstance(self.type_text, str):
            raise TypeError("type_text must be a string")

        if isinstance(self.max_drift_px, bool) or not isinstance(self.max_drift_px, int) or self.max_drift_px < 0:
            raise ValueError("max_drift_px must be a non-negative integer")

        if isinstance(self.min_idle_sec, bool) or not isinstance(self.min_idle_sec, (int, float)):
            raise TypeError("min_idle_sec must be a non-negative float")
        idle_val = float(self.min_idle_sec)
        if not math.isfinite(idle_val) or idle_val < 0.0:
            raise ValueError("min_idle_sec must be a non-negative finite float")

        norm_scales = _normalize_scales(self.scales)

        object.__setattr__(self, "require_anchors", req)
        object.__setattr__(self, "forbid_anchors", forb)
        object.__setattr__(self, "target_anchor", target)
        object.__setattr__(self, "button", button_norm)
        object.__setattr__(self, "hotkey", hotkey_norm)
        object.__setattr__(self, "double", bool(self.double))
        object.__setattr__(self, "require_foreground", bool(self.require_foreground))
        object.__setattr__(self, "min_idle_sec", idle_val)
        object.__setattr__(self, "scales", norm_scales)

    @classmethod
    def from_mapping(
        cls,
        data: Mapping[str, Any],
        *,
        default_hwnd: int | None = None,
    ) -> VisualStepRule:
        """Construct a ``VisualStepRule`` from a plain mapping (e.g. ActionIntent params)."""
        hwnd_raw = data.get("hwnd", default_hwnd)
        if hwnd_raw is None:
            raise ValueError("hwnd is required to construct VisualStepRule")
        raw_hotkey = data.get("hotkey", "")
        if isinstance(raw_hotkey, Sequence) and not isinstance(raw_hotkey, (str, bytes, bytearray)):
            raw_hotkey = "+".join(str(item).strip() for item in raw_hotkey)
        return cls(
            hwnd=hwnd_raw,
            require_anchors=tuple(data.get("require_anchors", ())),
            forbid_anchors=tuple(data.get("forbid_anchors", ())),
            target_anchor=data.get("target_anchor"),
            button=str(data.get("button", "left")),
            hotkey=str(raw_hotkey or ""),
            type_text=str(data.get("type_text", "")),
            max_drift_px=int(data.get("max_drift_px", 12)),
            double=bool(data.get("double", False)),
            require_foreground=bool(data.get("require_foreground", False)),
            min_idle_sec=float(data.get("min_idle_sec", 0.35)),
            scales=tuple(data.get("scales", (1.0,))),
            ignore_human_yield=data.get("ignore_human_yield", False),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "hwnd": self.hwnd,
            "require_anchors": list(self.require_anchors),
            "forbid_anchors": list(self.forbid_anchors),
            "target_anchor": self.target_anchor,
            "button": self.button,
            "hotkey": self.hotkey,
            "type_text": self.type_text,
            "max_drift_px": self.max_drift_px,
            "double": self.double,
            "require_foreground": self.require_foreground,
            "min_idle_sec": self.min_idle_sec,
            "scales": list(self.scales),
            "ignore_human_yield": self.ignore_human_yield,
        }


@dataclass(slots=True)
class ScheduledWatchJob:
    """Metadata and execution counters for a 0-token background visual watch job."""

    job_id: str
    rule: VisualStepRule
    interval_sec: float
    max_runs: int | None = None
    created_at: str = ""
    status: str = "running"
    checks: int = 0
    runs: int = 0
    last_checked_at: str | None = None
    last_triggered_at: str | None = None
    last_result: dict[str, Any] | None = None
    last_error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "job_id": self.job_id,
            "rule": self.rule.to_dict(),
            **({"ignore_human_yield": True} if self.rule.ignore_human_yield else {}),
            "interval_sec": self.interval_sec,
            "max_runs": self.max_runs,
            "created_at": self.created_at,
            "status": self.status,
            "checks": self.checks,
            "runs": self.runs,
            "last_checked_at": self.last_checked_at,
            "last_triggered_at": self.last_triggered_at,
            "last_result": self.last_result,
            "last_error": self.last_error,
        }


@dataclass(slots=True)
class _WatchRuntime:
    job: ScheduledWatchJob
    stop_event: threading.Event
    thread: threading.Thread


class VisualAnchorRunner:
    """Single-frame visual precondition guard, combo actuator, and 0-token watch scheduler."""

    def __init__(
        self,
        catalog: AnchorCatalog,
        capture_backend: CaptureBackend,
        input_backend: InputBackend,
        *,
        matcher: PatchTemplateMatcher | None = None,
        live_guard: PreDispatchLiveGuard | None = None,
        human_guard: HumanYieldGuard | None = None,
        audit_callback: Callable[[str, Mapping[str, Any]], Any] | None = None,
    ) -> None:
        self._catalog = catalog
        self._capture_backend = capture_backend
        self._input_backend = input_backend
        self._matcher = matcher if matcher is not None else PatchTemplateMatcher()
        self._live_guard = live_guard
        self._human_guard = human_guard
        self._audit_callback = audit_callback

        self._lock = threading.Lock()
        self._cache_lock = threading.Lock()
        self._needle_cache: dict[str, tuple[bytes, RgbaFrame]] = {}
        self._jobs: dict[str, _WatchRuntime] = {}
        self._global_stop = threading.Event()
        self._closed = False

    @property
    def catalog(self) -> AnchorCatalog:
        return self._catalog

    @property
    def capture_backend(self) -> CaptureBackend:
        return self._capture_backend

    @property
    def input_backend(self) -> InputBackend:
        return self._input_backend

    @property
    def matcher(self) -> PatchTemplateMatcher:
        return self._matcher

    @property
    def live_guard(self) -> PreDispatchLiveGuard | None:
        return self._live_guard

    @property
    def human_guard(self) -> HumanYieldGuard | None:
        return self._human_guard

    def _decode_anchor(self, spec: AnchorSpec) -> RgbaFrame:
        with self._cache_lock:
            cached = self._needle_cache.get(spec.anchor_id)
            if cached is not None and cached[0] == spec.png_bytes:
                return cached[1]
        frame = spec.to_frame()
        with self._cache_lock:
            self._needle_cache[spec.anchor_id] = (spec.png_bytes, frame)
        return frame

    def _match_anchor_on_frame(
        self,
        frame: RgbaFrame,
        anchor_id: str,
        *,
        scales: tuple[float, ...],
    ) -> tuple[AnchorSpec, PatchMatchResult]:
        spec = self._catalog.get(anchor_id)
        needle = self._decode_anchor(spec)
        result = self._matcher.locate_patch(
            frame,
            needle,
            threshold=spec.threshold,
            roi=spec.roi_hint,
            scales=scales,
            offset=spec.offset,
        )
        return spec, result

    def _probe_window_geometry(self, hwnd: int) -> WindowGeometry | None:
        if self._live_guard is not None:
            direct = getattr(self._live_guard, "get_window_geometry", None)
            if callable(direct):
                return direct(hwnd)
            probe = getattr(self._live_guard, "_probe", None)
            probe_fn = getattr(probe, "get_window_geometry", None)
            if callable(probe_fn):
                return probe_fn(hwnd)
        cap_probe = getattr(self._capture_backend, "get_window_geometry", None)
        if callable(cap_probe):
            return cap_probe(hwnd)
        return None

    def _check_human_yield(self, min_idle_sec: float, ignore_human_yield: bool = False) -> tuple[bool, str | None]:
        if self._human_guard is None:
            return (True, None)
        safe, reason = self._human_guard.check_safe_to_act(min_idle_sec=min_idle_sec,
            **({"ignore_idle": True} if ignore_human_yield else {}))
        return (safe, None if safe else reason)

    def execute_rule(
        self,
        rule: VisualStepRule,
        *,
        wait_timeout_sec: float = 0.0,
        poll_interval_sec: float = 0.1,
        cancel_event: threading.Event | None = None,
    ) -> dict[str, Any]:
        """Evaluate preconditions and target on one captured frame, verify guards, and dispatch actions."""
        if not isinstance(rule, VisualStepRule):
            raise TypeError("rule must be a VisualStepRule instance")
        if isinstance(wait_timeout_sec, bool) or not isinstance(wait_timeout_sec, (int, float)):
            raise TypeError("wait_timeout_sec must be a non-negative float")
        if isinstance(poll_interval_sec, bool) or not isinstance(poll_interval_sec, (int, float)):
            raise TypeError("poll_interval_sec must be a positive float")
        timeout_val = float(wait_timeout_sec)
        poll_val = float(poll_interval_sec)
        if not math.isfinite(timeout_val) or timeout_val < 0.0:
            raise ValueError("wait_timeout_sec must be a non-negative finite float")
        if not math.isfinite(poll_val) or poll_val <= 0.0:
            raise ValueError("poll_interval_sec must be a positive finite float")

        started = time.perf_counter()
        deadline = time.monotonic() + timeout_val
        attempts = 0
        actions: list[dict[str, Any]] = []
        metadata = {"ignore_human_yield": True} if rule.ignore_human_yield else {}

        def _cancelled_result() -> dict[str, Any] | None:
            if self._global_stop.is_set() or (cancel_event is not None and cancel_event.is_set()):
                return {"ok": False, "triggered": bool(actions), "status": "cancelled",
                        "hwnd": rule.hwnd, "pre_guard_passed": False,
                        **metadata,
                        "error": "Visual execution cancelled", "actions": actions}
            return None

        last_require: dict[str, dict[str, Any]] = {}
        last_forbid: dict[str, dict[str, Any]] = {}
        last_target: dict[str, Any] | None = None
        last_frame_size: tuple[int, int] | None = None
        last_status = "precondition_not_met"
        last_error = "Visual preconditions not satisfied"

        while True:
            if (cancelled := _cancelled_result()) is not None:
                return cancelled
            attempts += 1

            # 0ms fast human-yield guard before burning CPU on capture/matching
            safe, yield_reason = self._check_human_yield(rule.min_idle_sec, rule.ignore_human_yield)
            if not safe:
                elapsed_ms = (time.perf_counter() - started) * 1000.0
                return {
                    "ok": False,
                    "triggered": False,
                    "status": "aborted_human_yield",
                    "hwnd": rule.hwnd,
                    **metadata,
                    "pre_guard_passed": False,
                    "guard_blocked": "human_yield",
                    "error": yield_reason or "Human intervention detected",
                    "attempts": attempts,
                    "frame_size": last_frame_size,
                    "require_matches": last_require,
                    "forbid_matches": last_forbid,
                    "target_match": last_target,
                    "target_coords": None,
                    "actions": [],
                    "elapsed_ms": elapsed_ms,
                }

            # Capture baseline geometry immediately before window capture for 1ms drift lock
            expected_geometry: WindowGeometry | None = None
            if self._live_guard is not None:
                expected_geometry = self._probe_window_geometry(rule.hwnd)
                if expected_geometry is None:
                    elapsed_ms = (time.perf_counter() - started) * 1000.0
                    return {
                        "ok": False,
                        "triggered": False,
                        "status": "aborted_live_guard",
                        "hwnd": rule.hwnd,
                        **metadata,
                        "pre_guard_passed": False,
                        "guard_blocked": "live_guard",
                        "error": f"Target window hwnd={rule.hwnd} not found or closed",
                        "attempts": attempts,
                        "frame_size": last_frame_size,
                        "require_matches": last_require,
                        "forbid_matches": last_forbid,
                        "target_match": last_target,
                        "target_coords": None,
                        "actions": [],
                        "elapsed_ms": elapsed_ms,
                    }

            # Single-frame capture reused across all require, forbid, and target anchor checks
            frame = self._capture_backend.capture_window(rule.hwnd)
            last_frame_size = (frame.width, frame.height)

            require_matches: dict[str, dict[str, Any]] = {}
            require_raw: dict[str, tuple[AnchorSpec, PatchMatchResult]] = {}
            missing_required: list[str] = []
            for anchor_id in rule.require_anchors:
                spec, match = self._match_anchor_on_frame(frame, anchor_id, scales=rule.scales)
                require_raw[anchor_id] = (spec, match)
                require_matches[anchor_id] = _match_to_dict(anchor_id, spec, match)
                if not match.found:
                    missing_required.append(anchor_id)

            forbid_matches: dict[str, dict[str, Any]] = {}
            hit_forbidden: list[str] = []
            for anchor_id in rule.forbid_anchors:
                spec, match = self._match_anchor_on_frame(frame, anchor_id, scales=rule.scales)
                forbid_matches[anchor_id] = _match_to_dict(anchor_id, spec, match)
                if match.found:
                    hit_forbidden.append(anchor_id)

            last_require = require_matches
            last_forbid = forbid_matches
            last_target = None

            target_match_obj: PatchMatchResult | None = None
            target_match_dict: dict[str, Any] | None = None

            preconditions_ok = not missing_required and not hit_forbidden
            if not preconditions_ok:
                reasons: list[str] = []
                if missing_required:
                    reasons.append(f"missing required anchors: {', '.join(missing_required)}")
                if hit_forbidden:
                    reasons.append(f"forbidden anchors present: {', '.join(hit_forbidden)}")
                last_status = "precondition_not_met"
                last_error = "; ".join(reasons)
            elif rule.target_anchor is not None:
                if rule.target_anchor in require_raw:
                    t_spec, target_match_obj = require_raw[rule.target_anchor]
                else:
                    t_spec, target_match_obj = self._match_anchor_on_frame(
                        frame, rule.target_anchor, scales=rule.scales
                    )
                target_match_dict = _match_to_dict(rule.target_anchor, t_spec, target_match_obj)
                last_target = target_match_dict
                if not target_match_obj.found:
                    last_status = "target_not_found"
                    last_error = (
                        f"Target anchor {rule.target_anchor!r} not found "
                        f"(score={target_match_obj.score:.4f} < threshold={t_spec.threshold:.4f})"
                    )
                    preconditions_ok = False

            if not preconditions_ok:
                remaining = deadline - time.monotonic()
                if remaining > 0.0 and _cancelled_result() is None:
                    (cancel_event or self._global_stop).wait(min(poll_val, remaining))
                    continue
                elapsed_ms = (time.perf_counter() - started) * 1000.0
                return {
                    "ok": False,
                    "triggered": False,
                    "status": last_status,
                    "hwnd": rule.hwnd,
                    **metadata,
                    "pre_guard_passed": True,
                    "guard_blocked": None,
                    "error": last_error,
                    "attempts": attempts,
                    "frame_size": last_frame_size,
                    "require_matches": last_require,
                    "forbid_matches": last_forbid,
                    "target_match": last_target,
                    "target_coords": None,
                    "actions": [],
                    "elapsed_ms": elapsed_ms,
                }

            # Re-verify 0ms human-yield guard immediately before dispatch
            safe, yield_reason = self._check_human_yield(rule.min_idle_sec, rule.ignore_human_yield)
            if not safe:
                elapsed_ms = (time.perf_counter() - started) * 1000.0
                return {
                    "ok": False,
                    "triggered": False,
                    "status": "aborted_human_yield",
                    "hwnd": rule.hwnd,
                    **metadata,
                    "pre_guard_passed": False,
                    "guard_blocked": "human_yield",
                    "error": yield_reason or "Human intervention detected",
                    "attempts": attempts,
                    "frame_size": last_frame_size,
                    "require_matches": require_matches,
                    "forbid_matches": forbid_matches,
                    "target_match": target_match_dict,
                    "target_coords": (
                        (target_match_obj.x, target_match_obj.y)
                        if target_match_obj is not None
                        else None
                    ),
                    "actions": [],
                    "elapsed_ms": elapsed_ms,
                }

            # Verify 1ms pre-dispatch window drift & integrity lock
            if self._live_guard is not None and expected_geometry is not None:
                live_ok, live_reason, _actual = self._live_guard.verify_before_dispatch(
                    expected_geometry,
                    max_drift_px=rule.max_drift_px,
                    require_foreground=rule.require_foreground,
                )
                if not live_ok:
                    elapsed_ms = (time.perf_counter() - started) * 1000.0
                    return {
                        "ok": False,
                        "triggered": False,
                        "status": "aborted_live_guard",
                        "hwnd": rule.hwnd,
                        **metadata,
                        "pre_guard_passed": False,
                        "guard_blocked": "live_guard",
                        "error": live_reason,
                        "attempts": attempts,
                        "frame_size": last_frame_size,
                        "require_matches": require_matches,
                        "forbid_matches": forbid_matches,
                        "target_match": target_match_dict,
                        "target_coords": (
                            (target_match_obj.x, target_match_obj.y)
                            if target_match_obj is not None
                            else None
                        ),
                        "actions": [],
                        "elapsed_ms": elapsed_ms,
                    }

            # Dispatch deterministic combo: click -> hotkey -> type_text
            target_coords: tuple[int, int] | None = None

            if (cancelled := _cancelled_result()) is not None:
                return cancelled
            if target_match_obj is not None:
                target_coords = (target_match_obj.x, target_match_obj.y)
                if rule.double:
                    click_res = dict(
                        self._input_backend.click(
                            rule.hwnd,
                            target_match_obj.x,
                            target_match_obj.y,
                            button=rule.button,
                            double=True,  # type: ignore[call-arg]
                        )
                    )
                else:
                    click_res = dict(
                        self._input_backend.click(
                            rule.hwnd,
                            target_match_obj.x,
                            target_match_obj.y,
                            button=rule.button,
                        )
                    )
                actions.append(
                    {
                        "action": "click",
                        "anchor_id": rule.target_anchor,
                        "x": target_match_obj.x,
                        "y": target_match_obj.y,
                        "button": rule.button,
                        "double": rule.double,
                        "result": click_res,
                    }
                )

            if rule.hotkey:
                safe, yield_reason = self._check_human_yield(rule.min_idle_sec, rule.ignore_human_yield)
                if not safe:
                    elapsed_ms = (time.perf_counter() - started) * 1000.0
                    return {
                        "ok": False,
                        "triggered": False,
                        "status": "aborted_human_yield",
                        "hwnd": rule.hwnd,
                        **metadata,
                        "pre_guard_passed": False,
                        "guard_blocked": "human_yield",
                        "error": yield_reason or "Human intervention detected before hotkey",
                        "attempts": attempts,
                        "frame_size": last_frame_size,
                        "require_matches": require_matches,
                        "forbid_matches": forbid_matches,
                        "target_match": target_match_dict,
                        "target_coords": target_coords,
                        "actions": actions,
                        "elapsed_ms": elapsed_ms,
                    }
                if (cancelled := _cancelled_result()) is not None:
                    return cancelled
                hotkey_res = _dispatch_hotkey(self._input_backend, rule.hwnd, rule.hotkey)
                actions.append(
                    {
                        "action": "hotkey",
                        "hotkey": rule.hotkey,
                        "result": hotkey_res,
                    }
                )

            if rule.type_text:
                safe, yield_reason = self._check_human_yield(rule.min_idle_sec, rule.ignore_human_yield)
                if not safe:
                    elapsed_ms = (time.perf_counter() - started) * 1000.0
                    return {
                        "ok": False,
                        "triggered": False,
                        "status": "aborted_human_yield",
                        "hwnd": rule.hwnd,
                        **metadata,
                        "pre_guard_passed": False,
                        "guard_blocked": "human_yield",
                        "error": yield_reason or "Human intervention detected before type_text",
                        "attempts": attempts,
                        "frame_size": last_frame_size,
                        "require_matches": require_matches,
                        "forbid_matches": forbid_matches,
                        "target_match": target_match_dict,
                        "target_coords": target_coords,
                        "actions": actions,
                        "elapsed_ms": elapsed_ms,
                    }
                if (cancelled := _cancelled_result()) is not None:
                    return cancelled
                type_res = dict(self._input_backend.type_text(rule.hwnd, rule.type_text))
                actions.append(
                    {
                        "action": "type_text",
                        "text": rule.type_text,
                        "result": type_res,
                    }
                )

            elapsed_ms = (time.perf_counter() - started) * 1000.0
            return {
                "ok": True,
                "triggered": True,
                "status": "triggered",
                "hwnd": rule.hwnd,
                **metadata,
                "pre_guard_passed": True,
                "guard_blocked": None,
                "error": None,
                "attempts": attempts,
                "frame_size": last_frame_size,
                "require_matches": require_matches,
                "forbid_matches": forbid_matches,
                "target_match": target_match_dict,
                "target_coords": target_coords,
                "actions": actions,
                "elapsed_ms": elapsed_ms,
            }

    def schedule_watch(
        self,
        job_id: str,
        rule: VisualStepRule,
        *,
        interval_sec: float,
        max_runs: int | None = None,
        on_trigger: Callable[[dict[str, Any]], Any] | None = None,
    ) -> dict[str, Any]:
        """Start a 0-token background daemon thread polling ``rule`` every ``interval_sec`` seconds."""
        if not isinstance(job_id, str) or not job_id.strip():
            raise ValueError("job_id must be a non-empty string")
        cleaned_id = job_id.strip()
        if not isinstance(rule, VisualStepRule):
            raise TypeError("rule must be a VisualStepRule instance")
        if isinstance(interval_sec, bool) or not isinstance(interval_sec, (int, float)):
            raise TypeError("interval_sec must be a positive float")
        interval_val = float(interval_sec)
        if not math.isfinite(interval_val) or interval_val <= 0.0:
            raise ValueError("interval_sec must be a positive finite float")
        if max_runs is not None:
            if isinstance(max_runs, bool) or not isinstance(max_runs, int) or max_runs <= 0:
                raise ValueError("max_runs must be None or a positive integer")

        stop_event = threading.Event()
        job = ScheduledWatchJob(
            job_id=cleaned_id,
            rule=rule,
            interval_sec=interval_val,
            max_runs=max_runs,
            created_at=_utc_now(),
            status="running",
        )

        def _watch_loop() -> None:
            while not stop_event.is_set() and not self._global_stop.is_set():
                try:
                    result = self.execute_rule(rule, wait_timeout_sec=0.0, cancel_event=stop_event)
                except Exception as exc:  # noqa: BLE001
                    result = {
                        "ok": False,
                        "triggered": False,
                        "status": "error",
                        "hwnd": rule.hwnd,
                        "pre_guard_passed": False,
                        "guard_blocked": None,
                        "error": str(exc),
                        "actions": [],
                    }

                cb = self._audit_callback
                if cb is not None:
                    try:
                        cb("visual_watch_trigger", {
                            "job_id": cleaned_id, "rule_id": cleaned_id, "hwnd": rule.hwnd,
                            **({"ignore_human_yield": True} if rule.ignore_human_yield else {}),
                            "ok": bool(result.get("ok")),
                            "matched": bool(result.get("matched", result.get("triggered"))),
                            "error": "execution_failed" if result.get("error") else None,
                            "status": result.get("status"),
                        })
                    except Exception:
                        pass  # 审计接收端故障不得终止守护线程。

                now_iso = _utc_now()
                triggered = bool(result.get("triggered"))
                reached_limit = False

                with self._lock:
                    job.checks += 1
                    job.last_checked_at = now_iso
                    job.last_result = result
                    job.last_error = result.get("error")
                    if triggered:
                        job.runs += 1
                        job.last_triggered_at = now_iso
                        if max_runs is not None and job.runs >= max_runs and not stop_event.is_set():
                            job.status = "completed"
                            reached_limit = True

                if (triggered and on_trigger is not None
                        and not stop_event.is_set() and not self._global_stop.is_set()):
                    try:
                        on_trigger(result)
                    except Exception as cb_exc:  # noqa: BLE001
                        with self._lock:
                            job.last_error = f"on_trigger error: {cb_exc}"

                if reached_limit:
                    stop_event.set()
                    break

                if stop_event.wait(interval_val) or self._global_stop.is_set():
                    break

            with self._lock:
                if job.status in ("running", "stopping"):
                    job.status = "stopped" if self._global_stop.is_set() else "cancelled"

        thread = threading.Thread(
            target=_watch_loop,
            name=f"jizaihou-watch-{cleaned_id}",
            daemon=True,
        )

        with self._lock:
            if self._closed:
                raise RuntimeError("VisualAnchorRunner is closed")
            existing = self._jobs.get(cleaned_id)
            if existing is not None and (existing.thread.ident is None or existing.thread.is_alive()):
                raise ValueError(f"Watch job {cleaned_id!r} is already running")
            self._jobs[cleaned_id] = _WatchRuntime(job=job, stop_event=stop_event, thread=thread)
            snapshot = job.to_dict()

        try:
            thread.start()
        except Exception:
            with self._lock:
                del self._jobs[cleaned_id]
            raise
        return snapshot

    def list_jobs(self) -> list[dict[str, Any]]:
        """Return snapshots of all scheduled watch jobs sorted by ``job_id``."""
        with self._lock:
            return [self._jobs[key].job.to_dict() for key in sorted(self._jobs)]

    def cancel_job(self, job_id: str, *, timeout_sec: float = 2.0) -> dict[str, Any]:
        """Cancel a scheduled watch job and wait cleanly for its daemon thread to stop."""
        if not isinstance(job_id, str) or not job_id.strip():
            raise ValueError("job_id must be a non-empty string")
        cleaned_id = job_id.strip()

        with self._lock:
            runtime = self._jobs.get(cleaned_id)
            if runtime is None:
                raise KeyError(f"Watch job {cleaned_id!r} not found")
            runtime.stop_event.set()
            thread = runtime.thread
            if thread.is_alive():
                runtime.job.status = "stopping"

        if thread.is_alive() and threading.current_thread() is not thread:
            thread.join(timeout=max(0.0, float(timeout_sec)))

        with self._lock:
            if not thread.is_alive() and runtime.job.status in ("running", "stopping"):
                runtime.job.status = "cancelled"
            return runtime.job.to_dict()

    def close(self, *, timeout_sec: float = 2.0) -> None:
        """Stop all active watch jobs and release daemon threads cleanly."""
        with self._lock:
            self._closed = True
            self._global_stop.set()
            runtimes = list(self._jobs.values())
            for runtime in runtimes:
                runtime.stop_event.set()
                if runtime.thread.is_alive():
                    runtime.job.status = "stopping"

        current = threading.current_thread()
        per_timeout = max(0.0, float(timeout_sec))
        for runtime in runtimes:
            if runtime.thread.is_alive() and runtime.thread is not current:
                runtime.thread.join(timeout=per_timeout)

        with self._lock:
            for runtime in runtimes:
                if not runtime.thread.is_alive() and runtime.job.status in ("running", "stopping"):
                    runtime.job.status = "stopped"

    def __enter__(self) -> VisualAnchorRunner:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()


__all__ = [
    "ScheduledWatchJob",
    "VisualAnchorRunner",
    "VisualStepRule",
]
