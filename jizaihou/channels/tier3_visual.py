"""Tier 3 HWND-scoped visual fallback driver with pure-stdlib PNG encoding and guarded batching."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, replace
import struct
import time
from typing import TYPE_CHECKING, Any, Protocol, runtime_checkable
import zlib

from jizaihou.channels.base import UnsupportedChannelError
from jizaihou.core.contracts import ActionIntent, ActionReceipt, ChannelTier, execution_outcome_meta
from jizaihou.core.storage import summarize_binary

if TYPE_CHECKING:
    from jizaihou.vision.workflow_runner import VisualAnchorRunner

_PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
_TIER3_OPERATIONS: frozenset[str] = frozenset(
    {
        "capture",
        "click",
        "type_text",
        "key_press",
        "hotkey",
        "window_restore",
        "window_focus",
        "visual_rule",
        "anchor_watch",
        "speculative_batch",
    }
)


def _png_chunk(chunk_type: bytes, data: bytes) -> bytes:
    crc = zlib.crc32(chunk_type)
    crc = zlib.crc32(data, crc) & 0xFFFFFFFF
    return struct.pack(">I", len(data)) + chunk_type + data + struct.pack(">I", crc)


def encode_rgba_to_png(width: int, height: int, rgba_bytes: bytes) -> bytes:
    """Encode raw 8-bit RGBA pixel buffer into a valid PNG byte stream using stdlib only."""
    if isinstance(width, bool) or not isinstance(width, int) or width <= 0:
        raise ValueError("width must be a positive integer")
    if isinstance(height, bool) or not isinstance(height, int) or height <= 0:
        raise ValueError("height must be a positive integer")
    if not isinstance(rgba_bytes, (bytes, bytearray, memoryview)):
        raise TypeError("rgba_bytes must be a bytes-like object")

    raw = bytes(rgba_bytes)
    expected_len = width * height * 4
    if len(raw) != expected_len:
        raise ValueError(
            f"rgba_bytes length mismatch: expected {expected_len} ({width}x{height}x4), got {len(raw)}"
        )

    stride = width * 4
    scanlines = bytearray(height * (stride + 1))
    for row in range(height):
        dst_offset = row * (stride + 1)
        src_offset = row * stride
        scanlines[dst_offset] = 0  # Filter type 0 (None)
        scanlines[dst_offset + 1 : dst_offset + 1 + stride] = raw[
            src_offset : src_offset + stride
        ]

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0)
    idat = zlib.compress(bytes(scanlines), level=6)
    return (
        _PNG_SIGNATURE
        + _png_chunk(b"IHDR", ihdr)
        + _png_chunk(b"IDAT", idat)
        + _png_chunk(b"IEND", b"")
    )


@dataclass(frozen=True, slots=True)
class RgbaFrame:
    """In-memory RGBA frame supporting ROI cropping and stdlib PNG serialization."""

    width: int
    height: int
    rgba_bytes: bytes

    def __post_init__(self) -> None:
        if isinstance(self.width, bool) or not isinstance(self.width, int) or self.width <= 0:
            raise ValueError("width must be a positive integer")
        if isinstance(self.height, bool) or not isinstance(self.height, int) or self.height <= 0:
            raise ValueError("height must be a positive integer")
        raw = bytes(self.rgba_bytes)
        if len(raw) != self.width * self.height * 4:
            raise ValueError("rgba_bytes size does not match width * height * 4")
        object.__setattr__(self, "rgba_bytes", raw)

    def crop_roi(self, rect: tuple[int, int, int, int]) -> RgbaFrame:
        """Crop a region of interest (x, y, w, h) clamped to frame bounds."""
        if len(rect) != 4:
            raise ValueError("rect must be a 4-tuple (x, y, w, h)")
        rx, ry, rw, rh = rect
        if rw <= 0 or rh <= 0:
            raise ValueError("ROI width and height must be positive")

        x0 = max(0, min(self.width, int(rx)))
        y0 = max(0, min(self.height, int(ry)))
        x1 = max(0, min(self.width, int(rx + rw)))
        y1 = max(0, min(self.height, int(ry + rh)))
        crop_w = x1 - x0
        crop_h = y1 - y0
        if crop_w <= 0 or crop_h <= 0:
            raise ValueError(f"ROI {rect} lies outside frame bounds ({self.width}x{self.height})")

        out = bytearray(crop_w * crop_h * 4)
        src_stride = self.width * 4
        dst_stride = crop_w * 4
        for row in range(crop_h):
            src_start = (y0 + row) * src_stride + x0 * 4
            dst_start = row * dst_stride
            out[dst_start : dst_start + dst_stride] = self.rgba_bytes[
                src_start : src_start + dst_stride
            ]
        return RgbaFrame(width=crop_w, height=crop_h, rgba_bytes=bytes(out))

    def to_png(self) -> bytes:
        """Encode this frame to PNG bytes."""
        return encode_rgba_to_png(self.width, self.height, self.rgba_bytes)


@runtime_checkable
class CaptureBackend(Protocol):
    """Pluggable HWND-scoped capture backend."""

    def capture_window(self, hwnd: int) -> RgbaFrame:
        """Capture RGBA pixels of the specified window handle."""
        ...


@runtime_checkable
class InputBackend(Protocol):
    """Pluggable input synthesis backend (mocked in tests, SendInput in production)."""

    def click(self, hwnd: int, x: int, y: int, *, button: str = "left") -> Mapping[str, Any]:
        ...

    def type_text(self, hwnd: int, text: str) -> Mapping[str, Any]:
        ...

    def key_press(self, hwnd: int, key: str) -> Mapping[str, Any]:
        ...


@runtime_checkable
class VisualGrounder(Protocol):
    """Pluggable visual grounder returning (x, y) coordinates within the supplied PNG."""

    def locate(
        self,
        *,
        png_bytes: bytes,
        query: str,
        hwnd: int,
        roi: tuple[int, int, int, int] | None = None,
    ) -> tuple[int, int]:
        ...


def _interpret_guard_result(result: Any, default_reason: str) -> tuple[bool, str | None]:
    if isinstance(result, bool):
        return (result, None if result else default_reason)
    if isinstance(result, (tuple, list)) and len(result) >= 1 and isinstance(result[0], bool):
        passed = result[0]
        reason = str(result[1]) if len(result) >= 2 and result[1] else default_reason
        return (passed, None if passed else reason)
    if isinstance(result, Mapping):
        for key in ("ok", "allowed", "safe", "passed"):
            if key in result:
                passed = bool(result[key])
                reason = str(result.get("reason") or result.get("error") or default_reason)
                return (passed, None if passed else reason)
        return (True, None)
    for attr in ("ok", "allowed", "safe", "passed"):
        if hasattr(result, attr):
            passed = bool(getattr(result, attr))
            reason = str(
                getattr(result, "reason", None)
                or getattr(result, "error", None)
                or default_reason
            )
            return (passed, None if passed else reason)
    return (bool(result), None if result else default_reason)


class Tier3VisualFallbackDriver:
    """Tier 3 HWND-scoped visual fallback with ROI cropping, grounder, and guarded batching."""

    def __init__(
        self,
        capture_backend: CaptureBackend | None = None,
        input_backend: InputBackend | None = None,
        grounder: VisualGrounder | None = None,
        *,
        guard: Any = None,
        runner: VisualAnchorRunner | None = None,
        live_guard: Any = None,
        probe: Any = None,
    ) -> None:
        self._capture_backend = capture_backend
        self._input_backend = input_backend
        self._grounder = grounder
        self._guard = guard
        self._runner = runner
        self._live_guard, self._probe = live_guard, probe

    @property
    def runner(self) -> VisualAnchorRunner | None:
        return self._runner

    @property
    def name(self) -> str:
        return "tier3_visual_fallback"

    @property
    def tier(self) -> ChannelTier:
        return ChannelTier.TIER_3_VISUAL_GUI

    def supports(self, intent: ActionIntent) -> bool:
        return intent.operation in _TIER3_OPERATIONS

    def execute(self, intent: ActionIntent) -> ActionReceipt:
        started = time.perf_counter()
        ignore_human_yield = intent.params.get("ignore_human_yield", False)
        if type(ignore_human_yield) is not bool:
            raise ValueError("ignore_human_yield must be a boolean")
        budget = intent.params.get("await_user_focus_ms", 0)
        if type(budget) is not int or not 0 <= budget <= 30000:
            raise ValueError("await_user_focus_ms must be an integer between 0 and 30000")
        if budget and intent.operation not in ("window_focus", "click", "type_text", "key_press", "hotkey"):
            raise ValueError("await_user_focus_ms requires a single foreground action")
        if not self.supports(intent):
            raise UnsupportedChannelError(
                f"Tier3VisualFallbackDriver does not support operation {intent.operation!r}",
                tier=self.tier,
                operation=intent.operation,
            )

        param_guard = intent.params.get("guard")
        guard = self._guard if param_guard is None else param_guard

        if intent.operation == "anchor_watch":
            receipt = self._exec_anchor_watch(intent, guard, started)
            return replace(receipt, post_diff={**(receipt.post_diff or {}), "ignore_human_yield": True}) if ignore_human_yield else receipt

        hwnd = intent.params.get("hwnd")
        if isinstance(hwnd, bool) or not isinstance(hwnd, int) or hwnd <= 0:
            elapsed_ms = (time.perf_counter() - started) * 1000.0
            return ActionReceipt(
                intent_id=intent.intent_id,
                ok=False,
                channel_used=self.tier,
                pre_guard_passed=False,
                error="Explicit positive hwnd is required; full-screen blind capture is forbidden",
                elapsed_ms=elapsed_ms,
            )

        if intent.operation == "capture":
            return self._exec_capture(intent, hwnd, started)
        if intent.operation == "visual_rule":
            receipt = self._exec_visual_rule(intent, hwnd, guard, started)
        elif intent.operation == "speculative_batch":
            receipt = self._exec_speculative_batch(intent, hwnd, guard, started)
        else:
            receipt = self._exec_single_input(intent, hwnd, guard, started)
        return replace(receipt, post_diff={**(receipt.post_diff or {}), "ignore_human_yield": True}) if ignore_human_yield else receipt

    def _window_state_failure(self, intent: ActionIntent, exc: Any, started: float, output: Any = None, *, executed_steps: int = 0) -> ActionReceipt:
        return ActionReceipt(
            intent_id=intent.intent_id, ok=False, channel_used=self.tier, pre_guard_passed=False,
            error=str(exc), output=output, elapsed_ms=(time.perf_counter() - started) * 1000.0,
            post_diff={"window_state": exc.window_state, "host_hint": exc.host_hint,
                       **execution_outcome_meta("failed" if executed_steps else "not_started", retryable=not executed_steps, fallback_allowed=False,
                                                reason_code=exc.reason_code)})

    def _exec_capture(
        self,
        intent: ActionIntent,
        hwnd: int,
        started: float,
    ) -> ActionReceipt:
        if self._capture_backend is None:
            raise UnsupportedChannelError(
                "Tier3VisualFallbackDriver has no capture_backend configured",
                tier=self.tier,
                operation="capture",
            )

        from jizaihou.backends.win32_actuation import Win32TargetStateError
        try:
            frame = self._capture_backend.capture_window(hwnd)
        except Win32TargetStateError as exc:
            return self._window_state_failure(intent, exc, started)
        roi = intent.params.get("roi")
        if roi is not None:
            rect = (int(roi[0]), int(roi[1]), int(roi[2]), int(roi[3]))
            frame = frame.crop_roi(rect)

        png_bytes = frame.to_png()
        elapsed_ms = (time.perf_counter() - started) * 1000.0
        return ActionReceipt(
            intent_id=intent.intent_id,
            ok=True,
            channel_used=self.tier,
            output={
                "hwnd": hwnd,
                "width": frame.width,
                "height": frame.height,
                "roi": list(roi) if roi is not None else None,
                "png_bytes": summarize_binary(png_bytes),
                "byte_length": len(png_bytes),
            },
            elapsed_ms=elapsed_ms,
        )

    def _check_single_guard(
        self,
        guard: Any,
        *,
        hwnd: int,
        action: Mapping[str, Any],
    ) -> tuple[bool, str | None]:
        verify_fn = getattr(guard, "verify_before_dispatch", None)
        if callable(verify_fn):
            try:
                res = verify_fn(hwnd=hwnd, action=action)
            except Exception as exc:  # noqa: BLE001
                return (False, f"verify_before_dispatch failed: {exc}")
            passed, reason = _interpret_guard_result(res, "verify_before_dispatch rejected")
            if not passed:
                return (False, reason)

        safe_fn = getattr(guard, "check_safe_to_act", None)
        if callable(safe_fn):
            try:
                res = safe_fn(**({"ignore_idle": True} if action.get("ignore_human_yield", False) else {}))
            except Exception as exc:  # noqa: BLE001
                return (False, f"check_safe_to_act failed: {exc}")
            passed, reason = _interpret_guard_result(res, "human intervention detected")
            if not passed:
                return (False, reason)

        return (True, None)

    def _check_guard(
        self,
        guard: Any,
        *,
        hwnd: int,
        action: Mapping[str, Any],
    ) -> tuple[bool, str | None]:
        if type(action.get("ignore_human_yield", False)) is not bool:
            raise ValueError("ignore_human_yield must be a boolean")
        stop = getattr(self._runner, "_global_stop", None)
        if stop is not None and stop.is_set():
            return False, "Visual execution cancelled"
        guards: list[Any] = []
        if self._guard is not None:
            guards.append(self._guard)
        if guard is not None and guard is not self._guard:
            guards.append(guard)
        for active_guard in guards:
            passed, reason = self._check_single_guard(active_guard, hwnd=hwnd, action=action)
            if not passed:
                return (False, reason)
        return (True, None)

    def _resolve_click_coords(
        self,
        hwnd: int,
        step: Mapping[str, Any],
        default_query: str = "",
    ) -> tuple[int, int]:
        if "x" in step and "y" in step:
            return (int(step["x"]), int(step["y"]))

        if self._grounder is None or self._capture_backend is None:
            raise UnsupportedChannelError(
                "Visual grounding requires both capture_backend and grounder",
                tier=self.tier,
                operation="click",
            )

        frame = self._capture_backend.capture_window(hwnd)
        roi_raw = step.get("roi")
        roi: tuple[int, int, int, int] | None = None
        offset_x = 0
        offset_y = 0
        if roi_raw is not None:
            roi = (int(roi_raw[0]), int(roi_raw[1]), int(roi_raw[2]), int(roi_raw[3]))
            frame = frame.crop_roi(roi)
            offset_x = max(0, roi[0])
            offset_y = max(0, roi[1])

        png_bytes = frame.to_png()
        query = str(step.get("query") or step.get("target") or default_query)
        gx, gy = self._grounder.locate(png_bytes=png_bytes, query=query, hwnd=hwnd, roi=roi)
        return (int(gx) + offset_x, int(gy) + offset_y)

    def _dispatch_action(
        self,
        hwnd: int,
        action_name: str,
        step: Mapping[str, Any],
        default_query: str = "",
        *, click_coords: tuple[int, int] | None = None,
    ) -> dict[str, Any]:
        if self._input_backend is None:
            raise UnsupportedChannelError(
                "Tier3VisualFallbackDriver has no input_backend configured",
                tier=self.tier,
                operation=action_name,
            )

        if action_name in ("window_restore", "window_focus"):
            method = getattr(self._input_backend, {"window_restore": "restore_window", "window_focus": "focus_window"}[action_name], None)
            if not callable(method):
                raise UnsupportedChannelError(f"Backend does not support {action_name}", tier=self.tier, operation=action_name)
            return dict(method(hwnd))

        background = step.get("background_message")
        if background is not None and not isinstance(background, bool):
            raise ValueError("background_message must be a boolean")
        kwargs = {"background_message": True} if background else {}
        if kwargs:
            from inspect import signature
            method = getattr(self._input_backend, action_name, None)
            if action_name == "hotkey" and not callable(method):
                method = self._input_backend.key_press
            try:
                signature(method).bind_partial(**kwargs)
            except (TypeError, ValueError) as exc:
                raise UnsupportedChannelError("Backend does not support background_message", tier=self.tier, operation=action_name) from exc

        if action_name == "click":
            x, y = click_coords if click_coords is not None else self._resolve_click_coords(hwnd, step, default_query=default_query)
            button = str(step.get("button", "left"))
            res = dict(self._input_backend.click(hwnd, x, y, button=button, **kwargs))
            res.setdefault("x", x)
            res.setdefault("y", y)
            return res

        if action_name == "type_text":
            text = str(step.get("text", ""))
            return dict(self._input_backend.type_text(hwnd, text, **kwargs))

        if action_name == "key_press":
            key = str(step.get("key", ""))
            return dict(self._input_backend.key_press(hwnd, key, **kwargs))

        if action_name == "hotkey":
            chord = step.get("hotkey")
            if chord is None:
                chord = step.get("chord")
            if chord is None:
                chord = step.get("keys")
            if chord is None:
                chord = step.get("key", "")
            hotkey_fn = getattr(self._input_backend, "hotkey", None)
            if callable(hotkey_fn):
                return dict(hotkey_fn(hwnd, chord, **kwargs))
            chord_str = (
                "+".join(str(part) for part in chord)
                if isinstance(chord, Sequence) and not isinstance(chord, (str, bytes, bytearray))
                else str(chord)
            )
            return dict(self._input_backend.key_press(hwnd, chord_str, **kwargs))

        raise UnsupportedChannelError(
            f"Unsupported Tier 3 step action: {action_name!r}",
            tier=self.tier,
            operation=action_name,
        )

    def _exec_visual_rule(
        self,
        intent: ActionIntent,
        hwnd: int,
        guard: Any,
        started: float,
    ) -> ActionReceipt:
        runner = intent.params.get("runner", self._runner)
        if runner is None:
            raise UnsupportedChannelError(
                "Tier3VisualFallbackDriver has no visual runner configured",
                tier=self.tier,
                operation="visual_rule",
            )

        from jizaihou.vision.workflow_runner import VisualStepRule

        raw_rule = intent.params.get("rule")
        if isinstance(raw_rule, VisualStepRule):
            rule = raw_rule
        elif isinstance(raw_rule, Mapping):
            rule = VisualStepRule.from_mapping(raw_rule, default_hwnd=hwnd)
        else:
            rule = VisualStepRule.from_mapping(intent.params, default_hwnd=hwnd)
        if "ignore_human_yield" in intent.params:
            rule = replace(rule, ignore_human_yield=intent.params["ignore_human_yield"])

        action_spec = {"operation": intent.operation, "target": intent.target, **intent.params, "ignore_human_yield": rule.ignore_human_yield}
        passed, reason = self._check_guard(guard, hwnd=hwnd, action=action_spec)
        if not passed:
            elapsed_ms = (time.perf_counter() - started) * 1000.0
            return ActionReceipt(
                intent_id=intent.intent_id,
                ok=False,
                channel_used=self.tier,
                pre_guard_passed=False,
                post_diff={"ignore_human_yield": True} if rule.ignore_human_yield else None,
                error=reason,
                elapsed_ms=elapsed_ms,
            )

        wait_timeout_sec = float(intent.params.get("wait_timeout_sec", 0.0))
        poll_interval_sec = float(intent.params.get("poll_interval_sec", 0.1))
        result = runner.execute_rule(
            rule,
            wait_timeout_sec=wait_timeout_sec,
            poll_interval_sec=poll_interval_sec,
        )
        elapsed_ms = (time.perf_counter() - started) * 1000.0
        ok = bool(result.get("ok", False))
        pre_guard_passed = bool(result.get("pre_guard_passed", True))
        return ActionReceipt(
            intent_id=intent.intent_id,
            ok=ok,
            channel_used=self.tier,
            pre_guard_passed=pre_guard_passed,
            output={"hwnd": hwnd, "operation": "visual_rule", "result": summarize_binary(result)},
            post_diff={"ignore_human_yield": True} if rule.ignore_human_yield else None,
            error=None if ok else str(result.get("error") or "visual_rule did not trigger"),
            elapsed_ms=elapsed_ms,
        )

    def _exec_anchor_watch(
        self,
        intent: ActionIntent,
        guard: Any,
        started: float,
    ) -> ActionReceipt:
        runner = intent.params.get("runner", self._runner)
        if runner is None:
            raise UnsupportedChannelError(
                "Tier3VisualFallbackDriver has no visual runner configured",
                tier=self.tier,
                operation="anchor_watch",
            )

        watch_action = str(
            intent.params.get("watch_action") or intent.params.get("action") or "start"
        ).strip().lower()

        if watch_action == "list":
            jobs = runner.list_jobs()
            elapsed_ms = (time.perf_counter() - started) * 1000.0
            return ActionReceipt(
                intent_id=intent.intent_id,
                ok=True,
                channel_used=self.tier,
                output={
                    "operation": "anchor_watch",
                    "watch_action": "list",
                    "jobs": summarize_binary(jobs),
                },
                elapsed_ms=elapsed_ms,
            )

        if watch_action in ("cancel", "stop"):
            job_id = str(intent.params.get("job_id") or intent.target or "").strip()
            if not job_id:
                elapsed_ms = (time.perf_counter() - started) * 1000.0
                return ActionReceipt(
                    intent_id=intent.intent_id,
                    ok=False,
                    channel_used=self.tier,
                    error="job_id is required to cancel an anchor_watch job",
                    elapsed_ms=elapsed_ms,
                )
            try:
                job = runner.cancel_job(job_id)
            except KeyError as exc:
                elapsed_ms = (time.perf_counter() - started) * 1000.0
                return ActionReceipt(
                    intent_id=intent.intent_id,
                    ok=False,
                    channel_used=self.tier,
                    error=str(exc),
                    elapsed_ms=elapsed_ms,
                )
            elapsed_ms = (time.perf_counter() - started) * 1000.0
            return ActionReceipt(
                intent_id=intent.intent_id,
                ok=True,
                channel_used=self.tier,
                output={
                    "operation": "anchor_watch",
                    "watch_action": "cancel",
                    "job": summarize_binary(job),
                },
                elapsed_ms=elapsed_ms,
            )

        if watch_action in ("start", "schedule"):
            hwnd = intent.params.get("hwnd")
            if isinstance(hwnd, bool) or not isinstance(hwnd, int) or hwnd <= 0:
                elapsed_ms = (time.perf_counter() - started) * 1000.0
                return ActionReceipt(
                    intent_id=intent.intent_id,
                    ok=False,
                    channel_used=self.tier,
                    pre_guard_passed=False,
                    error="Explicit positive hwnd is required; full-screen blind capture is forbidden",
                    elapsed_ms=elapsed_ms,
                )

            from jizaihou.vision.workflow_runner import VisualStepRule

            raw_rule = intent.params.get("rule")
            if isinstance(raw_rule, VisualStepRule):
                rule = raw_rule
            elif isinstance(raw_rule, Mapping):
                rule = VisualStepRule.from_mapping(raw_rule, default_hwnd=hwnd)
            else:
                rule = VisualStepRule.from_mapping(intent.params, default_hwnd=hwnd)
            if "ignore_human_yield" in intent.params:
                rule = replace(rule, ignore_human_yield=intent.params["ignore_human_yield"])

            action_spec = {"operation": intent.operation, "target": intent.target, **intent.params, "ignore_human_yield": rule.ignore_human_yield}
            passed, reason = self._check_guard(guard, hwnd=hwnd, action=action_spec)
            if not passed:
                elapsed_ms = (time.perf_counter() - started) * 1000.0
                return ActionReceipt(
                    intent_id=intent.intent_id,
                    ok=False,
                    channel_used=self.tier,
                    pre_guard_passed=False,
                    post_diff={"ignore_human_yield": True} if rule.ignore_human_yield else None,
                    error=reason,
                    elapsed_ms=elapsed_ms,
                )

            job_id = str(intent.params.get("job_id") or intent.target or f"watch-{intent.intent_id}").strip()
            interval_sec = float(intent.params.get("interval_sec", 1.0))
            max_runs_raw = intent.params.get("max_runs")
            max_runs = int(max_runs_raw) if max_runs_raw is not None else None
            job = runner.schedule_watch(
                job_id,
                rule,
                interval_sec=interval_sec,
                max_runs=max_runs,
            )
            elapsed_ms = (time.perf_counter() - started) * 1000.0
            return ActionReceipt(
                intent_id=intent.intent_id,
                ok=True,
                channel_used=self.tier,
                output={
                    "hwnd": hwnd,
                    "operation": "anchor_watch",
                    "watch_action": "start",
                    "job": summarize_binary(job),
                    **({"ignore_human_yield": True} if rule.ignore_human_yield else {}),
                },
                post_diff={"ignore_human_yield": True} if rule.ignore_human_yield else None,
                elapsed_ms=elapsed_ms,
            )

        elapsed_ms = (time.perf_counter() - started) * 1000.0
        return ActionReceipt(
            intent_id=intent.intent_id,
            ok=False,
            channel_used=self.tier,
            error=f"Unsupported watch_action: {watch_action!r}",
            elapsed_ms=elapsed_ms,
        )

    def _exec_single_input(
        self,
        intent: ActionIntent,
        hwnd: int,
        guard: Any,
        started: float,
    ) -> ActionReceipt:
        action_spec = {**intent.params, "operation": intent.operation, "target": intent.target}
        from jizaihou.backends.win32_actuation import Win32InputBackend, Win32TargetStateError, wait_for_user_focus
        wait_result = None
        click_coords = None
        budget = intent.params.get("await_user_focus_ms", 0)
        ignore_human_yield = intent.params.get("ignore_human_yield", False)
        if budget:
            wait_started = time.monotonic()
            wait_deadline = wait_started + budget / 1000
        if budget or ignore_human_yield:
            if self._live_guard is None or self._probe is None:
                raise ValueError("Focus wait or ignore_human_yield requires a live guard and window probe")
            expected = self._probe.get_window_geometry(hwnd)
            if expected is None:
                return ActionReceipt(intent.intent_id, False, channel_used=self.tier, pre_guard_passed=False, error="Target window not found")
        if budget or (ignore_human_yield and intent.operation == "window_focus"):
            try:
                human_guard = self._guard if self._guard is not None else guard
                cancel_event = getattr(self._runner, "_global_stop", None)
                if intent.operation == "window_focus":
                    wait_result = self._input_backend.focus_window(hwnd, await_user_focus_ms=budget,
                        human_guard=human_guard, cancel_event=cancel_event,
                        **({"ignore_human_yield": True} if ignore_human_yield else {}))
                else:
                    wait_result = wait_for_user_focus(hwnd, started=wait_started, await_user_focus_ms=budget,
                        human_guard=human_guard, cancel_event=cancel_event, ignore_human_yield=ignore_human_yield,
                        probe=None if isinstance(self._input_backend, Win32InputBackend) else self._probe)
                if not wait_result.get("focused"):
                    return ActionReceipt(intent.intent_id, False, channel_used=self.tier, pre_guard_passed=False,
                        post_diff=wait_result, error=wait_result["host_hint"], elapsed_ms=(time.perf_counter() - started) * 1000)
                if intent.operation == "click":
                    click_coords = self._resolve_click_coords(hwnd, intent.params, default_query=intent.target)
            except Win32TargetStateError as exc:
                return self._window_state_failure(intent, exc, started)
        elif ignore_human_yield and intent.operation == "click":
            click_coords = self._resolve_click_coords(hwnd, intent.params, default_query=intent.target)
        passed, reason = self._check_guard(guard, hwnd=hwnd, action=action_spec)
        if passed and (budget or ignore_human_yield):
            passed, reason, _ = self._live_guard.verify_before_dispatch(expected,
                require_foreground=bool(budget) or intent.operation == "window_focus")
            stop_event = getattr(self._runner, "_global_stop", None)
            if passed and stop_event is not None and stop_event.is_set():
                passed, reason = False, "Focus wait cancelled"
            if passed and budget and time.monotonic() >= wait_deadline:
                wait_result.update(focused=False, needs_user_focus=True, reason_code="human_input_active", phase="guards",
                                   waited_ms=budget, retryable=False, fallback_allowed=False)
                return ActionReceipt(intent.intent_id, False, channel_used=self.tier, pre_guard_passed=False,
                    post_diff=wait_result, error="Focus wait budget exhausted before dispatch", elapsed_ms=(time.perf_counter() - started) * 1000)
        if not passed:
            elapsed_ms = (time.perf_counter() - started) * 1000.0
            return ActionReceipt(
                intent_id=intent.intent_id,
                ok=False,
                channel_used=self.tier,
                pre_guard_passed=False,
                error=reason,
                elapsed_ms=elapsed_ms,
            )

        try:
            result = wait_result if wait_result is not None and intent.operation == "window_focus" else self._dispatch_action(hwnd, intent.operation, intent.params, default_query=intent.target, click_coords=click_coords)
        except Win32TargetStateError as exc:
            return self._window_state_failure(intent, exc, started)
        ok = result.get("focused", result.get("restored", True)) is not False
        elapsed_ms = (time.perf_counter() - started) * 1000.0
        return ActionReceipt(
            intent_id=intent.intent_id,
            ok=ok,
            channel_used=self.tier,
            output={"hwnd": hwnd, "operation": intent.operation, "result": summarize_binary(result)},
            post_diff=result if not ok else wait_result,
            error=str(result.get("host_hint") or "Window state change failed") if not ok else None,
            elapsed_ms=elapsed_ms,
        )

    def _exec_speculative_batch(
        self,
        intent: ActionIntent,
        hwnd: int,
        guard: Any,
        started: float,
    ) -> ActionReceipt:
        steps = intent.params.get("steps")
        if not isinstance(steps, Sequence) or isinstance(steps, (str, bytes)):
            elapsed_ms = (time.perf_counter() - started) * 1000.0
            return ActionReceipt(
                intent_id=intent.intent_id,
                ok=False,
                channel_used=self.tier,
                pre_guard_passed=False,
                error="params.steps must be a sequence of action mappings",
                elapsed_ms=elapsed_ms,
            )

        if intent.params.get("ignore_human_yield", False) or any(
            isinstance(step, Mapping) and step.get("ignore_human_yield", False) is not False for step in steps
        ):
            raise ValueError("ignore_human_yield is unsupported for speculative_batch; use a visual rule")
        results: list[dict[str, Any]] = []
        for idx, step in enumerate(steps):
            if not isinstance(step, Mapping):
                elapsed_ms = (time.perf_counter() - started) * 1000.0
                return ActionReceipt(
                    intent_id=intent.intent_id,
                    ok=False,
                    channel_used=self.tier,
                    pre_guard_passed=False,
                    output={
                        "hwnd": hwnd,
                        "executed_steps": idx,
                        "total_steps": len(steps),
                        "aborted_at_step": idx,
                        "results": results,
                    },
                    error=f"steps[{idx}] must be a mapping",
                    elapsed_ms=elapsed_ms,
                )

            action_name = str(step.get("action") or step.get("operation") or "")
            passed, reason = self._check_guard(guard, hwnd=hwnd, action={**step, "action": action_name, "operation": action_name})
            if not passed:
                elapsed_ms = (time.perf_counter() - started) * 1000.0
                return ActionReceipt(
                    intent_id=intent.intent_id,
                    ok=False,
                    channel_used=self.tier,
                    pre_guard_passed=False,
                    output={
                        "hwnd": hwnd,
                        "executed_steps": idx,
                        "total_steps": len(steps),
                        "aborted_at_step": idx,
                        "results": results,
                    },
                    error=f"Emergency stop at step {idx}: {reason}",
                    elapsed_ms=elapsed_ms,
                )

            assert_fn = step.get("assert_fn")
            if callable(assert_fn) and not assert_fn():
                elapsed_ms = (time.perf_counter() - started) * 1000.0
                return ActionReceipt(
                    intent_id=intent.intent_id,
                    ok=False,
                    channel_used=self.tier,
                    pre_guard_passed=False,
                    output={
                        "hwnd": hwnd,
                        "executed_steps": idx,
                        "total_steps": len(steps),
                        "aborted_at_step": idx,
                        "results": results,
                    },
                    error=f"Speculative assertion failed at step {idx}",
                    elapsed_ms=elapsed_ms,
                )

            from jizaihou.backends.win32_actuation import Win32TargetStateError
            try:
                step_result = self._dispatch_action(hwnd, action_name, step)
            except Win32TargetStateError as exc:
                return self._window_state_failure(intent, exc, started, executed_steps=idx, output={
                    "hwnd": hwnd, "executed_steps": idx, "total_steps": len(steps), "aborted_at_step": idx, "results": results})
            if step_result.get("focused", step_result.get("restored", True)) is False:
                return ActionReceipt(intent_id=intent.intent_id, ok=False, channel_used=self.tier,
                    post_diff={**step_result, "execution_state": "failed", "retryable": False, "fallback_allowed": False},
                    error=str(step_result.get("host_hint") or "Window state change failed"),
                    output={"hwnd": hwnd, "executed_steps": idx, "aborted_at_step": idx, "results": results},
                    elapsed_ms=(time.perf_counter() - started) * 1000.0)
            results.append({"step": idx, "action": action_name, "result": summarize_binary(step_result)})

        elapsed_ms = (time.perf_counter() - started) * 1000.0
        return ActionReceipt(
            intent_id=intent.intent_id,
            ok=True,
            channel_used=self.tier,
            output={
                "hwnd": hwnd,
                "executed_steps": len(results),
                "total_steps": len(steps),
                "results": results,
            },
            elapsed_ms=elapsed_ms,
        )
