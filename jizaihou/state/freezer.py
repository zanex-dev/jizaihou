"""0-Token background value freezer and condition-triggered watch engine for LiveStateSlot."""

from __future__ import annotations

import copy
from dataclasses import dataclass, field
import threading
import time
from typing import Any, Callable, Mapping
import uuid

_UNSET = object()

WATCH_OPERATORS: frozenset[str] = frozenset({"eq", "ne", "lt", "le", "gt", "ge"})


def _to_json_safe(value: Any) -> Any:
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    if isinstance(value, (list, tuple)):
        return [_to_json_safe(v) for v in value]
    if isinstance(value, dict):
        return {str(k): _to_json_safe(v) for k, v in value.items()}
    return repr(value)


def _compare(op: str, left: Any, right: Any) -> bool:
    if op == "eq":
        return bool(left == right)
    if op == "ne":
        return bool(left != right)
    try:
        if op == "lt":
            return bool(left < right)
        if op == "le":
            return bool(left <= right)
        if op == "gt":
            return bool(left > right)
        if op == "ge":
            return bool(left >= right)
    except TypeError:
        return False
    raise ValueError(f"Unsupported watch operator: {op!r}")


@dataclass
class FreezeRule:
    """Background rule that locks a slot path to a fixed value or clamps it within [min, max]."""

    rule_id: str
    path: str
    value: Any = _UNSET
    min_value: float | None = None
    max_value: float | None = None
    interval_ms: int = 50
    active: bool = True
    applied_count: int = 0
    last_applied_at: float | None = None
    last_error: str | None = None
    _next_run_mono: float = field(default=0.0, repr=False)
    _instance_id: str = field(default_factory=lambda: uuid.uuid4().hex, repr=False)

    def to_dict(self) -> dict[str, Any]:
        is_fixed = self.value is not _UNSET
        return {
            "rule_id": self.rule_id,
            "instance_id": self._instance_id,
            "path": self.path,
            "mode": "fixed" if is_fixed else "clamp",
            "has_value": is_fixed,
            "value": _to_json_safe(self.value) if is_fixed else None,
            "min_value": self.min_value,
            "max_value": self.max_value,
            "interval_ms": self.interval_ms,
            "active": self.active,
            "applied_count": self.applied_count,
            "last_applied_at": self.last_applied_at,
            "last_error": self.last_error,
        }


@dataclass
class WatchTriggerRule:
    """Background rule that monitors a slot path and triggers a mutation when a condition matches."""

    rule_id: str
    watch_path: str
    op: str
    threshold: Any
    action_path: str = ""
    action_value: Any = _UNSET
    action_command: str = ""
    action_args: dict[str, Any] | None = None
    interval_ms: int = 50
    cooldown_sec: float = 0.0
    max_triggers: int | None = None
    active: bool = True
    trigger_count: int = 0
    last_triggered_at: float | None = None
    last_error: str | None = None
    _last_triggered_mono: float | None = field(default=None, repr=False)
    _next_run_mono: float = field(default=0.0, repr=False)

    def to_dict(self) -> dict[str, Any]:
        has_action_value = self.action_value is not _UNSET
        return {
            "rule_id": self.rule_id,
            "watch_path": self.watch_path,
            "op": self.op,
            "threshold": _to_json_safe(self.threshold),
            "action_path": self.action_path,
            "has_action_value": has_action_value,
            "action_value": _to_json_safe(self.action_value) if has_action_value else None,
            "action_command": self.action_command,
            "action_args": _to_json_safe(self.action_args) if self.action_args is not None else None,
            "interval_ms": self.interval_ms,
            "cooldown_sec": self.cooldown_sec,
            "max_triggers": self.max_triggers,
            "active": self.active,
            "trigger_count": self.trigger_count,
            "last_triggered_at": self.last_triggered_at,
            "last_error": self.last_error,
        }


class StateFreezerEngine:
    """Single-daemon-thread background engine maintaining FreezeRules and WatchTriggerRules."""

    def __init__(self, slot: Any, *,
                 audit_callback: Callable[[str, Mapping[str, Any]], Any] | None = None) -> None:
        self._slot = slot
        self._audit_callback = audit_callback
        self._lock = threading.RLock()
        self._freezes: dict[str, FreezeRule] = {}
        self._watches: dict[str, WatchTriggerRule] = {}
        self._stop_event = threading.Event()
        self._wake_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._closed = False

    def set_audit_callback(self, audit_callback: Callable[[str, Mapping[str, Any]], Any] | None) -> None:
        self._audit_callback = audit_callback

    def _mutate(self, rule: Any, rule_type: str, **kwargs: Any) -> Any:
        ok, error = False, None
        try:
            result = self._slot.mutate(**kwargs)
            ok = not isinstance(result, Mapping) or bool(result.get("ok", True))
            if not ok:
                error = "mutation_failed"
            return result
        except Exception as exc:
            error = type(exc).__name__
            raise
        finally:
            cb = self._audit_callback
            if cb is not None:
                try:
                    cb("state_freezer_mutate", {
                        "slot_id": getattr(self._slot, "slot_id", ""),
                        "rule_id": rule.rule_id, "rule_type": rule_type,
                        "path": kwargs.get("path", ""), "ok": ok, "error": error,
                    })
                    if ok and rule_type == "freeze" and isinstance(result, Mapping):
                        cb("state_freezer_revision", {
                            "slot_id": getattr(self._slot, "slot_id", ""), "rev": result.get("rev"),
                            "rule_instance_id": rule._instance_id,
                        })
                except Exception:
                    pass  # 审计接收端故障不得终止守护线程。

    @property
    def is_running(self) -> bool:
        with self._lock:
            return self._thread is not None and self._thread.is_alive() and not self._stop_event.is_set()

    def _ensure_started_locked(self) -> None:
        if self._closed:
            self._closed = False
            self._stop_event.clear()
        if self._thread is not None and self._thread.is_alive():
            self._wake_event.set()
            return
        self._stop_event.clear()
        self._wake_event.clear()
        slot_id = getattr(self._slot, "slot_id", "slot")
        thread = threading.Thread(
            target=self._run_loop,
            name=f"jizaihou-freezer-{slot_id}",
            daemon=True,
        )
        self._thread = thread
        thread.start()

    def add_freeze(
        self,
        path: str,
        *,
        value: Any = _UNSET,
        min_value: float | None = None,
        max_value: float | None = None,
        interval_ms: int = 50,
        rule_id: str = "",
    ) -> FreezeRule:
        cleaned_path = str(path or "").strip()
        if not cleaned_path:
            raise ValueError("freeze path must be a non-empty string")
        has_value = value is not _UNSET
        if not has_value and min_value is None and max_value is None:
            raise ValueError("freeze requires value, min_value, or max_value")
        if min_value is not None and max_value is not None and min_value > max_value:
            raise ValueError("min_value must be <= max_value")
        if not isinstance(interval_ms, int) or interval_ms < 1:
            raise ValueError("interval_ms must be an integer >= 1")

        rid = str(rule_id or "").strip() or f"frz_{uuid.uuid4().hex[:10]}"
        rule = FreezeRule(
            rule_id=rid,
            path=cleaned_path,
            value=copy.deepcopy(value) if has_value else _UNSET,
            min_value=float(min_value) if min_value is not None else None,
            max_value=float(max_value) if max_value is not None else None,
            interval_ms=interval_ms,
        )
        def _add_freeze() -> None:
            with self._lock:
                previous = self._freezes.get(rid)
                if previous is not None:
                    previous.active = False
                self._freezes[rid] = rule
                self._apply_freeze_rule(rule, time.monotonic())
                self._ensure_started_locked()
        self._slot._run_in_dispatch(_add_freeze)
        return rule

    def remove_freeze(self, rule_id_or_path: str) -> list[FreezeRule]:
        key = str(rule_id_or_path or "").strip()
        if not key:
            return []
        removed: list[FreezeRule] = []
        with self._lock:
            if key in self._freezes:
                removed.append(self._freezes.pop(key))
            else:
                matching_ids = [rid for rid, r in self._freezes.items() if r.path == key]
                for rid in matching_ids:
                    removed.append(self._freezes.pop(rid))
            for rule in removed:
                rule.active = False
            self._wake_event.set()
        return removed

    def add_watch(
        self,
        watch_path: str,
        op: str,
        threshold: Any,
        *,
        action_path: str = "",
        action_value: Any = _UNSET,
        action_command: str = "",
        action_args: Mapping[str, Any] | None = None,
        interval_ms: int = 50,
        cooldown_sec: float = 0.0,
        max_triggers: int | None = None,
        rule_id: str = "",
    ) -> WatchTriggerRule:
        cleaned_watch = str(watch_path or "").strip()
        if not cleaned_watch:
            raise ValueError("watch_path must be a non-empty string")
        cleaned_op = str(op or "").strip().lower()
        if cleaned_op not in WATCH_OPERATORS:
            raise ValueError(f"Unsupported watch op {op!r}; expected one of {sorted(WATCH_OPERATORS)}")
        has_action_value = action_value is not _UNSET
        cleaned_cmd = str(action_command or "").strip()
        if has_action_value and cleaned_cmd:
            raise ValueError("Specify either action_value or action_command, not both")
        if not has_action_value and not cleaned_cmd:
            raise ValueError("watch requires either action_value or action_command")
        if not isinstance(interval_ms, int) or interval_ms < 1:
            raise ValueError("interval_ms must be an integer >= 1")
        if cooldown_sec < 0:
            raise ValueError("cooldown_sec must be >= 0")
        if max_triggers is not None and (not isinstance(max_triggers, int) or max_triggers < 1):
            raise ValueError("max_triggers must be None or an integer >= 1")

        effective_action_path = str(action_path or "").strip()
        if has_action_value and not effective_action_path:
            effective_action_path = cleaned_watch

        rid = str(rule_id or "").strip() or f"wch_{uuid.uuid4().hex[:10]}"
        rule = WatchTriggerRule(
            rule_id=rid,
            watch_path=cleaned_watch,
            op=cleaned_op,
            threshold=copy.deepcopy(threshold),
            action_path=effective_action_path,
            action_value=copy.deepcopy(action_value) if has_action_value else _UNSET,
            action_command=cleaned_cmd,
            action_args=dict(action_args) if action_args is not None else None,
            interval_ms=interval_ms,
            cooldown_sec=float(cooldown_sec),
            max_triggers=max_triggers,
        )
        with self._lock:
            previous = self._watches.get(rid)
            if previous is not None:
                previous.active = False
            self._watches[rid] = rule
            self._ensure_started_locked()
        return rule

    def remove_watch(self, rule_id: str) -> WatchTriggerRule | None:
        key = str(rule_id or "").strip()
        if not key:
            return None
        with self._lock:
            removed = self._watches.pop(key, None)
            if removed is not None:
                removed.active = False
            self._wake_event.set()
            return removed

    def list_rules(self) -> dict[str, Any]:
        with self._lock:
            return {
                "slot_id": getattr(self._slot, "slot_id", ""),
                "running": self.is_running,
                "freezes": [r.to_dict() for r in self._freezes.values()],
                "watches": [r.to_dict() for r in self._watches.values()],
            }

    def _apply_freeze_rule(self, rule: FreezeRule, now_mono: float) -> None:
        if not rule.active:
            return
        try:
            inspected = self._slot.inspect(path=rule.path)
            current = inspected.get("value")
            target = rule.value
            if target is _UNSET:
                target = current
                if isinstance(current, (int, float)) and not isinstance(current, bool):
                    if rule.min_value is not None and target < rule.min_value:
                        target = rule.min_value
                    if rule.max_value is not None and target > rule.max_value:
                        target = rule.max_value
                    # Preserve int type when both current and bound are integral
                    if isinstance(current, int) and float(target).is_integer():
                        target = int(target)
            def _write_if_live() -> None:
                with self._lock:
                    if (self._closed or not rule.active
                            or self._freezes.get(rule.rule_id, rule) is not rule):
                        return
                    native = getattr(self._slot, "slot_type", None) == "native"
                    self._mutate(rule, "freeze", path=rule.path, value=target, record_undo=native,
                                 **({"source": "freeze"} if native else {}))
                    rule.applied_count += 1
                    rule.last_applied_at = time.time()
            if target != current:
                self._slot._run_in_dispatch(_write_if_live)
            rule.last_error = None
        except Exception as exc:
            rule.last_error = str(exc)
        finally:
            rule._next_run_mono = now_mono + (rule.interval_ms / 1000.0)

    def _apply_watch_rule(self, rule: WatchTriggerRule, now_mono: float) -> None:
        if not rule.active:
            return
        if rule.max_triggers is not None and rule.trigger_count >= rule.max_triggers:
            rule.active = False
            return
        if (
            rule.cooldown_sec > 0.0
            and rule._last_triggered_mono is not None
            and (now_mono - rule._last_triggered_mono) < rule.cooldown_sec
        ):
            rule._next_run_mono = now_mono + (rule.interval_ms / 1000.0)
            return

        try:
            inspected = self._slot.inspect(path=rule.watch_path)
            current = inspected.get("value")
            if _compare(rule.op, current, rule.threshold):
                if rule.action_value is not _UNSET:
                    cur_action_val = self._slot.inspect(path=rule.action_path).get("value")
                    if (
                        cur_action_val == rule.action_value
                        and isinstance(cur_action_val, bool) == isinstance(rule.action_value, bool)
                    ):
                        rule.last_error = None
                        return
                def _write_if_live() -> None:
                    # Check on the slot's dispatch thread, after any GUI queue wait.
                    with self._lock:
                        if (self._closed or not rule.active
                                or self._watches.get(rule.rule_id, rule) is not rule):
                            return
                        if rule.action_value is not _UNSET:
                            self._mutate(rule, "watch", path=rule.action_path,
                                         value=rule.action_value, record_undo=False)
                        else:
                            self._mutate(rule, "watch", path=rule.action_path,
                                         command=rule.action_command, args=rule.action_args,
                                         record_undo=False)
                        rule.trigger_count += 1
                        rule.last_triggered_at = time.time()
                        rule._last_triggered_mono = now_mono
                        if rule.max_triggers is not None and rule.trigger_count >= rule.max_triggers:
                            rule.active = False
                self._slot._run_in_dispatch(_write_if_live)
            rule.last_error = None
        except Exception as exc:
            rule.last_error = str(exc)
        finally:
            rule._next_run_mono = now_mono + (rule.interval_ms / 1000.0)

    def tick_once(self) -> None:
        now_mono = time.monotonic()
        with self._lock:
            freezes = list(self._freezes.values())
            watches = list(self._watches.values())
        for rule in freezes:
            if rule.active and now_mono >= rule._next_run_mono:
                self._apply_freeze_rule(rule, now_mono)
        for rule in watches:
            if rule.active and now_mono >= rule._next_run_mono:
                self._apply_watch_rule(rule, now_mono)

    def _compute_sleep_sec(self) -> float:
        with self._lock:
            intervals = [
                r.interval_ms for r in self._freezes.values() if r.active
            ] + [
                r.interval_ms for r in self._watches.values() if r.active
            ]
        if not intervals:
            return 0.2
        return max(0.005, min(intervals) / 1000.0)

    def _run_loop(self) -> None:
        while not self._stop_event.is_set():
            self.tick_once()
            sleep_sec = self._compute_sleep_sec()
            if self._wake_event.wait(timeout=sleep_sec):
                self._wake_event.clear()

    def close(self) -> None:
        """Stop the background freezer thread (idempotent)."""
        with self._lock:
            self._closed = True
            for rule in self._freezes.values():
                rule.active = False
            self._stop_event.set()
            self._wake_event.set()
            thread = self._thread
            self._thread = None
        if thread is not None and thread.is_alive() and thread is not threading.current_thread():
            thread.join(timeout=2.0)


__all__ = [
    "FreezeRule",
    "StateFreezerEngine",
    "WATCH_OPERATORS",
    "WatchTriggerRule",
]
