"""PEP 669 sys.monitoring-based 'What Writes to This Address' tracer for Jizaihou."""

from __future__ import annotations

import dataclasses
import inspect
import os
import sys
import sysconfig
import threading
import time
from collections import deque
from collections.abc import Callable, Mapping, Sequence
from typing import Any

from jizaihou.state.scanner import _snapshot_value

_SCALAR_TYPES = (int, float, bool, str, type(None))
_MAX_AUTO_WATCH_PATHS = 64
_MAX_INDEX_OBJECTS = 256
_MAX_INDEX_DEPTH = 4
_TOOL_NAME = "jizaihou_what_writes_tracer"

_STDLIB_PREFIXES: tuple[str, ...] = tuple(
    os.path.normcase(os.path.abspath(p))
    for p in {
        sysconfig.get_paths().get("stdlib", ""),
        sysconfig.get_paths().get("platstdlib", ""),
        os.path.dirname(os.__file__) if getattr(os, "__file__", None) else "",
    }
    if p
)

_JIZAIHOU_PKG_DIR = os.path.normcase(
    os.path.abspath(os.path.dirname(os.path.dirname(__file__)))
)


def _is_internal_or_stdlib_code(code: Any, module_name: str) -> bool:
    """Return True if the code object belongs to stdlib, frozen modules, or jizaihou itself."""
    filename = getattr(code, "co_filename", "") or ""
    if not filename or filename.startswith("<"):
        return True
    if module_name == "jizaihou" or module_name.startswith("jizaihou."):
        return True
    norm_file = os.path.normcase(os.path.abspath(filename))
    if norm_file.startswith(_JIZAIHOU_PKG_DIR + os.sep) or norm_file == _JIZAIHOU_PKG_DIR:
        return True
    for prefix in _STDLIB_PREFIXES:
        if norm_file.startswith(prefix + os.sep) or norm_file == prefix:
            # Allow site-packages inside stdlib tree
            if "site-packages" not in norm_file and "dist-packages" not in norm_file:
                return True
    return False


def _json_safe_value(value: Any, *, max_str: int = 120) -> Any:
    """Convert an arbitrary Python value to a compact JSON-safe representation."""
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, str):
        return value if len(value) <= max_str else value[: max_str - 3] + "..."
    if isinstance(value, (list, tuple)):
        return [_json_safe_value(v, max_str=max_str) for v in value[:8]]
    if isinstance(value, Mapping):
        out: dict[str, Any] = {}
        for idx, (k, v) in enumerate(value.items()):
            if idx >= 8:
                break
            out[str(k)] = _json_safe_value(v, max_str=max_str)
        return out
    return f"<{type(value).__name__}>"


def _infer_json_type(value: Any) -> str:
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, int):
        return "integer"
    if isinstance(value, float):
        return "number"
    if isinstance(value, str):
        return "string"
    if isinstance(value, (list, tuple)):
        return "array"
    if isinstance(value, Mapping):
        return "object"
    return "string"


def _build_object_index(
    root: Any,
    heap_mounts: Mapping[str, Any] | None = None,
) -> dict[int, str]:
    """Build an id(obj) -> address mapping for root and heap_mounts (bounded BFS)."""
    index: dict[int, str] = {}
    queue: deque[tuple[Any, str, int]] = deque()

    if root is not None and not isinstance(root, _SCALAR_TYPES):
        index[id(root)] = "root"
        queue.append((root, "root", 0))

    if heap_mounts:
        for alias, obj in heap_mounts.items():
            if obj is not None and not isinstance(obj, _SCALAR_TYPES):
                path = f"heap.{alias}"
                if id(obj) not in index:
                    index[id(obj)] = path
                    queue.append((obj, path, 0))

    while queue and len(index) < _MAX_INDEX_OBJECTS:
        obj, path, depth = queue.popleft()
        if depth >= _MAX_INDEX_DEPTH:
            continue

        if isinstance(obj, Mapping):
            for k, v in list(obj.items())[:32]:
                if not isinstance(k, str) or isinstance(v, _SCALAR_TYPES):
                    continue
                vid = id(v)
                if vid not in index:
                    child_path = f"{path}.{k}" if k.isidentifier() else f"{path}[{k!r}]"
                    index[vid] = child_path
                    queue.append((v, child_path, depth + 1))
                    if len(index) >= _MAX_INDEX_OBJECTS:
                        break
        elif isinstance(obj, (list, tuple)):
            for i, v in enumerate(obj[:16]):
                if isinstance(v, _SCALAR_TYPES):
                    continue
                vid = id(v)
                if vid not in index:
                    child_path = f"{path}[{i}]"
                    index[vid] = child_path
                    queue.append((v, child_path, depth + 1))
                    if len(index) >= _MAX_INDEX_OBJECTS:
                        break
        else:
            attrs: dict[str, Any] = {}
            obj_dict = getattr(obj, "__dict__", None)
            if isinstance(obj_dict, dict):
                attrs = obj_dict
            elif dataclasses.is_dataclass(obj) and not isinstance(obj, type):
                for f in dataclasses.fields(obj):
                    try:
                        attrs[f.name] = getattr(obj, f.name)
                    except Exception:
                        continue
            for k, v in list(attrs.items())[:32]:
                if k.startswith("__") or isinstance(v, _SCALAR_TYPES):
                    continue
                vid = id(v)
                if vid not in index:
                    child_path = f"{path}.{k}"
                    index[vid] = child_path
                    queue.append((v, child_path, depth + 1))
                    if len(index) >= _MAX_INDEX_OBJECTS:
                        break

    return index


def _discover_shallow_scalar_paths(
    root: Any,
    heap_mounts: Mapping[str, Any] | None = None,
    *,
    limit: int = _MAX_AUTO_WATCH_PATHS,
) -> list[str]:
    """Collect up to `limit` shallow scalar paths from root and heap_mounts."""
    paths: list[str] = []
    seen_objs: set[int] = set()
    queue: deque[tuple[Any, str, int]] = deque()

    if root is not None:
        queue.append((root, "root", 0))
    if heap_mounts:
        for alias, obj in heap_mounts.items():
            if obj is not None:
                queue.append((obj, f"heap.{alias}", 0))

    while queue and len(paths) < limit:
        obj, path, depth = queue.popleft()
        if isinstance(obj, _SCALAR_TYPES):
            paths.append(path)
            continue
        oid = id(obj)
        if oid in seen_objs or depth >= 2:
            continue
        seen_objs.add(oid)

        if isinstance(obj, Mapping):
            for k, v in list(obj.items())[:32]:
                if not isinstance(k, str):
                    continue
                child_path = f"{path}.{k}" if k.isidentifier() else f"{path}[{k!r}]"
                if isinstance(v, _SCALAR_TYPES):
                    paths.append(child_path)
                    if len(paths) >= limit:
                        break
                elif depth + 1 < 2:
                    queue.append((v, child_path, depth + 1))
        elif isinstance(obj, (list, tuple)):
            for i, v in enumerate(obj[:16]):
                child_path = f"{path}[{i}]"
                if isinstance(v, _SCALAR_TYPES):
                    paths.append(child_path)
                    if len(paths) >= limit:
                        break
                elif depth + 1 < 2:
                    queue.append((v, child_path, depth + 1))
        else:
            attrs: dict[str, Any] = {}
            obj_dict = getattr(obj, "__dict__", None)
            if isinstance(obj_dict, dict):
                attrs = obj_dict
            elif dataclasses.is_dataclass(obj) and not isinstance(obj, type):
                for f in dataclasses.fields(obj):
                    try:
                        attrs[f.name] = getattr(obj, f.name)
                    except Exception:
                        continue
            for k, v in list(attrs.items())[:32]:
                if k.startswith("__"):
                    continue
                child_path = f"{path}.{k}"
                if isinstance(v, _SCALAR_TYPES):
                    paths.append(child_path)
                    if len(paths) >= limit:
                        break
                elif depth + 1 < 2:
                    queue.append((v, child_path, depth + 1))

    return paths


def _default_read_path(
    root: Any,
    heap_mounts: Mapping[str, Any] | None,
    path: str,
) -> Any:
    """Lightweight fallback path reader when no external read_fn is provided."""
    if path == "root":
        return root
    if path.startswith("root."):
        cur = root
        rest = path[5:]
    elif path.startswith("heap."):
        parts = path.split(".", 2)
        if len(parts) < 2 or not heap_mounts or parts[1] not in heap_mounts:
            raise KeyError(path)
        cur = heap_mounts[parts[1]]
        rest = parts[2] if len(parts) == 3 else ""
    else:
        cur = root
        rest = path

    if not rest:
        return cur

    for seg in rest.split("."):
        if "[" in seg and seg.endswith("]"):
            head, idx_part = seg.split("[", 1)
            if head:
                cur = cur[head] if isinstance(cur, Mapping) else getattr(cur, head)
            idx_str = idx_part[:-1].strip()
            if (idx_str.startswith("'") and idx_str.endswith("'")) or (
                idx_str.startswith('"') and idx_str.endswith('"')
            ):
                cur = cur[idx_str[1:-1]]
            else:
                cur = cur[int(idx_str)]
        else:
            cur = cur[seg] if isinstance(cur, Mapping) else getattr(cur, seg)
    return cur


@dataclasses.dataclass(frozen=True, slots=True)
class TracedCallEvent:
    """Single traced function/method call captured during a WhatWritesTracer window."""

    call_path: str
    func_name: str
    qualname: str
    module: str
    source_file: str
    lineno: int
    args: dict[str, Any]
    mutated_paths: tuple[str, ...]
    mutations: dict[str, dict[str, Any]]
    return_value: Any = None
    timestamp: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "call_path": self.call_path,
            "func_name": self.func_name,
            "qualname": self.qualname,
            "module": self.module,
            "source_file": self.source_file,
            "lineno": self.lineno,
            "args": dict(self.args),
            "mutated_paths": list(self.mutated_paths),
            "mutations": dict(self.mutations),
            "return_value": self.return_value,
            "timestamp": self.timestamp,
        }


@dataclasses.dataclass(frozen=True, slots=True)
class DistilledCommandCandidate:
    """Command recipe distilled from traced state-mutating calls (BaseCommandEntry compatible)."""

    name: str
    call_path: str
    category: str
    params_schema: dict[str, Any]
    source_file: str
    lineno: int
    summary: str = ""
    language: str = "python"
    runtime_hint: str = "traced_by_what_writes"
    effect: str = "memory_only"

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "call_path": self.call_path,
            "category": self.category,
            "params_schema": dict(self.params_schema),
            "source_file": self.source_file,
            "lineno": self.lineno,
            "summary": self.summary,
            "language": self.language,
            "runtime_hint": self.runtime_hint,
            "effect": self.effect,
        }


class WhatWritesTracer:
    """PEP 669 sys.monitoring tracer that captures which calls mutate watched state paths."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._tls = threading.local()
        self._active = False
        self._stop_requested = False
        self._owner_thread: int | None = None
        self._backend = "none"
        self._tool_id: int | None = None
        self._prev_profile: Any = None
        self._timer: threading.Timer | None = None

        self._root: Any = None
        self._heap_mounts: dict[str, Any] = {}
        self._read_fn: Callable[[str], Any] | None = None
        self._watch_paths: list[str] = []
        self._object_index: dict[int, str] = {}
        self._module_filter: str = ""
        self._max_events: int = 200
        self._deadline: float = 0.0

        self._events: list[TracedCallEvent] = []
        self._frame_stack: dict[int, list[dict[str, Any]]] = {}

    @property
    def is_active(self) -> bool:
        with self._lock:
            if self._stop_requested:
                self._deactivate_locked()
            return self._active and not self._stop_requested

    def _read_snapshot(self) -> dict[str, Any]:
        snap: dict[str, Any] = {}
        for path in self._watch_paths:
            try:
                if self._read_fn is not None:
                    val = self._read_fn(path)
                else:
                    val = _default_read_path(self._root, self._heap_mounts, path)
                snap[path] = _snapshot_value(val)
            except Exception:
                continue
        return snap

    def _diff_snapshots(
        self,
        before: Mapping[str, Any],
        after: Mapping[str, Any],
    ) -> dict[str, dict[str, Any]]:
        mutations: dict[str, dict[str, Any]] = {}
        for path, after_val in after.items():
            if path not in before:
                continue
            before_val = before[path]
            try:
                changed = before_val != after_val
            except Exception:
                changed = before_val is not after_val
            if changed:
                mutations[path] = {
                    "before": _json_safe_value(before_val),
                    "after": _json_safe_value(after_val),
                }
        return mutations

    def _extract_frame_info(self, frame: Any) -> dict[str, Any] | None:
        code = frame.f_code
        module_name = str(frame.f_globals.get("__name__", "") or "")
        if _is_internal_or_stdlib_code(code, module_name):
            return None

        filename = getattr(code, "co_filename", "") or ""
        if self._module_filter:
            if (
                self._module_filter not in module_name
                and self._module_filter not in filename
            ):
                return None

        func_name = code.co_name
        qualname = getattr(code, "co_qualname", func_name) or func_name
        lineno = max(1, int(getattr(code, "co_firstlineno", 1) or 1))

        # Extract arguments safely from frame.f_locals
        arg_count = code.co_argcount + code.co_kwonlyargcount
        varnames = code.co_varnames[:arg_count]
        f_locals = frame.f_locals

        self_obj = f_locals.get("self")
        target_path = self._object_index.get(id(self_obj)) if self_obj is not None else None
        if target_path:
            call_path = f"{target_path}.{func_name}"
        elif module_name:
            call_path = f"{module_name}.{qualname}"
        else:
            call_path = qualname

        args_map: dict[str, Any] = {}
        arg_types: dict[str, str] = {}
        for name in varnames:
            if name in ("self", "cls"):
                continue
            if name in f_locals:
                raw_val = f_locals[name]
                args_map[name] = _json_safe_value(raw_val)
                arg_types[name] = _infer_json_type(raw_val)

        return {
            "call_path": call_path,
            "func_name": func_name,
            "qualname": qualname,
            "module": module_name,
            "source_file": filename,
            "lineno": lineno,
            "args": args_map,
            "arg_types": arg_types,
            "snapshot_before": self._read_snapshot(),
            "frame_id": id(frame),
        }

    def _handle_enter(self, frame: Any) -> None:
        if getattr(self._tls, "in_hook", False):
            return
        self._tls.in_hook = True
        try:
            with self._lock:
                if not self._active:
                    return
                if time.monotonic() >= self._deadline or len(self._events) >= self._max_events:
                    self._deactivate_locked()
                    return
                info = self._extract_frame_info(frame)
                if info is None:
                    return
                tid = threading.get_ident()
                self._frame_stack.setdefault(tid, []).append(info)
        finally:
            self._tls.in_hook = False

    def _handle_return(self, frame: Any, retval: Any) -> None:
        if getattr(self._tls, "in_hook", False):
            return
        self._tls.in_hook = True
        try:
            with self._lock:
                if not self._active:
                    return
                tid = threading.get_ident()
                stack = self._frame_stack.get(tid)
                if not stack:
                    return
                frame_id = id(frame)
                if stack[-1]["frame_id"] != frame_id:
                    # Unwind if mismatched
                    idx = -1
                    for i in range(len(stack) - 1, -1, -1):
                        if stack[i]["frame_id"] == frame_id:
                            idx = i
                            break
                    if idx < 0:
                        return
                    info = stack.pop(idx)
                else:
                    info = stack.pop()

                after_snap = self._read_snapshot()
                mutations = self._diff_snapshots(info["snapshot_before"], after_snap)

                event = TracedCallEvent(
                    call_path=info["call_path"],
                    func_name=info["func_name"],
                    qualname=info["qualname"],
                    module=info["module"],
                    source_file=info["source_file"],
                    lineno=info["lineno"],
                    args=info["args"],
                    mutated_paths=tuple(mutations.keys()),
                    mutations=mutations,
                    return_value=_json_safe_value(retval),
                    timestamp=time.time(),
                )
                self._events.append(event)

                if time.monotonic() >= self._deadline or len(self._events) >= self._max_events:
                    self._deactivate_locked()
        finally:
            self._tls.in_hook = False

    def _resolve_current_frame(self, code: Any) -> Any | None:
        try:
            frame = sys._getframe(1)
        except ValueError:
            return None
        if frame.f_code is code:
            return frame
        if frame.f_back is not None and frame.f_back.f_code is code:
            return frame.f_back
        return frame

    def _on_py_start(self, code: Any, instruction_offset: int) -> Any:
        if getattr(self._tls, "in_hook", False):
            return None
        if self._stop_if_requested():
            return None
        if _is_internal_or_stdlib_code(code, ""):
            return sys.monitoring.DISABLE
        frame = self._resolve_current_frame(code)
        if frame is not None:
            self._handle_enter(frame)
        return None

    def _on_py_return(self, code: Any, instruction_offset: int, retval: Any) -> Any:
        if getattr(self._tls, "in_hook", False):
            return None
        if self._stop_if_requested():
            return None
        if _is_internal_or_stdlib_code(code, ""):
            return sys.monitoring.DISABLE
        frame = self._resolve_current_frame(code)
        if frame is not None:
            self._handle_return(frame, retval)
        return None

    def _profile_hook(self, frame: Any, event: str, arg: Any) -> None:
        if self._stop_if_requested():
            return
        if event == "call":
            self._handle_enter(frame)
        elif event == "return":
            self._handle_return(frame, arg)

    def _acquire_monitoring_tool_id(self) -> int | None:
        monitoring = getattr(sys, "monitoring", None)
        if monitoring is None:
            return None
        for tid in range(6):
            try:
                monitoring.use_tool_id(tid, _TOOL_NAME)
                return tid
            except ValueError:
                continue
        return None

    def _stop_if_requested(self) -> bool:
        if not self._stop_requested:
            return False
        with self._lock:
            self._deactivate_locked()
        return True

    def _deactivate_locked(self) -> None:
        if not self._active:
            return
        self._stop_requested = True
        if self._backend == "sys.setprofile" and threading.get_ident() != self._owner_thread:
            return
        self._active = False
        if self._timer is not None:
            self._timer.cancel()
            self._timer = None

        if self._backend == "sys.monitoring" and self._tool_id is not None:
            monitoring = getattr(sys, "monitoring", None)
            if monitoring is not None:
                tid = self._tool_id
                try:
                    monitoring.set_events(tid, monitoring.events.NO_EVENTS)
                    monitoring.register_callback(tid, monitoring.events.PY_START, None)
                    monitoring.register_callback(tid, monitoring.events.PY_RETURN, None)
                finally:
                    try:
                        monitoring.free_tool_id(tid)
                    except ValueError:
                        pass
            self._tool_id = None
        elif self._backend == "sys.setprofile":
            if sys.getprofile() == self._profile_hook:
                sys.setprofile(self._prev_profile)
            self._prev_profile = None

        self._frame_stack.clear()

    def _on_timeout(self, deadline: float) -> None:
        with self._lock:
            if self._active and self._deadline == deadline:
                self._stop_requested = True

    def start(
        self,
        root: Any,
        *,
        heap_mounts: Mapping[str, Any] | None = None,
        read_fn: Callable[[str], Any] | None = None,
        watch_paths: Sequence[str] = (),
        module_filter: str = "",
        max_events: int = 200,
        duration_sec: float = 5.0,
    ) -> dict[str, Any]:
        """Start tracing business calls and state mutations."""
        if not isinstance(max_events, int) or max_events < 1:
            raise ValueError("max_events must be an integer >= 1")
        if not isinstance(duration_sec, (int, float)) or duration_sec <= 0:
            raise ValueError("duration_sec must be a positive number")

        with self._lock:
            if self._active:
                self._deactivate_locked()
                if self._active:
                    raise RuntimeError("Previous profiler must be stopped on its owning thread")

            self._stop_requested = False
            self._owner_thread = threading.get_ident()
            self._root = root
            self._heap_mounts = dict(heap_mounts) if heap_mounts else {}
            self._read_fn = read_fn
            self._module_filter = str(module_filter or "")
            self._max_events = max_events
            self._deadline = time.monotonic() + float(duration_sec)
            self._events = []
            self._frame_stack.clear()

            self._object_index = _build_object_index(root, self._heap_mounts)
            if watch_paths:
                self._watch_paths = [str(p) for p in watch_paths]
            else:
                self._watch_paths = _discover_shallow_scalar_paths(
                    root, self._heap_mounts, limit=_MAX_AUTO_WATCH_PATHS
                )

            tid = self._acquire_monitoring_tool_id()
            timer = threading.Timer(float(duration_sec), self._on_timeout, args=(self._deadline,))
            timer.daemon = True
            self._timer = timer

            if tid is not None:
                self._tool_id = tid
                self._backend = "sys.monitoring"
                self._active = True
            else:
                self._backend = "sys.setprofile"
                self._prev_profile = sys.getprofile()
                self._active = True

            result = {
                "active": True,
                "backend": self._backend,
                "tool_id": self._tool_id,
                "watch_paths": list(self._watch_paths),
                "module_filter": self._module_filter,
                "max_events": self._max_events,
                "duration_sec": float(duration_sec),
            }

        # Start timer BEFORE enabling sys.monitoring / setprofile and OUTSIDE self._lock
        # to avoid deadlocking between Timer.start() waiting for child thread bootstrap
        # and the child thread's PY_START callback waiting for self._lock.
        timer.start()

        with self._lock:
            if self._timer is not timer:
                result["active"] = False
                return result
            if self._stop_requested or not self._active:
                self._deactivate_locked()
            elif tid is not None:
                monitoring = sys.monitoring
                monitoring.register_callback(
                    tid, monitoring.events.PY_START, self._on_py_start
                )
                monitoring.register_callback(
                    tid, monitoring.events.PY_RETURN, self._on_py_return
                )
                monitoring.set_events(
                    tid, monitoring.events.PY_START | monitoring.events.PY_RETURN
                )
            else:
                sys.setprofile(self._profile_hook)
            result["active"] = self._active and not self._stop_requested

        return result

    def _build_report_locked(self) -> dict[str, Any]:
        events_dicts = [ev.to_dict() for ev in self._events]
        mutated_paths_seen: dict[str, None] = {}
        what_wrote: dict[str, list[dict[str, Any]]] = {}
        distilled_by_call_path: dict[str, dict[str, Any]] = {}

        for ev in self._events:
            if not ev.mutated_paths:
                continue
            for path in ev.mutated_paths:
                mutated_paths_seen[path] = None
                mut_detail = ev.mutations.get(path, {})
                what_wrote.setdefault(path, []).append(
                    {
                        "call_path": ev.call_path,
                        "func_name": ev.func_name,
                        "qualname": ev.qualname,
                        "source_file": ev.source_file,
                        "lineno": ev.lineno,
                        "before": mut_detail.get("before"),
                        "after": mut_detail.get("after"),
                        "args": dict(ev.args),
                    }
                )

            if ev.call_path not in distilled_by_call_path:
                props: dict[str, Any] = {}
                for k, v in ev.args.items():
                    props[k] = {"type": _infer_json_type(v)}
                params_schema: dict[str, Any] = {
                    "type": "object",
                    "properties": props,
                }
                candidate = DistilledCommandCandidate(
                    name=ev.func_name,
                    call_path=ev.call_path,
                    category="mutate",
                    params_schema=params_schema,
                    source_file=ev.source_file,
                    lineno=ev.lineno,
                    summary=f"Mutates {', '.join(ev.mutated_paths)}",
                    language="python",
                    runtime_hint="traced_by_what_writes",
                    effect="memory_only",
                )
                distilled_by_call_path[ev.call_path] = candidate.to_dict()

        return {
            "active": False,
            "backend": self._backend,
            "events": events_dicts,
            "mutated_paths": list(mutated_paths_seen.keys()),
            "what_wrote": what_wrote,
            "distilled_commands": list(distilled_by_call_path.values()),
        }

    def stop(self) -> dict[str, Any]:
        """Stop tracing, release monitoring resources, and return the distilled report."""
        with self._lock:
            self._deactivate_locked()
            return self._build_report_locked()

    def close(self) -> None:
        """Ensure all tracing hooks and timers are cleanly released."""
        with self._lock:
            self._deactivate_locked()


__all__ = [
    "DistilledCommandCandidate",
    "TracedCallEvent",
    "WhatWritesTracer",
]
