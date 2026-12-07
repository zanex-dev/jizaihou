"""GC heap live-object radar and Cheat-Engine-style differential value scanner."""

from __future__ import annotations

import dataclasses
import gc
import math
import types
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

_UNSET = object()

VALID_SCAN_MODES = frozenset({"exact", "changed", "unchanged", "increased", "decreased"})

_EXCLUDED_TYPES = (
    types.FrameType,
    types.ModuleType,
    types.FunctionType,
    types.CodeType,
    types.BuiltinFunctionType,
    types.MethodType,
    types.GeneratorType,
    types.CoroutineType,
)


def _is_number(val: Any) -> bool:
    return isinstance(val, (int, float)) and not isinstance(val, bool)


def _value_type_name(val: Any) -> str:
    if isinstance(val, bool):
        return "bool"
    if isinstance(val, int):
        return "int"
    if isinstance(val, float):
        return "float"
    if isinstance(val, str):
        return "str"
    if val is None:
        return "none"
    return type(val).__name__


def _to_preview(val: Any, _depth: int = 0) -> Any:
    if _depth > 2:
        return f"<{type(val).__name__}>"
    if val is None or isinstance(val, (bool, int, str)):
        return val
    if isinstance(val, float):
        return val if math.isfinite(val) else str(val)
    if isinstance(val, Mapping):
        out: dict[str, Any] = {}
        for idx, (k, v) in enumerate(val.items()):
            if idx >= 12:
                out["..."] = f"+{len(val) - 12} more"
                break
            ks = str(k)
            if ks.startswith("_"):
                continue
            out[ks] = _to_preview(v, _depth + 1)
        return out
    if isinstance(val, (list, tuple)):
        items = [_to_preview(v, _depth + 1) for v in val[:12]]
        if len(val) > 12:
            items.append(f"...+{len(val) - 12} more")
        return items
    if dataclasses.is_dataclass(val) and not isinstance(val, type):
        out = {}
        for f in dataclasses.fields(val):
            if f.name.startswith("_"):
                continue
            try:
                out[f.name] = _to_preview(getattr(val, f.name), _depth + 1)
            except Exception:
                out[f.name] = "<error>"
        return out
    d = getattr(val, "__dict__", None)
    if isinstance(d, dict):
        out = {}
        count = 0
        for k, v in d.items():
            if not isinstance(k, str) or k.startswith("_") or callable(v):
                continue
            if count >= 12:
                out["..."] = "truncated"
                break
            out[k] = _to_preview(v, _depth + 1)
            count += 1
        return out
    return repr(val)[:120]


def _values_equal(a: Any, b: Any, tolerance: float = 1e-6) -> bool:
    if _is_number(a) and _is_number(b):
        if math.isnan(a) or math.isnan(b):
            return False
        return math.isclose(float(a), float(b), rel_tol=0.0, abs_tol=tolerance)
    if isinstance(a, bool) != isinstance(b, bool):
        return False
    try:
        return bool(a == b)
    except Exception:
        return False


def _snapshot_value(value: Any, *, _depth: int = 0,
                    _seen: set[int] | None = None, _budget: list[int] | None = None) -> Any:
    """Detach containers, visiting at most 256 values and eight container levels."""
    budget = [256] if _budget is None else _budget
    budget[0] -= 1
    if not isinstance(value, (Mapping, list, tuple, set, frozenset, bytearray)):
        return value
    seen = set() if _seen is None else _seen
    marker = ('<snapshot-limit>', type(value).__name__, len(value))
    if id(value) in seen or _depth >= 8 or budget[0] <= 0:
        return marker
    if isinstance(value, bytearray):
        result = value[:budget[0]]
        budget[0] -= len(result)
        return result if len(result) == len(value) else (marker, result)
    seen.add(id(value))
    try:
        items = []
        for item in (value.items() if isinstance(value, Mapping) else value):
            if budget[0] <= 0:
                break
            child = item[1] if isinstance(value, Mapping) else item
            snap = _snapshot_value(child, _depth=_depth + 1, _seen=seen, _budget=budget)
            items.append((item[0], snap) if isinstance(value, Mapping) else snap)
        if isinstance(value, Mapping):
            result = dict(items)
        elif isinstance(value, list):
            result = items
        elif isinstance(value, tuple):
            result = tuple(items)
        elif isinstance(value, set):
            result = set(items)
        else:
            result = frozenset(items)
        return result if len(items) == len(value) else (marker, result)
    finally:
        seen.remove(id(value))


def _matches_type(val: Any, value_type: str | type | None) -> bool:
    if value_type is None or value_type == "":
        return True
    if isinstance(value_type, type):
        if value_type is int and isinstance(val, bool):
            return False
        return isinstance(val, value_type)
    vt = str(value_type).strip().lower()
    if vt == "int":
        return isinstance(val, int) and not isinstance(val, bool)
    if vt == "float":
        return isinstance(val, float)
    if vt in ("num", "number", "numeric"):
        return _is_number(val)
    if vt == "bool":
        return isinstance(val, bool)
    if vt in ("str", "string"):
        return isinstance(val, str)
    if vt in ("list", "seq", "sequence"):
        return isinstance(val, (list, tuple))
    if vt in ("dict", "map", "mapping"):
        return isinstance(val, Mapping)
    return type(val).__name__.lower() == vt


@dataclass(slots=True)
class HeapInstanceMatch:
    """Metadata describing a live Python instance found on the GC heap."""

    obj_id: int
    class_name: str
    module: str
    qualname: str
    mount_alias: str | None = None
    mount_path: str | None = None
    preview: Any = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "obj_id": self.obj_id,
            "class_name": self.class_name,
            "module": self.module,
            "qualname": self.qualname,
            "mount_alias": self.mount_alias,
            "mount_path": self.mount_path,
            "preview": self.preview,
        }


@dataclass(slots=True)
class ScanCandidate:
    """A single value address tracked across scan_first / scan_next iterations."""

    path: str
    value: Any
    value_type: str
    source: str = "root"
    last_value: Any = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "value": _to_preview(self.value),
            "value_type": self.value_type,
            "source": self.source,
            "last_value": _to_preview(self.last_value),
        }


class HeapScannerEngine:
    """Live GC heap radar and Cheat-Engine-style differential value scanner."""

    def __init__(self) -> None:
        self._candidates: list[ScanCandidate] = []

    @property
    def candidate_count(self) -> int:
        return len(self._candidates)

    def find_instances(
        self,
        class_name: str,
        *,
        module_filter: str = "",
        max_results: int = 20,
        exclude_ids: set[int] | None = None,
    ) -> list[tuple[Any, HeapInstanceMatch]]:
        """Find live instances on the GC heap matching class_name (or 'mod.Class')."""
        target = class_name.strip() if isinstance(class_name, str) else ""
        if not target:
            raise ValueError("class_name must be a non-empty string")
        if max_results < 1:
            return []

        mod_filter = module_filter.strip() if isinstance(module_filter, str) else ""
        target_mod = ""
        target_cls = target
        if "." in target:
            target_mod, target_cls = target.rsplit(".", 1)

        excluded: set[int] = {id(self), id(self._candidates)}
        if exclude_ids:
            excluded.update(exclude_ids)

        matches: list[tuple[Any, HeapInstanceMatch]] = []
        seen: set[int] = set()

        for obj in gc.get_objects():
            oid = id(obj)
            if oid in excluded or oid in seen:
                continue
            if isinstance(obj, type) or isinstance(obj, _EXCLUDED_TYPES):
                continue
            try:
                cls = type(obj)
            except Exception:
                continue
            cls_name = getattr(cls, "__name__", "")
            cls_qual = getattr(cls, "__qualname__", cls_name)
            cls_mod = getattr(cls, "__module__", "")

            if cls_name != target_cls and cls_qual != target_cls and cls_qual != target:
                continue
            if target_mod and target_mod not in cls_mod and not cls_qual.endswith(target):
                continue
            if mod_filter and mod_filter not in cls_mod:
                continue

            seen.add(oid)
            meta = HeapInstanceMatch(
                obj_id=oid,
                class_name=cls_name,
                module=cls_mod,
                qualname=cls_qual,
                preview=_to_preview(obj),
            )
            matches.append((obj, meta))
            if len(matches) >= max_results:
                break

        return matches

    def _matches_criteria(
        self,
        val: Any,
        *,
        value: Any = _UNSET,
        min_value: int | float | None = None,
        max_value: int | float | None = None,
        value_type: str | type | None = None,
        predicate: Callable[[Any], bool] | None = None,
        tolerance: float = 1e-6,
    ) -> bool:
        if not _matches_type(val, value_type):
            return False
        if value is not _UNSET and not _values_equal(val, value, tolerance=tolerance):
            return False
        if min_value is not None:
            if not _is_number(val) or float(val) < float(min_value):
                return False
        if max_value is not None:
            if not _is_number(val) or float(val) > float(max_value):
                return False
        if predicate is not None:
            try:
                if not predicate(val):
                    return False
            except Exception:
                return False
        return True

    def _walk_graph(
        self,
        obj: Any,
        prefix: str,
        source: str,
        *,
        depth: int,
        max_depth: int,
        max_results: int,
        visited: set[int],
        out: list[ScanCandidate],
        value: Any,
        min_value: int | float | None,
        max_value: int | float | None,
        value_type: str | type | None,
        predicate: Callable[[Any], bool] | None,
        tolerance: float,
    ) -> None:
        if len(out) >= max_results or depth > max_depth:
            return
        if isinstance(obj, type) or isinstance(obj, _EXCLUDED_TYPES):
            return

        # Test leaf/current value if we have a concrete path
        if prefix and self._matches_criteria(
            obj,
            value=value,
            min_value=min_value,
            max_value=max_value,
            value_type=value_type,
            predicate=predicate,
            tolerance=tolerance,
        ):
            snapshot = _snapshot_value(obj)
            out.append(
                ScanCandidate(
                    path=prefix,
                    value=snapshot,
                    value_type=_value_type_name(obj),
                    source=source,
                    last_value=snapshot,
                )
            )
            if len(out) >= max_results:
                return

        # Do not descend into scalars
        if obj is None or isinstance(obj, (bool, int, float, str, bytes, bytearray)):
            return

        oid = id(obj)
        if oid in visited:
            return
        visited.add(oid)

        if isinstance(obj, Mapping):
            for k, v in obj.items():
                if len(out) >= max_results:
                    break
                if not isinstance(k, str) or not k or k.startswith("_"):
                    continue
                if k.isidentifier():
                    child_path = f"{prefix}.{k}" if prefix else k
                else:
                    escaped = k.replace("'", "\\'")
                    child_path = f"{prefix}['{escaped}']" if prefix else f"['{escaped}']"
                self._walk_graph(
                    v,
                    child_path,
                    source,
                    depth=depth + 1,
                    max_depth=max_depth,
                    max_results=max_results,
                    visited=visited,
                    out=out,
                    value=value,
                    min_value=min_value,
                    max_value=max_value,
                    value_type=value_type,
                    predicate=predicate,
                    tolerance=tolerance,
                )
            return

        if isinstance(obj, (list, tuple)):
            for idx, item in enumerate(obj):
                if len(out) >= max_results:
                    break
                child_path = f"{prefix}[{idx}]" if prefix else f"[{idx}]"
                self._walk_graph(
                    item,
                    child_path,
                    source,
                    depth=depth + 1,
                    max_depth=max_depth,
                    max_results=max_results,
                    visited=visited,
                    out=out,
                    value=value,
                    min_value=min_value,
                    max_value=max_value,
                    value_type=value_type,
                    predicate=predicate,
                    tolerance=tolerance,
                )
            return

        # Dataclasses or custom objects: inspect public attributes from __dict__ / __slots__
        attr_names: list[str] = []
        d = getattr(obj, "__dict__", None)
        if isinstance(d, dict):
            attr_names.extend(k for k in d.keys() if isinstance(k, str) and not k.startswith("_"))
        slots = getattr(type(obj), "__slots__", ())
        if isinstance(slots, str):
            slots = (slots,)
        for s in slots:
            if isinstance(s, str) and not s.startswith("_") and s not in attr_names:
                attr_names.append(s)

        for name in attr_names:
            if len(out) >= max_results:
                break
            try:
                val = getattr(obj, name)
            except Exception:
                continue
            if callable(val):
                continue
            child_path = f"{prefix}.{name}" if prefix else name
            self._walk_graph(
                val,
                child_path,
                source,
                depth=depth + 1,
                max_depth=max_depth,
                max_results=max_results,
                visited=visited,
                out=out,
                value=value,
                min_value=min_value,
                max_value=max_value,
                value_type=value_type,
                predicate=predicate,
                tolerance=tolerance,
            )

    def scan_first(
        self,
        root: Any,
        *,
        heap_mounts: Mapping[str, Any] | None = None,
        value: Any = _UNSET,
        min_value: int | float | None = None,
        max_value: int | float | None = None,
        value_type: str | type | None = None,
        predicate: Callable[[Any], bool] | None = None,
        max_depth: int = 8,
        max_results: int = 200,
        tolerance: float = 1e-6,
    ) -> list[dict[str, Any]]:
        """Initial scan across root and mounted heap objects."""
        out: list[ScanCandidate] = []
        visited: set[int] = set()

        self._walk_graph(
            root,
            "",
            "root",
            depth=0,
            max_depth=max_depth,
            max_results=max_results,
            visited=visited,
            out=out,
            value=value,
            min_value=min_value,
            max_value=max_value,
            value_type=value_type,
            predicate=predicate,
            tolerance=tolerance,
        )

        if heap_mounts and len(out) < max_results:
            for alias, obj in heap_mounts.items():
                if not isinstance(alias, str) or not alias or alias.startswith("_"):
                    continue
                self._walk_graph(
                    obj,
                    f"heap.{alias}",
                    "heap",
                    depth=0,
                    max_depth=max_depth,
                    max_results=max_results,
                    visited=visited,
                    out=out,
                    value=value,
                    min_value=min_value,
                    max_value=max_value,
                    value_type=value_type,
                    predicate=predicate,
                    tolerance=tolerance,
                )

        self._candidates = out
        return [c.to_dict() for c in out]

    def scan_next(
        self,
        read_fn: Callable[[str], Any],
        *,
        mode: str = "exact",
        value: Any = _UNSET,
        tolerance: float = 1e-6,
    ) -> list[dict[str, Any]]:
        """Filter existing candidates using Cheat-Engine-style differential modes."""
        if mode not in VALID_SCAN_MODES:
            raise ValueError(
                f"Invalid scan mode '{mode}'; expected one of {sorted(VALID_SCAN_MODES)}"
            )
        if mode == "exact" and value is _UNSET:
            raise ValueError("scan_next(mode='exact') requires 'value'")

        next_candidates: list[ScanCandidate] = []
        for cand in self._candidates:
            try:
                current = read_fn(cand.path)
                cur = _snapshot_value(current)
            except Exception:
                continue

            prev = cand.value
            keep = False
            if mode == "exact":
                keep = _values_equal(cur, _snapshot_value(value), tolerance=tolerance)
            elif mode == "changed":
                keep = not _values_equal(cur, prev, tolerance=tolerance)
            elif mode == "unchanged":
                keep = _values_equal(cur, prev, tolerance=tolerance)
            elif mode == "increased":
                keep = _is_number(cur) and _is_number(prev) and float(cur) > float(prev) + tolerance
            elif mode == "decreased":
                keep = _is_number(cur) and _is_number(prev) and float(cur) < float(prev) - tolerance

            if keep:
                next_candidates.append(
                    ScanCandidate(
                        path=cand.path,
                        value=cur,
                        value_type=_value_type_name(current),
                        source=cand.source,
                        last_value=prev,
                    )
                )

        self._candidates = next_candidates
        return [c.to_dict() for c in next_candidates]

    def scan_reset(self) -> dict[str, Any]:
        """Clear all tracked scan candidates."""
        cleared = len(self._candidates)
        self._candidates = []
        return {"cleared": cleared, "remaining": 0}


__all__ = [
    "HeapInstanceMatch",
    "HeapScannerEngine",
    "ScanCandidate",
    "VALID_SCAN_MODES",
]
