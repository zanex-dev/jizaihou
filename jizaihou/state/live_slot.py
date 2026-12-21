"""Live in-memory state slot engine with safe object-graph addressing, optimistic locking, and undo/redo."""

from __future__ import annotations

import copy
import dataclasses
import inspect
import math
import threading
from collections import deque
from collections.abc import Callable, Mapping, MutableMapping, MutableSequence, Sequence
from enum import Enum
from typing import Any

from jizaihou.state.scanner import HeapScannerEngine, _UNSET
from jizaihou.state.tracer import WhatWritesTracer

VALID_COMMAND_EFFECTS = frozenset(
    {"pure", "memory_only", "external_io", "state", "io", "external", "unsafe"}
)


class ObjectAddressError(ValueError):
    """Raised when an object-graph address is malformed, blocked, or unresolvable."""


class ReadOnlyAddressError(ObjectAddressError):
    """Raised when attempting to mutate an address marked as read-only."""


class RevisionConflictError(RuntimeError):
    """Raised when a mutation's expected_rev does not match the slot's current rev."""

    def __init__(self, expected_rev: int, actual_rev: int, slot_id: str = "") -> None:
        self.expected_rev = expected_rev
        self.actual_rev = actual_rev
        self.slot_id = slot_id
        prefix = f"Slot '{slot_id}': " if slot_id else ""
        super().__init__(
            f"{prefix}revision conflict (expected_rev={expected_rev}, actual_rev={actual_rev})"
        )


@dataclasses.dataclass(frozen=True)
class _AttrSegment:
    name: str


@dataclasses.dataclass(frozen=True)
class _IndexSegment:
    index: int


@dataclasses.dataclass(frozen=True)
class _KeySegment:
    key: str


_PathSegment = _AttrSegment | _IndexSegment | _KeySegment


def _to_json_safe(
    value: Any,
    *,
    _seen: set[int] | None = None,
    _depth: int = 0,
    _max_depth: int = 16,
    _meta: dict[str, Any] | None = None,
) -> Any:
    """Convert arbitrary runtime Python objects into JSON-serializable structures."""
    if value is None or isinstance(value, (bool, int, str)):
        return value
    if isinstance(value, float):
        if math.isfinite(value):
            return value
        return str(value)
    if isinstance(value, Enum):
        return _to_json_safe(value.value, _seen=_seen, _depth=_depth + 1, _max_depth=_max_depth, _meta=_meta)

    if _depth >= _max_depth:
        if _meta is not None:
            _meta["truncated"] = True
        return "<max-depth>"

    seen = set() if _seen is None else _seen
    obj_id = id(value)
    if obj_id in seen:
        if _meta is not None:
            _meta["truncated"] = True
        return "<circular>"

    if isinstance(value, Mapping):
        seen.add(obj_id)
        try:
            return {
                str(k): _to_json_safe(v, _seen=seen, _depth=_depth + 1, _max_depth=_max_depth, _meta=_meta)
                for k, v in value.items()
            }
        finally:
            seen.discard(obj_id)

    if isinstance(value, (list, tuple)):
        seen.add(obj_id)
        try:
            return [
                _to_json_safe(item, _seen=seen, _depth=_depth + 1, _max_depth=_max_depth, _meta=_meta)
                for item in value
            ]
        finally:
            seen.discard(obj_id)

    if isinstance(value, (set, frozenset)):
        seen.add(obj_id)
        try:
            items = [
                _to_json_safe(item, _seen=seen, _depth=_depth + 1, _max_depth=_max_depth, _meta=_meta)
                for item in value
            ]
            return sorted(items, key=repr)
        finally:
            seen.discard(obj_id)

    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        seen.add(obj_id)
        try:
            result: dict[str, Any] = {}
            for field in dataclasses.fields(value):
                if field.name.startswith("_"):
                    continue
                result[field.name] = _to_json_safe(
                    getattr(value, field.name),
                    _seen=seen,
                    _depth=_depth + 1,
                    _max_depth=_max_depth,
                    _meta=_meta,
                )
            return result
        finally:
            seen.discard(obj_id)

    to_dict_fn = getattr(value, "to_dict", None)
    if callable(to_dict_fn) and not isinstance(value, type):
        seen.add(obj_id)
        try:
            return _to_json_safe(
                to_dict_fn(), _seen=seen, _depth=_depth + 1, _max_depth=_max_depth, _meta=_meta
            )
        finally:
            seen.discard(obj_id)

    if hasattr(value, "__dict__") and not isinstance(value, type):
        seen.add(obj_id)
        try:
            return {
                k: _to_json_safe(v, _seen=seen, _depth=_depth + 1, _max_depth=_max_depth, _meta=_meta)
                for k, v in vars(value).items()
                if not k.startswith("_")
            }
        finally:
            seen.discard(obj_id)

    return repr(value)


class ObjectGraphResolver:
    """Safe dotted/subscript path resolver for in-memory Python object graphs.

    Hard security rule: any attribute segment starting with '_' is unconditionally
    rejected with ObjectAddressError to prevent dunder/prototype-chain escapes
    such as __class__, __globals__, or __builtins__.
    """

    def parse(self, path: str) -> tuple[_PathSegment, ...]:
        """Parse an address string into typed path segments."""
        if not isinstance(path, str):
            raise ObjectAddressError(f"Address path must be a string, got {type(path).__name__}")

        trimmed = path.strip()
        if trimmed in ("", "."):
            return ()

        segments: list[_PathSegment] = []
        idx = 0
        length = len(trimmed)

        while idx < length:
            ch = trimmed[idx]
            if ch == ".":
                if idx == 0:
                    idx += 1
                    continue
                raise ObjectAddressError(f"Empty path segment at position {idx} in '{path}'")

            if ch == "[":
                segment, idx = self._parse_subscript(trimmed, idx, path)
                segments.append(segment)
                if idx < length and trimmed[idx] == ".":
                    idx += 1
                    if idx == length:
                        raise ObjectAddressError(f"Trailing dot in address '{path}'")
                continue

            start = idx
            while idx < length and trimmed[idx] not in (".", "["):
                idx += 1
            name = trimmed[start:idx]
            self._validate_attr_name(name, path)
            segments.append(_AttrSegment(name=name))

            if idx < length and trimmed[idx] == ".":
                idx += 1
                if idx == length:
                    raise ObjectAddressError(f"Trailing dot in address '{path}'")

        return tuple(segments)

    def _validate_attr_name(self, name: str, full_path: str) -> None:
        if not name:
            raise ObjectAddressError(f"Empty attribute segment in '{full_path}'")
        if name.startswith("_"):
            raise ObjectAddressError(
                f"Access to private/dunder attribute '{name}' is forbidden in '{full_path}'"
            )
        if not name.isidentifier():
            raise ObjectAddressError(
                f"Invalid attribute identifier '{name}' in '{full_path}'"
            )

    def _parse_subscript(
        self, text: str, start: int, full_path: str
    ) -> tuple[_IndexSegment | _KeySegment, int]:
        length = len(text)
        idx = start + 1
        while idx < length and text[idx].isspace():
            idx += 1
        if idx >= length:
            raise ObjectAddressError(f"Unclosed '[' in '{full_path}'")

        quote = text[idx]
        if quote in ("'", '"'):
            idx += 1
            chars: list[str] = []
            closed = False
            while idx < length:
                c = text[idx]
                if c == "\\" and idx + 1 < length:
                    chars.append(text[idx + 1])
                    idx += 2
                    continue
                if c == quote:
                    closed = True
                    idx += 1
                    break
                chars.append(c)
                idx += 1
            if not closed:
                raise ObjectAddressError(f"Unclosed string key in '{full_path}'")
            while idx < length and text[idx].isspace():
                idx += 1
            if idx >= length or text[idx] != "]":
                raise ObjectAddressError(f"Expected ']' after string key in '{full_path}'")
            return _KeySegment(key="".join(chars)), idx + 1

        close_pos = text.find("]", idx)
        if close_pos == -1:
            raise ObjectAddressError(f"Unclosed '[' in '{full_path}'")
        raw_index = text[idx:close_pos].strip()
        if not raw_index:
            raise ObjectAddressError(f"Empty subscript '[]' in '{full_path}'")
        try:
            parsed_index = int(raw_index, 10)
        except ValueError as exc:
            raise ObjectAddressError(
                f"Subscript '{raw_index}' must be an integer or quoted string in '{full_path}'"
            ) from exc
        return _IndexSegment(index=parsed_index), close_pos + 1

    def _step_get(self, current: Any, segment: _PathSegment, full_path: str) -> Any:
        if isinstance(segment, _AttrSegment):
            if isinstance(current, Mapping):
                if segment.name in current:
                    return current[segment.name]
                raise ObjectAddressError(
                    f"Key '{segment.name}' not found while resolving '{full_path}'"
                )
            try:
                return getattr(current, segment.name)
            except AttributeError as exc:
                raise ObjectAddressError(
                    f"Attribute '{segment.name}' not found on {type(current).__name__} in '{full_path}'"
                ) from exc

        if isinstance(segment, _IndexSegment):
            if isinstance(current, Mapping):
                if segment.index in current:
                    return current[segment.index]
                raise ObjectAddressError(
                    f"Integer key {segment.index} not found in mapping for '{full_path}'"
                )
            if isinstance(current, Sequence) and not isinstance(current, (str, bytes, bytearray)):
                try:
                    return current[segment.index]
                except IndexError as exc:
                    raise ObjectAddressError(
                        f"Index {segment.index} out of range in '{full_path}'"
                    ) from exc
            raise ObjectAddressError(
                f"Cannot index {type(current).__name__} with [{segment.index}] in '{full_path}'"
            )

        if isinstance(current, Mapping):
            if segment.key in current:
                return current[segment.key]
            raise ObjectAddressError(
                f"Key '{segment.key}' not found in mapping for '{full_path}'"
            )
        raise ObjectAddressError(
            f"Cannot subscript {type(current).__name__} with ['{segment.key}'] in '{full_path}'"
        )

    def inspect(self, root: Any, path: str = ".") -> Any:
        """Read the runtime object located at path."""
        segments = self.parse(path)
        current = root
        for segment in segments:
            current = self._step_get(current, segment, path)
        return current

    def assign(self, root: Any, path: str, value: Any, *,
               on_write_error: Callable[[BaseException], None] | None = None) -> Any:
        """Assign value at path inside root and return the assigned value."""
        segments = self.parse(path)
        if not segments:
            raise ObjectAddressError("Cannot assign directly to root path '.' via resolver")

        parent = root
        for segment in segments[:-1]:
            parent = self._step_get(parent, segment, path)

        last = segments[-1]
        is_attr = False
        if isinstance(last, _AttrSegment):
            key = last.name
            is_attr = not isinstance(parent, MutableMapping)
            if is_attr and isinstance(parent, Mapping):
                raise ObjectAddressError(
                    f"Mapping at '{path}' is immutable and cannot be assigned"
                )
            if is_attr:
                descriptor = inspect.getattr_static(type(parent), key, None)
                if ((isinstance(descriptor, property) and descriptor.fset is None)
                        or (type(parent).__setattr__ is object.__setattr__
                            and not hasattr(parent, '__dict__')
                            and not hasattr(descriptor, '__set__'))):
                    raise ObjectAddressError(f"Attribute '{key}' is not writable in '{path}'")
        elif isinstance(last, _IndexSegment):
            key = last.index
            if not isinstance(parent, (MutableMapping, MutableSequence)):
                raise ObjectAddressError(
                    f"Target {type(parent).__name__} does not support index assignment in '{path}'"
                )
            if (not isinstance(parent, MutableMapping) and not -len(parent) <= key < len(parent)):
                raise ObjectAddressError(f"Index {key} out of range while assigning '{path}'")
        else:
            key = last.key
            if not isinstance(parent, MutableMapping):
                raise ObjectAddressError(
                    f"Target {type(parent).__name__} does not support key assignment in '{path}'"
                )

        try:
            if is_attr:
                setattr(parent, last.name, value)
            else:
                parent[key] = value
        except BaseException as exc:
            if on_write_error is not None:
                on_write_error(exc)
                raise
            if is_attr and isinstance(exc, (AttributeError, TypeError)):
                raise ObjectAddressError(
                    f"Cannot set attribute '{last.name}' on {type(parent).__name__}: {exc}"
                ) from exc
            if isinstance(parent, MutableSequence) and isinstance(exc, IndexError):
                raise ObjectAddressError(
                    f"Index {key} out of range while assigning '{path}'"
                ) from exc
            raise
        return value

    def invoke(
        self,
        root: Any,
        call_path: str,
        kwargs: Mapping[str, Any] | None = None,
    ) -> Any:
        """Resolve a callable at call_path and invoke it with keyword arguments."""
        if not isinstance(call_path, str) or not call_path.strip():
            raise ObjectAddressError("call_path must be a non-empty string")
        target = self.inspect(root, call_path)
        if not callable(target):
            raise ObjectAddressError(
                f"Target at '{call_path}' ({type(target).__name__}) is not callable"
            )
        call_kwargs = dict(kwargs) if kwargs is not None else {}
        return target(**call_kwargs)


def _is_deep_immutable(value: Any, *, _depth: int = 0) -> bool:
    if _depth >= 64:
        return False
    vt = type(value)
    if vt in (type(None), bool, int, float, str, bytes):
        return True
    if vt in (tuple, frozenset):
        return all(_is_deep_immutable(item, _depth=_depth + 1) for item in value)
    return False


_MAX_PROVABLE_DEPTH = 64


@dataclasses.dataclass(frozen=True, eq=False, slots=True)
class _ProvableContainerSnapshot:
    kind: type[Any]
    ref: Any
    payload: Any


def _provable_snapshot_value(
    value: Any,
    *,
    _active: set[int] | None = None,
    _seen: dict[int, _ProvableContainerSnapshot] | None = None,
    _depth: int = 0,
) -> tuple[bool, Any]:
    """Build an identity-aware snapshot strictly for provably comparable built-in values."""
    if _depth >= _MAX_PROVABLE_DEPTH:
        return False, None
    vt = type(value)
    if vt in (type(None), bool, int, float, str, bytes):
        return True, value
    if vt not in (bytearray, tuple, frozenset, list, deque, set, dict):
        return False, None

    active = set() if _active is None else _active
    seen = {} if _seen is None else _seen
    oid = id(value)
    if oid in active:
        return False, None
    cached = seen.get(oid)
    if cached is not None:
        return True, cached

    active.add(oid)
    try:
        if vt is bytearray:
            snap = _ProvableContainerSnapshot(bytearray, value, bytes(value))
            seen[oid] = snap
            return True, snap
        if vt is dict:
            items_snap: list[tuple[Any, Any]] = []
            for k, v in value.items():
                k_ok, k_snap = _provable_snapshot_value(
                    k, _active=active, _seen=seen, _depth=_depth + 1
                )
                if not k_ok:
                    return False, None
                v_ok, v_snap = _provable_snapshot_value(
                    v, _active=active, _seen=seen, _depth=_depth + 1
                )
                if not v_ok:
                    return False, None
                items_snap.append((k_snap, v_snap))
            snap = _ProvableContainerSnapshot(dict, value, items_snap)
            seen[oid] = snap
            return True, snap

        cloned_items: list[Any] = []
        for item in value:
            ok, item_snap = _provable_snapshot_value(
                item, _active=active, _seen=seen, _depth=_depth + 1
            )
            if not ok:
                return False, None
            cloned_items.append(item_snap)
        payload: Any = (value.maxlen, cloned_items) if vt is deque else cloned_items
        snap = _ProvableContainerSnapshot(vt, value, payload)
        seen[oid] = snap
        return True, snap
    finally:
        active.discard(oid)


def _provable_values_equal(
    after_val: Any,
    before_snap: Any,
    *,
    _active: set[int] | None = None,
    _verified: set[tuple[int, int]] | None = None,
    _depth: int = 0,
) -> bool:
    """Verify exact type-strict, identity-preserving structural equality against a snapshot."""
    if _depth >= _MAX_PROVABLE_DEPTH:
        return False
    if type(before_snap) is not _ProvableContainerSnapshot:
        at = type(after_val)
        if at is not type(before_snap):
            return False
        if at is type(None):
            return True
        if at in (bool, int, str, bytes):
            return bool(after_val == before_snap)
        if at is float:
            return bool(
                after_val == before_snap
                or (math.isnan(after_val) and math.isnan(before_snap))
            )
        return False

    if after_val is not before_snap.ref or type(after_val) is not before_snap.kind:
        return False
    kind = before_snap.kind
    if kind is bytearray:
        return bytes(after_val) == before_snap.payload

    oid = id(after_val)
    active = set() if _active is None else _active
    if oid in active:
        return False
    verified = set() if _verified is None else _verified
    pair_key = (oid, id(before_snap))
    if pair_key in verified:
        return True

    active.add(oid)
    try:
        ok = False
        if kind in (tuple, list):
            before_items = before_snap.payload
            ok = len(after_val) == len(before_items) and all(
                _provable_values_equal(
                    x, y, _active=active, _verified=verified, _depth=_depth + 1
                )
                for x, y in zip(after_val, before_items)
            )
        elif kind is deque:
            before_maxlen, before_items = before_snap.payload
            ok = (
                after_val.maxlen == before_maxlen
                and len(after_val) == len(before_items)
                and all(
                    _provable_values_equal(
                        x, y, _active=active, _verified=verified, _depth=_depth + 1
                    )
                    for x, y in zip(after_val, before_items)
                )
            )
        elif kind is dict:
            after_items = list(after_val.items())
            before_items = before_snap.payload
            ok = len(after_items) == len(before_items) and all(
                _provable_values_equal(
                    k1, k2, _active=active, _verified=verified, _depth=_depth + 1
                )
                and _provable_values_equal(
                    v1, v2, _active=active, _verified=verified, _depth=_depth + 1
                )
                for (k1, v1), (k2, v2) in zip(after_items, before_items)
            )
        else:
            before_items = before_snap.payload
            if len(after_val) == len(before_items):
                pool = list(before_items)
                ok = True
                for item in after_val:
                    match_idx = next(
                        (
                            idx
                            for idx, candidate in enumerate(pool)
                            if _provable_values_equal(
                                item,
                                candidate,
                                _active=active,
                                _verified=verified,
                                _depth=_depth + 1,
                            )
                        ),
                        None,
                    )
                    if match_idx is None:
                        ok = False
                        break
                    pool.pop(match_idx)
        if ok:
            verified.add(pair_key)
        return ok
    finally:
        active.discard(oid)


def _snapshot_attrs_dict(
    obj: Any,
    *,
    _seen: dict[int, _ProvableContainerSnapshot] | None = None,
) -> tuple[bool, _ProvableContainerSnapshot | None]:
    """Capture a provable, identity-preserving snapshot of a plain standard __dict__."""
    try:
        raw_dict = object.__getattribute__(obj, "__dict__")
    except AttributeError:
        return True, None
    if type(raw_dict) is not dict:
        return False, None
    try:
        if vars(obj) is not raw_dict:
            return False, None
    except BaseException:
        return False, None
    if any(type(attr_k) is not str for attr_k in raw_dict):
        return False, None
    return _provable_snapshot_value(raw_dict, _seen=_seen)


def _attrs_dict_unchanged(
    obj: Any,
    before_attrs: _ProvableContainerSnapshot | None,
) -> bool:
    """Verify an object's __dict__ keeps exact identity and items (or remains absent)."""
    try:
        raw_dict = object.__getattribute__(obj, "__dict__")
    except AttributeError:
        return before_attrs is None
    if before_attrs is None or type(raw_dict) is not dict:
        return False
    try:
        if vars(obj) is not raw_dict:
            return False
    except BaseException:
        return False
    return _provable_values_equal(raw_dict, before_attrs)


def _snapshot_parent_state(
    parent: Any,
    *,
    attr_name: str | None = None,
    _seen: dict[int, _ProvableContainerSnapshot] | None = None,
) -> tuple[bool, tuple[str, list[tuple[Any, Any]] | None, _ProvableContainerSnapshot | None] | None]:
    """Capture an independent provable snapshot of a delete target's parent state."""
    seen = {} if _seen is None else _seen
    try:
        if isinstance(parent, MutableMapping):
            if any("__slots__" in cls.__dict__ for cls in type(parent).__mro__ if cls not in (object, dict)):
                return False, None
            items_snap: list[tuple[Any, Any]] = []
            for k, v in parent.items():
                k_ok, k_snap = _provable_snapshot_value(k, _seen=seen)
                if not k_ok:
                    return False, None
                v_ok, v_snap = _provable_snapshot_value(v, _seen=seen)
                if not v_ok:
                    return False, None
                items_snap.append((k_snap, v_snap))
            attrs_ok, attrs_snap = _snapshot_attrs_dict(parent, _seen=seen)
            if not attrs_ok:
                return False, None
            return True, ("mapping", items_snap, attrs_snap)

        if attr_name is None:
            return False, None
        if any("__slots__" in cls.__dict__ for cls in type(parent).__mro__ if cls is not object):
            return False, None
        descriptor = inspect.getattr_static(type(parent), attr_name, None)
        if descriptor is not None and (
            hasattr(type(descriptor), "__delete__") or hasattr(type(descriptor), "__set__")
        ):
            return False, None
        attrs_ok, attrs_snap = _snapshot_attrs_dict(parent, _seen=seen)
        if not attrs_ok or attrs_snap is None:
            return False, None
        return True, ("attrs", None, attrs_snap)
    except BaseException:
        return False, None


def _parent_state_unchanged(
    parent: Any,
    snapshot: tuple[str, list[tuple[Any, Any]] | None, _ProvableContainerSnapshot | None],
) -> bool:
    """Verify parent mapping items and/or object __dict__ attributes match snapshot."""
    kind, before_items, before_attrs = snapshot
    try:
        if kind == "mapping":
            if before_items is None:
                return False
            after_items = list(parent.items())
            if len(after_items) != len(before_items):
                return False
            for (ak, av), (bk, bv) in zip(after_items, before_items):
                if not _provable_values_equal(ak, bk) or not _provable_values_equal(av, bv):
                    return False
            return _attrs_dict_unchanged(parent, before_attrs)
        if kind == "attrs":
            return _attrs_dict_unchanged(parent, before_attrs)
        return False
    except BaseException:
        return False


def _safe_clone(value: Any) -> Any:
    """Best-effort clone for leaf values; falls back to shallow copy or original reference."""
    if value is None or isinstance(value, (bool, int, float, str, bytes)):
        return value
    try:
        return copy.deepcopy(value)
    except Exception:
        try:
            return copy.copy(value)
        except Exception:
            return value


def _snapshot_state(obj: Any) -> tuple[str, Any]:
    """Capture an in-place restorable snapshot of a mutable container or object."""
    if isinstance(obj, MutableMapping):
        return ("mapping", {k: _safe_clone(v) for k, v in obj.items()})
    if isinstance(obj, MutableSequence):
        return ("sequence", [_safe_clone(item) for item in obj])
    if hasattr(obj, "__dict__"):
        return ("dict", {k: _safe_clone(v) for k, v in obj.__dict__.items()})
    return ("value", _safe_clone(obj))


def _restore_state(obj: Any, snapshot: tuple[str, Any]) -> None:
    """Restore a previously captured snapshot in-place without replacing object identity."""
    kind, data = snapshot
    if kind == "mapping" and isinstance(obj, MutableMapping):
        obj.clear()
        for k, v in data.items():
            obj[k] = _safe_clone(v)
    elif kind == "sequence" and isinstance(obj, MutableSequence):
        obj[:] = [_safe_clone(item) for item in data]
    elif kind == "dict" and hasattr(obj, "__dict__"):
        current_keys = list(obj.__dict__.keys())
        for k in current_keys:
            if k not in data:
                del obj.__dict__[k]
        for k, v in data.items():
            obj.__dict__[k] = _safe_clone(v)


@dataclasses.dataclass
class _UndoRecord:
    kind: str  # "root" | "assign" | "command"
    path: str = ""
    existed: bool = True
    before: Any = None
    after: Any = None
    target: Any = None


class LiveStateSlot:
    """In-memory trainer state slot with optimistic locking, dry-run, and undo/redo."""

    def __init__(
        self,
        slot_id: str,
        root: Any,
        *,
        app_name: str = "app",
        table: Mapping[str, Any] | None = None,
        max_history: int = 50,
        commit_hook: Callable[[Any], Any] | None = None,
        history_hooks: Mapping[str, Callable[[Any, str], bool]] | None = None,
        dispatch_hook: Callable[[Callable[[], Any]], Any] | None = None,
        audit_callback: Callable[[str, Mapping[str, Any]], Any] | None = None,
    ) -> None:
        if not isinstance(slot_id, str) or not slot_id.strip():
            raise ValueError("slot_id must be a non-empty string")
        if not isinstance(max_history, int) or max_history < 1:
            raise ValueError("max_history must be an integer >= 1")

        self._slot_id = slot_id
        self._app_name = app_name
        self._root = root
        self._rev = 1
        self._max_history = max_history
        self._commit_hook = commit_hook
        self._history_hooks = dict(history_hooks or {})
        for path, hook in self._history_hooks.items():
            if not isinstance(path, str) or path in ("", ".") or not callable(hook):
                raise ValueError("history_hooks must map field paths to callables")
        self._dispatch_hook = dispatch_hook
        self._lock = threading.RLock()
        self._resolver = ObjectGraphResolver()
        self._undo_stack: deque[_UndoRecord] = deque(maxlen=max_history)
        self._redo_stack: list[_UndoRecord] = []
        self._table: dict[str, Any] = self._normalize_table(table)
        self._freezer: Any = None
        self._audit_callback = audit_callback
        self._heap_mounts: dict[str, Any] = {}
        self._scanner = HeapScannerEngine()
        self._tracer = WhatWritesTracer()

    def _run_in_dispatch(self, fn: Callable[[], Any]) -> Any:
        def _locked() -> Any:
            with self._lock:
                return fn()

        if self._dispatch_hook is not None:
            return self._dispatch_hook(_locked)
        return _locked()

    @staticmethod
    def _normalize_table(table: Mapping[str, Any] | None) -> dict[str, Any]:
        if table is None:
            return {}
        to_dict_fn = getattr(table, "to_dict", None)
        if callable(to_dict_fn):
            raw = to_dict_fn()
            if isinstance(raw, Mapping):
                return _to_json_safe(dict(raw))
        if isinstance(table, Mapping):
            return _to_json_safe(dict(table))
        raise TypeError("table must be a Mapping, an object with to_dict(), or None")

    def _iter_table_entries(self) -> list[tuple[str, Mapping[str, Any]]]:
        """Yield (key, entry_mapping) pairs from either dict-style or JizaiTrainerTable-style tables."""
        entries: list[tuple[str, Mapping[str, Any]]] = []
        addresses = self._table.get("addresses")
        if isinstance(addresses, list):
            for item in addresses:
                if isinstance(item, Mapping):
                    key = str(
                        item.get("name")
                        or item.get("id")
                        or item.get("address")
                        or item.get("path")
                        or ""
                    ).strip()
                    entries.append((key, item))
        for k, v in self._table.items():
            if k == "addresses" and isinstance(v, list):
                continue
            if isinstance(v, Mapping):
                entries.append((str(k), v))
        return entries

    @staticmethod
    def _entry_path(entry: Mapping[str, Any]) -> str:
        # Other runtime hints may be language labels rather than object paths.
        hint = entry.get("runtime_hint") if entry.get("source_file") == "<runtime_scan>" else ""
        return str(hint or entry.get("address") or entry.get("path") or "").strip()

    def _resolve_alias(self, path: str) -> tuple[str, Mapping[str, Any] | None]:
        """Resolve @alias or registered table key to its underlying object-graph path."""
        if not isinstance(path, str):
            raise TypeError("path must be a string")
        cleaned = path.strip()
        if cleaned in ("", "."):
            return cleaned, None

        entries = self._iter_table_entries()

        if cleaned.startswith("@"):
            alias_body = cleaned[1:].strip()
            alias = alias_body
            suffix = ""
            for sep in (".", "["):
                idx = alias_body.find(sep)
                if idx != -1 and (not suffix or idx < len(alias)):
                    alias = alias_body[:idx]
                    suffix = alias_body[idx:]
            for key, entry in entries:
                if alias and alias in (key, str(entry.get("name") or ""), str(entry.get("id") or "")):
                    target = self._entry_path(entry)
                    if target:
                        return f"{target}{suffix}", entry
                    raise ObjectAddressError(f"Table alias '{cleaned}' has no target address/path")
            if alias and alias in self._heap_mounts:
                return f"heap.{alias}{suffix}", None
            raise ObjectAddressError(f"Unknown table alias: '{cleaned}'")

        # Match registered key/name/id first for alias dereference, or direct address/path match.
        direct_match: Mapping[str, Any] | None = None
        for key, entry in entries:
            entry_addr = self._entry_path(entry)
            if cleaned in (key, str(entry.get("name") or ""), str(entry.get("id") or "")):
                if entry_addr:
                    return entry_addr, entry
                direct_match = entry
            elif entry_addr and entry_addr == cleaned:
                direct_match = entry
        return cleaned, direct_match

    def _canonical_path_tokens(self, path: str) -> tuple[tuple[str, Any], ...] | None:
        cleaned = path.strip()
        if cleaned in ("", "."):
            return ()
        try:
            segments = self._resolver.parse(cleaned)
        except ObjectAddressError:
            return None
        is_heap = cleaned == "heap" or cleaned.startswith(("heap.", "heap["))
        current: Any = self._heap_mounts if is_heap else self._root
        start_walk = 1 if is_heap else 0
        tokens: list[tuple[str, Any]] = []
        for idx_pos, seg in enumerate(segments):
            if isinstance(seg, _AttrSegment):
                tokens.append(("key", seg.name))
            elif isinstance(seg, _KeySegment):
                tokens.append(("key", seg.key))
            elif isinstance(seg, _IndexSegment):
                norm_idx = seg.index
                if (
                    idx_pos >= start_walk
                    and norm_idx < 0
                    and current is not _UNSET
                    and isinstance(current, Sequence)
                    and not isinstance(current, (str, bytes, bytearray))
                ):
                    resolved_idx = len(current) + norm_idx
                    if 0 <= resolved_idx < len(current):
                        norm_idx = resolved_idx
                tokens.append(("idx", norm_idx))
            if idx_pos >= start_walk and current is not _UNSET:
                try:
                    current = self._resolver._step_get(current, seg, cleaned)
                except Exception:
                    current = _UNSET
        return tuple(tokens)

    def _paths_overlap(self, resolved_path: str, entry_addr: str) -> bool:
        """Return True if resolved_path equals, is a descendant of, or is an ancestor of entry_addr."""
        norm_target = resolved_path.strip()
        norm_entry = entry_addr.strip()
        if norm_target in ("", ".") or norm_entry in ("", "."):
            return True

        target_tokens = self._canonical_path_tokens(norm_target)
        entry_tokens = self._canonical_path_tokens(norm_entry)
        if target_tokens is not None and entry_tokens is not None:
            if not target_tokens or not entry_tokens:
                return True
            min_len = min(len(target_tokens), len(entry_tokens))
            return target_tokens[:min_len] == entry_tokens[:min_len]

        clean_target = norm_target.lstrip(".")
        clean_entry = norm_entry.lstrip(".")
        if not clean_target or not clean_entry:
            return True
        if clean_target == clean_entry:
            return True
        if (
            clean_target.startswith(clean_entry)
            and len(clean_target) > len(clean_entry)
            and clean_target[len(clean_entry)] in (".", "[")
        ):
            return True
        if (
            clean_entry.startswith(clean_target)
            and len(clean_entry) > len(clean_target)
            and clean_entry[len(clean_target)] in (".", "[")
        ):
            return True
        return False

    def _check_writable(
        self,
        raw_path: str,
        resolved_path: str,
        matched_entry: Mapping[str, Any] | None,
    ) -> None:
        """Enforce hard read-only lock if any matching, descendant, or ancestor table entry is read-only."""
        def _is_readonly(entry: Mapping[str, Any]) -> bool:
            return entry.get("writable") is False or entry.get("readonly") is True

        label = raw_path or resolved_path or "."
        if matched_entry is not None and _is_readonly(matched_entry):
            raise ReadOnlyAddressError(f"Address '{label}' is read-only")

        norm_resolved = resolved_path.strip() if isinstance(resolved_path, str) else ""
        is_root_write = norm_resolved in ("", ".")

        for key, entry in self._iter_table_entries():
            if not _is_readonly(entry):
                continue
            if is_root_write:
                raise ReadOnlyAddressError(f"Address '{label}' is read-only")
            entry_addr = self._entry_path(entry)
            if not entry_addr and not entry.get("name") and not entry.get("id"):
                entry_addr = key.strip()
            if not entry_addr:
                continue
            if self._paths_overlap(norm_resolved, entry_addr):
                raise ReadOnlyAddressError(f"Address '{label}' is read-only")

    def _delete_path(
        self,
        target_root: Any,
        path: str,
        *,
        on_write_error: Callable[[BaseException], None] | None = None,
    ) -> None:
        """Delete a newly created key/attribute during undo when it did not previously exist."""
        segments = self._resolver.parse(path)
        if not segments:
            raise ObjectAddressError("Cannot delete the root path")
        parent = target_root
        parent_chain: list[Any] = [parent]
        for segment in segments[:-1]:
            parent = self._resolver._step_get(parent, segment, path)
            parent_chain.append(parent)
        last = segments[-1]
        delete_action: Callable[[], Any] | None = None
        if isinstance(last, _KeySegment) and isinstance(parent, MutableMapping):
            delete_action = lambda: parent.pop(last.key, None)
        elif isinstance(last, _IndexSegment) and isinstance(parent, MutableMapping) and last.index in parent:
            def _delete_index() -> None:
                del parent[last.index]

            delete_action = _delete_index
        elif isinstance(last, _AttrSegment):
            if isinstance(parent, MutableMapping):
                delete_action = lambda: parent.pop(last.name, None)
            elif hasattr(parent, last.name):
                delete_action = lambda: delattr(parent, last.name)
        before_existed = False
        before_snap: Any = None
        snapshot_ok = False
        parent_snap: tuple[str, list[tuple[Any, Any]] | None, _ProvableContainerSnapshot | None] | None = None
        parent_snapshot_ok = False
        if delete_action is not None:
            if on_write_error is not None:
                seen_containers: dict[int, _ProvableContainerSnapshot] = {}
                attr_name = last.name if isinstance(last, _AttrSegment) else None
                parent_snapshot_ok, parent_snap = _snapshot_parent_state(
                    parent, attr_name=attr_name, _seen=seen_containers
                )
                try:
                    before_val = self._resolver.inspect(target_root, path)
                    before_existed = True
                    snapshot_ok, before_snap = _provable_snapshot_value(
                        before_val, _seen=seen_containers
                    )
                except BaseException:
                    snapshot_ok = False

            def _parent_chain_intact() -> bool:
                if len(segments) <= 1:
                    return True
                current_node = target_root
                try:
                    for segment, expected_node in zip(segments[:-1], parent_chain[1:]):
                        current_node = self._resolver._step_get(current_node, segment, path)
                        if current_node is not expected_node:
                            return False
                    return True
                except BaseException:
                    return False

            def _handle_delete_failure(
                exc: BaseException,
                *,
                recheck_target: bool = True,
                observed_after: Any = _UNSET,
            ) -> None:
                if on_write_error is None:
                    return
                unchanged = False
                if (
                    before_existed
                    and snapshot_ok
                    and parent_snapshot_ok
                    and parent_snap is not None
                    and _parent_chain_intact()
                    and _parent_state_unchanged(parent, parent_snap)
                ):
                    if observed_after is not _UNSET:
                        unchanged = _provable_values_equal(observed_after, before_snap)
                    elif recheck_target:
                        try:
                            current_val = self._resolver.inspect(target_root, path)
                            unchanged = _provable_values_equal(current_val, before_snap)
                        except BaseException:
                            unchanged = False
                if not unchanged:
                    on_write_error(exc)

            try:
                delete_action()
            except BaseException as exc:
                _handle_delete_failure(exc)
                raise
        try:
            after_val = self._resolver.inspect(target_root, path)
        except ObjectAddressError:
            return
        except BaseException as exc:
            if delete_action is not None:
                _handle_delete_failure(exc, recheck_target=False)
            raise
        fail_exc = ObjectAddressError(f"Undo failed to delete '{path}'")
        if delete_action is not None:
            _handle_delete_failure(fail_exc, observed_after=after_val)
        raise fail_exc

    @property
    def slot_id(self) -> str:
        return self._slot_id

    @property
    def app_name(self) -> str:
        return self._app_name

    @property
    def rev(self) -> int:
        with self._lock:
            return self._rev

    @property
    def root(self) -> Any:
        with self._lock:
            return self._root

    @property
    def max_history(self) -> int:
        return self._max_history

    @property
    def can_undo(self) -> bool:
        with self._lock:
            return bool(self._undo_stack)

    @property
    def can_redo(self) -> bool:
        with self._lock:
            return bool(self._redo_stack)

    @property
    def history_depth(self) -> int:
        with self._lock:
            return len(self._undo_stack)

    @property
    def table(self) -> dict[str, Any]:
        with self._lock:
            return copy.deepcopy(self._table)

    def _resolve_target_root(self, resolved_path: str) -> tuple[Any, str]:
        """Route 'heap.<alias>...' paths to self._heap_mounts, otherwise self._root."""
        if resolved_path == "heap":
            return self._heap_mounts, "."
        if resolved_path.startswith("heap."):
            sub = resolved_path[5:]
            return self._heap_mounts, sub
        if resolved_path.startswith("heap["):
            sub = resolved_path[4:]
            return self._heap_mounts, sub
        return self._root, resolved_path

    def _resolve_parent_object(self, target_root: Any, sub_path: str) -> Any:
        if sub_path in ("", "."):
            return target_root
        segments = self._resolver.parse(sub_path)
        if len(segments) <= 1:
            return target_root
        parent = target_root
        for seg in segments[:-1]:
            parent = self._resolver._step_get(parent, seg, sub_path)
        return parent

    def _trigger_on_mutated(
        self,
        target_root: Any,
        sub_path: str,
        resolved_path: str,
        matched_entry: Mapping[str, Any] | None,
    ) -> list[dict[str, Any]]:
        """Invoke on_mutated refresh hooks registered on matching table entries."""
        hooks: list[str] = []
        entries_to_check: list[Mapping[str, Any]] = []
        if matched_entry is not None:
            entries_to_check.append(matched_entry)
        for _key, entry in self._iter_table_entries():
            entry_addr = str(entry.get("address") or entry.get("path") or "").strip()
            if entry_addr and entry_addr == resolved_path and entry is not matched_entry:
                entries_to_check.append(entry)

        for entry in entries_to_check:
            raw_hook = entry.get("on_mutated")
            if isinstance(raw_hook, str) and raw_hook.strip():
                h = raw_hook.strip()
                if h not in hooks:
                    hooks.append(h)
            elif isinstance(raw_hook, Sequence) and not isinstance(raw_hook, (str, bytes)):
                for item in raw_hook:
                    if isinstance(item, str) and item.strip():
                        h = item.strip()
                        if h not in hooks:
                            hooks.append(h)

        if not hooks:
            return []

        parent_obj = self._resolve_parent_object(target_root, sub_path)
        results: list[dict[str, Any]] = []
        for hook_name in hooks:
            if "." not in hook_name and not hook_name.startswith("_"):
                parent_fn = getattr(parent_obj, hook_name, None)
                if callable(parent_fn):
                    res = parent_fn()
                    results.append(
                        {"hook": hook_name, "target": "parent", "result": _to_json_safe(res)}
                    )
                    continue
            res = self._resolver.invoke(self._root, hook_name, None)
            results.append(
                {"hook": hook_name, "target": "root", "result": _to_json_safe(res)}
            )
        return results

    def describe_path(self, path: str = ".") -> dict[str, Any]:
        """Describe static members without evaluating properties or user descriptors."""
        import json
        from types import GetSetDescriptorType, MemberDescriptorType

        def _members(obj: Any) -> dict[str, Any]:
            members = {}
            for cls in reversed(obj.__mro__ if isinstance(obj, type) else type(obj).__mro__):
                members.update(vars(cls))
            namespace = None if isinstance(obj, type) else inspect.getattr_static(obj, "__dict__", None)
            if isinstance(namespace, (GetSetDescriptorType, MemberDescriptorType)):
                namespace = namespace.__get__(obj)
            if isinstance(namespace, dict):
                members.update(namespace)
            return members

        def _metadata(value: Any, bound: bool = False) -> dict[str, Any]:
            prop = isinstance(value, property)
            if isinstance(value, (staticmethod, classmethod)):
                bound = isinstance(value, classmethod)
                value = value.__func__
            is_call = not prop and callable(value)
            signature = None
            if is_call:
                try:
                    target = value
                    if not inspect.isroutine(value) and not isinstance(value, type):
                        target = inspect.getattr_static(type(value), "__call__")
                        bound = True
                    params = list(inspect.signature(target, follow_wrapped=False).parameters.values())
                except (AttributeError, TypeError, ValueError):
                    params = []
                if bound and params and params[0].name in ("self", "cls"):
                    params = params[1:]
                signature = {
                    "param_names": [p.name for p in params if p.kind not in (p.VAR_POSITIONAL, p.VAR_KEYWORD)],
                    "accepts_var_args": any(p.kind == p.VAR_POSITIONAL for p in params),
                    "accepts_var_kwargs": any(p.kind == p.VAR_KEYWORD for p in params),
                }
            return {"type_name": type(value).__name__, "callable": is_call,
                    "is_property": prop, "signature": signature}

        def _describe() -> dict[str, Any]:
            resolved, _ = self._resolve_alias(path)
            effective = resolved or "."
            value, sub_path = self._resolve_target_root(effective)
            bound = False
            for segment in self._resolver.parse(sub_path):
                bound = False
                if isinstance(value, property):
                    raise ObjectAddressError(f"Cannot traverse property in '{effective}'")
                if isinstance(segment, _AttrSegment) and not isinstance(value, dict):
                    parent = value
                    value = inspect.getattr_static(parent, segment.name)
                    bound = (inspect.isfunction(value) and not isinstance(parent, type)
                             and inspect.getattr_static(type(parent), segment.name, None) is value)
                    if isinstance(value, MemberDescriptorType):
                        value = value.__get__(parent)
                elif isinstance(value, dict):
                    key = segment.name if isinstance(segment, _AttrSegment) else (
                        segment.key if isinstance(segment, _KeySegment) else segment.index)
                    value = dict.__getitem__(value, key)
                elif isinstance(segment, _IndexSegment) and isinstance(value, (list, tuple)):
                    value = (list.__getitem__ if isinstance(value, list) else tuple.__getitem__)(value, segment.index)
                else:
                    raise ObjectAddressError(f"Cannot statically traverse '{effective}'")
            result = {"slot_id": self._slot_id, "rev": self._rev, "path": effective, **_metadata(value, bound)}
            children = []
            if not result["is_property"]:
                if isinstance(value, dict):
                    items = [(k, v, False) for k, v in dict.items(value) if isinstance(k, str)]
                elif isinstance(value, (list, tuple)):
                    values = list.__iter__(value) if isinstance(value, list) else tuple.__iter__(value)
                    items = [(str(i), v, False) for i, v in enumerate(values)]
                elif isinstance(value, (str, bytes, int, float, bool, type(None))):
                    items = []
                else:
                    items = [(k, inspect.getattr_static(value, k), inspect.isfunction(v) and not isinstance(value, type)
                              and inspect.getattr_static(type(value), k, None) is v)
                             for k, v in _members(value).items() if not k.startswith("_")]
                for name, child, child_bound in sorted(items):
                    if name.startswith("_"):
                        continue
                    if isinstance(child, MemberDescriptorType):
                        try:
                            child = child.__get__(value)
                        except AttributeError:
                            continue
                    meta = _metadata(child, child_bound)
                    suffix = f".{name}" if name.isidentifier() else f"[{json.dumps(name)}]"
                    if isinstance(value, (list, tuple)):
                        suffix = f"[{name}]"
                    child_path = ("" if effective == "." else effective) + suffix
                    kind = "property" if meta["is_property"] else "command" if meta["callable"] else (
                        "container" if isinstance(child, (dict, list, tuple)) or (
                            not isinstance(child, (str, bytes, int, float, bool, type(None)))
                            and not inspect.getattr_static(type(child), "__get__", None)
                            and any(not key.startswith("_") for key in _members(child))) else "field")
                    children.append({"name": name, "path": child_path.lstrip("."), "kind": kind,
                                     **meta, "param_names": (meta["signature"] or {}).get("param_names", [])})
            result["children"] = children
            return result

        return self._run_in_dispatch(_describe)

    def inspect(self, path: str = ".") -> dict[str, Any]:
        """Return a JSON-safe snapshot of the runtime value at path."""
        def _do_inspect() -> dict[str, Any]:
            raw_path = path
            resolved_path, _entry = self._resolve_alias(raw_path)
            effective_path = resolved_path if resolved_path else "."
            target_root, sub_path = self._resolve_target_root(effective_path)
            value = self._resolver.inspect(target_root, sub_path)
            result = {"slot_id": self._slot_id, "rev": self._rev, "path": effective_path}
            result["value"] = _to_json_safe(value, _meta=result)
            return result

        return self._run_in_dispatch(_do_inspect)

    def inspect_many(self, paths: Sequence[str]) -> dict[str, Any]:
        """Batch-inspect multiple paths in a single dispatch call."""
        def _do_inspect_many() -> dict[str, Any]:
            values: dict[str, Any] = {}
            errors: dict[str, str] = {}
            meta = {}
            for raw in paths:
                key = str(raw)
                try:
                    resolved_path, _entry = self._resolve_alias(raw)
                    effective_path = resolved_path if resolved_path else "."
                    target_root, sub_path = self._resolve_target_root(effective_path)
                    val = self._resolver.inspect(target_root, sub_path)
                    values[key] = _to_json_safe(val, _meta=meta)
                except Exception as exc:
                    errors[key] = str(exc)
            return {
                "slot_id": self._slot_id,
                "rev": self._rev,
                "values": values,
                "errors": errors,
                **meta,
            }

        return self._run_in_dispatch(_do_inspect_many)

    def mutate(
        self,
        *,
        path: str = "",
        value: Any = _UNSET,
        command: str = "",
        args: Mapping[str, Any] | None = None,
        expected_rev: int | None = None,
        dry_run: bool = False,
        record_undo: bool = True,
        effect: str | None = None,
    ) -> dict[str, Any]:
        """Mutate slot state in-place via direct assignment or command invocation."""
        def _do_mutate() -> dict[str, Any]:
            if expected_rev is not None and type(expected_rev) is not int:
                raise TypeError("expected_rev must be an integer")
            if expected_rev is not None and expected_rev != self._rev:
                raise RevisionConflictError(expected_rev, self._rev, self._slot_id)

            if effect is not None and effect not in VALID_COMMAND_EFFECTS:
                raise ValueError(
                    f"Invalid command effect '{effect}'; expected one of {sorted(VALID_COMMAND_EFFECTS)}"
                )

            has_value = value is not _UNSET
            has_command = bool(command)
            if has_value and has_command:
                raise ObjectAddressError("Specify either (path, value) or command, not both")
            if not has_value and not has_command:
                raise ObjectAddressError("Mutation requires either value or command")

            raw_path = path
            resolved_path, matched_entry = self._resolve_alias(raw_path)
            self._check_writable(raw_path, resolved_path, matched_entry)
            target_root, sub_path = self._resolve_target_root(resolved_path)

            if has_value:
                effective_command: str | None = None
                if resolved_path in ("", "."):
                    before_raw = self._root
                    before_val = _to_json_safe(before_raw)
                    after_raw = _safe_clone(value)
                    after_val = _to_json_safe(after_raw)
                    result_val = after_raw
                    diff = {"before": before_val, "after": after_val}
                    if dry_run:
                        return {
                            "slot_id": self._slot_id,
                            "rev": self._rev,
                            "dry_run": True,
                            "path": ".",
                            "command": effective_command,
                            "result": _to_json_safe(result_val),
                            "diff": diff,
                        }
                    if record_undo:
                        self._undo_stack.append(
                            _UndoRecord(kind="root", path=".", before=before_raw, after=after_raw)
                        )
                        self._redo_stack.clear()
                    self._root = after_raw
                    self._rev += 1
                    on_mutated = self._trigger_on_mutated(self._root, ".", ".", matched_entry)
                    return {
                        "slot_id": self._slot_id,
                        "rev": self._rev,
                        "dry_run": False,
                        "path": ".",
                        "command": effective_command,
                        "result": _to_json_safe(result_val),
                        "diff": diff,
                        "on_mutated": on_mutated,
                    }

                # Non-root path: validate syntax & security up front, read previous value without touching root.
                segments = self._resolver.parse(sub_path)
                existed = True
                try:
                    before_raw = self._resolver.inspect(target_root, sub_path)
                except ObjectAddressError:
                    existed = False
                    before_raw = None

                before_val = _to_json_safe(before_raw) if existed else None
                before_snap = _safe_clone(before_raw) if existed else None

                if dry_run:
                    # Validate parent container exists without mutating target_root.
                    parent = target_root
                    for segment in segments[:-1]:
                        parent = self._resolver._step_get(parent, segment, sub_path)
                    after_val = _to_json_safe(value)
                    return {
                        "slot_id": self._slot_id,
                        "rev": self._rev,
                        "dry_run": True,
                        "path": resolved_path,
                        "command": effective_command,
                        "result": after_val,
                        "diff": {"before": before_val, "after": after_val},
                    }

                assigned_val = _safe_clone(value)
                result_val = self._resolver.assign(
                    target_root, sub_path, assigned_val,
                    on_write_error=lambda exc: self._assignment_failed(resolved_path, exc),
                )
                try:
                    after_raw = self._resolver.inspect(target_root, sub_path)
                    after_val = _to_json_safe(after_raw)
                except BaseException as exc:
                    self._assignment_failed(resolved_path, exc)
                    raise
                if record_undo:
                    self._undo_stack.append(
                        _UndoRecord(
                            kind="assign",
                            path=resolved_path,
                            existed=existed,
                            before=before_snap,
                            after=_safe_clone(after_raw),
                        )
                    )
                    self._redo_stack.clear()
                self._rev += 1
                on_mutated = self._trigger_on_mutated(
                    target_root, sub_path, resolved_path, matched_entry
                )
                return {
                    "slot_id": self._slot_id,
                    "rev": self._rev,
                    "dry_run": False,
                    "path": resolved_path,
                    "command": effective_command,
                    "result": _to_json_safe(result_val),
                    "diff": {"before": before_val, "after": after_val},
                    "on_mutated": on_mutated,
                }

            # Command invocation
            effective_command = command
            target_obj = (
                target_root
                if sub_path in ("", ".")
                else self._resolver.inspect(target_root, sub_path)
            )
            call_path = (
                command
                if sub_path in ("", ".")
                else f"{sub_path}.{command}"
            )
            before_val = _to_json_safe(target_obj)
            before_snap = _snapshot_state(target_obj)

            # Determine effective command side-effect level (default: unsafe unless explicitly 'pure')
            eff = effect
            if eff is None and matched_entry is not None:
                entry_eff = matched_entry.get("effect")
                if isinstance(entry_eff, str) and entry_eff in VALID_COMMAND_EFFECTS:
                    eff = entry_eff
            if eff is None:
                eff = "unsafe"

            if dry_run:
                # Preflight: validate target callable & signature binding without executing side effects.
                fn = self._resolver.inspect(target_root, call_path)
                if not callable(fn):
                    raise ObjectAddressError(f"Command target '{call_path}' is not callable")
                kwargs = dict(args) if args is not None else {}
                inspect.signature(fn).bind(**kwargs)

                if eff != "pure":
                    return {
                        "slot_id": self._slot_id,
                        "rev": self._rev,
                        "dry_run": True,
                        "preflight_only": True,
                        "effect": eff,
                        "path": resolved_path or ".",
                        "command": effective_command,
                        "result": None,
                        "diff": {"before": before_val, "after": before_val},
                    }

                try:
                    cloned_root = copy.deepcopy(target_root)
                except Exception:
                    return {
                        "slot_id": self._slot_id,
                        "rev": self._rev,
                        "dry_run": True,
                        "preflight_only": True,
                        "effect": eff,
                        "path": resolved_path or ".",
                        "command": effective_command,
                        "result": None,
                        "diff": {"before": before_val, "after": before_val},
                    }

                result_val = self._resolver.invoke(cloned_root, call_path, args)
                after_target = (
                    cloned_root
                    if sub_path in ("", ".")
                    else self._resolver.inspect(cloned_root, sub_path)
                )
                after_val = _to_json_safe(after_target)
                return {
                    "slot_id": self._slot_id,
                    "rev": self._rev,
                    "dry_run": True,
                    "preflight_only": False,
                    "effect": eff,
                    "path": resolved_path or ".",
                    "command": effective_command,
                    "result": _to_json_safe(result_val),
                    "diff": {"before": before_val, "after": after_val},
                }

            if not isinstance(call_path, str) or not call_path.strip():
                raise ObjectAddressError("call_path must be a non-empty string")
            fn = self._resolver.inspect(target_root, call_path)
            if not callable(fn):
                raise ObjectAddressError(f"Command target '{call_path}' is not callable")
            kwargs = dict(args) if args is not None else {}
            try:
                result_val = fn(**kwargs)
            except BaseException as exc:
                self._rev += 1
                self._redo_stack.clear()
                import logging
                logging.getLogger(__name__).error(
                    "Command state uncertain: slot_id=%s rev=%s command=%s error=%s",
                    self._slot_id, self._rev, call_path, type(exc).__name__,
                )
                if self._audit_callback is not None:
                    try:
                        self._audit_callback("state_command_failed", {
                            "slot_id": self._slot_id, "rev": self._rev,
                            "command": call_path, "status": "uncertain", "error": type(exc).__name__,
                        })
                    except Exception as audit_exc:
                        exc.add_note(f"Failure audit callback raised {type(audit_exc).__name__}")
                raise
            after_val = _to_json_safe(target_obj)
            after_snap = _snapshot_state(target_obj)
            if record_undo:
                self._undo_stack.append(
                    _UndoRecord(
                        kind="command",
                        path=resolved_path or ".",
                        before=before_snap,
                        after=after_snap,
                        target=target_obj,
                    )
                )
                self._redo_stack.clear()
            self._rev += 1
            on_mutated = self._trigger_on_mutated(
                target_root, sub_path, resolved_path or ".", matched_entry
            )
            return {
                "slot_id": self._slot_id,
                "rev": self._rev,
                "dry_run": False,
                "path": resolved_path or ".",
                "command": effective_command,
                "result": _to_json_safe(result_val),
                "diff": {"before": before_val, "after": after_val},
                "on_mutated": on_mutated,
            }

        return self._run_in_dispatch(_do_mutate)

    def _assignment_failed(self, path: str, exc: BaseException) -> None:
        self._rev += 1
        self._redo_stack.clear()
        import logging
        logging.getLogger(__name__).error(
            "Assignment state uncertain: slot_id=%s rev=%s path=%s error=%s",
            self._slot_id, self._rev, path, type(exc).__name__,
        )
        if self._audit_callback is not None:
            try:
                self._audit_callback("state_assignment_failed", {
                    "slot_id": self._slot_id, "rev": self._rev,
                    "path": path, "status": "uncertain", "error": type(exc).__name__,
                })
            except Exception as audit_exc:
                exc.add_note(f"Failure audit callback raised {type(audit_exc).__name__}")

    def _apply_host_history(self, record: _UndoRecord, *, reverse: bool) -> None:
        """Run the host's own history entry, never replay an assignment after a refusal."""
        root, path = self._resolve_target_root(record.path)
        action = "undo" if reverse else "redo"
        current, target = (record.after, record.before) if reverse else (record.before, record.after)

        def matches(expected: Any) -> bool:
            actual = self._resolver.inspect(root, path)
            return type(actual) is type(expected) and actual == expected

        if not matches(current):
            raise ReadOnlyAddressError(f"Cannot {action}: host value changed at {record.path}")
        try:
            applied = self._history_hooks[record.path](self._root, action)
            if applied is True and matches(target):
                return
            if applied is not False or not matches(current):
                raise RuntimeError(f"Host {action} did not confirm the expected state at {record.path}")
        except BaseException as exc:
            self._assignment_failed(record.path, exc)
            raise
        raise ReadOnlyAddressError(f"Host declined {action} at {record.path}")

    def _apply_record(self, record: _UndoRecord, *, reverse: bool) -> None:
        """Apply an undo/redo record in-place."""
        _resolved, entry = self._resolve_alias(record.path)
        self._check_writable(record.path, record.path, entry)
        if record.kind == "root":
            self._root = record.before if reverse else record.after
        elif record.kind == "assign":
            if record.existed and record.path in self._history_hooks:
                self._apply_host_history(record, reverse=reverse)
                return
            target_root, sub_path = self._resolve_target_root(record.path)
            if reverse:
                if record.existed:
                    self._resolver.assign(target_root, sub_path, _safe_clone(record.before),
                                          on_write_error=lambda exc: self._assignment_failed(record.path, exc))
                else:
                    self._delete_path(target_root, sub_path,
                                      on_write_error=lambda exc: self._assignment_failed(record.path, exc))
            else:
                self._resolver.assign(target_root, sub_path, _safe_clone(record.after),
                                      on_write_error=lambda exc: self._assignment_failed(record.path, exc))
        elif record.kind == "command":
            snap = record.before if reverse else record.after
            try:
                _restore_state(record.target, snap)
            except BaseException as exc:
                self._assignment_failed(record.path, exc)
                raise

    def undo(self) -> dict[str, Any]:
        """Roll back to the previous state in-place."""
        def _do_undo() -> dict[str, Any]:
            if not self._undo_stack:
                return {
                    "slot_id": self._slot_id,
                    "rev": self._rev,
                    "ok": False,
                    "undone": False,
                    "error": "Nothing to undo",
                    "diff": None,
                }
            before = _to_json_safe(self._root)
            record = self._undo_stack[-1]
            self._apply_record(record, reverse=True)
            self._undo_stack.pop()
            self._redo_stack.append(record)
            self._rev += 1
            after = _to_json_safe(self._root)
            return {
                "slot_id": self._slot_id,
                "rev": self._rev,
                "ok": True,
                "undone": True,
                "diff": {"before": before, "after": after},
            }

        return self._run_in_dispatch(_do_undo)

    def redo(self) -> dict[str, Any]:
        """Re-apply the most recently undone state in-place."""
        def _do_redo() -> dict[str, Any]:
            if not self._redo_stack:
                return {
                    "slot_id": self._slot_id,
                    "rev": self._rev,
                    "ok": False,
                    "redone": False,
                    "error": "Nothing to redo",
                    "diff": None,
                }
            before = _to_json_safe(self._root)
            record = self._redo_stack[-1]
            self._apply_record(record, reverse=False)
            self._redo_stack.pop()
            self._undo_stack.append(record)
            self._rev += 1
            after = _to_json_safe(self._root)
            return {
                "slot_id": self._slot_id,
                "rev": self._rev,
                "ok": True,
                "redone": True,
                "diff": {"before": before, "after": after},
            }

        return self._run_in_dispatch(_do_redo)

    @property
    def commit_mode(self) -> str:
        return "hook" if self._commit_hook is not None else "none"

    def commit(self) -> dict[str, Any]:
        """Invoke the optional commit_hook on the current runtime root."""
        def _do_commit() -> dict[str, Any]:
            hook_result = self._commit_hook(self._root) if self._commit_hook is not None else None
            return {
                "slot_id": self._slot_id,
                "rev": self._rev,
                "commit_mode": self.commit_mode,
                "committed": self._commit_hook is not None,
                "result": _to_json_safe(hook_result),
            }

        return self._run_in_dispatch(_do_commit)

    def register_table_entry(self, entry: Mapping[str, Any]) -> dict[str, Any]:
        """Register or update a trainer address-table entry on this slot."""
        to_dict_fn = getattr(entry, "to_dict", None)
        if callable(to_dict_fn):
            raw = to_dict_fn()
        elif isinstance(entry, Mapping):
            raw = dict(entry)
        else:
            raise TypeError("entry must be a Mapping or provide to_dict()")

        if not isinstance(raw, Mapping):
            raise TypeError("entry.to_dict() must return a Mapping")

        safe_entry = _to_json_safe(dict(raw))
        key = str(
            safe_entry.get("name")
            or safe_entry.get("id")
            or safe_entry.get("path")
            or safe_entry.get("address")
            or ""
        ).strip()
        if not key:
            raise ValueError("table entry must contain a non-empty 'name', 'id', 'path', or 'address'")

        with self._lock:
            self._table[key] = safe_entry
            table_size = len(self._table)
        return {
            "slot_id": self._slot_id,
            "key": key,
            "entry": copy.deepcopy(safe_entry),
            "table_size": table_size,
        }

    @property
    def audit_callback(self) -> Callable[[str, Mapping[str, Any]], Any] | None:
        with self._lock:
            return self._audit_callback

    def set_audit_callback(self, audit_callback: Callable[[str, Mapping[str, Any]], Any] | None) -> None:
        with self._lock:
            self._audit_callback = audit_callback
            freezer = self._freezer
        if freezer is not None:
            freezer.set_audit_callback(audit_callback)

    @property
    def freezer(self) -> Any:
        """Lazily initialize and return the background StateFreezerEngine."""
        with self._lock:
            if self._freezer is None:
                from jizaihou.state.freezer import StateFreezerEngine

                self._freezer = StateFreezerEngine(self, audit_callback=self._audit_callback)
            return self._freezer

    def freeze(
        self,
        path: str,
        *,
        value: Any = _UNSET,
        min_value: float | None = None,
        max_value: float | None = None,
        interval_ms: int = 50,
        rule_id: str = "",
    ) -> dict[str, Any]:
        """Lock a writable path to a fixed value or clamp within [min_value, max_value]."""
        raw_path = path
        with self._lock:
            resolved_path, matched_entry = self._resolve_alias(raw_path)
            self._check_writable(raw_path, resolved_path, matched_entry)
        if resolved_path not in ("", "."):
            self._resolver.parse(resolved_path)

        from jizaihou.state.freezer import _UNSET as _FREEZER_UNSET

        freeze_value = _FREEZER_UNSET if value is _UNSET else value
        rule = self.freezer.add_freeze(
            resolved_path or ".",
            value=freeze_value,
            min_value=min_value,
            max_value=max_value,
            interval_ms=interval_ms,
            rule_id=rule_id,
        )
        return {
            "slot_id": self._slot_id,
            "ok": True,
            "rule": rule.to_dict(),
        }

    def unfreeze(self, rule_id_or_path: str) -> dict[str, Any]:
        """Remove freeze rule(s) matching a rule_id or path."""
        key = str(rule_id_or_path or "").strip()
        with self._lock:
            resolved_key, _ = self._resolve_alias(key)
            freezer = self._freezer
        if freezer is None:
            return {
                "slot_id": self._slot_id,
                "ok": True,
                "removed": [],
                "count": 0,
            }
        removed = freezer.remove_freeze(key)
        if not removed and resolved_key and resolved_key != key:
            removed = freezer.remove_freeze(resolved_key)
        return {
            "slot_id": self._slot_id,
            "ok": True,
            "removed": [r.to_dict() for r in removed],
            "count": len(removed),
        }

    def watch(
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
    ) -> dict[str, Any]:
        """Register a condition-triggered background watch rule."""
        if not isinstance(watch_path, str) or not isinstance(action_path, str):
            raise TypeError("watch_path and action_path must be strings")
        raw_watch = watch_path.strip()
        raw_action = action_path.strip()
        if not raw_action and action_value is not _UNSET:
            raw_action = raw_watch
        with self._lock:
            resolved_watch, _ = self._resolve_alias(raw_watch)
            resolved_action, action_entry = self._resolve_alias(raw_action)
            self._check_writable(raw_action, resolved_action, action_entry)
        if resolved_watch not in ("", "."):
            self._resolver.parse(resolved_watch)
        if resolved_action not in ("", "."):
            self._resolver.parse(resolved_action)

        from jizaihou.state.freezer import _UNSET as _FREEZER_UNSET

        eff_action_value = _FREEZER_UNSET if action_value is _UNSET else action_value
        rule = self.freezer.add_watch(
            resolved_watch or ".",
            op,
            threshold,
            action_path=resolved_action or (resolved_watch if action_value is not _UNSET else ""),
            action_value=eff_action_value,
            action_command=action_command,
            action_args=action_args,
            interval_ms=interval_ms,
            cooldown_sec=cooldown_sec,
            max_triggers=max_triggers,
            rule_id=rule_id,
        )
        return {
            "slot_id": self._slot_id,
            "ok": True,
            "rule": rule.to_dict(),
        }

    def unwatch(self, rule_id: str) -> dict[str, Any]:
        """Remove a watch trigger rule by rule_id."""
        with self._lock:
            freezer = self._freezer
        if freezer is None:
            return {
                "slot_id": self._slot_id,
                "ok": True,
                "removed": None,
            }
        removed = freezer.remove_watch(rule_id)
        return {
            "slot_id": self._slot_id,
            "ok": True,
            "removed": removed.to_dict() if removed is not None else None,
        }

    def list_rules(self) -> dict[str, Any]:
        """List all active freeze and watch rules on this slot."""
        with self._lock:
            freezer = self._freezer
        if freezer is None:
            return {
                "slot_id": self._slot_id,
                "running": False,
                "freezes": [],
                "watches": [],
            }
        return freezer.list_rules()

    @property
    def heap_mounts(self) -> dict[str, Any]:
        """Return a shallow mapping of mounted heap aliases to their live objects."""
        with self._lock:
            return dict(self._heap_mounts)

    def mount_heap_object(self, alias: str, obj: Any) -> str:
        """Mount a live Python object under 'heap.<alias>' (also addressable via '@<alias>')."""
        cleaned = alias.strip() if isinstance(alias, str) else ""
        if not cleaned or cleaned.startswith("_") or not cleaned.isidentifier():
            raise ObjectAddressError(f"Invalid heap mount alias: '{alias}'")
        with self._lock:
            self._heap_mounts[cleaned] = obj
        return f"heap.{cleaned}"

    def unmount_heap_object(self, alias: str) -> bool:
        """Remove a previously mounted heap object alias."""
        cleaned = alias.strip() if isinstance(alias, str) else ""
        with self._lock:
            return self._heap_mounts.pop(cleaned, None) is not None

    def find_heap_instances(
        self,
        class_name: str,
        *,
        module_filter: str = "",
        max_results: int = 20,
        mount_prefix: str = "",
    ) -> dict[str, Any]:
        """Search the GC heap for live instances matching class_name (or 'mod.Class')."""
        def _do_find() -> dict[str, Any]:
            exclude_ids = {
                id(self),
                id(self._heap_mounts),
                id(self._undo_stack),
                id(self._redo_stack),
                id(self._table),
                id(self._scanner),
            }
            found = self._scanner.find_instances(
                class_name,
                module_filter=module_filter,
                max_results=max_results,
                exclude_ids=exclude_ids,
            )
            prefix = mount_prefix.strip() if isinstance(mount_prefix, str) else ""
            items: list[dict[str, Any]] = []
            for idx, (obj, meta) in enumerate(found):
                if prefix:
                    alias = f"{prefix}{idx}"
                    mount_path = self.mount_heap_object(alias, obj)
                    meta.mount_alias = alias
                    meta.mount_path = mount_path
                items.append(meta.to_dict())
            return {
                "slot_id": self._slot_id,
                "rev": self._rev,
                "count": len(items),
                "matches": items,
            }

        return self._run_in_dispatch(_do_find)

    def scan_first(
        self,
        *,
        value: Any = _UNSET,
        min_value: int | float | None = None,
        max_value: int | float | None = None,
        value_type: str | type | None = None,
        predicate: Callable[[Any], bool] | None = None,
        include_heap_class: str = "",
        module_filter: str = "",
        mount_prefix: str = "",
        max_depth: int = 8,
        max_results: int = 200,
        tolerance: float = 1e-6,
    ) -> dict[str, Any]:
        """Run an initial Cheat-Engine-style value scan across root and heap mounts."""
        def _do_scan_first() -> dict[str, Any]:
            if include_heap_class:
                prefix = mount_prefix.strip() if mount_prefix else f"{include_heap_class.rsplit('.', 1)[-1].lower()}_"
                exclude_ids = {
                    id(self),
                    id(self._heap_mounts),
                    id(self._undo_stack),
                    id(self._redo_stack),
                    id(self._table),
                    id(self._scanner),
                }
                found = self._scanner.find_instances(
                    include_heap_class,
                    module_filter=module_filter,
                    max_results=max_results,
                    exclude_ids=exclude_ids,
                )
                for idx, (obj, _meta) in enumerate(found):
                    alias = f"{prefix}{idx}"
                    self.mount_heap_object(alias, obj)

            cands = self._scanner.scan_first(
                self._root,
                heap_mounts=self._heap_mounts,
                value=value,
                min_value=min_value,
                max_value=max_value,
                value_type=value_type,
                predicate=predicate,
                max_depth=max_depth,
                max_results=max_results,
                tolerance=tolerance,
            )
            return {
                "slot_id": self._slot_id,
                "rev": self._rev,
                "count": len(cands),
                "candidates": cands,
            }

        return self._run_in_dispatch(_do_scan_first)

    def scan_next(
        self,
        mode: str = "exact",
        *,
        value: Any = _UNSET,
        tolerance: float = 1e-6,
    ) -> dict[str, Any]:
        """Filter existing scan candidates using differential modes."""
        def _do_scan_next() -> dict[str, Any]:
            def _read_path(path: str) -> Any:
                target_root, sub_path = self._resolve_target_root(path)
                return self._resolver.inspect(target_root, sub_path)

            cands = self._scanner.scan_next(
                _read_path,
                mode=mode,
                value=value,
                tolerance=tolerance,
            )
            return {
                "slot_id": self._slot_id,
                "rev": self._rev,
                "mode": mode,
                "count": len(cands),
                "candidates": cands,
            }

        return self._run_in_dispatch(_do_scan_next)

    def scan_reset(self) -> dict[str, Any]:
        """Reset all tracked scan candidates."""
        def _do_scan_reset() -> dict[str, Any]:
            res = self._scanner.scan_reset()
            return {
                "slot_id": self._slot_id,
                "rev": self._rev,
                **res,
            }

        return self._run_in_dispatch(_do_scan_reset)

    def trace_start(
        self,
        *,
        watch_paths: Sequence[str] = (),
        module_filter: str = "",
        max_events: int = 200,
        duration_sec: float = 5.0,
    ) -> dict[str, Any]:
        """Start PEP 669 What-Writes tracing on this slot's root and heap mounts."""
        def _do_trace_start() -> dict[str, Any]:
            def _read_path(path: str) -> Any:
                resolved, _entry = self._resolve_alias(path)
                if resolved == "root":
                    return self._root
                if resolved.startswith("root."):
                    resolved = resolved[5:]
                target_root, sub_path = self._resolve_target_root(resolved)
                return self._resolver.inspect(target_root, sub_path)

            res = self._tracer.start(
                self._root,
                heap_mounts=self._heap_mounts,
                read_fn=_read_path,
                watch_paths=watch_paths,
                module_filter=module_filter,
                max_events=max_events,
                duration_sec=duration_sec,
            )
            return {
                "slot_id": self._slot_id,
                "rev": self._rev,
                **res,
            }

        return self._run_in_dispatch(_do_trace_start)

    def trace_stop(self) -> dict[str, Any]:
        """Stop What-Writes tracing and return captured mutations and distilled commands."""
        def _do_trace_stop() -> dict[str, Any]:
            res = self._tracer.stop()
            return {
                "slot_id": self._slot_id,
                "rev": self._rev,
                **res,
            }

        return self._run_in_dispatch(_do_trace_stop)

    def close(self) -> None:
        """Stop any background freezer/watch threads and tracers attached to this slot."""
        with self._lock:
            freezer = self._freezer
        if freezer is not None:
            freezer.close()
        self._tracer.close()


__all__ = [
    "LiveStateSlot",
    "ObjectAddressError",
    "ObjectGraphResolver",
    "ReadOnlyAddressError",
    "RevisionConflictError",
    "VALID_COMMAND_EFFECTS",
]
