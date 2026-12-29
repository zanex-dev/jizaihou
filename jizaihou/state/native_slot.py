"""Typed native memory slot with gated writes and bounded differential scans."""
from __future__ import annotations

from collections import deque
from collections.abc import Mapping, Sequence
import copy
import heapq
import math
import ntpath
import re
import struct
import threading
from typing import Any

from jizaihou.backends.win32_memory import MemoryAccessError, Win32ProcessMemoryBackend
from jizaihou.state.freezer import StateFreezerEngine
from jizaihou.state.live_slot import RevisionConflictError

_FORMATS = {"i8": "b", "u8": "B", "i16": "h", "u16": "H", "i32": "i", "u32": "I",
            "i64": "q", "u64": "Q", "f32": "f", "f64": "d"}
_ENCODED_INT_TYPES = {
    "ruby_fixnum": (struct.Struct("<i"), 1, -(1 << 30), (1 << 30) - 1),
    "v8_smi": (struct.Struct("<i"), 0, -(1 << 30), (1 << 30) - 1),
}
_NUMERIC_TYPES = frozenset(_FORMATS) | frozenset(_ENCODED_INT_TYPES)
_TEXT_ENCODINGS = {"utf8": "utf-8", "utf16le": "utf-16le"}


def _codec(kind):
    if not isinstance(kind, str):
        raise ValueError("Unsupported value_type")
    if kind in _FORMATS:
        return struct.Struct("<" + _FORMATS[kind])
    if kind in _ENCODED_INT_TYPES:
        return _ENCODED_INT_TYPES[kind][0]
    if re.fullmatch(r"bytes:[1-9][0-9]*", kind):
        size = int(kind[6:])
        return struct.Struct(f"<{size}s")
    raise ValueError("Unsupported value_type")


def _encode(kind, value):
    codec = _codec(kind)
    if kind.startswith("bytes:"):
        if isinstance(value, list) and all(type(v) is int and 0 <= v <= 255 for v in value):
            value = bytes(value)
        if not isinstance(value, (bytes, bytearray)) or len(value) != codec.size:
            raise ValueError("Byte value must have exactly the declared length")
        return bytes(value)
    if kind in _ENCODED_INT_TYPES:
        if type(value) is not int:
            raise TypeError("Value has the wrong numeric type")
        raw_codec, tag, low, high = _ENCODED_INT_TYPES[kind]
        if not low <= value <= high:
            raise ValueError(f"Value does not fit {kind}")
        return raw_codec.pack((value << 1) | tag)
    if type(value) not in ((int, float) if kind.startswith("f") else (int,)):
        raise TypeError("Value has the wrong numeric type")
    try:
        return codec.pack(value)
    except (struct.error, OverflowError) as exc:
        raise ValueError(f"Value does not fit {kind}") from exc


def _decode(kind, data):
    if kind.startswith("bytes:"):
        return list(data)
    if kind in _ENCODED_INT_TYPES:
        raw_codec, tag, _, _ = _ENCODED_INT_TYPES[kind]
        raw = raw_codec.unpack(data)[0]
        if (raw & 1) != tag:
            raise ValueError(f"Invalid {kind} tag in raw value {raw:#x}")
        return raw >> 1
    return _codec(kind).unpack(data)[0]


def _filter(mode, current, previous, value, low, high, tolerance):
    equal = lambda a, b: (math.isclose(a, b, rel_tol=0, abs_tol=tolerance)
                          if isinstance(a, float) or isinstance(b, float) else a == b)
    if mode == "exact":
        return equal(current, value)
    if mode == "range":
        return (low is None or current >= low) and (high is None or current <= high)
    if mode in ("changed", "unchanged"):
        same_nan = all(isinstance(v, float) and math.isnan(v) for v in (current, previous))
        return (same_nan or equal(current, previous)) == (mode == "unchanged")
    if any(isinstance(v, float) and math.isnan(v) for v in (current, previous)):
        return False
    delta = tolerance if isinstance(current, float) else 0
    return current > previous + delta if mode == "increased" else current < previous - delta


class _NativeFreezerEngine(StateFreezerEngine):
    def __init__(self, slot, *, audit_callback):
        super().__init__(slot, audit_callback=audit_callback)
        self._lock = slot._lock  # Serialize detachment and worker startup together.

    def _check_attached(self):
        if self._slot._closed or self._slot._freezer is not self:
            raise MemoryAccessError("Native freezer is detached or its slot is closed")

    def _ensure_started_locked(self):
        self._check_attached()
        super()._ensure_started_locked()

    def add_freeze(self, *args, **kwargs):
        try:
            with self._lock:
                self._check_attached()
                return super().add_freeze(*args, **kwargs)
        finally:
            if self._slot._closed or self._slot._freezer is not self:
                self.close()
                raise MemoryAccessError("Native freezer is detached or its slot is closed")

    def close(self):
        with self._lock:
            self._closed = True
            self._stop_event.set()
            self._wake_event.set()
        # Reentrant close only signals; add_freeze reaps after releasing the slot lock.
        if not self._lock._is_owned():
            super().close()


class NativeProcessSlot:
    SCAN_CHUNK_SIZE = 4 * 1024 * 1024
    UNKNOWN_DEFAULT_SCAN_BYTES = 16 * 1024 * 1024
    UNKNOWN_MAX_SCAN_BYTES = 64 * 1024 * 1024
    VALUE_DEFAULT_SCAN_BYTES = 4 * 1024 * 1024 * 1024
    VALUE_MAX_SCAN_BYTES = 8 * 1024 * 1024 * 1024
    UNKNOWN_MAX_RESULTS = 100000
    VALUE_MAX_RESULTS = 500000
    slot_type = "native"

    def __init__(self, slot_id, pid, *, backend=None, app_name="", inspect_only=True,
                 guard=None, max_undo=128, pointer_size=8):
        if not isinstance(slot_id, str) or not slot_id.strip():
            raise ValueError("slot_id must be a non-empty string")
        if type(inspect_only) is not bool or type(max_undo) is not int or max_undo < 1:
            raise ValueError("inspect_only must be bool and max_undo a positive integer")
        if type(pointer_size) is not int or pointer_size not in (4, 8):
            raise ValueError("pointer_size must be 4 or 8 for the target process")
        self.pointer_size = pointer_size
        self._slot_id, self._pid, self.app_name = slot_id, pid, app_name
        self._lock = threading.RLock()
        self._inspect_only, self._closed, self._rev = inspect_only, False, 1
        self._backend = backend if backend is not None else Win32ProcessMemoryBackend()
        self._guard, self._audit_callback, self._policy_callback = guard, None, None
        self._write_wal = None
        self._undo, self._redo = deque(maxlen=max_undo), []
        self._entries, self._freezer = {}, None
        self._candidates, self._scan_round, self._scan_type, self._truncated = [], 0, "i32", False
        self._scan_size = 4
        if guard is not None:
            guard.check(self._backend, pid)
        self._handle = self._backend.open_process(pid, writable=False)

    @property
    def slot_id(self):
        return self._slot_id

    @property
    def pid(self):
        return self._pid

    @property
    def rev(self):
        with self._lock:
            return self._rev

    @property
    def inspect_only(self):
        return self._inspect_only

    @property
    def table(self):
        with self._lock:
            self._alive()
            return {
                "slot_type": self.slot_type,
                "pid": self._pid,
                "inspect_only": self._inspect_only,
                "entries": copy.deepcopy(self._entries),
            }

    @inspect_only.setter
    def inspect_only(self, value):
        if type(value) is not bool:
            raise TypeError("inspect_only must be a boolean")
        with self._lock:
            self._inspect_only = value

    def _alive(self):
        if self._closed:
            raise MemoryAccessError("Native process slot is closed")

    def _writable(self):
        self._alive()
        if self.inspect_only:
            raise PermissionError("Native process slot is inspect-only")

    def _run_in_dispatch(self, fn):
        with self._lock:
            self._alive()
            return fn()

    def _read(self, address, size):
        data = self._backend.read_bytes(self._handle, address, size)
        if len(data) != size:
            raise MemoryAccessError("Incomplete memory read")
        return data

    def _resolve(self, path, *, aliases=True):
        if not isinstance(path, str) or not path.strip():
            raise ValueError("path must be a non-empty string")
        path = path.strip()
        effective = self._entries[path]["path"] if aliases and path in self._entries else path
        match = re.fullmatch(r"(.+?)(?::([iu](?:8|16|32|64)|f32|f64|ruby_fixnum|v8_smi|bytes:[0-9]+))?", effective)
        if match is None:
            raise ValueError("Invalid native memory path")
        body, kind = match[1], match[2] or "i32"
        codec = _codec(kind)
        chain = re.fullmatch(r"\[([^\[\]]+)\](?:@(4|8))?((?:\+0[xX][0-9a-fA-F]+)+)", body)
        base = chain[1] if chain else body
        if re.fullmatch(r"0[xX][0-9a-fA-F]+", base):
            address = int(base, 16)
        else:
            module = re.fullmatch(r"([^\[\]+:]+)\+(0[xX][0-9a-fA-F]+)", base)
            if module is None:
                raise ValueError(f"Invalid native memory path: {effective}")
            modules = [m for m in self._backend.list_modules(self.pid)
                       if ntpath.basename(m.name).casefold() == ntpath.basename(module[1]).casefold()]
            if len(modules) != 1:
                raise MemoryAccessError(f"Module missing or ambiguous: {module[1]}")
            address = modules[0].base_address + int(module[2], 16)
        if chain:
            # Each offset dereferences the previous address, then adds the offset.
            width = int(chain[2]) if chain[2] else self.pointer_size
            for offset in chain[3].split("+")[1:]:
                pointer = int.from_bytes(self._read(address, width), "little")
                if pointer == 0:
                    raise MemoryAccessError("Null pointer in native memory path")
                address = pointer + int(offset, 16)
        if address <= 0 or address + codec.size > 1 << 64:
            raise MemoryAccessError("Native address outside 64-bit address space")
        return effective, address, kind

    def inspect(self, path="."):
        with self._lock:
            self._alive()
            if path == ".":
                value = {name: self.inspect(name)["value"] for name in self._entries}
                return dict(slot_id=self.slot_id, rev=self._rev, path=path, value=value)
            effective, address, kind = self._resolve(path)
            return dict(slot_id=self.slot_id, rev=self._rev, path=effective, address=address,
                        value_type=kind, value=_decode(kind, self._read(address, _codec(kind).size)))

    def inspect_many(self, paths):
        with self._lock:
            self._alive()
            values, errors = {}, {}
            for path in paths:
                try:
                    values[str(path)] = self.inspect(path)["value"]
                except (MemoryAccessError, TypeError, ValueError) as exc:
                    errors[str(path)] = str(exc)
            return dict(slot_id=self.slot_id, rev=self._rev, values=values, errors=errors)

    def describe_path(self, path="."):
        with self._lock:
            self._alive()
            result = dict(slot_id=self.slot_id, rev=self._rev, path=path, callable=False, children=[])
            if path == ".":
                result["kind"] = "container"
                result["children"] = [dict(name=name, path=name, callable=False, kind="field")
                                      for name in sorted(self._entries)]
            else:
                effective, address, kind = self._resolve(path)
                result.update(kind="field", resolved_path=effective, address=address, value_type=kind)
            return result

    def register_table_entry(self, entry):
        raw = entry.to_dict() if callable(getattr(entry, "to_dict", None)) else entry
        if not isinstance(raw, Mapping):
            raise TypeError("entry must be a Mapping or provide to_dict()")
        key = raw.get("name") or raw.get("id") or raw.get("address") or raw.get("path")
        hint = raw.get("runtime_hint") if raw.get("source_file") == "<runtime_scan>" else None
        path = raw.get("path") or hint or raw.get("address")
        if not isinstance(key, str) or not key.strip() or type(raw.get("writable", True)) is not bool:
            raise ValueError("Entry requires a string name and boolean writable")
        with self._lock:
            self._alive()
            effective, _, _ = self._resolve(path, aliases=False)
            item = {**copy.deepcopy(dict(raw)), "path": effective, "writable": raw.get("writable", True)}
            self._entries[key.strip()] = item
            return dict(slot_id=self.slot_id, key=key.strip(), entry=copy.deepcopy(item), table_size=len(self._entries))

    @property
    def audit_callback(self):
        return self._audit_callback

    def set_audit_callback(self, cb):
        if cb is not None and not callable(cb):
            raise TypeError("audit callback must be callable or None")
        with self._lock:
            self._audit_callback = cb
            freezer = self._freezer
        if freezer is not None:
            freezer.set_audit_callback(cb)

    def set_policy_callback(self, cb):
        if cb is not None and not callable(cb):
            raise TypeError("policy callback must be callable or None")
        with self._lock:
            self._policy_callback = cb

    def set_write_wal(self, wal):
        with self._lock:
            self._alive()
            self._write_wal = wal

    def _write(self, action, path, value, *, dry_run=False, record_undo=True, source=None):
        self._writable()
        effective, address, kind = self._resolve(path, aliases=action == "mutate")
        data = _encode(kind, value)
        for entry in self._entries.values():
            if not entry["writable"]:
                _, protected, protected_kind = self._resolve(entry["path"], aliases=False)
                if address < protected + _codec(protected_kind).size and protected < address + len(data):
                    raise PermissionError("Write overlaps a read-only table entry")
        payload = dict(slot_id=self.slot_id, pid=self.pid, path=path, resolved_path=effective,
                       address=address, value_type=kind, value=_decode(kind, data), dry_run=dry_run)
        if self._policy_callback is not None and not self._policy_callback(action, copy.deepcopy(payload)):
            raise PermissionError("Native write rejected by policy")
        audit = self._audit_callback
        if audit is not None:
            audit(action, {**copy.deepcopy(payload), "stage": "before"})
        ok = False
        try:
            self._writable()  # Callbacks can close the slot or revoke write permission.
            before = self._read(address, len(data))
            before_value = _decode(kind, before)
            after_value = _decode(kind, data)
            history = self._undo[-1] if action == "undo" else self._redo[-1] if action == "redo" else None
            origin = history[3] if history else source or action
            if not dry_run and not (source == "freeze" and before == data):
                if not self._handle.writable:
                    if self._guard is not None:
                        self._guard.check(self._backend, self.pid)
                    upgraded = self._backend.open_process(self.pid, writable=True)
                    try:
                        self._backend.close_process(self._handle)
                    except BaseException:
                        self._backend.close_process(upgraded)
                        raise
                    self._handle = upgraded
                wal = self._write_wal
                wal_id = wal.prepare(self, effective, address, kind, before, data, source or action) if wal else None
                try:
                    written = self._backend.write_bytes(self._handle, address, data)
                    if written is not None and written != len(data):
                        raise MemoryAccessError("Incomplete memory write")
                except Exception as exc:
                    if wal is not None:
                        wal.finish(wal_id, "failed", error=str(exc))
                    raise
                record = (f"{address:#x}:{kind}", before, data, origin, wal_id)
                if action == "mutate":
                    if record_undo:
                        self._undo.append(record)
                    self._redo.clear()
                elif action == "undo":
                    self._redo.append(self._undo.pop())
                elif action == "redo":
                    self._redo.pop()
                    self._undo.append((*history[:4], wal_id))
                self._rev += 1
                if wal is not None:
                    wal.finish(wal_id, "committed")
                    if action == "undo" and history[4] is not None:
                        wal.finish(history[4], "rolled_back")
            ok = True
            return dict(slot_id=self.slot_id, rev=self._rev, ok=True, path=effective,
                        dry_run=dry_run, command=None, result=after_value, source=origin,
                        diff={"before": before_value, "after": after_value})
        finally:
            if audit is not None:
                audit(action, {**copy.deepcopy(payload), "stage": "after", "rev": self._rev, "ok": ok})

    def mutate(self, *, path, value, command=None, args=None, expected_rev=None,
               dry_run=False, record_undo=True, effect=None, source="mutate"):
        with self._lock:
            self._writable()
            if expected_rev is not None and type(expected_rev) is not int:
                raise TypeError("expected_rev must be an integer")
            if expected_rev is not None and expected_rev != self._rev:
                raise RevisionConflictError(expected_rev, self._rev, self.slot_id)
            if type(dry_run) is not bool or type(record_undo) is not bool:
                raise TypeError("dry_run and record_undo must be booleans")
            if source not in ("mutate", "freeze"):
                raise ValueError("Invalid native mutation source")
            if command not in (None, "") or args is not None or effect is not None:
                raise ValueError("Native slots support only typed value assignments")
            return self._write("mutate", path, value, dry_run=dry_run, record_undo=record_undo, source=source)

    def _history(self, reverse):
        with self._lock:
            self._writable()
            stack = self._undo if reverse else self._redo
            key = "undone" if reverse else "redone"
            if not stack:
                return dict(slot_id=self.slot_id, rev=self._rev, ok=False, **{key: False}, diff=None)
            path, before, after = stack[-1][:3]
            kind = path.split(":", 1)[1]
            result = self._write("undo" if reverse else "redo", path, _decode(kind, before if reverse else after))
            return {**result, key: True}

    def undo(self):
        return self._history(True)

    def redo(self):
        return self._history(False)

    def commit(self):
        with self._lock:
            self._alive()
            return dict(slot_id=self.slot_id, rev=self._rev, committed=True, result=None)

    @property
    def freezer(self):
        with self._lock:
            self._alive()
            if self._freezer is None:
                self._freezer = _NativeFreezerEngine(self, audit_callback=self._audit_callback)
            return self._freezer

    def freeze_add(self, path, **kwargs):
        with self._lock:
            self._writable()
            self._resolve(path)
            freezer = self.freezer
        rule = freezer.add_freeze(path, **kwargs)
        return dict(slot_id=self.slot_id, ok=rule.last_error is None, rule=rule.to_dict())

    def freeze_remove(self, rule_id_or_path):
        with self._lock:
            self._alive()
            removed = self._freezer.remove_freeze(rule_id_or_path) if self._freezer else []
            return dict(slot_id=self.slot_id, ok=True, removed=[r.to_dict() for r in removed], count=len(removed))

    def freeze_list(self):
        with self._lock:
            self._alive()
            return self._freezer.list_rules() if self._freezer else dict(slot_id=self.slot_id, running=False, freezes=[], watches=[])

    def freeze_stop_all(self):
        with self._lock:
            freezer, self._freezer = self._freezer, None
        if freezer is not None:
            freezer.close()  # Never join a worker while holding the slot lock.

    freeze = freeze_add
    unfreeze = freeze_remove
    list_rules = freeze_list

    @staticmethod
    def _clone_candidates(items):
        out = []
        for c in items:
            cloned = dict(c)
            if isinstance(cloned.get("value"), list):
                cloned["value"] = list(cloned["value"])
            if isinstance(cloned.get("previous"), list):
                cloned["previous"] = list(cloned["previous"])
            out.append(cloned)
        return out

    @staticmethod
    def _compute_next_address(first_scanned_start, reg_start, end_pos, value_size, step):
        raw_next = max(reg_start, end_pos - (value_size - 1))
        rem = raw_next % step
        aligned_next = raw_next if rem == 0 else raw_next + (step - rem)
        return end_pos if aligned_next <= first_scanned_start else aligned_next

    @staticmethod
    def _next_valid_region_start(regions, start_index, writable_only, start_address, end_address, value_size, step):
        for region in regions[start_index:]:
            if writable_only and not region.writable:
                continue
            r_start = region.base_address
            r_end = region.base_address + region.size
            if start_address is not None:
                if r_end <= start_address:
                    continue
                if r_start < start_address:
                    r_start = start_address
            if end_address is not None:
                if r_start >= end_address:
                    continue
                if r_end > end_address:
                    r_end = end_address
            rem = r_start % step
            first_aligned = r_start if rem == 0 else r_start + (step - rem)
            if first_aligned + value_size <= r_end and (end_address is None or first_aligned < end_address):
                return r_start
        return None

    def _scan_result(self, mode, total=None, *, scanned_bytes=None, next_address=None):
        result = dict(slot_id=self.slot_id, scan_round=self._scan_round, value_type=self._scan_type,
                      mode=mode, total_matches=len(self._candidates) if total is None else total,
                      truncated=self._truncated, candidates=self._clone_candidates(self._candidates))
        if scanned_bytes is not None:
            result["scanned_bytes"] = scanned_bytes
        if next_address is not None:
            result["next_address"] = next_address
        return result

    @staticmethod
    def _find_needle_aligned(haystack, needle, base, step):
        limit = len(haystack) - len(needle)
        if limit < 0:
            return
        pos = haystack.find(needle, 0)
        while pos != -1 and pos <= limit:
            rem = (base + pos) % step
            if rem == 0:
                yield pos
                nxt = pos + step
            else:
                nxt = pos + (step - rem)
            if nxt > limit:
                break
            pos = haystack.find(needle, nxt)

    @staticmethod
    def _find_aob_aligned(data, tokens, base, step):
        n = len(tokens)
        limit = len(data) - n
        if limit < 0:
            return
        # Pick the longest contiguous literal byte run as a C-level find() anchor.
        best_off, best_len, cur_off, cur_len = -1, 0, -1, 0
        for idx, tok in enumerate(tokens):
            if tok is not None:
                if cur_off < 0:
                    cur_off, cur_len = idx, 1
                else:
                    cur_len += 1
                if cur_len > best_len:
                    best_off, best_len = cur_off, cur_len
            else:
                cur_off, cur_len = -1, 0
        if best_len == 0:
            yield from range((-base) % step, limit + 1, step)
            return
        anchor = bytes(tokens[best_off:best_off + best_len])
        checks = tuple((idx, tok) for idx, tok in enumerate(tokens)
                       if tok is not None and not (best_off <= idx < best_off + best_len))
        search_limit = limit + best_off
        hit = data.find(anchor, best_off)
        while hit != -1 and hit <= search_limit:
            pos = hit - best_off
            rem = (base + pos) % step
            if rem == 0:
                if all(data[pos + idx] == tok for idx, tok in checks):
                    yield pos
                nxt_pos = pos + step
            else:
                nxt_pos = pos + (step - rem)
            if nxt_pos > limit:
                break
            hit = data.find(anchor, nxt_pos + best_off)

    def _scan_filter(self, kind, mode, value, low, high):
        if mode == "exact":
            if value is None:
                raise ValueError("exact requires value")
            return _decode(kind, _encode(kind, value))
        if mode == "range":
            if low is None and high is None:
                raise ValueError("range requires a bound")
            for bound in (low, high):
                if bound is not None and (type(bound) not in (int, float) or not math.isfinite(bound)):
                    raise ValueError("Range bounds must be finite numbers")
            if kind.startswith("bytes:") or (low is not None and high is not None and low > high):
                raise ValueError("Invalid numeric range")
        return value

    def scan_first(self, *, value=None, value_type="i32", mode="exact", min_value=None,
                   max_value=None, pattern=None, alignment=None, max_results=None, writable_only=True,
                   ignore_case=False, max_scan_bytes=None, start_address=None, end_address=None):
        with self._lock:
            self._alive()
            if not isinstance(mode, str) or mode not in ("exact", "range", "aob", "text", "unknown"):
                raise ValueError("Invalid initial scan mode")
            if not isinstance(value_type, str):
                raise ValueError("Unsupported value_type")
            is_unknown = mode == "unknown"
            if max_scan_bytes is None:
                max_scan_bytes = self.UNKNOWN_DEFAULT_SCAN_BYTES if is_unknown else self.VALUE_DEFAULT_SCAN_BYTES
            if max_results is None:
                max_results = 5000 if is_unknown else 100000
            scan_cap = self.UNKNOWN_MAX_SCAN_BYTES if is_unknown else self.VALUE_MAX_SCAN_BYTES
            results_cap = self.UNKNOWN_MAX_RESULTS if is_unknown else self.VALUE_MAX_RESULTS
            if (type(max_scan_bytes) is not int or not 1 <= max_scan_bytes <= scan_cap
                    or type(max_results) is not int or not 1 <= max_results <= results_cap
                    or type(ignore_case) is not bool):
                raise ValueError("Invalid scan byte/candidate limit or ignore_case")
            if start_address is not None and (type(start_address) is not int or not 0 <= start_address < (1 << 64)):
                raise ValueError("Invalid start_address")
            if end_address is not None and (type(end_address) is not int or not 1 <= end_address <= (1 << 64)):
                raise ValueError("Invalid end_address")
            if start_address is not None and end_address is not None and start_address >= end_address:
                raise ValueError("start_address must be less than end_address")
            tokens = []
            text = value_type in _TEXT_ENCODINGS
            if mode == "text" and not text:
                raise ValueError("text requires utf8 or utf16le")
            if text:
                if mode not in ("exact", "text") or not isinstance(value, str) or not 1 <= len(value) <= 65536:
                    raise ValueError("Text scans require a non-empty string")
                if ignore_case and not value.isascii():
                    raise ValueError("ignore_case supports ASCII text only")
                try:
                    encoded = value.encode(_TEXT_ENCODINGS[value_type])
                except UnicodeEncodeError as exc:
                    raise ValueError("Text must encode safely") from exc
            elif ignore_case:
                raise ValueError("ignore_case requires text")
            if is_unknown and value_type not in _NUMERIC_TYPES:
                raise ValueError("unknown requires a numeric value_type")
            if mode == "aob":
                if not isinstance(pattern, str) or not pattern.split():
                    raise ValueError("aob requires a non-empty pattern")
                for token in pattern.split():
                    if not re.fullmatch(r"[0-9a-fA-F]{2}|\?\?", token):
                        raise ValueError("Invalid AOB token")
                    tokens.append(None if token == "??" else int(token, 16))
                value_type = f"bytes:{len(tokens)}"
            codec = _codec(f"bytes:{len(encoded)}" if text else value_type)
            if codec.size > 65536:
                raise ValueError("Scan values must fit within 65536 bytes")
            max_results = min(max_results, 8 * 1024 * 1024 // codec.size)
            step = (1 if mode == "aob" or text else codec.size) if alignment is None else alignment
            if type(step) is not int or step < 1 or type(writable_only) is not bool:
                raise ValueError("Invalid alignment or writable_only")
            if not text:
                value = self._scan_filter(value_type, mode, value, min_value, max_value)
            elif ignore_case:
                encoded = encoded.lower()
            exact_needles = None
            if text:
                exact_needles = (encoded,)
            elif mode == "exact":
                if value_type in ("f32", "f64"):
                    if math.isnan(value):
                        exact_needles = ()
                    elif value == 0.0:
                        exact_needles = (_encode(value_type, 0.0), _encode(value_type, -0.0))
                    else:
                        exact_needles = (_encode(value_type, value),)
                else:
                    exact_needles = (_encode(value_type, value),)
            path_type = f"bytes:{codec.size}" if text else value_type
            candidates, total, incomplete, scanned, stop = [], 0, False, 0, False
            next_address = None
            first_scanned_start = None
            chunk_size = self.SCAN_CHUNK_SIZE
            regions = list(self._backend.query_regions(self._handle))
            for reg_idx, region in enumerate(regions):
                if writable_only and not region.writable:
                    continue
                reg_start = region.base_address
                reg_end = region.base_address + region.size
                if start_address is not None:
                    if reg_end <= start_address:
                        continue
                    if reg_start < start_address:
                        reg_start = start_address
                if end_address is not None:
                    if reg_start >= end_address:
                        continue
                    if reg_end > end_address:
                        reg_end = end_address
                if first_scanned_start is None:
                    first_scanned_start = reg_start
                reg_len = reg_end - reg_start
                tail = b""
                prev_read_ok = False
                for offset in range(0, reg_len, chunk_size):
                    size = min(chunk_size, reg_len - offset, max_scan_bytes - scanned)
                    if size <= 0:
                        incomplete, stop = True, True
                        if offset > 0 and prev_read_ok:
                            cand_next = self._compute_next_address(
                                first_scanned_start, reg_start, reg_start + offset, codec.size, step
                            )
                        else:
                            cand_next = reg_start + offset
                        if cand_next + codec.size <= reg_end:
                            next_address = cand_next
                        else:
                            next_address = self._next_valid_region_start(
                                regions, reg_idx + 1, writable_only, start_address, end_address, codec.size, step
                            )
                        break
                    position = reg_start + offset
                    scanned += size
                    try:
                        block = self._read(position, size)
                    except MemoryAccessError:
                        tail, incomplete, prev_read_ok = b"", True, False
                        if position + size < reg_end and (size < min(chunk_size, reg_len - offset) or scanned >= max_scan_bytes):
                            stop = True
                            next_address = position + size
                            break
                        continue
                    prev_read_ok = True
                    segments = []
                    if tail:
                        if len(tail) + len(block) < codec.size:
                            tail = (tail + block)[-(codec.size - 1):]
                            if size < min(chunk_size, reg_len - offset):
                                incomplete, stop = True, True
                                cand_next = self._compute_next_address(
                                    first_scanned_start, reg_start, position + size, codec.size, step
                                )
                                if cand_next + codec.size <= reg_end:
                                    next_address = cand_next
                                else:
                                    next_address = self._next_valid_region_start(
                                        regions, reg_idx + 1, writable_only, start_address, end_address, codec.size, step
                                    )
                                break
                            continue
                        seam = tail + block[:codec.size - 1]
                        segments.append((seam, position - len(tail)))
                    if len(block) >= codec.size:
                        segments.append((block, position))
                    for data, base in segments:
                        if exact_needles is not None:
                            if exact_needles:
                                haystack = data.lower() if (text and ignore_case) else data
                                if len(exact_needles) == 1:
                                    positions = self._find_needle_aligned(haystack, exact_needles[0], base, step)
                                else:
                                    positions = heapq.merge(
                                        self._find_needle_aligned(haystack, exact_needles[0], base, step),
                                        self._find_needle_aligned(haystack, exact_needles[1], base, step),
                                    )
                                for index in positions:
                                    total += 1
                                    if len(candidates) < max_results:
                                        address = base + index
                                        if text:
                                            current = data[index:index + codec.size].decode(_TEXT_ENCODINGS[value_type])
                                            candidates.append(dict(path=f"{address:#x}:{path_type}", address=address,
                                                                   value_type=value_type, value=current, previous=None,
                                                                   preview=current))
                                        else:
                                            if len(exact_needles) > 1:
                                                current = _decode(value_type, data[index:index + codec.size])
                                            else:
                                                current = list(value) if isinstance(value, list) else value
                                            candidates.append(dict(path=f"{address:#x}:{path_type}", address=address,
                                                                   value_type=value_type, value=current, previous=None))
                        elif mode == "aob":
                            for index in self._find_aob_aligned(data, tokens, base, step):
                                total += 1
                                if len(candidates) < max_results:
                                    address = base + index
                                    current = list(data[index:index + codec.size])
                                    candidates.append(dict(path=f"{address:#x}:{path_type}", address=address,
                                                           value_type=value_type, value=current, previous=None))
                        elif step == codec.size and value_type in _FORMATS:
                            start_idx = (-base) % step
                            end_idx = start_idx + ((len(data) - start_idx) // step) * step
                            if end_idx > start_idx:
                                addr_cur = base + start_idx
                                for (current,) in codec.iter_unpack(memoryview(data)[start_idx:end_idx]):
                                    keep = is_unknown or _filter(mode, current, None, value, min_value, max_value, 0)
                                    if keep:
                                        total += 1
                                        if len(candidates) < max_results:
                                            candidates.append(dict(path=f"{addr_cur:#x}:{path_type}", address=addr_cur,
                                                                   value_type=value_type, value=current, previous=None))
                                        elif is_unknown:
                                            incomplete, stop = True, True
                                            next_address = addr_cur
                                            break
                                    addr_cur += step
                        elif step == codec.size and value_type in _ENCODED_INT_TYPES:
                            tag = _ENCODED_INT_TYPES[value_type][1]
                            start_idx = (-base) % step
                            end_idx = start_idx + ((len(data) - start_idx) // step) * step
                            if end_idx > start_idx:
                                addr_cur = base + start_idx
                                for (raw_val,) in codec.iter_unpack(memoryview(data)[start_idx:end_idx]):
                                    if (raw_val & 1) == tag:
                                        current = raw_val >> 1
                                        keep = is_unknown or _filter(mode, current, None, value, min_value, max_value, 0)
                                        if keep:
                                            total += 1
                                            if len(candidates) < max_results:
                                                candidates.append(dict(path=f"{addr_cur:#x}:{path_type}", address=addr_cur,
                                                                       value_type=value_type, value=current, previous=None))
                                            elif is_unknown:
                                                incomplete, stop = True, True
                                                next_address = addr_cur
                                                break
                                    addr_cur += step
                        else:
                            for index in range((-base) % step, len(data) - codec.size + 1, step):
                                try:
                                    current = _decode(value_type, data[index:index + codec.size])
                                except ValueError:
                                    continue
                                keep = is_unknown or _filter(mode, current, None, value, min_value, max_value, 0)
                                if keep:
                                    total += 1
                                    if len(candidates) < max_results:
                                        address = base + index
                                        candidates.append(dict(path=f"{address:#x}:{path_type}", address=address,
                                                               value_type=value_type, value=current, previous=None))
                                    elif is_unknown:
                                        incomplete, stop = True, True
                                        next_address = base + index
                                        break
                        if stop:
                            break
                    if codec.size > 1:
                        tail = block[-(codec.size - 1):] if len(block) >= codec.size - 1 else (tail + block)[-(codec.size - 1):]
                    else:
                        tail = b""
                    if stop or size < min(chunk_size, reg_len - offset):
                        incomplete, stop = True, True
                        if next_address is None:
                            cand_next = self._compute_next_address(
                                first_scanned_start, reg_start, position + size, codec.size, step
                            )
                            if cand_next + codec.size <= reg_end:
                                next_address = cand_next
                            else:
                                next_address = self._next_valid_region_start(
                                    regions, reg_idx + 1, writable_only, start_address, end_address, codec.size, step
                                )
                        break
                if stop:
                    break
            if next_address is not None and (
                next_address >= (1 << 64) or (end_address is not None and next_address >= end_address)
            ):
                next_address = None
            self._candidates, self._scan_round, self._truncated = candidates, 1, incomplete or total > max_results
            self._scan_type = value_type
            self._scan_size = codec.size
            return self._scan_result(mode, total, scanned_bytes=scanned, next_address=next_address)

    def scan_next(self, mode="exact", *, value=None, min_value=None, max_value=None, tolerance=1e-5):
        with self._lock:
            self._alive()
            if not self._scan_round or mode not in ("exact", "changed", "unchanged", "increased", "decreased", "range"):
                raise ValueError("Start a scan first and use a supported scan mode")
            if type(tolerance) not in (int, float) or not math.isfinite(tolerance) or tolerance < 0:
                raise ValueError("tolerance must be finite and nonnegative")
            numeric = self._scan_type in _NUMERIC_TYPES
            text = self._scan_type in _TEXT_ENCODINGS
            if not numeric and mode in ("increased", "decreased", "range"):
                raise ValueError("This value_type has no numeric ordering")
            if text:
                if mode == "exact" and (not isinstance(value, str) or not value):
                    raise ValueError("exact requires non-empty text")
            else:
                value = self._scan_filter(self._scan_type, mode, value, min_value, max_value)
            candidates = []
            for candidate in self._candidates:
                try:
                    raw = self._read(candidate["address"], self._scan_size)
                    current = raw.decode(_TEXT_ENCODINGS[self._scan_type]) if text else _decode(self._scan_type, raw)
                except (MemoryAccessError, UnicodeDecodeError, ValueError):
                    continue  # A previously readable allocation may have disappeared.
                previous = candidate["value"]
                if _filter(mode, current, previous, value, min_value, max_value, tolerance):
                    candidates.append({**candidate, "value": current, "previous": previous})
                    if text:
                        candidates[-1]["preview"] = current
            self._candidates = candidates
            self._scan_round += 1
            return self._scan_result(mode)

    def scan_reset(self):
        with self._lock:
            self._alive()
            self._candidates, self._scan_round, self._truncated = [], 0, False
            self._scan_type = "i32"
            return self._scan_result("reset")

    def scan_pointer_chains(self, target_address, **kwargs):
        from jizaihou.state.native_pointer_scan import scan_pointer_chains
        return scan_pointer_chains(self, target_address, **kwargs)

    def scan_struct(
        self,
        *,
        anchor: Mapping[str, Any] | None = None,
        from_candidates: bool = False,
        base_offset: int = 0,
        fields: Sequence[Mapping[str, Any]] = (),
        extract: Sequence[Mapping[str, Any]] = (),
        pointer_size: int | None = None,
        alignment: int | None = None,
        writable_only: bool = True,
        max_results: int = 64,
        max_scan_bytes: int | None = None,
        max_anchor_hits: int = 50000,
        start_address: int | None = None,
        end_address: int | None = None,
    ) -> dict[str, Any]:
        from jizaihou.state.native_struct_scan import scan_struct
        return scan_struct(
            self,
            anchor=anchor,
            from_candidates=from_candidates,
            base_offset=base_offset,
            fields=fields,
            extract=extract,
            pointer_size=pointer_size,
            alignment=alignment,
            writable_only=writable_only,
            max_results=max_results,
            max_scan_bytes=max_scan_bytes,
            max_anchor_hits=max_anchor_hits,
            start_address=start_address,
            end_address=end_address,
        )

    def close(self):
        with self._lock:
            self._closed = True
        self.freeze_stop_all()
        with self._lock:
            self._backend.close_process(self._handle)

    def __enter__(self):
        self._alive()
        return self

    def __exit__(self, *exc):
        self.close()
