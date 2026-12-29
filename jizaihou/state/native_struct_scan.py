"""Bounded, read-only cross-pointer compound structure scanner for NativeProcessSlot."""
from __future__ import annotations

from bisect import bisect_right
from collections.abc import Iterator, Mapping, Sequence
import copy
from dataclasses import dataclass
import heapq
import math
import re
import struct
from typing import Any

from jizaihou.backends.win32_memory import MemoryAccessError
from jizaihou.state.native_slot import (
    _ENCODED_INT_TYPES,
    _FORMATS,
    _NUMERIC_TYPES,
    _TEXT_ENCODINGS,
    _codec,
    _decode,
    _encode,
)

_MAX_ADDR_END = 1 << 64
_MIN_OFFSET = -(1 << 63)
_MAX_OFFSET = (1 << 63) - 1

MAX_FIELDS = 32
MAX_EXTRACT = 32
MAX_OFFSET_CHAIN_LEN = 5  # 1..5 offsets => at most 4 pointer dereferences.
MAX_IN_VALUES = 64
MAX_TEXT_FIELD_LEN = 4096
MAX_BYTES_FIELD_LEN = 65536
MAX_RESULTS_CAP = 50000
DEFAULT_MAX_ANCHOR_HITS = 50000
MAX_ANCHOR_HITS_CAP = 500000

_PTR_STRUCTS = {
    4: struct.Struct("<I"),
    8: struct.Struct("<Q"),
}
_INT_FIELD_TYPES = frozenset(_FORMATS) - frozenset({"f32", "f64"}) | frozenset(_ENCODED_INT_TYPES) | frozenset({"ptr"})
_FLOAT_FIELD_TYPES = frozenset({"f32", "f64"})
_PTR_COMPAT_TYPES = frozenset({"ptr", "u32", "u64"})

_ANCHOR_KEYS = frozenset({"mode", "value", "value_type", "pattern", "min_value", "max_value", "ignore_case"})
_FIELD_KEYS = frozenset({
    "name", "offset", "offsets", "pointer_size", "value_type",
    "eq", "ne", "min", "max", "in", "mask", "masked_eq",
    "readable_ptr", "writable_ptr", "non_null_ptr",
})
_EXTRACT_KEYS = frozenset({"name", "offset", "offsets", "pointer_size", "value_type"})

_BYTES_RE = re.compile(r"bytes:([1-9][0-9]*)")
_TEXT_FIELD_RE = re.compile(r"(utf8|utf16le|cstr_utf8):([1-9][0-9]*)")


class _RegionIndex:
    """Sorted region interval index for O(log R) readability and writability checks."""

    __slots__ = ("_starts", "_ends", "_writable")

    def __init__(self, regions: Sequence[Any]) -> None:
        ordered = sorted(regions, key=lambda r: r.base_address)
        self._starts = [r.base_address for r in ordered]
        self._ends = [r.base_address + r.size for r in ordered]
        self._writable = [bool(r.writable) for r in ordered]

    def find_region(self, address: int) -> tuple[int, int, bool] | None:
        if address <= 0 or not self._starts:
            return None
        idx = bisect_right(self._starts, address) - 1
        if idx >= 0 and address < self._ends[idx]:
            return (self._starts[idx], self._ends[idx], self._writable[idx])
        return None

    def is_readable(self, address: int) -> bool:
        return self.find_region(address) is not None

    def is_writable(self, address: int) -> bool:
        region = self.find_region(address)
        return region is not None and region[2]


@dataclass(frozen=True, slots=True)
class _FieldValueSpec:
    raw_type: str
    kind: str  # "scalar" | "encoded_int" | "ptr" | "bytes" | "utf8" | "utf16le" | "cstr_utf8"
    resolved_type: str
    size: int
    codec: struct.Struct | None
    encoding: str | None


@dataclass(frozen=True, slots=True)
class _CompiledFieldRule:
    offsets: tuple[int, ...]
    ptr_size: int
    ptr_struct: struct.Struct
    value_spec: _FieldValueSpec
    has_eq: bool
    eq: Any
    has_ne: bool
    ne: Any
    min_val: int | float | None
    max_val: int | float | None
    in_set: frozenset[Any] | None
    mask: int | None
    masked_eq: int | None
    readable_ptr: bool | None
    writable_ptr: bool | None
    non_null_ptr: bool | None


@dataclass(frozen=True, slots=True)
class _CompiledExtractRule:
    name: str
    offsets: tuple[int, ...]
    ptr_size: int
    ptr_struct: struct.Struct
    value_spec: _FieldValueSpec


@dataclass(frozen=True, slots=True)
class _CompiledAnchor:
    mode: str  # "exact" | "aob" | "text" | "range"
    match_size: int
    step: int
    exact_needles: tuple[bytes, ...] | None
    ignore_case: bool
    aob_tokens: tuple[int | None, ...] | None
    range_type: str | None
    range_codec: struct.Struct | None
    min_value: int | float | None
    max_value: int | float | None


def _is_strict_int(value: Any) -> bool:
    return type(value) is int


def _is_strict_bool(value: Any) -> bool:
    return type(value) is bool


def _is_strict_finite_number(value: Any) -> bool:
    return type(value) in (int, float) and math.isfinite(value)


def _is_non_string_sequence(value: Any) -> bool:
    return isinstance(value, Sequence) and not isinstance(value, (str, bytes, bytearray))


def _resolve_ptr_type(ptr_size: int) -> str:
    return "u32" if ptr_size == 4 else "u64"


def _parse_offsets(rule: Mapping[str, Any], label: str) -> tuple[int, ...]:
    has_offset = "offset" in rule
    has_offsets = "offsets" in rule
    if has_offset == has_offsets:
        raise ValueError(f"{label} must specify exactly one of 'offset' or 'offsets'")
    if has_offset:
        off = rule["offset"]
        if not _is_strict_int(off) or not _MIN_OFFSET <= off <= _MAX_OFFSET:
            raise ValueError(f"{label} offset must be a 64-bit signed integer")
        return (off,)
    raw_offsets = rule["offsets"]
    if not _is_non_string_sequence(raw_offsets) or not 1 <= len(raw_offsets) <= MAX_OFFSET_CHAIN_LEN:
        raise ValueError(f"{label} offsets must be a sequence of 1..{MAX_OFFSET_CHAIN_LEN} integers")
    parsed: list[int] = []
    for item in raw_offsets:
        if not _is_strict_int(item) or not _MIN_OFFSET <= item <= _MAX_OFFSET:
            raise ValueError(f"{label} offsets entries must be 64-bit signed integers")
        parsed.append(item)
    return tuple(parsed)


def _parse_rule_pointer_size(rule: Mapping[str, Any], default_ptr_size: int, label: str) -> int:
    raw = rule.get("pointer_size")
    if raw is None:
        return default_ptr_size
    if not _is_strict_int(raw) or raw not in (4, 8):
        raise ValueError(f"{label} pointer_size must be 4 or 8")
    return raw


def _parse_field_value_spec(raw_type: Any, ptr_size: int, label: str) -> _FieldValueSpec:
    if not isinstance(raw_type, str) or not raw_type:
        raise ValueError(f"{label} value_type must be a non-empty string")
    if raw_type == "ptr":
        resolved = _resolve_ptr_type(ptr_size)
        return _FieldValueSpec(
            raw_type="ptr",
            kind="ptr",
            resolved_type=resolved,
            size=ptr_size,
            codec=_PTR_STRUCTS[ptr_size],
            encoding=None,
        )
    if raw_type in _FORMATS:
        codec = _codec(raw_type)
        return _FieldValueSpec(
            raw_type=raw_type,
            kind="scalar",
            resolved_type=raw_type,
            size=codec.size,
            codec=codec,
            encoding=None,
        )
    if raw_type in _ENCODED_INT_TYPES:
        codec = _codec(raw_type)
        return _FieldValueSpec(
            raw_type=raw_type,
            kind="encoded_int",
            resolved_type=raw_type,
            size=codec.size,
            codec=codec,
            encoding=None,
        )
    m_bytes = _BYTES_RE.fullmatch(raw_type)
    if m_bytes is not None:
        size = int(m_bytes.group(1))
        if not 1 <= size <= MAX_BYTES_FIELD_LEN:
            raise ValueError(f"{label} bytes:N length must be in 1..{MAX_BYTES_FIELD_LEN}")
        return _FieldValueSpec(
            raw_type=raw_type,
            kind="bytes",
            resolved_type=raw_type,
            size=size,
            codec=None,
            encoding=None,
        )
    m_text = _TEXT_FIELD_RE.fullmatch(raw_type)
    if m_text is not None:
        kind = m_text.group(1)
        size = int(m_text.group(2))
        if not 1 <= size <= MAX_TEXT_FIELD_LEN:
            raise ValueError(f"{label} {kind}:N length must be in 1..{MAX_TEXT_FIELD_LEN}")
        if kind == "utf16le" and size % 2 != 0:
            raise ValueError(f"{label} utf16le:N requires an even byte length in 2..{MAX_TEXT_FIELD_LEN}")
        encoding = "utf-16le" if kind == "utf16le" else "utf-8"
        return _FieldValueSpec(
            raw_type=raw_type,
            kind=kind,
            resolved_type=raw_type,
            size=size,
            codec=None,
            encoding=encoding,
        )
    raise ValueError(f"{label} has unsupported value_type: {raw_type!r}")


def _validate_typed_literal(spec: _FieldValueSpec, value: Any, label: str) -> Any:
    if spec.kind == "bytes":
        if isinstance(value, (bytes, bytearray)):
            if len(value) != spec.size:
                raise ValueError(f"{label} must have length {spec.size}")
            return list(value)
        if isinstance(value, list) and len(value) == spec.size and all(
            _is_strict_int(v) and 0 <= v <= 255 for v in value
        ):
            return list(value)
        raise ValueError(f"{label} must be bytes or list of {spec.size} byte integers")
    if spec.kind in ("utf8", "utf16le", "cstr_utf8"):
        if not isinstance(value, str):
            raise ValueError(f"{label} must be a string for {spec.raw_type}")
        return value
    if spec.resolved_type in _FLOAT_FIELD_TYPES:
        if not _is_strict_finite_number(value):
            raise ValueError(f"{label} must be a finite number for {spec.raw_type}")
        if spec.resolved_type == "f32" and spec.codec is not None:
            try:
                return spec.codec.unpack(spec.codec.pack(value))[0]
            except (struct.error, OverflowError) as exc:
                raise ValueError(f"{label} does not fit f32") from exc
        return float(value)
    # Integer / encoded_int / ptr.
    if not _is_strict_int(value):
        raise ValueError(f"{label} must be an integer for {spec.raw_type}")
    return value


def _compile_field_rules(
    fields: Sequence[Mapping[str, Any]],
    default_ptr_size: int,
) -> tuple[_CompiledFieldRule, ...]:
    if not _is_non_string_sequence(fields):
        raise ValueError("fields must be a sequence of rule mappings")
    if len(fields) > MAX_FIELDS:
        raise ValueError(f"fields supports at most {MAX_FIELDS} rules")
    compiled: list[_CompiledFieldRule] = []
    for idx, rule in enumerate(fields):
        label = f"fields[{idx}]"
        if not isinstance(rule, Mapping):
            raise ValueError(f"{label} must be a mapping")
        unknown = set(rule) - _FIELD_KEYS
        if unknown:
            raise ValueError(f"{label} has unsupported keys: {sorted(unknown)}")
        if "name" in rule and (not isinstance(rule["name"], str) or not rule["name"].strip()):
            raise ValueError(f"{label} name must be a non-empty string")
        offsets = _parse_offsets(rule, label)
        rule_ptr_size = _parse_rule_pointer_size(rule, default_ptr_size, label)
        has_ptr_pred = any(k in rule for k in ("readable_ptr", "writable_ptr", "non_null_ptr"))
        if "value_type" in rule:
            raw_vt = rule["value_type"]
        else:
            raw_vt = "ptr" if has_ptr_pred else "i32"
        spec = _parse_field_value_spec(raw_vt, rule_ptr_size, label)
        is_numeric = spec.kind in ("scalar", "encoded_int", "ptr")
        is_int_like = spec.raw_type in _INT_FIELD_TYPES
        is_ptr_compat = spec.raw_type in _PTR_COMPAT_TYPES

        has_eq = "eq" in rule
        eq_val = _validate_typed_literal(spec, rule["eq"], f"{label}.eq") if has_eq else None
        has_ne = "ne" in rule
        ne_val = _validate_typed_literal(spec, rule["ne"], f"{label}.ne") if has_ne else None

        min_val = None
        max_val = None
        if "min" in rule or "max" in rule:
            if not is_numeric:
                raise ValueError(f"{label} min/max requires a numeric value_type")
            if "min" in rule:
                raw_min = rule["min"]
                if not _is_strict_finite_number(raw_min):
                    raise ValueError(f"{label}.min must be a finite number")
                min_val = raw_min
            if "max" in rule:
                raw_max = rule["max"]
                if not _is_strict_finite_number(raw_max):
                    raise ValueError(f"{label}.max must be a finite number")
                max_val = raw_max
            if min_val is not None and max_val is not None and min_val > max_val:
                raise ValueError(f"{label} min must be <= max")

        in_set = None
        if "in" in rule:
            raw_in = rule["in"]
            if not _is_non_string_sequence(raw_in) or not 1 <= len(raw_in) <= MAX_IN_VALUES:
                raise ValueError(f"{label}.in must be a sequence of 1..{MAX_IN_VALUES} values")
            items = [_validate_typed_literal(spec, item, f"{label}.in") for item in raw_in]
            if spec.kind == "bytes":
                in_set = frozenset(tuple(item) for item in items)
            else:
                in_set = frozenset(items)

        has_mask = "mask" in rule
        has_masked_eq = "masked_eq" in rule
        if has_mask != has_masked_eq:
            raise ValueError(f"{label} requires both mask and masked_eq together")
        mask_val = None
        masked_eq_val = None
        if has_mask:
            if not is_int_like:
                raise ValueError(f"{label} mask/masked_eq requires an integer value_type")
            raw_mask = rule["mask"]
            raw_meq = rule["masked_eq"]
            if not _is_strict_int(raw_mask) or raw_mask < 0:
                raise ValueError(f"{label}.mask must be a non-negative integer")
            if not _is_strict_int(raw_meq):
                raise ValueError(f"{label}.masked_eq must be an integer")
            mask_val = raw_mask
            masked_eq_val = raw_meq

        readable_ptr = None
        writable_ptr = None
        non_null_ptr = None
        if has_ptr_pred:
            if not is_ptr_compat:
                raise ValueError(f"{label} pointer predicates require value_type in ('ptr', 'u32', 'u64')")
            if "readable_ptr" in rule:
                if not _is_strict_bool(rule["readable_ptr"]):
                    raise ValueError(f"{label}.readable_ptr must be a boolean")
                readable_ptr = rule["readable_ptr"]
            if "writable_ptr" in rule:
                if not _is_strict_bool(rule["writable_ptr"]):
                    raise ValueError(f"{label}.writable_ptr must be a boolean")
                writable_ptr = rule["writable_ptr"]
            if "non_null_ptr" in rule:
                if not _is_strict_bool(rule["non_null_ptr"]):
                    raise ValueError(f"{label}.non_null_ptr must be a boolean")
                non_null_ptr = rule["non_null_ptr"]

        compiled.append(
            _CompiledFieldRule(
                offsets=offsets,
                ptr_size=rule_ptr_size,
                ptr_struct=_PTR_STRUCTS[rule_ptr_size],
                value_spec=spec,
                has_eq=has_eq,
                eq=eq_val,
                has_ne=has_ne,
                ne=ne_val,
                min_val=min_val,
                max_val=max_val,
                in_set=in_set,
                mask=mask_val,
                masked_eq=masked_eq_val,
                readable_ptr=readable_ptr,
                writable_ptr=writable_ptr,
                non_null_ptr=non_null_ptr,
            )
        )
    return tuple(compiled)


def _compile_extract_rules(
    extract: Sequence[Mapping[str, Any]],
    default_ptr_size: int,
) -> tuple[_CompiledExtractRule, ...]:
    if not _is_non_string_sequence(extract):
        raise ValueError("extract must be a sequence of rule mappings")
    if len(extract) > MAX_EXTRACT:
        raise ValueError(f"extract supports at most {MAX_EXTRACT} rules")
    compiled: list[_CompiledExtractRule] = []
    seen_names: set[str] = set()
    for idx, rule in enumerate(extract):
        label = f"extract[{idx}]"
        if not isinstance(rule, Mapping):
            raise ValueError(f"{label} must be a mapping")
        unknown = set(rule) - _EXTRACT_KEYS
        if unknown:
            raise ValueError(f"{label} has unsupported keys: {sorted(unknown)}")
        raw_name = rule.get("name")
        if not isinstance(raw_name, str) or not raw_name.strip():
            raise ValueError(f"{label} requires a non-empty string name")
        name = raw_name.strip()
        if name in seen_names:
            raise ValueError(f"Duplicate extract field name: {name!r}")
        seen_names.add(name)
        offsets = _parse_offsets(rule, label)
        rule_ptr_size = _parse_rule_pointer_size(rule, default_ptr_size, label)
        raw_vt = rule["value_type"] if "value_type" in rule else "i32"
        spec = _parse_field_value_spec(raw_vt, rule_ptr_size, label)
        compiled.append(
            _CompiledExtractRule(
                name=name,
                offsets=offsets,
                ptr_size=rule_ptr_size,
                ptr_struct=_PTR_STRUCTS[rule_ptr_size],
                value_spec=spec,
            )
        )
    return tuple(compiled)


def _compile_anchor(
    anchor: Mapping[str, Any],
    *,
    ptr_size: int,
    alignment: int | None,
) -> _CompiledAnchor:
    if not isinstance(anchor, Mapping):
        raise ValueError("anchor must be a mapping")
    unknown = set(anchor) - _ANCHOR_KEYS
    if unknown:
        raise ValueError(f"anchor has unsupported keys: {sorted(unknown)}")
    mode = anchor.get("mode", "exact")
    if not isinstance(mode, str) or mode not in ("exact", "aob", "text", "range"):
        raise ValueError("anchor mode must be one of 'exact', 'aob', 'text', 'range'")
    ignore_case = anchor.get("ignore_case", False)
    if not _is_strict_bool(ignore_case):
        raise ValueError("anchor ignore_case must be a boolean")

    if mode == "aob":
        if anchor.get("value") is not None or anchor.get("min_value") is not None or anchor.get("max_value") is not None:
            raise ValueError("aob anchor does not accept value/min_value/max_value")
        if ignore_case:
            raise ValueError("ignore_case requires text anchor")
        pattern = anchor.get("pattern")
        if not isinstance(pattern, str) or not pattern.split():
            raise ValueError("aob anchor requires a non-empty pattern")
        tokens: list[int | None] = []
        for token in pattern.split():
            if not re.fullmatch(r"[0-9a-fA-F]{2}|\?\?", token):
                raise ValueError("Invalid AOB token")
            tokens.append(None if token == "??" else int(token, 16))
        if len(tokens) > MAX_BYTES_FIELD_LEN:
            raise ValueError(f"aob pattern must fit within {MAX_BYTES_FIELD_LEN} bytes")
        raw_vt = anchor.get("value_type")
        if raw_vt is not None and raw_vt != f"bytes:{len(tokens)}":
            raise ValueError("aob anchor value_type must match pattern length or be omitted")
        step = 1 if alignment is None else alignment
        return _CompiledAnchor(
            mode="aob",
            match_size=len(tokens),
            step=step,
            exact_needles=None,
            ignore_case=False,
            aob_tokens=tuple(tokens),
            range_type=None,
            range_codec=None,
            min_value=None,
            max_value=None,
        )

    if mode == "text":
        if anchor.get("pattern") is not None or anchor.get("min_value") is not None or anchor.get("max_value") is not None:
            raise ValueError("text anchor does not accept pattern/min_value/max_value")
        raw_vt = anchor.get("value_type", "utf8")
        if not isinstance(raw_vt, str) or raw_vt not in _TEXT_ENCODINGS:
            raise ValueError("text anchor requires value_type 'utf8' or 'utf16le'")
        text_val = anchor.get("value")
        if not isinstance(text_val, str) or not 1 <= len(text_val) <= MAX_BYTES_FIELD_LEN:
            raise ValueError("text anchor requires a non-empty string value")
        if ignore_case and not text_val.isascii():
            raise ValueError("ignore_case supports ASCII text only")
        try:
            encoded = text_val.encode(_TEXT_ENCODINGS[raw_vt])
        except UnicodeEncodeError as exc:
            raise ValueError("Text anchor value must encode safely") from exc
        if len(encoded) > MAX_BYTES_FIELD_LEN:
            raise ValueError(f"Encoded text anchor must fit within {MAX_BYTES_FIELD_LEN} bytes")
        if ignore_case:
            encoded = encoded.lower()
        step = 1 if alignment is None else alignment
        return _CompiledAnchor(
            mode="text",
            match_size=len(encoded),
            step=step,
            exact_needles=(encoded,),
            ignore_case=ignore_case,
            aob_tokens=None,
            range_type=None,
            range_codec=None,
            min_value=None,
            max_value=None,
        )

    if mode == "exact":
        if anchor.get("pattern") is not None or anchor.get("min_value") is not None or anchor.get("max_value") is not None:
            raise ValueError("exact anchor does not accept pattern/min_value/max_value")
        raw_vt = anchor.get("value_type", "i32")
        if not isinstance(raw_vt, str):
            raise ValueError("anchor value_type must be a string")
        if raw_vt in _TEXT_ENCODINGS:
            text_val = anchor.get("value")
            if not isinstance(text_val, str) or not 1 <= len(text_val) <= MAX_BYTES_FIELD_LEN:
                raise ValueError("Text anchor requires a non-empty string value")
            if ignore_case and not text_val.isascii():
                raise ValueError("ignore_case supports ASCII text only")
            try:
                encoded = text_val.encode(_TEXT_ENCODINGS[raw_vt])
            except UnicodeEncodeError as exc:
                raise ValueError("Text anchor value must encode safely") from exc
            if len(encoded) > MAX_BYTES_FIELD_LEN:
                raise ValueError(f"Encoded text anchor must fit within {MAX_BYTES_FIELD_LEN} bytes")
            if ignore_case:
                encoded = encoded.lower()
            step = 1 if alignment is None else alignment
            return _CompiledAnchor(
                mode="text",
                match_size=len(encoded),
                step=step,
                exact_needles=(encoded,),
                ignore_case=ignore_case,
                aob_tokens=None,
                range_type=None,
                range_codec=None,
                min_value=None,
                max_value=None,
            )
        if ignore_case:
            raise ValueError("ignore_case requires text anchor")
        resolved_vt = _resolve_ptr_type(ptr_size) if raw_vt == "ptr" else raw_vt
        codec = _codec(resolved_vt)
        if codec.size > MAX_BYTES_FIELD_LEN:
            raise ValueError(f"Anchor value must fit within {MAX_BYTES_FIELD_LEN} bytes")
        raw_val = anchor.get("value")
        if raw_val is None:
            raise ValueError("exact anchor requires value")
        try:
            packed = _encode(resolved_vt, raw_val)
        except TypeError as exc:
            raise ValueError(str(exc)) from exc
        if resolved_vt in _FLOAT_FIELD_TYPES:
            if math.isnan(raw_val):
                needles: tuple[bytes, ...] = ()
            elif raw_val == 0.0:
                needles = (_encode(resolved_vt, 0.0), _encode(resolved_vt, -0.0))
            else:
                needles = (packed,)
        else:
            needles = (packed,)
        step = codec.size if alignment is None else alignment
        return _CompiledAnchor(
            mode="exact",
            match_size=codec.size,
            step=step,
            exact_needles=needles,
            ignore_case=False,
            aob_tokens=None,
            range_type=None,
            range_codec=None,
            min_value=None,
            max_value=None,
        )

    # mode == "range"
    if anchor.get("value") is not None or anchor.get("pattern") is not None:
        raise ValueError("range anchor does not accept value or pattern")
    if ignore_case:
        raise ValueError("ignore_case requires text anchor")
    raw_vt = anchor.get("value_type", "i32")
    if not isinstance(raw_vt, str):
        raise ValueError("anchor value_type must be a string")
    resolved_vt = _resolve_ptr_type(ptr_size) if raw_vt == "ptr" else raw_vt
    if resolved_vt not in _NUMERIC_TYPES:
        raise ValueError("range anchor requires a numeric value_type")
    low = anchor.get("min_value")
    high = anchor.get("max_value")
    if low is None and high is None:
        raise ValueError("range anchor requires min_value and/or max_value")
    for bound in (low, high):
        if bound is not None and not _is_strict_finite_number(bound):
            raise ValueError("range anchor bounds must be finite numbers")
    if low is not None and high is not None and low > high:
        raise ValueError("range anchor min_value must be <= max_value")
    codec = _codec(resolved_vt)
    step = codec.size if alignment is None else alignment
    return _CompiledAnchor(
        mode="range",
        match_size=codec.size,
        step=step,
        exact_needles=None,
        ignore_case=False,
        aob_tokens=None,
        range_type=resolved_vt,
        range_codec=codec,
        min_value=low,
        max_value=high,
    )


def _resolve_field_address(
    slot: Any,
    region_index: _RegionIndex,
    struct_addr: int,
    offsets: tuple[int, ...],
    ptr_size: int,
    ptr_struct: struct.Struct,
) -> int:
    cur = struct_addr
    for hop in offsets[:-1]:
        ptr_addr = cur + hop
        if ptr_addr <= 0 or ptr_addr + ptr_size > _MAX_ADDR_END:
            raise MemoryAccessError("Pointer slot address outside 64-bit address space")
        if not region_index.is_readable(ptr_addr):
            raise MemoryAccessError(f"Unreadable pointer slot at {ptr_addr:#x}")
        raw_ptr = slot._read(ptr_addr, ptr_size)
        cur = ptr_struct.unpack(raw_ptr)[0]
        if cur == 0:
            raise MemoryAccessError(f"Null pointer at {ptr_addr:#x}")
    final_addr = cur + offsets[-1]
    if final_addr <= 0 or final_addr >= _MAX_ADDR_END:
        raise MemoryAccessError("Target field address outside 64-bit address space")
    return final_addr


def _read_cstr_utf8(slot: Any, region_index: _RegionIndex, address: int, max_len: int) -> str:
    if address <= 0 or address >= _MAX_ADDR_END:
        raise MemoryAccessError("C-string address outside 64-bit address space")
    region = region_index.find_region(address)
    if region is None:
        raise MemoryAccessError(f"Unreadable memory at {address:#x}")
    chunks: list[bytes] = []
    remaining = max_len
    cursor = address
    first = True
    while remaining > 0:
        reg = region if first else region_index.find_region(cursor)
        if reg is None:
            break
        take = min(remaining, reg[1] - cursor)
        if take <= 0:
            break
        try:
            chunk = slot._read(cursor, take)
        except MemoryAccessError:
            if first:
                raise
            break
        first = False
        nul_idx = chunk.find(0)
        if nul_idx != -1:
            chunks.append(chunk[:nul_idx])
            break
        chunks.append(chunk)
        cursor += take
        remaining -= take
    return b"".join(chunks).decode("utf-8")


def _read_and_decode(
    slot: Any,
    region_index: _RegionIndex,
    address: int,
    spec: _FieldValueSpec,
) -> Any:
    if spec.kind == "cstr_utf8":
        return _read_cstr_utf8(slot, region_index, address, spec.size)
    if address <= 0 or address + spec.size > _MAX_ADDR_END:
        raise MemoryAccessError("Field read outside 64-bit address space")
    if not region_index.is_readable(address):
        raise MemoryAccessError(f"Unreadable memory at {address:#x}")
    raw = slot._read(address, spec.size)
    if spec.kind == "ptr":
        assert spec.codec is not None
        return spec.codec.unpack(raw)[0]
    if spec.kind == "scalar":
        assert spec.codec is not None
        return spec.codec.unpack(raw)[0]
    if spec.kind == "encoded_int":
        return _decode(spec.resolved_type, raw)
    if spec.kind == "bytes":
        return list(raw)
    # Fixed-length utf8 / utf16le.
    assert spec.encoding is not None
    return raw.decode(spec.encoding)


def _matches_field(val: Any, rule: _CompiledFieldRule, region_index: _RegionIndex) -> bool:
    if rule.has_eq and val != rule.eq:
        return False
    if rule.has_ne and val == rule.ne:
        return False
    if rule.min_val is not None or rule.max_val is not None:
        if isinstance(val, float) and math.isnan(val):
            return False
        if rule.min_val is not None and val < rule.min_val:
            return False
        if rule.max_val is not None and val > rule.max_val:
            return False
    if rule.in_set is not None:
        key = tuple(val) if rule.value_spec.kind == "bytes" else val
        if key not in rule.in_set:
            return False
    if rule.mask is not None:
        if (val & rule.mask) != rule.masked_eq:
            return False
    if rule.non_null_ptr is not None:
        if (val != 0) != rule.non_null_ptr:
            return False
    if rule.readable_ptr is not None:
        if region_index.is_readable(val) != rule.readable_ptr:
            return False
    if rule.writable_ptr is not None:
        if region_index.is_writable(val) != rule.writable_ptr:
            return False
    return True


def _evaluate_fields(
    slot: Any,
    region_index: _RegionIndex,
    struct_addr: int,
    rules: tuple[_CompiledFieldRule, ...],
) -> bool:
    for rule in rules:
        try:
            addr = _resolve_field_address(
                slot, region_index, struct_addr, rule.offsets, rule.ptr_size, rule.ptr_struct
            )
            val = _read_and_decode(slot, region_index, addr, rule.value_spec)
        except (MemoryAccessError, ValueError, UnicodeDecodeError):
            return False
        if not _matches_field(val, rule, region_index):
            return False
    return True


def _evaluate_extracts(
    slot: Any,
    region_index: _RegionIndex,
    struct_addr: int,
    rules: tuple[_CompiledExtractRule, ...],
) -> tuple[dict[str, Any], dict[str, str]]:
    extracted: dict[str, Any] = {}
    errors: dict[str, str] = {}
    for rule in rules:
        try:
            addr = _resolve_field_address(
                slot, region_index, struct_addr, rule.offsets, rule.ptr_size, rule.ptr_struct
            )
            extracted[rule.name] = _read_and_decode(slot, region_index, addr, rule.value_spec)
        except (MemoryAccessError, ValueError, UnicodeDecodeError) as exc:
            extracted[rule.name] = None
            errors[rule.name] = str(exc)
    return extracted, errors


def _iter_anchor_hits(
    slot: Any,
    anchor: _CompiledAnchor,
    data: bytes,
    base: int,
) -> Iterator[int]:
    step = anchor.step
    if anchor.exact_needles is not None:
        if not anchor.exact_needles:
            return
        haystack = data.lower() if anchor.ignore_case else data
        if len(anchor.exact_needles) == 1:
            for index in slot._find_needle_aligned(haystack, anchor.exact_needles[0], base, step):
                yield base + index
        else:
            for index in heapq.merge(
                slot._find_needle_aligned(haystack, anchor.exact_needles[0], base, step),
                slot._find_needle_aligned(haystack, anchor.exact_needles[1], base, step),
            ):
                yield base + index
        return

    if anchor.mode == "aob":
        assert anchor.aob_tokens is not None
        for index in slot._find_aob_aligned(data, anchor.aob_tokens, base, step):
            yield base + index
        return

    # mode == "range"
    assert anchor.range_type is not None and anchor.range_codec is not None
    codec = anchor.range_codec
    low = anchor.min_value
    high = anchor.max_value
    rt = anchor.range_type
    if step == codec.size and rt in _FORMATS:
        start_idx = (-base) % step
        end_idx = start_idx + ((len(data) - start_idx) // step) * step
        if end_idx > start_idx:
            addr_cur = base + start_idx
            for (current,) in codec.iter_unpack(memoryview(data)[start_idx:end_idx]):
                if (low is None or current >= low) and (high is None or current <= high):
                    yield addr_cur
                addr_cur += step
        return
    if step == codec.size and rt in _ENCODED_INT_TYPES:
        tag = _ENCODED_INT_TYPES[rt][1]
        start_idx = (-base) % step
        end_idx = start_idx + ((len(data) - start_idx) // step) * step
        if end_idx > start_idx:
            addr_cur = base + start_idx
            for (raw_val,) in codec.iter_unpack(memoryview(data)[start_idx:end_idx]):
                if (raw_val & 1) == tag:
                    current = raw_val >> 1
                    if (low is None or current >= low) and (high is None or current <= high):
                        yield addr_cur
                addr_cur += step
        return
    for index in range((-base) % step, len(data) - codec.size + 1, step):
        try:
            current = _decode(rt, data[index:index + codec.size])
        except ValueError:
            continue
        if (low is None or current >= low) and (high is None or current <= high):
            yield base + index


def scan_struct(
    slot: Any,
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
    max_anchor_hits: int = DEFAULT_MAX_ANCHOR_HITS,
    start_address: int | None = None,
    end_address: int | None = None,
) -> dict[str, Any]:
    """Scan native process memory for compound structures with multi-hop pointer assertions."""
    if not _is_strict_bool(from_candidates):
        raise ValueError("from_candidates must be a boolean")
    if from_candidates:
        if anchor is not None:
            raise ValueError("anchor cannot be specified when from_candidates=True")
    else:
        if not isinstance(anchor, Mapping):
            raise ValueError("anchor must be a mapping when from_candidates=False")
    if not _is_strict_int(base_offset) or not _MIN_OFFSET <= base_offset <= _MAX_OFFSET:
        raise ValueError("base_offset must be a 64-bit signed integer")
    ptr_size = slot.pointer_size if pointer_size is None else pointer_size
    if not _is_strict_int(ptr_size) or ptr_size not in (4, 8):
        raise ValueError("pointer_size must be 4 or 8")
    if alignment is not None and (not _is_strict_int(alignment) or alignment < 1):
        raise ValueError("alignment must be a positive integer")
    if not _is_strict_bool(writable_only):
        raise ValueError("writable_only must be a boolean")
    if not _is_strict_int(max_results) or not 1 <= max_results <= MAX_RESULTS_CAP:
        raise ValueError(f"max_results must be an integer in 1..{MAX_RESULTS_CAP}")
    if max_scan_bytes is None:
        effective_max_scan_bytes = slot.VALUE_DEFAULT_SCAN_BYTES
    else:
        if not _is_strict_int(max_scan_bytes) or not 1 <= max_scan_bytes <= slot.VALUE_MAX_SCAN_BYTES:
            raise ValueError(f"max_scan_bytes must be an integer in 1..{slot.VALUE_MAX_SCAN_BYTES}")
        effective_max_scan_bytes = max_scan_bytes
    if not _is_strict_int(max_anchor_hits) or not 1 <= max_anchor_hits <= MAX_ANCHOR_HITS_CAP:
        raise ValueError(f"max_anchor_hits must be an integer in 1..{MAX_ANCHOR_HITS_CAP}")
    if start_address is not None and (not _is_strict_int(start_address) or not 0 <= start_address < _MAX_ADDR_END):
        raise ValueError("Invalid start_address")
    if end_address is not None and (not _is_strict_int(end_address) or not 1 <= end_address <= _MAX_ADDR_END):
        raise ValueError("Invalid end_address")
    if start_address is not None and end_address is not None and start_address >= end_address:
        raise ValueError("start_address must be less than end_address")

    compiled_fields = _compile_field_rules(fields, ptr_size)
    compiled_extract = _compile_extract_rules(extract, ptr_size)
    compiled_anchor = (
        None
        if from_candidates
        else _compile_anchor(anchor, ptr_size=ptr_size, alignment=alignment)  # type: ignore[arg-type]
    )

    path_suffix = f"u{ptr_size * 8}"
    with slot._lock:
        slot._alive()
        if from_candidates and not slot._scan_round:
            raise ValueError("Start a scan first before using from_candidates=True")

        regions = list(slot._backend.query_regions(slot._handle))
        region_index = _RegionIndex(regions)

        matches: list[dict[str, Any]] = []
        seen_struct_addrs: set[int] = set()
        inspected_anchors = 0
        scanned_bytes = 0
        incomplete = False
        next_address: int | None = None

        if from_candidates:
            for cand in slot._candidates:
                hit_addr = cand.get("address")
                if not _is_strict_int(hit_addr) or hit_addr <= 0:
                    continue
                if start_address is not None and hit_addr < start_address:
                    continue
                if end_address is not None and hit_addr >= end_address:
                    continue
                if alignment is not None and (hit_addr % alignment) != 0:
                    continue
                if inspected_anchors >= max_anchor_hits:
                    incomplete = True
                    break
                inspected_anchors += 1
                struct_addr = hit_addr + base_offset
                if struct_addr <= 0 or struct_addr + ptr_size > _MAX_ADDR_END:
                    continue
                if struct_addr in seen_struct_addrs:
                    continue
                seen_struct_addrs.add(struct_addr)
                if not _evaluate_fields(slot, region_index, struct_addr, compiled_fields):
                    continue
                if len(matches) >= max_results:
                    incomplete = True
                    break
                extracted, extract_errors = _evaluate_extracts(slot, region_index, struct_addr, compiled_extract)
                item: dict[str, Any] = {
                    "path": f"{struct_addr:#x}:{path_suffix}",
                    "address": struct_addr,
                    "anchor_address": hit_addr,
                    "value_type": "struct",
                    "fields": extracted,
                }
                if extract_errors:
                    item["extract_errors"] = extract_errors
                matches.append(item)
        else:
            assert compiled_anchor is not None
            match_size = compiled_anchor.match_size
            step = compiled_anchor.step
            chunk_size = slot.SCAN_CHUNK_SIZE
            first_scanned_start: int | None = None
            stop = False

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
                    size = min(chunk_size, reg_len - offset, effective_max_scan_bytes - scanned_bytes)
                    if size <= 0:
                        incomplete, stop = True, True
                        if offset > 0 and prev_read_ok:
                            cand_next = slot._compute_next_address(
                                first_scanned_start, reg_start, reg_start + offset, match_size, step
                            )
                        else:
                            cand_next = reg_start + offset
                        if cand_next + match_size <= reg_end:
                            next_address = cand_next
                        else:
                            next_address = slot._next_valid_region_start(
                                regions, reg_idx + 1, writable_only, start_address, end_address, match_size, step
                            )
                        break
                    position = reg_start + offset
                    scanned_bytes += size
                    try:
                        block = slot._read(position, size)
                    except MemoryAccessError:
                        tail, incomplete, prev_read_ok = b"", True, False
                        if position + size < reg_end and (
                            size < min(chunk_size, reg_len - offset) or scanned_bytes >= effective_max_scan_bytes
                        ):
                            stop = True
                            next_address = position + size
                            break
                        continue
                    prev_read_ok = True
                    segments: list[tuple[bytes, int]] = []
                    if tail:
                        if len(tail) + len(block) < match_size:
                            tail = (tail + block)[-(match_size - 1):]
                            if size < min(chunk_size, reg_len - offset):
                                incomplete, stop = True, True
                                cand_next = slot._compute_next_address(
                                    first_scanned_start, reg_start, position + size, match_size, step
                                )
                                if cand_next + match_size <= reg_end:
                                    next_address = cand_next
                                else:
                                    next_address = slot._next_valid_region_start(
                                        regions, reg_idx + 1, writable_only, start_address, end_address,
                                        match_size, step,
                                    )
                                break
                            continue
                        seam = tail + block[:match_size - 1]
                        segments.append((seam, position - len(tail)))
                    if len(block) >= match_size:
                        segments.append((block, position))

                    for data, base in segments:
                        for hit_addr in _iter_anchor_hits(slot, compiled_anchor, data, base):
                            if inspected_anchors >= max_anchor_hits:
                                incomplete, stop = True, True
                                next_address = hit_addr
                                break
                            inspected_anchors += 1
                            struct_addr = hit_addr + base_offset
                            if struct_addr <= 0 or struct_addr + ptr_size > _MAX_ADDR_END:
                                continue
                            if struct_addr in seen_struct_addrs:
                                continue
                            seen_struct_addrs.add(struct_addr)
                            if not _evaluate_fields(slot, region_index, struct_addr, compiled_fields):
                                continue
                            if len(matches) >= max_results:
                                incomplete, stop = True, True
                                next_address = hit_addr
                                break
                            extracted, extract_errors = _evaluate_extracts(
                                slot, region_index, struct_addr, compiled_extract
                            )
                            item = {
                                "path": f"{struct_addr:#x}:{path_suffix}",
                                "address": struct_addr,
                                "anchor_address": hit_addr,
                                "value_type": "struct",
                                "fields": extracted,
                            }
                            if extract_errors:
                                item["extract_errors"] = extract_errors
                            matches.append(item)
                        if stop:
                            break

                    if match_size > 1:
                        tail = (
                            block[-(match_size - 1):]
                            if len(block) >= match_size - 1
                            else (tail + block)[-(match_size - 1):]
                        )
                    else:
                        tail = b""

                    if stop or size < min(chunk_size, reg_len - offset):
                        incomplete, stop = True, True
                        if next_address is None:
                            cand_next = slot._compute_next_address(
                                first_scanned_start, reg_start, position + size, match_size, step
                            )
                            if cand_next + match_size <= reg_end:
                                next_address = cand_next
                            else:
                                next_address = slot._next_valid_region_start(
                                    regions, reg_idx + 1, writable_only, start_address, end_address, match_size, step
                                )
                        break
                if stop:
                    break

            if next_address is not None and (
                next_address >= _MAX_ADDR_END or (end_address is not None and next_address >= end_address)
            ):
                next_address = None

        slot._candidates = matches
        slot._scan_round = slot._scan_round + 1 if from_candidates else 1
        slot._scan_type = _resolve_ptr_type(ptr_size)
        slot._scan_size = ptr_size
        slot._truncated = incomplete

        return {
            "slot_id": slot.slot_id,
            "scan_round": slot._scan_round,
            "value_type": "struct",
            "mode": "struct_scan",
            "total_matches": len(matches),
            "inspected_anchors": inspected_anchors,
            "truncated": incomplete,
            "scanned_bytes": scanned_bytes,
            "next_address": next_address,
            "candidates": copy.deepcopy(matches),
        }
