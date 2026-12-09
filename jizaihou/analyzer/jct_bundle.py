from __future__ import annotations

import hashlib
import hmac
import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping, Sequence

from .trainer_table import BaseCommandEntry, JizaiTrainerTable, StateAddressEntry

JCT_FORMAT_VERSION = "1.0"

_WIN_ABS_PATH_RE = re.compile(r"^[A-Za-z]:[\\/]|^\\\\[^\\/]+[\\/][^\\/]+")
_EMBEDDED_WIN_PATH_RE = re.compile(r"[A-Za-z]:[\\/][^\s\"'<>|]+")
_EMBEDDED_POSIX_HOME_RE = re.compile(r"/(?:Users|home|root|opt|var|tmp|etc)/[^\s\"'<>|]+")
_PATH_SPLIT_RE = re.compile(r"(?:\.|::|[:/])+")


def _normalize_slashes(value: str) -> str:
    return value.replace("\\", "/")


def _is_absolute_path_str(value: str) -> bool:
    if not value:
        return False
    if _WIN_ABS_PATH_RE.match(value):
        return True
    if value.startswith("/"):
        return True
    return False


def _sanitize_file_path(path_value: str, root_hint: str = "") -> str:
    """Convert any absolute path into a portable relative path with forward slashes."""
    if not path_value:
        return ""
    norm = _normalize_slashes(path_value.strip())
    norm_root = _normalize_slashes(root_hint.strip()).rstrip("/")
    if norm_root and norm.lower().startswith(norm_root.lower() + "/"):
        rel = norm[len(norm_root) + 1 :]
        if rel:
            return rel

    if _is_absolute_path_str(norm):
        # Strip drive letter or UNC prefix or leading slashes
        stripped = re.sub(r"^[A-Za-z]:/*", "", norm)
        stripped = re.sub(r"^/+", "", stripped)
        parts = [p for p in stripped.split("/") if p and p != "."]
        # Drop user home prefixes like Users/<user>/... or home/<user>/...
        if len(parts) >= 3 and parts[0].lower() in {"users", "home"}:
            parts = parts[2:]
        # Keep a portable relative tail (up to last 4 segments)
        if len(parts) > 4:
            parts = parts[-4:]
        return "/".join(parts) if parts else "unknown"

    return norm.lstrip("./") or norm


def _sanitize_root_hint(root_hint: str) -> str:
    if not root_hint:
        return ""
    norm = _normalize_slashes(root_hint.strip()).rstrip("/")
    if _is_absolute_path_str(norm):
        parts = [p for p in norm.split("/") if p and not re.match(r"^[A-Za-z]:$", p)]
        return parts[-1] if parts else ""
    return norm


def _sanitize_free_text(text: str, root_hint: str = "") -> str:
    if not text:
        return ""
    result = text
    if root_hint:
        norm_root = _normalize_slashes(root_hint.strip()).rstrip("/")
        if norm_root and len(norm_root) >= 3:
            result = result.replace(root_hint, "<repo>")
            result = result.replace(norm_root, "<repo>")
            result = result.replace(norm_root.replace("/", "\\"), "<repo>")

    def _repl_path(match: re.Match[str]) -> str:
        raw = match.group(0)
        return _sanitize_file_path(raw, root_hint)

    result = _EMBEDDED_WIN_PATH_RE.sub(_repl_path, result)
    result = _EMBEDDED_POSIX_HOME_RE.sub(_repl_path, result)
    return result


def _split_symbol_path(symbol_path: str) -> tuple[str, str, str]:
    """Return (owner_prefix, owner_class, leaf_name) for a dotted/scoped path."""
    cleaned = symbol_path.strip()
    parts = [p for p in _PATH_SPLIT_RE.split(cleaned) if p]
    if not parts:
        return ("", "", cleaned)
    if len(parts) == 1:
        return ("", "", parts[0])
    leaf_name = parts[-1]
    owner_class = parts[-2]
    owner_prefix = ".".join(parts[:-1])
    return (owner_prefix, owner_class, leaf_name)


def _extract_param_names(params_schema: Mapping[str, Any]) -> tuple[str, ...]:
    if not isinstance(params_schema, Mapping) or not params_schema:
        return ()
    props = params_schema.get("properties")
    if isinstance(props, Mapping):
        return tuple(sorted(str(k) for k in props.keys()))
    meta_keys = {"type", "required", "additionalProperties", "title", "description", "$schema", "accepts_var_args", "accepts_var_kwargs"}
    return tuple(sorted(str(k) for k in params_schema.keys() if str(k) not in meta_keys))


def _canonical_json_bytes(payload: Mapping[str, Any]) -> bytes:
    return json.dumps(
        payload,
        sort_keys=True,
        ensure_ascii=False,
        separators=(",", ":"),
    ).encode("utf-8")


def _compute_checksum(payload_without_checksum: Mapping[str, Any]) -> str:
    return hashlib.sha256(_canonical_json_bytes(payload_without_checksum)).hexdigest()


@dataclass(frozen=True, slots=True)
class EntryStructuralFingerprint:
    entry_type: str
    key: str
    owner_class: str
    leaf_name: str
    sibling_fields: tuple[str, ...] = ()
    sibling_methods: tuple[str, ...] = ()
    param_names: tuple[str, ...] = ()
    kind: str = ""
    language: str = "python"

    def to_dict(self) -> dict[str, Any]:
        return {
            "entry_type": self.entry_type,
            "key": self.key,
            "owner_class": self.owner_class,
            "leaf_name": self.leaf_name,
            "sibling_fields": list(self.sibling_fields),
            "sibling_methods": list(self.sibling_methods),
            "param_names": list(self.param_names),
            "kind": self.kind,
            "language": self.language,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> EntryStructuralFingerprint:
        if not isinstance(data, Mapping):
            raise TypeError("EntryStructuralFingerprint data must be a mapping")
        return cls(
            entry_type=str(data["entry_type"]),
            key=str(data["key"]),
            owner_class=str(data.get("owner_class", "")),
            leaf_name=str(data.get("leaf_name", "")),
            sibling_fields=tuple(str(x) for x in data.get("sibling_fields", ())),
            sibling_methods=tuple(str(x) for x in data.get("sibling_methods", ())),
            param_names=tuple(str(x) for x in data.get("param_names", ())),
            kind=str(data.get("kind", "")),
            language=str(data.get("language", "python")),
        )


@dataclass(frozen=True, slots=True)
class RebindMatch:
    entry_type: str
    source_key: str
    target_key: str
    confidence: float
    strategy: str
    reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "entry_type": self.entry_type,
            "source_key": self.source_key,
            "target_key": self.target_key,
            "confidence": self.confidence,
            "strategy": self.strategy,
            "reason": self.reason,
        }


@dataclass(frozen=True, slots=True)
class RebindReport:
    matches: tuple[RebindMatch, ...] = ()
    unresolved: tuple[str, ...] = ()
    exact_count: int = 0
    fuzzy_count: int = 0
    unresolved_count: int = 0
    min_confidence: float = 0.65
    unmatched_target_addresses: tuple[str, ...] = ()
    unmatched_target_commands: tuple[str, ...] = ()
    unresolved_reasons: dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "matches": [m.to_dict() for m in self.matches],
            "unresolved": list(self.unresolved),
            "exact_count": self.exact_count,
            "fuzzy_count": self.fuzzy_count,
            "unresolved_count": self.unresolved_count,
            "min_confidence": self.min_confidence,
            "unmatched_target_addresses": list(self.unmatched_target_addresses),
            "unmatched_target_commands": list(self.unmatched_target_commands),
            "unresolved_reasons": dict(self.unresolved_reasons),
        }


@dataclass(frozen=True, slots=True)
class JctBundle:
    format_version: str
    table: JizaiTrainerTable
    address_fingerprints: dict[str, EntryStructuralFingerprint]
    command_fingerprints: dict[str, EntryStructuralFingerprint]
    author: str = ""
    notes: str = ""
    exported_at: str = ""
    checksum: str = ""
    address_metadata: dict[str, dict[str, Any]] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        payload = {
            "format_version": self.format_version,
            "meta": {
                "app_name": self.table.app_name,
                "author": self.author,
                "notes": self.notes,
                "exported_at": self.exported_at,
                "table_version": self.table.version,
                "repo_fingerprint": self.table.repo_fingerprint,
            },
            "table": self.table.to_dict(),
            "fingerprints": {
                "addresses": {
                    key: fp.to_dict() for key, fp in self.address_fingerprints.items()
                },
                "commands": {
                    key: fp.to_dict() for key, fp in self.command_fingerprints.items()
                },
            },
            "checksum": self.checksum,
        }
        if self.address_metadata:
            for entry in payload["table"]["addresses"]:
                if entry["address"] in self.address_metadata:
                    entry["metadata"] = dict(self.address_metadata[entry["address"]])
            payload["checksum"] = _compute_checksum({k: v for k, v in payload.items() if k != "checksum"})
        return payload


def _build_table_fingerprints(
    table: JizaiTrainerTable,
) -> tuple[dict[str, EntryStructuralFingerprint], dict[str, EntryStructuralFingerprint]]:
    fields_by_owner: dict[str, set[str]] = {}
    methods_by_owner: dict[str, set[str]] = {}

    addr_parsed: list[tuple[StateAddressEntry, str, str, str]] = []
    for entry in table.addresses:
        owner_prefix, owner_class, leaf_name = _split_symbol_path(entry.address)
        group_key = owner_prefix or owner_class
        fields_by_owner.setdefault(group_key, set()).add(leaf_name)
        addr_parsed.append((entry, group_key, owner_class, leaf_name))

    cmd_parsed: list[tuple[BaseCommandEntry, str, str, str]] = []
    for entry in table.commands:
        owner_prefix, owner_class, leaf_name = _split_symbol_path(entry.call_path)
        group_key = owner_prefix or owner_class
        methods_by_owner.setdefault(group_key, set()).add(leaf_name)
        cmd_parsed.append((entry, group_key, owner_class, leaf_name))

    addr_fps: dict[str, EntryStructuralFingerprint] = {}
    for entry, group_key, owner_class, leaf_name in addr_parsed:
        sib_fields = tuple(sorted(fields_by_owner.get(group_key, set()) - {leaf_name}))
        sib_methods = tuple(sorted(methods_by_owner.get(group_key, set())))
        addr_fps[entry.address] = EntryStructuralFingerprint(
            entry_type="address",
            key=entry.address,
            owner_class=owner_class,
            leaf_name=leaf_name,
            sibling_fields=sib_fields,
            sibling_methods=sib_methods,
            param_names=(),
            kind=entry.kind,
            language=entry.language,
        )

    cmd_fps: dict[str, EntryStructuralFingerprint] = {}
    for entry, group_key, owner_class, leaf_name in cmd_parsed:
        sib_fields = tuple(sorted(fields_by_owner.get(group_key, set())))
        sib_methods = tuple(sorted(methods_by_owner.get(group_key, set()) - {leaf_name}))
        cmd_fps[entry.call_path] = EntryStructuralFingerprint(
            entry_type="command",
            key=entry.call_path,
            owner_class=owner_class,
            leaf_name=leaf_name,
            sibling_fields=sib_fields,
            sibling_methods=sib_methods,
            param_names=_extract_param_names(entry.params_schema),
            kind=entry.category,
            language=entry.language,
        )

    return addr_fps, cmd_fps


def _sanitize_table(table: JizaiTrainerTable) -> JizaiTrainerTable:
    raw_root = table.root_hint
    safe_root = _sanitize_root_hint(raw_root)

    safe_addresses = tuple(
        StateAddressEntry(
            address=entry.address,
            kind=entry.kind,
            source_file=_sanitize_file_path(entry.source_file, raw_root),
            lineno=entry.lineno,
            writable=entry.writable,
            summary=_sanitize_free_text(entry.summary, raw_root),
            language=entry.language,
            runtime_hint=_sanitize_free_text(entry.runtime_hint, raw_root),
            on_mutated=_sanitize_free_text(entry.on_mutated, raw_root),
            slot_type=entry.slot_type,
            value_type=entry.value_type,
            pointer_chain=tuple(
                _sanitize_free_text(step, raw_root) for step in entry.pointer_chain
            ),
        )
        for entry in table.addresses
    )

    safe_commands = tuple(
        BaseCommandEntry(
            name=entry.name,
            call_path=entry.call_path,
            category=entry.category,
            params_schema=entry.params_schema,
            source_file=_sanitize_file_path(entry.source_file, raw_root),
            lineno=entry.lineno,
            summary=_sanitize_free_text(entry.summary, raw_root),
            language=entry.language,
            runtime_hint=_sanitize_free_text(entry.runtime_hint, raw_root),
            effect=entry.effect,
        )
        for entry in table.commands
    )

    return JizaiTrainerTable(
        app_name=table.app_name,
        root_hint=safe_root,
        addresses=safe_addresses,
        commands=safe_commands,
        version=table.version,
        languages=table.languages,
        repo_fingerprint=table.repo_fingerprint,
    )


def export_jct_bundle(
    table: JizaiTrainerTable,
    output_path: str | Path | None = None,
    *,
    author: str = "",
    notes: str = "",
) -> dict[str, Any]:
    """Export a sanitized, checksum-protected single-file .jct.json bundle."""
    if not isinstance(table, JizaiTrainerTable):
        raise TypeError("table must be a JizaiTrainerTable instance")

    sanitized_table = _sanitize_table(table)
    addr_fps, cmd_fps = _build_table_fingerprints(sanitized_table)
    exported_at = datetime.now(timezone.utc).isoformat()

    payload_body: dict[str, Any] = {
        "format_version": JCT_FORMAT_VERSION,
        "meta": {
            "app_name": sanitized_table.app_name,
            "author": _sanitize_free_text(str(author), table.root_hint),
            "notes": _sanitize_free_text(str(notes), table.root_hint),
            "exported_at": exported_at,
            "table_version": sanitized_table.version,
            "repo_fingerprint": sanitized_table.repo_fingerprint,
        },
        "table": sanitized_table.to_dict(),
        "fingerprints": {
            "addresses": {key: fp.to_dict() for key, fp in addr_fps.items()},
            "commands": {key: fp.to_dict() for key, fp in cmd_fps.items()},
        },
    }
    checksum = _compute_checksum(payload_body)
    bundle_dict = dict(payload_body)
    bundle_dict["checksum"] = checksum

    if output_path is not None:
        out = Path(output_path)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(
            json.dumps(bundle_dict, indent=2, ensure_ascii=False),
            encoding="utf-8",
        )

    return bundle_dict


def load_jct_bundle(
    source: str | Path | Mapping[str, Any],
    *,
    verify_checksum: bool = True,
) -> JctBundle:
    """Load and optionally verify a .jct.json bundle from a file path or mapping."""
    if isinstance(source, (str, Path)):
        raw_text = Path(source).read_text(encoding="utf-8")
        data = json.loads(raw_text)
    elif isinstance(source, Mapping):
        data = dict(source)
    else:
        raise TypeError("source must be a file path (str | Path) or a Mapping")

    if not isinstance(data, Mapping):
        raise ValueError("JCT bundle root must be a JSON object")

    format_version = str(data.get("format_version", ""))
    if format_version != JCT_FORMAT_VERSION:
        raise ValueError(
            f"Unsupported JCT format_version {format_version!r}; expected {JCT_FORMAT_VERSION!r}"
        )

    checksum = data.get("checksum", "")
    if verify_checksum:
        if not isinstance(checksum, str) or not checksum.strip():
            raise ValueError("JCT bundle is missing a valid checksum")
        body = {k: v for k, v in data.items() if k != "checksum"}
        expected = _compute_checksum(body)
        if not hmac.compare_digest(expected, checksum.strip()):
            raise ValueError(
                f"JCT bundle checksum mismatch: expected {expected}, got {checksum.strip()}"
            )

    table_data = data.get("table")
    if not isinstance(table_data, Mapping):
        raise ValueError("JCT bundle is missing 'table' payload")
    table = JizaiTrainerTable.from_dict(table_data)
    address_metadata = {}
    for entry in table_data.get("addresses", ()):
        metadata = entry.get("metadata", {})
        if not isinstance(metadata, Mapping):
            raise ValueError("Address metadata must be an object")
        signature = {key: entry.get(key, metadata.get(key))
                     for key in ("signature", "aob", "sig_offset", "module")
                     if key in entry or key in metadata}
        if signature:
            address_metadata[entry["address"]] = signature

    fp_section = data.get("fingerprints")
    if isinstance(fp_section, Mapping):
        raw_addr_fps = fp_section.get("addresses", {})
        raw_cmd_fps = fp_section.get("commands", {})
        addr_fps = {
            str(k): EntryStructuralFingerprint.from_dict(v)
            for k, v in raw_addr_fps.items()
        }
        cmd_fps = {
            str(k): EntryStructuralFingerprint.from_dict(v)
            for k, v in raw_cmd_fps.items()
        }
    else:
        addr_fps, cmd_fps = _build_table_fingerprints(table)

    meta = data.get("meta") if isinstance(data.get("meta"), Mapping) else {}
    return JctBundle(
        format_version=format_version,
        table=table,
        address_fingerprints=addr_fps,
        command_fingerprints=cmd_fps,
        author=str(meta.get("author", "")),
        notes=str(meta.get("notes", "")),
        exported_at=str(meta.get("exported_at", "")),
        checksum=str(checksum),
        address_metadata=address_metadata,
    )


def _jaccard(a: set[str], b: set[str], *, empty_both: float = 0.5) -> float:
    if not a and not b:
        return empty_both
    if not a or not b:
        return 0.0
    return len(a & b) / len(a | b)


def _score_fingerprint_pair(
    src: EntryStructuralFingerprint,
    tgt: EntryStructuralFingerprint,
) -> float:
    if src.entry_type != tgt.entry_type:
        return 0.0

    # Leaf name similarity
    if src.leaf_name == tgt.leaf_name:
        leaf_score = 1.0
    elif src.leaf_name.lower() == tgt.leaf_name.lower():
        leaf_score = 0.9
    else:
        leaf_score = 0.0

    # Owner class similarity
    if src.owner_class and tgt.owner_class:
        if src.owner_class == tgt.owner_class:
            owner_score = 1.0
        elif src.owner_class.lower() == tgt.owner_class.lower():
            owner_score = 0.9
        elif (
            src.owner_class.lower() in tgt.owner_class.lower()
            or tgt.owner_class.lower() in src.owner_class.lower()
        ):
            owner_score = 0.5
        else:
            owner_score = 0.0
    elif not src.owner_class and not tgt.owner_class:
        owner_score = 0.5
    else:
        owner_score = 0.0

    # Sibling Jaccard across fields + methods
    src_siblings = set(src.sibling_fields) | set(src.sibling_methods)
    tgt_siblings = set(tgt.sibling_fields) | set(tgt.sibling_methods)
    sibling_score = _jaccard(src_siblings, tgt_siblings, empty_both=0.5)

    # Kind compatibility
    kind_score = 1.0 if (src.kind and src.kind == tgt.kind) else 0.0

    if src.entry_type == "command":
        param_score = _jaccard(
            set(src.param_names), set(tgt.param_names), empty_both=1.0
        )
        raw_score = (
            0.30 * leaf_score
            + 0.25 * owner_score
            + 0.20 * sibling_score
            + 0.15 * param_score
            + 0.10 * kind_score
        )
    else:
        raw_score = (
            0.35 * leaf_score
            + 0.30 * owner_score
            + 0.25 * sibling_score
            + 0.10 * kind_score
        )

    # Language mismatch penalty
    if src.language and tgt.language and src.language != tgt.language:
        raw_score *= 0.5

    # Cap fuzzy score below 1.0 to distinguish from exact match
    return round(min(raw_score, 0.99), 4)


def _params_compatible(source: Mapping[str, Any], target: Mapping[str, Any]) -> bool:
    return (target.get("accepts_var_kwargs") is True or target.get("additionalProperties") is True
            or set(_extract_param_names(source)) <= set(_extract_param_names(target)))


def rebind_bundle_to_table(
    bundle: JctBundle,
    target_table: JizaiTrainerTable,
    *,
    min_confidence: float = 0.65,
    preserve_unmatched_target: bool = False,
) -> tuple[JizaiTrainerTable, RebindReport]:
    """Rebind a JctBundle onto a target JizaiTrainerTable across minor version refactors."""
    if not isinstance(bundle, JctBundle):
        raise TypeError("bundle must be a JctBundle instance")
    if not isinstance(target_table, JizaiTrainerTable):
        raise TypeError("target_table must be a JizaiTrainerTable instance")

    tgt_addr_map = {e.address: e for e in target_table.addresses}
    tgt_cmd_map = {e.call_path: e for e in target_table.commands}
    tgt_addr_fps, tgt_cmd_fps = _build_table_fingerprints(target_table)
    src_addr_fps = bundle.address_fingerprints or _build_table_fingerprints(bundle.table)[0]
    src_cmd_fps = bundle.command_fingerprints or _build_table_fingerprints(bundle.table)[1]

    rebound_addresses: list[StateAddressEntry] = []
    rebound_commands: list[BaseCommandEntry] = []
    matches: list[RebindMatch] = []
    unresolved: list[str] = []
    claimed_addrs: set[str] = set()
    claimed_cmds: set[str] = set()
    exact_count = 0
    fuzzy_count = 0

    # 1. Rebind addresses
    for entry in bundle.table.addresses:
        if entry.address in tgt_addr_map and entry.address not in claimed_addrs:
            tgt = tgt_addr_map[entry.address]
            claimed_addrs.add(tgt.address)
            rebound_addresses.append(
                StateAddressEntry(
                    address=tgt.address,
                    kind=tgt.kind,
                    source_file=tgt.source_file,
                    lineno=tgt.lineno,
                    writable=entry.writable and tgt.writable,
                    summary=entry.summary or tgt.summary,
                    language=tgt.language,
                    runtime_hint=tgt.runtime_hint or entry.runtime_hint,
                    on_mutated=entry.on_mutated or tgt.on_mutated,
                )
            )
            matches.append(
                RebindMatch(
                    entry_type="address",
                    source_key=entry.address,
                    target_key=tgt.address,
                    confidence=1.0,
                    strategy="exact",
                    reason=f"exact address match; writable={entry.writable} & {tgt.writable} -> {entry.writable and tgt.writable}",
                )
            )
            exact_count += 1
            continue

        src_fp = src_addr_fps.get(entry.address)
        best_key: str | None = None
        best_score = 0.0
        if src_fp is not None:
            for cand_key, cand_fp in tgt_addr_fps.items():
                if cand_key in claimed_addrs:
                    continue
                score = _score_fingerprint_pair(src_fp, cand_fp)
                if score > best_score:
                    best_score = score
                    best_key = cand_key

        if best_key is not None and best_score >= min_confidence:
            tgt = tgt_addr_map[best_key]
            claimed_addrs.add(best_key)
            rebound_addresses.append(
                StateAddressEntry(
                    address=tgt.address,
                    kind=tgt.kind,
                    source_file=tgt.source_file,
                    lineno=tgt.lineno,
                    writable=entry.writable and tgt.writable,
                    summary=entry.summary or tgt.summary,
                    language=tgt.language,
                    runtime_hint=tgt.runtime_hint or entry.runtime_hint,
                    on_mutated=entry.on_mutated or tgt.on_mutated,
                )
            )
            matches.append(
                RebindMatch(
                    entry_type="address",
                    source_key=entry.address,
                    target_key=tgt.address,
                    confidence=best_score,
                    strategy="fuzzy_structural",
                    reason=f"structural fingerprint match ({best_score:.2f}); writable={entry.writable} & {tgt.writable} -> {entry.writable and tgt.writable}",
                )
            )
            fuzzy_count += 1
        else:
            unresolved.append(entry.address)

    # 2. Rebind commands
    effect_order = ("pure", "memory_only", "external_io")
    for entry in bundle.table.commands:
        if (entry.call_path in tgt_cmd_map and entry.call_path not in claimed_cmds
                and _params_compatible(entry.params_schema, tgt_cmd_map[entry.call_path].params_schema)):
            tgt = tgt_cmd_map[entry.call_path]
            claimed_cmds.add(tgt.call_path)
            rebound_commands.append(
                BaseCommandEntry(
                    name=tgt.name,
                    call_path=tgt.call_path,
                    category=tgt.category,
                    params_schema=tgt.params_schema or entry.params_schema,
                    source_file=tgt.source_file,
                    lineno=tgt.lineno,
                    summary=entry.summary or tgt.summary,
                    language=tgt.language,
                    runtime_hint=tgt.runtime_hint or entry.runtime_hint,
                    effect=max((entry.effect, tgt.effect), key=effect_order.index),
                )
            )
            matches.append(
                RebindMatch(
                    entry_type="command",
                    source_key=entry.call_path,
                    target_key=tgt.call_path,
                    confidence=1.0,
                    strategy="exact",
                    reason=f"exact call_path match; effect={entry.effect} | {tgt.effect} -> {rebound_commands[-1].effect}",
                )
            )
            exact_count += 1
            continue

        src_fp = src_cmd_fps.get(entry.call_path)
        best_key = None
        best_score = 0.0
        if src_fp is not None:
            for cand_key, cand_fp in tgt_cmd_fps.items():
                if cand_key in claimed_cmds or not _params_compatible(entry.params_schema, tgt_cmd_map[cand_key].params_schema):
                    continue
                score = _score_fingerprint_pair(src_fp, cand_fp)
                if score > best_score:
                    best_score = score
                    best_key = cand_key

        if best_key is not None and best_score >= min_confidence:
            tgt = tgt_cmd_map[best_key]
            claimed_cmds.add(best_key)
            rebound_commands.append(
                BaseCommandEntry(
                    name=tgt.name,
                    call_path=tgt.call_path,
                    category=tgt.category,
                    params_schema=tgt.params_schema or entry.params_schema,
                    source_file=tgt.source_file,
                    lineno=tgt.lineno,
                    summary=entry.summary or tgt.summary,
                    language=tgt.language,
                    runtime_hint=tgt.runtime_hint or entry.runtime_hint,
                    effect=max((entry.effect, tgt.effect), key=effect_order.index),
                )
            )
            matches.append(
                RebindMatch(
                    entry_type="command",
                    source_key=entry.call_path,
                    target_key=tgt.call_path,
                    confidence=best_score,
                    strategy="fuzzy_structural",
                    reason=f"structural fingerprint match ({best_score:.2f}); effect={entry.effect} | {tgt.effect} -> {rebound_commands[-1].effect}",
                )
            )
            fuzzy_count += 1
        else:
            unresolved.append(entry.call_path)

    unmatched_addrs = tuple(key for key in tgt_addr_map if key not in claimed_addrs)
    unmatched_cmds = tuple(key for key in tgt_cmd_map if key not in claimed_cmds)
    if preserve_unmatched_target:
        rebound_addresses.extend(tgt_addr_map[key] for key in unmatched_addrs)
        rebound_commands.extend(tgt_cmd_map[key] for key in unmatched_cmds)
    rebound_table = JizaiTrainerTable(
        app_name=target_table.app_name,
        root_hint=target_table.root_hint,
        addresses=tuple(rebound_addresses),
        commands=tuple(rebound_commands),
        version=target_table.version,
        languages=target_table.languages or bundle.table.languages,
        repo_fingerprint=target_table.repo_fingerprint,
    )
    report = RebindReport(
        matches=tuple(matches),
        unresolved=tuple(unresolved),
        exact_count=exact_count,
        fuzzy_count=fuzzy_count,
        unresolved_count=len(unresolved),
        min_confidence=min_confidence,
        unmatched_target_addresses=unmatched_addrs,
        unmatched_target_commands=unmatched_cmds,
    )
    return rebound_table, report


def _collect_live_slot_fingerprints(
    root_snapshot: Any,
    *,
    max_depth: int = 6,
) -> dict[str, EntryStructuralFingerprint]:
    """Walk a JSON-safe slot snapshot to build structural fingerprints for live paths."""
    fps: dict[str, EntryStructuralFingerprint] = {}

    def _walk(node: Any, prefix: str, depth: int) -> None:
        if depth > max_depth or not isinstance(node, Mapping):
            return
        keys = [str(k) for k in node.keys()]
        owner_class = prefix.split(".")[-1] if prefix else ""
        for key in keys:
            val = node[key]
            full_path = f"{prefix}.{key}" if prefix else key
            siblings = tuple(sorted(k for k in keys if k != key))
            fps[full_path] = EntryStructuralFingerprint(
                entry_type="address",
                key=full_path,
                owner_class=owner_class,
                leaf_name=key,
                sibling_fields=siblings,
                sibling_methods=(),
                param_names=(),
                kind="field",
                language="python",
            )
            if isinstance(val, Mapping):
                _walk(val, full_path, depth + 1)

    _walk(root_snapshot, "", 0)
    return fps


def _probe_slot_paths(slot: Any, paths: Sequence[str]) -> set[str]:
    if not paths:
        return set()
    describe = getattr(slot, "describe_path", None)
    if callable(describe):
        found = set()
        for path in paths:
            try:
                describe(path)
                found.add(path)
            except (AttributeError, KeyError, TypeError, ValueError):
                continue
        return found
    if hasattr(slot, "inspect_many") and callable(slot.inspect_many):
        res = slot.inspect_many(list(paths))
        if isinstance(res, Mapping) and isinstance(res.get("values"), Mapping):
            return set(str(k) for k in res["values"].keys())
    found: set[str] = set()
    if hasattr(slot, "inspect") and callable(slot.inspect):
        for p in paths:
            try:
                slot.inspect(p)
                found.add(p)
            except Exception:
                continue
    return found


def _build_native_probe_path(entry: StateAddressEntry) -> str:
    if entry.pointer_chain:
        base = entry.pointer_chain[0]
        offsets = [
            step if step.startswith("+") else f"+{step}"
            for step in entry.pointer_chain[1:]
        ]
        path = f"[{base}]{''.join(offsets)}" if offsets else base
    else:
        path = entry.runtime_hint or entry.address
    if entry.value_type and ":" not in path:
        return f"{path}:{entry.value_type}"
    return path


def rebind_bundle_to_slot(
    bundle: JctBundle,
    slot: Any,
    *,
    min_confidence: float = 0.65,
) -> tuple[JizaiTrainerTable, RebindReport]:
    """Rebind a JctBundle against a live LiveStateSlot or NativeProcessSlot using read-only inspect probes."""
    if not isinstance(bundle, JctBundle):
        raise TypeError("bundle must be a JctBundle instance")

    if getattr(slot, "slot_type", "") == "native":
        import ntpath
        from jizaihou.backends.win32_memory import MemoryAccessError

        if type(min_confidence) not in (int, float) or not 0 <= min_confidence <= 1:
            raise ValueError("min_confidence must be a number between 0 and 1")
        rebound_addresses: list[StateAddressEntry] = []
        matches: list[RebindMatch] = []
        unresolved: list[str] = []
        exact_count = fuzzy_count = 0
        reasons = {}
        for entry in bundle.table.addresses:
            probe_path = _build_native_probe_path(entry)
            strategy, confidence, reason = "exact", 1.0, "native memory path resolved via read-only inspect"
            try:
                res = slot.inspect(probe_path)
                resolved = str(res.get("path") or probe_path)
            except (MemoryAccessError, TypeError, ValueError) as exc:
                metadata = bundle.address_metadata.get(entry.address, {})
                pattern = metadata.get("signature") or metadata.get("aob")
                try:
                    if not pattern:
                        raise ValueError(f"native path unavailable: {exc}") from exc
                    offset = metadata.get("sig_offset", 0)
                    if type(offset) is not int:
                        raise ValueError("sig_offset must be an integer")
                    result = slot.scan_first(mode="aob", pattern=pattern, writable_only=False, max_results=2)
                    candidates = result["candidates"]
                    if result["truncated"]:
                        raise ValueError("signature search incomplete or ambiguous")
                    if len(candidates) != 1 or result["total_matches"] != 1:
                        raise ValueError("signature ambiguous" if candidates else "signature has no match")
                    address = candidates[0]["address"]
                    module = metadata.get("module")
                    if module is not None:
                        if not isinstance(module, str) or not module.strip():
                            raise ValueError("signature module must be a non-empty name")
                        modules = [m for m in slot._backend.list_modules(slot.pid)
                                   if ntpath.basename(m.name).casefold() == ntpath.basename(module).casefold()]
                        if len(modules) != 1 or not modules[0].base_address <= address < modules[0].base_address + modules[0].size:
                            raise ValueError("signature module mismatch or ambiguous")
                    probe_path = f"{address + offset:#x}:{entry.value_type or 'i32'}"
                    res = slot.inspect(probe_path)
                    if (res.get("address") != address + offset
                            or res.get("value_type") != (entry.value_type or "i32")):
                        raise ValueError("signature typed address was shadowed by a table alias")
                    resolved = str(res.get("path") or probe_path)
                    strategy, confidence, reason = "signature", 0.9, "unique AOB signature with readable typed offset"
                    if confidence < min_confidence:
                        raise ValueError("signature confidence below min_confidence")
                except (MemoryAccessError, TypeError, ValueError) as failure:
                    unresolved.append(entry.address)
                    reasons[entry.address] = str(failure)
                    continue
            exact_count += strategy == "exact"
            fuzzy_count += strategy == "signature"
            rebound_addresses.append(
                StateAddressEntry(
                    address=entry.address,
                    kind=entry.kind,
                    source_file=entry.source_file,
                    lineno=entry.lineno,
                    writable=entry.writable,
                    summary=entry.summary,
                    language=entry.language,
                    runtime_hint=resolved,
                    on_mutated=entry.on_mutated,
                    slot_type=entry.slot_type or "native",
                    value_type=entry.value_type or str(res.get("value_type", "")),
                    pointer_chain=entry.pointer_chain if strategy == "exact" else (),
                )
            )
            matches.append(
                RebindMatch(
                    entry_type="address",
                    source_key=entry.address,
                    target_key=resolved,
                    confidence=confidence,
                    strategy=strategy,
                    reason=reason,
                )
            )
        rebound_table = JizaiTrainerTable(
            app_name=bundle.table.app_name,
            root_hint=bundle.table.root_hint,
            version=bundle.table.version,
            repo_fingerprint=bundle.table.repo_fingerprint,
            addresses=tuple(rebound_addresses),
            commands=bundle.table.commands,
        )
        report = RebindReport(
            matches=tuple(matches),
            unresolved=tuple(unresolved),
            exact_count=exact_count,
            fuzzy_count=fuzzy_count,
            unresolved_count=len(unresolved),
            min_confidence=min_confidence,
            unresolved_reasons=reasons,
        )
        return rebound_table, report

    addr_paths = [e.address for e in bundle.table.addresses]
    exact_hits = _probe_slot_paths(slot, addr_paths)

    describe = getattr(slot, "describe_path", None)
    live_fps: dict[str, EntryStructuralFingerprint] = {}
    if callable(describe):
        def _walk(path: str, depth: int) -> None:
            if depth > 6:
                return
            children = describe(path)["children"]
            fields = {c["name"] for c in children if not c["callable"]}
            methods = {c["name"] for c in children if c["callable"]}
            for child in children:
                key, name = child["path"], child["name"]
                live_fps[key] = EntryStructuralFingerprint(
                    entry_type="command" if child["callable"] else "address", key=key,
                    owner_class=_split_symbol_path(key)[1], leaf_name=name,
                    sibling_fields=tuple(sorted(fields - {name})), sibling_methods=tuple(sorted(methods - {name})),
                    param_names=tuple(child.get("param_names", [])), kind="field", language="python")
                if child["kind"] == "container":
                    _walk(key, depth + 1)
        _walk(".", 0)
    elif len(exact_hits) < len(addr_paths) and callable(getattr(slot, "inspect", None)):
        root_res = slot.inspect(".")
        root_val = root_res.get("value") if isinstance(root_res, Mapping) else root_res
        live_fps = _collect_live_slot_fingerprints(root_val)

    src_addr_fps = bundle.address_fingerprints or _build_table_fingerprints(bundle.table)[0]

    rebound_addresses: list[StateAddressEntry] = []
    matches: list[RebindMatch] = []
    unresolved: list[str] = []
    claimed_paths: set[str] = set()
    owner_candidates: dict[str, list[str]] = {}
    exact_count = 0
    fuzzy_count = 0

    for entry in bundle.table.addresses:
        if entry.address in exact_hits and entry.address not in claimed_paths:
            claimed_paths.add(entry.address)
            rebound_addresses.append(entry)
            matches.append(
                RebindMatch(
                    entry_type="address",
                    source_key=entry.address,
                    target_key=entry.address,
                    confidence=1.0,
                    strategy="slot_exact",
                    reason="live slot exact inspect hit",
                )
            )
            exact_count += 1
            continue

        src_fp = src_addr_fps.get(entry.address)
        best_path: str | None = None
        best_score = 0.0
        if src_fp is not None and live_fps:
            # Normalize kind to match live_fps ("field") for slot structural comparison
            slot_src_fp = EntryStructuralFingerprint(
                entry_type="address",
                key=src_fp.key,
                owner_class=src_fp.owner_class,
                leaf_name=src_fp.leaf_name,
                sibling_fields=src_fp.sibling_fields,
                sibling_methods=(),
                param_names=(),
                kind="field",
                language="python",
            )
            for cand_path, cand_fp in live_fps.items():
                if cand_fp.entry_type != "address":
                    continue
                score = _score_fingerprint_pair(slot_src_fp, cand_fp)
                if score >= min_confidence:
                    old_owner = _split_symbol_path(entry.address)[0]
                    new_owner = _split_symbol_path(cand_path)[0]
                    owners = owner_candidates.setdefault(old_owner, [])
                    if new_owner not in owners:
                        owners.append(new_owner)
                if cand_path in claimed_paths:
                    continue
                if score > best_score:
                    best_score = score
                    best_path = cand_path

        if best_path is not None and best_score >= min_confidence:
            claimed_paths.add(best_path)
            rebound_addresses.append(
                StateAddressEntry(
                    address=best_path,
                    kind=entry.kind,
                    source_file=entry.source_file,
                    lineno=entry.lineno,
                    writable=entry.writable,
                    summary=entry.summary,
                    language=entry.language,
                    runtime_hint=entry.runtime_hint,
                    on_mutated=entry.on_mutated,
                )
            )
            matches.append(
                RebindMatch(
                    entry_type="address",
                    source_key=entry.address,
                    target_key=best_path,
                    confidence=best_score,
                    strategy="slot_fuzzy",
                    reason=f"live slot structural match ({best_score:.2f})",
                )
            )
            fuzzy_count += 1
        else:
            unresolved.append(entry.address)

    rebound_commands: list[BaseCommandEntry] = []
    for cmd in bundle.table.commands:
        old_owner, _, leaf = _split_symbol_path(cmd.call_path)
        candidates = [cmd.call_path] + [f"{owner}.{leaf}" for owner in owner_candidates.get(old_owner, [])]
        candidates.extend(key for key, fp in live_fps.items() if fp.entry_type == "command" and fp.leaf_name == leaf
                          and (not old_owner or fp.owner_class.lower().startswith(_split_symbol_path(cmd.call_path)[1].lower())))
        candidate = None
        for path in dict.fromkeys(candidates):
            try:
                if callable(describe):
                    info = describe(path)
                    signature = info.get("signature") or {}
                    valid = info["callable"] and (signature.get("accepts_var_kwargs") is True
                        or set(_extract_param_names(cmd.params_schema)) <= set(signature.get("param_names", [])))
                else:
                    import inspect
                    result = slot.inspect(path)
                    target = result.get("value") if isinstance(result, Mapping) else result
                    params = inspect.signature(target).parameters if callable(target) else {}
                    valid = callable(target) and (any(p.kind == p.VAR_KEYWORD for p in params.values())
                        or set(_extract_param_names(cmd.params_schema)) <= set(params))
            except (AttributeError, KeyError, TypeError, ValueError):
                continue
            if valid:
                candidate = path
                break
        if candidate is None:
            unresolved.append(cmd.call_path)
            continue
        if candidate != cmd.call_path:
            new_call_path = candidate
            rebound_commands.append(
                BaseCommandEntry(
                    name=cmd.name,
                    call_path=new_call_path,
                    category=cmd.category,
                    params_schema=cmd.params_schema,
                    source_file=cmd.source_file,
                    lineno=cmd.lineno,
                    summary=cmd.summary,
                    language=cmd.language,
                    runtime_hint=cmd.runtime_hint,
                    effect=cmd.effect,
                )
            )
            matches.append(
                RebindMatch(
                    entry_type="command",
                    source_key=cmd.call_path,
                    target_key=new_call_path,
                    confidence=0.85,
                    strategy="slot_fuzzy",
                    reason="command owner prefix remapped from live slot",
                )
            )
            fuzzy_count += 1
        else:
            rebound_commands.append(cmd)
            matches.append(
                RebindMatch(
                    entry_type="command",
                    source_key=cmd.call_path,
                    target_key=cmd.call_path,
                    confidence=1.0,
                    strategy="slot_exact",
                    reason="command leaf is callable in live slot",
                )
            )
            exact_count += 1

    rebound_table = JizaiTrainerTable(
        app_name=bundle.table.app_name,
        root_hint=bundle.table.root_hint,
        addresses=tuple(rebound_addresses),
        commands=tuple(rebound_commands),
        version=bundle.table.version,
        languages=bundle.table.languages,
        repo_fingerprint=bundle.table.repo_fingerprint,
    )
    report = RebindReport(
        matches=tuple(matches),
        unresolved=tuple(unresolved),
        exact_count=exact_count,
        fuzzy_count=fuzzy_count,
        unresolved_count=len(unresolved),
        min_confidence=min_confidence,
    )
    return rebound_table, report


__all__ = [
    "EntryStructuralFingerprint",
    "JCT_FORMAT_VERSION",
    "JctBundle",
    "RebindMatch",
    "RebindReport",
    "export_jct_bundle",
    "load_jct_bundle",
    "rebind_bundle_to_slot",
    "rebind_bundle_to_table",
]
