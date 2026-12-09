from __future__ import annotations

import ast
import copy
from collections.abc import Callable, Iterable, Mapping
from dataclasses import asdict, dataclass, field, replace
import hashlib
from pathlib import Path
import re
import threading
from typing import Any
import uuid

from .polyglot import (
    PolyglotScanner,
    SUPPORTED_POLYGLOT_LANGUAGES,
    detect_language,
)

VALID_COMMAND_CATEGORIES: frozenset[str] = frozenset({"inspect", "mutate", "commit"})
VALID_COMMAND_EFFECTS: frozenset[str] = frozenset({"pure", "memory_only", "external_io"})
VALID_DIG_STATUSES: frozenset[str] = frozenset({"pending", "running", "completed", "failed"})

DEFAULT_SKIP_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        "__pycache__",
        "tests",
        "test",
        "_versions",
        ".venv",
        "venv",
        "node_modules",
        "build",
        "dist",
        ".mypy_cache",
        ".pytest_cache",
        ".tox",
    }
)

_STATE_KEYWORDS: tuple[str, ...] = (
    "hp", "mp",
    "state",
    "config",
    "setting",
    "option",
    "status",
    "value",
    "layer",
    "node",
    "canvas",
    "scene",
    "project",
    "document",
    "brush",
    "color",
    "zoom",
    "camera",
    "mode",
    "active",
    "current",
    "selected",
    "enabled",
    "visible",
    "opacity",
    "size",
    "pos",
    "position",
    "transform",
    "buffer",
    "store",
    "cache",
    "session",
    "model",
    "data",
    "param",
    "track",
    "timeline",
    "frame",
    "volume",
    "speed",
    "count",
    "index",
    "width",
    "height",
    "scale",
    "angle",
    "tool",
)

_COMMIT_KEYWORDS: tuple[str, ...] = (
    "save",
    "export",
    "commit",
    "apply",
    "render",
    "publish",
    "flush",
    "sync",
    "write",
    "persist",
    "build",
    "execute",
    "run",
    "submit",
    "confirm",
    "finalize",
    "bake",
)

_MUTATE_KEYWORDS: tuple[str, ...] = (
    "heal",
    "set",
    "update",
    "add",
    "remove",
    "delete",
    "create",
    "edit",
    "move",
    "resize",
    "scale",
    "rotate",
    "toggle",
    "enable",
    "disable",
    "clear",
    "reset",
    "undo",
    "redo",
    "insert",
    "append",
    "replace",
    "paint",
    "draw",
    "select",
    "open",
    "close",
    "load",
    "import",
    "rename",
    "copy",
    "paste",
    "cut",
    "transform",
    "modify",
    "change",
    "switch",
    "assign",
    "bind",
    "connect",
    "adjust",
)

_INSPECT_KEYWORDS: tuple[str, ...] = (
    "get",
    "list",
    "find",
    "search",
    "query",
    "read",
    "inspect",
    "show",
    "describe",
    "status",
    "info",
    "check",
    "is",
    "has",
    "count",
    "snapshot",
    "preview",
    "stat",
    "resolve",
    "lookup",
    "dump",
)

_TOKEN_RE = re.compile(r"[A-Za-z0-9]+|[\u4e00-\u9fff]+")
_CAMEL_RE = re.compile(r"[A-Z]?[a-z]+|[A-Z]+(?=[A-Z]|$)|[0-9]+")


def _require_non_empty_str(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field_name} must be a non-empty string")
    return value


def _require_str(value: Any, field_name: str) -> str:
    if not isinstance(value, str):
        raise TypeError(f"{field_name} must be a string")
    return value


def _require_int(value: Any, field_name: str, *, min_value: int | None = None) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{field_name} must be an int")
    if min_value is not None and value < min_value:
        raise ValueError(f"{field_name} must be >= {min_value}")
    return value


def _require_bool(value: Any, field_name: str) -> bool:
    if not isinstance(value, bool):
        raise TypeError(f"{field_name} must be a bool")
    return value


def _require_mapping_copy(value: Any, field_name: str) -> dict[str, Any]:
    if not isinstance(value, Mapping):
        raise TypeError(f"{field_name} must be a mapping")
    return copy.deepcopy(dict(value))


def _tokenize(text: str) -> list[str]:
    tokens: list[str] = []
    for raw in _TOKEN_RE.findall(text):
        if raw.isascii():
            parts = _CAMEL_RE.findall(raw)
            if parts:
                tokens.extend(p.lower() for p in parts if p)
            else:
                tokens.append(raw.lower())
        else:
            tokens.append(raw)
            if len(raw) > 2:
                for idx in range(len(raw) - 1):
                    tokens.append(raw[idx : idx + 2])
    return tokens


def _first_doc_line(node: ast.AST) -> str:
    doc = ast.get_docstring(node, clean=True)
    if not doc:
        return ""
    for line in doc.splitlines():
        stripped = line.strip()
        if stripped:
            return stripped[:160]
    return ""


def _is_dataclass_node(cls_node: ast.ClassDef) -> bool:
    for dec in cls_node.decorator_list:
        if isinstance(dec, ast.Name) and dec.id == "dataclass":
            return True
        if isinstance(dec, ast.Attribute) and dec.attr == "dataclass":
            return True
        if isinstance(dec, ast.Call):
            func = dec.func
            if isinstance(func, ast.Name) and func.id == "dataclass":
                return True
            if isinstance(func, ast.Attribute) and func.attr == "dataclass":
                return True
    return False


def _is_dataclass_frozen(cls_node: ast.ClassDef) -> bool:
    for dec in cls_node.decorator_list:
        if isinstance(dec, ast.Call):
            func = dec.func
            is_dc = (isinstance(func, ast.Name) and func.id == "dataclass") or (
                isinstance(func, ast.Attribute) and func.attr == "dataclass"
            )
            if is_dc:
                for kw in dec.keywords:
                    if kw.arg == "frozen" and isinstance(kw.value, ast.Constant):
                        return bool(kw.value.value)
    return False


def _has_decorator(fn_node: ast.FunctionDef | ast.AsyncFunctionDef, name: str) -> bool:
    for dec in fn_node.decorator_list:
        if isinstance(dec, ast.Name) and dec.id == name:
            return True
        if isinstance(dec, ast.Attribute) and dec.attr == name:
            return True
    return False


def _setter_property_name(fn_node: ast.FunctionDef | ast.AsyncFunctionDef) -> str | None:
    for dec in fn_node.decorator_list:
        if (
            isinstance(dec, ast.Attribute)
            and dec.attr == "setter"
            and isinstance(dec.value, ast.Name)
        ):
            return dec.value.id
    return None


def _score_state_name(name: str, *, is_dataclass: bool = False) -> int:
    tokens = _tokenize(name)
    score = 2 if is_dataclass else 0
    for tok in tokens:
        if tok in _STATE_KEYWORDS:
            score += 3
    if not name.startswith("_"):
        score += 1
    return score


def _classify_command(name: str) -> tuple[str | None, int]:
    tokens = _tokenize(name)
    if not tokens:
        return None, 0
    first = tokens[0]
    if first in _COMMIT_KEYWORDS:
        return "commit", 5
    if first in _MUTATE_KEYWORDS:
        return "mutate", 4
    if first in _INSPECT_KEYWORDS:
        return "inspect", 3
    for tok in tokens[1:]:
        if tok in _COMMIT_KEYWORDS:
            return "commit", 3
        if tok in _MUTATE_KEYWORDS:
            return "mutate", 2
        if tok in _INSPECT_KEYWORDS:
            return "inspect", 2
    return None, 0


def _extract_params_schema(fn_node: ast.FunctionDef | ast.AsyncFunctionDef) -> dict[str, Any]:
    args = fn_node.args
    positional = list(args.posonlyargs) + list(args.args)
    if positional and positional[0].arg in ("self", "cls"):
        positional = positional[1:]

    num_defaults = len(args.defaults)
    first_default_idx = len(positional) - num_defaults
    properties: dict[str, dict[str, Any]] = {}
    required: list[str] = []

    for idx, arg in enumerate(positional):
        entry: dict[str, Any] = {}
        if arg.annotation is not None:
            try:
                entry["type"] = ast.unparse(arg.annotation)
            except Exception:
                entry["type"] = "Any"
        else:
            entry["type"] = "Any"
        if idx >= first_default_idx and num_defaults > 0:
            default_node = args.defaults[idx - first_default_idx]
            try:
                entry["default"] = ast.unparse(default_node)
            except Exception:
                entry["default"] = "..."
        else:
            required.append(arg.arg)
        properties[arg.arg] = entry

    for kw_arg, kw_default in zip(args.kwonlyargs, args.kw_defaults):
        entry = {}
        if kw_arg.annotation is not None:
            try:
                entry["type"] = ast.unparse(kw_arg.annotation)
            except Exception:
                entry["type"] = "Any"
        else:
            entry["type"] = "Any"
        if kw_default is not None:
            try:
                entry["default"] = ast.unparse(kw_default)
            except Exception:
                entry["default"] = "..."
        else:
            required.append(kw_arg.arg)
        properties[kw_arg.arg] = entry

    schema: dict[str, Any] = {"type": "object", "properties": properties}
    if args.kwarg is not None:
        schema["accepts_var_kwargs"] = True
    if args.vararg is not None:
        schema["accepts_var_args"] = True
    if required:
        schema["required"] = required
    return schema


def _iter_python_files(repo_root: Path, *, max_files: int) -> list[Path]:
    result: list[Path] = []
    if not repo_root.exists() or not repo_root.is_dir():
        return result

    stack: list[Path] = [repo_root]
    while stack and len(result) < max_files:
        current = stack.pop()
        try:
            entries = sorted(current.iterdir(), key=lambda p: p.name)
        except OSError:
            continue
        subdirs: list[Path] = []
        for entry in entries:
            if entry.is_dir():
                if entry.name in DEFAULT_SKIP_DIRS or entry.name.startswith("."):
                    continue
                subdirs.append(entry)
            elif entry.is_file() and entry.suffix == ".py":
                result.append(entry)
                if len(result) >= max_files:
                    break
        for sub in reversed(subdirs):
            stack.append(sub)
    return result


def _iter_scannable_files(
    repo_root: Path, *, max_files: int, warnings: list[dict[str, Any]] | None = None
) -> list[tuple[Path, str]]:
    result: list[tuple[Path, str]] = []
    if not repo_root.exists() or not repo_root.is_dir():
        if warnings is not None:
            warnings.append(dict(file=".", code="FileNotFoundError", error="Repository root is not a directory"))
        return result

    stack: list[Path] = [repo_root]
    while stack and len(result) < max_files:
        current = stack.pop()
        try:
            entries = sorted(current.iterdir(), key=lambda p: p.name)
        except OSError as exc:
            if warnings is not None:
                warnings.append(dict(file=current.relative_to(repo_root).as_posix(), code="OSError", error=str(exc)))
            continue
        subdirs: list[Path] = []
        for entry in entries:
            if entry.is_dir():
                if entry.name in DEFAULT_SKIP_DIRS or entry.name.startswith("."):
                    continue
                subdirs.append(entry)
            elif entry.is_file():
                lang = detect_language(entry)
                if lang is not None:
                    result.append((entry, lang))
                    if len(result) >= max_files:
                        break
        for sub in reversed(subdirs):
            stack.append(sub)
    return result


def compute_repo_fingerprint(repo_root: str | Path, *, max_files: int = 300) -> str:
    """Compute a stable SHA-256 fingerprint over scannable repository files."""
    _require_int(max_files, "max_files", min_value=1)
    root_path = Path(repo_root)
    if not root_path.exists() or not root_path.is_dir():
        raise FileNotFoundError(f"Repository root does not exist: {root_path.name}")

    scanned = _iter_scannable_files(root_path, max_files=max_files)
    records: list[tuple[str, int, int]] = []
    for file_path, _ in scanned:
        try:
            st = file_path.stat()
        except OSError:
            continue
        rel_posix = file_path.relative_to(root_path).as_posix()
        records.append((rel_posix, st.st_size, st.st_mtime_ns))

    records.sort(key=lambda item: item[0])
    digest = hashlib.sha256()
    for rel_posix, size, mtime_ns in records:
        digest.update(f"{rel_posix}|{size}|{mtime_ns}\n".encode("utf-8"))
    return digest.hexdigest()


def _module_path_from_rel(rel_posix: str) -> str:
    if rel_posix.endswith("/__init__.py"):
        base = rel_posix[: -len("/__init__.py")]
    elif rel_posix == "__init__.py":
        base = ""
    elif rel_posix.endswith(".py"):
        base = rel_posix[:-3]
    else:
        base = rel_posix
    return base.replace("/", ".")


@dataclass(frozen=True, slots=True)
class StateAddressEntry:
    address: str
    kind: str
    source_file: str
    lineno: int
    writable: bool = True
    summary: str = ""
    language: str = "python"
    runtime_hint: str = ""
    on_mutated: str = ""
    slot_type: str = ""
    value_type: str = ""
    pointer_chain: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        _require_non_empty_str(self.address, "address")
        _require_non_empty_str(self.kind, "kind")
        _require_non_empty_str(self.source_file, "source_file")
        _require_int(self.lineno, "lineno", min_value=1)
        _require_bool(self.writable, "writable")
        _require_str(self.summary, "summary")
        _require_non_empty_str(self.language, "language")
        _require_str(self.runtime_hint, "runtime_hint")
        _require_str(self.on_mutated, "on_mutated")
        _require_str(self.slot_type, "slot_type")
        _require_str(self.value_type, "value_type")
        if not isinstance(self.pointer_chain, tuple) or not all(
            isinstance(step, str) and step.strip() for step in self.pointer_chain
        ):
            raise TypeError("pointer_chain must be a tuple of non-empty strings")

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "address": self.address,
            "kind": self.kind,
            "source_file": self.source_file,
            "lineno": self.lineno,
            "writable": self.writable,
            "summary": self.summary,
            "language": self.language,
            "runtime_hint": self.runtime_hint,
            "on_mutated": self.on_mutated,
        }
        if self.slot_type:
            payload["slot_type"] = self.slot_type
        if self.value_type:
            payload["value_type"] = self.value_type
        if self.pointer_chain:
            payload["pointer_chain"] = list(self.pointer_chain)
        return payload

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> StateAddressEntry:
        if not isinstance(data, Mapping):
            raise TypeError("StateAddressEntry data must be a mapping")
        raw_chain = data.get("pointer_chain", ())
        if isinstance(raw_chain, str):
            chain = tuple(part.strip() for part in raw_chain.split(",") if part.strip())
        elif isinstance(raw_chain, (list, tuple)):
            chain = tuple(str(step).strip() for step in raw_chain if str(step).strip())
        else:
            raise TypeError("pointer_chain must be a sequence of strings")
        return cls(
            address=data["address"],
            kind=data["kind"],
            source_file=data["source_file"],
            lineno=data["lineno"],
            writable=data.get("writable", True),
            summary=data.get("summary", ""),
            language=data.get("language", "python"),
            runtime_hint=data.get("runtime_hint", ""),
            on_mutated=data.get("on_mutated", ""),
            slot_type=str(data.get("slot_type", "") or ""),
            value_type=str(data.get("value_type", "") or ""),
            pointer_chain=chain,
        )


@dataclass(frozen=True, slots=True)
class BaseCommandEntry:
    name: str
    call_path: str
    category: str
    params_schema: dict[str, Any]
    source_file: str
    lineno: int
    summary: str = ""
    language: str = "python"
    runtime_hint: str = ""
    effect: str = "external_io"

    def __post_init__(self) -> None:
        _require_non_empty_str(self.name, "name")
        _require_non_empty_str(self.call_path, "call_path")
        _require_non_empty_str(self.category, "category")
        if self.category not in VALID_COMMAND_CATEGORIES:
            raise ValueError(
                f"category must be one of {sorted(VALID_COMMAND_CATEGORIES)}, got {self.category!r}"
            )
        object.__setattr__(
            self, "params_schema", _require_mapping_copy(self.params_schema, "params_schema")
        )
        _require_non_empty_str(self.source_file, "source_file")
        _require_int(self.lineno, "lineno", min_value=1)
        _require_str(self.summary, "summary")
        _require_non_empty_str(self.language, "language")
        _require_str(self.runtime_hint, "runtime_hint")
        _require_non_empty_str(self.effect, "effect")
        if self.effect not in VALID_COMMAND_EFFECTS:
            raise ValueError(
                f"effect must be one of {sorted(VALID_COMMAND_EFFECTS)}, got {self.effect!r}"
            )

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "call_path": self.call_path,
            "category": self.category,
            "params_schema": copy.deepcopy(self.params_schema),
            "source_file": self.source_file,
            "lineno": self.lineno,
            "summary": self.summary,
            "language": self.language,
            "runtime_hint": self.runtime_hint,
            "effect": self.effect,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> BaseCommandEntry:
        if not isinstance(data, Mapping):
            raise TypeError("BaseCommandEntry data must be a mapping")
        return cls(
            name=data["name"],
            call_path=data["call_path"],
            category=data["category"],
            params_schema=data.get("params_schema", {}),
            source_file=data["source_file"],
            lineno=data["lineno"],
            summary=data.get("summary", ""),
            language=data.get("language", "python"),
            runtime_hint=data.get("runtime_hint", ""),
            effect=data.get("effect", "external_io"),
        )


@dataclass(frozen=True, slots=True)
class JizaiTrainerTable:
    app_name: str
    root_hint: str
    addresses: tuple[StateAddressEntry, ...] = ()
    commands: tuple[BaseCommandEntry, ...] = ()
    version: int = 1
    languages: tuple[str, ...] = ()
    repo_fingerprint: str = ""

    def __post_init__(self) -> None:
        _require_non_empty_str(self.app_name, "app_name")
        _require_str(self.root_hint, "root_hint")
        _require_int(self.version, "version", min_value=1)
        _require_str(self.repo_fingerprint, "repo_fingerprint")
        addr_tuple = tuple(self.addresses)
        for item in addr_tuple:
            if not isinstance(item, StateAddressEntry):
                raise TypeError("addresses must contain StateAddressEntry instances")
        cmd_tuple = tuple(self.commands)
        for item in cmd_tuple:
            if not isinstance(item, BaseCommandEntry):
                raise TypeError("commands must contain BaseCommandEntry instances")
        seen_langs: list[str] = []
        for lang in self.languages:
            _require_non_empty_str(lang, "languages item")
            if lang not in seen_langs:
                seen_langs.append(lang)
        object.__setattr__(self, "addresses", addr_tuple)
        object.__setattr__(self, "commands", cmd_tuple)
        object.__setattr__(self, "languages", tuple(seen_langs))

    def to_dict(self) -> dict[str, Any]:
        return {
            "app_name": self.app_name,
            "root_hint": self.root_hint,
            "version": self.version,
            "languages": list(self.languages),
            "repo_fingerprint": self.repo_fingerprint,
            "addresses": [entry.to_dict() for entry in self.addresses],
            "commands": [entry.to_dict() for entry in self.commands],
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> JizaiTrainerTable:
        if not isinstance(data, Mapping):
            raise TypeError("JizaiTrainerTable data must be a mapping")
        raw_addresses = data.get("addresses", ())
        raw_commands = data.get("commands", ())
        raw_languages = data.get("languages", ())
        return cls(
            app_name=data["app_name"],
            root_hint=data.get("root_hint", ""),
            addresses=tuple(StateAddressEntry.from_dict(item) for item in raw_addresses),
            commands=tuple(BaseCommandEntry.from_dict(item) for item in raw_commands),
            version=data.get("version", 1),
            languages=tuple(raw_languages),
            repo_fingerprint=data.get("repo_fingerprint", ""),
        )

    def merge_entries(
        self,
        *,
        addresses: Iterable[StateAddressEntry] = (),
        commands: Iterable[BaseCommandEntry] = (),
    ) -> JizaiTrainerTable:
        addr_map: dict[str, StateAddressEntry] = {
            entry.address: entry for entry in self.addresses
        }
        merged_langs: list[str] = list(self.languages)
        for entry in addresses:
            if not isinstance(entry, StateAddressEntry):
                raise TypeError("addresses must contain StateAddressEntry instances")
            addr_map[entry.address] = entry
            if entry.language not in merged_langs:
                merged_langs.append(entry.language)

        cmd_map: dict[str, BaseCommandEntry] = {
            entry.call_path: entry for entry in self.commands
        }
        for entry in commands:
            if not isinstance(entry, BaseCommandEntry):
                raise TypeError("commands must contain BaseCommandEntry instances")
            cmd_map[entry.call_path] = entry
            if entry.language not in merged_langs:
                merged_langs.append(entry.language)

        return JizaiTrainerTable(
            app_name=self.app_name,
            root_hint=self.root_hint,
            addresses=tuple(addr_map.values()),
            commands=tuple(cmd_map.values()),
            version=self.version + 1,
            languages=tuple(merged_langs),
            repo_fingerprint=self.repo_fingerprint,
        )


@dataclass(frozen=True, slots=True)
class DeepSlice:
    symbol: str
    source_file: str
    start_line: int
    end_line: int
    score: float
    reason: str
    snippet: str

    def __post_init__(self) -> None:
        _require_non_empty_str(self.symbol, "symbol")
        _require_non_empty_str(self.source_file, "source_file")
        _require_int(self.start_line, "start_line", min_value=1)
        _require_int(self.end_line, "end_line", min_value=self.start_line)
        _require_str(self.reason, "reason")
        _require_str(self.snippet, "snippet")


@dataclass(frozen=True, slots=True)
class DeepDigJob:
    job_id: str
    goal: str
    status: str
    slices: tuple[DeepSlice, ...] = ()
    error: str | None = None
    callback_error: str | None = None

    def __post_init__(self) -> None:
        _require_non_empty_str(self.job_id, "job_id")
        _require_non_empty_str(self.goal, "goal")
        if self.status not in VALID_DIG_STATUSES:
            raise ValueError(f"status must be one of {sorted(VALID_DIG_STATUSES)}")
        object.__setattr__(self, "slices", tuple(self.slices))


class QuickTableBuilder:
    """Fast pure-stdlib polyglot AST/lexical scanner that extracts a baseline JizaiTrainerTable."""

    def __init__(self) -> None:
        self._polyglot = PolyglotScanner()

    def build_base_table(
        self, repo_root: str | Path, *, max_files: int = 150, app_name: str | None = None,
        max_file_bytes: int | None = None, max_entries: int | None = None,
    ) -> JizaiTrainerTable:
        return self.build_base_table_report(repo_root, max_files=max_files, app_name=app_name,
                                            max_file_bytes=max_file_bytes, max_entries=max_entries)["table"]

    def build_base_table_report(
        self, repo_root: str | Path, *, max_files: int = 150, app_name: str | None = None,
        max_file_bytes: int | None = None, max_entries: int | None = None,
    ) -> dict[str, Any]:
        max_file_bytes = self._polyglot.max_file_bytes if max_file_bytes is None else max_file_bytes
        max_entries = self._polyglot.max_entries if max_entries is None else max_entries
        _require_int(max_file_bytes, "max_file_bytes", min_value=1)
        _require_int(max_entries, "max_entries", min_value=1)
        warnings: list[dict[str, Any]] = []
        _require_int(max_files, "max_files", min_value=1)
        root_path = Path(repo_root)
        if not root_path.exists() or not root_path.is_dir():
            raise FileNotFoundError(f"Repository root does not exist: {root_path.name}")

        resolved_app_name = app_name or root_path.name or "unknown_app"
        scannable_files = _iter_scannable_files(root_path, max_files=max_files + 1, warnings=warnings)
        truncated = len(scannable_files) > max_files
        if truncated:
            warnings.append(dict(file=".", code="max_files", limit=max_files))
        scannable_files = scannable_files[:max_files]
        repo_fingerprint = compute_repo_fingerprint(
            root_path, max_files=max(max_files, 300)
        )

        scored_addresses: list[tuple[int, StateAddressEntry]] = []
        scored_commands: list[tuple[int, BaseCommandEntry]] = []
        detected_languages: set[str] = set()

        for file_path, lang in scannable_files:
            rel_posix = file_path.relative_to(root_path).as_posix()
            if lang == "python":
                mod_prefix = _module_path_from_rel(rel_posix)
                try:
                    with file_path.open("rb") as stream:
                        raw = stream.read(max_file_bytes + 1)
                    if len(raw) > max_file_bytes:
                        warnings.append(dict(file=rel_posix, code="max_file_bytes", limit=max_file_bytes))
                        truncated = True
                        continue
                    source = raw.decode("utf-8")
                    tree = ast.parse(source, filename=rel_posix)
                except (OSError, UnicodeError, SyntaxError) as exc:
                    warnings.append(dict(file=rel_posix, code=type(exc).__name__, error=str(exc)))
                    continue
                detected_languages.add("python")
                self._scan_module(
                    tree=tree,
                    rel_posix=rel_posix,
                    mod_prefix=mod_prefix,
                    scored_addresses=scored_addresses,
                    scored_commands=scored_commands,
                )
            else:
                report = self._polyglot.scan_file_report(
                    file_path, rel_posix=rel_posix, language=lang, max_file_bytes=max_file_bytes, max_entries=max_entries
                )
                warnings.extend(report["warnings"])
                truncated |= report["truncated"]
                addrs, cmds = report["addresses"], report["commands"]
                if addrs or cmds:
                    detected_languages.add(lang)
                    scored_addresses.extend(addrs)
                    scored_commands.extend(cmds)

        scored_addresses.sort(key=lambda item: (-item[0], item[1].address))
        scored_commands.sort(key=lambda item: (-item[0], item[1].call_path))

        seen_addr: set[str] = set()
        unique_addresses: list[StateAddressEntry] = []
        for _, entry in scored_addresses:
            if entry.address not in seen_addr:
                seen_addr.add(entry.address)
                unique_addresses.append(entry)

        seen_cmd: set[str] = set()
        unique_commands: list[BaseCommandEntry] = []
        for _, entry in scored_commands:
            if entry.call_path not in seen_cmd:
                seen_cmd.add(entry.call_path)
                unique_commands.append(entry)

        ordered_langs = tuple(
            lang for lang in SUPPORTED_POLYGLOT_LANGUAGES if lang in detected_languages
        )

        if len(unique_addresses) + len(unique_commands) > max_entries:
            unique_addresses = unique_addresses[:max_entries]
            unique_commands = unique_commands[:max(0, max_entries - len(unique_addresses))]
            warnings.append(dict(file=".", code="max_entries", limit=max_entries))
            truncated = True
        table = JizaiTrainerTable(
            app_name=resolved_app_name,
            root_hint=root_path.name,
            addresses=tuple(unique_addresses),
            commands=tuple(unique_commands),
            version=1,
            languages=ordered_langs,
            repo_fingerprint=repo_fingerprint,
        )
        return dict(table=table, warnings=warnings, truncated=truncated)

    def _scan_module(
        self,
        *,
        tree: ast.Module,
        rel_posix: str,
        mod_prefix: str,
        scored_addresses: list[tuple[int, StateAddressEntry]],
        scored_commands: list[tuple[int, BaseCommandEntry]],
    ) -> None:
        prefix = f"{mod_prefix}." if mod_prefix else ""

        for node in tree.body:
            if isinstance(node, ast.ClassDef):
                self._scan_class(
                    cls_node=node,
                    rel_posix=rel_posix,
                    prefix=prefix,
                    scored_addresses=scored_addresses,
                    scored_commands=scored_commands,
                )
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                if node.name.startswith("_"):
                    continue
                category, score = _classify_command(node.name)
                if category is None:
                    continue
                entry = BaseCommandEntry(
                    name=node.name,
                    call_path=f"{prefix}{node.name}",
                    category=category,
                    params_schema=_extract_params_schema(node),
                    source_file=rel_posix,
                    lineno=node.lineno,
                    summary=_first_doc_line(node),
                )
                scored_commands.append((score, entry))
            elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
                var_name = node.target.id
                if var_name.startswith("_"):
                    continue
                score = _score_state_name(var_name, is_dataclass=False)
                if score >= 4:
                    scored_addresses.append(
                        (
                            score,
                            StateAddressEntry(
                                address=f"{prefix}{var_name}",
                                kind="module_var",
                                source_file=rel_posix,
                                lineno=node.lineno,
                                writable=not var_name.isupper(),
                                summary=f"Module state variable {var_name}",
                            ),
                        )
                    )

    def _scan_class(
        self,
        *,
        cls_node: ast.ClassDef,
        rel_posix: str,
        prefix: str,
        scored_addresses: list[tuple[int, StateAddressEntry]],
        scored_commands: list[tuple[int, BaseCommandEntry]],
    ) -> None:
        if cls_node.name.startswith("_"):
            return
        is_dc = _is_dataclass_node(cls_node)
        is_frozen = _is_dataclass_frozen(cls_node)
        cls_path = f"{prefix}{cls_node.name}"
        cls_doc = _first_doc_line(cls_node)

        setters: set[str] = set()
        for item in cls_node.body:
            if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                setter_target = _setter_property_name(item)
                if setter_target:
                    setters.add(setter_target)

        for item in cls_node.body:
            if isinstance(item, ast.AnnAssign) and isinstance(item.target, ast.Name):
                field_name = item.target.id
                if field_name.startswith("_"):
                    continue
                score = _score_state_name(field_name, is_dataclass=is_dc)
                if is_dc or score >= 4:
                    scored_addresses.append(
                        (
                            score + (2 if is_dc else 0),
                            StateAddressEntry(
                                address=f"{cls_path}.{field_name}",
                                kind="dataclass_field" if is_dc else "class_attr",
                                source_file=rel_posix,
                                lineno=item.lineno,
                                writable=not is_frozen,
                                summary=cls_doc or f"{cls_node.name}.{field_name}",
                            ),
                        )
                    )
            elif isinstance(item, ast.Assign):
                for target in item.targets:
                    if isinstance(target, ast.Name) and not target.id.startswith("_"):
                        score = _score_state_name(target.id, is_dataclass=is_dc)
                        if is_dc or score >= 4:
                            scored_addresses.append(
                                (
                                    score,
                                    StateAddressEntry(
                                        address=f"{cls_path}.{target.id}",
                                        kind="dataclass_field" if is_dc else "class_attr",
                                        source_file=rel_posix,
                                        lineno=item.lineno,
                                        writable=not is_frozen and not target.id.isupper(),
                                        summary=cls_doc or f"{cls_node.name}.{target.id}",
                                    ),
                                )
                            )
            elif isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                if item.name == "__init__":
                    self._scan_init_attrs(
                        init_node=item,
                        cls_path=cls_path,
                        cls_name=cls_node.name,
                        rel_posix=rel_posix,
                        scored_addresses=scored_addresses,
                    )
                    continue
                if item.name.startswith("_"):
                    continue
                if _setter_property_name(item) is not None:
                    continue
                if _has_decorator(item, "property"):
                    score = _score_state_name(item.name, is_dataclass=False) + 2
                    scored_addresses.append(
                        (
                            score,
                            StateAddressEntry(
                                address=f"{cls_path}.{item.name}",
                                kind="property",
                                source_file=rel_posix,
                                lineno=item.lineno,
                                writable=item.name in setters,
                                summary=_first_doc_line(item)
                                or f"Property {cls_node.name}.{item.name}",
                            ),
                        )
                    )
                    continue

                category, score = _classify_command(item.name)
                if category is None:
                    continue
                scored_commands.append(
                    (
                        score + 1,
                        BaseCommandEntry(
                            name=item.name,
                            call_path=f"{cls_path}.{item.name}",
                            category=category,
                            params_schema=_extract_params_schema(item),
                            source_file=rel_posix,
                            lineno=item.lineno,
                            summary=_first_doc_line(item),
                        ),
                    )
                )

    def _scan_init_attrs(
        self,
        *,
        init_node: ast.FunctionDef | ast.AsyncFunctionDef,
        cls_path: str,
        cls_name: str,
        rel_posix: str,
        scored_addresses: list[tuple[int, StateAddressEntry]],
    ) -> None:
        pending = list(init_node.body)
        while pending:
            sub = pending.pop(0)
            if isinstance(sub, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                continue
            if isinstance(sub, (ast.If, ast.For, ast.AsyncFor, ast.While, ast.With, ast.AsyncWith,
                                ast.Try, ast.TryStar, ast.Match, ast.ExceptHandler, ast.match_case)):
                pending[0:0] = list(ast.iter_child_nodes(sub))
            target_attr: str | None = None
            lineno = getattr(sub, "lineno", init_node.lineno)
            if isinstance(sub, ast.Assign):
                for target in sub.targets:
                    if (
                        isinstance(target, ast.Attribute)
                        and isinstance(target.value, ast.Name)
                        and target.value.id == "self"
                    ):
                        target_attr = target.attr
                        break
            elif isinstance(sub, ast.AnnAssign):
                if (
                    isinstance(sub.target, ast.Attribute)
                    and isinstance(sub.target.value, ast.Name)
                    and sub.target.value.id == "self"
                ):
                    target_attr = sub.target.attr

            if target_attr and not target_attr.startswith("_"):
                score = _score_state_name(target_attr, is_dataclass=False)
                if score >= 4:
                    scored_addresses.append(
                        (
                            score,
                            StateAddressEntry(
                                address=f"{cls_path}.{target_attr}",
                                kind="instance_attr",
                                source_file=rel_posix,
                                lineno=lineno,
                                writable=True,
                                summary=f"Instance attribute {cls_name}.{target_attr}",
                            ),
                        )
                    )


class AsyncDeepMiner:
    """Goal-driven polyglot slicer and background thread job runner for AI deep reading."""

    def __init__(self, *, max_completed_jobs: int = 128) -> None:
        _require_int(max_completed_jobs, "max_completed_jobs", min_value=1)
        self.max_completed_jobs = max_completed_jobs
        self._lock = threading.Lock()
        self._jobs: dict[str, DeepDigJob] = {}
        self._events: dict[str, threading.Event] = {}
        self._polyglot = PolyglotScanner()

    def plan_deep_slices(
        self,
        repo_root: str | Path,
        goal: str,
        *,
        top_k: int = 5,
        max_files: int = 150,
    ) -> tuple[DeepSlice, ...]:
        _require_non_empty_str(goal, "goal")
        _require_int(top_k, "top_k", min_value=1)
        _require_int(max_files, "max_files", min_value=1)

        root_path = Path(repo_root)
        if not root_path.exists() or not root_path.is_dir():
            raise FileNotFoundError(f"Repository root does not exist: {root_path.name}")

        goal_tokens = set(_tokenize(goal))
        if not goal_tokens:
            return ()

        scannable_files = _iter_scannable_files(root_path, max_files=max_files)
        candidates: list[DeepSlice] = []

        for file_path, lang in scannable_files:
            rel_posix = file_path.relative_to(root_path).as_posix()
            if lang == "python":
                mod_prefix = _module_path_from_rel(rel_posix)
                prefix = f"{mod_prefix}." if mod_prefix else ""
                try:
                    source = file_path.read_text(encoding="utf-8")
                    tree = ast.parse(source, filename=rel_posix)
                except (OSError, UnicodeDecodeError, SyntaxError):
                    continue

                lines = source.splitlines()
                for node in tree.body:
                    if isinstance(node, ast.ClassDef) and not node.name.startswith("_"):
                        self._score_node(
                            node=node,
                            symbol=f"{prefix}{node.name}",
                            rel_posix=rel_posix,
                            lines=lines,
                            goal_tokens=goal_tokens,
                            candidates=candidates,
                        )
                        for member in node.body:
                            if isinstance(
                                member, (ast.FunctionDef, ast.AsyncFunctionDef)
                            ) and not member.name.startswith("_"):
                                self._score_node(
                                    node=member,
                                    symbol=f"{prefix}{node.name}.{member.name}",
                                    rel_posix=rel_posix,
                                    lines=lines,
                                    goal_tokens=goal_tokens,
                                    candidates=candidates,
                                )
                    elif isinstance(
                        node, (ast.FunctionDef, ast.AsyncFunctionDef)
                    ) and not node.name.startswith("_"):
                        self._score_node(
                            node=node,
                            symbol=f"{prefix}{node.name}",
                            rel_posix=rel_posix,
                            lines=lines,
                            goal_tokens=goal_tokens,
                            candidates=candidates,
                        )
            else:
                blocks = self._polyglot.extract_symbol_blocks(
                    file_path, rel_posix=rel_posix, language=lang
                )
                for block in blocks:
                    sym_tokens = set(_tokenize(block.symbol))
                    body_tokens = set(_tokenize(block.snippet))
                    sym_hits = goal_tokens & sym_tokens
                    body_hits = goal_tokens & body_tokens
                    score = len(sym_hits) * 4.0 + len(body_hits) * 1.0
                    if score <= 0.0:
                        continue
                    matched = sorted(sym_hits | body_hits)
                    candidates.append(
                        DeepSlice(
                            symbol=block.symbol,
                            source_file=rel_posix,
                            start_line=block.start_line,
                            end_line=block.end_line,
                            score=score,
                            reason=f"lang={block.language};matched={','.join(matched[:6])}",
                            snippet=block.snippet,
                        )
                    )

        candidates.sort(key=lambda s: (-s.score, s.source_file, s.start_line))
        return tuple(candidates[:top_k])

    def _score_node(
        self,
        *,
        node: ast.AST,
        symbol: str,
        rel_posix: str,
        lines: list[str],
        goal_tokens: set[str],
        candidates: list[DeepSlice],
    ) -> None:
        start_line = getattr(node, "lineno", 1)
        end_line = getattr(node, "end_lineno", start_line) or start_line
        end_line = max(start_line, min(end_line, len(lines)))
        snippet_lines = lines[start_line - 1 : end_line]
        snippet = "\n".join(snippet_lines[:40])

        sym_tokens = set(_tokenize(symbol))
        doc_tokens = set(_tokenize(_first_doc_line(node)))
        body_tokens = set(_tokenize(snippet))

        sym_hits = goal_tokens & sym_tokens
        doc_hits = goal_tokens & doc_tokens
        body_hits = goal_tokens & body_tokens

        score = len(sym_hits) * 4.0 + len(doc_hits) * 2.5 + len(body_hits) * 1.0
        if score <= 0.0:
            return

        matched = sorted(sym_hits | doc_hits | body_hits)
        reason = f"matched={','.join(matched[:6])}"
        candidates.append(
            DeepSlice(
                symbol=symbol,
                source_file=rel_posix,
                start_line=start_line,
                end_line=end_line,
                score=score,
                reason=reason,
                snippet=snippet,
            )
        )

    def submit_dig_job(
        self,
        repo_root: str | Path,
        goal: str,
        callback: Callable[[DeepDigJob], None] | None = None,
        *,
        top_k: int = 5,
        max_files: int = 150,
    ) -> str:
        _require_non_empty_str(goal, "goal")
        job_id = f"dig-{uuid.uuid4().hex[:12]}"
        done_event = threading.Event()
        initial_job = DeepDigJob(job_id=job_id, goal=goal, status="pending")

        with self._lock:
            self._jobs[job_id] = initial_job
            self._events[job_id] = done_event

        def _worker() -> None:
            with self._lock:
                self._jobs[job_id] = DeepDigJob(job_id=job_id, goal=goal, status="running")
            try:
                slices = self.plan_deep_slices(
                    repo_root, goal, top_k=top_k, max_files=max_files
                )
                finished = DeepDigJob(
                    job_id=job_id,
                    goal=goal,
                    status="completed",
                    slices=slices,
                )
            except Exception as exc:
                finished = DeepDigJob(
                    job_id=job_id,
                    goal=goal,
                    status="failed",
                    error=str(exc),
                )

            with self._lock:
                self._jobs[job_id] = finished
            if callback is not None:
                try:
                    callback(finished)
                except Exception as cb_exc:
                    finished = replace(finished, callback_error=str(cb_exc))
            with self._lock:
                self._jobs.pop(job_id)
                self._jobs[job_id] = finished
                done_event.set()
                completed = [key for key in self._jobs if self._events[key].is_set()]
                for key in completed[:-self.max_completed_jobs]:
                    del self._jobs[key]
                    del self._events[key]

        thread = threading.Thread(
            target=_worker, name=f"jizaihou-deep-miner-{job_id}", daemon=True
        )
        thread.start()
        return job_id

    def get_job(self, job_id: str) -> DeepDigJob:
        with self._lock:
            if job_id not in self._jobs:
                raise KeyError(f"Unknown dig job_id: {job_id}")
            return self._jobs[job_id]

    def get_job_report(self, job_id: str) -> dict[str, Any]:
        return asdict(self.get_job(job_id))

    def wait_job(self, job_id: str, *, timeout: float | None = 5.0) -> DeepDigJob:
        with self._lock:
            if job_id not in self._events:
                raise KeyError(f"Unknown dig job_id: {job_id}")
            event = self._events[job_id]
        event.wait(timeout=timeout)
        return self.get_job(job_id)

    def merge_discovered(
        self,
        base_table: JizaiTrainerTable,
        *,
        addresses: Iterable[StateAddressEntry] = (),
        commands: Iterable[BaseCommandEntry] = (),
    ) -> JizaiTrainerTable:
        if not isinstance(base_table, JizaiTrainerTable):
            raise TypeError("base_table must be a JizaiTrainerTable")
        return base_table.merge_entries(addresses=addresses, commands=commands)
