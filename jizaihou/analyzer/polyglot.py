from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path
import re
from typing import TYPE_CHECKING, Any

try:
    import tomllib
except ModuleNotFoundError:  # pragma: no cover - Python < 3.11 fallback
    tomllib = None  # type: ignore[assignment]

if TYPE_CHECKING:
    from .trainer_table import BaseCommandEntry, StateAddressEntry

SUPPORTED_POLYGLOT_LANGUAGES: tuple[str, ...] = (
    "python",
    "typescript",
    "javascript",
    "rust",
    "go",
    "cpp",
    "csharp",
    "config",
)

EXTENSION_LANGUAGE_MAP: dict[str, str] = {
    ".py": "python",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".mts": "typescript",
    ".cts": "typescript",
    ".js": "javascript",
    ".jsx": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".rs": "rust",
    ".go": "go",
    ".h": "cpp",
    ".hh": "cpp",
    ".hpp": "cpp",
    ".hxx": "cpp",
    ".cpp": "cpp",
    ".cc": "cpp",
    ".cxx": "cpp",
    ".cs": "csharp",
    ".json": "config",
    ".toml": "config",
}

SKIP_CONFIG_FILENAMES: frozenset[str] = frozenset(
    {
        "package-lock.json",
        "yarn.lock",
        "pnpm-lock.yaml",
        "composer.lock",
        "cargo.lock",
    }
)

MAX_CONFIG_BYTES: int = 256 * 1024

_TS_INTERFACE_RE = re.compile(
    r"^\s*(?:export\s+)?(?:declare\s+)?(?:interface|class)\s+([A-Za-z_][A-Za-z0-9_]*)\b"
)
_TS_STORE_RE = re.compile(
    r"^\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?:create|defineStore|createSlice)\b"
)
_TS_TOP_FN_RE = re.compile(
    r"^\s*(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(([^)]*)\)"
)
_TS_ARROW_FN_RE = re.compile(
    r"^\s*(?:export\s+)?(?:const|let)\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?:async\s+)?\(([^)]*)\)\s*(?::[^=]+)?=>"
)
_TS_METHOD_RE = re.compile(
    r"^\s*(?:(?:public|protected|private|static|readonly|async|override)\s+)*([A-Za-z_][A-Za-z0-9_]*)\s*\(([^)]*)\)\s*(?::[^{;]+)?\{"
)
_TS_FIELD_RE = re.compile(
    r"^\s*(?:(public|protected|private|static)\s+)?(readonly\s+)?([A-Za-z_][A-Za-z0-9_]*)\??\s*:\s*([^;=,{]+)"
)
_TS_OBJ_PROP_RE = re.compile(
    r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*:\s*(?:async\s*)?\(([^)]*)\)\s*=>"
)
_TS_OBJ_FIELD_RE = re.compile(
    r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*:\s*([^,{]+?)\s*,?\s*$"
)
_TS_SKIP_NAMES: frozenset[str] = frozenset(
    {"if", "for", "while", "switch", "catch", "constructor", "return", "else", "try"}
)

_RUST_STRUCT_RE = re.compile(
    r"^\s*pub(?:\([^)]*\))?\s+struct\s+([A-Za-z_][A-Za-z0-9_]*)\b"
)
_RUST_IMPL_RE = re.compile(
    r"^\s*impl(?:<[^>]*>)?\s+(?:[A-Za-z0-9_:<>]+\s+for\s+)?([A-Za-z_][A-Za-z0-9_]*)\b"
)
_RUST_PUB_FIELD_RE = re.compile(
    r"^\s*pub(?:\([^)]*\))?\s+([A-Za-z_][A-Za-z0-9_]*)\s*:\s*([^,}]+)"
)
_RUST_PUB_FN_RE = re.compile(
    r"^\s*pub(?:\([^)]*\))?\s+(?:async\s+)?(?:unsafe\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?:<[^>]*>)?\s*\(([^)]*)\)"
)

_GO_STRUCT_RE = re.compile(r"^\s*type\s+([A-Z][A-Za-z0-9_]*)\s+struct\b")
_GO_FIELD_RE = re.compile(r"^\s*([A-Z][A-Za-z0-9_]*)\s+([A-Za-z0-9_\[\]\*\.]+)")
_GO_METHOD_RE = re.compile(
    r"^\s*func\s*\(\s*[A-Za-z_][A-Za-z0-9_]*\s+(\*?)([A-Za-z_][A-Za-z0-9_]*)\s*\)\s*([A-Z][A-Za-z0-9_]*)\s*\(([^)]*)\)"
)
_GO_FUNC_RE = re.compile(r"^\s*func\s+([A-Z][A-Za-z0-9_]*)\s*\(([^)]*)\)")

_CPP_CLASS_RE = re.compile(
    r"^\s*(?:template\s*<[^>]*>\s*)?(class|struct)\s+(?:[A-Z0-9_]+\s+)*([A-Za-z_][A-Za-z0-9_]*)\b"
)
_CPP_ACCESS_RE = re.compile(r"^\s*(public|protected|private)\s*:")
_CPP_Q_PROPERTY_RE = re.compile(r"Q_PROPERTY\s*\(([^)]+)\)")
_CPP_METHOD_RE = re.compile(
    r"^\s*(?:(?:virtual|static|inline|explicit|constexpr|const)\s+)*"
    r"(?:[A-Za-z_][A-Za-z0-9_:<>&*\s]+?)\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(([^)]*)\)"
)
_CPP_FIELD_RE = re.compile(
    r"^\s*(?:(const|constexpr|static|mutable)\s+)*"
    r"([A-Za-z_][A-Za-z0-9_:<>&*\s]+?)\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?:=[^;]+)?;"
)

_CS_TYPE_RE = re.compile(
    r"^\s*(?:public|internal|private|protected)?\s*(?:sealed|abstract|static|partial)?\s*"
    r"(?:class|struct|record)\s+([A-Za-z_][A-Za-z0-9_]*)\b"
)
_CS_PROP_RE = re.compile(
    r"^\s*public\s+(?:static\s+|virtual\s+|override\s+)?([A-Za-z0-9_<>\[\]\?\.]+)\s+"
    r"([A-Za-z_][A-Za-z0-9_]*)\s*\{([^}]*)\}"
)
_CS_METHOD_RE = re.compile(
    r"^\s*public\s+(?:static\s+|virtual\s+|override\s+|async\s+)*"
    r"([A-Za-z0-9_<>\[\]\?\.]+)\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(([^)]*)\)"
)
_CS_FIELD_RE = re.compile(
    r"^\s*public\s+(?:(readonly|const|static)\s+)*([A-Za-z0-9_<>\[\]\?\.]+)\s+"
    r"([A-Za-z_][A-Za-z0-9_]*)\s*(?:=[^;]+)?;"
)


@dataclass(frozen=True, slots=True)
class PolyglotSymbolBlock:
    symbol: str
    language: str
    start_line: int
    end_line: int
    snippet: str


def detect_language(path: Path) -> str | None:
    name_lower = path.name.lower()
    if name_lower in SKIP_CONFIG_FILENAMES:
        return None
    return EXTENSION_LANGUAGE_MAP.get(path.suffix.lower())


def strip_comments_and_strings(source: str, *, language: str) -> str:
    """Strip comments and string literals while preserving newlines and line numbers."""
    out: list[str] = []
    n, i = len(source), 0
    regex_allowed, previous = True, ""
    parens: list[bool] = []
    identifier = re.compile(r"[A-Za-z_$][A-Za-z0-9_$]*")
    while i < n:
        start = i
        ch = source[i]
        pair = source[i:i + 2]
        boundary = i == 0 or not re.match(r"[A-Za-z0-9_]", source[i - 1])
        raw = re.match(r'r(#+)?"', source[i:]) if language == "rust" and ch == "r" and boundary else None
        cpp = re.match(r'R"([^\s()\\]*)\(', source[i:]) if language == "cpp" and ch == "R" and boundary else None
        verbatim = re.match(r'(?:\$@|@\$|@)"', source[i:]) if language == "csharp" and ch in "@$" else None
        if raw or cpp:
            marker = '"' + (raw.group(1) or "") if raw else ")" + cpp.group(1) + '"'
            end = source.find(marker, i + (raw or cpp).end())
            i = n if end < 0 else end + len(marker)
        elif pair == "//":
            end = source.find("\n", i)
            i = n if end < 0 else end
        elif pair == "/*":
            i += 2
            depth = 1
            while i < n and depth:
                if source[i:i + 2] == "/*" and language == "rust":
                    depth += 1
                    i += 2
                elif source[i:i + 2] == "*/":
                    depth -= 1
                    i += 2
                else:
                    i += 1
        elif ch == "/" and language in ("javascript", "typescript") and regex_allowed:
            i += 1
            in_class = False
            while i < n and source[i] not in "\r\n":
                c = source[i]
                i += 1
                if c == "\\" and i < n and source[i] not in "\r\n":
                    i += 1
                elif c == "[":
                    in_class = True
                elif c == "]":
                    in_class = False
                elif c == "/" and not in_class:
                    while i < n and source[i].isalpha():
                        i += 1
                    break
        elif ch in "\"'" or verbatim or (ch == "`" and language in ("typescript", "javascript", "go")):
            lifetime = re.match(r"'[A-Za-z_][A-Za-z0-9_]*", source[i:]) if language == "rust" and ch == "'" else None
            if lifetime and source[i + lifetime.end():i + lifetime.end() + 1] != "'":
                out.append(ch)
                i += 1
                continue
            quote = '"' if verbatim else ch
            i += verbatim.end() if verbatim else 1
            while i < n:
                c = source[i]
                if quote == "'" and c in "\r\n":
                    break
                i += 1
                if verbatim and c == '"' and source[i:i + 1] == '"':
                    i += 1
                elif c == quote:
                    break
                elif c == "\\" and not verbatim and not (quote == "`" and language == "go") and i < n:
                    i += 1
        else:
            if pair in ("++", "--"):
                out.append(pair)
                i += 2
                regex_allowed, previous = False, pair
                continue
            word = identifier.match(source, i)
            if word:
                token = word.group()
                regex_allowed = previous != "." and token in {
                    "return", "throw", "case", "yield", "await", "void", "delete", "typeof", "else", "do", "in", "of"}
                previous = token
                out.append(token)
                i = word.end()
                continue
            if not ch.isspace():
                regex_allowed = ch in "=(:,[!&|?{};~%^<>+-*"
                if ch == "(":
                    parens.append(previous in {"if", "while", "for", "with", "switch", "catch"})
                elif ch == ")" and parens:
                    regex_allowed = parens.pop()
                previous = ch
            out.append(ch)
            i += 1
            continue
        if pair not in ("//", "/*"):
            regex_allowed, previous = False, "literal"
        out.append("".join("\n" if c == "\n" else " " for c in source[start:i]))
    return "".join(out)


def _declaration_lines(lines: list[str]) -> list[str]:
    """Fold parameter continuations and Allman braces onto the original header line."""
    lines = lines.copy()
    i = 0
    while i < len(lines):
        start = i
        balance = lines[i].count("(") - lines[i].count(")")
        while balance > 0 and i + 1 < len(lines):
            i += 1
            balance += lines[i].count("(") - lines[i].count(")")
            lines[start] += " " + lines[i].strip()
            lines[i] = ""
        j = i + 1
        while j < len(lines) and not lines[j].strip():
            j += 1
        if lines[start].strip() and j < len(lines) and lines[j].lstrip().startswith("{"):
            lines[start] += " " + lines[j].strip()
            lines[j] = ""
        i += 1
    return lines


def _module_prefix(rel_posix: str) -> str:
    stem = rel_posix.rsplit(".", 1)[0] if "." in rel_posix else rel_posix
    return stem.replace("/", ".")


def _parse_simple_params(raw_params: str, *, language: str = "") -> dict[str, Any]:
    properties: dict[str, dict[str, Any]] = {}
    required: list[str] = []
    cleaned = raw_params.strip()
    if not cleaned:
        return {"type": "object", "properties": properties}

    parts = cleaned.split(",")
    if language == "go":
        # Go groups names before their shared type: a, b int.
        shared_type = "Any"
        for index in range(len(parts) - 1, -1, -1):
            pieces = parts[index].strip().split(maxsplit=1)
            if len(pieces) == 2:
                shared_type = pieces[1]
            if pieces:
                parts[index] = f"{pieces[0]}: {shared_type}"
    for part in parts:
        token = part.strip()
        if not token or token in ("self", "&self", "&mut self", "mut self", "void"):
            continue
        if token.startswith("&") and "self" in token:
            continue
        has_default = "=" in token
        left = token.split("=", 1)[0].strip()
        if ":" in left:
            # TS / Rust style: name?: Type
            name_part, type_part = left.split(":", 1)
            optional = name_part.strip().endswith("?")
            param_name = name_part.strip().rstrip("?").split()[-1]
            param_type = type_part.strip() or "Any"
        else:
            # C++ / C# style: Type name
            pieces = left.replace("*", " * ").split()
            if not pieces:
                continue
            optional = False
            param_name = pieces[-1].strip("&*")
            param_type = " ".join(pieces[:-1]).strip() or "Any"
        if not re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", param_name):
            continue
        properties[param_name] = {"type": param_type}
        if not has_default and not optional:
            required.append(param_name)

    schema: dict[str, Any] = {"type": "object", "properties": properties}
    if required:
        schema["required"] = required
    return schema


class PolyglotScanner:
    """Pure-stdlib multi-language structural scanner for TS/JS, Rust, Go, C++/C#, and configs."""

    def __init__(self, *, max_file_bytes: int = MAX_CONFIG_BYTES, max_files: int = 150,
                 max_entries: int = 10000) -> None:
        for name, limit in (("max_file_bytes", max_file_bytes), ("max_files", max_files), ("max_entries", max_entries)):
            if type(limit) is not int or limit < 1:
                raise ValueError(f"{name} must be an integer >= 1")
        self.max_file_bytes, self.max_files, self.max_entries = max_file_bytes, max_files, max_entries

    def scan_file(
        self, file_path: Path, *, rel_posix: str, language: str | None = None,
    ) -> tuple[list[tuple[int, StateAddressEntry]], list[tuple[int, BaseCommandEntry]]]:
        report = self.scan_file_report(file_path, rel_posix=rel_posix, language=language)
        return report["addresses"], report["commands"]

    def scan_file_report(self, file_path: str | Path, *, rel_posix: str,
                         language: str | None = None, max_file_bytes: int | None = None,
                         max_entries: int | None = None) -> dict[str, Any]:
        from .trainer_table import _require_int
        limit = self.max_file_bytes if max_file_bytes is None else max_file_bytes
        _require_int(limit, "max_file_bytes", min_value=1)
        max_entries = self.max_entries if max_entries is None else max_entries
        _require_int(max_entries, "max_entries", min_value=1)
        file_path = Path(file_path)
        lang = language or detect_language(file_path)
        report = dict(addresses=[], commands=[], languages=[], warnings=[], truncated=False)
        if lang is None or lang == "python":
            return report
        try:
            with file_path.open("rb") as stream:
                raw = stream.read(limit + 1)
            if len(raw) > limit:
                report["warnings"].append(dict(file=rel_posix, code="max_file_bytes", limit=limit))
                report["truncated"] = True
                return report
            raw_source = raw.decode("utf-8")
            lines = _declaration_lines(strip_comments_and_strings(raw_source, language=lang).splitlines())
            raw_lines = raw_source.splitlines()
            options = dict(rel_posix=rel_posix, prefix=_module_prefix(rel_posix))
            if lang in ("typescript", "javascript"):
                addresses, commands = self._scan_ts_js(lines, raw_lines, language=lang, **options)
            elif lang == "cpp":
                addresses, commands = self._scan_cpp(lines, raw_lines, **options)
            elif lang == "config":
                addresses, commands = self._scan_config_file(file_path, rel_posix=rel_posix, source=raw_source)
            elif lang in ("rust", "go", "csharp"):
                addresses, commands = getattr(self, f"_scan_{lang}")(lines, **options)
            else:
                raise ValueError(f"Unsupported language: {lang}")
            report.update(addresses=addresses[:max_entries],
                          commands=commands[:max(0, max_entries - len(addresses))], languages=[lang])
            if len(addresses) + len(commands) > max_entries:
                report["warnings"].append(dict(file=rel_posix, code="max_entries", limit=max_entries))
                report["truncated"] = True
        except (OSError, UnicodeError, ValueError) as exc:
            report["warnings"].append(dict(file=rel_posix, code=type(exc).__name__, error=str(exc)))
        return report

    def scan_repo_report(self, repo_root: str | Path, *, max_files: int | None = None,
                         max_file_bytes: int | None = None, max_entries: int | None = None) -> dict[str, Any]:
        from .trainer_table import _iter_scannable_files, _require_int
        max_files = self.max_files if max_files is None else max_files
        max_entries = self.max_entries if max_entries is None else max_entries
        _require_int(max_files, "max_files", min_value=1)
        _require_int(max_entries, "max_entries", min_value=1)
        if max_file_bytes is not None:
            _require_int(max_file_bytes, "max_file_bytes", min_value=1)
        root = Path(repo_root)
        report = dict(addresses=[], commands=[], languages=[], warnings=[], truncated=False)
        files = _iter_scannable_files(root, max_files=max_files + 1, warnings=report["warnings"])
        if len(files) > max_files:
            report["warnings"].append(dict(file=".", code="max_files", limit=max_files))
            report["truncated"] = True
        for path, lang in files[:max_files]:
            part = self.scan_file_report(path, rel_posix=path.relative_to(root).as_posix(),
                                         language=lang, max_file_bytes=max_file_bytes, max_entries=max_entries)
            for key in ("addresses", "commands", "warnings"):
                report[key].extend(part[key])
            report["languages"] = sorted(set(report["languages"]) | set(part["languages"]))
            report["truncated"] |= part["truncated"]
        if len(report["addresses"]) + len(report["commands"]) > max_entries:
            report["addresses"] = report["addresses"][:max_entries]
            report["commands"] = report["commands"][:max(0, max_entries - len(report["addresses"]))]
            report["warnings"].append(dict(file=".", code="max_entries", limit=max_entries))
            report["truncated"] = True
        return report

    def extract_symbol_blocks(
        self,
        file_path: Path,
        *,
        rel_posix: str,
        language: str | None = None,
    ) -> list[PolyglotSymbolBlock]:
        """Extract brace-delimited symbol blocks (or config sections) for AsyncDeepMiner."""
        lang = language or detect_language(file_path)
        if lang is None or lang == "python":
            return []
        try:
            raw_source = file_path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            return []

        raw_lines = raw_source.splitlines()
        if not raw_lines:
            return []

        prefix = _module_prefix(rel_posix)
        if lang == "config":
            snippet = "\n".join(raw_lines[:40])
            return [
                PolyglotSymbolBlock(
                    symbol=prefix,
                    language="config",
                    start_line=1,
                    end_line=len(raw_lines),
                    snippet=snippet,
                )
            ]

        cleaned = strip_comments_and_strings(raw_source, language=lang)
        brace_lines = cleaned.splitlines()
        lines = _declaration_lines(brace_lines)
        blocks: list[PolyglotSymbolBlock] = []

        # Identify declaration headers and match closing brace
        header_patterns: tuple[re.Pattern[str], ...]
        if lang in ("typescript", "javascript"):
            header_patterns = (_TS_INTERFACE_RE, _TS_STORE_RE, _TS_TOP_FN_RE, _TS_ARROW_FN_RE, _TS_METHOD_RE, _TS_OBJ_PROP_RE)
        elif lang == "rust":
            header_patterns = (_RUST_STRUCT_RE, _RUST_IMPL_RE, _RUST_PUB_FN_RE)
        elif lang == "go":
            header_patterns = (_GO_STRUCT_RE, _GO_METHOD_RE, _GO_FUNC_RE)
        elif lang == "cpp":
            header_patterns = (_CPP_CLASS_RE, _CPP_METHOD_RE)
        elif lang == "csharp":
            header_patterns = (_CS_TYPE_RE, _CS_METHOD_RE)
        else:
            return []

        total = len(lines)
        for idx, line in enumerate(lines):
            sym_name: str | None = None
            for pat in header_patterns:
                m = pat.match(line)
                if m:
                    # Pick last identifier-like group that represents the symbol name
                    if pat is _GO_METHOD_RE:
                        sym_name = f"{m.group(2)}.{m.group(3)}"
                    elif pat is _CPP_CLASS_RE:
                        sym_name = m.group(2)
                    elif pat is _CS_METHOD_RE:
                        sym_name = m.group(2)
                    else:
                        sym_name = m.group(1)
                    break
            if not sym_name or sym_name in _TS_SKIP_NAMES:
                continue

            # Find block end via brace depth
            depth = 0
            started = False
            end_idx = idx
            for j in range(idx, min(total, idx + 120)):
                opens = brace_lines[j].count("{")
                closes = brace_lines[j].count("}")
                if opens > 0:
                    started = True
                depth += opens - closes
                end_idx = j
                if started and depth <= 0:
                    break
                if not started and ";" in brace_lines[j]:
                    break

            snippet = "\n".join(raw_lines[idx : min(end_idx + 1, idx + 40)])
            blocks.append(
                PolyglotSymbolBlock(
                    symbol=f"{prefix}.{sym_name}",
                    language=lang,
                    start_line=idx + 1,
                    end_line=end_idx + 1,
                    snippet=snippet,
                )
            )
        return blocks

    def _scan_ts_js(
        self,
        lines: list[str],
        raw_lines: list[str],
        *,
        rel_posix: str,
        prefix: str,
        language: str,
    ) -> tuple[list[tuple[int, StateAddressEntry]], list[tuple[int, BaseCommandEntry]]]:
        from .trainer_table import (
            BaseCommandEntry,
            StateAddressEntry,
            _classify_command,
            _score_state_name,
        )

        addresses: list[tuple[int, StateAddressEntry]] = []
        commands: list[tuple[int, BaseCommandEntry]] = []
        runtime_hint = "ts/node" if language == "typescript" else "js/node"

        brace_depth = 0
        scope_stack: list[tuple[str, str, int]] = []  # (kind, name, enter_depth)

        for lineno, line in enumerate(lines, start=1):
            stripped = line.strip()
            if not stripped:
                continue

            # Pop exited scopes before evaluating line
            while scope_stack and brace_depth < scope_stack[-1][2]:
                scope_stack.pop()

            current_scope = scope_stack[-1] if scope_stack else None

            if current_scope is None:
                m_type = _TS_INTERFACE_RE.match(line)
                if m_type:
                    type_name = m_type.group(1)
                    scope_kind = "interface" if "interface" in stripped else "class"
                    if "{" in line:
                        scope_stack.append((scope_kind, type_name, brace_depth + 1))
                else:
                    m_store = _TS_STORE_RE.match(line)
                    if m_store and "{" in line:
                        scope_stack.append(("store", m_store.group(1), brace_depth + 1))
                    else:
                        m_fn = _TS_TOP_FN_RE.match(line) or _TS_ARROW_FN_RE.match(line)
                        if m_fn:
                            fn_name, params_raw = m_fn.group(1), m_fn.group(2)
                            cat, score = _classify_command(fn_name)
                            if cat is not None:
                                commands.append(
                                    (
                                        score,
                                        BaseCommandEntry(
                                            name=fn_name,
                                            call_path=f"{prefix}.{fn_name}",
                                            category=cat,
                                            params_schema=_parse_simple_params(params_raw),
                                            source_file=rel_posix,
                                            lineno=lineno,
                                            summary=f"{language} function {fn_name}",
                                            language=language,
                                            runtime_hint=runtime_hint,
                                        ),
                                    )
                                )
            else:
                scope_kind, scope_name, enter_depth = current_scope
                if brace_depth == enter_depth:
                    # Inside direct body of interface / class / store
                    m_obj_fn = _TS_OBJ_PROP_RE.match(line)
                    m_method = _TS_METHOD_RE.match(line) if not m_obj_fn else None
                    if m_obj_fn:
                        fn_name, params_raw = m_obj_fn.group(1), m_obj_fn.group(2)
                        if fn_name not in _TS_SKIP_NAMES and not fn_name.startswith("_"):
                            cat, score = _classify_command(fn_name)
                            if cat is not None:
                                commands.append(
                                    (
                                        score + 1,
                                        BaseCommandEntry(
                                            name=fn_name,
                                            call_path=f"{prefix}.{scope_name}.{fn_name}",
                                            category=cat,
                                            params_schema=_parse_simple_params(params_raw),
                                            source_file=rel_posix,
                                            lineno=lineno,
                                            summary=f"{scope_kind} action {scope_name}.{fn_name}",
                                            language=language,
                                            runtime_hint=runtime_hint,
                                        ),
                                    )
                                )
                    elif m_method:
                        fn_name, params_raw = m_method.group(1), m_method.group(2)
                        if fn_name not in _TS_SKIP_NAMES and not fn_name.startswith("_"):
                            cat, score = _classify_command(fn_name)
                            if cat is not None:
                                commands.append(
                                    (
                                        score + 1,
                                        BaseCommandEntry(
                                            name=fn_name,
                                            call_path=f"{prefix}.{scope_name}.{fn_name}",
                                            category=cat,
                                            params_schema=_parse_simple_params(params_raw),
                                            source_file=rel_posix,
                                            lineno=lineno,
                                            summary=f"{scope_kind} method {scope_name}.{fn_name}",
                                            language=language,
                                            runtime_hint=runtime_hint,
                                        ),
                                    )
                                )
                    else:
                        m_field = _TS_FIELD_RE.match(line)
                        if m_field:
                            vis, readonly_kw, field_name = (
                                m_field.group(1),
                                m_field.group(2),
                                m_field.group(3),
                            )
                            if vis != "private" and not field_name.startswith("_"):
                                score = _score_state_name(field_name, is_dataclass=(scope_kind != "class"))
                                if scope_kind in ("interface", "store") or score >= 3:
                                    addresses.append(
                                        (
                                            score + 2,
                                            StateAddressEntry(
                                                address=f"{prefix}.{scope_name}.{field_name}",
                                                kind=f"{scope_kind}_field",
                                                source_file=rel_posix,
                                                lineno=lineno,
                                                writable=readonly_kw is None,
                                                summary=f"{scope_kind} field {scope_name}.{field_name}",
                                                language=language,
                                                runtime_hint=runtime_hint,
                                            ),
                                        )
                                    )
                        elif scope_kind == "store":
                            m_obj_field = _TS_OBJ_FIELD_RE.match(line)
                            if m_obj_field:
                                field_name = m_obj_field.group(1)
                                if not field_name.startswith("_") and field_name not in _TS_SKIP_NAMES:
                                    score = _score_state_name(field_name, is_dataclass=True)
                                    addresses.append(
                                        (
                                            score + 2,
                                            StateAddressEntry(
                                                address=f"{prefix}.{scope_name}.{field_name}",
                                                kind="store_field",
                                                source_file=rel_posix,
                                                lineno=lineno,
                                                writable=True,
                                                summary=f"store field {scope_name}.{field_name}",
                                                language=language,
                                                runtime_hint=runtime_hint,
                                            ),
                                        )
                                    )

            brace_depth += line.count("{") - line.count("}")
            while scope_stack and brace_depth < scope_stack[-1][2]:
                scope_stack.pop()

        return addresses, commands

    def _scan_rust(
        self,
        lines: list[str],
        *,
        rel_posix: str,
        prefix: str,
    ) -> tuple[list[tuple[int, StateAddressEntry]], list[tuple[int, BaseCommandEntry]]]:
        from .trainer_table import (
            BaseCommandEntry,
            StateAddressEntry,
            _classify_command,
            _score_state_name,
        )

        addresses: list[tuple[int, StateAddressEntry]] = []
        commands: list[tuple[int, BaseCommandEntry]] = []
        runtime_hint = "rust/native"

        brace_depth = 0
        scope_stack: list[tuple[str, str, int]] = []  # ("struct"|"impl", name, enter_depth)

        for lineno, line in enumerate(lines, start=1):
            stripped = line.strip()
            if not stripped:
                continue

            while scope_stack and brace_depth < scope_stack[-1][2]:
                scope_stack.pop()

            current_scope = scope_stack[-1] if scope_stack else None

            if current_scope is None:
                m_struct = _RUST_STRUCT_RE.match(line)
                m_impl = _RUST_IMPL_RE.match(line) if not m_struct else None
                if m_struct and "{" in line:
                    scope_stack.append(("struct", m_struct.group(1), brace_depth + 1))
                elif m_impl and "{" in line:
                    scope_stack.append(("impl", m_impl.group(1), brace_depth + 1))
                else:
                    m_fn = _RUST_PUB_FN_RE.match(line)
                    if m_fn:
                        fn_name, params_raw = m_fn.group(1), m_fn.group(2)
                        cat, score = _classify_command(fn_name)
                        if cat is not None:
                            commands.append(
                                (
                                    score,
                                    BaseCommandEntry(
                                        name=fn_name,
                                        call_path=f"{prefix}.{fn_name}",
                                        category=cat,
                                        params_schema=_parse_simple_params(params_raw),
                                        source_file=rel_posix,
                                        lineno=lineno,
                                        summary=f"Rust pub fn {fn_name}",
                                        language="rust",
                                        runtime_hint=runtime_hint,
                                    ),
                                )
                            )
            else:
                scope_kind, scope_name, enter_depth = current_scope
                if brace_depth == enter_depth:
                    if scope_kind == "struct":
                        m_field = _RUST_PUB_FIELD_RE.match(line)
                        if m_field:
                            field_name = m_field.group(1)
                            score = _score_state_name(field_name, is_dataclass=True)
                            addresses.append(
                                (
                                    score + 2,
                                    StateAddressEntry(
                                        address=f"{prefix}.{scope_name}.{field_name}",
                                        kind="struct_field",
                                        source_file=rel_posix,
                                        lineno=lineno,
                                        writable=True,
                                        summary=f"Rust pub field {scope_name}.{field_name}",
                                        language="rust",
                                        runtime_hint=runtime_hint,
                                    ),
                                )
                            )
                    elif scope_kind == "impl":
                        m_fn = _RUST_PUB_FN_RE.match(line)
                        if m_fn:
                            fn_name, params_raw = m_fn.group(1), m_fn.group(2)
                            params_compact = " ".join(params_raw.split())
                            if "&mut self" in params_compact:
                                cat, score = "mutate", 5
                            elif "&self" in params_compact:
                                cat, score = "inspect", 4
                            else:
                                cat, score = _classify_command(fn_name)
                            if cat is not None:
                                commands.append(
                                    (
                                        score + 1,
                                        BaseCommandEntry(
                                            name=fn_name,
                                            call_path=f"{prefix}.{scope_name}.{fn_name}",
                                            category=cat,
                                            params_schema=_parse_simple_params(params_raw),
                                            source_file=rel_posix,
                                            lineno=lineno,
                                            summary=f"Rust impl {scope_name}::{fn_name}",
                                            language="rust",
                                            runtime_hint=runtime_hint,
                                        ),
                                    )
                                )

            brace_depth += line.count("{") - line.count("}")
            while scope_stack and brace_depth < scope_stack[-1][2]:
                scope_stack.pop()

        return addresses, commands

    def _scan_go(
        self,
        lines: list[str],
        *,
        rel_posix: str,
        prefix: str,
    ) -> tuple[list[tuple[int, StateAddressEntry]], list[tuple[int, BaseCommandEntry]]]:
        from .trainer_table import (
            BaseCommandEntry,
            StateAddressEntry,
            _classify_command,
            _score_state_name,
        )

        addresses: list[tuple[int, StateAddressEntry]] = []
        commands: list[tuple[int, BaseCommandEntry]] = []
        runtime_hint = "go/native"

        brace_depth = 0
        struct_scope: tuple[str, int] | None = None

        for lineno, line in enumerate(lines, start=1):
            stripped = line.strip()
            if not stripped:
                continue

            if struct_scope is not None and brace_depth < struct_scope[1]:
                struct_scope = None

            if struct_scope is None:
                m_struct = _GO_STRUCT_RE.match(line)
                if m_struct and "{" in line:
                    struct_scope = (m_struct.group(1), brace_depth + 1)
                else:
                    m_method = _GO_METHOD_RE.match(line)
                    if m_method:
                        is_ptr, recv_type, fn_name, params_raw = (
                            m_method.group(1) == "*",
                            m_method.group(2),
                            m_method.group(3),
                            m_method.group(4),
                        )
                        cat, score = _classify_command(fn_name)
                        if cat is None:
                            cat, score = ("mutate", 3) if is_ptr else ("inspect", 3)
                        commands.append(
                            (
                                score + 1,
                                BaseCommandEntry(
                                    name=fn_name,
                                    call_path=f"{prefix}.{recv_type}.{fn_name}",
                                    category=cat,
                                    params_schema=_parse_simple_params(params_raw, language="go"),
                                    source_file=rel_posix,
                                    lineno=lineno,
                                    summary=f"Go method ({recv_type}).{fn_name}",
                                    language="go",
                                    runtime_hint=runtime_hint,
                                ),
                            )
                        )
                    else:
                        m_func = _GO_FUNC_RE.match(line)
                        if m_func:
                            fn_name, params_raw = m_func.group(1), m_func.group(2)
                            cat, score = _classify_command(fn_name)
                            if cat is not None:
                                commands.append(
                                    (
                                        score,
                                        BaseCommandEntry(
                                            name=fn_name,
                                            call_path=f"{prefix}.{fn_name}",
                                            category=cat,
                                            params_schema=_parse_simple_params(params_raw, language="go"),
                                            source_file=rel_posix,
                                            lineno=lineno,
                                            summary=f"Go func {fn_name}",
                                            language="go",
                                            runtime_hint=runtime_hint,
                                        ),
                                    )
                                )
            elif brace_depth == struct_scope[1]:
                m_field = _GO_FIELD_RE.match(line)
                if m_field:
                    field_name = m_field.group(1)
                    score = _score_state_name(field_name, is_dataclass=True)
                    addresses.append(
                        (
                            score + 2,
                            StateAddressEntry(
                                address=f"{prefix}.{struct_scope[0]}.{field_name}",
                                kind="struct_field",
                                source_file=rel_posix,
                                lineno=lineno,
                                writable=True,
                                summary=f"Go exported field {struct_scope[0]}.{field_name}",
                                language="go",
                                runtime_hint=runtime_hint,
                            ),
                        )
                    )

            brace_depth += line.count("{") - line.count("}")
            if struct_scope is not None and brace_depth < struct_scope[1]:
                struct_scope = None

        return addresses, commands

    def _scan_cpp(
        self,
        lines: list[str],
        raw_lines: list[str],
        *,
        rel_posix: str,
        prefix: str,
    ) -> tuple[list[tuple[int, StateAddressEntry]], list[tuple[int, BaseCommandEntry]]]:
        from .trainer_table import (
            BaseCommandEntry,
            StateAddressEntry,
            _classify_command,
            _score_state_name,
        )

        addresses: list[tuple[int, StateAddressEntry]] = []
        commands: list[tuple[int, BaseCommandEntry]] = []

        brace_depth = 0
        # stack of [class_name, enter_depth, access_level]
        class_stack: list[list[Any]] = []

        for lineno, line in enumerate(lines, start=1):
            stripped = line.strip()
            if not stripped:
                continue

            while class_stack and brace_depth < class_stack[-1][1]:
                class_stack.pop()

            m_cls = _CPP_CLASS_RE.match(line)
            if m_cls and "{" in line:
                kw, cls_name = m_cls.group(1), m_cls.group(2)
                default_access = "public" if kw == "struct" else "private"
                class_stack.append([cls_name, brace_depth + 1, default_access])
                brace_depth += line.count("{") - line.count("}")
                continue

            if class_stack and brace_depth == class_stack[-1][1]:
                cls_name, _, access = class_stack[-1]

                # Qt Q_PROPERTY can appear in private section of Q_OBJECT classes
                m_qprop = _CPP_Q_PROPERTY_RE.search(line)
                if m_qprop:
                    body = m_qprop.group(1).strip()
                    tokens = body.split()
                    if len(tokens) >= 2:
                        prop_name = tokens[1]
                        writable = "WRITE" in tokens
                        score = _score_state_name(prop_name, is_dataclass=True) + 3
                        addresses.append(
                            (
                                score,
                                StateAddressEntry(
                                    address=f"{prefix}.{cls_name}.{prop_name}",
                                    kind="qt_property",
                                    source_file=rel_posix,
                                    lineno=lineno,
                                    writable=writable,
                                    summary=f"Qt Q_PROPERTY {cls_name}.{prop_name}",
                                    language="cpp",
                                    runtime_hint="qt/cpp",
                                ),
                            )
                        )
                    brace_depth += line.count("{") - line.count("}")
                    continue

                m_access = _CPP_ACCESS_RE.match(line)
                if m_access:
                    class_stack[-1][2] = m_access.group(1)
                    brace_depth += line.count("{") - line.count("}")
                    continue

                if access == "public":
                    m_method = _CPP_METHOD_RE.match(line)
                    if m_method:
                        fn_name, params_raw = m_method.group(1), m_method.group(2)
                        if fn_name != cls_name and not fn_name.startswith("_"):
                            cat, score = _classify_command(fn_name)
                            if cat is not None:
                                commands.append(
                                    (
                                        score + 1,
                                        BaseCommandEntry(
                                            name=fn_name,
                                            call_path=f"{prefix}.{cls_name}.{fn_name}",
                                            category=cat,
                                            params_schema=_parse_simple_params(params_raw),
                                            source_file=rel_posix,
                                            lineno=lineno,
                                            summary=f"C++ method {cls_name}::{fn_name}",
                                            language="cpp",
                                            runtime_hint="cpp/native",
                                        ),
                                    )
                                )
                    else:
                        m_field = _CPP_FIELD_RE.match(line)
                        if m_field:
                            qual, field_name = m_field.group(1), m_field.group(3)
                            if not field_name.startswith("_"):
                                score = _score_state_name(field_name, is_dataclass=True)
                                addresses.append(
                                    (
                                        score + 1,
                                        StateAddressEntry(
                                            address=f"{prefix}.{cls_name}.{field_name}",
                                            kind="cpp_field",
                                            source_file=rel_posix,
                                            lineno=lineno,
                                            writable=qual not in ("const", "constexpr"),
                                            summary=f"C++ field {cls_name}::{field_name}",
                                            language="cpp",
                                            runtime_hint="cpp/native",
                                        ),
                                    )
                                )

            brace_depth += line.count("{") - line.count("}")
            while class_stack and brace_depth < class_stack[-1][1]:
                class_stack.pop()

        return addresses, commands

    def _scan_csharp(
        self,
        lines: list[str],
        *,
        rel_posix: str,
        prefix: str,
    ) -> tuple[list[tuple[int, StateAddressEntry]], list[tuple[int, BaseCommandEntry]]]:
        from .trainer_table import (
            BaseCommandEntry,
            StateAddressEntry,
            _classify_command,
            _score_state_name,
        )

        addresses: list[tuple[int, StateAddressEntry]] = []
        commands: list[tuple[int, BaseCommandEntry]] = []
        runtime_hint = "dotnet/csharp"

        brace_depth = 0
        type_stack: list[tuple[str, int]] = []

        for lineno, line in enumerate(lines, start=1):
            stripped = line.strip()
            if not stripped:
                continue

            while type_stack and brace_depth < type_stack[-1][1]:
                type_stack.pop()

            m_type = _CS_TYPE_RE.match(line)
            if m_type and "{" in line:
                type_stack.append((m_type.group(1), brace_depth + 1))
                brace_depth += line.count("{") - line.count("}")
                continue

            if type_stack and brace_depth == type_stack[-1][1]:
                cls_name = type_stack[-1][0]
                m_prop = _CS_PROP_RE.match(line)
                if m_prop:
                    prop_name, accessors = m_prop.group(2), m_prop.group(3)
                    writable = "set;" in accessors and "private set;" not in accessors
                    score = _score_state_name(prop_name, is_dataclass=True) + 2
                    addresses.append(
                        (
                            score,
                            StateAddressEntry(
                                address=f"{prefix}.{cls_name}.{prop_name}",
                                kind="csharp_property",
                                source_file=rel_posix,
                                lineno=lineno,
                                writable=writable,
                                summary=f"C# property {cls_name}.{prop_name}",
                                language="csharp",
                                runtime_hint=runtime_hint,
                            ),
                        )
                    )
                else:
                    m_method = _CS_METHOD_RE.match(line)
                    if m_method:
                        fn_name, params_raw = m_method.group(2), m_method.group(3)
                        if fn_name != cls_name:
                            cat, score = _classify_command(fn_name)
                            if cat is not None:
                                commands.append(
                                    (
                                        score + 1,
                                        BaseCommandEntry(
                                            name=fn_name,
                                            call_path=f"{prefix}.{cls_name}.{fn_name}",
                                            category=cat,
                                            params_schema=_parse_simple_params(params_raw),
                                            source_file=rel_posix,
                                            lineno=lineno,
                                            summary=f"C# method {cls_name}.{fn_name}",
                                            language="csharp",
                                            runtime_hint=runtime_hint,
                                        ),
                                    )
                                )
                    else:
                        m_field = _CS_FIELD_RE.match(line)
                        if m_field:
                            qual, field_name = m_field.group(1), m_field.group(3)
                            score = _score_state_name(field_name, is_dataclass=True)
                            addresses.append(
                                (
                                    score + 1,
                                    StateAddressEntry(
                                        address=f"{prefix}.{cls_name}.{field_name}",
                                        kind="csharp_field",
                                        source_file=rel_posix,
                                        lineno=lineno,
                                        writable=qual not in ("readonly", "const"),
                                        summary=f"C# field {cls_name}.{field_name}",
                                        language="csharp",
                                        runtime_hint=runtime_hint,
                                    ),
                                )
                            )

            brace_depth += line.count("{") - line.count("}")
            while type_stack and brace_depth < type_stack[-1][1]:
                type_stack.pop()

        return addresses, commands

    def _scan_config_file(
        self,
        file_path: Path,
        *,
        rel_posix: str,
        source: str,
    ) -> tuple[list[tuple[int, StateAddressEntry]], list[tuple[int, BaseCommandEntry]]]:
        from .trainer_table import StateAddressEntry

        suffix = file_path.suffix.lower()
        if suffix == ".json":
            data = json.loads(source)
            runtime_hint = "json"
        elif suffix == ".toml" and tomllib is not None:
            data = tomllib.loads(source)
            runtime_hint = "toml"
        else:
            raise ValueError(f"Unsupported config format: {suffix}")

        if not isinstance(data, dict):
            return [], []

        addresses: list[tuple[int, StateAddressEntry]] = []
        prefix = f"config.{file_path.name}"

        for key, value in list(data.items())[:24]:
            if not isinstance(key, str) or not key.strip():
                continue
            if isinstance(value, dict):
                for sub_key in list(value.keys())[:16]:
                    if not isinstance(sub_key, str) or not sub_key.strip():
                        continue
                    addresses.append(
                        (
                            3,
                            StateAddressEntry(
                                address=f"{prefix}.{key}.{sub_key}",
                                kind="config_key",
                                source_file=rel_posix,
                                lineno=1,
                                writable=True,
                                summary=f"{runtime_hint} config {key}.{sub_key}",
                                language="config",
                                runtime_hint=runtime_hint,
                            ),
                        )
                    )
            else:
                addresses.append(
                    (
                        3,
                        StateAddressEntry(
                            address=f"{prefix}.{key}",
                            kind="config_key",
                            source_file=rel_posix,
                            lineno=1,
                            writable=True,
                            summary=f"{runtime_hint} config {key}",
                            language="config",
                            runtime_hint=runtime_hint,
                        ),
                    )
                )

        return addresses, []
