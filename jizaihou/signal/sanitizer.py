"""只处理显式传入的数据，不读取宿主文件的洁净室脱敏器。"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import fields, is_dataclass, replace
from enum import Enum
from typing import Any

from .schema import EpisodeBundle, validate_episode_bundle


_SCALAR_TYPES = (int, float, bool, bytes)
_DATACLASS_FIELD_NAMES: dict[type, tuple[str, ...]] = {}
# 所有内置规则的必要 ASCII 小写字面片段；C 级子串扫描比多分支 re.I 回溯正则快一个数量级。
_BASE_AUDIT_HINTS = ("users", "/home", "/root", "~", "bearer", "sk-", "ghp_", "eyj", "private")


# CSI、OSC 及常见单字符控制序列；不移除换行、回车与制表符。
_ANSI = re.compile(r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b\[[0-?]*[ -/]*[@-~]|\x1b[@-_]")
_OSC = re.compile(r"\x1b\](?P<payload>[^\x07\x1b]*)(?:\x07|\x1b\\)")
_RULES = (
    ("windows_user_path", re.compile(
        r"(?i)(?:[a-z]:[\\/]+users[\\/]+|\\\\[^\\/\s]+[\\/]+users[\\/]+|\\users[\\/]+)"
        r"[^\\/\r\n\t\"'<>:;]+"
    ), "[USER_HOME]"),
    ("posix_user_path", re.compile(
        r"/(?:Users|home)/[^/\s\\\"'<>:;]+|(?<![\w/])/root(?=/|\s|$)|~(?=/)"
    ), "[USER_HOME]"),
    ("bearer", re.compile(r"(?i)\bBearer[ \t]+[a-z0-9._~+/=-]+"), "[REDACTED]"),
    ("api_key", re.compile(r"(?<![\w-])sk-[a-zA-Z0-9_-]+"), "[REDACTED]"),
    ("github_token", re.compile(r"\bghp_[a-zA-Z0-9_]+"), "[REDACTED]"),
    ("jwt", re.compile(
        r"(?<![\w-])eyJ[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]*(?![\w-])"
    ), "[REDACTED]"),
    ("private_repo", re.compile(
        r"\b(?:[\w.-]+[-_]private|private[-_][\w.-]+)(?:[-_.][\w.-]+)*\b", re.I
    ), "[REPOSITORY]"),
)


class SignalSanitizer:
    """清洗用户目录、凭据和含 private 标记的仓名；额外秘密按字面匹配。"""

    def __init__(self, extra_secrets: Iterable[str] = (), strip_ansi: bool = False) -> None:
        if isinstance(extra_secrets, str):
            extra_secrets = (extra_secrets,)
        secrets = tuple(extra_secrets)
        if any(not isinstance(secret, str) for secret in secrets):
            raise TypeError("extra_secrets 须包含字符串")
        self.strip_ansi = strip_ansi
        self._rules = list(_RULES)
        literals = sorted({secret for secret in secrets if secret}, key=len, reverse=True)
        self._extra_literals = tuple(literals)
        # 保留编译版提示正则以维持私有属性兼容；主审计路径优先使用更快的字面子串预筛。
        self._audit_hint = re.compile(
            r"users|/(?:home|root)|~|bearer|sk-|ghp_|eyJ|private"
            + "".join("|" + re.escape(secret) for secret in literals), re.I,
        )
        if literals:
            self._rules.append((
                "extra_secret", re.compile("|".join(re.escape(s) for s in literals)),
                "[REDACTED]",
            ))

    def sanitize_text(self, text: str) -> str:
        """同时匹配所有规则；保留默认 ANSI，控制码不能隔断敏感词。"""
        if not isinstance(text, str):
            raise TypeError("text 须为字符串")
        if not self.strip_ansi:
            # 标题、超链接等 OSC 载荷也可能携带路径或凭据。
            def clean_osc(match: re.Match[str]) -> str:
                raw = match.group()
                start = match.start("payload") - match.start()
                end = match.end("payload") - match.start()
                return raw[:start] + self.sanitize_text(match["payload"]) + raw[end:]

            text = _OSC.sub(clean_osc, text)
        visible_parts: list[str] = []
        positions: list[int] = []
        cursor = 0
        for escape in _ANSI.finditer(text):
            visible_parts.append(text[cursor:escape.start()])
            positions.extend(range(cursor, escape.start()))
            cursor = escape.end()
        visible_parts.append(text[cursor:])
        positions.extend(range(cursor, len(text)))
        visible = "".join(visible_parts)
        if self.strip_ansi:
            text = visible
            positions = list(range(len(text)))
        matches = sorted(
            (match.start(), match.end(), marker)
            for _, pattern, marker in self._rules
            for match in pattern.finditer(visible)
        )
        spans: list[tuple[int, int, str]] = []
        for start, end, marker in matches:
            if spans and start < spans[-1][1]:
                old_start, old_end, old_marker = spans[-1]
                marker = marker if marker == old_marker else "[REDACTED]"
                spans[-1] = (old_start, max(end, old_end), marker)
            else:
                spans.append((start, end, marker))
        result: list[str] = []
        cursor = 0
        for start, end, marker in spans:
            raw_start, raw_end = positions[start], positions[end - 1] + 1
            result.append(text[cursor:raw_start])
            result.append(marker)
            result.extend(m.group() for m in _ANSI.finditer(text[raw_start:raw_end]))
            cursor = raw_end
        result.append(text[cursor:])
        return "".join(result)

    def sanitize_bundle(self, bundle: EpisodeBundle) -> EpisodeBundle:
        """递归清洗所有自由文本（含可选窗口标题）与 JSON 键值。"""
        errors = validate_episode_bundle(bundle)
        if errors:
            raise ValueError("无效信号样本：" + "; ".join(errors))

        def clean(value: Any) -> Any:
            if isinstance(value, Enum):
                return value
            if isinstance(value, str):
                return self.sanitize_text(value)
            if isinstance(value, dict):
                result: dict[str, Any] = {}
                for key, item in value.items():
                    base = self.sanitize_text(key)
                    candidate = base
                    suffix = 2
                    while candidate in result:
                        candidate = f"{base}#{suffix}"
                        suffix += 1
                    result[candidate] = clean(item)
                return result
            if isinstance(value, (tuple, list)):
                return type(value)(clean(item) for item in value)
            if is_dataclass(value):
                return replace(value, **{
                    field.name: clean(getattr(value, field.name))
                    for field in fields(value)
                    if field.name not in {"schema_version", "expected_phase", "final_phase"}
                })
            return value

        return clean(bundle)

    def audit_clean_room(self, value: str | EpisodeBundle) -> list[str]:
        """递归审计含窗口标题的文本；仅返回位置和规则名称。"""
        if not isinstance(value, (str, EpisodeBundle)):
            raise TypeError("value 须为字符串或 EpisodeBundle")

        findings: list[str] = []
        root_label = "bundle" if isinstance(value, EpisodeBundle) else "text"
        rules = self._rules
        extra_literals = self._extra_literals
        seen_clean: set[str] = set()
        path_stack: list[tuple[str, Any]] = []
        ancestors: set[int] = set()

        def has_hint(text: str) -> bool:
            lower = text.lower()
            for hint in _BASE_AUDIT_HINTS:
                if hint in lower:
                    return True
            if extra_literals:
                for secret in extra_literals:
                    if secret in text:
                        return True
            return False

        def format_path(extra: tuple[str, Any] | None = None) -> str:
            parts = [root_label]
            for kind, arg in path_stack:
                if kind == "attr":
                    parts.append(f".{arg}")
                elif kind == "idx":
                    parts.append(f"[{arg}]")
                elif kind == "key":
                    parts.append(f".key[{arg}]")
                else:
                    parts.append(f".value[{arg}]")
            if extra is not None:
                kind, arg = extra
                if kind == "attr":
                    parts.append(f".{arg}")
                elif kind == "idx":
                    parts.append(f"[{arg}]")
                elif kind == "key":
                    parts.append(f".key[{arg}]")
                else:
                    parts.append(f".value[{arg}]")
            return "".join(parts)

        def check_text(text: str, extra: tuple[str, Any] | None = None) -> None:
            cacheable = len(text) <= 512
            if cacheable and text in seen_clean:
                return
            if "\x1b" not in text:
                if not has_hint(text):
                    if cacheable:
                        seen_clean.add(text)
                    return
                hit = False
                location: str | None = None
                for name, pattern, _ in rules:
                    if pattern.search(text):
                        if location is None:
                            location = format_path(extra)
                        findings.append(f"{location}: {name}")
                        hit = True
                if not hit and cacheable:
                    seen_clean.add(text)
                return

            hit = False
            location = None
            visible = _ANSI.sub("", text)
            if has_hint(visible):
                for name, pattern, _ in rules:
                    if pattern.search(visible):
                        if location is None:
                            location = format_path(extra)
                        findings.append(f"{location}: {name}")
                        hit = True
            for i, match in enumerate(_OSC.finditer(text)):
                payload = match["payload"]
                if not has_hint(payload):
                    continue
                for name, pattern, _ in rules:
                    if pattern.search(payload):
                        if location is None:
                            location = format_path(extra)
                        findings.append(f"{location}.ansi_payload[{i}]: {name}")
                        hit = True
            if not hit and cacheable:
                seen_clean.add(text)

        def walk(item: Any) -> None:
            item_type = type(item)
            if item_type is str:
                check_text(item)
                return
            if item is None or item_type in _SCALAR_TYPES or isinstance(item, Enum):
                return
            if isinstance(item, str):
                check_text(item)
                return

            item_id = id(item)
            if item_id in ancestors:
                return
            ancestors.add(item_id)
            try:
                if item_type is list or item_type is tuple or isinstance(item, (tuple, list)):
                    for i, entry in enumerate(item):
                        entry_type = type(entry)
                        if entry_type is str:
                            check_text(entry, ("idx", i))
                        elif entry is not None and entry_type not in _SCALAR_TYPES:
                            path_stack.append(("idx", i))
                            walk(entry)
                            path_stack.pop()
                elif item_type is dict or isinstance(item, dict):
                    for i, (key, entry) in enumerate(item.items()):
                        if type(key) is str:
                            check_text(key, ("key", i))
                        elif key is not None and type(key) not in _SCALAR_TYPES:
                            path_stack.append(("key", i))
                            walk(key)
                            path_stack.pop()
                        entry_type = type(entry)
                        if entry_type is str:
                            check_text(entry, ("val", i))
                        elif entry is not None and entry_type not in _SCALAR_TYPES:
                            path_stack.append(("val", i))
                            walk(entry)
                            path_stack.pop()
                elif hasattr(item_type, "__dataclass_fields__"):
                    fnames = _DATACLASS_FIELD_NAMES.get(item_type)
                    if fnames is None:
                        fnames = tuple(f.name for f in fields(item_type))
                        _DATACLASS_FIELD_NAMES[item_type] = fnames
                    for fname in fnames:
                        fval = getattr(item, fname)
                        fval_type = type(fval)
                        if fval_type is str:
                            check_text(fval, ("attr", fname))
                        elif fval is not None and fval_type not in _SCALAR_TYPES:
                            path_stack.append(("attr", fname))
                            walk(fval)
                            path_stack.pop()
            finally:
                ancestors.remove(item_id)

        walk(value)
        return findings
