"""CaMeL taint-tracking least-privilege policy gate and anti-truncation audit ledger."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
import os
from pathlib import Path
import re
import threading
from typing import Any, Iterable, Mapping
from urllib.parse import urlparse

from jizaihou.core.contracts import (
    ActionIntent,
    ApprovalTier,
    ChannelTier,
    OriginTrust,
    tier_rank,
)
from jizaihou.core.storage import JizaiSQLiteHub, _GENESIS_HASH

_PRIVACY_AND_AUTH_MARKERS: tuple[str, ...] = (
    ".allow_media",
    "agent-blindfold",
    "blindfold-control",
    "/etc/shadow",
    "/etc/sudoers",
    "sudoers.d",
)

_L2_FORBIDDEN_COMMANDS: frozenset[str] = frozenset(
    {
        "sudo",
        "su",
        "doas",
        "runas",
        "pkexec",
        "gsudo",
        "mkfs",
        "dd",
        "fdisk",
        "parted",
        "wipefs",
        "diskpart",
        "format",
        "shutdown",
        "reboot",
        "poweroff",
        "halt",
        "reg",
        "regedit",
        "visudo",
        "passwd",
        "useradd",
        "userdel",
        "usermod",
        "icacls",
        "takeown",
    }
)

_SHELL_DOMAINS: frozenset[str] = frozenset({"shell", "cmd", "command", "terminal", "process", "exec"})
_SHELL_OPERATIONS: frozenset[str] = frozenset(
    {
        "exec",
        "execute",
        "run",
        "run_command",
        "run_argv",
        "shell",
        "spawn",
        "popen",
        "system",
        "eval",
    }
)
_WRITE_OPERATIONS: frozenset[str] = frozenset(
    {
        "write",
        "write_file",
        "write_text_atomic",
        "append",
        "edit",
        "patch",
        "delete",
        "remove",
        "unlink",
        "rmdir",
        "mkdir",
        "rename",
        "move",
        "copy",
        "chmod",
        "chown",
        "truncate",
        "state_mutate",
        "state_undo",
        "state_redo",
        "state_commit",
        "state_register_entry",
        "state_freeze",
        "state_unfreeze",
        "state_watch",
        "state_unwatch",
        "state_heap_find",
        "state_trace_start",
        "state_trace_stop",
        "state_attach_native",
        "trainer_attach_native",
        "hotkey",
        "click",
        "type_text",
        "key_press",
        "window_restore",
        "window_focus",
        "speculative_batch",
        "visual_rule",
        "anchor_watch",
        "com_invoke",
        "com_set_property",
        "invoke",
        "set_value",
        "evaluate_js",
        "dispatch_click",
        "insert_text",
    }
)
_PATH_TARGET_OPERATIONS: frozenset[str] = frozenset(
    {
        "read",
        "read_text",
        "read_file",
        "write",
        "write_file",
        "write_text_atomic",
        "append",
        "edit",
        "patch",
        "delete",
        "remove",
        "unlink",
        "rmdir",
        "mkdir",
        "rename",
        "move",
        "copy",
        "chmod",
        "chown",
        "truncate",
    }
)
_READONLY_OPERATIONS: frozenset[str] = frozenset(
    {
        "read",
        "read_text",
        "read_file",
        "list",
        "stat",
        "exists",
        "get",
        "head",
        "fetch",
        "query",
        "state_table",
        "state_inspect",
        "state_inspect_batch",
        "state_rules",
        "state_scan_first",
        "state_scan_next",
        "state_scan_reset",
        "list_targets",
        "get_compact_ax_tree",
        "cdp_call",
        "com_get_property",
        "snapshot",
        "capture",
    }
)
_PATH_PARAM_KEYS: frozenset[str] = frozenset(
    {"path", "file", "file_path", "filepath", "src", "dst", "dest", "cwd", "dir", "directory"}
)
_HOST_PARAM_KEYS: frozenset[str] = frozenset({"host", "hostname", "url", "uri", "endpoint", "ws_url"})
_PROCESS_PARAM_KEYS: frozenset[str] = frozenset(
    {"process", "process_name", "exe", "executable", "app", "application"}
)
_COMMAND_PARAM_KEYS: frozenset[str] = frozenset(
    {"command", "cmd", "argv", "args", "executable", "shell", "script"}
)
_LOOPBACK_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "localhost", "::1"})
_CDP_WS_OPERATIONS: frozenset[str] = frozenset(
    {"cdp_call", "evaluate_js", "get_compact_ax_tree", "dispatch_click", "insert_text"}
)
_CDP_OPERATIONS: frozenset[str] = _CDP_WS_OPERATIONS | frozenset({"list_targets"})
_CDP_READONLY_METHODS: frozenset[str] = frozenset(
    {
        "Accessibility.getFullAXTree",
        "DOM.getDocument",
        "DOM.describeNode",
        "DOM.querySelector",
        "DOM.querySelectorAll",
        "Page.getLayoutMetrics",
        "Target.getTargets",
    }
)

_TOKEN_SPLIT_RE = re.compile(r"[\s;|&`()<>\"']+")


def _utc_now() -> str:
    return datetime.now(UTC).isoformat()


def _normalize_str_tuple(values: Iterable[str | Path]) -> tuple[str, ...]:
    result: list[str] = []
    for item in values:
        text = str(item).strip()
        if text:
            result.append(text)
    return tuple(result)


def _iter_strings(value: Any) -> Iterable[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, os.PathLike):
        yield os.fsdecode(value)
    elif isinstance(value, Mapping):
        for k, v in value.items():
            if isinstance(k, str):
                yield k
            yield from _iter_strings(v)
    elif isinstance(value, (list, tuple, set, frozenset)):
        for item in value:
            yield from _iter_strings(item)


def _extract_command_tokens(text: str) -> list[str]:
    tokens: list[str] = []
    for raw in _TOKEN_SPLIT_RE.split(text):
        cleaned = raw.strip()
        if not cleaned:
            continue
        base = Path(cleaned).name.lower()
        if base.endswith(".exe"):
            base = base[:-4]
        tokens.append(base)
    return tokens


def _extract_host(raw: str) -> str | None:
    text = raw.strip()
    if not text:
        return None
    if "://" in text:
        parsed = urlparse(text)
        return parsed.hostname.lower() if parsed.hostname else None
    if "/" in text or "\\" in text or " " in text:
        return None
    # Handle host:port
    host = text.split(":", 1)[0].strip().lower()
    return host or None


def _is_valid_loopback_ws_url(raw: Any) -> bool:
    if not isinstance(raw, str) or not raw.strip():
        return False
    try:
        parsed = urlparse(raw.strip())
        return (
            parsed.scheme == "ws"
            and parsed.hostname in _LOOPBACK_HOSTS
            and parsed.username is None
            and parsed.password is None
            and (parsed.port is None or 1 <= parsed.port <= 65535)
        )
    except (ValueError, TypeError, AttributeError):
        return False


def _is_path_within(candidate: str, allowed_roots: tuple[str, ...]) -> bool:
    try:
        cand_path = Path(candidate).expanduser().resolve()
    except OSError:
        return False
    for root in allowed_roots:
        try:
            root_path = Path(root).expanduser().resolve()
        except OSError:
            continue
        if cand_path == root_path or root_path in cand_path.parents:
            return True
    return False


def _normalize_proc_name(name: str) -> str:
    base = Path(name.strip()).name.lower()
    if base.endswith(".exe"):
        base = base[:-4]
    return base


@dataclass(frozen=True, slots=True)
class CapabilityScope:
    """Least-privilege capability boundary for evaluating an ActionIntent."""

    allowed_paths: tuple[str, ...] = ()
    allowed_processes: tuple[str, ...] = ()
    allowed_hosts: tuple[str, ...] = ("127.0.0.1", "localhost", "::1")
    max_tier: ChannelTier = ChannelTier.TIER_3_VISUAL_GUI
    read_only: bool = False
    allowed_operations: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if type(self.read_only) is not bool:
            raise TypeError("read_only must be bool")
        if not isinstance(self.allowed_operations, (tuple, list, set, frozenset)) or any(
                not isinstance(op, str) or not op.strip() for op in self.allowed_operations):
            raise ValueError("allowed_operations must contain non-empty strings")
        object.__setattr__(self, "allowed_operations", tuple(dict.fromkeys(
            op.strip().lower() for op in self.allowed_operations)))
        object.__setattr__(self, "allowed_paths", _normalize_str_tuple(self.allowed_paths))
        object.__setattr__(self, "allowed_processes", _normalize_str_tuple(self.allowed_processes))
        object.__setattr__(
            self,
            "allowed_hosts",
            tuple(h.lower() for h in _normalize_str_tuple(self.allowed_hosts)),
        )
        if not isinstance(self.max_tier, ChannelTier):
            object.__setattr__(self, "max_tier", ChannelTier(self.max_tier))


@dataclass(frozen=True, slots=True)
class PolicyVerdict:
    """Result returned by TaintPolicyGate.evaluate()."""

    tier: ApprovalTier
    allowed: bool
    reason: str


class TaintPolicyGate:
    """CaMeL-inspired taint-tracking and least-privilege policy gate."""

    def evaluate(
        self,
        intent: ActionIntent,
        scope: CapabilityScope | None = None,
    ) -> PolicyVerdict:
        active_scope = scope if scope is not None else CapabilityScope()
        if not isinstance(intent.operation, str) or not intent.operation.strip():
            return PolicyVerdict(ApprovalTier.L2_FORBIDDEN, False, "invalid_operation")
        operation = intent.operation.strip().lower()
        if active_scope.read_only and (
                operation not in _READONLY_OPERATIONS | {"verify_audit"}
                or operation in _WRITE_OPERATIONS
                or intent.domain.strip().lower() in _SHELL_DOMAINS
                or any(k in intent.params for k in _COMMAND_PARAM_KEYS)
                or (operation == "cdp_call" and (
                    not isinstance(intent.params.get("method"), str)
                    or intent.params["method"] not in _CDP_READONLY_METHODS))):
            return PolicyVerdict(ApprovalTier.L1_APPROVAL, False, "read_only_scope_denied")
        if active_scope.allowed_operations and operation not in active_scope.allowed_operations:
            return PolicyVerdict(ApprovalTier.L1_APPROVAL, False, "operation_not_allowed")

        # 1. L2_FORBIDDEN: privacy shield / auth markers
        all_texts = [intent.domain, intent.operation, intent.target, *_iter_strings(intent.params)]
        for text in all_texts:
            lowered = text.lower()
            for marker in _PRIVACY_AND_AUTH_MARKERS:
                if marker in lowered:
                    return PolicyVerdict(
                        tier=ApprovalTier.L2_FORBIDDEN,
                        allowed=False,
                        reason=f"Forbidden privacy/auth marker detected: {marker}",
                    )

        # 2. L2_FORBIDDEN: privilege escalation or destructive system commands
        cmd_candidates: list[str] = [intent.operation, intent.target]
        for key in _COMMAND_PARAM_KEYS:
            if key in intent.params:
                cmd_candidates.extend(_iter_strings(intent.params[key]))
        for candidate in cmd_candidates:
            for token in _extract_command_tokens(candidate):
                if token in _L2_FORBIDDEN_COMMANDS:
                    return PolicyVerdict(
                        tier=ApprovalTier.L2_FORBIDDEN,
                        allowed=False,
                        reason=f"Forbidden privileged/destructive command detected: {token}",
                    )

        # Collect hosts, paths, and processes from intent
        try:
            hosts = self._collect_hosts(intent)
        except ValueError:
            return PolicyVerdict(ApprovalTier.L2_FORBIDDEN, False, "Invalid host URL")
        domain_l = intent.domain.lower()
        op_l = intent.operation.lower()
        if domain_l == "cdp" or op_l in _CDP_OPERATIONS:
            if any(host not in _LOOPBACK_HOSTS for host in hosts):
                return PolicyVerdict(ApprovalTier.L2_FORBIDDEN, False, "Refusing non-loopback CDP host")
            if op_l == "list_targets" and "host" in intent.params and intent.params["host"] is not None:
                raw_host = intent.params["host"]
                if not isinstance(raw_host, str) or _extract_host(raw_host) not in _LOOPBACK_HOSTS:
                    return PolicyVerdict(ApprovalTier.L2_FORBIDDEN, False, "Refusing non-loopback CDP host")
            has_ws_param = "ws_url" in intent.params and intent.params["ws_url"] is not None
            if op_l == "evaluate_js" or (
                op_l in _CDP_WS_OPERATIONS and (has_ws_param or "://" in intent.target)
            ):
                ws_raw = intent.params["ws_url"] if has_ws_param else intent.target
                if not _is_valid_loopback_ws_url(ws_raw):
                    return PolicyVerdict(ApprovalTier.L2_FORBIDDEN, False, "Invalid loopback CDP ws_url")
        paths = self._collect_paths(intent)
        processes = self._collect_processes(intent)
        is_tainted = (
            intent.origin_trust == OriginTrust.UNTRUSTED_EXTERNAL or len(intent.taint_tags) > 0
        )

        # 3. CaMeL taint enforcement: untrusted/tainted intents are restricted to an explicit
        #    read-only allowlist (unknown operations fail closed) and whitelisted hosts.
        if is_tainted:
            is_shell_or_write = (
                domain_l in _SHELL_DOMAINS
                or op_l in _SHELL_OPERATIONS
                or op_l in _WRITE_OPERATIONS
                or (
                    op_l == "state_scan_first"
                    and (
                        bool(str(intent.params.get("include_heap_class", "")))
                        or bool(intent.params.get("native"))
                        or bool(intent.params.get("pattern"))
                    )
                )
                or any(k in intent.params for k in _COMMAND_PARAM_KEYS)
            )
            if is_shell_or_write:
                return PolicyVerdict(
                    tier=ApprovalTier.L1_APPROVAL,
                    allowed=False,
                    reason="Tainted or untrusted intent blocked from shell/write actuation",
                )
            if op_l == "cdp_call":
                cdp_method = intent.params.get("method")
                if not isinstance(cdp_method, str) or cdp_method not in _CDP_READONLY_METHODS:
                    return PolicyVerdict(
                        tier=ApprovalTier.L1_APPROVAL,
                        allowed=False,
                        reason=(
                            "Tainted or untrusted intent blocked from non-readonly CDP method: "
                            f"{cdp_method!r}"
                        ),
                    )
            for host in hosts:
                if active_scope.allowed_hosts and host not in active_scope.allowed_hosts:
                    return PolicyVerdict(
                        tier=ApprovalTier.L1_APPROVAL,
                        allowed=False,
                        reason=f"Tainted intent attempted non-whitelisted host: {host}",
                    )
            if op_l not in _READONLY_OPERATIONS:
                return PolicyVerdict(
                    tier=ApprovalTier.L1_APPROVAL,
                    allowed=False,
                    reason=(
                        "Tainted or untrusted intent blocked from non-whitelisted operation: "
                        f"{intent.operation!r}"
                    ),
                )

        # 4. CapabilityScope enforcement
        if tier_rank(intent.preferred_tier) > tier_rank(active_scope.max_tier):
            return PolicyVerdict(
                tier=ApprovalTier.L1_APPROVAL,
                allowed=False,
                reason=(
                    f"Requested tier {intent.preferred_tier.value} exceeds "
                    f"scope max_tier {active_scope.max_tier.value}"
                ),
            )

        if active_scope.allowed_hosts:
            for host in hosts:
                if host not in active_scope.allowed_hosts:
                    return PolicyVerdict(
                        tier=ApprovalTier.L1_APPROVAL,
                        allowed=False,
                        reason=f"Host {host!r} is outside capability scope allowed_hosts",
                    )

        if active_scope.allowed_paths:
            if op_l in _PATH_TARGET_OPERATIONS and not paths:
                return PolicyVerdict(
                    tier=ApprovalTier.L1_APPROVAL,
                    allowed=False,
                    reason=(
                        f"Path-targeted operation {intent.operation!r} requires an explicit "
                        "path within capability scope allowed_paths"
                    ),
                )
            for path_str in paths:
                if not _is_path_within(path_str, active_scope.allowed_paths):
                    return PolicyVerdict(
                        tier=ApprovalTier.L1_APPROVAL,
                        allowed=False,
                        reason=f"Path {path_str!r} is outside capability scope allowed_paths",
                    )

        if active_scope.allowed_processes:
            if op_l == "run_argv" and not processes:
                return PolicyVerdict(
                    tier=ApprovalTier.L1_APPROVAL,
                    allowed=False,
                    reason=(
                        "Process-targeted operation 'run_argv' requires an explicit "
                        "executable within capability scope allowed_processes"
                    ),
                )
            allowed_procs = {_normalize_proc_name(p) for p in active_scope.allowed_processes}
            for proc in processes:
                if _normalize_proc_name(proc) not in allowed_procs:
                    return PolicyVerdict(
                        tier=ApprovalTier.L1_APPROVAL,
                        allowed=False,
                        reason=f"Process {proc!r} is outside capability scope allowed_processes",
                    )

        return PolicyVerdict(
            tier=ApprovalTier.L0_SAFE,
            allowed=True,
            reason="Policy and capability scope checks passed",
        )

    @staticmethod
    def _collect_hosts(intent: ActionIntent) -> list[str]:
        hosts: list[str] = []
        for key in _HOST_PARAM_KEYS:
            val = intent.params.get(key)
            if isinstance(val, str):
                host = _extract_host(val)
                if host:
                    hosts.append(host)
        target = intent.target.strip()
        if target:
            domain_l = intent.domain.lower()
            op_l = intent.operation.lower()
            if (
                "://" in target
                or domain_l in {"http", "https", "network", "net", "api", "browser", "web", "cdp"}
                or op_l in _CDP_OPERATIONS
            ):
                host = _extract_host(target)
                if host:
                    hosts.append(host)
        return hosts

    @staticmethod
    def _collect_paths(intent: ActionIntent) -> list[str]:
        paths: list[str] = []
        for key in _PATH_PARAM_KEYS:
            val = intent.params.get(key)
            if isinstance(val, (str, os.PathLike)):
                text = os.fsdecode(val).strip()
                if text:
                    paths.append(text)
        target = intent.target.strip()
        if target and (
            intent.domain.lower() in {"fs", "file", "filesystem", "files"}
            or intent.operation.lower() in _PATH_TARGET_OPERATIONS
        ):
            paths.append(target)
        return paths

    @staticmethod
    def _collect_processes(intent: ActionIntent) -> list[str]:
        procs: list[str] = []
        for key in _PROCESS_PARAM_KEYS:
            val = intent.params.get(key)
            if isinstance(val, (str, os.PathLike)):
                text = os.fsdecode(val).strip()
                if text:
                    procs.append(text)
        argv = intent.params.get("argv")
        if isinstance(argv, (list, tuple)) and argv:
            first = argv[0]
            if isinstance(first, (str, os.PathLike)):
                text = os.fsdecode(first).strip()
                if text:
                    procs.append(text)
        target = intent.target.strip()
        if target and intent.domain.lower() in {"process", "window", "gui", "uia"}:
            procs.append(target)
        return procs


class AuditChainLedger:
    """SHA-256 hash-chained audit ledger with audit_meta anti-truncation seal."""

    def __init__(self, hub: JizaiSQLiteHub) -> None:
        self._hub = hub
        self._lock = threading.RLock()
        self._ensure_audit_meta_table()

    def _ensure_audit_meta_table(self) -> None:
        with self._hub.transaction(mode="IMMEDIATE") as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS audit_meta (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """
            )
            now = _utc_now()
            conn.execute(
                """
                INSERT INTO audit_meta (key, value, updated_at)
                VALUES ('expected_count', '0', ?)
                ON CONFLICT(key) DO NOTHING
                """,
                (now,),
            )
            conn.execute(
                """
                INSERT INTO audit_meta (key, value, updated_at)
                VALUES ('tail_hash', ?, ?)
                ON CONFLICT(key) DO NOTHING
                """,
                (_GENESIS_HASH, now),
            )

    def append(
        self,
        action: str,
        payload: Mapping[str, Any],
        *,
        actor: str = "security",
        intent_id: str | None = None,
    ) -> str:
        """Append an audit event and update audit_meta expected_count + tail_hash."""
        with self._lock:
            return self._append(action, payload, actor=actor, intent_id=intent_id)

    def _append(self, action: str, payload: Mapping[str, Any], *,
                actor: str, intent_id: str | None) -> str:
        event = self._hub.append_audit_event(
            action,
            payload,
            actor=actor,
            intent_id=intent_id,
            seal_meta=True,
        )
        return str(event["event_hash"])

    def verify(self) -> dict[str, Any]:
        with self._lock:
            return self._verify()

    def verify_chain(self) -> dict[str, Any]:
        return self.verify()

    def _verify(self) -> dict[str, Any]:
        """Verify SHA-256 chain continuity and anti-truncation metadata."""
        with self._hub.transaction(mode="DEFERRED") as conn:
            chain_ok, chain_msg = self._hub.verify_audit_chain(conn=conn)
            count_row = conn.execute("SELECT COUNT(*) AS cnt FROM audit_events").fetchone()
            actual_count = int(count_row["cnt"]) if count_row is not None else 0

            tail_row = conn.execute(
                "SELECT event_hash FROM audit_events ORDER BY seq DESC LIMIT 1"
            ).fetchone()
            actual_tail = str(tail_row["event_hash"]) if tail_row is not None else _GENESIS_HASH

            meta_count_row = conn.execute(
                "SELECT value FROM audit_meta WHERE key = 'expected_count'"
            ).fetchone()
            expected_count = int(meta_count_row["value"]) if meta_count_row is not None else 0

            meta_tail_row = conn.execute(
                "SELECT value FROM audit_meta WHERE key = 'tail_hash'"
            ).fetchone()
            expected_tail = (
                str(meta_tail_row["value"]) if meta_tail_row is not None else _GENESIS_HASH
            )

        if not chain_ok:
            return {
                "ok": False,
                "reason": chain_msg,
                "count": actual_count,
                "expected_count": expected_count,
                "tail_hash": actual_tail,
                "expected_tail_hash": expected_tail,
            }

        if actual_count != expected_count:
            return {
                "ok": False,
                "reason": (
                    f"Audit truncation or mismatch detected: "
                    f"actual_count={actual_count} != expected_count={expected_count}"
                ),
                "count": actual_count,
                "expected_count": expected_count,
                "tail_hash": actual_tail,
                "expected_tail_hash": expected_tail,
            }

        if actual_tail != expected_tail:
            return {
                "ok": False,
                "reason": "Audit tail_hash mismatch detected against audit_meta",
                "count": actual_count,
                "expected_count": expected_count,
                "tail_hash": actual_tail,
                "expected_tail_hash": expected_tail,
            }

        return {
            "ok": True,
            "reason": f"Verified {actual_count} audit event(s) with intact tail seal",
            "count": actual_count,
            "expected_count": expected_count,
            "tail_hash": actual_tail,
            "expected_tail_hash": expected_tail,
        }
