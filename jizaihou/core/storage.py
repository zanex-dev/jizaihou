"""WAL-enabled SQLite persistence hub for jizaihou."""

from __future__ import annotations

from contextlib import contextmanager
from dataclasses import replace
from datetime import UTC, datetime
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import threading
import time
from typing import Any, Iterator, Mapping

from jizaihou.core.contracts import ActionIntent, ActionReceipt, CompiledJizaishiki

ENV_HOME = "JIZAIHOU_HOME"
SCHEMA_VERSION = "1"
_GENESIS_HASH = "0" * 64
_WINDOWS_RESERVED_DEVICES: frozenset[str] = frozenset(
    {
        "CON",
        "PRN",
        "AUX",
        "NUL",
        *(f"COM{i}" for i in range(1, 10)),
        *(f"LPT{i}" for i in range(1, 10)),
    }
)


def resolve_jizai_home(
    home: str | Path | None = None,
    *,
    env: Mapping[str, str] | None = None,
) -> Path:
    """Resolve the jizaihou home directory from argument, env, or ~/.jizaihou."""
    if home is not None:
        return Path(home).expanduser().resolve()
    environ = os.environ if env is None else env
    raw = (environ.get(ENV_HOME) or "").strip()
    if raw:
        return Path(raw).expanduser().resolve()
    return (Path.home() / ".jizaihou").resolve()


def _utc_now() -> str:
    return datetime.now(UTC).isoformat()


def summarize_binary(payload: Any) -> Any:
    """Copy nested JSON containers, replacing binary values with deterministic digests."""
    if isinstance(payload, (bytes, bytearray, memoryview)):
        raw = bytes(payload)
        return {"__bytes__": True, "size": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
    if isinstance(payload, Mapping):
        return {key: summarize_binary(value) for key, value in payload.items()}
    if isinstance(payload, tuple):
        return tuple(summarize_binary(value) for value in payload)
    if isinstance(payload, list):
        return [summarize_binary(value) for value in payload]
    return payload


def _redact_credentials(payload: Any) -> Any:
    """Copy receipt data using bridge/signal credential rules; keep Core independent."""
    ansi = re.compile(r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]|\x1b[@-_]")
    credential = r"(?:api[_-]?key|(?:access[_-]?|auth[_-]?|refresh[_-]?)?token|password|secret|authorization)"
    key_pattern = re.compile(r"(?:" + credential + r"|cookie)$", re.I)
    text_patterns = (
        re.compile(r"(\b" + credential + r'''\b["']?\s*[:=]\s*)("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|(?:Bearer|Basic|Token|ApiKey)[ \t]+[^\s,;}]+|[^\s,;}]+)''', re.I),
        re.compile(r'''(\bcookie\b["']?[ \t]*[:=][ \t]*)("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[^\r\n]+)''', re.I),
    )
    secrets = set()
    def collect(item, sensitive=False):
        if isinstance(item, Mapping):
            for key, value in item.items():
                collect(value, sensitive or bool(key_pattern.search(ansi.sub("", str(key)))))
        elif isinstance(item, (tuple, list)):
            for value in item:
                collect(value, sensitive)
        elif isinstance(item, str):
            item = ansi.sub("", item)
            values = [item] if sensitive else []
            values.extend(m[2].strip("\"'") for pattern in text_patterns for m in pattern.finditer(item))
            for value in values:
                if not value:
                    continue
                secrets.add(value)
                auth = re.match(r"(?i)[ \t]*(?:Bearer|Basic|Token|ApiKey)[ \t]+([^\s,;]+)", value)
                if auth:
                    secrets.add(auth[1])
                secrets.update(m[1].strip(" \t\"'") for m in re.finditer(
                    r"(?:^|;)[ \t]*[^=;\s]+[ \t]*=[ \t]*([^;\r\n]+)", value) if m[1].strip(" \t\"'"))
    collect(payload)
    patterns = [re.escape(secret) for secret in secrets]
    patterns += [r"(?i:\b(?:Bearer|Basic|Token|ApiKey)[ \t]+[a-z0-9._~+/=-]+)",
                 r"(?<![\w-])sk-[a-zA-Z0-9_-]+", r"\bghp_[a-zA-Z0-9_]+",
                 r"(?<![\w-])eyJ[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]*(?![\w-])"]
    patterns = [re.compile(pattern) for pattern in patterns]
    def clean(item):
        if isinstance(item, Mapping):
            return {clean(key): "[REDACTED]" if key_pattern.search(ansi.sub("", str(key))) else clean(value)
                    for key, value in item.items()}
        if isinstance(item, (tuple, list)):
            return type(item)(clean(value) for value in item)
        if isinstance(item, str):
            item = ansi.sub("", item)
            spans = sorted([m.span() for pattern in patterns for m in pattern.finditer(item)]
                           + [m.span(2) for pattern in text_patterns for m in pattern.finditer(item)])
            parts, cursor = [], 0
            for start, end in spans:
                if end <= cursor:
                    continue
                if start >= cursor:
                    parts.extend((item[cursor:start], "[REDACTED]"))
                cursor = end
            return "".join(parts) + item[cursor:]
        return item
    return clean(payload)


def _canonical_json(payload: Any) -> str:
    return json.dumps(summarize_binary(payload), ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _compute_audit_hash(
    prev_hash: str,
    event_type: str,
    actor: str,
    intent_id: str | None,
    payload_json: str,
    created_at: str,
) -> str:
    material = f"{prev_hash}|{event_type}|{actor}|{intent_id or ''}|{payload_json}|{created_at}"
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def _hash_file_sha256(path: Path) -> tuple[int, str]:
    """Compute (size_bytes, sha256_hex) of a regular file without leaking handles."""
    hasher = hashlib.sha256()
    total = 0
    with path.open("rb") as handle:
        while chunk := handle.read(65536):
            hasher.update(chunk)
            total += len(chunk)
    return total, hasher.hexdigest()


def _is_symlink_or_junction(path: Path) -> bool:
    if path.is_symlink():
        return True
    is_junction = getattr(path, "is_junction", None)
    return bool(is_junction()) if callable(is_junction) else False


def _validate_snapshot_dest_path(dest_path: str | Path, active_db_path: Path | str) -> Path:
    """Validate snapshot destination path against symlinks, UNC, devices, and live DB clobbering."""
    if not isinstance(dest_path, (str, Path)):
        raise TypeError("dest_path must be a str or Path")
    raw = os.fspath(dest_path)
    if not raw or not raw.strip():
        raise ValueError("dest_path must be a non-empty path")
    if "\x00" in raw:
        raise ValueError("dest_path must not contain NUL bytes")
    stripped = raw.strip()
    if stripped == ":memory:" or stripped.lower().startswith("file:"):
        raise ValueError("dest_path must be a local filesystem path")
    if raw.startswith(("\\\\", "//")):
        raise ValueError("Refusing UNC or Win32 device namespace path")
    normalized_slashes = raw.replace("\\", "/")
    if normalized_slashes == "/dev" or normalized_slashes.startswith("/dev/"):
        raise ValueError("Refusing device path")

    expanded = Path(raw).expanduser()
    abs_path = Path(os.path.abspath(os.fspath(expanded)))

    anchor = abs_path.anchor
    for idx, part in enumerate(abs_path.parts):
        if idx == 0 and part == anchor:
            continue
        if ":" in part:
            raise ValueError(f"Refusing path component with stream/drive separator: {part!r}")
        base = part.rstrip(". ")
        stem = base.split(".", 1)[0].upper()
        if stem in _WINDOWS_RESERVED_DEVICES:
            raise ValueError(f"Refusing Windows reserved device name: {part!r}")

    for candidate in (abs_path, *abs_path.parents):
        if _is_symlink_or_junction(candidate):
            raise ValueError(f"Refusing symlink or junction in destination path: {candidate}")

    if abs_path.exists():
        st = os.lstat(abs_path)
        if stat.S_ISLNK(st.st_mode):
            raise ValueError("Refusing symlink destination")
        if stat.S_ISDIR(st.st_mode):
            raise ValueError("dest_path must not be an existing directory")
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("dest_path must be a regular file")

    if isinstance(active_db_path, Path):
        live_resolved = active_db_path.resolve()
        target_resolved = abs_path.parent.resolve() / abs_path.name
        live_sidecars = {
            live_resolved,
            Path(f"{live_resolved}-wal"),
            Path(f"{live_resolved}-shm"),
            Path(f"{live_resolved}-journal"),
        }
        if target_resolved in live_sidecars:
            raise ValueError("dest_path must not overwrite the active database or its sidecars")

    return abs_path


class JizaiSQLiteHub:
    """Thread-safe, WAL-mode SQLite storage hub for receipts, skills, and audit chain."""

    def __init__(
        self,
        db_path: str | Path | None = None,
        *,
        home: str | Path | None = None,
        env: Mapping[str, str] | None = None,
    ) -> None:
        self._lock = threading.RLock()
        self._transaction_depth = 0
        self._closed = False
        if db_path is None:
            resolved_home = resolve_jizai_home(home, env=env)
            resolved_home.mkdir(parents=True, exist_ok=True)
            self._db_path: Path | str = resolved_home / "jizaihou.db"
            conn_target = str(self._db_path)
        elif str(db_path) == ":memory:":
            self._db_path = ":memory:"
            conn_target = ":memory:"
        else:
            path = Path(db_path).expanduser().resolve()
            path.parent.mkdir(parents=True, exist_ok=True)
            self._db_path = path
            conn_target = str(path)

        self._conn = sqlite3.connect(conn_target, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        try:
            self._journal_mode = self._configure_pragmas()
            self._init_schema()
        except BaseException:
            self._conn.close()
            raise

    @property
    def db_path(self) -> Path | str:
        return self._db_path

    @property
    def journal_mode(self) -> str:
        return self._journal_mode

    @property
    def closed(self) -> bool:
        return self._closed

    def _ensure_open(self) -> None:
        if self._closed:
            raise RuntimeError("JizaiSQLiteHub connection is closed")

    def _configure_pragmas(self) -> str:
        # Two first-time clients can both hold read locks. SQLite may then
        # return BUSY without invoking its busy handler during the WAL upgrade.
        deadline = time.monotonic() + 5
        while True:
            try:
                row = self._conn.execute("PRAGMA journal_mode=WAL;").fetchone()
                break
            except sqlite3.OperationalError as exc:
                if exc.sqlite_errorcode != sqlite3.SQLITE_BUSY or time.monotonic() >= deadline:
                    raise
                time.sleep(.01)
        mode = str(row[0]).lower() if row else "unknown"
        self._conn.execute("PRAGMA synchronous=NORMAL;")
        self._conn.execute("PRAGMA foreign_keys=ON;")
        self._conn.execute("PRAGMA busy_timeout=5000;")
        return mode

    def _init_schema(self) -> None:
        with self.transaction() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS meta (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS action_receipts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    intent_id TEXT NOT NULL,
                    domain TEXT NOT NULL,
                    operation TEXT NOT NULL,
                    channel_used TEXT,
                    approval_tier TEXT NOT NULL,
                    ok INTEGER NOT NULL,
                    pre_guard_passed INTEGER NOT NULL,
                    elapsed_ms REAL NOT NULL,
                    intent_json TEXT NOT NULL,
                    receipt_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_action_receipts_intent_id
                    ON action_receipts (intent_id);
                CREATE INDEX IF NOT EXISTS idx_action_receipts_domain_created
                    ON action_receipts (domain, created_at DESC);

                CREATE TABLE IF NOT EXISTS compiled_skills (
                    skill_id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    domain TEXT NOT NULL,
                    trigger_pattern TEXT NOT NULL,
                    tier TEXT NOT NULL,
                    seal_hmac TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_compiled_skills_domain
                    ON compiled_skills (domain);

                CREATE TABLE IF NOT EXISTS audit_events (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_type TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    intent_id TEXT,
                    payload_json TEXT NOT NULL,
                    prev_hash TEXT NOT NULL,
                    event_hash TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_audit_events_intent_id
                    ON audit_events (intent_id);

                CREATE TABLE IF NOT EXISTS audit_meta (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS trainer_tables (
                    app_name TEXT PRIMARY KEY,
                    repo_root TEXT NOT NULL,
                    repo_fingerprint TEXT NOT NULL,
                    version TEXT NOT NULL,
                    table_json TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS skill_runtime_state (
                    skill_id TEXT PRIMARY KEY,
                    consecutive_failures INTEGER NOT NULL DEFAULT 0,
                    suspended INTEGER NOT NULL DEFAULT 0,
                    total_runs INTEGER NOT NULL DEFAULT 0,
                    last_error TEXT NOT NULL DEFAULT '',
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS signal_trigger_rules (
                    rule_id TEXT PRIMARY KEY,
                    target_id TEXT NOT NULL DEFAULT '',
                    enabled INTEGER NOT NULL DEFAULT 1,
                    domain TEXT NOT NULL,
                    operation TEXT NOT NULL,
                    target TEXT NOT NULL,
                    rule_json TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_signal_trigger_rules_target_enabled
                    ON signal_trigger_rules (target_id, enabled);

                CREATE TABLE IF NOT EXISTS automation_candidates (
                    candidate_id TEXT PRIMARY KEY,
                    kind TEXT NOT NULL,
                    source_kind TEXT NOT NULL,
                    source_id TEXT NOT NULL DEFAULT '',
                    target_id TEXT NOT NULL DEFAULT '',
                    status TEXT NOT NULL,
                    revision INTEGER NOT NULL DEFAULT 1,
                    payload_json TEXT NOT NULL,
                    payload_sha256 TEXT NOT NULL,
                    base_digest TEXT NOT NULL DEFAULT '',
                    validation_id TEXT NOT NULL DEFAULT '',
                    validation_json TEXT NOT NULL DEFAULT '{}',
                    diagnostics_json TEXT NOT NULL DEFAULT '{}',
                    activated_object_id TEXT NOT NULL DEFAULT '',
                    audit_seq INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    validated_at TEXT NOT NULL DEFAULT ''
                );
                CREATE INDEX IF NOT EXISTS idx_automation_candidates_status_kind
                    ON automation_candidates (status, kind, updated_at DESC);
                CREATE INDEX IF NOT EXISTS idx_automation_candidates_target
                    ON automation_candidates (target_id, status);

                CREATE TABLE IF NOT EXISTS cli_runs (
                    run_id TEXT PRIMARY KEY,
                    revision INTEGER NOT NULL,
                    snapshot_json TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS cli_handoffs (
                    run_id TEXT NOT NULL REFERENCES cli_runs(run_id),
                    stage TEXT NOT NULL,
                    result_revision INTEGER NOT NULL,
                    PRIMARY KEY (run_id, stage, result_revision)
                );
                CREATE TABLE IF NOT EXISTS write_wal (
                    wal_id TEXT PRIMARY KEY,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    slot_id TEXT NOT NULL,
                    pid INTEGER NOT NULL,
                    resolved_path TEXT NOT NULL,
                    address TEXT NOT NULL,
                    module_name TEXT NOT NULL,
                    module_base TEXT,
                    value_type TEXT NOT NULL,
                    before_bytes TEXT NOT NULL,
                    after_bytes TEXT NOT NULL,
                    source TEXT NOT NULL,
                    status TEXT NOT NULL,
                    error TEXT NOT NULL DEFAULT ''
                );
                CREATE INDEX IF NOT EXISTS idx_write_wal_slot_status
                    ON write_wal (slot_id, status, created_at DESC);
                """
            )
            conn.execute("BEGIN IMMEDIATE")
            now = _utc_now()
            conn.execute(
                """
                INSERT INTO meta (key, value, updated_at)
                VALUES (?, ?, ?)
                ON CONFLICT(key) DO NOTHING
                """,
                ("schema_version", SCHEMA_VERSION, now),
            )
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

    @contextmanager
    def transaction(self, *, mode: str | None = None) -> Iterator[sqlite3.Connection]:
        """Run statements inside a lock-guarded transaction."""
        begin_mode = "DEFERRED"
        if mode is not None:
            if not isinstance(mode, str):
                raise TypeError("SQLite transaction mode must be a string")
            normalized = mode.strip().upper()
            if normalized not in {"DEFERRED", "IMMEDIATE", "EXCLUSIVE"}:
                raise ValueError(f"Unsupported SQLite transaction mode: {mode!r}")
            begin_mode = normalized

        with self._lock:
            self._ensure_open()
            owns_transaction = self._transaction_depth == 0 and not self._conn.in_transaction
            if owns_transaction:
                self._conn.execute(f"BEGIN {begin_mode}")
            self._transaction_depth += 1
            try:
                yield self._conn
                if owns_transaction:
                    self._conn.commit()
            except BaseException:
                if owns_transaction and self._conn.in_transaction:
                    self._conn.rollback()
                raise
            finally:
                self._transaction_depth -= 1

    def get_meta(self, key: str, default: str | None = None) -> str | None:
        with self._lock:
            self._ensure_open()
            row = self._conn.execute(
                "SELECT value FROM meta WHERE key = ?",
                (key,),
            ).fetchone()
            return default if row is None else str(row["value"])

    def insert_write_wal(self, record: Mapping[str, Any]) -> str:
        """Commit original bytes durably before a native process write can begin."""
        columns = ("wal_id", "slot_id", "pid", "resolved_path", "address", "module_name",
                   "module_base", "value_type", "before_bytes", "after_bytes", "source")
        if record["source"] not in {"mutate", "freeze", "undo", "redo", "recover"}:
            raise ValueError("Invalid native WAL source")
        with self._lock:
            self._ensure_open()
            if self._conn.in_transaction:
                raise RuntimeError("Native WAL requires an independent committed transaction")
            previous_sync = self._conn.execute("PRAGMA synchronous").fetchone()[0]
            self._conn.execute("PRAGMA synchronous=FULL")
            try:
                with self.transaction(mode="IMMEDIATE") as conn:
                    now = _utc_now()
                    conn.execute(
                        "INSERT INTO write_wal (" + ",".join(columns) + ",created_at,updated_at,status) "
                        "VALUES (" + ",".join("?" for _ in columns) + ",?,?,'pending')",
                        (*[record[key] for key in columns], now, now))
            finally:
                self._conn.execute(f"PRAGMA synchronous={int(previous_sync)}")
        return str(record["wal_id"])

    def update_write_wal_status(self, wal_id: str, status: str, *, error: str = "") -> None:
        if status not in {"pending", "committed", "failed", "rolled_back"}:
            raise ValueError("Invalid native WAL status")
        with self.transaction(mode="IMMEDIATE") as conn:
            cursor = conn.execute("UPDATE write_wal SET status=?,error=?,updated_at=? WHERE wal_id=?",
                                  (status, error, _utc_now(), wal_id))
            if cursor.rowcount != 1:
                raise KeyError(wal_id)

    def list_write_wal(self, *, slot_id: str | None = None, status: str | None = None,
                       wal_id: str | None = None, limit: int = 50) -> list[dict[str, Any]]:
        if type(limit) is not int or not 1 <= limit <= 1000:
            raise ValueError("WAL limit must be an integer in 1..1000")
        if status is not None and status not in {"pending", "committed", "failed", "rolled_back"}:
            raise ValueError("Invalid native WAL status")
        conditions, values = [], []
        for key, value in (("slot_id", slot_id), ("status", status), ("wal_id", wal_id)):
            if value is not None:
                conditions.append(f"{key}=?")
                values.append(value)
        where = " WHERE " + " AND ".join(conditions) if conditions else ""
        with self._lock:
            self._ensure_open()
            rows = self._conn.execute("SELECT * FROM write_wal" + where +
                                      " ORDER BY rowid DESC LIMIT ?", (*values, limit)).fetchall()
        return [dict(row) for row in rows]

    def set_meta(self, key: str, value: str) -> None:
        with self.transaction() as conn:
            conn.execute(
                """
                INSERT INTO meta (key, value, updated_at)
                VALUES (?, ?, ?)
                ON CONFLICT(key) DO UPDATE SET
                    value = excluded.value,
                    updated_at = excluded.updated_at
                """,
                (key, value, _utc_now()),
            )

    def record_receipt(self, intent: ActionIntent, receipt: ActionReceipt) -> int:
        """Persist an ActionIntent and its corresponding ActionReceipt."""
        params, output, post_diff, error, target = _redact_credentials(summarize_binary(
            (intent.params, receipt.output, receipt.post_diff, receipt.error, intent.target)))
        intent = replace(intent, params=params, target=target)
        receipt = replace(receipt, output=output, post_diff=post_diff, error=error)
        now = _utc_now()
        with self.transaction() as conn:
            cursor = conn.execute(
                """
                INSERT INTO action_receipts (
                    intent_id, domain, operation, channel_used, approval_tier,
                    ok, pre_guard_passed, elapsed_ms, intent_json, receipt_json, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    receipt.intent_id,
                    intent.domain,
                    intent.operation,
                    None if receipt.channel_used is None else receipt.channel_used.value,
                    receipt.approval_tier.value,
                    1 if receipt.ok else 0,
                    1 if receipt.pre_guard_passed else 0,
                    receipt.elapsed_ms,
                    _canonical_json(intent.to_dict()),
                    _canonical_json(receipt.to_dict()),
                    now,
                ),
            )
            return int(cursor.lastrowid or 0)

    def list_receipts(
        self,
        *,
        limit: int = 50,
        intent_id: str | None = None,
        domain: str | None = None,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if intent_id is not None:
            clauses.append("intent_id = ?")
            params.append(intent_id)
        if domain is not None:
            clauses.append("domain = ?")
            params.append(domain)
        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(max(1, int(limit)))
        with self._lock:
            self._ensure_open()
            rows = self._conn.execute(
                f"""
                SELECT id, intent_json, receipt_json, created_at
                FROM action_receipts
                {where_sql}
                ORDER BY id DESC
                LIMIT ?
                """,
                params,
            ).fetchall()
        return [
            {
                "id": int(row["id"]),
                "intent": ActionIntent.from_dict(json.loads(row["intent_json"])),
                "receipt": ActionReceipt.from_dict(json.loads(row["receipt_json"])),
                "created_at": str(row["created_at"]),
            }
            for row in rows
        ]

    def get_receipt_by_id(self, receipt_id: int) -> dict[str, Any] | None:
        if type(receipt_id) is not int:
            raise TypeError("receipt_id must be an integer")
        with self._lock:
            self._ensure_open()
            row = self._conn.execute("SELECT * FROM action_receipts WHERE id = ?", (receipt_id,)).fetchone()
        return None if row is None else {
            "id": int(row["id"]), "intent": ActionIntent.from_dict(json.loads(row["intent_json"])),
            "receipt": ActionReceipt.from_dict(json.loads(row["receipt_json"])), "created_at": row["created_at"]}

    @staticmethod
    def _candidate_dict(row) -> dict[str, Any] | None:
        if row is None:
            return None
        result = dict(row)
        for field in ("payload", "validation", "diagnostics"):
            result[field] = json.loads(result.pop(field + "_json"))
        return result

    def create_candidate(self, *, kind: str, source_kind: str, payload: Mapping[str, Any],
                         candidate_id: str | None = None, source_id: str = "", target_id: str = "",
                         base_digest: str = "", status: str = "pending_review",
                         diagnostics: Mapping[str, Any] | None = None) -> dict[str, Any]:
        import uuid

        if kind not in ("policy_patch", "skill"):
            raise ValueError("invalid candidate kind")
        if status not in ("pending_review", "validated", "promoted", "rejected", "quarantined"):
            raise ValueError("invalid candidate status")
        if not isinstance(payload, Mapping) or (diagnostics is not None and not isinstance(diagnostics, Mapping)):
            raise TypeError("candidate payload and diagnostics must be mappings")
        candidate_id = f"cand-{uuid.uuid4().hex[:12]}" if candidate_id is None else candidate_id
        if not all(isinstance(v, str) for v in (candidate_id, source_kind, source_id, target_id, base_digest)) or not candidate_id.strip() or not source_kind.strip():
            raise ValueError("invalid candidate metadata")
        encoded, now = _canonical_json(dict(payload)), _utc_now()
        with self.transaction(mode="IMMEDIATE") as conn:
            conn.execute("""INSERT INTO automation_candidates
                (candidate_id, kind, source_kind, source_id, target_id, status, payload_json,
                 payload_sha256, base_digest, diagnostics_json, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (candidate_id, kind, source_kind, source_id, target_id, status, encoded,
                 hashlib.sha256(encoded.encode("utf-8")).hexdigest(), base_digest,
                 _canonical_json(dict(diagnostics or {})), now, now))
            return self.get_candidate(candidate_id)

    def get_candidate(self, candidate_id: str) -> dict[str, Any] | None:
        with self._lock:
            self._ensure_open()
            return self._candidate_dict(self._conn.execute(
                "SELECT * FROM automation_candidates WHERE candidate_id = ?", (candidate_id,)).fetchone())

    def list_candidates(self, *, kind: str | None = None, status: str | None = None,
                        target_id: str | None = None, limit: int = 100) -> list[dict[str, Any]]:
        if type(limit) is not int or limit < 0:
            raise ValueError("limit must be a non-negative integer")
        conditions, values = [], []
        for field, value in (("kind", kind), ("status", status), ("target_id", target_id)):
            if value is not None:
                conditions.append(field + " = ?")
                values.append(value)
        query = "SELECT * FROM automation_candidates"
        if conditions:
            query += " WHERE " + " AND ".join(conditions)
        with self._lock:
            self._ensure_open()
            rows = self._conn.execute(query + " ORDER BY updated_at DESC, candidate_id LIMIT ?", (*values, limit)).fetchall()
        return [self._candidate_dict(row) for row in rows]

    def update_candidate_cas(self, candidate_id: str, *, expected_revision: int, status: str,
                             validation_id: str | None = None, validation: Mapping[str, Any] | None = None,
                             diagnostics: Mapping[str, Any] | None = None, activated_object_id: str | None = None,
                             audit_seq: int | None = None, validated_at: str | None = None) -> dict[str, Any] | None:
        if status not in ("pending_review", "validated", "promoted", "rejected", "quarantined"):
            raise ValueError("invalid candidate status")
        if type(expected_revision) is not int or expected_revision < 1:
            raise ValueError("expected_revision must be a positive integer")
        fields, values = ["status = ?", "updated_at = ?", "revision = revision + 1"], [status, _utc_now()]
        for field, value in (("validation_id", validation_id), ("validation_json", validation),
                             ("diagnostics_json", diagnostics), ("activated_object_id", activated_object_id),
                             ("audit_seq", audit_seq), ("validated_at", validated_at)):
            if value is not None:
                if field.endswith("_json"):
                    if not isinstance(value, Mapping):
                        raise TypeError(field + " must be a mapping")
                    value = _canonical_json(dict(value))
                elif field == "audit_seq":
                    if type(value) is not int or value < 0:
                        raise ValueError("audit_seq must be a non-negative integer")
                elif not isinstance(value, str):
                    raise TypeError(field + " must be a string")
                fields.append(field + " = ?")
                values.append(value)
        with self.transaction(mode="IMMEDIATE") as conn:
            cursor = conn.execute("UPDATE automation_candidates SET " + ", ".join(fields) +
                                  " WHERE candidate_id = ? AND revision = ?", (*values, candidate_id, expected_revision))
            return self.get_candidate(candidate_id) if cursor.rowcount == 1 else None

    def save_skill(self, skill: CompiledJizaishiki) -> None:
        """Upsert a compiled jizaishiki skill record."""
        now = _utc_now()
        payload_json = _canonical_json(skill.to_dict())
        with self.transaction() as conn:
            conn.execute(
                """
                INSERT INTO compiled_skills (
                    skill_id, name, domain, trigger_pattern, tier,
                    seal_hmac, payload_json, created_at, updated_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(skill_id) DO UPDATE SET
                    name = excluded.name,
                    domain = excluded.domain,
                    trigger_pattern = excluded.trigger_pattern,
                    tier = excluded.tier,
                    seal_hmac = excluded.seal_hmac,
                    payload_json = excluded.payload_json,
                    updated_at = excluded.updated_at
                """,
                (
                    skill.skill_id,
                    skill.name,
                    skill.domain,
                    skill.trigger_pattern,
                    skill.tier.value,
                    skill.seal_hmac,
                    payload_json,
                    now,
                    now,
                ),
            )

    def get_skill(self, skill_id: str) -> CompiledJizaishiki | None:
        with self._lock:
            self._ensure_open()
            row = self._conn.execute(
                "SELECT payload_json FROM compiled_skills WHERE skill_id = ?",
                (skill_id,),
            ).fetchone()
        if row is None:
            return None
        return CompiledJizaishiki.from_dict(json.loads(row["payload_json"]))

    def list_skills(self, *, domain: str | None = None) -> list[CompiledJizaishiki]:
        with self._lock:
            self._ensure_open()
            if domain is None:
                rows = self._conn.execute(
                    "SELECT payload_json FROM compiled_skills ORDER BY updated_at DESC, skill_id ASC"
                ).fetchall()
            else:
                rows = self._conn.execute(
                    """
                    SELECT payload_json FROM compiled_skills
                    WHERE domain = ?
                    ORDER BY updated_at DESC, skill_id ASC
                    """,
                    (domain,),
                ).fetchall()
        return [CompiledJizaishiki.from_dict(json.loads(row["payload_json"])) for row in rows]

    def delete_skill(self, skill_id: str) -> bool:
        with self.transaction() as conn:
            conn.execute(
                "DELETE FROM skill_runtime_state WHERE skill_id = ?",
                (skill_id,),
            )
            cursor = conn.execute(
                "DELETE FROM compiled_skills WHERE skill_id = ?",
                (skill_id,),
            )
            return cursor.rowcount > 0

    def save_signal_rule(self, rule: Mapping[str, Any]) -> dict[str, Any]:
        if not isinstance(rule, Mapping):
            raise TypeError("rule must be a mapping")
        payload = dict(rule)
        for name in ("rule_id", "domain", "operation", "target"):
            if not isinstance(payload.get(name), str) or not payload[name].strip():
                raise ValueError(f"{name} must be a non-empty string")
        target_id = payload.get("target_id")
        if target_id is not None and not isinstance(target_id, str):
            raise TypeError("target_id must be None or a string")
        payload["target_id"] = target_id or ""
        payload.setdefault("enabled", True)
        if not isinstance(payload["enabled"], bool):
            raise TypeError("enabled must be a bool")
        with self.transaction() as conn:
            now = _utc_now()
            row = conn.execute("SELECT created_at FROM signal_trigger_rules WHERE rule_id = ?",
                               (payload["rule_id"],)).fetchone()
            payload["created_at"] = row["created_at"] if row else now
            payload["updated_at"] = now
            encoded = _canonical_json(payload)
            conn.execute(
                """INSERT INTO signal_trigger_rules
                   (rule_id, target_id, enabled, domain, operation, target, rule_json, created_at, updated_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                   ON CONFLICT(rule_id) DO UPDATE SET
                   target_id=excluded.target_id, enabled=excluded.enabled, domain=excluded.domain,
                   operation=excluded.operation, target=excluded.target, rule_json=excluded.rule_json,
                   updated_at=excluded.updated_at""",
                (payload["rule_id"], payload["target_id"], int(payload["enabled"]), payload["domain"],
                 payload["operation"], payload["target"], encoded, payload["created_at"], now))
        return json.loads(encoded)

    def get_signal_rule(self, rule_id: str) -> dict[str, Any] | None:
        with self._lock:
            self._ensure_open()
            row = self._conn.execute("SELECT rule_json FROM signal_trigger_rules WHERE rule_id = ?",
                                     (rule_id,)).fetchone()
        return None if row is None else json.loads(row["rule_json"])

    def list_signal_rules(self, *, target_id: str | None = None, enabled_only: bool = False,
                          include_global: bool = False) -> list[dict[str, Any]]:
        conditions, values = [], []
        if target_id is not None:
            conditions.append("(target_id = ? OR target_id = '')" if include_global else "target_id = ?")
            values.append(target_id)
        if enabled_only:
            conditions.append("enabled = 1")
        query = "SELECT rule_json FROM signal_trigger_rules"
        if conditions:
            query += " WHERE " + " AND ".join(conditions)
        with self._lock:
            self._ensure_open()
            rows = self._conn.execute(query + " ORDER BY rule_id ASC", values).fetchall()
        return [json.loads(row["rule_json"]) for row in rows]

    def delete_signal_rule(self, rule_id: str) -> bool:
        with self.transaction() as conn:
            return conn.execute("DELETE FROM signal_trigger_rules WHERE rule_id = ?", (rule_id,)).rowcount > 0

    def save_run(self, snapshot, *, expected_revision, handoff_revision=None) -> bool:
        """CAS snapshot and optional handoff reservation in one SQLite transaction."""
        with self.transaction(mode="IMMEDIATE") as conn:
            run_id = snapshot['run_id']
            row = conn.execute('SELECT revision FROM cli_runs WHERE run_id=?', (run_id,)).fetchone()
            if (None if row is None else row['revision']) != expected_revision:
                return False
            if handoff_revision is not None:
                inserted = conn.execute(
                    'INSERT OR IGNORE INTO cli_handoffs VALUES (?, ?, ?)',
                    (run_id, 'review', handoff_revision)).rowcount
                if not inserted:
                    return False
            conn.execute('INSERT INTO cli_runs VALUES (?, ?, ?) ON CONFLICT(run_id) DO UPDATE SET '
                         'revision=excluded.revision, snapshot_json=excluded.snapshot_json',
                         (run_id, snapshot['revision'], _canonical_json(snapshot)))
            return True

    def get_run(self, run_id):
        with self._lock:
            self._ensure_open()
            row = self._conn.execute('SELECT snapshot_json FROM cli_runs WHERE run_id=?', (run_id,)).fetchone()
            return None if row is None else json.loads(row['snapshot_json'])

    def list_runs(self):
        with self._lock:
            self._ensure_open()
            return [json.loads(row['snapshot_json']) for row in self._conn.execute(
                'SELECT snapshot_json FROM cli_runs ORDER BY run_id')]

    def list_run_handoffs(self, run_id):
        with self._lock:
            self._ensure_open()
            return [dict(row) for row in self._conn.execute(
                'SELECT stage, result_revision FROM cli_handoffs WHERE run_id=?', (run_id,))]

    def get_skill_runtime_state(self, skill_id: str) -> dict[str, Any]:
        with self._lock:
            self._ensure_open()
            row = self._conn.execute(
                """
                SELECT skill_id, consecutive_failures, suspended, total_runs, last_error, updated_at
                FROM skill_runtime_state
                WHERE skill_id = ?
                """,
                (skill_id,),
            ).fetchone()
        if row is None:
            return {
                "skill_id": skill_id,
                "consecutive_failures": 0,
                "suspended": False,
                "total_runs": 0,
                "last_error": "",
                "updated_at": "",
            }
        return {
            "skill_id": str(row["skill_id"]),
            "consecutive_failures": int(row["consecutive_failures"]),
            "suspended": bool(row["suspended"]),
            "total_runs": int(row["total_runs"]),
            "last_error": str(row["last_error"] or ""),
            "updated_at": str(row["updated_at"]),
        }

    def record_skill_outcome(
        self, skill_id: str, ok: bool, *, max_consecutive_failures: int, error: str = "",
    ) -> dict[str, Any]:
        """Read, count, and trip the breaker under one SQLite write transaction."""
        with self.transaction(mode="IMMEDIATE"):
            state = self.get_skill_runtime_state(skill_id)
            failures = 0 if ok else state["consecutive_failures"] + 1
            return self.update_skill_runtime_state(
                skill_id, consecutive_failures=failures,
                suspended=state["suspended"] or failures >= max_consecutive_failures,
                total_runs=state["total_runs"] + 1,
                last_error="" if ok else error or state["last_error"],
            )

    def set_skill_enabled(self, skill_id: str, *, enabled: bool) -> None:
        """Toggle the breaker without replacing concurrently recorded run counts."""
        with self.transaction(mode="IMMEDIATE") as conn:
            conn.execute(
                """
                INSERT INTO skill_runtime_state
                    (skill_id, consecutive_failures, suspended, total_runs, last_error, updated_at)
                VALUES (?, 0, ?, 0, '', ?)
                ON CONFLICT(skill_id) DO UPDATE SET
                    suspended = excluded.suspended,
                    consecutive_failures = CASE WHEN excluded.suspended THEN consecutive_failures ELSE 0 END,
                    last_error = CASE WHEN excluded.suspended THEN last_error ELSE '' END,
                    updated_at = excluded.updated_at
                """,
                (skill_id, int(not enabled), _utc_now()),
            )

    def update_skill_runtime_state(
        self,
        skill_id: str,
        *,
        consecutive_failures: int,
        suspended: bool,
        total_runs: int,
        last_error: str = "",
    ) -> dict[str, Any]:
        now = _utc_now()
        failures = max(0, int(consecutive_failures))
        runs = max(0, int(total_runs))
        suspended_int = 1 if suspended else 0
        error_text = str(last_error or "")
        with self.transaction() as conn:
            conn.execute(
                """
                INSERT INTO skill_runtime_state (
                    skill_id, consecutive_failures, suspended, total_runs, last_error, updated_at
                )
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(skill_id) DO UPDATE SET
                    consecutive_failures = excluded.consecutive_failures,
                    suspended = excluded.suspended,
                    total_runs = excluded.total_runs,
                    last_error = excluded.last_error,
                    updated_at = excluded.updated_at
                """,
                (skill_id, failures, suspended_int, runs, error_text, now),
            )
        return {
            "skill_id": skill_id,
            "consecutive_failures": failures,
            "suspended": bool(suspended_int),
            "total_runs": runs,
            "last_error": error_text,
            "updated_at": now,
        }

    def save_trainer_table(
        self,
        table: Any,
        *,
        repo_root: str = "",
    ) -> dict[str, Any]:
        """Persist or update a .CT trainer table keyed by app_name."""
        if hasattr(table, "to_dict") and callable(table.to_dict):
            raw = table.to_dict()
        elif isinstance(table, Mapping):
            raw = dict(table)
        else:
            raise TypeError("table must be a Mapping or expose a to_dict() method")

        if not isinstance(raw, Mapping):
            raise TypeError("table.to_dict() must return a Mapping")

        app_name = str(raw.get("app_name") or "").strip()
        if not app_name:
            raise ValueError("trainer table must define a non-empty app_name")

        effective_repo_root = str(repo_root or raw.get("repo_root") or "")
        repo_fingerprint = str(raw.get("repo_fingerprint") or "")
        version = str(raw.get("version") or "1.0")
        table_json = _canonical_json(dict(raw))
        now = _utc_now()

        with self.transaction() as conn:
            conn.execute(
                """
                INSERT INTO trainer_tables (
                    app_name, repo_root, repo_fingerprint, version, table_json, created_at, updated_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(app_name) DO UPDATE SET
                    repo_root = excluded.repo_root,
                    repo_fingerprint = excluded.repo_fingerprint,
                    version = excluded.version,
                    table_json = excluded.table_json,
                    updated_at = excluded.updated_at
                """,
                (
                    app_name,
                    effective_repo_root,
                    repo_fingerprint,
                    version,
                    table_json,
                    now,
                    now,
                ),
            )
        return {
            "app_name": app_name,
            "repo_root": effective_repo_root,
            "repo_fingerprint": repo_fingerprint,
            "version": version,
            "table": json.loads(table_json),
            "updated_at": now,
        }

    def get_trainer_table(self, app_name: str) -> dict[str, Any] | None:
        with self._lock:
            self._ensure_open()
            row = self._conn.execute(
                """
                SELECT app_name, repo_root, repo_fingerprint, version,
                       table_json, created_at, updated_at
                FROM trainer_tables
                WHERE app_name = ?
                """,
                (app_name,),
            ).fetchone()
        if row is None:
            return None
        return {
            "app_name": str(row["app_name"]),
            "repo_root": str(row["repo_root"]),
            "repo_fingerprint": str(row["repo_fingerprint"]),
            "version": str(row["version"]),
            "table": json.loads(row["table_json"]),
            "created_at": str(row["created_at"]),
            "updated_at": str(row["updated_at"]),
        }

    def list_trainer_tables(self, *, limit: int = 100) -> list[dict[str, Any]]:
        with self._lock:
            self._ensure_open()
            rows = self._conn.execute(
                """
                SELECT app_name, repo_root, repo_fingerprint, version,
                       table_json, created_at, updated_at
                FROM trainer_tables
                ORDER BY updated_at DESC
                LIMIT ?
                """,
                (max(1, int(limit)),),
            ).fetchall()
        return [
            {
                "app_name": str(row["app_name"]),
                "repo_root": str(row["repo_root"]),
                "repo_fingerprint": str(row["repo_fingerprint"]),
                "version": str(row["version"]),
                "table": json.loads(row["table_json"]),
                "created_at": str(row["created_at"]),
                "updated_at": str(row["updated_at"]),
            }
            for row in rows
        ]

    def delete_trainer_table(self, app_name: str) -> bool:
        with self.transaction() as conn:
            cursor = conn.execute(
                "DELETE FROM trainer_tables WHERE app_name = ?",
                (app_name,),
            )
            return cursor.rowcount > 0

    def append_audit_event(
        self,
        event_type: str,
        payload: Mapping[str, Any],
        *,
        actor: str = "kernel",
        intent_id: str | None = None,
        seal_meta: bool = False,
    ) -> dict[str, Any]:
        """Append a tamper-evident SHA-256 hash-chained audit event."""
        if not isinstance(event_type, str) or not event_type.strip():
            raise ValueError("event_type must be a non-empty string")
        if not isinstance(actor, str) or not actor.strip():
            raise ValueError("actor must be a non-empty string")
        payload_json = _canonical_json(dict(payload))
        with self.transaction(mode="IMMEDIATE") as conn:
            created_at = _utc_now()
            last_row = conn.execute(
                "SELECT event_hash FROM audit_events ORDER BY seq DESC LIMIT 1"
            ).fetchone()
            prev_hash = _GENESIS_HASH if last_row is None else str(last_row["event_hash"])
            event_hash = _compute_audit_hash(
                prev_hash,
                event_type,
                actor,
                intent_id,
                payload_json,
                created_at,
            )
            cursor = conn.execute(
                """
                INSERT INTO audit_events (
                    event_type, actor, intent_id, payload_json, prev_hash, event_hash, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (event_type, actor, intent_id, payload_json, prev_hash, event_hash, created_at),
            )
            seq = int(cursor.lastrowid or 0)
            if seal_meta:
                meta_row = conn.execute(
                    "SELECT value FROM audit_meta WHERE key = 'expected_count'"
                ).fetchone()
                prev_expected = int(meta_row["value"]) if meta_row is not None else 0
                new_expected = prev_expected + 1
                conn.execute(
                    """
                    INSERT INTO audit_meta (key, value, updated_at)
                    VALUES ('expected_count', ?, ?)
                    ON CONFLICT(key) DO UPDATE SET
                        value = excluded.value,
                        updated_at = excluded.updated_at
                    """,
                    (str(new_expected), created_at),
                )
                conn.execute(
                    """
                    INSERT INTO audit_meta (key, value, updated_at)
                    VALUES ('tail_hash', ?, ?)
                    ON CONFLICT(key) DO UPDATE SET
                        value = excluded.value,
                        updated_at = excluded.updated_at
                    """,
                    (event_hash, created_at),
                )
        return {
            "seq": seq,
            "event_type": event_type,
            "actor": actor,
            "intent_id": intent_id,
            "payload": json.loads(payload_json),
            "prev_hash": prev_hash,
            "event_hash": event_hash,
            "created_at": created_at,
        }

    def list_audit_events(self, *, limit: int = 50) -> list[dict[str, Any]]:
        with self._lock:
            self._ensure_open()
            rows = self._conn.execute(
                """
                SELECT seq, event_type, actor, intent_id, payload_json,
                       prev_hash, event_hash, created_at
                FROM audit_events
                ORDER BY seq DESC
                LIMIT ?
                """,
                (max(1, int(limit)),),
            ).fetchall()
        return [
            {
                "seq": int(row["seq"]),
                "event_type": str(row["event_type"]),
                "actor": str(row["actor"]),
                "intent_id": row["intent_id"],
                "payload": json.loads(row["payload_json"]),
                "prev_hash": str(row["prev_hash"]),
                "event_hash": str(row["event_hash"]),
                "created_at": str(row["created_at"]),
            }
            for row in rows
        ]

    def verify_audit_chain(
        self,
        *,
        conn: sqlite3.Connection | None = None,
    ) -> tuple[bool, str]:
        """Verify SHA-256 chain continuity across all audit events."""
        query = """
            SELECT seq, event_type, actor, intent_id, payload_json,
                   prev_hash, event_hash, created_at
            FROM audit_events
            ORDER BY seq ASC
        """
        if conn is not None:
            rows = conn.execute(query).fetchall()
        else:
            with self.transaction(mode="DEFERRED") as active_conn:
                rows = active_conn.execute(query).fetchall()
        expected_prev = _GENESIS_HASH
        for row in rows:
            if str(row["prev_hash"]) != expected_prev:
                return False, f"Broken prev_hash link at seq={row['seq']}"
            expected_hash = _compute_audit_hash(
                expected_prev,
                str(row["event_type"]),
                str(row["actor"]),
                row["intent_id"],
                str(row["payload_json"]),
                str(row["created_at"]),
            )
            if str(row["event_hash"]) != expected_hash:
                return False, f"Tampered event_hash at seq={row['seq']}"
            expected_prev = expected_hash
        return True, f"Verified {len(rows)} audit event(s)"

    def _verify_snapshot_audit(self, conn: sqlite3.Connection) -> tuple[bool, str]:
        """Verify SHA-256 chain continuity and anti-truncation seal on a snapshot connection."""
        chain_ok, chain_msg = self.verify_audit_chain(conn=conn)
        if not chain_ok:
            return False, chain_msg
        count_row = conn.execute("SELECT COUNT(*) AS cnt FROM audit_events").fetchone()
        actual_count = int(count_row["cnt"]) if count_row is not None else 0
        tail_row = conn.execute(
            "SELECT event_hash FROM audit_events ORDER BY seq DESC LIMIT 1"
        ).fetchone()
        actual_tail = str(tail_row["event_hash"]) if tail_row is not None else _GENESIS_HASH
        meta_rows = {
            str(row["key"]): str(row["value"])
            for row in conn.execute("SELECT key, value FROM audit_meta").fetchall()
        }
        try:
            expected_count = int(meta_rows.get("expected_count", "0"))
        except ValueError:
            return False, "Corrupted audit_meta expected_count"
        expected_tail = meta_rows.get("tail_hash", _GENESIS_HASH)
        if expected_count > 0 or expected_tail != _GENESIS_HASH:
            if actual_count != expected_count:
                return (
                    False,
                    "Audit truncation or mismatch detected: "
                    f"actual_count={actual_count} != expected_count={expected_count}",
                )
            if actual_tail != expected_tail:
                return False, "Audit tail_hash mismatch detected against audit_meta"
            return True, f"Verified {actual_count} audit event(s) with intact tail seal"
        return True, chain_msg

    def backup_fingerprint(self) -> dict[str, Any]:
        """Return a lightweight change fingerprint for backup deduplication."""
        with self.transaction(mode="DEFERRED") as conn:
            audit_count = int(
                conn.execute("SELECT COUNT(*) FROM audit_events").fetchone()[0]
            )
            tail_row = conn.execute(
                "SELECT event_hash FROM audit_events ORDER BY seq DESC LIMIT 1"
            ).fetchone()
            audit_tail_hash = (
                str(tail_row["event_hash"]) if tail_row is not None else _GENESIS_HASH
            )
            receipt_count = int(
                conn.execute("SELECT COUNT(*) FROM action_receipts").fetchone()[0]
            )
            wal_count = int(
                conn.execute("SELECT COUNT(*) FROM write_wal").fetchone()[0]
            )
            dv_row = conn.execute("PRAGMA data_version;").fetchone()
            sv_row = conn.execute("PRAGMA schema_version;").fetchone()
            data_version = (
                (int(dv_row[0]) if dv_row is not None else 0)
                + (int(sv_row[0]) if sv_row is not None else 0)
                + int(conn.total_changes)
            )
        return {
            "data_version": data_version,
            "audit_count": audit_count,
            "audit_tail_hash": audit_tail_hash,
            "receipt_count": receipt_count,
            "wal_count": wal_count,
        }

    def snapshot_to(
        self,
        dest_path: Path | str,
        *,
        verify_audit: bool = True,
    ) -> dict[str, Any]:
        """Create an atomic SQLite hot snapshot via Connection.backup() with optional audit verification."""
        if type(verify_audit) is not bool:
            raise TypeError("verify_audit must be a bool")
        target = _validate_snapshot_dest_path(dest_path, self._db_path)

        with self._lock:
            self._ensure_open()
            target.parent.mkdir(parents=True, exist_ok=True)
            if _is_symlink_or_junction(target.parent) or not target.parent.is_dir():
                raise ValueError(f"Invalid snapshot parent directory: {target.parent}")

            tmp_path = target.parent / f"{target.name}.tmp.{os.getpid()}.{threading.get_ident()}"
            if _is_symlink_or_junction(tmp_path):
                raise ValueError(f"Refusing symlink temporary file: {tmp_path}")

            dst_conn: sqlite3.Connection | None = None
            replaced = False
            try:
                for suffix in ("", "-wal", "-shm", "-journal"):
                    stale = Path(f"{tmp_path}{suffix}")
                    if stale.exists() or stale.is_symlink():
                        if _is_symlink_or_junction(stale) or stale.is_dir():
                            raise ValueError(f"Refusing unsafe stale temporary path: {stale}")
                        stale.unlink()

                dst_conn = sqlite3.connect(str(tmp_path))
                dst_conn.row_factory = sqlite3.Row
                try:
                    self._conn.backup(dst_conn)
                    dst_conn.execute("PRAGMA journal_mode=DELETE;")
                    dst_conn.commit()
                    audit_count = int(
                        dst_conn.execute("SELECT COUNT(*) FROM audit_events").fetchone()[0]
                    )
                    wal_count = int(
                        dst_conn.execute("SELECT COUNT(*) FROM write_wal").fetchone()[0]
                    )
                    if verify_audit:
                        audit_verified, audit_detail = self._verify_snapshot_audit(dst_conn)
                        if not audit_verified:
                            raise RuntimeError(
                                f"Snapshot audit chain verification failed: {audit_detail}"
                            )
                    else:
                        audit_verified = False
                        audit_detail = "skipped"
                finally:
                    dst_conn.close()
                    dst_conn = None

                for suffix in ("-wal", "-shm", "-journal"):
                    sidecar = Path(f"{tmp_path}{suffix}")
                    if sidecar.exists() and not sidecar.is_symlink():
                        sidecar.unlink()

                size_bytes, digest = _hash_file_sha256(tmp_path)
                os.replace(tmp_path, target)
                replaced = True
            finally:
                if dst_conn is not None:
                    dst_conn.close()
                if not replaced:
                    for suffix in ("", "-wal", "-shm", "-journal"):
                        candidate = Path(f"{tmp_path}{suffix}")
                        try:
                            if candidate.exists() or candidate.is_symlink():
                                candidate.unlink()
                        except OSError:
                            pass

        return {
            "path": str(target),
            "size_bytes": size_bytes,
            "sha256": digest,
            "audit_verified": audit_verified,
            "audit_detail": audit_detail,
            "audit_count": audit_count,
            "wal_count": wal_count,
        }

    def stats(self) -> dict[str, Any]:
        with self._lock:
            self._ensure_open()
            receipts = int(
                self._conn.execute("SELECT COUNT(*) FROM action_receipts").fetchone()[0]
            )
            skills = int(
                self._conn.execute("SELECT COUNT(*) FROM compiled_skills").fetchone()[0]
            )
            audit_events = int(
                self._conn.execute("SELECT COUNT(*) FROM audit_events").fetchone()[0]
            )
            trainer_tables = int(
                self._conn.execute("SELECT COUNT(*) FROM trainer_tables").fetchone()[0]
            )
            signal_rules = int(self._conn.execute("SELECT COUNT(*) FROM signal_trigger_rules").fetchone()[0])
        return {
            "db_path": str(self._db_path),
            "journal_mode": self._journal_mode,
            "schema_version": self.get_meta("schema_version", SCHEMA_VERSION),
            "receipts": receipts,
            "skills": skills,
            "audit_events": audit_events,
            "trainer_tables": trainer_tables,
            "signal_rules": signal_rules,
        }

    def close(self) -> None:
        with self._lock:
            if not self._closed:
                self._conn.close()
                self._closed = True

    def reopen(self) -> None:
        """Close any active file-backed SQLite connection and reopen self._db_path."""
        with self._lock:
            if not isinstance(self._db_path, Path):
                raise ValueError("Cannot reopen an in-memory JizaiSQLiteHub")
            if self._transaction_depth != 0:
                raise RuntimeError("Cannot reopen JizaiSQLiteHub while a transaction is active")
            if not self._closed:
                if self._conn.in_transaction:
                    self._conn.rollback()
                self._conn.close()
                self._closed = True
            self._db_path.parent.mkdir(parents=True, exist_ok=True)
            conn = sqlite3.connect(str(self._db_path), check_same_thread=False)
            conn.row_factory = sqlite3.Row
            self._conn = conn
            self._closed = False
            try:
                self._journal_mode = self._configure_pragmas()
            except BaseException:
                conn.close()
                self._closed = True
                raise

    def __enter__(self) -> JizaiSQLiteHub:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()
