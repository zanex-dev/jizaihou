"""Optional event-throttled SQLite hot snapshot and clean-room corpus backup manager."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
import hashlib
import json
import math
import os
from pathlib import Path, PurePosixPath
import re
import secrets
import shutil
import sqlite3
import stat
import tarfile
import threading
import time
from typing import Any, Callable, Mapping

from jizaihou.core.storage import JizaiSQLiteHub, _GENESIS_HASH, resolve_jizai_home

DEFAULT_POLICY_FILENAME = "backup_policy.json"
DEFAULT_BACKUPS_DIRNAME = "backups"
MANIFEST_SCHEMA_VERSION = "1"
_DB_FILENAME = "jizaihou.db"
_CORPUS_ARCHIVE_FILENAME = "signal_corpus.tar.gz"
_MANIFEST_FILENAME = "manifest.json"
_SNAPSHOT_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_POLICY_FIELDS: frozenset[str] = frozenset(
    {
        "enabled",
        "min_interval_sec",
        "audit_delta_threshold",
        "backup_on_close",
        "include_signal_corpus",
        "max_snapshots",
        "max_total_mb",
    }
)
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


class BackupError(RuntimeError):
    """Raised when backup configuration, snapshot creation, or verification fails."""

    def __init__(self, message: str, *, code: str | None = None) -> None:
        super().__init__(message)
        self.code = code


def _utc_now() -> datetime:
    return datetime.now(UTC)


def _is_symlink_or_junction(path: Path) -> bool:
    if path.is_symlink():
        return True
    is_junction = getattr(path, "is_junction", None)
    return bool(is_junction()) if callable(is_junction) else False


def _validate_local_path(raw_path: str | Path, *, label: str) -> Path:
    """Validate a local filesystem path against UNC, device paths, and symlinks/junctions."""
    if not isinstance(raw_path, (str, Path)):
        raise TypeError(f"{label} must be a str or Path")
    raw = os.fspath(raw_path)
    if not raw or not raw.strip():
        raise ValueError(f"{label} must be non-empty")
    if "\x00" in raw:
        raise ValueError(f"{label} must not contain NUL bytes")
    if raw.startswith(("\\\\", "//")):
        raise ValueError(f"{label} refuses UNC or Win32 device namespace path")
    normalized_slashes = raw.replace("\\", "/")
    if normalized_slashes == "/dev" or normalized_slashes.startswith("/dev/"):
        raise ValueError(f"{label} refuses device path")

    expanded = Path(raw).expanduser()
    abs_path = Path(os.path.abspath(os.fspath(expanded)))

    anchor = abs_path.anchor
    for idx, part in enumerate(abs_path.parts):
        if idx == 0 and part == anchor:
            continue
        if ":" in part:
            raise ValueError(f"{label} refuses alternate stream or drive separator: {part!r}")
        base = part.rstrip(". ")
        stem = base.split(".", 1)[0].upper()
        if stem in _WINDOWS_RESERVED_DEVICES:
            raise ValueError(f"{label} refuses reserved device name: {part!r}")

    for candidate in (abs_path, *abs_path.parents):
        if _is_symlink_or_junction(candidate):
            raise ValueError(f"{label} refuses symlink or junction: {candidate}")

    return abs_path


def _hash_file_sha256(path: Path) -> tuple[int, str]:
    hasher = hashlib.sha256()
    total = 0
    with path.open("rb") as handle:
        while chunk := handle.read(65536):
            hasher.update(chunk)
            total += len(chunk)
    return total, hasher.hexdigest()


def _atomic_write_json(target: Path, payload: Mapping[str, Any]) -> None:
    """Atomically write UTF-8 JSON via same-directory temp file + os.replace."""
    validated = _validate_local_path(target, label="json_target")
    validated.parent.mkdir(parents=True, exist_ok=True)
    if _is_symlink_or_junction(validated.parent) or not validated.parent.is_dir():
        raise BackupError(f"Unsafe parent directory for atomic write: {validated.parent}")
    if validated.exists() and (validated.is_dir() or _is_symlink_or_junction(validated)):
        raise BackupError(f"Unsafe destination for atomic JSON write: {validated}")

    tmp_path = validated.parent / f".{validated.name}.tmp.{os.getpid()}.{threading.get_ident()}"
    if _is_symlink_or_junction(tmp_path):
        raise BackupError(f"Refusing symlink temporary file: {tmp_path}")

    encoded = json.dumps(payload, ensure_ascii=False, sort_keys=True, indent=2, allow_nan=False) + "\n"
    replaced = False
    try:
        with tmp_path.open("w", encoding="utf-8", newline="\n") as handle:
            handle.write(encoded)
            handle.flush()
        os.replace(tmp_path, validated)
        replaced = True
    finally:
        if not replaced:
            try:
                if tmp_path.exists() or tmp_path.is_symlink():
                    tmp_path.unlink()
            except OSError:
                pass


def _validate_snapshot_id(snapshot_id: str) -> str:
    if not isinstance(snapshot_id, str):
        raise TypeError("snapshot_id must be a string")
    if (
        not snapshot_id
        or snapshot_id in {".", ".."}
        or ".." in snapshot_id
        or not _SNAPSHOT_ID_RE.fullmatch(snapshot_id)
    ):
        raise BackupError(f"Invalid snapshot_id: {snapshot_id!r}", code="invalid_snapshot_id")
    return snapshot_id


def _is_daemon_lock_active(home: Path) -> bool:
    """Probe <home>/daemon.lock read-only to detect a live JizaiEngineDaemon lease."""
    lock_path = home / "daemon.lock"
    if _is_symlink_or_junction(lock_path):
        raise BackupError(f"Refusing symlink daemon lock file: {lock_path}", code="unsafe_daemon_lock")
    if not lock_path.exists():
        return False
    if not lock_path.is_file():
        raise BackupError(f"daemon.lock path is not a regular file: {lock_path}", code="unsafe_daemon_lock")
    try:
        with lock_path.open("rb") as handle:
            handle.seek(0)
            if os.name == "nt":
                import msvcrt

                try:
                    msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
                except OSError:
                    return True
                try:
                    handle.seek(0)
                    msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
                except OSError:
                    pass
                return False
            import fcntl

            try:
                fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError:
                return True
            try:
                fcntl.flock(handle, fcntl.LOCK_UN)
            except OSError:
                pass
            return False
    except OSError:
        return True


def _is_safe_corpus_tar_member_name(name: str) -> bool:
    """Verify tar member path is strictly a safe relative .json POSIX path."""
    if not name or "\x00" in name or "\\" in name or ":" in name:
        return False
    if name.startswith("/"):
        return False
    pure = PurePosixPath(name)
    if pure.is_absolute():
        return False
    if not pure.parts or any(part in {"", ".", ".."} for part in pure.parts):
        return False
    return pure.suffix == ".json"


def _dir_size_bytes(directory: Path) -> int:
    """Compute total regular-file bytes inside a directory without following symlinks."""
    total = 0
    if not directory.exists() or _is_symlink_or_junction(directory) or not directory.is_dir():
        return 0
    stack = [directory]
    while stack:
        current = stack.pop()
        try:
            with os.scandir(current) as entries:
                for entry in entries:
                    entry_path = Path(entry.path)
                    if _is_symlink_or_junction(entry_path):
                        continue
                    try:
                        st = entry.stat(follow_symlinks=False)
                    except OSError:
                        continue
                    if stat.S_ISDIR(st.st_mode):
                        stack.append(entry_path)
                    elif stat.S_ISREG(st.st_mode):
                        total += int(st.st_size)
        except OSError:
            continue
    return total


@dataclass(frozen=True, slots=True)
class BackupPolicy:
    """Validated auto-backup policy (opt-in disabled by default)."""

    enabled: bool = False
    min_interval_sec: float = 1800.0
    audit_delta_threshold: int = 20
    backup_on_close: bool = True
    include_signal_corpus: bool = False
    max_snapshots: int = 10
    max_total_mb: int = 128

    def __post_init__(self) -> None:
        for bool_name in ("enabled", "backup_on_close", "include_signal_corpus"):
            val = getattr(self, bool_name)
            if type(val) is not bool:
                raise TypeError(f"{bool_name} must be a bool")

        interval = self.min_interval_sec
        if type(interval) not in (int, float):
            raise TypeError("min_interval_sec must be an int or float (not bool)")
        interval_float = float(interval)
        if not math.isfinite(interval_float) or interval_float < 0.0:
            raise ValueError("min_interval_sec must be a finite number >= 0")
        object.__setattr__(self, "min_interval_sec", interval_float)

        for int_name in ("audit_delta_threshold", "max_snapshots", "max_total_mb"):
            val = getattr(self, int_name)
            if type(val) is not int:
                raise TypeError(f"{int_name} must be an int (not bool)")
            if val < 1:
                raise ValueError(f"{int_name} must be >= 1")

    def to_dict(self) -> dict[str, Any]:
        return {
            "enabled": self.enabled,
            "min_interval_sec": self.min_interval_sec,
            "audit_delta_threshold": self.audit_delta_threshold,
            "backup_on_close": self.backup_on_close,
            "include_signal_corpus": self.include_signal_corpus,
            "max_snapshots": self.max_snapshots,
            "max_total_mb": self.max_total_mb,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> BackupPolicy:
        if not isinstance(data, Mapping):
            raise TypeError("BackupPolicy data must be a mapping")
        unknown = sorted(str(key) for key in data.keys() if key not in _POLICY_FIELDS)
        if unknown:
            raise ValueError(f"Unknown BackupPolicy field(s): {', '.join(unknown)}")
        defaults = cls().to_dict()
        merged = {**defaults, **dict(data)}
        return cls(
            enabled=merged["enabled"],
            min_interval_sec=merged["min_interval_sec"],
            audit_delta_threshold=merged["audit_delta_threshold"],
            backup_on_close=merged["backup_on_close"],
            include_signal_corpus=merged["include_signal_corpus"],
            max_snapshots=merged["max_snapshots"],
            max_total_mb=merged["max_total_mb"],
        )


class JizaiBackupManager:
    """Event-throttled, opt-in SQLite hot snapshot & clean-room corpus backup manager."""

    def __init__(
        self,
        hub: JizaiSQLiteHub,
        *,
        home: str | Path | None = None,
        backup_dir: str | Path | None = None,
        policy: BackupPolicy | Mapping[str, Any] | None = None,
        corpus_dir: str | Path | None = None,
        clock: Callable[[], float] | None = None,
    ) -> None:
        if not isinstance(hub, JizaiSQLiteHub):
            raise TypeError("hub must be a JizaiSQLiteHub instance")
        self._hub = hub
        self._lock = threading.RLock()
        self._clock: Callable[[], float] = time.monotonic if clock is None else clock
        self._seq = 0

        if home is not None:
            resolved_home = _validate_local_path(resolve_jizai_home(home), label="home")
        elif isinstance(hub.db_path, Path):
            resolved_home = _validate_local_path(hub.db_path.parent, label="home")
        elif backup_dir is not None:
            resolved_home = _validate_local_path(backup_dir, label="backup_dir").parent
        else:
            resolved_home = _validate_local_path(resolve_jizai_home(None), label="home")
        self._home: Path = resolved_home
        self._policy_path: Path = self._home / DEFAULT_POLICY_FILENAME

        if backup_dir is None:
            self._backup_dir: Path = self._home / DEFAULT_BACKUPS_DIRNAME
        else:
            self._backup_dir = _validate_local_path(backup_dir, label="backup_dir")

        self._explicit_corpus_dir: Path | None = (
            None if corpus_dir is None else Path(corpus_dir).expanduser()
        )

        self._policy: BackupPolicy = BackupPolicy()
        if policy is None:
            self.load_policy()
        elif isinstance(policy, BackupPolicy):
            self._policy = policy
        elif isinstance(policy, Mapping):
            self._policy = BackupPolicy.from_dict(policy)
        else:
            raise TypeError("policy must be None, BackupPolicy, or a Mapping")

        self._throttle_anchor: float = self._clock()
        self._last_backup_monotonic: float | None = None
        self._last_backup_utc: str | None = None
        self._last_reason: str | None = None
        self._last_error: str | None = None
        self._last_fingerprint: dict[str, Any] | None = None
        self._last_audit_count: int = 0
        self._init_data_version: int | None = None
        self._persisted_baseline: dict[str, Any] | None = None
        self._protected_snapshot_ids: set[str] = set()

        if not self._hub.closed:
            try:
                self._init_data_version = int(self._hub.backup_fingerprint()["data_version"])
            except Exception:
                self._init_data_version = None

        self._hydrate_baseline_from_disk()

    @property
    def policy(self) -> BackupPolicy:
        with self._lock:
            return self._policy

    @property
    def home(self) -> Path:
        return self._home

    @property
    def backup_dir(self) -> Path:
        return self._backup_dir

    @property
    def policy_path(self) -> Path:
        return self._policy_path

    def _resolve_corpus_dir(self) -> Path:
        if self._explicit_corpus_dir is not None:
            return Path(os.path.abspath(os.fspath(self._explicit_corpus_dir)))
        from jizaihou.signal.schema import resolve_corpus_dir

        return resolve_corpus_dir(home=self._home)

    def _hydrate_baseline_from_disk(self) -> None:
        """Read latest on-disk manifest (if any) without creating directories or files."""
        if not self._backup_dir.exists() or _is_symlink_or_junction(self._backup_dir):
            return
        snaps = self._scan_snapshots()
        if not snaps:
            return
        latest = snaps[0]
        manifest = latest.get("_manifest")
        if not isinstance(manifest, Mapping):
            return
        fp = manifest.get("fingerprint")
        db_meta = manifest.get("db")
        if isinstance(db_meta, Mapping) and type(db_meta.get("audit_count")) is int:
            self._last_audit_count = int(db_meta["audit_count"])
        if isinstance(fp, Mapping) and isinstance(fp.get("db"), Mapping):
            self._persisted_baseline = {
                "db": dict(fp["db"]),
                "corpus_fingerprint": fp.get("corpus_fingerprint"),
            }

    def load_policy(self) -> BackupPolicy:
        """Load persisted policy if present; return default disabled policy without disk writes."""
        with self._lock:
            if _is_symlink_or_junction(self._policy_path):
                raise BackupError(f"Refusing symlink policy file: {self._policy_path}")
            if not self._policy_path.exists():
                self._policy = BackupPolicy()
                return self._policy
            if not self._policy_path.is_file():
                raise BackupError(f"Policy path is not a regular file: {self._policy_path}")
            try:
                raw = self._policy_path.read_text(encoding="utf-8")
                data = json.loads(raw)
                loaded = BackupPolicy.from_dict(data)
            except (OSError, UnicodeError, json.JSONDecodeError, TypeError, ValueError) as exc:
                raise BackupError(f"Failed to load backup policy: {exc}") from exc
            self._policy = loaded
            return self._policy

    def update_policy(
        self,
        updates: Mapping[str, Any],
        *,
        persist: bool = True,
    ) -> BackupPolicy:
        """Validate and apply partial policy updates, optionally persisting atomically."""
        if not isinstance(updates, Mapping):
            raise TypeError("updates must be a Mapping")
        if type(persist) is not bool:
            raise TypeError("persist must be a bool")

        with self._lock:
            was_enabled = self._policy.enabled
            merged = {**self._policy.to_dict(), **dict(updates)}
            new_policy = BackupPolicy.from_dict(merged)
            if persist:
                try:
                    _atomic_write_json(self._policy_path, new_policy.to_dict())
                except (OSError, ValueError, TypeError, BackupError) as exc:
                    raise BackupError(f"Failed to persist backup policy: {exc}") from exc
            self._policy = new_policy
            if not was_enabled and new_policy.enabled and self._last_backup_monotonic is None:
                self._throttle_anchor = self._clock()
            return self._policy

    def _collect_corpus_entries(self) -> tuple[str, list[tuple[str, Path, os.stat_result]]]:
        """Validate signal_corpus strictly (rejecting symlinks and non-.json) and list files."""
        corpus_root = self._resolve_corpus_dir()
        if _is_symlink_or_junction(corpus_root):
            raise BackupError(f"Refusing symlink or junction signal_corpus directory: {corpus_root}")
        for ancestor in corpus_root.parents:
            if _is_symlink_or_junction(ancestor):
                raise BackupError(f"Refusing symlink or junction in signal_corpus path: {ancestor}")
        if not corpus_root.exists():
            return "not_found", []
        root_stat = os.lstat(corpus_root)
        if not stat.S_ISDIR(root_stat.st_mode):
            raise BackupError(f"signal_corpus path is not a directory: {corpus_root}")

        collected: list[tuple[str, Path, os.stat_result]] = []
        stack: list[Path] = [corpus_root]
        while stack:
            current = stack.pop()
            try:
                with os.scandir(current) as entries:
                    dir_entries = sorted(entries, key=lambda e: e.name)
            except OSError as exc:
                raise BackupError(f"Failed to read signal_corpus directory {current}: {exc}") from exc

            for entry in dir_entries:
                entry_path = Path(entry.path)
                if _is_symlink_or_junction(entry_path):
                    raise BackupError(
                        f"Refusing symlink or junction inside signal_corpus: {entry_path}"
                    )
                try:
                    st = entry.stat(follow_symlinks=False)
                except OSError as exc:
                    raise BackupError(f"Failed to stat signal_corpus entry {entry_path}: {exc}") from exc

                if stat.S_ISLNK(st.st_mode):
                    raise BackupError(f"Refusing symlink inside signal_corpus: {entry_path}")
                if stat.S_ISDIR(st.st_mode):
                    stack.append(entry_path)
                    continue
                if not stat.S_ISREG(st.st_mode):
                    raise BackupError(
                        f"Refusing non-regular file inside signal_corpus: {entry_path}"
                    )
                if entry_path.suffix != ".json":
                    raise BackupError(
                        f"Refusing non-.json file inside signal_corpus: {entry_path.name}"
                    )
                rel_posix = entry_path.relative_to(corpus_root).as_posix()
                if not _is_safe_corpus_tar_member_name(rel_posix):
                    raise BackupError(f"Refusing unsafe signal_corpus relative path: {rel_posix!r}")
                collected.append((rel_posix, entry_path, st))

        collected.sort(key=lambda item: item[0])
        if not collected:
            return "empty", []
        return "ok", collected

    @staticmethod
    def _compute_corpus_fingerprint(
        status_tag: str,
        entries: list[tuple[str, Path, os.stat_result]],
    ) -> str:
        material = [
            f"{rel}|{int(st.st_size)}|{int(st.st_mtime_ns)}"
            for rel, _path, st in entries
        ]
        encoded = json.dumps({"status": status_tag, "entries": material}, separators=(",", ":"))
        return hashlib.sha256(encoded.encode("utf-8")).hexdigest()

    def _archive_corpus_to(
        self,
        dest_archive: Path,
        entries: list[tuple[str, Path, os.stat_result]],
    ) -> dict[str, Any]:
        """Write deterministic .tar.gz archive of validated regular .json corpus files."""
        with tarfile.open(dest_archive, mode="w:gz", format=tarfile.PAX_FORMAT) as tf:
            for rel_posix, src_path, _st in entries:
                if _is_symlink_or_junction(src_path):
                    raise BackupError(f"Refusing symlink swapped into signal_corpus: {src_path}")
                with src_path.open("rb") as handle:
                    fst = os.fstat(handle.fileno())
                    if not stat.S_ISREG(fst.st_mode):
                        raise BackupError(
                            f"Refusing non-regular file while archiving signal_corpus: {src_path}"
                        )
                    info = tarfile.TarInfo(name=rel_posix)
                    info.size = int(fst.st_size)
                    info.mtime = int(fst.st_mtime)
                    info.mode = 0o644
                    info.type = tarfile.REGTYPE
                    info.uid = 0
                    info.gid = 0
                    info.uname = ""
                    info.gname = ""
                    tf.addfile(info, handle)

        size_bytes, digest = _hash_file_sha256(dest_archive)
        return {
            "included": True,
            "reason": "archived",
            "archive_name": dest_archive.name,
            "file_count": len(entries),
            "size_bytes": size_bytes,
            "sha256": digest,
        }

    def _capture_combined_fingerprint(
        self,
    ) -> tuple[dict[str, Any], dict[str, Any], str | None, str, list[tuple[str, Path, os.stat_result]]]:
        db_fp = self._hub.backup_fingerprint()
        if self._policy.include_signal_corpus:
            corpus_status, corpus_entries = self._collect_corpus_entries()
            corpus_fp = self._compute_corpus_fingerprint(corpus_status, corpus_entries)
        else:
            corpus_status, corpus_entries = "disabled", []
            corpus_fp = None
        combined = {"db": db_fp, "corpus_fingerprint": corpus_fp}
        return db_fp, combined, corpus_fp, corpus_status, corpus_entries

    def _is_unchanged(self, db_fp: dict[str, Any], combined_fp: dict[str, Any], corpus_fp: str | None) -> bool:
        if self._last_fingerprint is not None:
            return combined_fp == self._last_fingerprint
        if self._persisted_baseline is not None and self._init_data_version is not None:
            if db_fp["data_version"] != self._init_data_version:
                return False
            persisted_db = self._persisted_baseline.get("db")
            current_persisted_db = {
                "audit_count": db_fp["audit_count"],
                "audit_tail_hash": db_fp["audit_tail_hash"],
                "receipt_count": db_fp["receipt_count"],
                "wal_count": db_fp["wal_count"],
            }
            if (
                persisted_db == current_persisted_db
                and self._persisted_baseline.get("corpus_fingerprint") == corpus_fp
            ):
                return True
        return False

    def maybe_backup(self, *, reason: str = "event") -> dict[str, Any] | None:
        """Conditionally create a snapshot based on opt-in policy, change fingerprint, and throttling."""
        if not isinstance(reason, str) or not reason.strip():
            raise ValueError("reason must be a non-empty string")
        normalized_reason = reason.strip()

        with self._lock:
            if not self._policy.enabled:
                return None
            if normalized_reason == "close" and not self._policy.backup_on_close:
                return None
            if self._hub.closed:
                raise BackupError("Cannot evaluate backup on a closed JizaiSQLiteHub")

            db_fp, combined_fp, corpus_fp, _corpus_status, _corpus_entries = (
                self._capture_combined_fingerprint()
            )
            if self._is_unchanged(db_fp, combined_fp, corpus_fp):
                return None

            is_close_trigger = normalized_reason == "close" and self._policy.backup_on_close
            current_audit_count = int(db_fp["audit_count"])
            audit_delta = (
                current_audit_count - self._last_audit_count
                if current_audit_count >= self._last_audit_count
                else current_audit_count
            )
            anchor = (
                self._last_backup_monotonic
                if self._last_backup_monotonic is not None
                else self._throttle_anchor
            )
            elapsed = max(0.0, self._clock() - anchor)
            interval_reached = elapsed >= self._policy.min_interval_sec
            delta_reached = audit_delta >= self._policy.audit_delta_threshold

            if not (is_close_trigger or interval_reached or delta_reached):
                return None

            return self.backup_now(reason=normalized_reason, verify_audit=True)

    def backup_now(
        self,
        *,
        reason: str = "manual",
        verify_audit: bool = True,
    ) -> dict[str, Any]:
        """Immediately create an atomic, verified snapshot regardless of enabled flag."""
        if not isinstance(reason, str) or not reason.strip():
            raise ValueError("reason must be a non-empty string")
        if type(verify_audit) is not bool:
            raise TypeError("verify_audit must be a bool")
        normalized_reason = reason.strip()

        with self._lock:
            if self._hub.closed:
                raise BackupError("Cannot back up a closed JizaiSQLiteHub")

            try:
                validated_backup_dir = _validate_local_path(self._backup_dir, label="backup_dir")
                db_fp, combined_fp, corpus_fp, corpus_status, corpus_entries = (
                    self._capture_combined_fingerprint()
                )
            except BackupError as exc:
                self._last_error = str(exc)
                raise
            except (OSError, RuntimeError, ValueError, TypeError, sqlite3.Error) as exc:
                self._last_error = str(exc)
                raise BackupError(f"Backup preflight failed: {exc}") from exc

            created_backup_dir = not validated_backup_dir.exists()
            validated_backup_dir.mkdir(parents=True, exist_ok=True)
            if _is_symlink_or_junction(validated_backup_dir) or not validated_backup_dir.is_dir():
                self._last_error = f"Invalid backup directory: {validated_backup_dir}"
                raise BackupError(self._last_error)

            now = _utc_now()
            created_at = now.isoformat()
            self._seq += 1
            snapshot_id = (
                f"snap_{now.strftime('%Y%m%dT%H%M%S_%fZ')}_{self._seq:04d}_{secrets.token_hex(3)}"
            )
            stage_dir = (
                validated_backup_dir
                / f".staging.{snapshot_id}.{os.getpid()}.{threading.get_ident()}"
            )
            final_dir = validated_backup_dir / snapshot_id

            published = False
            try:
                stage_dir.mkdir(parents=False, exist_ok=False)
                db_target = stage_dir / _DB_FILENAME
                db_info = self._hub.snapshot_to(db_target, verify_audit=verify_audit)

                if self._policy.include_signal_corpus:
                    if corpus_status == "ok":
                        corpus_info = self._archive_corpus_to(
                            stage_dir / _CORPUS_ARCHIVE_FILENAME,
                            corpus_entries,
                        )
                    else:
                        corpus_info = {
                            "included": False,
                            "reason": corpus_status,
                            "archive_name": None,
                            "file_count": 0,
                            "size_bytes": 0,
                            "sha256": None,
                        }
                else:
                    corpus_info = {
                        "included": False,
                        "reason": "disabled",
                        "archive_name": None,
                        "file_count": 0,
                        "size_bytes": 0,
                        "sha256": None,
                    }

                manifest = {
                    "schema_version": MANIFEST_SCHEMA_VERSION,
                    "snapshot_id": snapshot_id,
                    "created_at": created_at,
                    "reason": normalized_reason,
                    "db": {
                        "filename": _DB_FILENAME,
                        "size_bytes": db_info["size_bytes"],
                        "sha256": db_info["sha256"],
                        "audit_verified": db_info["audit_verified"],
                        "audit_detail": db_info["audit_detail"],
                        "audit_count": db_info["audit_count"],
                        "wal_count": db_info["wal_count"],
                    },
                    "corpus": corpus_info,
                    "fingerprint": {
                        "db": {
                            "audit_count": db_info["audit_count"],
                            "audit_tail_hash": db_fp["audit_tail_hash"],
                            "receipt_count": db_fp["receipt_count"],
                            "wal_count": db_info["wal_count"],
                        },
                        "corpus_sha256": corpus_info["sha256"],
                        "corpus_fingerprint": corpus_fp,
                    },
                    "policy": self._policy.to_dict(),
                }
                _atomic_write_json(stage_dir / _MANIFEST_FILENAME, manifest)
                os.replace(stage_dir, final_dir)
                published = True
            except BackupError as exc:
                self._last_error = str(exc)
                raise
            except (OSError, RuntimeError, ValueError, TypeError, sqlite3.Error, tarfile.TarError) as exc:
                self._last_error = str(exc)
                raise BackupError(f"Snapshot creation failed: {exc}") from exc
            finally:
                if not published:
                    if stage_dir.exists() and not _is_symlink_or_junction(stage_dir):
                        shutil.rmtree(stage_dir, ignore_errors=True)
                    if created_backup_dir and validated_backup_dir.exists():
                        try:
                            validated_backup_dir.rmdir()
                        except OSError:
                            pass

            total_snap_bytes = _dir_size_bytes(final_dir)
            self._last_fingerprint = combined_fp
            self._persisted_baseline = {
                "db": manifest["fingerprint"]["db"],
                "corpus_fingerprint": corpus_fp,
            }
            self._last_audit_count = int(db_info["audit_count"])
            self._last_backup_monotonic = self._clock()
            self._last_backup_utc = created_at
            self._last_reason = normalized_reason
            self._last_error = None

            prune_report = self.prune()
            return {
                "snapshot_id": snapshot_id,
                "created_at": created_at,
                "reason": normalized_reason,
                "path": str(final_dir),
                "db_path": str(final_dir / _DB_FILENAME),
                "size_bytes": total_snap_bytes,
                "db_size_bytes": db_info["size_bytes"],
                "db_sha256": db_info["sha256"],
                "audit_verified": db_info["audit_verified"],
                "audit_detail": db_info["audit_detail"],
                "audit_count": db_info["audit_count"],
                "wal_count": db_info["wal_count"],
                "corpus": corpus_info,
                "pruned": prune_report,
            }

    def _scan_snapshots(self) -> list[dict[str, Any]]:
        """Discover snapshot directories sorted newest-first without creating anything on disk."""
        if not self._backup_dir.exists() or _is_symlink_or_junction(self._backup_dir):
            return []
        if not self._backup_dir.is_dir():
            return []

        records: list[dict[str, Any]] = []
        with os.scandir(self._backup_dir) as entries:
            for entry in entries:
                if entry.name.startswith("."):
                    continue
                entry_path = Path(entry.path)
                if _is_symlink_or_junction(entry_path):
                    continue
                try:
                    st = entry.stat(follow_symlinks=False)
                except OSError:
                    continue
                if not stat.S_ISDIR(st.st_mode):
                    continue

                snapshot_id = entry.name
                manifest_path = entry_path / _MANIFEST_FILENAME
                manifest: dict[str, Any] | None = None
                manifest_valid = False
                if (
                    manifest_path.exists()
                    and not _is_symlink_or_junction(manifest_path)
                    and manifest_path.is_file()
                ):
                    try:
                        parsed = json.loads(manifest_path.read_text(encoding="utf-8"))
                        if isinstance(parsed, dict):
                            manifest = parsed
                            manifest_valid = (
                                parsed.get("schema_version") == MANIFEST_SCHEMA_VERSION
                                and parsed.get("snapshot_id") == snapshot_id
                                and isinstance(parsed.get("db"), dict)
                                and isinstance(parsed.get("corpus"), dict)
                            )
                    except (OSError, UnicodeError, json.JSONDecodeError):
                        manifest = None
                        manifest_valid = False

                db_info = manifest.get("db", {}) if isinstance(manifest, dict) else {}
                corpus_info = manifest.get("corpus", {}) if isinstance(manifest, dict) else {}
                created_at = (
                    str(manifest["created_at"])
                    if isinstance(manifest, dict) and isinstance(manifest.get("created_at"), str)
                    else ""
                )
                reason = (
                    str(manifest["reason"])
                    if isinstance(manifest, dict) and isinstance(manifest.get("reason"), str)
                    else "unknown"
                )
                records.append(
                    {
                        "snapshot_id": snapshot_id,
                        "created_at": created_at,
                        "reason": reason,
                        "path": str(entry_path),
                        "size_bytes": _dir_size_bytes(entry_path),
                        "db_size_bytes": int(db_info["size_bytes"])
                        if isinstance(db_info, dict) and type(db_info.get("size_bytes")) is int
                        else 0,
                        "db_sha256": str(db_info["sha256"])
                        if isinstance(db_info, dict) and isinstance(db_info.get("sha256"), str)
                        else None,
                        "audit_verified": bool(db_info.get("audit_verified", False))
                        if isinstance(db_info, dict)
                        else False,
                        "audit_count": int(db_info["audit_count"])
                        if isinstance(db_info, dict) and type(db_info.get("audit_count")) is int
                        else 0,
                        "wal_count": int(db_info["wal_count"])
                        if isinstance(db_info, dict) and type(db_info.get("wal_count")) is int
                        else 0,
                        "corpus_included": bool(corpus_info.get("included", False))
                        if isinstance(corpus_info, dict)
                        else False,
                        "corpus_file_count": int(corpus_info["file_count"])
                        if isinstance(corpus_info, dict)
                        and type(corpus_info.get("file_count")) is int
                        else 0,
                        "manifest_valid": manifest_valid,
                        "_manifest": manifest,
                    }
                )

        records.sort(key=lambda item: (item["created_at"], item["snapshot_id"]), reverse=True)
        return records

    @staticmethod
    def _public_snapshot_summary(record: Mapping[str, Any]) -> dict[str, Any]:
        return {k: v for k, v in record.items() if not k.startswith("_")}

    def list_snapshots(self, *, limit: int = 30) -> list[dict[str, Any]]:
        """List stored snapshots newest-first without modifying disk."""
        if type(limit) is not int or limit < 1:
            raise ValueError("limit must be an integer >= 1")
        with self._lock:
            records = self._scan_snapshots()
            return [self._public_snapshot_summary(item) for item in records[:limit]]

    def status(self) -> dict[str, Any]:
        """Return read-only status summary for engine, CLI, and Web UI."""
        with self._lock:
            records = self._scan_snapshots()
            total_bytes = sum(int(item["size_bytes"]) for item in records)
            latest = self._public_snapshot_summary(records[0]) if records else None
            return {
                "enabled": self._policy.enabled,
                "policy": self._policy.to_dict(),
                "policy_path": str(self._policy_path),
                "policy_persisted": (
                    self._policy_path.exists()
                    and not _is_symlink_or_junction(self._policy_path)
                    and self._policy_path.is_file()
                ),
                "backup_dir": str(self._backup_dir),
                "backup_dir_exists": (
                    self._backup_dir.exists()
                    and not _is_symlink_or_junction(self._backup_dir)
                    and self._backup_dir.is_dir()
                ),
                "snapshot_count": len(records),
                "total_bytes": total_bytes,
                "total_mb": round(total_bytes / (1024 * 1024), 4),
                "latest_snapshot": latest,
                "last_backup_at": self._last_backup_utc or (latest["created_at"] if latest else None),
                "last_reason": self._last_reason or (latest["reason"] if latest else None),
                "last_error": self._last_error,
            }

    def verify_snapshot(self, snapshot_id: str) -> dict[str, Any]:
        """Read-only verification of manifest, DB SHA-256, audit chain, and optional corpus tar.gz."""
        validated_id = _validate_snapshot_id(snapshot_id)
        with self._lock:
            validated_backup_dir = _validate_local_path(self._backup_dir, label="backup_dir")
            snap_dir = validated_backup_dir / validated_id
            errors: list[str] = []

            if _is_symlink_or_junction(snap_dir):
                return {
                    "ok": False,
                    "snapshot_id": validated_id,
                    "exists": True,
                    "path": str(snap_dir),
                    "manifest_ok": False,
                    "db_sha256_ok": False,
                    "audit_ok": False,
                    "audit_detail": "Refused symlink snapshot directory",
                    "audit_count": 0,
                    "corpus_included": False,
                    "corpus_ok": False,
                    "corpus_file_count": 0,
                    "errors": ["Snapshot directory must not be a symlink or junction"],
                }

            if not snap_dir.exists() or not snap_dir.is_dir():
                return {
                    "ok": False,
                    "snapshot_id": validated_id,
                    "exists": False,
                    "path": str(snap_dir),
                    "manifest_ok": False,
                    "db_sha256_ok": False,
                    "audit_ok": False,
                    "audit_detail": "Snapshot directory not found",
                    "audit_count": 0,
                    "corpus_included": False,
                    "corpus_ok": False,
                    "corpus_file_count": 0,
                    "errors": ["Snapshot directory not found"],
                }

            # 1. Validate manifest.json
            manifest_path = snap_dir / _MANIFEST_FILENAME
            manifest: dict[str, Any] | None = None
            manifest_ok = False
            if _is_symlink_or_junction(manifest_path):
                errors.append("manifest.json must not be a symlink")
            elif not manifest_path.exists() or not manifest_path.is_file():
                errors.append("manifest.json is missing")
            else:
                try:
                    parsed = json.loads(manifest_path.read_text(encoding="utf-8"))
                    if not isinstance(parsed, dict):
                        errors.append("manifest.json must be a JSON object")
                    else:
                        manifest = parsed
                        if parsed.get("schema_version") != MANIFEST_SCHEMA_VERSION:
                            errors.append("Unsupported manifest schema_version")
                        elif parsed.get("snapshot_id") != validated_id:
                            errors.append("manifest.json snapshot_id mismatch")
                        elif not isinstance(parsed.get("db"), dict):
                            errors.append("manifest.json missing db section")
                        elif not isinstance(parsed.get("corpus"), dict):
                            errors.append("manifest.json missing corpus section")
                        else:
                            db_sec = parsed["db"]
                            corpus_sec_raw = parsed["corpus"]
                            if (
                                db_sec.get("filename") != _DB_FILENAME
                                or not isinstance(db_sec.get("sha256"), str)
                                or type(db_sec.get("size_bytes")) is not int
                                or type(db_sec.get("audit_count")) is not int
                                or type(corpus_sec_raw.get("included")) is not bool
                            ):
                                errors.append("manifest.json db/corpus section has invalid schema")
                            else:
                                manifest_ok = True
                except (OSError, UnicodeError, json.JSONDecodeError) as exc:
                    errors.append(f"manifest.json unreadable or corrupt: {exc}")

            # 2. Validate jizaihou.db SHA-256 and read-only audit chain
            db_file = snap_dir / _DB_FILENAME
            db_sha256_ok = False
            audit_ok = False
            audit_detail = "unverified"
            audit_count = 0

            if _is_symlink_or_junction(db_file):
                errors.append("Snapshot database must not be a symlink")
                audit_detail = "Snapshot database is a symlink"
            elif not db_file.exists() or not db_file.is_file():
                errors.append("Snapshot database jizaihou.db is missing")
                audit_detail = "Snapshot database is missing"
            else:
                actual_db_size, actual_db_sha = _hash_file_sha256(db_file)
                if manifest_ok and manifest is not None:
                    expected_db_size = int(manifest["db"]["size_bytes"])
                    expected_db_sha = str(manifest["db"]["sha256"])
                    if actual_db_size != expected_db_size:
                        errors.append(
                            f"DB size mismatch: actual={actual_db_size} != expected={expected_db_size}"
                        )
                    elif actual_db_sha != expected_db_sha:
                        errors.append("DB SHA-256 mismatch")
                    else:
                        db_sha256_ok = True

                ro_conn: sqlite3.Connection | None = None
                try:
                    ro_uri = f"{db_file.resolve().as_uri()}?mode=ro&immutable=1"
                    ro_conn = sqlite3.connect(ro_uri, uri=True)
                    ro_conn.row_factory = sqlite3.Row
                    chain_ok, chain_msg = self._hub.verify_audit_chain(conn=ro_conn)
                    count_row = ro_conn.execute("SELECT COUNT(*) AS cnt FROM audit_events").fetchone()
                    audit_count = int(count_row["cnt"]) if count_row is not None else 0
                    if not chain_ok:
                        audit_ok = False
                        audit_detail = chain_msg
                        errors.append(f"Audit chain verification failed: {chain_msg}")
                    else:
                        seal_ok, seal_msg = self._verify_ro_audit_seal(ro_conn, audit_count)
                        if not seal_ok:
                            audit_ok = False
                            audit_detail = seal_msg
                            errors.append(f"Audit anti-truncation verification failed: {seal_msg}")
                        else:
                            audit_ok = True
                            audit_detail = seal_msg
                    if manifest_ok and manifest is not None:
                        expected_audit_count = int(manifest["db"]["audit_count"])
                        if audit_count != expected_audit_count:
                            audit_ok = False
                            errors.append(
                                "Audit count mismatch against manifest: "
                                f"actual={audit_count} != expected={expected_audit_count}"
                            )
                except (sqlite3.Error, OSError) as exc:
                    audit_ok = False
                    audit_detail = f"Failed to open or verify snapshot DB: {exc}"
                    errors.append(audit_detail)
                finally:
                    if ro_conn is not None:
                        ro_conn.close()

            # 3. Validate optional signal_corpus.tar.gz archive
            corpus_sec = (
                manifest.get("corpus", {})
                if isinstance(manifest, dict) and isinstance(manifest.get("corpus"), dict)
                else {}
            )
            corpus_included = bool(corpus_sec.get("included", False))
            corpus_file_count = 0
            corpus_ok = True
            archive_path = snap_dir / _CORPUS_ARCHIVE_FILENAME

            if corpus_included:
                expected_archive_name = corpus_sec.get("archive_name")
                if expected_archive_name != _CORPUS_ARCHIVE_FILENAME:
                    corpus_ok = False
                    errors.append("Unexpected corpus archive name in manifest")
                if _is_symlink_or_junction(archive_path):
                    corpus_ok = False
                    errors.append("Corpus archive must not be a symlink")
                elif not archive_path.exists() or not archive_path.is_file():
                    corpus_ok = False
                    errors.append("Declared corpus archive signal_corpus.tar.gz is missing")
                else:
                    actual_arc_size, actual_arc_sha = _hash_file_sha256(archive_path)
                    expected_arc_size = corpus_sec.get("size_bytes")
                    expected_arc_sha = corpus_sec.get("sha256")
                    if type(expected_arc_size) is not int or actual_arc_size != expected_arc_size:
                        corpus_ok = False
                        errors.append("Corpus archive size mismatch")
                    if not isinstance(expected_arc_sha, str) or actual_arc_sha != expected_arc_sha:
                        corpus_ok = False
                        errors.append("Corpus archive SHA-256 mismatch")

                    member_ok, member_count, member_errors = self._verify_corpus_tar_members(
                        archive_path
                    )
                    corpus_file_count = member_count
                    if not member_ok:
                        corpus_ok = False
                        errors.extend(member_errors)
                    expected_file_count = corpus_sec.get("file_count")
                    if type(expected_file_count) is not int or member_count != expected_file_count:
                        corpus_ok = False
                        errors.append(
                            "Corpus archive member count mismatch: "
                            f"actual={member_count} != expected={expected_file_count}"
                        )
            elif archive_path.exists() or _is_symlink_or_junction(archive_path):
                corpus_ok = False
                errors.append("Unexpected signal_corpus.tar.gz present when manifest marks corpus excluded")
                if not _is_symlink_or_junction(archive_path) and archive_path.is_file():
                    _mok, member_count, member_errors = self._verify_corpus_tar_members(archive_path)
                    corpus_file_count = member_count
                    errors.extend(member_errors)

            overall_ok = bool(manifest_ok and db_sha256_ok and audit_ok and corpus_ok and not errors)
            return {
                "ok": overall_ok,
                "snapshot_id": validated_id,
                "exists": True,
                "path": str(snap_dir),
                "manifest_ok": manifest_ok,
                "db_sha256_ok": db_sha256_ok,
                "audit_ok": audit_ok,
                "audit_detail": audit_detail,
                "audit_count": audit_count,
                "corpus_included": corpus_included,
                "corpus_ok": corpus_ok,
                "corpus_file_count": corpus_file_count,
                "errors": errors,
            }

    @staticmethod
    def _verify_ro_audit_seal(ro_conn: sqlite3.Connection, actual_count: int) -> tuple[bool, str]:
        tail_row = ro_conn.execute(
            "SELECT event_hash FROM audit_events ORDER BY seq DESC LIMIT 1"
        ).fetchone()
        actual_tail = str(tail_row["event_hash"]) if tail_row is not None else _GENESIS_HASH
        meta_rows = {
            str(row["key"]): str(row["value"])
            for row in ro_conn.execute("SELECT key, value FROM audit_meta").fetchall()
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
        return True, f"Verified {actual_count} audit event(s)"

    @staticmethod
    def _verify_corpus_tar_members(archive_path: Path) -> tuple[bool, int, list[str]]:
        errors: list[str] = []
        seen: set[str] = set()
        count = 0
        try:
            with tarfile.open(archive_path, mode="r:gz") as tf:
                members = tf.getmembers()
                for member in members:
                    if member.issym() or member.islnk():
                        errors.append(f"Corpus archive contains forbidden link member: {member.name!r}")
                        continue
                    if not member.isfile():
                        errors.append(
                            f"Corpus archive contains non-regular member: {member.name!r}"
                        )
                        continue
                    if not _is_safe_corpus_tar_member_name(member.name):
                        errors.append(
                            f"Corpus archive contains unsafe or non-.json member: {member.name!r}"
                        )
                        continue
                    if member.name in seen:
                        errors.append(f"Corpus archive contains duplicate member: {member.name!r}")
                        continue
                    seen.add(member.name)
                    count += 1
        except (tarfile.TarError, OSError) as exc:
            errors.append(f"Corpus archive unreadable or corrupt: {exc}")
        return not errors, count, errors

    def prune(self) -> dict[str, Any]:
        """Enforce max_snapshots and max_total_mb rolling retention quotas (newest kept)."""
        with self._lock:
            records = self._scan_snapshots()
            max_snapshots = self._policy.max_snapshots
            max_total_bytes = self._policy.max_total_mb * 1024 * 1024

            kept: list[dict[str, Any]] = []
            to_remove: list[dict[str, Any]] = []
            kept_bytes = 0
            quota_exceeded = False

            for record in records:
                snap_size = int(record["size_bytes"])
                if str(record["snapshot_id"]) in self._protected_snapshot_ids:
                    kept.append(record)
                    kept_bytes += snap_size
                    continue
                if quota_exceeded:
                    to_remove.append(record)
                    continue
                if len(kept) >= max_snapshots:
                    quota_exceeded = True
                    to_remove.append(record)
                    continue
                if kept and (kept_bytes + snap_size > max_total_bytes):
                    quota_exceeded = True
                    to_remove.append(record)
                    continue
                kept.append(record)
                kept_bytes += snap_size

            removed_ids: list[str] = []
            freed_bytes = 0
            resolved_root = self._backup_dir.resolve() if self._backup_dir.exists() else None

            for record in to_remove:
                snap_path = Path(record["path"])
                if (
                    resolved_root is None
                    or _is_symlink_or_junction(snap_path)
                    or snap_path.parent.resolve() != resolved_root
                ):
                    continue
                shutil.rmtree(snap_path)
                removed_ids.append(str(record["snapshot_id"]))
                freed_bytes += int(record["size_bytes"])

            return {
                "removed": removed_ids,
                "removed_count": len(removed_ids),
                "freed_bytes": freed_bytes,
                "kept_count": len(kept),
                "total_bytes": kept_bytes,
                "max_snapshots": max_snapshots,
                "max_total_mb": self._policy.max_total_mb,
            }

    def restore_snapshot(
        self,
        snapshot_id: str,
        *,
        dry_run: bool = True,
        allow_active_daemon: bool = False,
    ) -> dict[str, Any]:
        """Preflight or atomically restore a verified snapshot into the live file-backed database."""
        validated_id = _validate_snapshot_id(snapshot_id)
        if type(dry_run) is not bool:
            raise TypeError("dry_run must be a bool")
        if type(allow_active_daemon) is not bool:
            raise TypeError("allow_active_daemon must be a bool")

        with self._lock:
            # 1. Verify snapshot manifest, DB SHA-256, audit chain & anti-truncation seal
            verify_report = self.verify_snapshot(validated_id)
            if not verify_report.get("exists", False):
                raise BackupError(
                    f"Snapshot {validated_id!r} not found",
                    code="snapshot_not_found",
                )
            if not verify_report.get("ok", False):
                err_detail = "; ".join(verify_report.get("errors") or [str(verify_report.get("audit_detail", ""))])
                raise BackupError(
                    f"Snapshot {validated_id!r} failed verification: {err_detail}",
                    code="snapshot_verification_failed",
                )

            # 2. Refuse restoring into an in-memory database and validate live DB path
            if not isinstance(self._hub.db_path, Path):
                raise BackupError(
                    "Cannot restore snapshot into an in-memory database",
                    code="in_memory_db_unsupported",
                )
            try:
                live_db_path = _validate_local_path(self._hub.db_path, label="live_db")
            except (ValueError, TypeError) as exc:
                raise BackupError(f"Unsafe live database path: {exc}", code="unsafe_live_db") from exc

            for suffix in ("", "-wal", "-shm", "-journal"):
                side = Path(f"{live_db_path}{suffix}")
                if _is_symlink_or_junction(side):
                    raise BackupError(
                        f"Refusing symlink or junction on live database path: {side}",
                        code="unsafe_live_db",
                    )

            # 3. Check <home>/daemon.lock alignment with JizaiEngineDaemon
            daemon_lock_active = _is_daemon_lock_active(self._home)
            if daemon_lock_active and not allow_active_daemon:
                raise BackupError(
                    "Active jizai daemon holds daemon.lock; stop the daemon or pass allow_active_daemon=True",
                    code="active_daemon_locked",
                )

            snap_dir = _validate_local_path(self._backup_dir / validated_id, label="snapshot_dir")
            source_db_path = _validate_local_path(snap_dir / _DB_FILENAME, label="source_db")
            manifest_path = snap_dir / _MANIFEST_FILENAME
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            db_meta = manifest.get("db", {})
            corpus_meta = manifest.get("corpus", {})
            expected_db_sha = str(db_meta.get("sha256") or "")
            source_summary = {
                "snapshot_id": validated_id,
                "created_at": manifest.get("created_at"),
                "reason": manifest.get("reason"),
                "db_size_bytes": int(db_meta.get("size_bytes", 0)),
                "db_sha256": expected_db_sha,
                "audit_count": int(db_meta.get("audit_count", 0)),
                "wal_count": int(db_meta.get("wal_count", 0)),
                "corpus_included": bool(corpus_meta.get("included", False)),
            }

            # 4. Dry-run returns full preflight plan with zero disk writes
            if dry_run:
                return {
                    "ok": True,
                    "dry_run": True,
                    "applied": False,
                    "snapshot_id": validated_id,
                    "snapshot_path": str(snap_dir),
                    "source_db_path": str(source_db_path),
                    "target_db_path": str(live_db_path),
                    "source_snapshot": source_summary,
                    "will_create_pre_restore_snapshot": not self._hub.closed,
                    "pre_restore_snapshot_id": None,
                    "pre_restore_warning": None,
                    "daemon_lock_active": daemon_lock_active,
                    "allow_active_daemon": allow_active_daemon,
                    "verify": verify_report,
                    "post_verify_ok": None,
                    "post_verify_detail": None,
                }

            # 5. Live restore: pre_restore safety snapshot -> atomic replace -> reopen -> post-verify
            if not self._hub.closed and getattr(self._hub, "_transaction_depth", 0) != 0:
                raise BackupError(
                    "Cannot restore snapshot while a database transaction is active",
                    code="active_transaction",
                )

            pre_restore_snapshot_id: str | None = None
            pre_restore_warning: str | None = None
            if self._hub.closed:
                pre_restore_warning = "Live hub was already closed; skipped pre_restore snapshot"
            else:
                self._protected_snapshot_ids.add(validated_id)
                try:
                    pre_snap = self.backup_now(reason="pre_restore", verify_audit=False)
                    pre_restore_snapshot_id = str(pre_snap["snapshot_id"])
                except (BackupError, OSError, sqlite3.Error, RuntimeError, ValueError, TypeError) as exc:
                    pre_restore_warning = f"pre_restore snapshot failed: {exc}"
                finally:
                    self._protected_snapshot_ids.discard(validated_id)

            tmp_path = (
                live_db_path.parent
                / f"{live_db_path.name}.restore.tmp.{os.getpid()}.{threading.get_ident()}"
            )
            if _is_symlink_or_junction(tmp_path):
                raise BackupError(
                    f"Refusing symlink temporary restore file: {tmp_path}",
                    code="unsafe_restore_tmp",
                )

            replaced = False
            try:
                with self._hub._lock:
                    if not self._hub.closed and getattr(self._hub, "_transaction_depth", 0) != 0:
                        raise BackupError(
                            "Cannot restore snapshot while a database transaction is active",
                            code="active_transaction",
                        )
                    if not source_db_path.exists() or not source_db_path.is_file() or _is_symlink_or_junction(source_db_path):
                        raise BackupError(
                            f"Snapshot database missing or unsafe during restore: {source_db_path}",
                            code="snapshot_missing_db",
                        )
                    live_db_path.parent.mkdir(parents=True, exist_ok=True)
                    if tmp_path.exists():
                        if tmp_path.is_dir() or _is_symlink_or_junction(tmp_path):
                            raise BackupError(f"Unsafe stale temporary restore path: {tmp_path}", code="unsafe_restore_tmp")
                        tmp_path.unlink()

                    hasher = hashlib.sha256()
                    with source_db_path.open("rb") as src, tmp_path.open("wb") as dst:
                        while chunk := src.read(65536):
                            hasher.update(chunk)
                            dst.write(chunk)
                        dst.flush()
                        os.fsync(dst.fileno())
                    if expected_db_sha and hasher.hexdigest() != expected_db_sha:
                        raise BackupError(
                            "Snapshot database digest changed during restore copy",
                            code="snapshot_verification_failed",
                        )

                    self._hub.close()
                    for suffix in ("-wal", "-shm", "-journal"):
                        sidecar = Path(f"{live_db_path}{suffix}")
                        if _is_symlink_or_junction(sidecar):
                            raise BackupError(
                                f"Refusing symlink sidecar during restore: {sidecar}",
                                code="unsafe_live_db",
                            )
                        if sidecar.exists():
                            sidecar.unlink()

                    os.replace(tmp_path, live_db_path)
                    replaced = True
                    self._hub.reopen()
            except BackupError as exc:
                self._last_error = str(exc)
                raise
            except (OSError, RuntimeError, sqlite3.Error, ValueError) as exc:
                self._last_error = f"Snapshot restore failed: {exc}"
                raise BackupError(self._last_error, code="restore_io_failed") from exc
            finally:
                if not replaced:
                    try:
                        if tmp_path.exists() or tmp_path.is_symlink():
                            tmp_path.unlink()
                    except OSError:
                        pass
                    if self._hub.closed and live_db_path.exists() and not _is_symlink_or_junction(live_db_path):
                        try:
                            self._hub.reopen()
                        except Exception:
                            pass

            try:
                post_ok, post_detail = self._hub.verify_audit_chain()
                if post_ok:
                    with self._hub.transaction(mode="DEFERRED") as conn:
                        count_row = conn.execute("SELECT COUNT(*) AS cnt FROM audit_events").fetchone()
                        actual_count = int(count_row["cnt"]) if count_row is not None else 0
                        seal_ok, seal_msg = self._verify_ro_audit_seal(conn, actual_count)
                        if not seal_ok:
                            post_ok = False
                            post_detail = seal_msg
                        else:
                            post_detail = seal_msg
            except (sqlite3.Error, RuntimeError, OSError) as exc:
                self._last_error = f"Post-restore audit verification error: {exc}"
                raise BackupError(self._last_error, code="post_restore_verify_failed") from exc

            if not post_ok:
                self._last_error = f"Post-restore audit verification failed: {post_detail}"
                raise BackupError(self._last_error, code="post_restore_verify_failed")

            self._last_fingerprint = None
            self._persisted_baseline = None
            self._last_error = None
            try:
                fp = self._hub.backup_fingerprint()
                self._last_audit_count = int(fp["audit_count"])
                self._init_data_version = int(fp["data_version"])
            except Exception:
                pass

            return {
                "ok": True,
                "dry_run": False,
                "applied": True,
                "snapshot_id": validated_id,
                "snapshot_path": str(snap_dir),
                "source_db_path": str(source_db_path),
                "target_db_path": str(live_db_path),
                "source_snapshot": source_summary,
                "pre_restore_snapshot_id": pre_restore_snapshot_id,
                "pre_restore_warning": pre_restore_warning,
                "daemon_lock_active": daemon_lock_active,
                "allow_active_daemon": allow_active_daemon,
                "verify": verify_report,
                "post_verify_ok": True,
                "post_verify_detail": post_detail,
                "restored_at": _utc_now().isoformat(),
            }


__all__ = [
    "BackupError",
    "BackupPolicy",
    "DEFAULT_BACKUPS_DIRNAME",
    "DEFAULT_POLICY_FILENAME",
    "JizaiBackupManager",
    "MANIFEST_SCHEMA_VERSION",
]
