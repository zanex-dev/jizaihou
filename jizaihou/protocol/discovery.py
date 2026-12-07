"""Local loopback slot discovery registry with PID liveness probing."""

from __future__ import annotations

from collections.abc import Mapping
import ctypes
from dataclasses import dataclass
from datetime import UTC, datetime
import errno
import hashlib
import json
import os
from pathlib import Path
import re
from typing import Any

from jizaihou.core.storage import resolve_jizai_home

_SAFE_NAME_RE = re.compile(r"[^A-Za-z0-9._-]+")
_PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
_STILL_ACTIVE = 259
_ERROR_ACCESS_DENIED = 5


def _utc_now() -> str:
    return datetime.now(UTC).isoformat()


def _safe_slot_id(slot_id: str) -> str:
    cleaned = _SAFE_NAME_RE.sub("_", str(slot_id).strip()).strip("._")
    return cleaned or "slot"


def is_pid_alive(pid: int) -> bool:
    """Return True if the given OS process ID appears to be alive."""
    if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
        return False
    if os.name == "nt":
        kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
        handle = kernel32.OpenProcess(_PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid))
        if not handle:
            last_error = kernel32.GetLastError()
            return int(last_error) == _ERROR_ACCESS_DENIED
        try:
            exit_code = ctypes.c_ulong()
            if kernel32.GetExitCodeProcess(handle, ctypes.byref(exit_code)):
                return int(exit_code.value) == _STILL_ACTIVE
            return True
        finally:
            kernel32.CloseHandle(handle)
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError as exc:
        if exc.errno == errno.ESRCH:
            return False
        if exc.errno == errno.EPERM:
            return True
        return False
    return True


@dataclass(frozen=True)
class SlotAnnouncement:
    """Metadata describing an active local JRP/1.0 loopback slot."""

    slot_id: str
    app_name: str
    endpoint: str
    pid: int
    auth_required: bool = False
    access_mode: str = "mutable"
    announced_at: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "slot_id": self.slot_id,
            "app_name": self.app_name,
            "endpoint": self.endpoint,
            "pid": self.pid,
            "auth_required": self.auth_required,
            "access_mode": self.access_mode,
            "announced_at": self.announced_at,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> SlotAnnouncement:
        return cls(
            slot_id=str(data["slot_id"]),
            app_name=str(data["app_name"]),
            endpoint=str(data["endpoint"]),
            pid=int(data["pid"]),
            auth_required=bool(data.get("auth_required", False)),
            access_mode=str(data.get("access_mode", "mutable")),
            announced_at=str(data.get("announced_at", "")),
        )


class SlotDiscoveryRegistry:
    """Filesystem-backed discovery radar for local JRP/1.0 loopback slots."""

    def __init__(self, home: str | Path | None = None) -> None:
        self._home = resolve_jizai_home(home)
        self._slots_dir = self._home / "slots"

    @property
    def home(self) -> Path:
        return self._home

    @property
    def slots_dir(self) -> Path:
        return self._slots_dir

    def _announcement_path(self, slot_id: str, pid: int) -> Path:
        safe_name = _safe_slot_id(slot_id)
        # Short lowercase legacy names cannot overlap the longer digest namespace.
        if slot_id.strip() == safe_name.lower() and len(safe_name) <= 48:
            return self._slots_dir / f"{safe_name}__{int(pid)}.json"
        digest = hashlib.sha256(slot_id.strip().encode('utf-8')).hexdigest()
        return self._slots_dir / f"{safe_name[:48]}__{digest}__{int(pid)}.json"

    def announce(
        self,
        slot_id: str,
        app_name: str,
        endpoint: str,
        *,
        pid: int | None = None,
        auth_required: bool = False,
        access_mode: str = "mutable",
    ) -> SlotAnnouncement:
        """Register an active loopback slot announcement on disk."""
        if not isinstance(slot_id, str) or not slot_id.strip():
            raise ValueError("slot_id must be a non-empty string")
        if not isinstance(app_name, str) or not app_name.strip():
            raise ValueError("app_name must be a non-empty string")
        if not isinstance(endpoint, str) or not endpoint.strip():
            raise ValueError("endpoint must be a non-empty string")

        effective_pid = os.getpid() if pid is None else int(pid)
        announcement = SlotAnnouncement(
            slot_id=slot_id.strip(),
            app_name=app_name.strip(),
            endpoint=endpoint.strip(),
            pid=effective_pid,
            auth_required=bool(auth_required),
            access_mode=str(access_mode),
            announced_at=_utc_now(),
        )
        self._slots_dir.mkdir(parents=True, exist_ok=True)
        target_path = self._announcement_path(announcement.slot_id, effective_pid)
        tmp_path = target_path.with_suffix(".json.tmp")
        payload = json.dumps(announcement.to_dict(), ensure_ascii=False, indent=2)
        tmp_path.write_text(payload, encoding="utf-8")
        os.replace(tmp_path, target_path)
        return announcement

    def withdraw(self, slot_id: str, *, pid: int | None = None) -> bool:
        """Remove a slot announcement file if present."""
        effective_pid = os.getpid() if pid is None else int(pid)
        removed = False
        for target_path in (self._announcement_path(slot_id, effective_pid),
                            self._slots_dir / f"{_safe_slot_id(slot_id)}__{effective_pid}.json"):
            try:
                raw = json.loads(target_path.read_text(encoding='utf-8'))
                if (not isinstance(raw, Mapping) or raw.get('slot_id') != slot_id.strip()
                        or type(raw.get('pid')) is not int or raw['pid'] != effective_pid):
                    continue
                target_path.unlink()
                removed = True
            except (FileNotFoundError, ValueError):
                continue
        return removed

    def list_active(
        self,
        *,
        app_name: str | None = None,
        probe_handshake: bool = False,
    ) -> list[SlotAnnouncement]:
        """List active local slot announcements, pruning stale dead-PID files."""
        if not self._slots_dir.exists():
            return []

        active: list[SlotAnnouncement] = []
        client: Any = None
        if probe_handshake:
            from jizaihou.protocol.jrp import JrpLoopbackClient, JrpProtocolError

            client = JrpLoopbackClient(timeout=0.5)

        for path in sorted(self._slots_dir.glob("*.json")):
            try:
                raw = json.loads(path.read_text(encoding="utf-8"))
                if (not isinstance(raw, Mapping) or not isinstance(raw.get('slot_id'), str)
                        or not raw['slot_id'] or raw['slot_id'] != raw['slot_id'].strip()
                        or type(raw.get('pid')) is not int):
                    continue
                ann = SlotAnnouncement.from_dict(raw)
                if path not in (self._announcement_path(ann.slot_id, ann.pid),
                                self._slots_dir / f"{_safe_slot_id(ann.slot_id)}__{ann.pid}.json"):
                    continue
            except Exception:
                try:
                    path.unlink()
                except OSError:
                    pass
                continue

            if not is_pid_alive(ann.pid):
                try:
                    path.unlink()
                except OSError:
                    pass
                continue

            if app_name is not None and ann.app_name != app_name:
                continue

            if probe_handshake and client is not None:
                try:
                    client.handshake(ann.endpoint)
                except JrpProtocolError as exc:
                    if exc.code != -32001 or not ann.auth_required:
                        continue
                except Exception:
                    continue

            active.append(ann)

        active.sort(key=lambda item: item.announced_at, reverse=True)
        return active

    def resolve(
        self,
        target: str,
        *,
        probe_handshake: bool = False,
    ) -> SlotAnnouncement | None:
        """Resolve a target by slot_id first, then by newest active app_name."""
        cleaned = str(target or "").strip()
        if not cleaned:
            return None
        active = self.list_active(probe_handshake=probe_handshake)
        for ann in active:
            if ann.slot_id == cleaned:
                return ann
        for ann in active:
            if ann.app_name == cleaned:
                return ann
        return None

    def resolve_endpoint(
        self,
        target: str,
        *,
        probe_handshake: bool = False,
    ) -> str | None:
        """Resolve a target by slot_id first, then by newest active app_name."""
        ann = self.resolve(target, probe_handshake=probe_handshake)
        return ann.endpoint if ann is not None else None
