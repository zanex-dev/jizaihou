"""Live PID remote attach and clean detach via Python 3.15 ``sys.remote_exec``."""

from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path
import secrets
import sys
import time
from typing import Any

from jizaihou.protocol.discovery import (
    SlotAnnouncement,
    SlotDiscoveryRegistry,
    is_pid_alive,
    resolve_jizai_home,
)
from jizaihou.protocol.jrp import JrpLoopbackClient


@dataclass(frozen=True)
class AttachedTargetHandle:
    """Handle representing a live Python process attached with a JRP/1.0 slot."""

    pid: int
    slot_id: str
    app_name: str
    endpoint: str
    reused: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "pid": self.pid,
            "slot_id": self.slot_id,
            "app_name": self.app_name,
            "endpoint": self.endpoint,
            "reused": self.reused,
        }


def _validate_pid(pid: int) -> int:
    if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
        raise ValueError(f"pid must be a positive integer, got {pid!r}")
    return int(pid)


def _package_root() -> str:
    return str(Path(__file__).resolve().parents[2])


def _safe_unlink(path: Path) -> None:
    try:
        path.unlink()
    except OSError:
        pass


def _build_attach_payload(
    *,
    package_root: str,
    home_dir: str,
    slot_id: str,
    app_name: str,
    root_expr: str,
    auth_token: str | None,
    access_mode: str = "mutable",
) -> str:
    return (
        "def _jizaihou_remote_attach():\n"
        "    import inspect\n"
        "    import os\n"
        "    import sys\n"
        f"    _pkg_root = {package_root!r}\n"
        f"    _home_dir = {home_dir!r}\n"
        f"    _slot_id = {slot_id!r}\n"
        f"    _app_name = {app_name!r}\n"
        f"    _root_expr = {root_expr!r}\n"
        f"    _auth_token = {auth_token!r}\n"
        f"    _access_mode = {access_mode!r}\n"
        "    if _pkg_root and _pkg_root not in sys.path:\n"
        "        sys.path.insert(0, _pkg_root)\n"
        "    from jizaihou.launcher.bootstrap_python import RuntimeRootSniffer\n"
        "    from jizaihou.protocol.discovery import SlotDiscoveryRegistry\n"
        "    from jizaihou.protocol.jrp import JrpSlotServer\n"
        "    from jizaihou.state.live_slot import LiveStateSlot\n"
        "    existing = getattr(sys, '_jizaihou_attached_server', None)\n"
        "    if existing is not None and getattr(existing, 'is_running', False):\n"
        "        SlotDiscoveryRegistry(home=_home_dir).announce(\n"
        "            existing.slot.slot_id,\n"
        "            existing.slot.app_name,\n"
        "            existing.endpoint,\n"
        "            pid=os.getpid(),\n"
        "            auth_required=bool(getattr(existing, '_auth_token', None)),\n"
        "        )\n"
        "        return\n"
        "    sniffer = RuntimeRootSniffer(\n"
        "        main_module_name='__main__',\n"
        "        root_expr=_root_expr,\n"
        "    )\n"
        "    slot = LiveStateSlot(\n"
        "        slot_id=_slot_id,\n"
        "        root=sniffer.build_root_view(),\n"
        "        app_name=_app_name,\n"
        "        dispatch_hook=sniffer.dispatch_hook,\n"
        "    )\n"
        "    server_kwargs = {\n"
        "        'host': '127.0.0.1',\n"
        "        'port': 0,\n"
        "        'auth_token': _auth_token,\n"
        "        'home': _home_dir,\n"
        "        'auto_announce': True,\n"
        "    }\n"
        "    if 'access_mode' in inspect.signature(JrpSlotServer).parameters:\n"
        "        server_kwargs['access_mode'] = _access_mode\n"
        "    server = JrpSlotServer(slot, **server_kwargs)\n"
        "    server.start()\n"
        "    setattr(sys, '_jizaihou_attached_server', server)\n"
        "    setattr(sys, '_jizaihou_attached_home', _home_dir)\n"
        "\n"
        "try:\n"
        "    _jizaihou_remote_attach()\n"
        "except Exception:\n"
        "    pass\n"
    )


def _build_detach_payload(
    *,
    package_root: str,
    home_dir: str,
    slot_ids: list[str],
    done_marker: str,
) -> str:
    return (
        "def _jizaihou_remote_detach():\n"
        "    import os\n"
        "    import sys\n"
        "    from pathlib import Path\n"
        f"    _pkg_root = {package_root!r}\n"
        f"    _home_dir = {home_dir!r}\n"
        f"    _slot_ids = {slot_ids!r}\n"
        f"    _done_marker = {done_marker!r}\n"
        "    if _pkg_root and _pkg_root not in sys.path:\n"
        "        sys.path.insert(0, _pkg_root)\n"
        "    detached = False\n"
        "    closed_slot = None\n"
        "    server = getattr(sys, '_jizaihou_attached_server', None)\n"
        "    if server is not None:\n"
        "        closed_slot = server.slot.slot_id\n"
        "        server.stop()\n"
        "        detached = not server.is_running\n"
        "        if not detached:\n"
        "            raise RuntimeError('Injected JRP service is still running')\n"
        "        try:\n"
        "            delattr(sys, '_jizaihou_attached_server')\n"
        "        except AttributeError:\n"
        "            pass\n"
        "        try:\n"
        "            delattr(sys, '_jizaihou_attached_home')\n"
        "        except AttributeError:\n"
        "            pass\n"
        "    if detached:\n"
        "        from jizaihou.protocol.discovery import SlotDiscoveryRegistry\n"
        "        reg = SlotDiscoveryRegistry(home=_home_dir)\n"
        "        reg.withdraw(closed_slot, pid=os.getpid())\n"
        "    marker = '1' if detached else '0'\n"
        "    if detached and any(sid != closed_slot for sid in _slot_ids):\n"
        "        marker += '\\n' + closed_slot\n"
        "    Path(_done_marker).write_text(marker, encoding='utf-8')\n"
        "\n"
        "try:\n"
        "    _jizaihou_remote_detach()\n"
        "except Exception as exc:\n"
        "    import sys\n"
        "    sys.stderr.write('Jizaihou detach failed: ' + str(exc) + '\\n')\n"
    )


class PythonLivePidAttacher:
    """Attach and detach a JRP/1.0 loopback slot on a running Python process."""

    def __init__(self, home: str | Path | None = None) -> None:
        self._home = resolve_jizai_home(home)
        self._staging_dir = self._home / "attach_staging"
        self._registry = SlotDiscoveryRegistry(home=self._home)

    @property
    def home(self) -> Path:
        return self._home

    @property
    def staging_dir(self) -> Path:
        return self._staging_dir

    @property
    def registry(self) -> SlotDiscoveryRegistry:
        return self._registry

    def _find_pid_announcements(self, pid: int) -> list[SlotAnnouncement]:
        return [item for item in self._registry.list_active() if item.pid == pid]

    def _probe_handshake(
        self,
        endpoint: str,
        *,
        auth_token: str | None = None,
        timeout: float = 1.0,
    ) -> bool:
        client = JrpLoopbackClient(timeout=timeout)
        try:
            client.handshake(endpoint, auth_token=auth_token)
            return True
        except Exception:
            return False

    def attach(
        self,
        pid: int,
        *,
        app_name: str | None = None,
        root_expr: str = "",
        auth_token: str | None = None,
        wait_timeout: float = 5.0,
        allow_self: bool = False,
        access_mode: str = "mutable",
    ) -> AttachedTargetHandle:
        """Inject a JRP/1.0 slot into a live Python process without restarting it."""
        if not hasattr(sys, "remote_exec"):
            raise RuntimeError(
                "sys.remote_exec is not available in this Python runtime (requires Python 3.14+)"
            )
        target_pid = _validate_pid(pid)
        if not allow_self and target_pid == os.getpid():
            raise ValueError(
                "Refusing to attach to the current process; pass allow_self=True to override"
            )
        if not is_pid_alive(target_pid):
            raise ProcessLookupError(f"Target process PID {target_pid} is not alive")

        # Fast-path idempotency: reuse an already-announced and responsive slot for this PID.
        for existing in self._find_pid_announcements(target_pid):
            if self._probe_handshake(
                existing.endpoint,
                auth_token=auth_token,
                timeout=min(float(wait_timeout), 1.5),
            ):
                return AttachedTargetHandle(
                    pid=target_pid,
                    slot_id=existing.slot_id,
                    app_name=existing.app_name,
                    endpoint=existing.endpoint,
                    reused=True,
                )

        effective_app = (
            app_name.strip()
            if isinstance(app_name, str) and app_name.strip()
            else f"pid-{target_pid}"
        )
        slot_id = f"attach_{target_pid}"
        nonce = secrets.token_hex(6)
        self._staging_dir.mkdir(parents=True, exist_ok=True)
        payload_path = self._staging_dir / f"inject_{target_pid}_{nonce}.py"
        payload_code = _build_attach_payload(
            package_root=_package_root(),
            home_dir=str(self._home),
            slot_id=slot_id,
            app_name=effective_app,
            root_expr=root_expr.strip(),
            auth_token=auth_token,
            access_mode=access_mode,
        )
        payload_path.write_text(payload_code, encoding="utf-8")

        try:
            sys.remote_exec(target_pid, str(payload_path))
            deadline = time.monotonic() + max(float(wait_timeout), 0.1)
            while time.monotonic() < deadline:
                if not is_pid_alive(target_pid):
                    raise ProcessLookupError(
                        f"Target process PID {target_pid} exited during remote attach"
                    )
                for candidate in self._find_pid_announcements(target_pid):
                    if self._probe_handshake(
                        candidate.endpoint,
                        auth_token=auth_token,
                        timeout=min(1.0, max(0.1, deadline - time.monotonic())),
                    ):
                        return AttachedTargetHandle(
                            pid=target_pid,
                            slot_id=candidate.slot_id,
                            app_name=candidate.app_name,
                            endpoint=candidate.endpoint,
                            reused=False,
                        )
                time.sleep(0.05)
            raise TimeoutError(
                f"Timed out after {wait_timeout:.2f}s waiting for attached JRP slot on PID {target_pid}"
            )
        finally:
            _safe_unlink(payload_path)

    def detach(
        self,
        pid: int,
        *,
        wait_timeout: float = 3.0,
    ) -> dict[str, Any]:
        """Stop the injected JRP/1.0 slot server in target PID without killing the process."""
        if not hasattr(sys, "remote_exec"):
            raise RuntimeError(
                "sys.remote_exec is not available in this Python runtime (requires Python 3.14+)"
            )
        target_pid = _validate_pid(pid)
        announcements = self._find_pid_announcements(target_pid)
        slot_ids = [item.slot_id for item in announcements]
        if not is_pid_alive(target_pid):
            for sid in slot_ids:
                self._registry.withdraw(sid, pid=target_pid)
            return {"pid": target_pid, "detached": True}

        nonce = secrets.token_hex(6)
        self._staging_dir.mkdir(parents=True, exist_ok=True)
        payload_path = self._staging_dir / f"detach_{target_pid}_{nonce}.py"
        done_marker = self._staging_dir / f"detach_{target_pid}_{nonce}.done"
        payload_code = _build_detach_payload(
            package_root=_package_root(),
            home_dir=str(self._home),
            slot_ids=slot_ids,
            done_marker=str(done_marker),
        )
        payload_path.write_text(payload_code, encoding="utf-8")

        detached = False
        closed_slots = slot_ids
        reason = 'timeout: remote shutdown unconfirmed'
        try:
            sys.remote_exec(target_pid, str(payload_path))
            deadline = time.monotonic() + max(float(wait_timeout), 0.1)
            while time.monotonic() < deadline:
                if done_marker.exists():
                    marker = done_marker.read_text(encoding="utf-8").splitlines()
                    detached = bool(marker) and marker[0] == "1"
                    if len(marker) > 1:
                        closed_slots = marker[1:]
                    reason = 'no owned service stopped; shared host service preserved'
                    break
                if not is_pid_alive(target_pid):
                    detached = True
                    break
                time.sleep(0.05)
            if detached:
                for sid in closed_slots:
                    self._registry.withdraw(sid, pid=target_pid)
        finally:
            _safe_unlink(payload_path)
            _safe_unlink(done_marker)

        if not detached:
            return {"pid": target_pid, "detached": False, "reason": reason,
                    "slots": [item.to_dict() for item in announcements]}
        return {"pid": target_pid, "detached": True}
