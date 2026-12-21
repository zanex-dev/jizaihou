"""Authenticated loopback transport for one shared engine per home."""

from contextlib import closing
from dataclasses import asdict
from datetime import UTC, datetime
from email.message import Message
import hmac
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import io
import queue
import os
from pathlib import Path
import secrets
from types import SimpleNamespace
import threading
import time
from urllib.parse import urlsplit

from jizaihou.core.contracts import ActionIntent, ActionReceipt, CompiledJizaishiki, TargetHandle
from jizaihou.core.storage import resolve_jizai_home
from jizaihou.cdp_connections import ConnectionOwner
from jizaihou.security.taint_gate import CapabilityScope


_METHODS = frozenset({
    "status", "list_windows", "list_targets", "get_target", "list_live_slots",
    "signal_snapshot", "open_signal_session", "poll_signal_session", "close_signal_session",
    "verify_audit", "list_candidates", "list_signal_rules", "list_ooda_loops",
    "render_pulse_banner", "discover_cdp_targets", "watch_diff", "read_window_roi",
})


def _pid_alive(pid):
    if type(pid) is not int or pid <= 0:
        return False
    if pid == os.getpid():
        return True
    if os.name != "nt":
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return False
        return True
    import ctypes
    from ctypes import wintypes

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.OpenProcess.argtypes = (wintypes.DWORD, wintypes.BOOL, wintypes.DWORD)
    kernel.OpenProcess.restype = wintypes.HANDLE
    kernel.GetExitCodeProcess.argtypes = (wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD))
    kernel.CloseHandle.argtypes = (wintypes.HANDLE,)
    handle = kernel.OpenProcess(0x1000, False, pid)
    if not handle:
        error = ctypes.get_last_error()
        if error == 87:
            return False
        raise ctypes.WinError(error)
    try:
        code = wintypes.DWORD()
        if not kernel.GetExitCodeProcess(handle, ctypes.byref(code)):
            raise ctypes.WinError(ctypes.get_last_error())
        return code.value == 259
    finally:
        kernel.CloseHandle(handle)


def _lock_home(file):
    file.seek(0)
    if os.name == "nt":
        import msvcrt
        msvcrt.locking(file.fileno(), msvcrt.LK_NBLCK, 1)
    else:
        import fcntl
        fcntl.flock(file, fcntl.LOCK_EX | fcntl.LOCK_NB)


class JizaiEngineDaemon:
    def __init__(self, engine, *, host="127.0.0.1", port=0, token=None):
        if host != "127.0.0.1":
            raise ValueError("daemon requires host 127.0.0.1")
        if type(port) is not int or not 0 <= port <= 65535:
            raise ValueError("invalid daemon port")
        token = secrets.token_urlsafe(24) if token is None else token
        if not isinstance(token, str) or not token or any(not 32 < ord(c) < 127 for c in token):
            raise ValueError("daemon token must be non-empty ASCII without whitespace")
        self.engine, self.host, self.port, self.token = engine, host, port, token
        self.home = Path(engine.kernel.home)
        self.discovery_path = self.home / "daemon.json"
        self.instance_id = secrets.token_hex(16)
        self._lock = threading.RLock()
        self._lifecycle = threading.RLock()
        self._server = self._thread = self._lease = None
        self._discovery_owned = False
        self._web_clients = {}
        self._mcp_clients = {}

    @property
    def url(self):
        return f"http://{self.host}:{self.port}"

    def start(self):
        with self._lifecycle:
            if self._thread is not None and self._thread.is_alive():
                return self
            self._lease = (self.home / "daemon.lock").open("a+b")
            try:
                if self._lease.tell() == 0:
                    self._lease.write(b"\0")
                    self._lease.flush()
                try:
                    _lock_home(self._lease)
                except OSError as exc:
                    raise RuntimeError("daemon already owns this home") from exc
                if self.discovery_path.exists():
                    existing = json.loads(self.discovery_path.read_text(encoding="utf-8"))
                    if not isinstance(existing, dict) or type(existing.get("pid")) is not int or existing["pid"] <= 0:
                        raise ValueError("invalid daemon discovery record")
                    if _pid_alive(existing.get("pid")):
                        raise RuntimeError("live daemon already recorded for this home")
                self._server = ThreadingHTTPServer((self.host, self.port), _Handler)
                self._server.daemon = self
                self.port = self._server.server_address[1]
                self.metadata = dict(pid=os.getpid(), host=self.host, port=self.port,
                                     url=self.url, started_at=datetime.now(UTC).isoformat(),
                                     instance_id=self.instance_id, home=str(self.home),
                                     cdp_reuse=self.engine.cdp_connections is not None)
                temporary = self.home / ("daemon." + self.instance_id + ".tmp")
                try:
                    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                    with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
                        json.dump({**self.metadata, "token": self.token}, stream)
                        stream.flush()
                        os.fsync(stream.fileno())
                    os.replace(temporary, self.discovery_path)
                    self._discovery_owned = True
                finally:
                    if temporary.exists():
                        temporary.unlink()
                self._thread = threading.Thread(target=self._server.serve_forever,
                                                kwargs={"poll_interval": 0.05},
                                                name="jizai-engine-daemon", daemon=True)
                self.engine.engine_mode = "daemon_host"
                self._thread.start()
            except BaseException:
                self.stop()
                raise
        return self

    def wait(self):
        self._thread.join()

    def stop(self):
        with self._lifecycle:
            try:
                if self._server is not None:
                    if self._thread is not None and self._thread.is_alive():
                        self._server.shutdown()
                        self._thread.join()
                    self._server.server_close()
                    self._server = None
                for ui, events in tuple(self._web_clients.values()):
                    with ui._condition: ui._subscribers.discard((events, ""))
                    ui.stop()
                self._web_clients.clear()
                for owner, _ in tuple(self._mcp_clients.values()):
                    self.engine.cdp_connections.release(owner)
                self._mcp_clients.clear()
                if self._discovery_owned and self.discovery_path.exists():
                    current = json.loads(self.discovery_path.read_text(encoding="utf-8"))
                    if current.get("pid") == os.getpid() and current.get("instance_id") == self.instance_id:
                        self.discovery_path.unlink()
            finally:
                self._discovery_owned = False
                if self._lease is not None:
                    self._lease.close()
                    self._lease = None

    def dispatch(self, body):
        method, args, kwargs = body.get("method"), body.get("args", []), body.get("kwargs", {})
        if not isinstance(args, list) or not isinstance(kwargs, dict):
            raise ValueError("args must be an array and kwargs must be an object")
        with self._lock:
            if method == "web_open":
                from jizaihou.bridges.web_ui import JizaiWebWorkbench
                client_id = kwargs["client_id"]
                if not isinstance(client_id, str) or len(client_id) != 32 or client_id in self._web_clients:
                    raise ValueError("invalid web client")
                if len(self._web_clients) >= 8:
                    raise ValueError("web client limit")
                ui = JizaiWebWorkbench(self.engine)
                events = queue.Queue(maxsize=256)
                with ui._condition: ui._subscribers.add((events, ""))
                self._web_clients[client_id] = (ui, events)
                return dict(plugins=ui.manifest()["plugins"], routes=[
                    dict(method=m, path=p, owner=r[0], read_only=r[2] if len(r) > 2 else True)
                    for (m, p), r in ui._routes.items() if r[0] is not None])
            if method in {"web_request", "web_events", "web_close"}:
                from jizaihou.bridges.web_ui import HttpJsonError
                ui, events = self._web_clients[kwargs["client_id"]]
                if method == "web_close":
                    with ui._condition: ui._subscribers.discard((events, ""))
                    ui.stop()
                    del self._web_clients[kwargs["client_id"]]
                    return dict(ok=True)
                if method == "web_events":
                    frames = []
                    while not events.empty():
                        frame = events.get_nowait()
                        if frame is not None:
                            topic, payload = frame.decode("utf-8").split("\n", 1)
                            frames.append(dict(topic=topic.removeprefix("event: "), payload=json.loads(payload.removeprefix("data: ").strip())))
                    return frames
                command, path, role = kwargs["command"], kwargs["path"], kwargs["role"]
                route = ui._routes.get((command, urlsplit(path).path))
                if route is None or route[0] is None:
                    return dict(status=404, body={"error": "api_route_not_found"})
                if role not in {"admin", "read_only"}:
                    raise ValueError("invalid web role")
                if role == "read_only" and command not in {"GET", "HEAD"} and not route[2]:
                    return dict(status=403, body={"error": "readonly_token"})
                raw = kwargs.get("body", "").encode("utf-8")
                headers = Message()
                headers["Content-Length"] = str(len(raw))
                headers["Content-Type"] = "application/json"
                headers["X-Jizai-Arm"] = kwargs.get("arm", "")
                response = {}
                request = SimpleNamespace(command=command, path=path, token_role=role,
                    capability_scope=CapabilityScope(read_only=role == "read_only"), headers=headers,
                    rfile=io.BytesIO(raw), _send=lambda status, body, *rest, **options: response.update(status=status, body=json.loads(body)))
                try:
                    result = route[1](request)
                except HttpJsonError as exc:
                    return dict(status=exc.status, body={"error": exc.error})
                return response or dict(status=200, body=result)
            if method == "metadata":
                return self.metadata
            if method == "execute":
                intent = ActionIntent.from_dict(kwargs["intent"])
                scope = kwargs.get("scope")
                return self.engine.execute(intent, scope=CapabilityScope(**scope) if scope is not None else None).to_dict()
            if method == "mcp_open" and self.engine.cdp_connections:
                now = time.monotonic()
                # A quiet client may still be attached. Reclaim dormant handles
                # only under pressure, never a pending or active connection.
                if len(self._mcp_clients) >= 64:
                    for key, (owner, seen) in sorted(self._mcp_clients.items(), key=lambda entry: entry[1][1]):
                        if now - seen > 300 and self.engine.cdp_connections.status(owner)["state"] == "closed":
                            del self._mcp_clients[key]
                            break
                if len(self._mcp_clients) >= 64:
                    raise RuntimeError("Too many attached clients")
                handle = secrets.token_hex(32)
                self._mcp_clients[handle] = (ConnectionOwner(), now)
                return handle
            if method == "mcp_close" and self.engine.cdp_connections:
                removed = self._mcp_clients.pop(kwargs.get("handle"), None)
                if removed:
                    self.engine.cdp_connections.release(removed[0])
                return bool(removed)
            if method == "mcp":
                from jizaihou.bridges.mcp_stdio import JizaiMcpServer
                if type(kwargs.get("read_only", False)) is not bool:
                    raise TypeError("read_only must be bool")
                owner = None
                read_only = kwargs.get("read_only", False)
                if self.engine.cdp_connections and not read_only:
                    key = kwargs.get("handle")
                    if not isinstance(key, str) or key not in self._mcp_clients:
                        raise PermissionError("Invalid attached MCP identity")
                    owner = self._mcp_clients[key][0]
                    self._mcp_clients[key] = (owner, time.monotonic())
                return JizaiMcpServer(self.engine, read_only=read_only,
                                       cdp_owner=owner).handle_request(kwargs["message"])
            if method == "state_slots":
                with self.engine._provider_lock:
                    return {key: {"slot_id": key, "app_name": slot.app_name, "rev": slot.rev,
                                  "inspect_only": getattr(slot, "inspect_only", False)}
                            for key, slot in self.engine.state_slots.items()}
            if method == "compiler.list_skills":
                return [skill.to_dict() for skill in self.engine.compiler.list_skills(**kwargs)]
            if method not in _METHODS:
                raise ValueError("unsupported daemon method")
            result = getattr(self.engine, method)(*args, **kwargs)
            return result.to_dict() if isinstance(result, TargetHandle) else result

    def __enter__(self):
        return self.start()

    def __exit__(self, *exc):
        self.stop()


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        return

    def setup(self):
        super().setup()
        self.connection.settimeout(5)

    def _send(self, status, payload):
        body = json.dumps(payload, ensure_ascii=True, allow_nan=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def _dispatch(self):
        daemon = self.server.daemon
        raw_length = self.headers.get("Content-Length", "0")
        length = int(raw_length) if raw_length.isdigit() and len(raw_length) <= 10 else 0
        raw = self.rfile.read(length) if 0 < length <= 8 * 1024 * 1024 else b""
        auth = self.headers.get("Authorization", "")
        if not hmac.compare_digest(auth.encode("utf-8"), ("Bearer " + daemon.token).encode("ascii")):
            self._send(401, {"error": "unauthorized"})
            return
        if self.path != "/rpc":
            self._send(404, {"error": "unknown daemon path"})
            return
        if self.command != "POST":
            self._send(405, {"error": "POST required"})
            return
        try:
            if not 0 < length <= 8 * 1024 * 1024:
                raise ValueError("invalid RPC body length")
            body = json.loads(raw)
            if not isinstance(body, dict):
                raise ValueError("RPC body must be an object")
            self._send(200, {"result": daemon.dispatch(body)})
        except (ValueError, TypeError, KeyError, NotImplementedError) as exc:
            self._send(400, {"error": str(exc), "error_type": type(exc).__name__})
        except Exception as exc:
            self._send(500, {"error": str(exc), "error_type": type(exc).__name__})

    do_POST = do_GET = do_HEAD = do_PUT = do_DELETE = _dispatch


class DaemonEngineClient:
    """Explicit engine reads and action dispatch; MCP tools execute on the owner."""

    engine_mode = "attached_daemon"

    def __init__(self, source=None, *, home=None, token=None, timeout=5):
        default = resolve_jizai_home(home) / "daemon.json"
        if source is not None and str(source).startswith("http://"):
            url = str(source)
            if token is None:
                record = json.loads(default.read_text(encoding="utf-8"))
                if record.get("url") != url:
                    raise ValueError("daemon URL does not match discovery record")
                token = record.get("token")
        else:
            record = json.loads(Path(source or default).read_text(encoding="utf-8"))
            url, token = record["url"], token if token is not None else record.get("token")
        parts = urlsplit(url)
        if (parts.scheme != "http" or parts.hostname != "127.0.0.1" or not parts.port
                or parts.username is not None or parts.password is not None
                or parts.path not in ("", "/") or parts.query or parts.fragment):
            raise ValueError("daemon URL must be an HTTP 127.0.0.1 origin")
        if not isinstance(token, str) or not token or any(not 32 < ord(c) < 127 for c in token):
            raise ValueError("valid daemon Bearer token required")
        self.url, self.token, self.timeout = url.rstrip("/"), token, timeout
        self._host, self._port = parts.hostname, parts.port
        metadata = self._call("metadata")
        self.home = Path(metadata["home"])
        self.instance_id = metadata["instance_id"]
        self.cdp_reuse = metadata.get("cdp_reuse") is True
        self._mcp_id = None
        self._mcp_lock = threading.Lock()
        self.compiler = SimpleNamespace(list_skills=self._list_skills)
        self._web_id = secrets.token_hex(16)
        self._web_open = False

    def _call(self, method, *args, **kwargs):
        payload = json.dumps({"method": method, "args": args, "kwargs": kwargs}, allow_nan=False)
        with closing(http.client.HTTPConnection(self._host, self._port, timeout=self.timeout)) as conn:
            conn.request("POST", "/rpc", payload, {"Authorization": "Bearer " + self.token,
                                                   "Content-Type": "application/json"})
            response = conn.getresponse()
            result = json.loads(response.read())
            if response.status != 200:
                error = {"ValueError": ValueError, "TypeError": TypeError, "KeyError": KeyError,
                         "PermissionError": PermissionError, "NotImplementedError": NotImplementedError}.get(
                             result.get("error_type"), PermissionError if response.status == 401 else RuntimeError)
                raise error(result.get("error", "daemon RPC failed"))
            return result["result"]

    def execute(self, intent, scope=None):
        return ActionReceipt.from_dict(self._call("execute", intent=intent.to_dict(),
                                                  scope=asdict(scope) if scope is not None else None))

    def mcp_request(self, message, *, read_only=False):
        if self.cdp_reuse and not read_only:
            with self._mcp_lock:
                if self._mcp_id is None:
                    self._mcp_id = self._call("mcp_open")
                return self._call("mcp", message=message, read_only=read_only, handle=self._mcp_id)
        return self._call("mcp", message=message, read_only=read_only)

    @property
    def state_slots(self):
        return self._call("state_slots")

    def _list_skills(self, **kwargs):
        return [CompiledJizaishiki.from_dict(row) for row in self._call("compiler.list_skills", **kwargs)]

    def status(self):
        return self._call("status")

    def list_windows(self):
        return self._call("list_windows")

    def list_targets(self):
        return self._call("list_targets")

    def get_target(self, target_id):
        result = self._call("get_target", target_id)
        return TargetHandle(**result) if result is not None else None

    def list_live_slots(self, **kwargs):
        return self._call("list_live_slots", **kwargs)

    def signal_snapshot(self, **kwargs):
        return self._call("signal_snapshot", **kwargs)

    def open_signal_session(self, **kwargs):
        return self._call("open_signal_session", **kwargs)

    def poll_signal_session(self, session_id, **kwargs):
        return self._call("poll_signal_session", session_id, **kwargs)

    def close_signal_session(self, session_id):
        return self._call("close_signal_session", session_id)

    def verify_audit(self):
        return self._call("verify_audit")

    def list_candidates(self, **kwargs):
        return self._call("list_candidates", **kwargs)

    def list_signal_rules(self, **kwargs):
        return self._call("list_signal_rules", **kwargs)

    def list_ooda_loops(self):
        return self._call("list_ooda_loops")

    def render_pulse_banner(self):
        return self._call("render_pulse_banner")

    def discover_cdp_targets(self, ports=None, **kwargs):
        return self._call("discover_cdp_targets", ports, **kwargs)

    def watch_diff(self, target, paths, **kwargs):
        return self._call("watch_diff", target, paths, **kwargs)

    def read_window_roi(self, hwnd, roi=None, **kwargs):
        return self._call("read_window_roi", hwnd, roi, **kwargs)

    def open_web_client(self):
        result = self._call("web_open", client_id=self._web_id)
        self._web_open = True
        return result

    def web_request(self, request):
        from jizaihou.bridges.web_ui import read_json_body, send_json
        body = ""
        if request.command not in {"GET", "HEAD"}:
            payload = read_json_body(request)
            if (urlsplit(request.path).path in {"/api/approval/candidates/promote", "/api/approval/candidates/reject"}
                    and isinstance(payload.get("reason"), str)):
                from jizaihou.signal.sanitizer import SignalSanitizer
                ui = request.server.workbench
                sanitizer = SignalSanitizer(extra_secrets=tuple(t for t in (ui.token, ui.read_only_token, self.token) if t))
                payload["reason"] = sanitizer.sanitize_text(payload["reason"])
            body = json.dumps(payload)
        result = self._call("web_request", client_id=self._web_id, command=request.command,
                            path=request.path, body=body, role=request.token_role,
                            arm=request.headers.get("X-Jizai-Arm", ""))
        send_json(request, result["status"], result["body"])

    def poll_web_events(self):
        return self._call("web_events", client_id=self._web_id)

    def close_web_client(self):
        if self._web_open:
            self._call("web_close", client_id=self._web_id)
            self._web_open = False

    def close(self):
        """Release only this client's resources; the owner stays running."""
        try:
            self.close_web_client()
        finally:
            with self._mcp_lock:
                if self._mcp_id:
                    handle, self._mcp_id = self._mcp_id, None
                    self._call("mcp_close", handle=handle)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def __getattr__(self, name):
        raise NotImplementedError(f"DaemonEngineClient does not implement {name}")
