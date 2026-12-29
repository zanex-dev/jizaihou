"""Persistent CDP session, loopback port scanner, and virtual state slot.

Provides a zero-dependency Chrome DevTools Protocol (CDP) bridge for Electron,
Chromium, and Node.js Inspector targets:
- ``PersistentCdpSession``: thread-safe reusable RFC 6455 WebSocket session
  that filters asynchronous CDP event frames into a bounded ring buffer.
- ``CdpPortScanner``: fast loopback HTTP ``/json/list`` target discovery.
- ``CdpVirtualStateSlot``: ``LiveStateSlot``-compatible virtual slot exposing
  ``inspect``, ``mutate``, ``undo``, ``redo``, ``commit``, and ``close`` over
  a remote JS object graph with strict prototype-pollution guards.
"""

from __future__ import annotations

import json
import math
import os
from pathlib import Path
import re
import select
import socket
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, Self, Sequence

from jizaihou.channels.tier1_cdp import (
    CdpProtocolError,
    _validate_loopback_host,
    _validate_port,
    _ws_handshake,
    _ws_recv_message,
    _ws_send_frame,
)
from jizaihou.state.live_slot import (
    ObjectAddressError,
    ObjectGraphResolver,
    RevisionConflictError,
)
from jizaihou.state.scanner import _matches_type

_UNSET = object()
_FORBIDDEN_JS_SEGMENTS = frozenset({"__proto__", "prototype", "constructor"})
_MAX_EVENT_BUFFER = 50
_SAFE_IDENT_RE = re.compile(r"^[A-Za-z$][A-Za-z0-9_$]*$")
_VALID_SCAN_MODES = frozenset({"exact", "changed", "unchanged", "increased", "decreased"})
_HEAP_OBJECT_GROUP = "jizai-scan"


def _validate_positive_timeout(timeout: float) -> float:
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not math.isfinite(timeout) or timeout <= 0:
        raise ValueError(f"timeout must be a positive number, got {timeout!r}")
    return float(timeout)


def _format_host_header(host: str, port: int) -> str:
    return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"


class CdpEvaluation:
    """Shared Runtime.evaluate handling for a root socket or a flattened page."""

    def evaluate_json(self, expression: str, *, await_promise: bool = False) -> Any:
        """Evaluate a JavaScript expression and return its JSON-serializable value."""
        if not isinstance(expression, str) or not expression.strip():
            raise ValueError("expression must be a non-empty string")
        result = self.call(
            "Runtime.evaluate",
            {
                "expression": expression,
                "returnByValue": True,
                "awaitPromise": bool(await_promise),
            },
        )
        exception_details = result.get("exceptionDetails")
        if exception_details:
            text = exception_details.get("text") or "Uncaught JS exception"
            exc_obj = exception_details.get("exception")
            if isinstance(exc_obj, dict) and exc_obj.get("description"):
                text = f"{text}: {exc_obj['description']}"
            raise CdpProtocolError(f"Runtime.evaluate failed: {text}")

        remote_obj = result.get("result")
        if not isinstance(remote_obj, dict):
            return None
        if "value" in remote_obj:
            return remote_obj["value"]
        if remote_obj.get("type") == "undefined":
            return None
        return remote_obj.get("description")


class PersistentCdpSession(CdpEvaluation):
    """Thread-safe reusable RFC 6455 WebSocket session for CDP JSON-RPC."""

    def __init__(self, ws_url: str, *, timeout: float = 5.0, managed: bool = False) -> None:
        if not isinstance(ws_url, str) or not ws_url.strip():
            raise ValueError("ws_url must be a non-empty string")
        parsed = urllib.parse.urlparse(ws_url.strip())
        if parsed.scheme.lower() != "ws":
            raise ValueError(f"Only ws:// loopback CDP URLs are supported, got {ws_url!r}")
        self._host = _validate_loopback_host(parsed.hostname)
        self._port = _validate_port(parsed.port if parsed.port is not None else 80)
        path = parsed.path or "/"
        if parsed.query:
            path = f"{path}?{parsed.query}"
        self._path = path
        self._ws_url = ws_url.strip()
        self._timeout = _validate_positive_timeout(timeout)
        self._managed = managed
        self._ended = threading.Event()
        self._connecting = None
        self.last_response = None

        self._lock = threading.RLock()
        self._sock: socket.socket | None = None
        self._buf = bytearray()
        self._next_id = 0
        self._events: deque[dict[str, Any]] = deque(maxlen=_MAX_EVENT_BUFFER)

    @property
    def ws_url(self) -> str:
        return self._ws_url

    @property
    def connected(self) -> bool:
        with self._lock:
            return self._sock is not None

    def poll_open(self) -> bool:
        """Detect an idle peer closing, without a probe or a second socket reader."""
        if not self._lock.acquire(blocking=False):
            return True  # A call or probe owns the receive buffer.
        try:
            sock = self._sock
            if sock is None or self._ended.is_set():
                return False
            # Only prefetch bytes that are already available. Leave events in order.
            if len(self._buf) < 65536 and select.select([sock], [], [], 0)[0]:
                chunk = sock.recv(4096)
                if not chunk:
                    self._drop_socket_locked()
                    return False
                self._buf.extend(chunk)
            if self._buf and self._buf[0] == 0x88:
                self._drop_socket_locked()
                return False
            return True
        except OSError:
            self._drop_socket_locked()
            return False
        finally:
            self._lock.release()

    def __enter__(self) -> Self:
        return self.connect()

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def connect(self, *, handshake_timeout=None, approval=None) -> Self:
        """Establish (or reuse) the underlying WebSocket connection."""
        with self._lock:
            if self._managed and self._ended.is_set():
                raise CdpProtocolError("Managed connection expired")
            if self._sock is not None:
                return self
            sock = socket.create_connection((self._host, self._port), timeout=self._timeout)
            self._connecting = sock
            try:
                if self._managed and self._ended.is_set():
                    raise CdpProtocolError("Cancelled")
                sock.settimeout(self._timeout if handshake_timeout is None else _validate_positive_timeout(handshake_timeout))
                if self._managed and approval is not None and self._path.startswith("/devtools/browser/"):
                    leftover = _ws_handshake(sock, self._host, self._port, self._path, approval=approval)
                else:
                    leftover = _ws_handshake(sock, self._host, self._port, self._path)
                sock.settimeout(self._timeout)
            except Exception:
                self._ended.set()
                try:
                    sock.close()
                except OSError:
                    pass
                raise
            finally:
                self._connecting = None
            self._sock = sock
            self._buf = leftover
            return self

    def call(self, method: str, params: dict[str, Any] | None = None, *, session_id=None) -> dict[str, Any]:
        """Send a CDP JSON-RPC request and wait for its matching response.

        Asynchronous event frames (without a matching ``id``) are buffered in
        the internal ring buffer (capacity 50) and can be retrieved via
        :meth:`drain_events`.
        """
        if not isinstance(method, str) or not method.strip():
            raise ValueError("CDP method must be a non-empty string")
        with self._lock:
            if self._managed and (self._sock is None or self._ended.is_set()):
                raise CdpProtocolError("Managed connection is not open")
            if self._sock is None:
                self.connect()
            assert self._sock is not None

            self._next_id += 1
            req_id = self._next_id
            payload: dict[str, Any] = {"id": req_id, "method": method}
            if session_id is not None:
                payload["sessionId"] = session_id
            if params is not None:
                payload["params"] = params

            raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            deadline = time.monotonic() + self._timeout
            try:
                self._sock.settimeout(self._timeout)
                _ws_send_frame(self._sock, 0x1, raw)
                while True:
                    opcode, data = _ws_recv_message(self._sock, self._buf, deadline=deadline)
                    if opcode == 0x8:
                        self._drop_socket_locked()
                        raise CdpProtocolError("CDP WebSocket closed by remote peer")
                    if opcode != 0x1:
                        continue
                    try:
                        message = json.loads(data.decode("utf-8"))
                    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                        raise CdpProtocolError(f"Invalid JSON frame from CDP peer: {exc}") from exc
                    if not isinstance(message, dict):
                        continue
                    if message.get("id") == req_id and message.get("sessionId") == session_id:
                        self.last_response = time.monotonic()
                        break
                    if "id" not in message:
                        self._events.append(message)
            except CdpProtocolError:
                self._drop_socket_locked()
                raise
            except OSError as exc:
                self._drop_socket_locked()
                raise CdpProtocolError(f"CDP transport error during {method!r}: {exc}") from exc
            if message.get("error") is not None:
                raise CdpProtocolError(f"CDP method {method!r} failed: {message['error']}")
            result = message.get("result")
            return result if isinstance(result, dict) else {"value": result}

    def probe(self, timeout_s: float) -> str:
        """Check only this socket. Never wait behind a business request."""
        deadline = time.monotonic() + _validate_positive_timeout(timeout_s)
        if not self._lock.acquire(blocking=False):
            return "busy"
        try:
            sock = self._sock
            if sock is None or (self._managed and self._ended.is_set()):
                return "closed"
            nonce = os.urandom(12)
            matched = False

            def on_pong(data):
                nonlocal matched
                matched |= data == nonce

            sock.settimeout(timeout_s)
            _ws_send_frame(sock, 9, nonce)
            while not matched:
                try:
                    opcode, data = _ws_recv_message(sock, self._buf, deadline=deadline, pong=on_pong)
                except TimeoutError:
                    return "timeout"
                if opcode == 8:
                    self._drop_socket_locked()
                    return "closed"
                if opcode == 1:
                    event = json.loads(data)
                    if isinstance(event, dict) and "id" not in event:
                        self._events.append(event)
            self.last_response = time.monotonic()
            return "ok"
        except (CdpProtocolError, OSError, ValueError):
            self._drop_socket_locked()
            return "closed"
        finally:
            self._lock.release()

    def drain_events(self) -> list[dict[str, Any]]:
        """Return and clear buffered asynchronous CDP event messages."""
        with self._lock:
            events = list(self._events)
            self._events.clear()
            return events

    def close(self) -> None:
        """Close the underlying WebSocket connection."""
        if self._managed:
            self._ended.set()
            pending = self._connecting or self._sock
            if pending is not None and not self._lock.acquire(blocking=False):
                try:
                    pending.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass  # Peer has already closed.
            elif pending is not None:
                self._lock.release()
        with self._lock:
            if self._sock is not None:
                try:
                    _ws_send_frame(self._sock, 0x8, b"")
                except OSError:
                    pass
                self._drop_socket_locked()

    def _drop_socket_locked(self) -> None:
        self._ended.set()
        if self._managed:
            self._events.clear()
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None
        self._buf.clear()


def _read_browser_endpoint(path, port, host, *, explicit=False):
    if str(path).startswith(("\\\\", "//")) or "://" in str(path):
        raise ValueError("DevToolsActivePort must be a local file")
    with Path(path).open("rb") as stream:
        data = stream.read(4097)
    lines = data.decode("utf-8").splitlines()
    if len(data) > 4096 or len(lines) != 2 or not lines[0].isascii() or not lines[0].isdigit():
        raise ValueError("Invalid DevToolsActivePort contents (maximum 4096 bytes)")
    if _validate_port(int(lines[0])) != port:
        if explicit:
            raise ValueError("DevToolsActivePort port does not match requested port")
        return None
    if not re.fullmatch(r"/devtools/browser/[A-Za-z0-9_-]+", lines[1]):
        raise ValueError("Invalid browser WebSocket path in DevToolsActivePort")
    return f"ws://{_format_host_header(host, port)}{lines[1]}"


def resolve_browser_endpoint(port, *, devtools_active_port=None, host="127.0.0.1", with_marker=False):
    """Resolve one local browser marker without dialing or enumerating profiles."""
    port = _validate_port(port)
    host = _validate_loopback_host(host)
    if devtools_active_port is not None:
        endpoint = _read_browser_endpoint(devtools_active_port, port, host, explicit=True)
        return (endpoint, Path(devtools_active_port)) if with_marker else endpoint

    base = os.environ.get("LOCALAPPDATA")
    defaults = [Path(base) / vendor / "User Data"
                for vendor in ("Google/Chrome", "Microsoft/Edge", "Chromium") if base]
    extra = os.environ.get("JIZAIHOU_CDP_USER_DATA_DIRS", "")
    configured = [Path(item.strip()) for item in extra.split(os.pathsep) if item.strip()]
    invalid = False
    for root in dict.fromkeys(defaults + configured):
        if not root.is_absolute() or ".." in root.parts or str(root).startswith(("\\\\", "//")):
            invalid = True
            continue
        path = root / "DevToolsActivePort"
        try:
            if root not in defaults and any(p.is_symlink() or p.is_junction() for p in (*reversed(path.parents), path)):
                invalid = True
                continue
            endpoint = _read_browser_endpoint(path, port, host)
        except FileNotFoundError:
            continue
        except (OSError, ValueError):
            # Another browser can be starting up or have a stale marker.
            invalid = True
            continue
        if endpoint:
            return (endpoint, path) if with_marker else endpoint
    if invalid:
        raise ValueError("Invalid local browser directory or DevToolsActivePort file")
    return None


class CdpPortScanner:
    """Loopback CDP debug port scanner querying ``/json/list``."""

    def __init__(
        self,
        ports: Sequence[int] = (9222, 9229, 9230, 9333),
        *,
        host: str = "127.0.0.1",
        timeout: float = 0.25,
    ) -> None:
        self._host = _validate_loopback_host(host)
        self._ports = tuple(_validate_port(p) for p in ports)
        self._timeout = _validate_positive_timeout(timeout)

    def scan(
        self,
        ports: Sequence[int] | None = None,
        *,
        timeout: float | None = None,
        devtools_active_port: str | Path | None = None,
        allow_browser_ws: bool = True,
    ) -> list[dict[str, Any]]:
        """Probe configured (or overridden) loopback ports and return discovered CDP targets."""
        target_ports = (
            self._ports if ports is None else tuple(_validate_port(p) for p in ports)
        )
        target_timeout = (
            self._timeout if timeout is None else _validate_positive_timeout(timeout)
        )
        if devtools_active_port is not None:
            if not isinstance(devtools_active_port, (str, Path)) or str(devtools_active_port).startswith("\\\\") or "://" in str(devtools_active_port) or "\x00" in str(devtools_active_port):
                raise ValueError("devtools_active_port must be a local file path")
        discovered: list[dict[str, Any]] = []
        for port in target_ports:
            items = []
            url = f"http://{_format_host_header(self._host, port)}/json/list"
            req = urllib.request.Request(url, method="GET")
            try:
                with urllib.request.urlopen(req, timeout=target_timeout) as resp:
                    if getattr(resp, "status", 200) == 200:
                        items = json.loads(resp.read().decode("utf-8"))
            except urllib.error.HTTPError as exc:
                exc.close()
                items = []
            except (urllib.error.URLError, TimeoutError, OSError):
                items = []
            except (UnicodeDecodeError, json.JSONDecodeError):
                items = []
            if not isinstance(items, list):
                items = []
            if not items:
                try:
                    endpoint = resolve_browser_endpoint(port, host=self._host, devtools_active_port=devtools_active_port)
                except (OSError, ValueError):
                    discovered.append({"port": port, "reason_code": "cdp_active_port_invalid",
                                       "host_hint": "Invalid local DevToolsActivePort file"})
                    continue
                if endpoint is None:
                    continue
                if not allow_browser_ws:
                    discovered.append({"port": port, "reason_code": "cdp_connect_required",
                                       "host_hint": "Connect explicitly and approve in the browser."})
                    continue
                try:
                    with PersistentCdpSession(endpoint, timeout=target_timeout) as session:
                        infos = session.call("Target.getTargets").get("targetInfos", [])
                    if not isinstance(infos, list):
                        raise CdpProtocolError("Invalid Target.getTargets response")
                    for info in infos:
                        if not isinstance(info, dict) or not isinstance(info.get("targetId"), str) or not re.fullmatch(r"[A-Za-z0-9_-]+", info["targetId"]):
                            continue
                        items.append({"id": info["targetId"], "type": info.get("type", ""),
                                      "title": info.get("title", ""), "url": info.get("url", ""),
                                      "webSocketDebuggerUrl": f"ws://{_format_host_header(self._host, port)}/devtools/page/{info['targetId']}",
                                      "discovery": "browser_ws"})
                except (OSError, CdpProtocolError) as exc:
                    discovered.append({"port": port, "reason_code": "cdp_browser_ws_refused",
                                       "host_hint": f"Browser debugging connection refused; approve debugging in the browser if prompted, then retry: {exc}"})

            for item in items:
                if not isinstance(item, dict):
                    continue
                entry = dict(item)
                entry.setdefault("host", self._host)
                entry.setdefault("port", port)
                discovered.append(entry)
        return discovered


@dataclass(frozen=True)
class _VirtualUndoRecord:
    path: str
    before: Any
    after: Any


class CdpVirtualStateSlot:
    """Virtual trainer state slot backed by a remote JS runtime over CDP."""

    def __init__(
        self,
        slot_id: str,
        session: PersistentCdpSession,
        *,
        app_name: str = "cdp_app",
        root_expr: str = "globalThis.__JIZAI_ROOT__ ?? globalThis",
        max_history: int = 50,
    ) -> None:
        if not isinstance(slot_id, str) or not slot_id.strip():
            raise ValueError("slot_id must be a non-empty string")
        if not isinstance(max_history, int) or isinstance(max_history, bool) or max_history < 1:
            raise ValueError("max_history must be an integer >= 1")
        if not isinstance(root_expr, str) or not root_expr.strip():
            raise ValueError("root_expr must be a non-empty string")

        self._slot_id = slot_id.strip()
        self._session = session
        self._app_name = app_name
        self._root_expr = root_expr.strip()
        self._max_history = max_history
        self._rev = 1
        self._resolver = ObjectGraphResolver()
        self._undo_stack: deque[_VirtualUndoRecord] = deque(maxlen=max_history)
        self._redo_stack: list[_VirtualUndoRecord] = []
        self._scan_candidates: list[dict[str, Any]] | None = None
        self._lock = threading.RLock()

    @property
    def slot_id(self) -> str:
        return self._slot_id

    @property
    def app_name(self) -> str:
        return self._app_name

    @property
    def rev(self) -> int:
        return self._rev

    @property
    def table(self) -> dict[str, Any]:
        return {}

    def _normalize_path(self, path: str) -> tuple[str, bool]:
        """Normalize ``@alias...`` / ``heap.alias...`` into ``(normalized_path, use_heap)``."""
        if not isinstance(path, str):
            raise ObjectAddressError(f"Path must be a string, got {type(path).__name__}")
        stripped = path.strip()
        if stripped.startswith("@"):
            rest = stripped[1:]
            if not rest:
                raise ObjectAddressError("Heap shortcut '@' requires an alias name")
            return rest, True
        if stripped == "heap":
            return ".", True
        if stripped.startswith("heap."):
            return stripped[5:], True
        if stripped.startswith("heap["):
            return "." + stripped[4:], True
        return stripped, False

    def _resolve_root_and_segments(self, path: str) -> tuple[str, list[dict[str, Any]]]:
        normalized, use_heap = self._normalize_path(path)
        segments = self._parse_js_segments(normalized)
        root_expr = "(globalThis.__JIZAI_HEAP__ ?? {})" if use_heap else self._root_expr
        return root_expr, segments

    def _parse_js_segments(self, path: str) -> list[dict[str, Any]]:
        """Parse and validate a state path for safe JS traversal."""
        segments = self._resolver.parse(path)
        encoded: list[dict[str, Any]] = []
        for seg in segments:
            if hasattr(seg, "name"):
                key = seg.name
                self._guard_js_key(key, path)
                encoded.append({"kind": "attr", "key": key})
            elif hasattr(seg, "index"):
                encoded.append({"kind": "index", "key": seg.index})
            elif hasattr(seg, "key"):
                key = seg.key
                if isinstance(key, str):
                    self._guard_js_key(key, path)
                encoded.append({"kind": "key", "key": key})
            else:
                raise ObjectAddressError(f"Unsupported path segment {seg!r} in '{path}'")
        return encoded

    @staticmethod
    def _guard_js_key(key: str, path: str) -> None:
        if key.startswith("_") or key in _FORBIDDEN_JS_SEGMENTS:
            raise ObjectAddressError(
                f"Access to private/prototype segment {key!r} is forbidden in '{path}'"
            )

    @classmethod
    def _validate_dotted_identifier(cls, expr: str, *, label: str) -> list[str]:
        if not isinstance(expr, str) or not expr.strip():
            raise ValueError(f"{label} must be a non-empty string")
        parts = expr.strip().split(".")
        for part in parts:
            if not _SAFE_IDENT_RE.match(part):
                raise ObjectAddressError(
                    f"Unsafe JS identifier segment {part!r} in {label} '{expr}'"
                )
            cls._guard_js_key(part, expr)
        return parts

    def _build_read_expr(
        self, segments: list[dict[str, Any]], *, root_expr: str | None = None
    ) -> str:
        active_root = self._root_expr if root_expr is None else root_expr
        seg_json = json.dumps(segments, ensure_ascii=False)
        return (
            "(() => {"
            f"const root = ({active_root});"
            f"const segs = {seg_json};"
            "let cur = root;"
            "for (const s of segs) {"
            "  if (cur === null || cur === undefined) {"
            "    return {ok: false, error: 'Cannot traverse null/undefined at ' + String(s.key)};"
            "  }"
            "  cur = cur[s.key];"
            "}"
            "return {ok: true, value: cur, value_type: cur === null ? 'null' : Array.isArray(cur) ? 'array' : typeof cur};"
            "})()"
        )

    def _build_batch_read_expr(
        self, entries: Sequence[tuple[str, bool, list[dict[str, Any]]]]
    ) -> str:
        payload = [
            {"path": p, "heap": use_heap, "segs": segs}
            for p, use_heap, segs in entries
        ]
        payload_json = json.dumps(payload, ensure_ascii=False)
        return (
            "(() => {"
            f"const defaultRoot = ({self._root_expr});"
            "const heapRoot = (globalThis.__JIZAI_HEAP__ ?? {});"
            f"const batchPaths = {payload_json};"
            "const out = {};"
            "for (const item of batchPaths) {"
            "  let cur = item.heap ? heapRoot : defaultRoot;"
            "  let failed = false;"
            "  for (const s of item.segs) {"
            "    if (cur === null || cur === undefined) {"
            "      out[item.path] = {ok: false, error: 'Cannot traverse null/undefined at ' + String(s.key)};"
            "      failed = true;"
            "      break;"
            "    }"
            "    cur = cur[s.key];"
            "  }"
            "  if (!failed) {"
            "    out[item.path] = {ok: true, value: cur, value_type: cur === null ? 'null' : Array.isArray(cur) ? 'array' : typeof cur};"
            "  }"
            "}"
            "return {ok: true, items: out};"
            "})()"
        )

    def _build_write_expr(
        self,
        segments: list[dict[str, Any]],
        value: Any,
        *,
        dry_run: bool,
        root_expr: str | None = None,
    ) -> str:
        active_root = self._root_expr if root_expr is None else root_expr
        seg_json = json.dumps(segments, ensure_ascii=False)
        val_json = json.dumps(value, ensure_ascii=False)
        dry_json = "true" if dry_run else "false"
        return (
            "(() => {"
            f"const root = ({active_root});"
            f"const segs = {seg_json};"
            f"const nextVal = {val_json};"
            f"const dryRun = {dry_json};"
            "if (!segs.length) {"
            "  return {ok: false, error: 'Cannot mutate root directly'};"
            "}"
            "let cur = root;"
            "for (let i = 0; i < segs.length - 1; i++) {"
            "  if (cur === null || cur === undefined) {"
            "    return {ok: false, error: 'Cannot traverse null/undefined at ' + String(segs[i].key)};"
            "  }"
            "  cur = cur[segs[i].key];"
            "}"
            "if (cur === null || cur === undefined || (typeof cur !== 'object' && typeof cur !== 'function')) {"
            "  return {ok: false, error: 'Parent container is not mutable'};"
            "}"
            "const lastKey = segs[segs.length - 1].key;"
            "const before = cur[lastKey];"
            "if (!dryRun) { cur[lastKey] = nextVal; }"
            "const after = dryRun ? nextVal : cur[lastKey];"
            "return {ok: true, before, after};"
            "})()"
        )

    def _build_command_expr(
        self,
        segments: list[dict[str, Any]],
        args: Sequence[Any],
        *,
        root_expr: str | None = None,
    ) -> str:
        active_root = self._root_expr if root_expr is None else root_expr
        seg_json = json.dumps(segments, ensure_ascii=False)
        args_json = json.dumps(list(args), ensure_ascii=False)
        return (
            "(() => {"
            f"const root = ({active_root});"
            f"const segs = {seg_json};"
            f"const callArgs = {args_json};"
            "if (!segs.length) {"
            "  return {ok: false, error: 'Command path cannot be empty'};"
            "}"
            "let parent = root;"
            "for (let i = 0; i < segs.length - 1; i++) {"
            "  if (parent === null || parent === undefined) {"
            "    return {ok: false, error: 'Cannot traverse null/undefined at ' + String(segs[i].key)};"
            "  }"
            "  parent = parent[segs[i].key];"
            "}"
            "if (parent === null || parent === undefined) {"
            "  return {ok: false, error: 'Command parent is null/undefined'};"
            "}"
            "const fn = parent[segs[segs.length - 1].key];"
            "if (typeof fn !== 'function') {"
            "  return {ok: false, error: 'Target is not a callable function'};"
            "}"
            "const result = fn.apply(parent, callArgs);"
            "return {ok: true, result};"
            "})()"
        )

    def _build_command_preflight_expr(
        self, segments: list[dict[str, Any]], *, root_expr: str | None = None
    ) -> str:
        active_root = self._root_expr if root_expr is None else root_expr
        seg_json = json.dumps(segments, ensure_ascii=False)
        return (
            "(() => {"
            f"const root = ({active_root});"
            f"const segs = {seg_json};"
            "const preflightOnly = true;"
            "if (!segs.length) {"
            "  return {ok: false, error: 'Command path cannot be empty'};"
            "}"
            "let parent = root;"
            "for (let i = 0; i < segs.length - 1; i++) {"
            "  if (parent === null || parent === undefined) {"
            "    return {ok: false, error: 'Cannot traverse null/undefined at ' + String(segs[i].key)};"
            "  }"
            "  parent = parent[segs[i].key];"
            "}"
            "if (parent === null || parent === undefined) {"
            "  return {ok: false, error: 'Command parent is null/undefined'};"
            "}"
            "const fn = parent[segs[segs.length - 1].key];"
            "if (typeof fn !== 'function') {"
            "  return {ok: false, error: 'Target is not a callable function'};"
            "}"
            "return {ok: true, preflight_only: preflightOnly, callable: true, arity: fn.length, name: fn.name || ''};"
            "})()"
        )

    def _build_scan_expr(
        self,
        segments: list[dict[str, Any]],
        *,
        root_expr: str,
        path_prefix: str,
        max_depth: int,
        max_nodes: int = 2000,
    ) -> str:
        seg_json = json.dumps(segments, ensure_ascii=False)
        prefix_json = json.dumps(path_prefix, ensure_ascii=False)
        return (
            "(() => {"
            f"const root = ({root_expr});"
            f"const segs = {seg_json};"
            f"const scanPrefix = {prefix_json};"
            f"const maxDepth = {int(max_depth)};"
            f"const maxNodes = {int(max_nodes)};"
            "let start = root;"
            "for (const s of segs) {"
            "  if (start === null || start === undefined) {"
            "    return {ok: false, error: 'Cannot traverse null/undefined at ' + String(s.key)};"
            "  }"
            "  start = start[s.key];"
            "}"
            "const seen = new WeakSet();"
            "const queue = [{node: start, path: scanPrefix, depth: 0}];"
            "const leaves = [];"
            "let visited = 0;"
            "let truncated = false;"
            "const blocked = new Set(['__proto__', 'prototype', 'constructor']);"
            "while (queue.length > 0) {"
            "  if (visited >= maxNodes) { truncated = true; break; }"
            "  const cur = queue.shift();"
            "  visited++;"
            "  const val = cur.node;"
            "  if (val === null || (typeof val !== 'object' && typeof val !== 'function')) {"
            "    if (cur.path) {"
            "      leaves.push({path: cur.path, value: val, value_type: val === null ? 'null' : typeof val});"
            "    }"
            "    continue;"
            "  }"
            "  if (typeof val === 'function') { continue; }"
            "  if (seen.has(val) || cur.depth >= maxDepth) { continue; }"
            "  seen.add(val);"
            "  if (Array.isArray(val)) {"
            "    for (let i = 0; i < val.length; i++) {"
            "      const nextPath = cur.path ? (cur.path + '[' + i + ']') : ('[' + i + ']');"
            "      queue.push({node: val[i], path: nextPath, depth: cur.depth + 1});"
            "    }"
            "  } else {"
            "    for (const k of Object.keys(val)) {"
            "      if (!k || k.startsWith('_') || blocked.has(k)) { continue; }"
            "      const nextPath = cur.path ? (cur.path + '.' + k) : k;"
            "      queue.push({node: val[k], path: nextPath, depth: cur.depth + 1});"
            "    }"
            "  }"
            "}"
            "return {ok: true, leaves, truncated};"
            "})()"
        )

    def inspect(self, path: str = ".") -> dict[str, Any]:
        """Inspect a remote JS state path (supports ``heap.<alias>`` and ``@<alias>``)."""
        root_expr, segments = self._resolve_root_and_segments(path)
        with self._lock:
            res = self._session.evaluate_json(
                self._build_read_expr(segments, root_expr=root_expr)
            )
            if not isinstance(res, dict) or not res.get("ok"):
                err = res.get("error") if isinstance(res, dict) else "Invalid CDP response"
                raise ObjectAddressError(f"Failed to inspect '{path}': {err}")
            return {
                "slot_id": self._slot_id,
                "app_name": self._app_name,
                "rev": self._rev,
                "path": path,
                "value": res.get("value"),
                "value_type": res.get("value_type", "unknown"),
                "can_undo": bool(self._undo_stack),
                "can_redo": bool(self._redo_stack),
            }

    def inspect_many(self, paths: Sequence[str]) -> dict[str, Any]:
        """Batch-inspect multiple remote JS state paths in a single CDP round-trip."""
        parsed_entries: list[tuple[str, bool, list[dict[str, Any]]]] = []
        for p in paths:
            normalized, use_heap = self._normalize_path(p)
            segs = self._parse_js_segments(normalized)
            parsed_entries.append((p, use_heap, segs))

        with self._lock:
            if not parsed_entries:
                return {
                    "slot_id": self._slot_id,
                    "app_name": self._app_name,
                    "rev": self._rev,
                    "items": {},
                    "values": {},
                    "errors": {},
                }
            res = self._session.evaluate_json(self._build_batch_read_expr(parsed_entries))
            if not isinstance(res, dict) or not res.get("ok") or not isinstance(res.get("items"), dict):
                err = res.get("error") if isinstance(res, dict) else "Invalid CDP response"
                raise ObjectAddressError(f"Failed to batch inspect paths: {err}")
            items = res["items"]
            values = {k: v.get("value") for k, v in items.items() if isinstance(v, dict) and v.get("ok")}
            errors = {
                k: v.get("error", "Unknown error")
                for k, v in items.items()
                if not isinstance(v, dict) or not v.get("ok")
            }
            return {
                "slot_id": self._slot_id,
                "app_name": self._app_name,
                "rev": self._rev,
                "items": items,
                "values": values,
                "errors": errors,
            }

    def find_heap_instances(
        self,
        constructor_expr: str,
        *,
        module_filter: str = "",
        mount_prefix: str = "",
        max_results: int = 20,
    ) -> dict[str, Any]:
        """Find live heap instances via CDP ``Runtime.queryObjects`` and mount them under ``globalThis.__JIZAI_HEAP__``."""
        parts = self._validate_dotted_identifier(constructor_expr, label="constructor_expr")
        if not isinstance(max_results, int) or isinstance(max_results, bool) or max_results < 1:
            raise ValueError("max_results must be an integer >= 1")
        if not isinstance(module_filter, str):
            raise TypeError("module_filter must be a string")
        # JS constructors have namespaces rather than Python module metadata.
        namespace = ".".join(parts[:-1]) or "globalThis"
        if module_filter.strip() and module_filter.strip() not in namespace:
            return {"slot_id": self._slot_id, "app_name": self._app_name, "rev": self._rev,
                    "constructor": constructor_expr.strip(), "count": 0, "instances": []}

        if mount_prefix:
            self._validate_dotted_identifier(mount_prefix, label="mount_prefix")
            if "." in mount_prefix:
                raise ObjectAddressError(
                    f"mount_prefix must be a single identifier without dots, got {mount_prefix!r}"
                )
            prefix = mount_prefix.strip()
        else:
            prefix = parts[-1].lower()

        with self._lock:
            try:
                eval_res = self._session.call(
                    "Runtime.evaluate",
                    {
                        "expression": f"({constructor_expr.strip()}).prototype",
                        "objectGroup": _HEAP_OBJECT_GROUP,
                        "returnByValue": False,
                    },
                )
                exception_details = eval_res.get("exceptionDetails")
                if exception_details:
                    text = exception_details.get("text") or "Uncaught JS exception"
                    exc_obj = exception_details.get("exception")
                    if isinstance(exc_obj, dict) and exc_obj.get("description"):
                        text = f"{text}: {exc_obj['description']}"
                    raise CdpProtocolError(f"Runtime.evaluate prototype failed: {text}")

                proto_obj = eval_res.get("result")
                proto_id = proto_obj.get("objectId") if isinstance(proto_obj, dict) else None
                if not proto_id:
                    return {
                        "slot_id": self._slot_id,
                        "app_name": self._app_name,
                        "rev": self._rev,
                        "constructor": constructor_expr.strip(),
                        "mount_prefix": prefix,
                        "count": 0,
                        "instances": [],
                    }

                query_res = self._session.call(
                    "Runtime.queryObjects",
                    {
                        "prototypeObjectId": proto_id,
                        "objectGroup": _HEAP_OBJECT_GROUP,
                    },
                )
                objects_obj = query_res.get("objects")
                objects_id = objects_obj.get("objectId") if isinstance(objects_obj, dict) else None
                if not objects_id:
                    return {
                        "slot_id": self._slot_id,
                        "app_name": self._app_name,
                        "rev": self._rev,
                        "constructor": constructor_expr.strip(),
                        "mount_prefix": prefix,
                        "count": 0,
                        "instances": [],
                    }

                mount_fn = (
                    "function(prefix, limit) {"
                    "  const heap = (globalThis.__JIZAI_HEAP__ = globalThis.__JIZAI_HEAP__ || {});"
                    "  const arr = Array.isArray(this) ? this : [];"
                    "  const mounted = [];"
                    "  const count = Math.min(arr.length, limit);"
                    "  for (let i = 0; i < count; i++) {"
                    "    const obj = arr[i];"
                    "    const alias = prefix + '_' + i;"
                    "    heap[alias] = obj;"
                    "    const keys = (obj && typeof obj === 'object') ? Object.keys(obj).filter(k => !k.startsWith('_')).slice(0, 16) : [];"
                    "    mounted.push({alias, path: 'heap.' + alias, shortcut: '@' + alias, keys});"
                    "  }"
                    "  return mounted;"
                    "}"
                )
                call_res = self._session.call(
                    "Runtime.callFunctionOn",
                    {
                        "objectId": objects_id,
                        "functionDeclaration": mount_fn,
                        "arguments": [{"value": prefix}, {"value": max_results}],
                        "returnByValue": True,
                    },
                )
                call_exc = call_res.get("exceptionDetails")
                if call_exc:
                    text = call_exc.get("text") or "Uncaught JS exception"
                    raise CdpProtocolError(f"Runtime.callFunctionOn failed: {text}")
                result_obj = call_res.get("result")
                instances = result_obj.get("value") if isinstance(result_obj, dict) else []
                if not isinstance(instances, list):
                    instances = []
                return {
                    "slot_id": self._slot_id,
                    "app_name": self._app_name,
                    "rev": self._rev,
                    "constructor": constructor_expr.strip(),
                    "mount_prefix": prefix,
                    "count": len(instances),
                    "instances": instances,
                }
            finally:
                try:
                    self._session.call(
                        "Runtime.releaseObjectGroup",
                        {"objectGroup": _HEAP_OBJECT_GROUP},
                    )
                except Exception:
                    pass

    @staticmethod
    def _values_match(actual: Any, expected: Any, *, tolerance: float) -> bool:
        if isinstance(actual, bool) or isinstance(expected, bool):
            return actual is expected
        if isinstance(actual, (int, float)) and isinstance(expected, (int, float)):
            if math.isnan(actual) or math.isnan(expected):
                return False
            return abs(float(actual) - float(expected)) <= tolerance
        return actual == expected

    def scan_first(
        self,
        value: Any = _UNSET,
        *,
        root_path: str = ".",
        min_value: int | float | None = None,
        max_value: int | float | None = None,
        value_type: str | type | None = None,
        predicate: Callable[[Any], bool] | None = None,
        include_heap_class: str = "",
        module_filter: str = "",
        mount_prefix: str = "",
        max_depth: int = 4,
        max_results: int = 200,
        tolerance: float = 1e-6,
    ) -> dict[str, Any]:
        """Initial JS state scan collecting scalar leaf paths matching ``value`` (or all leaves if unset)."""
        if not isinstance(max_depth, int) or isinstance(max_depth, bool) or max_depth < 1:
            raise ValueError("max_depth must be an integer >= 1")
        if not isinstance(max_results, int) or isinstance(max_results, bool) or max_results < 1:
            raise ValueError("max_results must be an integer >= 1")
        if isinstance(tolerance, bool) or not isinstance(tolerance, (int, float)) or tolerance < 0:
            raise ValueError("tolerance must be a non-negative number")
        for bound in (min_value, max_value):
            if bound is not None and (isinstance(bound, bool) or not isinstance(bound, (int, float))
                                      or not math.isfinite(bound)):
                raise ValueError("scan bounds must be finite numbers or None")
        if min_value is not None and max_value is not None and min_value > max_value:
            raise ValueError("min_value must not exceed max_value")
        if predicate is not None and not callable(predicate):
            raise TypeError("predicate must be callable or None")

        root_expr, segments = self._resolve_root_and_segments(root_path)
        prefix = "" if root_path.strip() == "." else root_path.strip()

        with self._lock:
            res = self._session.evaluate_json(
                self._build_scan_expr(
                    segments,
                    root_expr=root_expr,
                    path_prefix=prefix,
                    max_depth=max_depth,
                )
            )
            if not isinstance(res, dict) or not res.get("ok"):
                err = res.get("error") if isinstance(res, dict) else "Invalid CDP response"
                raise ObjectAddressError(f"Failed to scan '{root_path}': {err}")

            raw_leaves = res.get("leaves") or []
            if include_heap_class:
                found = self.find_heap_instances(include_heap_class, module_filter=module_filter,
                                                 mount_prefix=mount_prefix, max_results=max_results)
                for instance in found["instances"]:
                    heap_root, heap_segments = self._resolve_root_and_segments(instance["path"])
                    heap_res = self._session.evaluate_json(self._build_scan_expr(
                        heap_segments, root_expr=heap_root, path_prefix=instance["path"], max_depth=max_depth))
                    if not isinstance(heap_res, dict) or not heap_res.get("ok"):
                        raise ObjectAddressError("Failed to scan mounted CDP heap instance")
                    raw_leaves.extend(heap_res.get("leaves") or [])
                    res["truncated"] = bool(res.get("truncated")) or bool(heap_res.get("truncated"))
            matched: list[dict[str, Any]] = []
            for leaf in raw_leaves:
                if not isinstance(leaf, dict) or "path" not in leaf:
                    continue
                leaf_val = leaf.get("value")
                if not _matches_type(leaf_val, value_type):
                    continue
                if min_value is not None or max_value is not None:
                    if isinstance(leaf_val, bool) or not isinstance(leaf_val, (int, float)):
                        continue
                    if not math.isfinite(leaf_val):
                        continue
                    if min_value is not None and leaf_val < min_value:
                        continue
                    if max_value is not None and leaf_val > max_value:
                        continue
                if predicate is not None and not predicate(leaf_val):
                    continue
                if value is _UNSET or self._values_match(leaf_val, value, tolerance=float(tolerance)):
                    matched.append(
                        {
                            "path": leaf["path"],
                            "value": leaf_val,
                            "value_type": leaf.get("value_type", "unknown"),
                        }
                    )
                    if len(matched) >= max_results:
                        break

            self._scan_candidates = matched
            return {
                "slot_id": self._slot_id,
                "app_name": self._app_name,
                "rev": self._rev,
                "count": len(matched),
                "candidates": list(matched),
                "truncated": bool(res.get("truncated")) or len(matched) >= max_results,
            }

    def scan_next(
        self,
        mode: str = "exact",
        *,
        value: Any = _UNSET,
        tolerance: float = 1e-6,
    ) -> dict[str, Any]:
        """Narrow existing JS scan candidates using differential comparison modes."""
        if mode not in _VALID_SCAN_MODES:
            raise ValueError(f"Unsupported scan_next mode {mode!r}; expected one of {sorted(_VALID_SCAN_MODES)}")
        if mode == "exact" and value is _UNSET:
            raise ValueError("value is required when mode='exact'")
        if isinstance(tolerance, bool) or not isinstance(tolerance, (int, float)) or tolerance < 0:
            raise ValueError("tolerance must be a non-negative number")

        with self._lock:
            if self._scan_candidates is None:
                raise ValueError("No active scan session; call scan_first() first")
            if not self._scan_candidates:
                return {
                    "slot_id": self._slot_id,
                    "app_name": self._app_name,
                    "rev": self._rev,
                    "mode": mode,
                    "count": 0,
                    "candidates": [],
                }

            paths = [c["path"] for c in self._scan_candidates]
            batch = self.inspect_many(paths)
            items = batch["items"]
            tol = float(tolerance)
            survivors: list[dict[str, Any]] = []

            for prev in self._scan_candidates:
                p = prev["path"]
                item = items.get(p)
                if not isinstance(item, dict) or not item.get("ok"):
                    continue
                cur_val = item.get("value")
                prev_val = prev.get("value")
                keep = False
                if mode == "exact":
                    keep = self._values_match(cur_val, value, tolerance=tol)
                elif mode == "changed":
                    keep = not self._values_match(cur_val, prev_val, tolerance=tol)
                elif mode == "unchanged":
                    keep = self._values_match(cur_val, prev_val, tolerance=tol)
                elif mode == "increased":
                    if (
                        not isinstance(cur_val, bool)
                        and not isinstance(prev_val, bool)
                        and isinstance(cur_val, (int, float))
                        and isinstance(prev_val, (int, float))
                    ):
                        keep = float(cur_val) > float(prev_val) + tol
                elif mode == "decreased":
                    if (
                        not isinstance(cur_val, bool)
                        and not isinstance(prev_val, bool)
                        and isinstance(cur_val, (int, float))
                        and isinstance(prev_val, (int, float))
                    ):
                        keep = float(cur_val) < float(prev_val) - tol

                if keep:
                    survivors.append(
                        {
                            "path": p,
                            "previous": prev_val,
                            "value": cur_val,
                            "value_type": item.get("value_type", "unknown"),
                        }
                    )

            self._scan_candidates = [
                {"path": s["path"], "value": s["value"], "value_type": s["value_type"]}
                for s in survivors
            ]
            return {
                "slot_id": self._slot_id,
                "app_name": self._app_name,
                "rev": self._rev,
                "mode": mode,
                "count": len(survivors),
                "candidates": survivors,
            }

    def scan_reset(self) -> dict[str, Any]:
        """Clear the active JS scan candidate set."""
        with self._lock:
            self._scan_candidates = None
            return {
                "slot_id": self._slot_id,
                "app_name": self._app_name,
                "rev": self._rev,
                "reset": True,
            }

    def _build_trace_install_expr(
        self,
        root_expr: str,
        segments: list[dict[str, Any]],
        *,
        target_path: str,
        watch_specs: list[dict[str, Any]],
        max_events: int,
    ) -> str:
        seg_json = json.dumps(segments, ensure_ascii=False)
        target_json = json.dumps(target_path, ensure_ascii=False)
        watch_json = json.dumps(watch_specs, ensure_ascii=False)
        base_path = "" if target_path in ("", ".") else target_path.strip()
        base_json = json.dumps(base_path, ensure_ascii=False)
        return (
            "(() => {"
            "if (globalThis.__JIZAI_TRACE__ && typeof globalThis.__JIZAI_TRACE__.restore === 'function') {"
            "  try { globalThis.__JIZAI_TRACE__.restore(); } catch (_) {}"
            "}"
            f"const defaultRoot = ({self._root_expr});"
            "const heapRoot = (globalThis.__JIZAI_HEAP__ ?? {});"
            f"const root = ({root_expr});"
            f"const segs = {seg_json};"
            f"const targetPath = {target_json};"
            f"const basePath = {base_json};"
            f"const watchSpecs = {watch_json};"
            f"const maxEvents = {int(max_events)};"
            "let target = root;"
            "for (const s of segs) {"
            "  if (target === null || target === undefined) {"
            "    return {ok: false, error: 'Cannot traverse null/undefined at ' + String(s.key)};"
            "  }"
            "  target = target[s.key];"
            "}"
            "if (target === null || (typeof target !== 'object' && typeof target !== 'function')) {"
            "  return {ok: false, error: 'Trace target must be an object'};"
            "}"
            "const blocked = new Set(['__proto__', 'prototype', 'constructor']);"
            "const safeVal = (v) => {"
            "  if (v === null || v === undefined || typeof v === 'number' || typeof v === 'boolean' || typeof v === 'string') return v;"
            "  if (Array.isArray(v)) return v.slice(0, 16).map((x) => (x === null || typeof x !== 'object' ? x : String(x)));"
            "  try { return JSON.parse(JSON.stringify(v)); } catch (_) { return String(v); }"
            "};"
            "const readWatch = () => {"
            "  const snap = {};"
            "  if (watchSpecs.length > 0) {"
            "    for (const item of watchSpecs) {"
            "      let cur = item.heap ? heapRoot : defaultRoot;"
            "      let ok = true;"
            "      for (const s of item.segs) {"
            "        if (cur === null || cur === undefined) { ok = false; break; }"
            "        cur = cur[s.key];"
            "      }"
            "      if (ok) snap[item.path] = safeVal(cur);"
            "    }"
            "  } else {"
            "    let count = 0;"
            "    for (const k of Object.keys(target)) {"
            "      if (count >= 64) break;"
            "      if (!k || k.startsWith('_') || blocked.has(k)) continue;"
            "      const val = target[k];"
            "      if (val === null || (typeof val !== 'object' && typeof val !== 'function')) {"
            "        const p = basePath ? (basePath + '.' + k) : k;"
            "        snap[p] = val;"
            "        count++;"
            "      }"
            "    }"
            "  }"
            "  return snap;"
            "};"
            "const events = [];"
            "const restorers = [];"
            "const wrapped = [];"
            "for (const k of Object.keys(target)) {"
            "  if (!k || k.startsWith('_') || blocked.has(k)) continue;"
            "  const orig = target[k];"
            "  if (typeof orig !== 'function') continue;"
            "  restorers.push({obj: target, key: k, orig});"
            "  wrapped.push(k);"
            "  target[k] = function(...args) {"
            "    const before = readWatch();"
            "    const ret = orig.apply(this, args);"
            "    const after = readWatch();"
            "    const mutated = [];"
            "    const keys = new Set([...Object.keys(before), ...Object.keys(after)]);"
            "    for (const p of keys) {"
            "      if (JSON.stringify(before[p]) !== JSON.stringify(after[p])) {"
            "        mutated.push(p);"
            "      }"
            "    }"
            "    if (events.length < maxEvents) {"
            "      events.push({"
            "        method: k,"
            "        command: basePath ? (basePath + '.' + k) : k,"
            "        args: args.map(safeVal),"
            "        mutated_paths: mutated,"
            "        ts: Date.now() / 1000,"
            "      });"
            "    }"
            "    return ret;"
            "  };"
            "}"
            "globalThis.__JIZAI_TRACE__ = {"
            "  active: true,"
            "  target_path: targetPath,"
            "  wrapped_methods: wrapped,"
            "  events,"
            "  restorers,"
            "  restore() {"
            "    const n = restorers.length;"
            "    for (const r of restorers) {"
            "      try { r.obj[r.key] = r.orig; } catch (_) {}"
            "    }"
            "    restorers.length = 0;"
            "    return n;"
            "  },"
            "};"
            "return {ok: true, active: true, backend: 'cdp_js_hook', target_path: targetPath, wrapped_methods: wrapped, max_events: maxEvents};"
            "})()"
        )

    @staticmethod
    def _build_trace_uninstall_expr() -> str:
        return (
            "(() => {"
            "const st = globalThis.__JIZAI_TRACE__;"
            "if (!st) {"
            "  return {ok: true, active: false, backend: 'cdp_js_hook', restored_count: 0, events: []};"
            "}"
            "let restored = 0;"
            "if (typeof st.restore === 'function') {"
            "  restored = st.restore();"
            "}"
            "const events = Array.isArray(st.events) ? st.events.slice() : [];"
            "const targetPath = st.target_path || '.';"
            "delete globalThis.__JIZAI_TRACE__;"
            "return {ok: true, active: false, backend: 'cdp_js_hook', target_path: targetPath, restored_count: restored, events};"
            "})()"
        )

    def trace_start(
        self,
        *,
        target_path: str = ".",
        watch_paths: Sequence[str] = (),
        max_events: int = 200,
    ) -> dict[str, Any]:
        """Install reversible JS method trace hooks on ``target_path``."""
        root_expr, segments = self._resolve_root_and_segments(target_path)
        watch_specs: list[dict[str, Any]] = []
        for raw_path in watch_paths:
            p = str(raw_path).strip()
            if not p:
                continue
            w_root, w_segs = self._resolve_root_and_segments(p)
            watch_specs.append(
                {
                    "path": p,
                    "heap": w_root != self._root_expr,
                    "segs": w_segs,
                }
            )
        with self._lock:
            res = self._session.evaluate_json(
                self._build_trace_install_expr(
                    root_expr,
                    segments,
                    target_path=target_path,
                    watch_specs=watch_specs,
                    max_events=max(1, int(max_events)),
                )
            )
            if not isinstance(res, dict) or not res.get("ok"):
                err = res.get("error") if isinstance(res, dict) else "Invalid CDP trace_start response"
                raise ObjectAddressError(f"Failed to start CDP trace on '{target_path}': {err}")
            self._trace_active = True
            return {
                "slot_id": self._slot_id,
                "app_name": self._app_name,
                "rev": self._rev,
                "active": True,
                "backend": str(res.get("backend", "cdp_js_hook")),
                "target_path": target_path,
                "wrapped_methods": list(res.get("wrapped_methods", [])),
                "max_events": max(1, int(max_events)),
            }

    def trace_stop(self) -> dict[str, Any]:
        """Uninstall JS method trace hooks, restore original functions, and distill commands."""
        with self._lock:
            res = self._session.evaluate_json(self._build_trace_uninstall_expr())
            if not isinstance(res, dict) or not res.get("ok"):
                err = res.get("error") if isinstance(res, dict) else "Invalid CDP trace_stop response"
                raise ObjectAddressError(f"Failed to stop CDP trace: {err}")
            self._trace_active = False
            events = list(res.get("events", []))
            mutated_paths: list[str] = []
            seen_paths: set[str] = set()
            what_wrote: dict[str, list[dict[str, Any]]] = {}
            distilled_commands: list[dict[str, Any]] = []
            seen_cmds: set[str] = set()

            for ev in events:
                if not isinstance(ev, dict):
                    continue
                cmd = str(ev.get("command", ""))
                method = str(ev.get("method", ""))
                args = list(ev.get("args", [])) if isinstance(ev.get("args"), list) else []
                m_paths = [str(p) for p in ev.get("mutated_paths", []) if str(p)]
                for p in m_paths:
                    if p not in seen_paths:
                        seen_paths.add(p)
                        mutated_paths.append(p)
                    what_wrote.setdefault(p, []).append(
                        {"command": cmd, "method": method, "args": args}
                    )
                if cmd and cmd not in seen_cmds:
                    seen_cmds.add(cmd)
                    distilled_commands.append(
                        {
                            "name": f"steal_{method}" if method else f"steal_{len(distilled_commands) + 1}",
                            "command": cmd,
                            "category": "mutate",
                            "effect": "memory_only",
                            "args_hint": args,
                            "mutated_paths": m_paths,
                            "description": f"Distilled from CDP JS trace of {cmd}",
                        }
                    )

            return {
                "slot_id": self._slot_id,
                "app_name": self._app_name,
                "rev": self._rev,
                "active": False,
                "backend": str(res.get("backend", "cdp_js_hook")),
                "restored_count": int(res.get("restored_count", 0)),
                "events": events,
                "mutated_paths": mutated_paths,
                "what_wrote": what_wrote,
                "distilled_commands": distilled_commands,
            }

    def mutate(
        self,
        *,
        path: str = "",
        value: Any = _UNSET,
        command: str = "",
        args: Sequence[Any] | None = None,
        expected_rev: int | None = None,
        dry_run: bool = False,
        record_undo: bool = True,
        effect: str = "",
    ) -> dict[str, Any]:
        """Mutate a remote JS state path or invoke a whitelisted JS command."""
        with self._lock:
            if expected_rev is not None and type(expected_rev) is not int:
                raise TypeError("expected_rev must be an integer")
            if expected_rev is not None and expected_rev != self._rev:
                raise RevisionConflictError(expected_rev, self._rev, slot_id=self._slot_id)

            if command:
                cmd_root, cmd_segments = self._resolve_root_and_segments(command)
                if not cmd_segments:
                    raise ObjectAddressError("Command path cannot be empty")
                call_args = list(args) if args is not None else []
                if dry_run:
                    pre = self._session.evaluate_json(
                        self._build_command_preflight_expr(cmd_segments, root_expr=cmd_root)
                    )
                    if not isinstance(pre, dict) or not pre.get("ok"):
                        err = pre.get("error") if isinstance(pre, dict) else "Invalid CDP response"
                        raise ObjectAddressError(f"Command preflight failed for '{command}': {err}")
                    return {
                        "slot_id": self._slot_id,
                        "app_name": self._app_name,
                        "rev": self._rev,
                        "command": command,
                        "args": call_args,
                        "dry_run": True,
                        "preflight_only": True,
                        "callable": bool(pre.get("callable", True)),
                        "expected_arity": pre.get("arity"),
                        "provided_args": len(call_args),
                        "function_name": pre.get("name", ""),
                        "effect": effect,
                        "result": None,
                    }
                res = self._session.evaluate_json(
                    self._build_command_expr(cmd_segments, call_args, root_expr=cmd_root)
                )
                if not isinstance(res, dict) or not res.get("ok"):
                    err = res.get("error") if isinstance(res, dict) else "Invalid CDP response"
                    raise ObjectAddressError(f"Failed to execute command '{command}': {err}")
                self._rev += 1
                return {
                    "slot_id": self._slot_id,
                    "app_name": self._app_name,
                    "rev": self._rev,
                    "command": command,
                    "args": call_args,
                    "dry_run": False,
                    "effect": effect,
                    "result": res.get("result"),
                }

            if not path or value is _UNSET:
                raise ValueError("mutate() requires either (path and value) or command")

            root_expr, segments = self._resolve_root_and_segments(path)
            if not segments:
                raise ObjectAddressError("Cannot mutate root '.' directly")

            res = self._session.evaluate_json(
                self._build_write_expr(segments, value, dry_run=dry_run, root_expr=root_expr)
            )
            if not isinstance(res, dict) or not res.get("ok"):
                err = res.get("error") if isinstance(res, dict) else "Invalid CDP response"
                raise ObjectAddressError(f"Failed to mutate '{path}': {err}")

            before = res.get("before")
            after = res.get("after")
            changed = before != after

            if not dry_run:
                self._rev += 1
                if record_undo:
                    self._undo_stack.append(
                        _VirtualUndoRecord(path=path, before=before, after=after)
                    )
                    self._redo_stack.clear()

            return {
                "slot_id": self._slot_id,
                "app_name": self._app_name,
                "rev": self._rev,
                "path": path,
                "before": before,
                "after": after,
                "changed": changed,
                "dry_run": bool(dry_run),
                "undo_depth": len(self._undo_stack),
                "redo_depth": len(self._redo_stack),
            }

    def undo(self) -> dict[str, Any]:
        """Revert the most recent recorded mutation on the remote JS runtime."""
        with self._lock:
            if not self._undo_stack:
                return {
                    "slot_id": self._slot_id,
                    "app_name": self._app_name,
                    "rev": self._rev,
                    "undone": False,
                    "reason": "nothing to undo",
                    "undo_depth": 0,
                    "redo_depth": len(self._redo_stack),
                }
            record = self._undo_stack[-1]
            root_expr, segments = self._resolve_root_and_segments(record.path)
            try:
                res = self._session.evaluate_json(
                    self._build_write_expr(segments, record.before, dry_run=False, root_expr=root_expr)
                )
            except CdpProtocolError as exc:
                exc.add_note('Remote undo outcome is unknown; rollback unconfirmed; history retained')
                raise
            if not isinstance(res, dict) or not res.get("ok"):
                err = res.get("error") if isinstance(res, dict) else "Invalid CDP response"
                raise ObjectAddressError(f"Failed to undo '{record.path}': {err}")
            self._undo_stack.pop()
            self._rev += 1
            self._redo_stack.append(record)
            return {
                "slot_id": self._slot_id,
                "app_name": self._app_name,
                "rev": self._rev,
                "undone": True,
                "path": record.path,
                "before": record.after,
                "after": record.before,
                "undo_depth": len(self._undo_stack),
                "redo_depth": len(self._redo_stack),
            }

    def redo(self) -> dict[str, Any]:
        """Re-apply the most recently undone mutation on the remote JS runtime."""
        with self._lock:
            if not self._redo_stack:
                return {
                    "slot_id": self._slot_id,
                    "app_name": self._app_name,
                    "rev": self._rev,
                    "redone": False,
                    "reason": "nothing to redo",
                    "undo_depth": len(self._undo_stack),
                    "redo_depth": 0,
                }
            record = self._redo_stack[-1]
            root_expr, segments = self._resolve_root_and_segments(record.path)
            try:
                res = self._session.evaluate_json(
                    self._build_write_expr(segments, record.after, dry_run=False, root_expr=root_expr)
                )
            except CdpProtocolError as exc:
                exc.add_note('Remote redo outcome is unknown; rollback unconfirmed; history retained')
                raise
            if not isinstance(res, dict) or not res.get("ok"):
                err = res.get("error") if isinstance(res, dict) else "Invalid CDP response"
                raise ObjectAddressError(f"Failed to redo '{record.path}': {err}")
            self._redo_stack.pop()
            self._rev += 1
            self._undo_stack.append(record)
            return {
                "slot_id": self._slot_id,
                "app_name": self._app_name,
                "rev": self._rev,
                "redone": True,
                "path": record.path,
                "before": record.before,
                "after": record.after,
                "undo_depth": len(self._undo_stack),
                "redo_depth": len(self._redo_stack),
            }

    commit_mode = "ack"

    def commit(self) -> dict[str, Any]:
        """Acknowledge current live remote state."""
        with self._lock:
            return {
                "slot_id": self._slot_id,
                "app_name": self._app_name,
                "rev": self._rev,
                "committed": True,
                "commit_mode": self.commit_mode,
            }

    def stop_active_trace(self) -> None:
        """Uninstall any active JS trace hooks without closing the underlying CDP session."""
        with self._lock:
            if getattr(self, "_trace_active", False):
                res = self._session.evaluate_json(self._build_trace_uninstall_expr())
                if not isinstance(res, dict) or not res.get("ok"):
                    err = res.get("error") if isinstance(res, dict) else "Invalid CDP trace_stop response"
                    raise ObjectAddressError(f"Failed to stop CDP trace: {err}")
                self._trace_active = False

    def close(self, *, close_session: bool = True) -> None:
        """Close the underlying CDP session (restoring any active JS trace hooks first)."""
        with self._lock:
            try:
                self.stop_active_trace()
            finally:
                if close_session:
                    self._session.close()


__all__ = [
    "PersistentCdpSession",
    "CdpPortScanner",
    "CdpVirtualStateSlot",
]
