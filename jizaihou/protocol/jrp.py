"""Jizai Reality Protocol (JRP/1.1): NDJSON over Loopback TCP JSON-RPC 2.0 server, client, and Tier 0 driver."""

from __future__ import annotations

from collections.abc import Callable, Mapping, MutableMapping, Sequence
import hmac
import json
from pathlib import Path
import re
import socket
import socketserver
import threading
import time
from typing import Any, Self

from jizaihou.core.contracts import ActionIntent, ActionReceipt, ChannelTier, execution_outcome_meta
from jizaihou.protocol.discovery import SlotDiscoveryRegistry
from jizaihou.state.live_slot import (
    LiveStateSlot,
    ObjectAddressError,
    ReadOnlyAddressError,
    RevisionConflictError,
)

JRP_VERSION: str = "1.1"

LOOPBACK_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "localhost", "::1"})

VALID_ACCESS_MODES: frozenset[str] = frozenset({"inspect_only", "mutable"})

JRP_WRITE_METHODS: frozenset[str] = frozenset(
    {
        "jrp.mutate",
        "jrp.undo",
        "jrp.redo",
        "jrp.commit",
        "jrp.register_entry",
        "jrp.freeze",
        "jrp.unfreeze",
        "jrp.watch",
        "jrp.unwatch",
        "jrp.trace_start",
        "jrp.trace_stop",
    }
)

_UNSET = object()

_MAX_JSON_DEPTH: int = 128


def _assert_json_depth(value: Any, max_depth: int = _MAX_JSON_DEPTH) -> None:
    """Iteratively verify parsed JSON nesting depth does not exceed max_depth."""
    stack: list[tuple[Any, int]] = [(value, 0)]
    while stack:
        curr, depth = stack.pop()
        if isinstance(curr, dict):
            if depth >= max_depth:
                raise ValueError(f"JSON nesting exceeds maximum depth ({max_depth})")
            for val in curr.values():
                if isinstance(val, (dict, list)):
                    stack.append((val, depth + 1))
        elif isinstance(curr, list):
            if depth >= max_depth:
                raise ValueError(f"JSON nesting exceeds maximum depth ({max_depth})")
            for val in curr:
                if isinstance(val, (dict, list)):
                    stack.append((val, depth + 1))


def parse_json_bounded(raw_bytes: bytes, *, max_depth: int = _MAX_JSON_DEPTH) -> Any:
    """Decode UTF-8 JSON bytes with bounded nesting depth and surrogate validation."""
    payload = json.loads(raw_bytes.decode("utf-8"))
    _assert_json_depth(payload, max_depth=max_depth)
    json.dumps(payload, ensure_ascii=False).encode("utf-8")
    return payload

_RUN_METHODS = frozenset({"jrp.listen", "jrp.snapshot", "jrp.respond"})

JRP_METHODS: frozenset[str] = frozenset(
    {
        "jrp.handshake",
        "jrp.table",
        "jrp.inspect",
        "jrp.inspect_batch",
        "jrp.mutate",
        "jrp.undo",
        "jrp.redo",
        "jrp.commit",
        "jrp.register_entry",
        "jrp.freeze",
        "jrp.unfreeze",
        "jrp.watch",
        "jrp.unwatch",
        "jrp.rules",
        "jrp.heap_find",
        "jrp.scan_first",
        "jrp.scan_next",
        "jrp.scan_reset",
        "jrp.trace_start",
        "jrp.trace_stop",
        *_RUN_METHODS,
    }
)

STATE_OPERATIONS: frozenset[str] = frozenset(
    {
        "state_table",
        "state_inspect",
        "state_inspect_batch",
        "state_mutate",
        "state_undo",
        "state_redo",
        "state_commit",
        "state_register_entry",
        "state_freeze",
        "state_unfreeze",
        "state_watch",
        "state_unwatch",
        "state_rules",
        "state_heap_find",
        "state_scan_first",
        "state_scan_next",
        "state_scan_reset",
        "state_trace_start",
        "state_trace_stop",
    }
)

_OPERATION_TO_METHOD: dict[str, str] = {
    "state_table": "jrp.table",
    "state_inspect": "jrp.inspect",
    "state_inspect_batch": "jrp.inspect_batch",
    "state_mutate": "jrp.mutate",
    "state_undo": "jrp.undo",
    "state_redo": "jrp.redo",
    "state_commit": "jrp.commit",
    "state_register_entry": "jrp.register_entry",
    "state_freeze": "jrp.freeze",
    "state_unfreeze": "jrp.unfreeze",
    "state_watch": "jrp.watch",
    "state_unwatch": "jrp.unwatch",
    "state_rules": "jrp.rules",
    "state_heap_find": "jrp.heap_find",
    "state_scan_first": "jrp.scan_first",
    "state_scan_next": "jrp.scan_next",
    "state_scan_reset": "jrp.scan_reset",
    "state_trace_start": "jrp.trace_start",
    "state_trace_stop": "jrp.trace_stop",
}

_MAX_LINE_BYTES: int = 4 * 1024 * 1024


def _resolve_interval_ms(params: Mapping[str, Any], default: int = 50) -> int:
    if "interval_ms" in params and params["interval_ms"] is not None:
        return int(params["interval_ms"])
    if "interval" in params and params["interval"] is not None:
        return max(1, int(round(float(params["interval"]) * 1000.0)))
    return default


def _extract_watch_call(params: Mapping[str, Any]) -> tuple[str, str, Any, dict[str, Any]]:
    watch_path = params.get("watch_path") if "watch_path" in params else params.get("path", "")
    cond = params.get("condition") if isinstance(params.get("condition"), Mapping) else {}
    act = params.get("action") if isinstance(params.get("action"), Mapping) else {}

    op = params.get("op")
    if not op and cond:
        op = cond.get("op", "")
    threshold = params.get("threshold") if "threshold" in params else cond.get("threshold")

    action_path = params.get("action_path")
    if not action_path and act:
        action_path = act.get("action_path") or act.get("path", "")
    action_command = params.get("action_command")
    if not action_command and act:
        action_command = act.get("action_command") or act.get("command", "")
    action_args = params.get("action_args")
    if action_args is None and act:
        action_args = act.get("action_args") if "action_args" in act else act.get("args")

    watch_kwargs: dict[str, Any] = {
        "action_path": str(action_path or ""),
        "action_command": str(action_command or ""),
        "action_args": action_args,
        "interval_ms": _resolve_interval_ms(params, 50),
        "cooldown_sec": float(params.get("cooldown_sec", 0.0)),
        "max_triggers": params.get("max_triggers"),
        "rule_id": str(params.get("rule_id", "")),
    }
    if "action_value" in params:
        watch_kwargs["action_value"] = params["action_value"]
    elif "action_value" in act:
        watch_kwargs["action_value"] = act["action_value"]
    elif "value" in act:
        watch_kwargs["action_value"] = act["value"]

    return str(watch_path), str(op or ""), threshold, watch_kwargs


class JrpProtocolError(RuntimeError):
    """Raised when a JRP/1.1 JSON-RPC call fails or returns an error payload."""

    def __init__(self, code: int, message: str, data: Any = None) -> None:
        self.code = code
        self.message = message
        self.data = data
        super().__init__(f"JRP error {code}: {message}")


def _validate_loopback_host(host: str) -> str:
    if not isinstance(host, str) or not host.strip():
        raise ValueError("JRP host must be a non-empty loopback address")
    cleaned = host.strip().lower()
    if cleaned.startswith("[") and cleaned.endswith("]"):
        cleaned = cleaned[1:-1]
    if cleaned not in LOOPBACK_HOSTS:
        raise ValueError(
            f"JRP strictly requires a loopback host (127.0.0.1, localhost, ::1); got {host!r}"
        )
    return cleaned


def parse_loopback_endpoint(endpoint: str) -> tuple[str, int]:
    """Parse and validate a loopback 'host:port' endpoint string."""
    if not isinstance(endpoint, str) or not endpoint.strip():
        raise ValueError("JRP endpoint must be a non-empty string")
    raw = endpoint.strip()
    if "://" in raw:
        scheme, rest = raw.split("://", 1)
        if scheme.lower() not in ("jrp", "tcp"):
            raise ValueError(f"Unsupported JRP endpoint scheme: {scheme!r}")
        raw = rest.split("/", 1)[0]

    if raw.startswith("["):
        closing = raw.find("]")
        if closing == -1 or closing + 1 >= len(raw) or raw[closing + 1] != ":":
            raise ValueError(f"Malformed IPv6 JRP endpoint: {endpoint!r}")
        host_part = raw[1:closing]
        port_part = raw[closing + 2 :]
    else:
        if ":" not in raw:
            raise ValueError(f"JRP endpoint must include ':port'; got {endpoint!r}")
        host_part, port_part = raw.rsplit(":", 1)

    host = _validate_loopback_host(host_part)
    try:
        port = int(port_part)
    except ValueError as exc:
        raise ValueError(f"Invalid JRP port in endpoint {endpoint!r}") from exc
    if port < 1 or port > 65535:
        raise ValueError(f"JRP port out of range (1..65535): {port}")
    return host, port


def _looks_like_endpoint(value: str) -> bool:
    if not value:
        return False
    try:
        parse_loopback_endpoint(value)
        return True
    except ValueError:
        return False


class _LoopbackTCPServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(
        self,
        server_address: tuple[str, int],
        handler_cls: type[socketserver.BaseRequestHandler],
        *,
        jrp_server: JrpSlotServer,
        ipv6: bool = False,
    ) -> None:
        self.address_family = socket.AF_INET6 if ipv6 else socket.AF_INET
        self.jrp_server = jrp_server
        super().__init__(server_address, handler_cls)


class _JrpRequestHandler(socketserver.StreamRequestHandler):
    def setup(self):
        super().setup()
        self.write_lock = threading.RLock()
        self.closed = threading.Event()
        self.subscription = None
        self.pusher = None
        with self.server.jrp_server._clients_lock:
            self.server.jrp_server._clients.add(self)

    def disconnect(self):
        self.closed.set()
        try:
            self.request.shutdown(socket.SHUT_RDWR)
        except OSError:
            return  # Peer may already have closed its socket.

    def finish(self):
        self.disconnect()
        with self.server.jrp_server._clients_lock:
            self.server.jrp_server._clients.discard(self)
        if self.pusher is not None:
            self.pusher.join(timeout=0.3)
        super().finish()

    def handle(self) -> None:
        jrp_server = self.server.jrp_server
        try:
            while not self.closed.is_set():
                raw_line = self.rfile.readline(_MAX_LINE_BYTES + 1)
                if not raw_line:
                    break
                if len(raw_line) > _MAX_LINE_BYTES:
                    self._write_response(_make_error_response(None, -32600, 'Request exceeds maximum line size'))
                    break
                if not raw_line.strip():
                    continue
                with self.write_lock:
                    response = jrp_server._handle_raw_line(raw_line.strip(), self)
                    if response is not None:
                        self._write_response(response)
                    if self.subscription is not None and self.pusher is None:
                        self.pusher = threading.Thread(target=self._push, daemon=True)
                        self.pusher.start()
        except OSError:
            self.disconnect()

    def _push(self):
        bridge = self.server.jrp_server.event_bridge
        try:
            while not self.closed.is_set():
                with self.write_lock:
                    run_id, cursor = self.subscription
                    events = bridge.events_after(run_id, cursor)
                    for event in events:
                        self._write_response({'jsonrpc': '2.0', 'method': 'jrp.event',
                                              'params': _redact_run(event, self.server.jrp_server._auth_token)})
                    if events:
                        self.subscription = (run_id, events[-1]['cursor'])
                with bridge.changed:
                    bridge.changed.wait(timeout=0.1)
        except OSError:
            self.disconnect()

    def _write_response(self, payload: Mapping[str, Any]) -> None:
        token = self.server.jrp_server._auth_token
        error = payload.get('error')
        if isinstance(error, Mapping):
            payload = {**payload, 'error': {
                key: _redact_auth(value, token) if key in ('message', 'data') else value
                for key, value in error.items()}}
        def redact(value: Any) -> Any:
            if not token:
                return value
            if isinstance(value, str):
                return value.replace(token, '[redacted]')
            if isinstance(value, Mapping):
                return {key: redact(item) for key, item in value.items()}
            if isinstance(value, (tuple, list)):
                return [redact(item) for item in value]
            return value

        try:
            if token:
                payload = redact(payload)
            serialized = json.dumps(payload, ensure_ascii=True)
        except (TypeError, ValueError, RecursionError) as exc:
            safe_id = payload.get("id")
            try:
                json.dumps(safe_id, ensure_ascii=True)
            except (TypeError, ValueError, RecursionError):
                safe_id = None
            fallback = _make_error_response(safe_id, -32603, f"Response serialization error: {exc}")
            if token:
                fallback = {
                    **fallback,
                    "error": {
                        key: _redact_auth(value, token) if key in ("message", "data") else value
                        for key, value in fallback["error"].items()
                    },
                }
                fallback = redact(fallback)
            serialized = json.dumps(fallback, ensure_ascii=True)
        encoded = (serialized + '\n').encode('utf-8')
        with self.write_lock:
            self.wfile.write(encoded)
            self.wfile.flush()


def _make_error_response(
    req_id: Any,
    code: int,
    message: str,
    data: Any = None,
) -> dict[str, Any]:
    error_obj: dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        error_obj["data"] = data
    return {"jsonrpc": "2.0", "id": req_id, "error": error_obj}


def _make_result_response(req_id: Any, result: Any) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _run_revision_checked(slot: Any, method: str, expected_rev: int | None, *args: Any) -> dict[str, Any]:
    call = getattr(slot, method)
    if expected_rev is None:
        return call(*args)

    def checked():
        actual_rev = slot.rev
        if type(expected_rev) is not int or expected_rev != actual_rev:
            raise RevisionConflictError(expected_rev, actual_rev, slot.slot_id)
        return call(*args)

    if isinstance(slot, LiveStateSlot):
        return slot._run_in_dispatch(checked)
    with slot._lock:
        return checked()


class JrpSlotServer:
    """Loopback-only NDJSON JSON-RPC 2.0 server exposing a LiveStateSlot via JRP/1.1."""

    def __init__(
        self,
        slot: LiveStateSlot,
        *,
        host: str = "127.0.0.1",
        port: int = 0,
        auth_token: str | None = None,
        home: str | Path | None = None,
        auto_announce: bool = True,
        access_mode: str = "mutable",
        event_bridge=None,
    ) -> None:
        from jizaihou.protocol.cdp_bridge import CdpVirtualStateSlot

        if not isinstance(slot, (LiveStateSlot, CdpVirtualStateSlot)):
            raise TypeError("slot must be a LiveStateSlot or CdpVirtualStateSlot instance")
        validated_host = _validate_loopback_host(host)
        if isinstance(port, bool) or not isinstance(port, int) or port < 0 or port > 65535:
            raise ValueError(f"port must be an int in 0..65535; got {port!r}")
        if auth_token is not None and not isinstance(auth_token, str):
            raise TypeError("auth_token must be a string or None")
        if access_mode not in VALID_ACCESS_MODES:
            raise ValueError(
                f"access_mode must be one of {sorted(VALID_ACCESS_MODES)}; got {access_mode!r}"
            )

        self.event_bridge = event_bridge
        if event_bridge is not None:
            event_bridge.protect_secret(auth_token)
        self._clients = set()
        self._clients_lock = threading.Lock()
        self._slot = slot
        self._host = validated_host
        self._requested_port = port
        self._bound_port: int | None = None
        self._auth_token = auth_token if auth_token else None
        self._access_mode = access_mode
        self._auto_announce = bool(auto_announce)
        self._discovery: SlotDiscoveryRegistry | None = (
            SlotDiscoveryRegistry(home) if self._auto_announce else None
        )
        self._lock = threading.Lock()
        self._server: _LoopbackTCPServer | None = None
        self._thread: threading.Thread | None = None

    @property
    def slot(self) -> LiveStateSlot:
        return self._slot

    @property
    def access_mode(self) -> str:
        return self._access_mode

    @property
    def host(self) -> str:
        return self._host

    @property
    def port(self) -> int:
        if self._bound_port is None:
            return self._requested_port
        return self._bound_port

    @property
    def endpoint(self) -> str:
        port = self.port
        if self._host == "::1":
            return f"[::1]:{port}"
        return f"{self._host}:{port}"

    @property
    def is_running(self) -> bool:
        return self._server is not None and self._thread is not None and self._thread.is_alive()

    def start(self) -> Self:
        """Start the loopback server in a background daemon thread (idempotent)."""
        if (self._access_mode == 'mutable' or self.event_bridge is not None) and not (self._auth_token or '').strip():
            raise ValueError('writable or approval-capable JRP listener requires auth_token')
        if self.is_running:
            return self
        ipv6 = self._host == "::1"
        tcp_server = _LoopbackTCPServer(
            (self._host, self._requested_port),
            _JrpRequestHandler,
            jrp_server=self,
            ipv6=ipv6,
        )
        self._bound_port = int(tcp_server.server_address[1])
        self._server = tcp_server
        thread = threading.Thread(
            target=tcp_server.serve_forever,
            kwargs={"poll_interval": 0.05},
            name=f"jrp-slot-{self._slot.slot_id}",
            daemon=True,
        )
        self._thread = thread
        thread.start()
        if self._discovery is not None:
            self._discovery.announce(
                self._slot.slot_id,
                self._slot.app_name,
                self.endpoint,
                auth_required=self._auth_token is not None,
                access_mode=self._access_mode,
            )
        return self

    def stop(self) -> None:
        """Stop the loopback server and release its socket (idempotent)."""
        server = self._server
        thread = self._thread
        self._server = None
        self._thread = None
        if self._discovery is not None:
            self._discovery.withdraw(self._slot.slot_id)
        with self._clients_lock:
            for client in tuple(self._clients):
                client.disconnect()
        if server is not None:
            server.shutdown()
            server.server_close()
        if thread is not None and thread.is_alive():
            thread.join(timeout=2.0)
        close_fn = getattr(self._slot, "close", None)
        if callable(close_fn):
            close_fn()

    def __enter__(self) -> Self:
        return self.start()

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.stop()

    def _check_auth(self, request: Mapping[str, Any], params: Mapping[str, Any]) -> bool:
        if self._auth_token is None:
            return True
        provided = request.get("auth_token")
        if provided is None:
            provided = request.get("token")
        if provided is None:
            provided = params.get("auth_token")
        if provided is None:
            provided = params.get("token")
        if not isinstance(provided, str):
            return False
        return hmac.compare_digest(provided.encode('utf-8', 'surrogatepass'),
                                   self._auth_token.encode('utf-8', 'surrogatepass'))

    def _handle_raw_line(self, raw_line: bytes, connection=None) -> dict[str, Any] | None:
        try:
            payload = parse_json_bounded(raw_line)
        except (UnicodeDecodeError, UnicodeEncodeError, json.JSONDecodeError, ValueError, RecursionError) as exc:
            return _make_error_response(None, -32700, f"Parse error: {exc}")

        if not isinstance(payload, Mapping):
            return _make_error_response(None, -32600, "Invalid Request: expected JSON object")

        req_id = payload.get("id")
        if payload.get("jsonrpc") != "2.0":
            return _make_error_response(req_id, -32600, "Invalid Request: jsonrpc must be '2.0'")

        method = payload.get("method")
        if not isinstance(method, str) or not method:
            return _make_error_response(req_id, -32600, "Invalid Request: method must be a string")

        params = payload.get("params", {})
        if params is None:
            params = {}
        if not isinstance(params, Mapping):
            return _make_error_response(req_id, -32602, "Invalid params: expected JSON object")

        if not self._check_auth(payload, params):
            return _make_error_response(req_id, -32001, "Unauthorized: invalid or missing auth_token")

        if method not in JRP_METHODS:
            return _make_error_response(req_id, -32601, f"Method not found: {method}")

        try:
            result = self._dispatch(method, params)
            if method == 'jrp.listen' and connection is not None:
                connection.subscription = (params['run_id'], result['cursor'])
        except RevisionConflictError as exc:
            return _make_error_response(
                req_id,
                -32002,
                str(exc),
                data={
                    "expected_rev": exc.expected_rev,
                    "actual_rev": exc.actual_rev,
                    "slot_id": exc.slot_id,
                },
            )
        except ReadOnlyAddressError as exc:
            return _make_error_response(req_id, -32004, str(exc))
        except ObjectAddressError as exc:
            return _make_error_response(req_id, -32003, str(exc))
        except (ValueError, TypeError, KeyError) as exc:
            return _make_error_response(req_id, -32602, f"Invalid params: {exc}")
        except Exception as exc:  # pragma: no cover - defensive fallback
            return _make_error_response(req_id, -32603, f"Internal error: {exc}")

        if req_id is None and "id" not in payload:
            return None
        if method in _RUN_METHODS:
            result = _redact_run(result, self._auth_token)
        return _make_result_response(req_id, result)

    def _dispatch(self, method: str, params: Mapping[str, Any]) -> dict[str, Any]:
        if method in _RUN_METHODS:
            if self.event_bridge is None:
                raise ValueError('run event bridge is not configured')
            bridge = self.event_bridge
            if method == 'jrp.snapshot':
                return bridge.snapshot(params['run_id'])
            if method == 'jrp.respond':
                return bridge.respond(params['run_id'], params['decision_id'],
                                      params['expected_revision'], params['answer'])
            after = params.get('after')
            with bridge.changed:
                bridge.events_after(params['run_id'], after)  # validate before subscribing
                return {'cursor': after if after is not None else bridge.snapshot(params['run_id'])['cursor']}
        if self._access_mode == "inspect_only":
            if method in JRP_WRITE_METHODS:
                raise ReadOnlyAddressError(
                    f"Slot {self._slot.slot_id!r} is in inspect_only mode; {method} is forbidden"
                )
            if method == "jrp.heap_find" and (
                str(params.get("mount_prefix", "")).strip() or hasattr(self._slot, "_session")
            ):
                raise ReadOnlyAddressError(
                    f"Slot {self._slot.slot_id!r} is in inspect_only mode; heap mounting is forbidden"
                )
            if method == "jrp.scan_first" and (
                str(params.get("mount_prefix", "")).strip()
                or str(params.get("include_heap_class", "")).strip()
            ):
                raise ReadOnlyAddressError(
                    f"Slot {self._slot.slot_id!r} is in inspect_only mode; heap mounting is forbidden"
                )

        if method in {"jrp.mutate", "jrp.undo", "jrp.redo", "jrp.commit", "jrp.register_entry"}:
            if "expected_rev" in params and type(params["expected_rev"]) is not int:
                raise RevisionConflictError(params["expected_rev"], self._slot.rev, self._slot.slot_id)

        with self._lock:
            if method == "jrp.handshake":
                # Run decisions belong to the bridge, independently of slot access_mode.
                methods = JRP_METHODS
                if self.event_bridge is None:
                    methods = methods - _RUN_METHODS
                elif self.event_bridge.readonly:
                    methods = methods - {"jrp.respond"}
                return {
                    "protocol": "JRP",
                    "version": JRP_VERSION,
                    "slot_id": self._slot.slot_id,
                    "app_name": self._slot.app_name,
                    "rev": self._slot.rev,
                    "methods": sorted(methods),
                    "auth_required": self._auth_token is not None,
                    "access_mode": self._access_mode,
                    "inspect_only": self._access_mode == "inspect_only",
                    "capabilities": {
                        "inspect_batch": True, "dry_run": True, "strict_expected_rev": True,
                        "expected_rev_required": False,
                        "commit_mode": getattr(self._slot, "commit_mode", "none"),
                        "root_kind": "snapshot", "path_mode": "indexed", "rev_scope": "slot",
                    },
                }
            if method == "jrp.table":
                return {
                    "slot_id": self._slot.slot_id,
                    "app_name": self._slot.app_name,
                    "rev": self._slot.rev,
                    "table": self._slot.table,
                }
            if method == "jrp.inspect":
                path = params.get("path") if "path" in params else params.get("address", ".")
                return self._slot.inspect(path=path)
            if method == "jrp.inspect_batch":
                paths = params.get("paths", ())
                return self._slot.inspect_many(paths)
            if method == "jrp.heap_find":
                return self._slot.find_heap_instances(
                    str(params.get("class_name", "")),
                    module_filter=str(params.get("module_filter", "")),
                    max_results=int(params.get("max_results", 20)),
                    mount_prefix=str(params.get("mount_prefix", "")),
                )
            if method == "jrp.scan_first":
                scan_kwargs: dict[str, Any] = {
                    "min_value": params.get("min_value"),
                    "max_value": params.get("max_value"),
                    "value_type": params.get("value_type"),
                    "include_heap_class": str(params.get("include_heap_class", "")),
                    "module_filter": str(params.get("module_filter", "")),
                    "mount_prefix": str(params.get("mount_prefix", "")),
                    "max_depth": int(params.get("max_depth", 8)),
                    "max_results": int(params.get("max_results", 200)),
                    "tolerance": float(params.get("tolerance", 1e-6)),
                }
                if "value" in params:
                    scan_kwargs["value"] = params["value"]
                return self._slot.scan_first(**scan_kwargs)
            if method == "jrp.scan_next":
                next_kwargs: dict[str, Any] = {
                    "tolerance": float(params.get("tolerance", 1e-6)),
                }
                if "value" in params:
                    next_kwargs["value"] = params["value"]
                return self._slot.scan_next(str(params.get("mode", "exact")), **next_kwargs)
            if method == "jrp.scan_reset":
                return self._slot.scan_reset()
            if method == "jrp.trace_start":
                watch_paths = tuple(params.get("watch_paths", ()) or ())
                max_events = int(params.get("max_events", 200))
                if "target_path" in params or hasattr(self._slot, "_session"):
                    return self._slot.trace_start(
                        target_path=str(params.get("target_path", ".")),
                        watch_paths=watch_paths,
                        max_events=max_events,
                    )
                return self._slot.trace_start(
                    watch_paths=watch_paths,
                    module_filter=str(params.get("module_filter", "")),
                    max_events=max_events,
                    duration_sec=float(params.get("duration_sec", 5.0)),
                )
            if method == "jrp.trace_stop":
                return self._slot.trace_stop()
            if method == "jrp.mutate":
                path = params.get("path") if "path" in params else params.get("address", "")
                mutate_kwargs: dict[str, Any] = {
                    "path": path,
                    "command": params.get("command", ""),
                    "args": params.get("args"),
                    "expected_rev": params.get("expected_rev"),
                    "dry_run": bool(params.get("dry_run", False)),
                }
                if "value" in params:
                    mutate_kwargs["value"] = params["value"]
                if "effect" in params:
                    mutate_kwargs["effect"] = params["effect"]
                return self._slot.mutate(**mutate_kwargs)
            if method in {"jrp.undo", "jrp.redo", "jrp.commit"}:
                return _run_revision_checked(self._slot, method[4:], params.get("expected_rev"))
            if method == "jrp.register_entry":
                entry = params.get("entry")
                if entry is None:
                    entry = {
                        k: v
                        for k, v in params.items()
                        if k not in ("auth_token", "token", "expected_rev")
                    }
                return _run_revision_checked(self._slot, "register_table_entry", params.get("expected_rev"), entry)
            if method == "jrp.freeze":
                path = params.get("path") if "path" in params else params.get("address", "")
                freeze_kwargs: dict[str, Any] = {
                    "min_value": params.get("min_value"),
                    "max_value": params.get("max_value"),
                    "interval_ms": _resolve_interval_ms(params, 50),
                    "rule_id": str(params.get("rule_id", "")),
                }
                if "value" in params:
                    freeze_kwargs["value"] = params["value"]
                return self._slot.freeze(path, **freeze_kwargs)
            if method == "jrp.unfreeze":
                key = params.get("rule_id") or params.get("path") or params.get("rule_id_or_path", "")
                return self._slot.unfreeze(str(key))
            if method == "jrp.watch":
                watch_path, op, threshold, watch_kwargs = _extract_watch_call(params)
                return self._slot.watch(watch_path, op, threshold, **watch_kwargs)
            if method == "jrp.unwatch":
                return self._slot.unwatch(str(params.get("rule_id", "")))
            if method == "jrp.rules":
                return self._slot.list_rules()
        raise ValueError(f"Unhandled method: {method}")


def mount_reality_slot(
    root: Any,
    *,
    app_name: str = "app",
    port: int = 0,
    auth_token: str | None = None,
    table: Mapping[str, Any] | None = None,
    slot_id: str | None = None,
    host: str = "127.0.0.1",
    commit_hook: Callable[[Any], Any] | None = None,
    history_hooks: Mapping[str, Callable[[Any, str], bool]] | None = None,
    max_history: int = 50,
    start: bool = True,
    home: str | Path | None = None,
    auto_announce: bool = True,
    access_mode: str = "mutable",
) -> JrpSlotServer:
    """Convenience 1-call helper for host apps to mount a LiveStateSlot over JRP/1.1."""
    if isinstance(root, LiveStateSlot):
        if history_hooks is not None:
            raise ValueError("Configure history_hooks on the existing LiveStateSlot")
        slot = root
    else:
        slot = LiveStateSlot(
            slot_id or app_name,
            root,
            app_name=app_name,
            table=table,
            max_history=max_history,
            commit_hook=commit_hook,
            history_hooks=history_hooks,
        )
    server = JrpSlotServer(
        slot,
        host=host,
        port=port,
        auth_token=auth_token,
        home=home,
        auto_announce=auto_announce,
        access_mode=access_mode,
    )
    if start:
        server.start()
    return server


def _redact_auth(value, token, *, text_scope=True):
    if isinstance(value, str):
        if not text_scope:
            if token and '\x1b' in value:
                from jizaihou.signal.sanitizer import _ANSI

                visible = _ANSI.sub('', value)
                if token in visible:
                    value = visible
            return value.replace(token, '[redacted]') if token else value
        from jizaihou.signal.sanitizer import SignalSanitizer

        text = SignalSanitizer(extra_secrets=(token,) if token else (), strip_ansi=True).sanitize_text(value)
        return text.replace('[REDACTED]', '[redacted]') if text != value else text
    if isinstance(value, Mapping):
        return {_redact_auth(k, token, text_scope=text_scope): _redact_auth(v, token, text_scope=text_scope)
                for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_redact_auth(v, token, text_scope=text_scope) for v in value]
    return value


_RUN_TEXT_FIELDS = frozenset({'summary', 'message', 'text', 'detail', 'line', 'error', 'prompt',
                             'progress', 'waiting_reason', 'last_action', 'needs_user',
                             'log_tail', 'signal_sketch'})


def _redact_run(value, token, field=None):
    if isinstance(value, Mapping):
        return {_redact_auth(k, token, text_scope=False): _redact_run(v, token, k) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_redact_run(v, token, field) for v in value]
    return _redact_auth(value, token, text_scope=field in _RUN_TEXT_FIELDS)


def _raise_jrp_error(err, auth_token):
    if isinstance(err, Mapping):
        raw_code = err.get('code', -32603)
        raise JrpProtocolError(raw_code if type(raw_code) is int else -32603,
                               _redact_auth(str(err.get('message', 'Unknown JRP error')), auth_token),
                               _redact_auth(err.get('data'), auth_token))
    raise JrpProtocolError(-32603, _redact_auth(str(err), auth_token))


class JrpLoopbackClient:
    """Loopback-only NDJSON JSON-RPC 2.0 client for JRP/1.1 slots (SSRF-hardened)."""

    def __init__(self, *, timeout: float = 5.0) -> None:
        if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or timeout <= 0:
            raise ValueError("timeout must be a positive number")
        self._timeout = float(timeout)
        self._req_counter = 0
        self._counter_lock = threading.Lock()
        self._read_modes: dict[str, tuple[float, bool]] = {}

    @property
    def timeout(self) -> float:
        return self._timeout

    def _next_id(self) -> int:
        with self._counter_lock:
            self._req_counter += 1
            return self._req_counter

    def call(
        self,
        endpoint: str,
        method: str,
        params: Mapping[str, Any] | None = None,
        *,
        auth_token: str | None = None,
    ) -> dict[str, Any]:
        """Send a single JRP/1.1 JSON-RPC 2.0 request to a loopback endpoint."""
        host, port = parse_loopback_endpoint(endpoint)
        req_id = self._next_id()
        payload: dict[str, Any] = {
            "jsonrpc": "2.0",
            "id": req_id,
            "method": method,
            "params": dict(params) if params is not None else {},
        }
        if auth_token is not None:
            payload["auth_token"] = auth_token

        wire = (json.dumps(payload, ensure_ascii=False) + "\n").encode("utf-8")

        with socket.create_connection((host, port), timeout=self._timeout) as sock:
            sock.settimeout(self._timeout)
            sock.sendall(wire)
            with sock.makefile("rb") as rfile:
                raw_response = rfile.readline(_MAX_LINE_BYTES + 1)

        if not raw_response:
            raise JrpProtocolError(-32603, "Empty response from JRP server")
        if len(raw_response) > _MAX_LINE_BYTES:
            raise JrpProtocolError(-32603, "Response exceeds maximum line size")
        if not raw_response.endswith(b"\n"):
            raise JrpProtocolError(-32603, "Incomplete JRP response frame")

        try:
            response = json.loads(raw_response.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise JrpProtocolError(-32700, 'Malformed JSON response') from None

        if (not isinstance(response, Mapping) or response.get("jsonrpc") != "2.0"
                or type(response.get("id")) is not int or response["id"] != req_id
                or ("result" in response) == ("error" in response)):
            raise JrpProtocolError(-32603, "Invalid or mismatched JSON-RPC response")
        if "error" in response:
            _raise_jrp_error(response['error'], auth_token)

        result = response.get("result")
        if method in _RUN_METHODS:
            result = _redact_run(result, auth_token)
        else:
            result = _redact_auth(result, auth_token, text_scope=False)
        if not isinstance(result, dict):
            return {"value": result}
        return result

    def handshake(self, endpoint: str, *, auth_token: str | None = None) -> dict[str, Any]:
        hello = self.call(endpoint, "jrp.handshake", {}, auth_token=auth_token)
        # Keep a bounded hint about addressing only. Every read still goes to the
        # host with the caller's credentials and fetches a fresh publication.
        with self._counter_lock:
            if len(self._read_modes) >= 64 and endpoint not in self._read_modes:
                self._read_modes.pop(next(iter(self._read_modes)))
            self._read_modes[endpoint] = (time.monotonic() + 5, _root_snapshot_only(hello))
        return hello

    def read_state(self, endpoint: str, method: str, params: Mapping[str, Any], *,
                   auth_token: str | None = None) -> dict[str, Any]:
        """Tier 0 field reads. The low-level inspect methods remain exact wire calls."""
        if method not in ("jrp.inspect", "jrp.inspect_batch"):
            raise ValueError("Expected an inspect method")
        single = method == "jrp.inspect"
        path = params.get("path", params.get("address", "."))
        if single and path == ".":
            return self.call(endpoint, method, params, auth_token=auth_token)
        with self._counter_lock:
            expires, via_root = self._read_modes.get(endpoint, (0, False))
        if expires <= time.monotonic():
            via_root = _root_snapshot_only(self.handshake(endpoint, auth_token=auth_token))
        if not via_root:
            return self.call(endpoint, method, params, auth_token=auth_token)
        paths = [path] if single else params.get("paths")
        if not isinstance(paths, (list, tuple)) or not all(isinstance(p, str) for p in paths):
            raise ValueError("Expected a list of paths")
        snapshot = self.inspect(endpoint, ".", auth_token=auth_token)
        return _project_snapshot(snapshot, paths, single=single)

    def run_snapshot(self, endpoint, run_id, *, auth_token=None) -> dict[str, Any]:
        return self.call(endpoint, 'jrp.snapshot', dict(run_id=run_id), auth_token=auth_token)

    def run_respond(self, endpoint, run_id, decision_id, expected_revision, answer, *, auth_token=None) -> dict[str, Any]:
        return self.call(endpoint, 'jrp.respond', dict(run_id=run_id, decision_id=decision_id,
                         expected_revision=expected_revision, answer=answer), auth_token=auth_token)

    def iter_run_events(self, endpoint, run_id, *, after=None, auth_token=None, max_events=None, stop_on_terminal=True):
        from .run_events import TERMINAL_STATES

        if max_events is not None and (type(max_events) is not int or max_events < 0):
            raise ValueError('max_events must be a non-negative integer or None')
        if max_events == 0:
            return
        host, port = parse_loopback_endpoint(endpoint)
        request = dict(jsonrpc='2.0', id=self._next_id(), method='jrp.listen',
                       params=dict(run_id=run_id, after=after), auth_token=auth_token)
        with socket.create_connection((host, port), timeout=self._timeout) as sock:
            sock.sendall((json.dumps(request) + '\n').encode('utf-8'))
            with sock.makefile('rb') as stream:
                count = 0
                while True:
                    raw = stream.readline(_MAX_LINE_BYTES + 1)
                    if not raw:
                        return
                    if len(raw) > _MAX_LINE_BYTES:
                        raise JrpProtocolError(-32603, 'Event frame exceeds maximum line size')
                    try:
                        frame = json.loads(raw.decode('utf-8'))
                    except (UnicodeDecodeError, json.JSONDecodeError):
                        raise JrpProtocolError(-32700, 'Malformed event frame') from None
                    if not isinstance(frame, dict):
                        raise JrpProtocolError(-32603, 'Run subscription rejected or invalid frame')
                    if 'error' in frame and frame['error'] is not None:
                        _raise_jrp_error(frame['error'], auth_token)
                    if frame.get('method') != 'jrp.event':
                        if frame.get('id') != request['id'] or not isinstance(frame.get('result'), dict):
                            raise JrpProtocolError(-32603, 'Invalid subscription response')
                        sock.settimeout(None)
                        continue
                    event = frame.get('params')
                    if not isinstance(event, dict):
                        raise JrpProtocolError(-32603, 'Invalid run event')
                    if event.get('kind') == 'resync_required':
                        event['snapshot'] = self.run_snapshot(endpoint, run_id, auth_token=auth_token)
                    yield _redact_run(event, auth_token)
                    count += 1
                    if ((max_events is not None and count >= max_events) or
                            (stop_on_terminal and event.get('state', event['snapshot'].get('state') if isinstance(event.get('snapshot'), Mapping) else None) in TERMINAL_STATES)):
                        return

    def table(self, endpoint: str, *, auth_token: str | None = None) -> dict[str, Any]:
        return self.call(endpoint, "jrp.table", {}, auth_token=auth_token)

    def inspect(
        self,
        endpoint: str,
        path: str = ".",
        *,
        auth_token: str | None = None,
    ) -> dict[str, Any]:
        return self.call(endpoint, "jrp.inspect", {"path": path}, auth_token=auth_token)

    def inspect_batch(
        self,
        endpoint: str,
        paths: Sequence[str],
        *,
        auth_token: str | None = None,
    ) -> dict[str, Any]:
        return self.call(
            endpoint,
            "jrp.inspect_batch",
            {"paths": list(paths)},
            auth_token=auth_token,
        )

    def heap_find(
        self,
        endpoint: str,
        class_name: str,
        *,
        module_filter: str = "",
        max_results: int = 20,
        mount_prefix: str = "",
        auth_token: str | None = None,
    ) -> dict[str, Any]:
        params: dict[str, Any] = {
            "class_name": class_name,
            "module_filter": module_filter,
            "max_results": max_results,
            "mount_prefix": mount_prefix,
        }
        return self.call(endpoint, "jrp.heap_find", params, auth_token=auth_token)

    def scan_first(
        self,
        endpoint: str,
        *,
        value: Any = _UNSET,
        min_value: int | float | None = None,
        max_value: int | float | None = None,
        value_type: str | None = None,
        include_heap_class: str = "",
        module_filter: str = "",
        mount_prefix: str = "",
        max_depth: int = 8,
        max_results: int = 200,
        tolerance: float = 1e-6,
        auth_token: str | None = None,
    ) -> dict[str, Any]:
        params: dict[str, Any] = {
            "include_heap_class": include_heap_class,
            "module_filter": module_filter,
            "mount_prefix": mount_prefix,
            "max_depth": max_depth,
            "max_results": max_results,
            "tolerance": tolerance,
        }
        if value is not _UNSET:
            params["value"] = value
        if min_value is not None:
            params["min_value"] = min_value
        if max_value is not None:
            params["max_value"] = max_value
        if value_type is not None:
            params["value_type"] = value_type
        return self.call(endpoint, "jrp.scan_first", params, auth_token=auth_token)

    def scan_next(
        self,
        endpoint: str,
        mode: str = "exact",
        *,
        value: Any = _UNSET,
        tolerance: float = 1e-6,
        auth_token: str | None = None,
    ) -> dict[str, Any]:
        params: dict[str, Any] = {
            "mode": mode,
            "tolerance": tolerance,
        }
        if value is not _UNSET:
            params["value"] = value
        return self.call(endpoint, "jrp.scan_next", params, auth_token=auth_token)

    def scan_reset(
        self,
        endpoint: str,
        *,
        auth_token: str | None = None,
    ) -> dict[str, Any]:
        return self.call(endpoint, "jrp.scan_reset", {}, auth_token=auth_token)

    def trace_start(
        self,
        endpoint: str,
        *,
        watch_paths: Sequence[str] = (),
        module_filter: str = "",
        max_events: int = 200,
        duration_sec: float = 5.0,
        target_path: str | None = None,
        auth_token: str | None = None,
    ) -> dict[str, Any]:
        params: dict[str, Any] = {
            "watch_paths": list(watch_paths),
            "module_filter": module_filter,
            "max_events": max_events,
            "duration_sec": duration_sec,
        }
        if target_path is not None:
            params["target_path"] = target_path
        return self.call(endpoint, "jrp.trace_start", params, auth_token=auth_token)

    def trace_stop(
        self,
        endpoint: str,
        *,
        auth_token: str | None = None,
    ) -> dict[str, Any]:
        return self.call(endpoint, "jrp.trace_stop", {}, auth_token=auth_token)

    def mutate(
        self,
        endpoint: str,
        *,
        path: str = "",
        value: Any = _UNSET,
        command: str = "",
        args: Mapping[str, Any] | None = None,
        expected_rev: int | None = None,
        dry_run: bool = False,
        effect: str | None = None,
        auth_token: str | None = None,
    ) -> dict[str, Any]:
        params: dict[str, Any] = {
            "path": path,
            "command": command,
            "dry_run": dry_run,
        }
        if value is not _UNSET:
            params["value"] = value
        if args is not None:
            params["args"] = dict(args)
        if expected_rev is not None:
            params["expected_rev"] = expected_rev
        if effect is not None:
            params["effect"] = effect
        return self.call(endpoint, "jrp.mutate", params, auth_token=auth_token)

    def undo(self, endpoint: str, *, expected_rev: int | None = None, auth_token: str | None = None) -> dict[str, Any]:
        params = {} if expected_rev is None else {"expected_rev": expected_rev}
        return self.call(endpoint, "jrp.undo", params, auth_token=auth_token)

    def redo(self, endpoint: str, *, expected_rev: int | None = None, auth_token: str | None = None) -> dict[str, Any]:
        params = {} if expected_rev is None else {"expected_rev": expected_rev}
        return self.call(endpoint, "jrp.redo", params, auth_token=auth_token)

    def commit(self, endpoint: str, *, expected_rev: int | None = None, auth_token: str | None = None) -> dict[str, Any]:
        params = {} if expected_rev is None else {"expected_rev": expected_rev}
        return self.call(endpoint, "jrp.commit", params, auth_token=auth_token)

    def register_entry(
        self,
        endpoint: str,
        entry: Mapping[str, Any],
        *,
        expected_rev: int | None = None,
        auth_token: str | None = None,
    ) -> dict[str, Any]:
        params: dict[str, Any] = {"entry": dict(entry)}
        if expected_rev is not None:
            params["expected_rev"] = expected_rev
        return self.call(endpoint, "jrp.register_entry", params, auth_token=auth_token)

    def freeze(
        self,
        endpoint: str,
        path: str,
        *,
        value: Any = _UNSET,
        min_value: float | None = None,
        max_value: float | None = None,
        interval_ms: int = 50,
        rule_id: str = "",
        auth_token: str | None = None,
    ) -> dict[str, Any]:
        params: dict[str, Any] = {
            "path": path,
            "interval_ms": interval_ms,
        }
        if value is not _UNSET:
            params["value"] = value
        if min_value is not None:
            params["min_value"] = min_value
        if max_value is not None:
            params["max_value"] = max_value
        if rule_id:
            params["rule_id"] = rule_id
        return self.call(endpoint, "jrp.freeze", params, auth_token=auth_token)

    def unfreeze(
        self,
        endpoint: str,
        rule_id_or_path: str,
        *,
        auth_token: str | None = None,
    ) -> dict[str, Any]:
        return self.call(
            endpoint,
            "jrp.unfreeze",
            {"rule_id_or_path": rule_id_or_path},
            auth_token=auth_token,
        )

    def watch(
        self,
        endpoint: str,
        watch_path: str,
        op: str,
        threshold: Any,
        *,
        action_path: str = "",
        action_value: Any = _UNSET,
        action_command: str = "",
        action_args: Mapping[str, Any] | None = None,
        interval_ms: int = 50,
        cooldown_sec: float = 0.0,
        max_triggers: int | None = None,
        rule_id: str = "",
        auth_token: str | None = None,
    ) -> dict[str, Any]:
        params: dict[str, Any] = {
            "watch_path": watch_path,
            "op": op,
            "threshold": threshold,
            "interval_ms": interval_ms,
            "cooldown_sec": cooldown_sec,
        }
        if action_path:
            params["action_path"] = action_path
        if action_value is not _UNSET:
            params["action_value"] = action_value
        if action_command:
            params["action_command"] = action_command
        if action_args is not None:
            params["action_args"] = dict(action_args)
        if max_triggers is not None:
            params["max_triggers"] = max_triggers
        if rule_id:
            params["rule_id"] = rule_id
        return self.call(endpoint, "jrp.watch", params, auth_token=auth_token)

    def unwatch(
        self,
        endpoint: str,
        rule_id: str,
        *,
        auth_token: str | None = None,
    ) -> dict[str, Any]:
        return self.call(
            endpoint,
            "jrp.unwatch",
            {"rule_id": rule_id},
            auth_token=auth_token,
        )

    def rules(
        self,
        endpoint: str,
        *,
        auth_token: str | None = None,
    ) -> dict[str, Any]:
        return self.call(endpoint, "jrp.rules", {}, auth_token=auth_token)


def _root_snapshot_only(hello: Mapping[str, Any]) -> bool:
    caps, methods = hello.get("capabilities"), hello.get("methods")
    return (isinstance(caps, Mapping) and caps.get("root_kind") == "snapshot"
            and caps.get("path_mode") == "root" and isinstance(methods, list) and "jrp.inspect" in methods)


def _snapshot_value(root: Any, path: str) -> Any:
    """Walk only public JSON keys and nonnegative array indices, never Python attributes."""
    if path == ".":
        return root
    value, pos = root, 0
    for part in re.finditer(r"(?:^|\.)([^.\[\]]+)|\[([0-9]+)\]", path):
        key, index = part.groups()
        if part.start() != pos:
            break
        if key is not None:
            if key.startswith(("_", "@")) or not isinstance(value, dict) or key not in value:
                break
            value = value[key]
        else:
            if not isinstance(value, list) or len(index) > 18 or int(index) >= len(value):
                break
            value = value[int(index)]
        pos = part.end()
    if not pos or pos != len(path):
        raise ObjectAddressError(f"Path not available in snapshot: {path}")
    return value


def _project_snapshot(snapshot: Mapping[str, Any], paths: Sequence[str], *, single: bool) -> dict[str, Any]:
    rev = snapshot.get("rev")
    if (snapshot.get("path") != "." or "value" not in snapshot or type(rev) is not int or rev < 0
            or type(snapshot.get("truncated", False)) is not bool):
        raise JrpProtocolError(-32603, "Invalid root snapshot")
    result = {"rev": rev, "read_source": "snapshot"}
    if snapshot.get("truncated"):
        result["truncated"] = True
    if single:
        try:
            return dict(result, path=paths[0], value=_snapshot_value(snapshot["value"], paths[0]))
        except ObjectAddressError as exc:
            raise JrpProtocolError(-32003, str(exc)) from exc
    values, errors = {}, {}
    for path in paths:
        try:
            values[path] = _snapshot_value(snapshot["value"], path)
        except ObjectAddressError as exc:
            errors[path] = str(exc)
    return dict(result, values=values, errors=errors)


def _write_failure(exc: Exception) -> dict[str, Any]:
    """Only a known refusal proves that a host write never started."""
    code = exc.code if isinstance(exc, JrpProtocolError) else None
    if isinstance(exc, RevisionConflictError) or code == -32002:
        state, reason = "not_started", "rev_conflict"
    elif isinstance(exc, ReadOnlyAddressError) or code == -32004:
        state, reason = "not_started", "readonly_reject"
    elif code == -32001:
        state, reason = "not_started", "auth_failed"
    elif isinstance(exc, ObjectAddressError) or code in (-32003, -32601, -32602):
        state, reason = "failed", "jrp_write_rejected"
    else:
        state, reason = "outcome_unknown", "jrp_write_unconfirmed"
    return execution_outcome_meta(state, retryable=False, fallback_allowed=False, reason_code=reason)


class Tier0RealityProtocolDriver:
    """Tier 0 ChannelDriver routing state_* intents to in-memory LiveStateSlots or JRP/1.1 endpoints."""

    def __init__(
        self,
        slots: MutableMapping[str, LiveStateSlot] | None = None,
        client: JrpLoopbackClient | None = None,
        discovery: SlotDiscoveryRegistry | None = None,
    ) -> None:
        self._slots: MutableMapping[str, LiveStateSlot] = {} if slots is None else slots
        self._client = JrpLoopbackClient() if client is None else client
        self._discovery = SlotDiscoveryRegistry() if discovery is None else discovery

    @property
    def name(self) -> str:
        return "tier0_reality_protocol"

    @property
    def tier(self) -> ChannelTier:
        return ChannelTier.TIER_0_PROGRAMMATIC

    @property
    def slots(self) -> MutableMapping[str, LiveStateSlot]:
        return self._slots

    def register_slot(self, slot: LiveStateSlot) -> None:
        self._slots[slot.slot_id] = slot

    def unregister_slot(self, slot_id: str) -> LiveStateSlot | None:
        return self._slots.pop(slot_id, None)

    def supports(self, intent: ActionIntent) -> bool:
        return intent.operation in STATE_OPERATIONS

    def execute(self, intent: ActionIntent) -> ActionReceipt:
        started = time.perf_counter()
        if not self.supports(intent):
            return ActionReceipt(
                intent_id=intent.intent_id,
                ok=False,
                channel_used=self.tier,
                error=f"Unsupported operation for Tier0RealityProtocolDriver: {intent.operation}",
                elapsed_ms=(time.perf_counter() - started) * 1000.0,
            )

        params = dict(intent.params)
        slot = self._slots.get(intent.target) if intent.target else None
        write = _OPERATION_TO_METHOD[intent.operation] in JRP_WRITE_METHODS and not (
            intent.operation == "state_mutate" and params.get("dry_run") is True
        )

        try:
            if slot is not None:
                result = self._execute_local(slot, intent.operation, params)
            else:
                endpoint = params.get("endpoint")
                if not endpoint and _looks_like_endpoint(intent.target):
                    endpoint = intent.target
                if not endpoint and intent.target and self._discovery is not None:
                    endpoint = self._discovery.resolve_endpoint(intent.target)
                if not endpoint:
                    return ActionReceipt(
                        intent_id=intent.intent_id,
                        ok=False,
                        channel_used=self.tier,
                        error=f"Unknown state slot and no JRP endpoint provided for target {intent.target!r}",
                        elapsed_ms=(time.perf_counter() - started) * 1000.0,
                    )
                result = self._execute_remote(str(endpoint), intent.operation, params)
        except Exception as exc:
            # A local application hook can fail after performing its side effect.
            if not write and not isinstance(exc, (JrpProtocolError, RevisionConflictError, ValueError, TypeError, OSError)):
                raise
            return ActionReceipt(
                intent_id=intent.intent_id,
                ok=False,
                channel_used=self.tier,
                post_diff=_write_failure(exc) if write else None,
                error=str(exc),
                elapsed_ms=(time.perf_counter() - started) * 1000.0,
            )

        elapsed_ms = (time.perf_counter() - started) * 1000.0
        ok = bool(result.get("ok", True))
        error = None if ok else str(result.get("error") or "State operation failed")
        post_diff = _extract_post_diff(result)
        if write:
            post_diff = post_diff or {}
            post_diff.update(execution_outcome_meta(
                "completed" if ok else "failed", retryable=False, fallback_allowed=False,
                reason_code="jrp_write_completed" if ok else "jrp_write_rejected",
            ))

        return ActionReceipt(
            intent_id=intent.intent_id,
            ok=ok,
            channel_used=self.tier,
            output=result,
            post_diff=post_diff,
            error=error,
            elapsed_ms=elapsed_ms,
        )

    def _execute_local(
        self,
        slot: LiveStateSlot,
        operation: str,
        params: Mapping[str, Any],
    ) -> dict[str, Any]:
        if operation == "state_table":
            return {
                "slot_id": slot.slot_id,
                "app_name": slot.app_name,
                "rev": slot.rev,
                "table": slot.table,
            }
        if operation == "state_inspect":
            return slot.inspect(path=params.get("path", "."))
        if operation == "state_inspect_batch":
            return slot.inspect_many(params.get("paths", ()))
        if operation == "state_heap_find":
            return slot.find_heap_instances(
                str(params.get("class_name", "")),
                module_filter=str(params.get("module_filter", "")),
                max_results=int(params.get("max_results", 20)),
                mount_prefix=str(params.get("mount_prefix", "")),
            )
        if operation == "state_scan_first":
            min_value = params.get("min_value")
            max_value = params.get("max_value")
            val_range = params.get("range")
            if isinstance(val_range, (list, tuple)) and len(val_range) == 2:
                if min_value is None:
                    min_value = val_range[0]
                if max_value is None:
                    max_value = val_range[1]
            if getattr(slot, "slot_type", "") == "native":
                mode = str(
                    params.get("mode")
                    or ("range" if (min_value is not None or max_value is not None) else "exact")
                )
                native_kwargs: dict[str, Any] = {
                    "value": params.get("value"),
                    "value_type": str(params.get("value_type") or "i32"),
                    "mode": mode,
                    "min_value": min_value,
                    "max_value": max_value,
                    "pattern": params.get("pattern"),
                    "alignment": params.get("alignment"),
                    "max_results": int(params.get("max_results", params.get("max_candidates", 5000))),
                    "writable_only": bool(params.get("writable_only", True)),
                }
                return slot.scan_first(**native_kwargs)
            scan_kwargs: dict[str, Any] = {
                "min_value": min_value,
                "max_value": max_value,
                "value_type": params.get("value_type"),
                "include_heap_class": str(params.get("include_heap_class", "")),
                "module_filter": str(params.get("module_filter", "")),
                "mount_prefix": str(params.get("mount_prefix", "")),
                "max_depth": int(params.get("max_depth", 8)),
                "max_results": int(params.get("max_results", 200)),
                "tolerance": float(params.get("tolerance", 1e-6)),
            }
            if "value" in params:
                scan_kwargs["value"] = params["value"]
            return slot.scan_first(**scan_kwargs)
        if operation == "state_scan_next":
            if getattr(slot, "slot_type", "") == "native":
                min_value = params.get("min_value")
                max_value = params.get("max_value")
                val_range = params.get("range")
                if isinstance(val_range, (list, tuple)) and len(val_range) == 2:
                    if min_value is None:
                        min_value = val_range[0]
                    if max_value is None:
                        max_value = val_range[1]
                mode = str(
                    params.get("mode")
                    or ("range" if (min_value is not None or max_value is not None) else "exact")
                )
                return slot.scan_next(
                    mode,
                    value=params.get("value"),
                    min_value=min_value,
                    max_value=max_value,
                    tolerance=float(params.get("tolerance", 1e-5)),
                )
            next_kwargs: dict[str, Any] = {
                "tolerance": float(params.get("tolerance", 1e-6)),
            }
            if "value" in params:
                next_kwargs["value"] = params["value"]
            return slot.scan_next(str(params.get("mode", "exact")), **next_kwargs)
        if operation == "state_scan_reset":
            return slot.scan_reset()
        if operation == "state_trace_start":
            watch_paths = tuple(params.get("watch_paths", ()) or ())
            max_events = int(params.get("max_events", 200))
            if "target_path" in params or hasattr(slot, "_session"):
                return slot.trace_start(
                    target_path=str(params.get("target_path", ".")),
                    watch_paths=watch_paths,
                    max_events=max_events,
                )
            return slot.trace_start(
                watch_paths=watch_paths,
                module_filter=str(params.get("module_filter", "")),
                max_events=max_events,
                duration_sec=float(params.get("duration_sec", 5.0)),
            )
        if operation == "state_trace_stop":
            return slot.trace_stop()
        if operation == "state_mutate":
            mutate_kwargs: dict[str, Any] = {
                "path": params.get("path", ""),
                "command": params.get("command", ""),
                "args": params.get("args"),
                "expected_rev": params.get("expected_rev"),
                "dry_run": bool(params.get("dry_run", False)),
            }
            if "value" in params:
                mutate_kwargs["value"] = params["value"]
            if "effect" in params:
                mutate_kwargs["effect"] = params["effect"]
            return slot.mutate(**mutate_kwargs)
        if operation in {"state_undo", "state_redo", "state_commit"}:
            return _run_revision_checked(slot, operation[6:], params.get("expected_rev"))
        if operation == "state_register_entry":
            entry = params.get("entry")
            if entry is None:
                entry = {k: v for k, v in params.items() if k not in ("endpoint", "auth_token", "expected_rev")}
            return _run_revision_checked(slot, "register_table_entry", params.get("expected_rev"), entry)
        if operation == "state_freeze":
            path = params.get("path") if "path" in params else params.get("address", "")
            freeze_kwargs: dict[str, Any] = {
                "min_value": params.get("min_value"),
                "max_value": params.get("max_value"),
                "interval_ms": _resolve_interval_ms(params, 50),
                "rule_id": str(params.get("rule_id", "")),
            }
            if "value" in params:
                freeze_kwargs["value"] = params["value"]
            return slot.freeze(str(path), **freeze_kwargs)
        if operation == "state_unfreeze":
            key = params.get("rule_id") or params.get("path") or params.get("rule_id_or_path", "")
            return slot.unfreeze(str(key))
        if operation == "state_watch":
            watch_path, op, threshold, watch_kwargs = _extract_watch_call(params)
            return slot.watch(watch_path, op, threshold, **watch_kwargs)
        if operation == "state_unwatch":
            return slot.unwatch(str(params.get("rule_id", "")))
        if operation == "state_rules":
            return slot.list_rules()
        raise ValueError(f"Unsupported state operation: {operation}")

    def _execute_remote(
        self,
        endpoint: str,
        operation: str,
        params: Mapping[str, Any],
    ) -> dict[str, Any]:
        method = _OPERATION_TO_METHOD[operation]
        auth_token = params.get("auth_token")
        rpc_params = {k: v for k, v in params.items() if k not in ("endpoint", "auth_token")}
        if method in ("jrp.inspect", "jrp.inspect_batch"):
            return self._client.read_state(endpoint, method, rpc_params, auth_token=auth_token)
        return self._client.call(endpoint, method, rpc_params, auth_token=auth_token)


def _extract_post_diff(result: Mapping[str, Any]) -> dict[str, Any] | None:
    post_diff: dict[str, Any] = {}
    if "rev" in result:
        post_diff["rev"] = result["rev"]
    if "diff" in result:
        post_diff["diff"] = result["diff"]
    return post_diff if post_diff else None


__all__ = [
    "JRP_METHODS",
    "JRP_VERSION",
    "JRP_WRITE_METHODS",
    "JrpLoopbackClient",
    "JrpProtocolError",
    "JrpSlotServer",
    "LOOPBACK_HOSTS",
    "STATE_OPERATIONS",
    "Tier0RealityProtocolDriver",
    "VALID_ACCESS_MODES",
    "mount_reality_slot",
    "parse_loopback_endpoint",
]
