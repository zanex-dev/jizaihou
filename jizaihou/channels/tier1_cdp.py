"""Tier 1 pure-stdlib loopback Chrome DevTools Protocol (CDP) client and driver."""

from __future__ import annotations

import base64
import hashlib
import http.client
import json
import os
import re
import socket
import struct
import time
from typing import Any
import urllib.parse

from jizaihou.channels.tier0_programmatic import _evaluate_duck_guard
from jizaihou.core.contracts import (
    ActionIntent,
    ActionReceipt,
    ChannelTier,
)

_WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
_LOOPBACK_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "localhost", "::1"})

SUPPORTED_CDP_OPERATIONS: frozenset[str] = frozenset(
    {
        "list_targets",
        "cdp_call",
        "evaluate_js",
        "get_compact_ax_tree",
        "dispatch_click",
        "insert_text",
    }
)


class CdpProtocolError(RuntimeError):
    """Raised on WebSocket handshake, framing, or CDP JSON-RPC errors."""


def _validate_loopback_host(host: str | None) -> str:
    if not host:
        raise ValueError("Host is required and must be a loopback address")
    normalized = host.strip().lower()
    if normalized not in _LOOPBACK_HOSTS:
        raise ValueError(
            f"Refusing non-loopback CDP host {host!r}; only 127.0.0.1, localhost, or ::1 are allowed"
        )
    return normalized


def _validate_port(port: int) -> int:
    if isinstance(port, bool) or not isinstance(port, int) or not (1 <= port <= 65535):
        raise ValueError(f"Invalid TCP port: {port!r}")
    return port


def _recv_exact(sock: socket.socket, buf: bytearray, n: int, deadline=None) -> bytes:
    while len(buf) < n:
        if deadline is not None:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("CDP read deadline")
            sock.settimeout(remaining)
        chunk = sock.recv(max(4096, n - len(buf)))
        if not chunk:
            raise CdpProtocolError("Unexpected EOF while reading WebSocket stream")
        buf.extend(chunk)
    out = bytes(buf[:n])
    del buf[:n]
    return out


def _ws_send_frame(sock: socket.socket, opcode: int, payload: bytes) -> None:
    """Send a single FIN-masked RFC 6455 client frame."""
    header = bytearray()
    header.append(0x80 | (opcode & 0x0F))
    length = len(payload)
    if length < 126:
        header.append(0x80 | length)
    elif length < 65536:
        header.append(0x80 | 126)
        header.extend(struct.pack("!H", length))
    else:
        header.append(0x80 | 127)
        header.extend(struct.pack("!Q", length))
    mask = os.urandom(4)
    header.extend(mask)
    masked = bytes(b ^ mask[i & 3] for i, b in enumerate(payload))
    sock.sendall(bytes(header) + masked)


def _ws_recv_frame(sock: socket.socket, buf: bytearray, deadline=None) -> tuple[bool, int, bytes]:
    """Read a single RFC 6455 frame and return (fin, opcode, payload)."""
    first_two = _recv_exact(sock, buf, 2, deadline)
    b0, b1 = first_two[0], first_two[1]
    fin = bool(b0 & 0x80)
    opcode = b0 & 0x0F
    masked = bool(b1 & 0x80)
    length = b1 & 0x7F
    try:
        if length == 126:
            length = struct.unpack("!H", _recv_exact(sock, buf, 2, deadline))[0]
        elif length == 127:
            length = struct.unpack("!Q", _recv_exact(sock, buf, 8, deadline))[0]
        if opcode >= 8 and (not fin or length > 125):
            raise CdpProtocolError("Invalid control frame")
        mask = _recv_exact(sock, buf, 4, deadline) if masked else b""
        payload = _recv_exact(sock, buf, length, deadline)
    except TimeoutError as exc:
        raise CdpProtocolError("Timeout in partial frame") from exc
    if masked:
        payload = bytes(b ^ mask[i & 3] for i, b in enumerate(payload))
    return fin, opcode, payload


def _ws_recv_message(sock: socket.socket, buf: bytearray, *, deadline=None, pong=None) -> tuple[int, bytes]:
    """Read a complete WebSocket message, handling fragmentation and Ping/Pong."""
    msg_opcode: int | None = None
    fragments: list[bytes] = []
    while True:
        try:
            if deadline is not None and time.monotonic() >= deadline:
                raise TimeoutError("CDP read deadline")
            fin, opcode, payload = _ws_recv_frame(sock, buf, deadline)
        except TimeoutError as exc:
            if fragments:
                raise CdpProtocolError("Timeout in fragmented message") from exc
            raise
        if opcode == 0x9:  # Ping
            _ws_send_frame(sock, 0xA, payload)
            continue
        if opcode == 0xA:  # Pong
            if pong is not None:
                pong(payload)
                if not fragments:
                    return opcode, payload
            continue
        if opcode == 0x8:  # Close
            return 0x8, payload
        if opcode == 0x0:
            if msg_opcode is None:
                raise CdpProtocolError("Received continuation frame without initial frame")
            fragments.append(payload)
        else:
            msg_opcode = opcode
            fragments = [payload]
        if fin and msg_opcode is not None:
            return msg_opcode, b"".join(fragments)


class DevToolsApproval:
    """Optional browser grant held only in memory, never in a receipt or repr."""

    token: str | None = None


def _ws_handshake(sock: socket.socket, host: str, port: int, path: str,
                  *, approval: DevToolsApproval | None = None) -> bytearray:
    """Perform RFC 6455 HTTP/1.1 Upgrade handshake and return any leftover bytes."""
    key = base64.b64encode(os.urandom(16)).decode("ascii")
    expected_accept = base64.b64encode(
        hashlib.sha1((key + _WS_GUID).encode("ascii")).digest()
    ).decode("ascii")
    host_header = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
    auth = ""
    if approval is not None and approval.token:
        auth = f"X-DevTools-Auth-Token: {approval.token}\r\n"
    request = (
        f"GET {path} HTTP/1.1\r\n"
        f"Host: {host_header}\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        f"Sec-WebSocket-Key: {key}\r\n"
        "Sec-WebSocket-Version: 13\r\n"
        f"{auth}"
        "\r\n"
    ).encode("ascii")
    sock.sendall(request)

    raw = bytearray()
    while b"\r\n\r\n" not in raw:
        chunk = sock.recv(4096)
        if not chunk:
            raise CdpProtocolError("Connection closed during WebSocket handshake")
        raw.extend(chunk)
        if len(raw) > 65536:
            raise CdpProtocolError("WebSocket handshake header too large")

    header_end = raw.index(b"\r\n\r\n")
    header_bytes = bytes(raw[:header_end])
    leftover = bytearray(raw[header_end + 4 :])

    lines = header_bytes.decode("iso-8859-1").split("\r\n")
    if not re.match(r"^HTTP/1\.1 101(?: |$)", lines[0]):
        if approval is not None and lines[0].startswith("HTTP/1.1 403"):
            approval.token = None
        raise CdpProtocolError("WebSocket upgrade rejected")

    headers: dict[str, str] = {}
    grants = []
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()
            if k.lower() == "x-devtools-auth-token":
                grants.append(v.strip(" \t"))

    if headers.get("sec-websocket-accept") != expected_accept:
        raise CdpProtocolError("Invalid Sec-WebSocket-Accept header in handshake response")

    # A token-authenticated upgrade usually omits this header. Keep the prior grant.
    if approval is not None and grants:
        approval.token = grants[0] if len(grants) == 1 and re.fullmatch(r"[!-~]{1,512}", grants[0]) else None
    return leftover


class LoopbackCdpClient:
    """Pure-stdlib loopback-only CDP client over HTTP and RFC 6455 WebSockets."""

    def __init__(self, *, default_timeout: float = 10.0, page=None) -> None:
        self._page = page
        self.sent = False
        self._default_timeout = float(default_timeout)
        self._next_id = 1

    def _alloc_id(self) -> int:
        val = self._next_id
        self._next_id += 1
        return val

    def list_targets(
        self,
        port: int,
        *,
        host: str = "127.0.0.1",
        timeout: float | None = None,
    ) -> list[dict[str, Any]]:
        safe_host = _validate_loopback_host(host)
        safe_port = _validate_port(port)
        eff_timeout = self._default_timeout if timeout is None else float(timeout)
        conn = http.client.HTTPConnection(safe_host, safe_port, timeout=eff_timeout)
        try:
            conn.request("GET", "/json/list")
            resp = conn.getresponse()
            body = resp.read().decode("utf-8")
            if resp.status != 200:
                raise CdpProtocolError(f"GET /json/list failed with HTTP {resp.status}: {body}")
            data = json.loads(body)
            if not isinstance(data, list):
                raise CdpProtocolError("Expected JSON list from /json/list")
            return data
        finally:
            conn.close()

    def call_method(
        self,
        ws_url: str,
        method: str,
        params: dict[str, Any] | None = None,
        timeout: float | None = None,
    ) -> dict[str, Any]:
        if self._page is not None:
            if ws_url != self._page.ws_url or not self._page.connected:
                raise CdpProtocolError("Invalid page binding")
            self.sent = True
            result = self._page.call(method, params)
            if method == "Runtime.evaluate" and result.get("exceptionDetails"):
                raise CdpProtocolError("Runtime.evaluate failed on selected page")
            return result
        parsed = urllib.parse.urlparse(ws_url)
        if parsed.scheme != "ws":
            raise ValueError(f"Only ws:// loopback URLs are supported, got {parsed.scheme!r}")
        safe_host = _validate_loopback_host(parsed.hostname)
        safe_port = _validate_port(parsed.port if parsed.port is not None else 80)
        path = parsed.path or "/"
        if parsed.query:
            path = f"{path}?{parsed.query}"

        eff_timeout = self._default_timeout if timeout is None else float(timeout)
        msg_id = self._alloc_id()
        payload = json.dumps(
            {"id": msg_id, "method": method, "params": params or {}},
            separators=(",", ":"),
        ).encode("utf-8")

        sock = socket.create_connection((safe_host, safe_port), timeout=eff_timeout)
        try:
            sock.settimeout(eff_timeout)
            buf = _ws_handshake(sock, safe_host, safe_port, path)
            _ws_send_frame(sock, 0x1, payload)

            while True:
                opcode, data = _ws_recv_message(sock, buf)
                if opcode == 0x8:
                    raise CdpProtocolError("WebSocket closed before receiving CDP response")
                if opcode != 0x1:
                    continue
                msg = json.loads(data.decode("utf-8"))
                if msg.get("id") != msg_id:
                    continue
                if "error" in msg:
                    raise CdpProtocolError(f"CDP error for {method}: {msg['error']}")
                result = msg.get("result", {})
                exception_details = result.get('exceptionDetails') if method == 'Runtime.evaluate' else None
                if exception_details:
                    text = exception_details.get('text') or 'Uncaught JS exception'
                    exc_obj = exception_details.get('exception')
                    if isinstance(exc_obj, dict) and exc_obj.get('description'):
                        text = f"{text}: {exc_obj['description']}"
                    raise CdpProtocolError(f'Runtime.evaluate failed: {text}')
                return result
        finally:
            try:
                _ws_send_frame(sock, 0x8, b"")
            except OSError:
                pass
            sock.close()

    def evaluate_js(
        self,
        ws_url: str,
        expression: str,
        *,
        return_by_value: bool = True,
        await_promise: bool = False,
        timeout: float | None = None,
    ) -> dict[str, Any]:
        return self.call_method(
            ws_url,
            "Runtime.evaluate",
            {
                "expression": expression,
                "returnByValue": return_by_value,
                "awaitPromise": await_promise,
            },
            timeout=timeout,
        )

    def get_compact_ax_tree(
        self,
        ws_url: str,
        *,
        max_nodes: int = 200,
        timeout: float | None = None,
    ) -> list[dict[str, Any]]:
        result = self.call_method(ws_url, "Accessibility.getFullAXTree", {}, timeout=timeout)
        nodes = result.get("nodes", [])
        compact: list[dict[str, Any]] = []
        for node in nodes:
            if node.get("ignored", False):
                continue
            role = node.get("role", {}).get("value", "")
            name = node.get("name", {}).get("value", "")
            value = node.get("value", {}).get("value")
            compact.append(
                {
                    "nodeId": str(node.get("nodeId", "")),
                    "role": str(role),
                    "name": str(name),
                    "value": None if value is None else str(value),
                }
            )
            if len(compact) >= max_nodes:
                break
        return compact

    def dispatch_dom(self, ws_url: str, selector: str, *, text: str | None = None,
                     timeout: float | None = None) -> dict[str, Any]:
        """Apply one operation to one element without focusing the window."""
        if not isinstance(selector, str) or not selector.strip():
            raise ValueError("Expected a non-empty CSS selector")
        script = """((selector, text) => {
            let matches;
            try { matches = document.querySelectorAll(selector); }
            catch { return {ok:false, error:"invalid_selector"}; }
            if (!matches.length) return {ok:false, error:"selector_not_found"};
            if (matches.length !== 1) return {ok:false, error:"ambiguous_selector"};
            const el = matches[0];
            if (el.matches(":disabled") || el.closest('[inert], [aria-disabled="true"]'))
                return {ok:false, error:"element_disabled"};
            if (text === null) {
                if (typeof el.click !== "function") return {ok:false, error:"not_clickable"};
                el.click();
            } else {
                const proto = el instanceof HTMLTextAreaElement ? HTMLTextAreaElement.prototype :
                    el instanceof HTMLInputElement && ["text","email","search","tel","url"].includes(el.type)
                    ? HTMLInputElement.prototype : null;
                if (!proto || el.readOnly) return {ok:false, error:"not_editable"};
                Object.getOwnPropertyDescriptor(proto, "value").set.call(el, text);
                el.dispatchEvent(new Event("input", {bubbles:true, composed:true}));
                el.dispatchEvent(new Event("change", {bubbles:true}));
            }
            return {ok:true};
        })"""
        expression = f"{script}({json.dumps(selector)}, {json.dumps(text)})"
        result = self.evaluate_js(ws_url, expression, timeout=timeout)
        reply = result.get("result", {}).get("value")
        if not isinstance(reply, dict):
            raise CdpProtocolError("DOM action failed")
        if reply.get("ok") is not True:
            raise CdpProtocolError(reply.get("error", "DOM action failed"))
        return reply

    def check_mouse_target(self, ws_url: str, *, timeout: float | None = None) -> None:
        if self._page is not None:
            visibility = self.evaluate_js(ws_url, "document.hidden", timeout=timeout)
            if visibility.get("result", {}).get("value") is True:
                raise ValueError("Hidden page: use a CSS selector or activate the page first")

    def dispatch_click(
        self,
        ws_url: str,
        x: float,
        y: float,
        *,
        button: str = "left",
        click_count: int = 1,
        timeout: float | None = None,
    ) -> dict[str, Any]:
        self.check_mouse_target(ws_url, timeout=timeout)
        self.call_method(
            ws_url,
            "Input.dispatchMouseEvent",
            {"type": "mouseMoved", "x": x, "y": y},
            timeout=timeout,
        )
        self.call_method(
            ws_url,
            "Input.dispatchMouseEvent",
            {
                "type": "mousePressed",
                "x": x,
                "y": y,
                "button": button,
                "clickCount": click_count,
            },
            timeout=timeout,
        )
        self.call_method(
            ws_url,
            "Input.dispatchMouseEvent",
            {
                "type": "mouseReleased",
                "x": x,
                "y": y,
                "button": button,
                "clickCount": click_count,
            },
            timeout=timeout,
        )
        return {"x": x, "y": y, "button": button, "clickCount": click_count}

    def insert_text(
        self,
        ws_url: str,
        text: str,
        *,
        timeout: float | None = None,
    ) -> dict[str, Any]:
        return self.call_method(ws_url, "Input.insertText", {"text": text}, timeout=timeout)


class Tier1CdpDriver:
    """Tier 1 ChannelDriver backed by LoopbackCdpClient."""

    def __init__(self, *, client: LoopbackCdpClient | None = None, binding=None) -> None:
        self._binding = binding
        self._client = client or LoopbackCdpClient()

    @property
    def name(self) -> str:
        return "tier1_cdp"

    @property
    def tier(self) -> ChannelTier:
        return ChannelTier.TIER_1_PROTOCOL

    def supports(self, intent: ActionIntent) -> bool:
        return intent.operation in SUPPORTED_CDP_OPERATIONS

    def execute(
        self,
        intent: ActionIntent,
        *,
        scope: Any = None,
        guard: Any = None,
    ) -> ActionReceipt:
        t0 = time.perf_counter()
        guard_ok, approval_tier, guard_err = _evaluate_duck_guard(intent, guard)
        if not guard_ok:
            return ActionReceipt(
                intent_id=intent.intent_id,
                ok=False,
                channel_used=self.tier,
                approval_tier=approval_tier,
                pre_guard_passed=False,
                error=guard_err,
                elapsed_ms=(time.perf_counter() - t0) * 1000.0,
            )

        op = intent.operation
        params = intent.params
        ws_url = params.get("ws_url") or intent.target
        timeout = params.get("timeout")
        binding = self._binding() if self._binding else None
        page = binding[1] if binding and binding[0] == intent.target else None
        client = LoopbackCdpClient(page=page) if page else self._client

        try:
            if page and (op == "list_targets" or (op == "cdp_call" and
                         str(params.get("method", "")).startswith(("Target.", "Browser.")))):
                raise ValueError("Browser management is unavailable through a page binding")
            if op == "list_targets":
                out: Any = client.list_targets(
                    int(params["port"]),
                    host=params.get("host", "127.0.0.1"),
                    timeout=timeout,
                )
            elif op == "cdp_call":
                if page and params["method"] == "Input.dispatchMouseEvent":
                    client.check_mouse_target(ws_url, timeout=timeout)
                out = client.call_method(
                    ws_url,
                    params["method"],
                    params.get("params"),
                    timeout=timeout,
                )
            elif op == "evaluate_js":
                out = client.evaluate_js(
                    ws_url,
                    params["expression"],
                    return_by_value=bool(params.get("return_by_value", True)),
                    await_promise=bool(params.get("await_promise", False)),
                    timeout=timeout,
                )
            elif op == "get_compact_ax_tree":
                out = client.get_compact_ax_tree(
                    ws_url,
                    max_nodes=int(params.get("max_nodes", 200)),
                    timeout=timeout,
                )
            elif op in ("dispatch_click", "insert_text") and "selector" in params:
                text = params.get("text") if op == "insert_text" else None
                if op == "insert_text" and not isinstance(text, str):
                    raise ValueError("Expected text for insert_text")
                if op == "dispatch_click" and (params.get("button", "left") != "left"
                                               or params.get("click_count", 1) != 1):
                    raise ValueError("CSS selector supports a single left click")
                out = client.dispatch_dom(ws_url, params["selector"], text=text, timeout=timeout)
            elif op == "dispatch_click":
                out = client.dispatch_click(
                    ws_url,
                    float(params["x"]),
                    float(params["y"]),
                    button=params.get("button", "left"),
                    click_count=int(params.get("click_count", 1)),
                    timeout=timeout,
                )
            elif op == "insert_text":
                out = client.insert_text(
                    ws_url,
                    str(params["text"]),
                    timeout=timeout,
                )
            else:
                return ActionReceipt(
                    intent_id=intent.intent_id,
                    ok=False,
                    channel_used=self.tier,
                    approval_tier=approval_tier,
                    pre_guard_passed=True,
                    error=f"Unsupported Tier 1 CDP operation: {op}",
                    elapsed_ms=(time.perf_counter() - t0) * 1000.0,
                )

            return ActionReceipt(
                intent_id=intent.intent_id,
                ok=True,
                channel_used=self.tier,
                approval_tier=approval_tier,
                pre_guard_passed=True,
                output=out,
                elapsed_ms=(time.perf_counter() - t0) * 1000.0,
            )
        except Exception as exc:
            details = {}
            if page:
                details = dict(fallback_allowed=False, retryable=False)
                if client.sent and (not page.connected or isinstance(exc, OSError)):
                    details["execution_state"] = "outcome_unknown"
            return ActionReceipt(
                intent_id=intent.intent_id,
                output=details,
                ok=False,
                channel_used=self.tier,
                approval_tier=approval_tier,
                pre_guard_passed=True,
                error=f"{type(exc).__name__}: {exc}",
                elapsed_ms=(time.perf_counter() - t0) * 1000.0,
            )
