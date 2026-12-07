"""Unit tests for Tier 0 programmatic driver and Tier 1 loopback CDP / COM drivers."""

from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path
import socket
import struct
import sys
import tempfile
import threading
import unittest
from typing import Any

from jizaihou.channels.base import UnsupportedChannelError
from jizaihou.channels.tier0_programmatic import Tier0ProgrammaticDriver
from jizaihou.channels.tier1_cdp import LoopbackCdpClient, Tier1CdpDriver
from jizaihou.channels.tier1_com import Tier1ComDriver
from jizaihou.core.contracts import ActionIntent, ChannelTier


class _FakeComBackend:
    def __init__(self) -> None:
        self.calls: list[tuple[str, str, str, tuple[Any, ...], Any]] = []

    def invoke(
        self,
        prog_id: str,
        action: str,
        member: str,
        *,
        args: tuple[Any, ...] = (),
        value: Any = None,
        timeout: float = 15.0,
    ) -> Any:
        self.calls.append((prog_id, action, member, tuple(args), value))
        if action == "get_property":
            return f"{prog_id}.{member}=42"
        if action == "set_property":
            return True
        return {"called": member, "args": list(args)}


def _ws_server_read_frame(conn: socket.socket) -> tuple[int, bytes]:
    hdr = conn.recv(2)
    opcode = hdr[0] & 0x0F
    masked = bool(hdr[1] & 0x80)
    length = hdr[1] & 0x7F
    if length == 126:
        length = struct.unpack("!H", conn.recv(2))[0]
    elif length == 127:
        length = struct.unpack("!Q", conn.recv(8))[0]
    mask_key = conn.recv(4) if masked else b""
    payload = bytearray()
    while len(payload) < length:
        chunk = conn.recv(length - len(payload))
        if not chunk:
            break
        payload.extend(chunk)
    if masked:
        payload = bytearray(b ^ mask_key[i % 4] for i, b in enumerate(payload))
    return opcode, bytes(payload)


def _ws_server_send_text(conn: socket.socket, text: str) -> None:
    data = text.encode("utf-8")
    header = bytearray([0x81])
    if len(data) < 126:
        header.append(len(data))
    elif len(data) < 65536:
        header.append(126)
        header.extend(struct.pack("!H", len(data)))
    else:
        header.append(127)
        header.extend(struct.pack("!Q", len(data)))
    conn.sendall(bytes(header) + data)


class _LoopbackCdpServer:
    """Minimal loopback HTTP + RFC 6455 WebSocket mock server for CDP tests."""

    def __init__(self) -> None:
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", 0))
        self.port = self._sock.getsockname()[1]
        self._sock.listen(5)
        self._stop = threading.Event()
        self.received_methods: list[str] = []
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self) -> None:
        self._sock.settimeout(0.2)
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            with conn:
                self._handle_conn(conn)

    def _handle_conn(self, conn: socket.socket) -> None:
        raw = b""
        while b"\r\n\r\n" not in raw:
            chunk = conn.recv(4096)
            if not chunk:
                return
            raw += chunk
        header_text = raw.split(b"\r\n\r\n", 1)[0].decode("latin1")
        lines = header_text.split("\r\n")
        request_line = lines[0]
        headers = {}
        for line in lines[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                headers[k.strip().lower()] = v.strip()

        if request_line.startswith("GET /json/list"):
            body = json.dumps(
                [
                    {
                        "id": "page-1",
                        "title": "Test Page",
                        "type": "page",
                        "webSocketDebuggerUrl": f"ws://127.0.0.1:{self.port}/devtools/page/1",
                    }
                ]
            ).encode("utf-8")
            resp = (
                b"HTTP/1.1 200 OK\r\n"
                b"Content-Type: application/json\r\n"
                + f"Content-Length: {len(body)}\r\n\r\n".encode("ascii")
                + body
            )
            conn.sendall(resp)
            return

        if headers.get("upgrade", "").lower() == "websocket":
            ws_key = headers["sec-websocket-key"]
            accept = base64.b64encode(
                hashlib.sha1((ws_key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode("ascii")).digest()
            ).decode("ascii")
            handshake = (
                "HTTP/1.1 101 Switching Protocols\r\n"
                "Upgrade: websocket\r\n"
                "Connection: Upgrade\r\n"
                f"Sec-WebSocket-Accept: {accept}\r\n\r\n"
            ).encode("ascii")
            conn.sendall(handshake)

            opcode, payload = _ws_server_read_frame(conn)
            if opcode == 0x1:
                req = json.loads(payload.decode("utf-8"))
                method = req.get("method", "")
                self.received_methods.append(method)
                if method == "Runtime.evaluate":
                    result = {"result": {"type": "number", "value": 42}}
                elif method == "Accessibility.getFullAXTree":
                    result = {
                        "nodes": [
                            {
                                "nodeId": "1",
                                "role": {"value": "button"},
                                "name": {"value": "Submit"},
                                "ignored": False,
                            }
                        ]
                    }
                else:
                    result = {"ok": True, "method": method}
                _ws_server_send_text(
                    conn,
                    json.dumps({"id": req["id"], "result": result}),
                )

    def close(self) -> None:
        self._stop.set()
        try:
            self._sock.close()
        except OSError:
            pass
        self._thread.join(timeout=2.0)


class TestTier0ProgrammaticDriver(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.driver = Tier0ProgrammaticDriver()

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_read_write_dry_run_and_atomic_write(self) -> None:
        target = self.root / "note.txt"
        target.write_text("hello\n", encoding="utf-8")

        dry = self.driver.execute(
            ActionIntent(
                intent_id="t0-dry",
                domain="fs",
                operation="write_text_atomic",
                target=str(target),
                params={"content": "hello\nworld\n", "dry_run": True},
            )
        )
        self.assertTrue(dry.ok)
        self.assertIn("+world", dry.post_diff.get("diff", ""))
        self.assertEqual(target.read_text(encoding="utf-8"), "hello\n")

        real = self.driver.execute(
            ActionIntent(
                intent_id="t0-write",
                domain="fs",
                operation="write_text_atomic",
                target=str(target),
                params={"content": "hello\nworld\n", "dry_run": False},
            )
        )
        self.assertTrue(real.ok)
        self.assertEqual(target.read_text(encoding="utf-8"), "hello\nworld\n")

        read_res = self.driver.execute(
            ActionIntent(
                intent_id="t0-read",
                domain="fs",
                operation="read_text",
                target=str(target),
            )
        )
        self.assertTrue(read_res.ok)
        self.assertEqual(read_res.output["text"], "hello\nworld\n")

    def test_blocks_runtime_locked_and_media_files(self) -> None:
        cookies = self.root / "Cookies"
        cookies.write_text("x", encoding="utf-8")
        res_lock = self.driver.execute(
            ActionIntent(
                intent_id="t0-lock",
                domain="fs",
                operation="write_text_atomic",
                target=str(cookies),
                params={"content": "hacked"},
            )
        )
        self.assertFalse(res_lock.ok)

        img = self.root / "secret.png"
        img.write_bytes(b"\x89PNG")
        res_media = self.driver.execute(
            ActionIntent(
                intent_id="t0-media",
                domain="fs",
                operation="read_text",
                target=str(img),
            )
        )
        self.assertFalse(res_media.ok)

    def test_run_argv_executes_without_shell(self) -> None:
        res = self.driver.execute(
            ActionIntent(
                intent_id="t0-argv",
                domain="process",
                operation="run_argv",
                params={"argv": [sys.executable, "-c", "print('jizai-ok')"], "timeout": 10.0},
            )
        )
        self.assertTrue(res.ok)
        self.assertIn("jizai-ok", res.output.get("stdout", ""))


class TestTier1CdpAndComDrivers(unittest.TestCase):
    def setUp(self) -> None:
        self.server = _LoopbackCdpServer()

    def tearDown(self) -> None:
        self.server.close()

    def test_loopback_cdp_ssrf_block_and_ws_roundtrip(self) -> None:
        client = LoopbackCdpClient()
        with self.assertRaises(ValueError):
            client.list_targets(self.server.port, host="example.com")
        with self.assertRaises(ValueError):
            client.call_method("ws://192.168.1.5:9222/devtools/page/1", "Runtime.evaluate")

        targets = client.list_targets(self.server.port)
        self.assertEqual(len(targets), 1)
        ws_url = targets[0]["webSocketDebuggerUrl"]

        driver = Tier1CdpDriver(client=client)
        eval_res = driver.execute(
            ActionIntent(
                intent_id="cdp-eval",
                domain="browser",
                operation="evaluate_js",
                target=ws_url,
                params={"expression": "6 * 7"},
            )
        )
        self.assertTrue(eval_res.ok)
        self.assertEqual(eval_res.channel_used, ChannelTier.TIER_1_PROTOCOL)
        self.assertIn("Runtime.evaluate", self.server.received_methods)

    def test_tier1_com_driver_allowlist_and_backend(self) -> None:
        backend = _FakeComBackend()
        driver = Tier1ComDriver(backend=backend, platform="win32")

        ok_res = driver.execute(
            ActionIntent(
                intent_id="com-ok",
                domain="office",
                operation="com_get_property",
                target="Excel.Application",
                params={"property": "Version"},
            )
        )
        self.assertTrue(ok_res.ok)
        self.assertEqual(ok_res.output["result"], "Excel.Application.Version=42")

        blocked = driver.execute(
            ActionIntent(
                intent_id="com-bad",
                domain="office",
                operation="com_invoke",
                target="WScript.Shell",
                params={"method": "Run"},
            )
        )
        self.assertFalse(blocked.ok)

        non_win = Tier1ComDriver(platform="linux")
        with self.assertRaises(UnsupportedChannelError):
            non_win.execute(
                ActionIntent(
                    intent_id="com-linux",
                    domain="office",
                    operation="com_get_property",
                    target="Excel.Application",
                    params={"property": "Version"},
                )
            )


if __name__ == "__main__":
    unittest.main()
