"""Tests for PersistentCdpSession, CdpPortScanner, and CdpVirtualStateSlot."""

from __future__ import annotations

import base64
import hashlib
import json
import re
import socket
import struct
import threading
import unittest
from typing import Any

from jizaihou.channels.tier1_cdp import CdpProtocolError
from jizaihou.protocol.cdp_bridge import (
    CdpPortScanner,
    CdpVirtualStateSlot,
    PersistentCdpSession,
)
from jizaihou.state.live_slot import ObjectAddressError, RevisionConflictError

_WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


def _ws_server_send_text(conn: socket.socket, payload: dict[str, Any]) -> None:
    data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    header = bytearray([0x81])
    length = len(data)
    if length < 126:
        header.append(length)
    elif length < 65536:
        header.append(126)
        header.extend(struct.pack("!H", length))
    else:
        header.append(127)
        header.extend(struct.pack("!Q", length))
    conn.sendall(bytes(header) + data)


def _ws_server_recv_frame(conn: socket.socket) -> tuple[int, bytes] | None:
    def _recv_n(n: int) -> bytes | None:
        buf = bytearray()
        while len(buf) < n:
            chunk = conn.recv(n - len(buf))
            if not chunk:
                return None
            buf.extend(chunk)
        return bytes(buf)

    head = _recv_n(2)
    if head is None:
        return None
    opcode = head[0] & 0x0F
    masked = bool(head[1] & 0x80)
    length = head[1] & 0x7F
    if length == 126:
        ext = _recv_n(2)
        if ext is None:
            return None
        length = struct.unpack("!H", ext)[0]
    elif length == 127:
        ext = _recv_n(8)
        if ext is None:
            return None
        length = struct.unpack("!Q", ext)[0]
    mask = _recv_n(4) if masked else b""
    if mask is None:
        return None
    payload = _recv_n(length)
    if payload is None:
        return None
    if masked:
        payload = bytes(b ^ mask[i & 3] for i, b in enumerate(payload))
    return opcode, payload


class _MockCdpServer:
    """Single-process loopback HTTP (/json/list) + RFC 6455 WS mock CDP server."""

    def __init__(self, *, inject_events_per_call: int = 2) -> None:
        self.inject_events_per_call = inject_events_per_call
        self.ws_connections = 0
        self.call_count = 0
        self.event_seq = 0
        self.state: dict[str, Any] = {
            "player": {"hp": 100, "gold": 50, "items": ["sword", "potion"]},
            "config": {"godMode": False},
        }
        self._stop = threading.Event()
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", 0))
        self.port = self._sock.getsockname()[1]
        self._sock.listen(8)
        self._sock.settimeout(0.1)
        self._thread = threading.Thread(target=self._accept_loop, daemon=True)
        self._client_threads: list[threading.Thread] = []

    @property
    def ws_url(self) -> str:
        return f"ws://127.0.0.1:{self.port}/devtools/page/mock-1"

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        try:
            self._sock.close()
        except OSError:
            pass
        self._thread.join(timeout=2.0)
        for t in self._client_threads:
            t.join(timeout=1.0)

    def _accept_loop(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            t = threading.Thread(target=self._handle_conn, args=(conn,), daemon=True)
            self._client_threads.append(t)
            t.start()

    def _handle_conn(self, conn: socket.socket) -> None:
        try:
            conn.settimeout(2.0)
            raw = bytearray()
            while b"\r\n\r\n" not in raw:
                chunk = conn.recv(4096)
                if not chunk:
                    return
                raw.extend(chunk)
            header_end = raw.index(b"\r\n\r\n")
            lines = raw[:header_end].decode("iso-8859-1").split("\r\n")
            req_line = lines[0]
            headers: dict[str, str] = {}
            for line in lines[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    headers[k.strip().lower()] = v.strip()

            if req_line.startswith("GET /json/list"):
                body = json.dumps(
                    [
                        {
                            "id": "mock-1",
                            "type": "page",
                            "title": "Mock Electron App",
                            "url": "http://127.0.0.1/app",
                            "webSocketDebuggerUrl": self.ws_url,
                        }
                    ]
                ).encode("utf-8")
                resp = (
                    b"HTTP/1.1 200 OK\r\n"
                    b"Content-Type: application/json\r\n"
                    + f"Content-Length: {len(body)}\r\n".encode("ascii")
                    + b"Connection: close\r\n\r\n"
                    + body
                )
                conn.sendall(resp)
                return

            if headers.get("upgrade", "").lower() == "websocket":
                key = headers["sec-websocket-key"]
                accept = base64.b64encode(
                    hashlib.sha1((key + _WS_GUID).encode("ascii")).digest()
                ).decode("ascii")
                handshake = (
                    "HTTP/1.1 101 Switching Protocols\r\n"
                    "Upgrade: websocket\r\n"
                    "Connection: Upgrade\r\n"
                    f"Sec-WebSocket-Accept: {accept}\r\n"
                    "\r\n"
                ).encode("ascii")
                conn.sendall(handshake)
                self.ws_connections += 1
                self._serve_ws(conn)
        except OSError:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def _serve_ws(self, conn: socket.socket) -> None:
        while not self._stop.is_set():
            try:
                frame = _ws_server_recv_frame(conn)
            except (TimeoutError, OSError):
                break
            if frame is None:
                break
            opcode, payload = frame
            if opcode == 0x8:  # Close
                break
            if opcode != 0x1:
                continue
            req = json.loads(payload.decode("utf-8"))
            req_id = req["id"]
            method = req["method"]
            params = req.get("params") or {}
            self.call_count += 1

            # Interleave asynchronous event frames without "id"
            for _ in range(self.inject_events_per_call):
                self.event_seq += 1
                _ws_server_send_text(
                    conn,
                    {
                        "method": "Runtime.consoleAPICalled",
                        "params": {"seq": self.event_seq},
                    },
                )

            if method == "Runtime.evaluate":
                result = self._eval_mock_js(params.get("expression", ""))
                _ws_server_send_text(conn, {"id": req_id, "result": result})
            elif method == "Runtime.queryObjects":
                proto_id = params.get("prototypeObjectId", "")
                if proto_id == "proto:Actor":
                    _ws_server_send_text(
                        conn,
                        {"id": req_id, "result": {"objects": {"type": "object", "objectId": "objs:Actor"}}},
                    )
                else:
                    _ws_server_send_text(
                        conn,
                        {"id": req_id, "result": {"objects": {"type": "object", "objectId": "objs:empty"}}},
                    )
            elif method == "Runtime.callFunctionOn":
                obj_id = params.get("objectId", "")
                args = params.get("arguments") or []
                prefix = args[0]["value"] if len(args) > 0 else "obj"
                limit = int(args[1]["value"]) if len(args) > 1 else 20
                heap = getattr(self, "heap", None)
                if heap is None:
                    heap = {}
                    self.heap = heap
                source = (
                    [{"hp": 120, "mp": 40, "name": "hero"}, {"hp": 80, "mp": 10, "name": "slime"}]
                    if obj_id == "objs:Actor"
                    else []
                )
                mounted = []
                for idx, item in enumerate(source[:limit]):
                    alias = f"{prefix}_{idx}"
                    heap[alias] = dict(item)
                    mounted.append(
                        {
                            "alias": alias,
                            "path": f"heap.{alias}",
                            "shortcut": f"@{alias}",
                            "keys": list(item.keys()),
                        }
                    )
                _ws_server_send_text(
                    conn,
                    {"id": req_id, "result": {"result": {"type": "object", "value": mounted}}},
                )
            elif method == "Runtime.releaseObjectGroup":
                released = getattr(self, "released_groups", None)
                if released is None:
                    released = []
                    self.released_groups = released
                released.append(str(params.get("objectGroup", "")))
                _ws_server_send_text(conn, {"id": req_id, "result": {}})
            elif method == "Custom.fail":
                _ws_server_send_text(
                    conn,
                    {"id": req_id, "error": {"code": -32000, "message": "boom"}},
                )
            else:
                _ws_server_send_text(
                    conn, {"id": req_id, "result": {"echoMethod": method, "params": params}}
                )

    def _eval_mock_js(self, expr: str) -> dict[str, Any]:
        if expr == "1 + 1":
            return {"result": {"type": "number", "value": 2}}
        if expr == "throw_error()":
            return {
                "exceptionDetails": {
                    "text": "Uncaught",
                    "exception": {"description": "ReferenceError: boom"},
                }
            }
        if expr == "(Actor).prototype":
            return {"result": {"type": "object", "objectId": "proto:Actor"}}
        if expr == "(MissingCtor).prototype":
            return {"result": {"type": "undefined"}}

        heap = getattr(self, "heap", None)
        if heap is None:
            heap = {}
            self.heap = heap

        # Batch read expression (inspect_many / scan_next)
        batch_match = re.search(r"const batchPaths = (\[.*?\]);", expr)
        if batch_match:
            entries = json.loads(batch_match.group(1))
            out: dict[str, Any] = {}
            for item in entries:
                cur: Any = heap if item.get("heap") else self.state
                ok = True
                for seg in item["segs"]:
                    try:
                        cur = cur[seg["key"]]
                    except (KeyError, IndexError, TypeError):
                        out[item["path"]] = {"ok": False, "error": f"Missing {seg['key']}"}
                        ok = False
                        break
                if ok:
                    vtype = (
                        "null"
                        if cur is None
                        else "array"
                        if isinstance(cur, list)
                        else "object"
                        if isinstance(cur, dict)
                        else type(cur).__name__
                    )
                    out[item["path"]] = {"ok": True, "value": cur, "value_type": vtype}
            return {"result": {"type": "object", "value": {"ok": True, "items": out}}}

        seg_match = re.search(r"const segs = (\[.*?\]);", expr)
        if not seg_match:
            return {"result": {"type": "string", "value": expr}}
        segs = json.loads(seg_match.group(1))
        active_root: Any = heap if "globalThis.__JIZAI_HEAP__" in expr else self.state

        # Scan expression (scan_first)
        scan_match = re.search(r"const scanPrefix = (\".*?\");", expr)
        if scan_match:
            scan_prefix = json.loads(scan_match.group(1))
            start: Any = active_root
            for seg in segs:
                start = start[seg["key"]]
            leaves: list[dict[str, Any]] = []

            def _walk(node: Any, path_str: str) -> None:
                if isinstance(node, dict):
                    for k, v in node.items():
                        if k.startswith("_"):
                            continue
                        nxt = f"{path_str}.{k}" if path_str else k
                        _walk(v, nxt)
                elif isinstance(node, list):
                    for i, v in enumerate(node):
                        nxt = f"{path_str}[{i}]" if path_str else f"[{i}]"
                        _walk(v, nxt)
                else:
                    if path_str:
                        leaves.append(
                            {
                                "path": path_str,
                                "value": node,
                                "value_type": "null" if node is None else type(node).__name__,
                            }
                        )

            _walk(start, scan_prefix)
            return {"result": {"type": "object", "value": {"ok": True, "leaves": leaves, "truncated": False}}}

        # Command preflight expression (dry_run=True)
        if "const preflightOnly = true;" in expr:
            if segs == [{"kind": "attr", "key": "player"}, {"kind": "attr", "key": "heal"}]:
                return {
                    "result": {
                        "type": "object",
                        "value": {
                            "ok": True,
                            "preflight_only": True,
                            "callable": True,
                            "arity": 1,
                            "name": "heal",
                        },
                    }
                }
            return {"result": {"type": "object", "value": {"ok": False, "error": "Target is not a callable function"}}}

        # Command invocation expression
        args_match = re.search(r"const callArgs = (\[.*?\]);", expr)
        if args_match:
            call_args = json.loads(args_match.group(1))
            if segs == [{"kind": "attr", "key": "player"}, {"kind": "attr", "key": "heal"}]:
                amount = int(call_args[0]) if call_args else 10
                self.state["player"]["hp"] += amount
                return {"result": {"type": "object", "value": {"ok": True, "result": self.state["player"]["hp"]}}}
            return {"result": {"type": "object", "value": {"ok": False, "error": "Target is not a callable function"}}}

        # Write expression
        val_match = re.search(r"const nextVal = (.*?);const dryRun = (true|false);", expr)
        if val_match:
            next_val = json.loads(val_match.group(1))
            dry_run = val_match.group(2) == "true"
            cur: Any = active_root
            for seg in segs[:-1]:
                cur = cur[seg["key"]]
            last_key = segs[-1]["key"]
            before = cur[last_key]
            if not dry_run:
                cur[last_key] = next_val
            after = next_val if dry_run else cur[last_key]
            return {
                "result": {
                    "type": "object",
                    "value": {"ok": True, "before": before, "after": after},
                }
            }

        # Read expression
        cur = active_root
        for seg in segs:
            cur = cur[seg["key"]]
        value_type = (
            "null"
            if cur is None
            else "array"
            if isinstance(cur, list)
            else "object"
            if isinstance(cur, dict)
            else type(cur).__name__
        )
        return {
            "result": {
                "type": "object",
                "value": {"ok": True, "value": cur, "value_type": value_type},
            }
        }


class TestCdpBridge(unittest.TestCase):
    def setUp(self) -> None:
        self.server = _MockCdpServer(inject_events_per_call=2)
        self.server.start()

    def tearDown(self) -> None:
        self.server.stop()

    def test_port_scanner_discovers_mock_target(self) -> None:
        # Allocate an unused ephemeral port to verify scanner skips closed ports cleanly
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("127.0.0.1", 0))
            closed_port = s.getsockname()[1]

        scanner = CdpPortScanner(ports=(closed_port, self.server.port), timeout=0.5)
        targets = scanner.scan()
        self.assertEqual(len(targets), 1)
        self.assertEqual(targets[0]["id"], "mock-1")
        self.assertEqual(targets[0]["port"], self.server.port)
        self.assertEqual(targets[0]["webSocketDebuggerUrl"], self.server.ws_url)

    def test_persistent_session_reuses_socket_and_buffers_events(self) -> None:
        with PersistentCdpSession(self.server.ws_url, timeout=2.0) as session:
            r1 = session.call("Page.enable")
            r2 = session.evaluate_json("1 + 1")
            self.assertEqual(r1["echoMethod"], "Page.enable")
            self.assertEqual(r2, 2)
            self.assertEqual(self.server.ws_connections, 1)

            events = session.drain_events()
            self.assertEqual(len(events), 4)
            self.assertEqual(events[0]["method"], "Runtime.consoleAPICalled")
            self.assertEqual(session.drain_events(), [])

            with self.assertRaises(CdpProtocolError):
                session.call("Custom.fail")
            with self.assertRaises(CdpProtocolError):
                session.evaluate_json("throw_error()")

    def test_event_ring_buffer_capped_at_50(self) -> None:
        self.server.inject_events_per_call = 30
        with PersistentCdpSession(self.server.ws_url, timeout=2.0) as session:
            session.call("Ping.one")
            session.call("Ping.two")
            events = session.drain_events()
            self.assertEqual(len(events), 50)
            self.assertEqual(events[0]["params"]["seq"], 11)
            self.assertEqual(events[-1]["params"]["seq"], 60)

    def test_virtual_slot_inspect_mutate_undo_redo_and_security_guards(self) -> None:
        with PersistentCdpSession(self.server.ws_url, timeout=2.0) as session:
            slot = CdpVirtualStateSlot("electron-main", session, app_name="demo_electron")

            # Inspect nested property & array subscript
            insp = slot.inspect("player.hp")
            self.assertEqual(insp["value"], 100)
            self.assertEqual(insp["rev"], 1)
            self.assertEqual(slot.inspect("player.items[0]")["value"], "sword")

            # Dry-run does not mutate remote state or bump rev
            dry = slot.mutate(path="player.hp", value=999, dry_run=True)
            self.assertTrue(dry["dry_run"])
            self.assertEqual(dry["before"], 100)
            self.assertEqual(dry["after"], 999)
            self.assertEqual(slot.rev, 1)
            self.assertEqual(slot.inspect("player.hp")["value"], 100)

            # Real mutation + undo + redo
            mut = slot.mutate(path="player.hp", value=999, expected_rev=1)
            self.assertEqual(mut["rev"], 2)
            self.assertEqual(mut["before"], 100)
            self.assertEqual(mut["after"], 999)
            self.assertEqual(slot.inspect("player.hp")["value"], 999)

            # Optimistic lock conflict
            with self.assertRaises(RevisionConflictError):
                slot.mutate(path="player.hp", value=500, expected_rev=1)

            # record_undo=False does not pollute undo stack
            slot.mutate(path="player.gold", value=888, record_undo=False)
            self.assertEqual(slot.inspect("player.gold")["value"], 888)

            # Undo reverts player.hp (not player.gold)
            u1 = slot.undo()
            self.assertTrue(u1["undone"])
            self.assertEqual(u1["path"], "player.hp")
            self.assertEqual(slot.inspect("player.hp")["value"], 100)

            # Empty undo stack returns undone=False
            self.assertFalse(slot.undo()["undone"])

            # Redo restores player.hp to 999
            r1 = slot.redo()
            self.assertTrue(r1["redone"])
            self.assertEqual(slot.inspect("player.hp")["value"], 999)
            self.assertFalse(slot.redo()["redone"])

            # Command invocation & commit
            cmd = slot.mutate(command="player.heal", args=[25])
            self.assertEqual(cmd["result"], 1024)
            self.assertTrue(slot.commit()["committed"])

            # Prototype / private segment hard blocks (must raise before hitting server)
            calls_before = self.server.call_count
            for bad_path in (
                "_secret",
                "player._hp",
                "__proto__.polluted",
                'player["__proto__"]',
                "player.prototype",
                "player.constructor",
                'player["constructor"]',
                'player["_hidden"]',
            ):
                with self.assertRaises(ObjectAddressError, msg=f"Should block {bad_path}"):
                    slot.inspect(bad_path)
                with self.assertRaises(ObjectAddressError, msg=f"Should block mutate {bad_path}"):
                    slot.mutate(path=bad_path, value=1)
            self.assertEqual(self.server.call_count, calls_before)
            self.assertEqual(self.server.ws_connections, 1)

    def test_port_scanner_supports_per_call_ports_and_timeout_override(self) -> None:
        # Scanner initialized with an unused port; per-call override discovers mock server
        scanner = CdpPortScanner(ports=(1,), timeout=0.05)
        targets = scanner.scan(ports=[self.server.port], timeout=1.0)
        self.assertEqual(len(targets), 1)
        self.assertEqual(targets[0]["port"], self.server.port)
        self.assertEqual(targets[0]["webSocketDebuggerUrl"], self.server.ws_url)

    def test_find_heap_instances_mounts_and_releases_object_group(self) -> None:
        with PersistentCdpSession(self.server.ws_url, timeout=2.0) as session:
            slot = CdpVirtualStateSlot("electron-heap", session, app_name="demo_electron")

            # Unsafe constructor expressions must be blocked locally
            calls_before = self.server.call_count
            for bad_ctor in ("Actor; alert(1)", "__proto__", "window._hidden", "Actor()"):
                with self.assertRaises(ObjectAddressError):
                    slot.find_heap_instances(bad_ctor)
            self.assertEqual(self.server.call_count, calls_before)

            found = slot.find_heap_instances("Actor", mount_prefix="actor", max_results=2)
            self.assertEqual(found["count"], 2)
            self.assertEqual(found["instances"][0]["path"], "heap.actor_0")
            self.assertEqual(found["instances"][0]["shortcut"], "@actor_0")
            self.assertIn("jizai-scan", getattr(self.server, "released_groups", []))

            # Inspect and mutate via both heap.<alias> and @<alias>
            self.assertEqual(slot.inspect("heap.actor_0.hp")["value"], 120)
            self.assertEqual(slot.inspect("@actor_1.hp")["value"], 80)
            mut = slot.mutate(path="@actor_0.hp", value=999)
            self.assertEqual(mut["before"], 120)
            self.assertEqual(mut["after"], 999)
            self.assertEqual(slot.inspect("heap.actor_0.hp")["value"], 999)

            # Missing constructor returns empty list and still releases objectGroup
            missing = slot.find_heap_instances("MissingCtor")
            self.assertEqual(missing["count"], 0)
            self.assertEqual(len(getattr(self.server, "released_groups", [])), 2)

    def test_inspect_many_and_differential_js_scan(self) -> None:
        with PersistentCdpSession(self.server.ws_url, timeout=2.0) as session:
            slot = CdpVirtualStateSlot("electron-scan", session, app_name="demo_electron")

            batch = slot.inspect_many(["player.hp", "player.gold", "player.items[0]"])
            self.assertEqual(batch["values"]["player.hp"], 100)
            self.assertEqual(batch["values"]["player.gold"], 50)
            self.assertEqual(batch["values"]["player.items[0]"], "sword")
            self.assertEqual(batch["errors"], {})

            # Unknown initial scan -> mutate -> changed / increased / exact narrowing
            first = slot.scan_first(root_path="player")
            self.assertGreaterEqual(first["count"], 3)

            slot.mutate(path="player.hp", value=150)
            inc = slot.scan_next(mode="increased")
            self.assertEqual([c["path"] for c in inc["candidates"]], ["player.hp"])
            self.assertEqual(inc["candidates"][0]["previous"], 100)
            self.assertEqual(inc["candidates"][0]["value"], 150)

            unch = slot.scan_next(mode="unchanged")
            self.assertEqual([c["path"] for c in unch["candidates"]], ["player.hp"])

            slot.mutate(path="player.hp", value=120)
            dec = slot.scan_next(mode="decreased")
            self.assertEqual([c["path"] for c in dec["candidates"]], ["player.hp"])

            exact = slot.scan_next(mode="exact", value=120)
            self.assertEqual([c["path"] for c in exact["candidates"]], ["player.hp"])

            reset = slot.scan_reset()
            self.assertTrue(reset["reset"])
            with self.assertRaises(ValueError):
                slot.scan_next(mode="changed")

    def test_command_dry_run_preflight_checks_arity_without_invoking(self) -> None:
        with PersistentCdpSession(self.server.ws_url, timeout=2.0) as session:
            slot = CdpVirtualStateSlot("electron-cmd", session, app_name="demo_electron")

            pre = slot.mutate(
                command="player.heal",
                args=[25],
                dry_run=True,
                effect="heal_player",
            )
            self.assertTrue(pre["dry_run"])
            self.assertTrue(pre["preflight_only"])
            self.assertTrue(pre["callable"])
            self.assertEqual(pre["expected_arity"], 1)
            self.assertEqual(pre["provided_args"], 1)
            self.assertEqual(pre["function_name"], "heal")
            self.assertEqual(pre["effect"], "heal_player")
            self.assertIsNone(pre["result"])
            # Must NOT have mutated state or bumped rev
            self.assertEqual(slot.rev, 1)
            self.assertEqual(slot.inspect("player.hp")["value"], 100)

            # Non-callable command preflight must raise ObjectAddressError
            with self.assertRaises(ObjectAddressError):
                slot.mutate(command="player.hp", args=[], dry_run=True)


if __name__ == "__main__":
    unittest.main()
