"""Black-box acceptance tests for Wave 8 Round 1: ExecutionOutcome Meta, Router guards & JRP/1.1 adapters."""

from __future__ import annotations

import json
import os
import queue
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import types
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from jizaihou.core.contracts import (
    EXECUTION_STATES,
    ActionIntent,
    ActionReceipt,
    ChannelTier,
    execution_outcome_meta,
)
from jizaihou.launcher.adapter_emitter import JrpAdapterEmitter
from jizaihou.protocol.jrp import JrpLoopbackClient, JrpProtocolError
from jizaihou.router import ChannelWaterfallRouter


class _RecordingDriver:
    def __init__(self, tier: ChannelTier, name: str, fn) -> None:
        self._tier = tier
        self._name = name
        self._fn = fn
        self.calls: list[ActionIntent] = []

    @property
    def name(self) -> str:
        return self._name

    @property
    def tier(self) -> ChannelTier:
        return self._tier

    def supports(self, intent: ActionIntent) -> bool:
        return True

    def execute(self, intent: ActionIntent) -> ActionReceipt:
        self.calls.append(intent)
        return self._fn(intent)


class TestExecutionOutcomeAndRouterGuards(unittest.TestCase):
    def test_execution_outcome_meta_validates_states(self) -> None:
        self.assertEqual(
            EXECUTION_STATES,
            frozenset({"not_started", "completed", "failed", "outcome_unknown"}),
        )
        meta = execution_outcome_meta(
            "outcome_unknown",
            retryable=False,
            fallback_allowed=False,
            reason_code="dispatch_timeout_unknown",
        )
        self.assertEqual(meta["execution_state"], "outcome_unknown")
        self.assertFalse(meta["retryable"])
        self.assertFalse(meta["fallback_allowed"])
        self.assertEqual(meta["reason_code"], "dispatch_timeout_unknown")
        with self.assertRaises(ValueError):
            execution_outcome_meta(
                "invalid_state",
                retryable=False,
                fallback_allowed=False,
                reason_code="x",
            )

    def test_router_never_retries_or_fallbacks_on_outcome_unknown(self) -> None:
        d2 = _RecordingDriver(
            ChannelTier.TIER_2_SEMANTIC_AX,
            "tier2_mock",
            lambda intent: ActionReceipt(
                intent_id=intent.intent_id,
                ok=False,
                channel_used=ChannelTier.TIER_2_SEMANTIC_AX,
                error="dispatch timed out after start",
                post_diff=execution_outcome_meta(
                    "outcome_unknown",
                    retryable=False,
                    fallback_allowed=False,
                    reason_code="dispatch_timeout_unknown",
                ),
            ),
        )
        d3 = _RecordingDriver(
            ChannelTier.TIER_3_VISUAL_GUI,
            "tier3_mock",
            lambda intent: ActionReceipt(
                intent_id=intent.intent_id,
                ok=True,
                channel_used=ChannelTier.TIER_3_VISUAL_GUI,
            ),
        )
        router = ChannelWaterfallRouter([d2, d3])
        intent = ActionIntent(
            intent_id="unk-1",
            domain="ui",
            operation="invoke",
            target="btn",
            params={"expect": {"retries": 3, "fallback_on_fail": True, "field": "ok", "equals": True}},
        )
        receipt = router.route(intent)
        self.assertFalse(receipt.ok)
        self.assertEqual(len(d2.calls), 1)
        self.assertEqual(len(d3.calls), 0)
        self.assertEqual(receipt.post_diff.get("execution_state"), "outcome_unknown")

    def test_router_never_retries_or_fallbacks_on_permission_or_readonly_reject(self) -> None:
        for reason_code in ("readonly_reject", "auth_failed", "unsafe_password_control"):
            with self.subTest(reason_code=reason_code):
                d2 = _RecordingDriver(
                    ChannelTier.TIER_2_SEMANTIC_AX,
                    "tier2_mock",
                    lambda intent, rc=reason_code: ActionReceipt(
                        intent_id=intent.intent_id,
                        ok=False,
                        channel_used=ChannelTier.TIER_2_SEMANTIC_AX,
                        error=f"blocked: {rc}",
                        post_diff=execution_outcome_meta(
                            "not_started",
                            retryable=False,
                            fallback_allowed=False,
                            reason_code=rc,
                        ),
                    ),
                )
                d3 = _RecordingDriver(
                    ChannelTier.TIER_3_VISUAL_GUI,
                    "tier3_mock",
                    lambda intent: ActionReceipt(
                        intent_id=intent.intent_id,
                        ok=True,
                        channel_used=ChannelTier.TIER_3_VISUAL_GUI,
                    ),
                )
                router = ChannelWaterfallRouter([d2, d3])
                intent = ActionIntent(
                    intent_id=f"perm-{reason_code}",
                    domain="ui",
                    operation="set_value",
                    target="pw",
                    params={"value": "abc", "expect": {"retries": 2, "fallback_on_fail": True}},
                )
                receipt = router.route(intent)
                self.assertFalse(receipt.ok)
                self.assertEqual(len(d2.calls), 1)
                self.assertEqual(len(d3.calls), 0)

    def test_router_blocks_set_value_fallback_on_fail_to_tier3(self) -> None:
        d2 = _RecordingDriver(
            ChannelTier.TIER_2_SEMANTIC_AX,
            "tier2_mock",
            lambda intent: ActionReceipt(
                intent_id=intent.intent_id,
                ok=False,
                channel_used=ChannelTier.TIER_2_SEMANTIC_AX,
                error="failed set_value",
            ),
        )
        d3 = _RecordingDriver(
            ChannelTier.TIER_3_VISUAL_GUI,
            "tier3_mock",
            lambda intent: ActionReceipt(
                intent_id=intent.intent_id,
                ok=True,
                channel_used=ChannelTier.TIER_3_VISUAL_GUI,
            ),
        )
        router = ChannelWaterfallRouter([d2, d3])
        intent = ActionIntent(
            intent_id="sv-1",
            domain="ui",
            operation="set_value",
            target="box",
            params={"value": "hello", "expect": {"retries": 0, "fallback_on_fail": True}},
        )
        receipt = router.route(intent)
        self.assertFalse(receipt.ok)
        self.assertEqual(len(d2.calls), 1)
        self.assertEqual(len(d3.calls), 0)


class TestWave8R1MultiAdapterJrp11(unittest.TestCase):
    def _emit(self, kind: str, port: int = 0) -> str:
        with tempfile.TemporaryDirectory() as tmp:
            return JrpAdapterEmitter().emit(kind, tmp, app_name="w8test", port=port).read_text(encoding="utf-8")

    def test_python_embed_defaults_readonly_and_aligns_mount_reality_slot(self) -> None:
        helper = self._emit("python_embed")
        self.assertIn("ALLOW_WRITES = False", helper)
        self.assertIn("allow_writes", helper)
        scope: dict[str, object] = {}
        exec(compile(helper, "<py_embed>", "exec"), scope)
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, JIZAIHOU_HOME=tmp):
            server = scope["attach_jizaihou_slot"](
                {"hp": 10},
                auth_token="tok-ro",
                slot_id="py-slot-1",
                auto_announce=False,
            )
            try:
                client = JrpLoopbackClient()
                hs = client.handshake(server.endpoint, auth_token="tok-ro")
                self.assertEqual(hs["version"], "1.1")
                self.assertEqual(hs["access_mode"], "inspect_only")
                self.assertTrue(hs["inspect_only"])
                self.assertEqual(client.inspect(server.endpoint, "hp", auth_token="tok-ro")["value"], 10)
                with self.assertRaises(JrpProtocolError) as ctx:
                    client.mutate(server.endpoint, path="hp", value=99, auth_token="tok-ro")
                self.assertEqual(ctx.exception.code, -32004)
            finally:
                server.stop()

    def test_node_jrp11_frame_cap_unknown_method_and_env_preservation(self) -> None:
        node = shutil.which("node")
        if node is None:
            self.skipTest("Node.js unavailable")
        script = self._emit("node_preload")
        self.assertNotIn("delete process.env.JIZAIHOU_AUTH_TOKEN", script)
        harness = script + """
server.ref();
await new Promise(resolve => server.on('listening', resolve));
const port = server.address().port;
const sendRaw = (chunks) => new Promise((resolve, reject) => {
  const s = net.createConnection(port, '127.0.0.1');
  let out = '';
  s.on('error', reject);
  s.on('data', d => { out += d.toString('utf8'); });
  s.on('end', () => resolve(out));
  for (const c of chunks) s.write(c);
  setTimeout(() => s.end(), 120);
});
const r1 = await sendRaw([
  JSON.stringify({jsonrpc: '2.0', id: 1, method: 'jrp.handshake'}) + '\\n',
  JSON.stringify({jsonrpc: '2.0', id: 2, method: 'jrp.unknown_read'}) + '\\n',
  JSON.stringify({jsonrpc: '2.0', id: 3, method: 'jrp.inspect', params: {path: 'process.env'}}) + '\\n',
]);
const oversize = 'x'.repeat(1048580) + '\\n';
const r2 = await sendRaw([oversize]);
const envStillSet = process.env.JIZAIHOU_AUTH_TOKEN === 'secret-node-token';
server.close();
console.log(JSON.stringify({ r1, r2, envStillSet }));
"""
        proc = subprocess.run(
            [node, "--input-type=module", "-"],
            input=harness,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=15,
            env={**os.environ, "JIZAIHOU_AUTH_TOKEN": "secret-node-token"},
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        data = json.loads(proc.stdout)
        self.assertTrue(data["envStillSet"])
        self.assertNotIn("secret-node-token", data["r1"])
        lines = [json.loads(line) for line in data["r1"].strip().splitlines() if line.strip()]
        hs = lines[0]["result"]
        self.assertEqual(hs["protocol"], "JRP")
        self.assertEqual(hs["version"], "1.1")
        self.assertEqual(hs["access_mode"], "inspect_only")
        self.assertIn("capabilities", hs)
        self.assertEqual(lines[1]["error"]["code"], -32601)
        if data["r2"].strip():
            err = json.loads(data["r2"].strip().splitlines()[0])
            self.assertEqual(err["error"]["code"], -32600)

    def test_blender_selectors_nonblocking_concurrent_frame_cap_and_generation_guard(self) -> None:
        source = self._emit("blender_addon")
        bpy = types.ModuleType("bpy")
        scene = types.SimpleNamespace(name="SceneA", hp=100, _secret="hidden")
        bpy.context = types.SimpleNamespace(scene=scene)
        bpy.app = types.SimpleNamespace(
            timers=types.SimpleNamespace(
                _fn=None,
                register=lambda fn, persistent=True: setattr(bpy.app.timers, "_fn", fn),
                is_registered=lambda fn: bpy.app.timers._fn is fn,
                unregister=lambda fn: setattr(bpy.app.timers, "_fn", None),
            )
        )
        ns: dict[str, object] = {}
        with patch.dict(sys.modules, {"bpy": bpy}):
            exec(compile(source, "<blender-w8>", "exec"), ns)

        ns["ALLOW_WRITES"] = True
        ns["AUTH_TOKEN"] = "blend-tok"
        ns["register"]()
        try:
            deadline = time.monotonic() + 3.0
            while ns["_SERVER"] is None:
                self.assertLess(time.monotonic(), deadline)
                time.sleep(0.01)
            port = ns["_SERVER"].getsockname()[1]

            def drain_loop() -> None:
                while not ns["_STOP"].is_set():
                    ns["_drain_main_queue"]()
                    time.sleep(0.01)

            drainer = threading.Thread(target=drain_loop, daemon=True)
            drainer.start()

            # Client 1 holds an incomplete half-line open; Client 2 must NOT block!
            slow = socket.create_connection(("127.0.0.1", port), timeout=3.0)
            self.addCleanup(slow.close)
            slow.sendall(b'{"jsonrpc":"2.0","id":1,"method":"jrp.inspect"')  # no newline!

            fast = socket.create_connection(("127.0.0.1", port), timeout=3.0)
            self.addCleanup(fast.close)

            def rpc(sock: socket.socket, payload: dict[str, object]) -> dict[str, object]:
                sock.sendall((json.dumps(payload) + "\n").encode("utf-8"))
                buf = b""
                while b"\n" not in buf:
                    chunk = sock.recv(4096)
                    if not chunk:
                        break
                    buf += chunk
                return json.loads(buf.split(b"\n", 1)[0].decode("utf-8"))

            hs = rpc(fast, {"jsonrpc": "2.0", "id": 10, "method": "jrp.handshake"})["result"]
            self.assertEqual(hs["version"], "1.1")
            self.assertEqual(hs["access_mode"], "mutable")
            self.assertIn("jrp.inspect_batch", hs["methods"])

            batch = rpc(
                fast,
                {
                    "jsonrpc": "2.0",
                    "id": 11,
                    "method": "jrp.inspect_batch",
                    "params": {"paths": ["hp", "_secret"]},
                },
            )["result"]
            self.assertEqual(batch["values"]["hp"], 100)
            self.assertIn("_secret", batch["errors"])

            unk = rpc(fast, {"jsonrpc": "2.0", "id": 12, "method": "jrp.nope"})
            self.assertEqual(unk["error"]["code"], -32601)

            bad_rev = rpc(
                fast,
                {
                    "jsonrpc": "2.0",
                    "id": 13,
                    "method": "jrp.mutate",
                    "params": {"path": "hp", "value": 50, "expected_rev": 0.5, "auth_token": "blend-tok"},
                },
            )
            self.assertEqual(bad_rev["error"]["code"], -32002)

            # Oversize frame rejected with -32600
            big = socket.create_connection(("127.0.0.1", port), timeout=3.0)
            self.addCleanup(big.close)
            big.sendall(b"{" + b"a" * 1048600 + b"\n")
            big_resp = big.recv(4096)
            if big_resp:
                self.assertEqual(json.loads(big_resp.decode("utf-8").splitlines()[0])["error"]["code"], -32600)
        finally:
            ns["unregister"]()

        # Generation guard: a task queued before generation bump must not mutate scene when drained
        err_box: list[BaseException] = []
        def stale_call() -> None:
            try:
                ns["_run_on_main_thread"](lambda: setattr(scene, "hp", 777))
            except BaseException as exc:
                err_box.append(exc)

        ns["register"]()
        try:
            q_thread = threading.Thread(target=stale_call, daemon=True)
            q_thread.start()
            deadline = time.monotonic() + 2.0
            while ns["_MAIN_QUEUE"].empty():
                self.assertLess(time.monotonic(), deadline)
                time.sleep(0.005)
            ns["_GENERATION"] = int(ns.get("_GENERATION", 0)) + 1
            ns["_drain_main_queue"]()
            q_thread.join(timeout=2.0)
        finally:
            ns["unregister"]()
        self.assertEqual(scene.hp, 100)
        self.assertTrue(err_box)

    def test_godot_jrp11_nested_paths_and_strict_contracts(self) -> None:
        gd = self._emit("godot_autoload")
        self.assertIn('const PROTOCOL_VERSION := "1.1"', gd)
        self.assertIn('"access_mode"', gd)
        self.assertIn('"capabilities"', gd)
        self.assertIn("_parse_path", gd)
        self.assertIn("_resolve_parent", gd)
        self.assertIn("_inspect_path", gd)
        self.assertIn("_assign_path", gd)
        self.assertIn("-32601", gd)
        # Strict integer check (no fractional float slipping as integer)
        self.assertTrue("is_equal_approx" in gd or "floor(" in gd or "int(expected_rev)" in gd)


if __name__ == "__main__":
    unittest.main()
