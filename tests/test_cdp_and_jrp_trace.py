from __future__ import annotations

import unittest
from typing import Any

from jizaihou.core.contracts import ActionIntent, ApprovalTier, OriginTrust
from jizaihou.protocol.cdp_bridge import CdpVirtualStateSlot
from jizaihou.protocol.jrp import (
    JRP_METHODS,
    JRP_WRITE_METHODS,
    STATE_OPERATIONS,
    JrpLoopbackClient,
    JrpProtocolError,
    JrpSlotServer,
)
from jizaihou.security.taint_gate import TaintPolicyGate, _WRITE_OPERATIONS
from jizaihou.state.live_slot import LiveStateSlot


class _FakeCdpSession:
    """Minimal mock of PersistentCdpSession for testing CdpVirtualStateSlot trace hooks."""

    def __init__(self) -> None:
        self.expressions: list[str] = []
        self.closed: bool = False
        self.trace_installed: bool = False
        self.restored_count: int = 0
        self.fake_events: list[dict[str, Any]] = []

    def evaluate_json(self, expression: str, *, await_promise: bool = False) -> Any:
        self.expressions.append(expression)
        if "globalThis.__JIZAI_TRACE__ = {" in expression:
            self.trace_installed = True
            return {
                "ok": True,
                "active": True,
                "backend": "cdp_js_hook",
                "target_path": "store",
                "wrapped_methods": ["setTheme", "addScore"],
                "max_events": 50,
            }
        if "delete globalThis.__JIZAI_TRACE__;" in expression:
            was_installed = self.trace_installed
            self.trace_installed = False
            self.restored_count = 2 if was_installed else 0
            return {
                "ok": True,
                "active": False,
                "backend": "cdp_js_hook",
                "target_path": "store",
                "restored_count": self.restored_count,
                "events": list(self.fake_events) if was_installed else [],
            }
        return {"ok": True}

    def close(self) -> None:
        self.closed = True


class _DemoTargetApp:
    def __init__(self) -> None:
        self.theme: str = "light"
        self.score: int = 10

    def set_theme(self, name: str) -> str:
        self.theme = name
        return self.theme

    def add_score(self, delta: int) -> int:
        self.score += delta
        return self.score


class TestCdpAndJrpTrace(unittest.TestCase):
    def test_cdp_trace_start_stop_and_distill(self) -> None:
        session = _FakeCdpSession()
        slot = CdpVirtualStateSlot(
            slot_id="cdp-trace-1",
            session=session,  # type: ignore[arg-type]
            app_name="demo_web",
            root_expr="window.__APP__",
        )
        started = slot.trace_start(
            target_path="store",
            watch_paths=["store.theme", "store.score"],
            max_events=50,
        )
        self.assertTrue(started["active"])
        self.assertEqual(started["backend"], "cdp_js_hook")
        self.assertEqual(started["wrapped_methods"], ["setTheme", "addScore"])
        self.assertTrue(session.trace_installed)

        # Verify generated JS enforces private/prototype safety guards
        install_js = session.expressions[-1]
        self.assertIn("k.startsWith('_')", install_js)
        self.assertIn("'__proto__'", install_js)
        self.assertIn("'prototype'", install_js)
        self.assertIn("'constructor'", install_js)

        session.fake_events = [
            {
                "method": "setTheme",
                "command": "store.setTheme",
                "args": ["dark"],
                "mutated_paths": ["store.theme"],
                "ts": 1.0,
            },
            {
                "method": "addScore",
                "command": "store.addScore",
                "args": [25],
                "mutated_paths": ["store.score"],
                "ts": 2.0,
            },
        ]

        stopped = slot.trace_stop()
        self.assertFalse(stopped["active"])
        self.assertFalse(session.trace_installed)
        self.assertEqual(stopped["restored_count"], 2)
        self.assertEqual(stopped["mutated_paths"], ["store.theme", "store.score"])
        self.assertIn("store.theme", stopped["what_wrote"])
        self.assertEqual(len(stopped["distilled_commands"]), 2)
        self.assertEqual(stopped["distilled_commands"][0]["command"], "store.setTheme")
        self.assertEqual(stopped["distilled_commands"][0]["effect"], "memory_only")

    def test_cdp_close_restores_active_trace_hook(self) -> None:
        session = _FakeCdpSession()
        slot = CdpVirtualStateSlot(
            slot_id="cdp-trace-2",
            session=session,  # type: ignore[arg-type]
            app_name="demo_web",
            root_expr="window.__APP__",
        )
        slot.trace_start(target_path="store")
        self.assertTrue(session.trace_installed)

        slot.close()
        self.assertFalse(session.trace_installed)
        self.assertTrue(session.closed)
        self.assertEqual(session.restored_count, 2)

    def test_jrp_remote_trace_roundtrip(self) -> None:
        app = _DemoTargetApp()
        slot = LiveStateSlot("jrp-trace-1", app, app_name="demo_app")
        server = JrpSlotServer(slot, access_mode="mutable", auth_token="wave5-test")
        server.start()
        try:
            client = JrpLoopbackClient()
            started = client.trace_start(
                server.endpoint,
                watch_paths=["theme", "score"],
                max_events=50,
                duration_sec=5.0,
                auth_token="wave5-test",
            )
            self.assertTrue(started["active"])

            app.set_theme("dark")
            app.add_score(42)

            stopped = client.trace_stop(server.endpoint, auth_token="wave5-test")
            self.assertFalse(stopped["active"])
            self.assertIn("theme", stopped["mutated_paths"])
            self.assertIn("score", stopped["mutated_paths"])
            self.assertIn("theme", stopped["what_wrote"])
            self.assertTrue(len(stopped["distilled_commands"]) >= 1)
        finally:
            server.stop()
            slot.close()

    def test_jrp_inspect_only_blocks_trace_with_32004(self) -> None:
        self.assertIn("jrp.trace_start", JRP_WRITE_METHODS)
        self.assertIn("jrp.trace_stop", JRP_WRITE_METHODS)
        self.assertIn("jrp.trace_start", JRP_METHODS)
        self.assertIn("jrp.trace_stop", JRP_METHODS)
        self.assertIn("state_trace_start", STATE_OPERATIONS)
        self.assertIn("state_trace_stop", STATE_OPERATIONS)

        app = _DemoTargetApp()
        slot = LiveStateSlot("jrp-trace-ro", app, app_name="readonly_app")
        server = JrpSlotServer(slot, access_mode="inspect_only")
        server.start()
        try:
            client = JrpLoopbackClient()
            with self.assertRaises(JrpProtocolError) as ctx_start:
                client.trace_start(
                    server.endpoint,
                    watch_paths=["theme"],
                )
            self.assertEqual(ctx_start.exception.code, -32004)

            with self.assertRaises(JrpProtocolError) as ctx_stop:
                client.trace_stop(server.endpoint)
            self.assertEqual(ctx_stop.exception.code, -32004)
        finally:
            server.stop()
            slot.close()

    def test_taint_gate_blocks_untrusted_trace_operations(self) -> None:
        self.assertIn("state_trace_start", _WRITE_OPERATIONS)
        self.assertIn("state_trace_stop", _WRITE_OPERATIONS)

        gate = TaintPolicyGate()
        for op in ("state_trace_start", "state_trace_stop"):
            verdict = gate.evaluate(
                ActionIntent(
                    intent_id=f"taint-{op}",
                    domain="state",
                    operation=op,
                    target="trace-slot",
                    origin_trust=OriginTrust.UNTRUSTED_EXTERNAL,
                )
            )
            self.assertFalse(verdict.allowed)
            self.assertEqual(verdict.tier, ApprovalTier.L1_APPROVAL)


if __name__ == "__main__":
    unittest.main()
