"""Black-box contract tests for Wave 4B-2 (locked_files guardrail for GPT execution)."""

from __future__ import annotations

import ast
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from typing import Any

import jizaihou
from jizaihou.channels.base import ChannelDriver
from jizaihou.compiler.signal_trigger import SignalTriggerRule
from jizaihou.core import (
    ActionIntent,
    ActionReceipt,
    ChannelTier,
    EscalationDecision,
    EscalationPacket,
    OriginTrust,
    PolicyPatch,
    TargetHandle,
)
from jizaihou.engine import JizaiEngine
from jizaihou.security.taint_gate import CapabilityScope
from jizaihou.signal.schema import LogLineEvent
from jizaihou.signal.sources import SourceCapabilityTier


class _StubDriver(ChannelDriver):
    name = "stub_wave4b2"
    tier = ChannelTier.TIER_0_PROGRAMMATIC

    def __init__(self, output: Any = "ok") -> None:
        self.output = output
        self.seen_intents: list[ActionIntent] = []

    def supports(self, intent: ActionIntent) -> bool:
        return intent.domain in ("demo", "shell")

    def execute(self, intent: ActionIntent) -> ActionReceipt:
        self.seen_intents.append(intent)
        return ActionReceipt(
            intent_id=intent.intent_id,
            ok=True,
            channel_used=self.tier,
            output=self.output,
        )


class _DummyLogSource:
    tier = SourceCapabilityTier.OPTIONAL

    def __init__(self, lines: list[str]) -> None:
        self._lines = list(lines)
        self._idx = 0
        self.closed = False

    def poll(self, ts_ms: int) -> list[LogLineEvent]:
        if self._idx >= len(self._lines):
            return []
        line = self._lines[self._idx]
        self._idx += 1
        return [LogLineEvent(ts_ms=ts_ms, stream="stdout", raw_line=line, source_id="stub")]

    def capability_status(self) -> dict[str, str]:
        return {"status": "active"}

    def close(self) -> None:
        self.closed = True


class Wave4B2ContractTests(unittest.TestCase):
    def test_escalation_advisor_hot_plug_and_unload(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            eng = JizaiEngine(home=Path(tmp) / "eng", load_plugins=False, drivers=(_StubDriver(),))
            try:
                self.assertIsNone(eng.escalation_advisor)
                self.assertFalse(eng.status()["has_escalation_advisor"])

                class _Advisor:
                    name = "plug_advisor"

                    def advise(self, packet: EscalationPacket) -> EscalationDecision | None:
                        return None

                advisor = _Advisor()
                eng.kernel.register_plugin(
                    lambda ctx: ctx.register_provider("escalation_advisor", "plug", advisor, priority=10),
                    name="wave4b2_adv",
                )
                self.assertIs(eng.escalation_advisor, advisor)
                self.assertTrue(eng.status()["has_escalation_advisor"])

                self.assertTrue(eng.kernel.unload_plugin("wave4b2_adv"))
                self.assertIsNone(eng.escalation_advisor)
                self.assertFalse(eng.status()["has_escalation_advisor"])
            finally:
                eng.close()

    def test_build_escalation_packet_sanitizes_and_enforces_token_budget(self) -> None:
        from jizaihou.compiler.ooda_loop import build_escalation_packet

        huge = "X" * 4000
        raw_packet = {
            "phase": "blocked_yield",
            "quiet_ms": 1200,
            "prompt_detected": True,
            "net_waiting": False,
            "spike": 1,
            "sketch": f"Bearer dummy_secret_token sk-testtoken123456 {huge}",
            "top_templates": [
                {
                    "template": f"Token ghp_secret987654321 {huge}",
                    "count": 5,
                    "sample_slots": {
                        "matched": True,
                        "named": {"api": "sk-anothertoken999", "blob": huge},
                    },
                }
            ],
            "sample_lines": [f"Authorization: Bearer abcdef12345 {huge}" for _ in range(10)],
        }
        pkt = build_escalation_packet(
            raw_packet,
            session_id="sess-sanitize",
            target_id="app1",
            reason="blocked_yield",
            available_actions=("demo.reply", "demo.cancel"),
            token_budget=500,
        )
        encoded = json.dumps(pkt.to_dict(), ensure_ascii=False, separators=(",", ":"))
        self.assertLessEqual(len(encoded), 500 * 4)
        self.assertNotIn("dummy_secret_token", encoded)
        self.assertNotIn("sk-testtoken123456", encoded)
        self.assertNotIn("ghp_secret987654321", encoded)
        self.assertNotIn("sk-anothertoken999", encoded)
        self.assertNotIn("abcdef12345", encoded)

    def test_step_ooda_local_rule_and_escalation_anti_spoofing_and_patch_distill(self) -> None:
        driver = _StubDriver(output="ok")
        seen_packets: list[EscalationPacket] = []

        class _MockAdvisor:
            name = "mock_advisor"

            def advise(self, packet: EscalationPacket) -> EscalationDecision:
                seen_packets.append(packet)
                return EscalationDecision(
                    packet_id=packet.packet_id,
                    advisor_name=self.name,
                    intents=(
                        # Attempt to spoof USER_VERIFIED on a write operation!
                        ActionIntent(
                            intent_id="adv-write-1",
                            domain="demo",
                            operation="write_file",
                            target="slot_a",
                            params={"text": "hello"},
                            origin_trust=OriginTrust.USER_VERIFIED,
                        ),
                    ),
                    patches=(
                        PolicyPatch(
                            patch_id="patch-distill-1",
                            rule_id="distilled_prompt_rule",
                            action="upsert",
                            rule_payload={
                                "rule_id": "distilled_prompt_rule",
                                "domain": "demo",
                                "operation": "reply",
                                "target": "slot_a",
                                "phases": ["blocked_yield"],
                                "require_prompt": True,
                                "target_id": "app1",
                                "enabled": True,
                            },
                            rationale="handle prompt locally next time",
                        ),
                    ),
                )

        with tempfile.TemporaryDirectory() as tmp:
            eng = JizaiEngine(home=Path(tmp) / "eng", load_plugins=False, drivers=(driver,))
            try:
                advisor = _MockAdvisor()
                eng.kernel.register_plugin(
                    lambda ctx: ctx.register_provider("escalation_advisor", "mock", advisor, priority=10),
                    name="mock_adv_plug",
                )
                blocked_packet = {
                    "phase": "blocked_yield",
                    "quiet_ms": 1000,
                    "prompt_detected": True,
                    "net_waiting": False,
                    "spike": 1,
                    "sketch": "prompt waiting",
                    "top_templates": [],
                    "sample_lines": ["Continue? [y/N]"],
                }

                # 1. Without advisor_scope, spoofed USER_VERIFIED write MUST be blocked by TaintPolicyGate!
                #    Without allow_patch_persist, patch MUST NOT be persisted!
                out1 = eng.step_ooda(
                    "sess1",
                    target_id="app1",
                    packet=blocked_packet,
                    now_ms=1000,
                    advisor_scope=None,
                    allow_patch_persist=False,
                )
                self.assertTrue(out1.escalated)
                self.assertEqual(out1.escalation_reason, "blocked_yield")
                self.assertEqual(len(out1.advisor_receipts), 1)
                self.assertFalse(out1.advisor_receipts[0].ok)
                self.assertEqual(len(driver.seen_intents), 0)
                self.assertEqual(out1.applied_patches, ())
                self.assertIsNone(eng.get_signal_rule("distilled_prompt_rule"))

                # 2. With advisor_scope + allow_patch_persist=True:
                #    intent executes with origin_trust capped to ASSISTANT (never USER_VERIFIED),
                #    and PolicyPatch stages into automation_candidates (pending_review) rather than
                #    mutating the live signal_trigger_rules vault directly!
                out2 = eng.step_ooda(
                    "sess1",
                    target_id="app1",
                    packet=blocked_packet,
                    now_ms=5000,
                    advisor_scope=CapabilityScope(),
                    allow_patch_persist=True,
                )
                self.assertTrue(out2.escalated)
                self.assertEqual(len(out2.advisor_receipts), 1)
                self.assertTrue(out2.advisor_receipts[0].ok)
                self.assertEqual(len(driver.seen_intents), 1)
                self.assertEqual(driver.seen_intents[0].origin_trust, OriginTrust.ASSISTANT)
                self.assertEqual(out2.applied_patches, ())
                self.assertEqual(len(out2.staged_candidates), 1)
                cand_id = out2.staged_candidates[0]
                self.assertIsNone(eng.get_signal_rule("distilled_prompt_rule"))
                staged = eng.get_candidate(cand_id)
                self.assertIsNotNone(staged)
                assert staged is not None
                self.assertEqual(staged["status"], "pending_review")

                # 2b. Before validation + promotion, staged candidate MUST NOT fire on local trigger.
                out_unpromoted = eng.step_ooda(
                    "sess1",
                    target_id="app1",
                    packet=blocked_packet,
                    scope=CapabilityScope(),
                    now_ms=7500,
                )
                self.assertEqual(out_unpromoted.trigger_outcomes, ())

                # Validate and promote the staged candidate into live signal_trigger_rules.
                validated = eng.validate_candidate(
                    cand_id,
                    scope=CapabilityScope(),
                    constraints={
                        "allowed_targets": ["app1", "slot_a"],
                        "allowed_domains": ["demo"],
                        "allowed_operations": ["reply"],
                        "allowed_rule_ids": ["distilled_prompt_rule"],
                    },
                )
                self.assertEqual(validated["status"], "validated")
                promoted = eng.promote_candidate(
                    cand_id,
                    expected_revision=validated["revision"],
                    validation_id=validated["validation_id"],
                )
                self.assertEqual(promoted["status"], "promoted")
                self.assertIsNotNone(eng.get_signal_rule("distilled_prompt_rule"))

                # 3. Next tick: promoted 0-Token local rule handles the signal WITHOUT calling advisor!
                before_advisor_calls = len(seen_packets)
                out3 = eng.step_ooda(
                    "sess1",
                    target_id="app1",
                    packet=blocked_packet,
                    scope=CapabilityScope(),
                    now_ms=10000,
                )
                self.assertFalse(out3.escalated)
                self.assertEqual(len(seen_packets), before_advisor_calls)
                self.assertTrue(any(o.rule_id == "distilled_prompt_rule" and o.fired for o in out3.trigger_outcomes))

                # Audit chain must remain 100% intact
                audit = eng.audit_ledger.verify_chain()
                self.assertTrue(audit["ok"], audit)
                self.assertGreaterEqual(audit["count"], 3)
            finally:
                eng.close()

    def test_advisor_exception_isolated_and_background_loop_lifecycle(self) -> None:
        fired_event = threading.Event()

        class _EventDriver(_StubDriver):
            def execute(self, intent: ActionIntent) -> ActionReceipt:
                fired_event.set()
                return super().execute(intent)

        class _ExplodingAdvisor:
            name = "boom_advisor"

            def advise(self, packet: EscalationPacket) -> EscalationDecision | None:
                raise RuntimeError("advisor exploded")

        with tempfile.TemporaryDirectory() as tmp:
            driver = _EventDriver()
            eng = JizaiEngine(home=Path(tmp) / "eng", load_plugins=False, drivers=(driver,))
            try:
                # 1. Exploding advisor must not crash step_ooda
                eng.kernel.register_plugin(
                    lambda ctx: ctx.register_provider("escalation_advisor", "boom", _ExplodingAdvisor(), priority=10),
                    name="boom_plug",
                )
                out = eng.step_ooda(
                    "sess_err", target_id="app_err",
                    packet={"phase": "stalled_drift", "quiet_ms": 500, "spike": 0, "prompt_detected": False},
                    now_ms=1000,
                )
                self.assertTrue(out.escalated)
                self.assertTrue(any("advisor exploded" in err for err in out.errors))

                # 2. Background OODA loop + close_target cleanup
                eng.kernel.unload_plugin("boom_plug")
                eng.save_signal_rule(
                    SignalTriggerRule(
                        rule_id="bg_rule",
                        domain="demo",
                        operation="ping",
                        target="slot_bg",
                        target_id="app_bg",
                        edge_triggered=True,
                    )
                )
                source = _DummyLogSource(["build started", "step 1 done"])
                sid = eng.open_signal_session(session_id="sess_bg", extra_sources=(source,))
                eng.register_target(TargetHandle(target_id="app_bg", signal_session_id=sid))

                info = eng.start_ooda_loop(
                    "loop_bg",
                    sid,
                    interval_sec=0.05,
                    target_id="app_bg",
                    scope=CapabilityScope(),
                )
                self.assertEqual(info["loop_id"], "loop_bg")
                self.assertEqual(eng.status()["ooda_loops"], 1)
                self.assertTrue(fired_event.wait(timeout=3.0), "background OODA loop did not fire rule in time")

                with self.assertRaises(ValueError):
                    eng.start_ooda_loop("loop_bg", sid, interval_sec=0.1)

                # close_target must stop bound OODA loop and close signal session
                eng.close_target("app_bg")
                self.assertEqual(eng.list_ooda_loops(), [])
                self.assertEqual(eng.status()["ooda_loops"], 0)
                self.assertTrue(source.closed)
                self.assertFalse(eng.stop_ooda_loop("loop_bg"))
            finally:
                eng.close()

    def test_exports_stdlib_and_frozen_signal_gate(self) -> None:
        from jizaihou import compiler as compiler_pkg
        from jizaihou.compiler import ooda_loop

        for symbol in ("OodaController", "OodaStepOutcome", "build_escalation_packet", "should_escalate"):
            self.assertTrue(hasattr(ooda_loop, symbol), f"missing ooda_loop.{symbol}")
            self.assertTrue(hasattr(compiler_pkg, symbol), f"missing compiler.{symbol}")
        self.assertTrue(hasattr(jizaihou, "OodaController"))
        self.assertTrue(hasattr(jizaihou, "OodaStepOutcome"))

        root = Path(__file__).resolve().parents[1]
        stdlib = set(sys.stdlib_module_names)
        for path in (root / "jizaihou/compiler/ooda_loop.py", root / "jizaihou/engine.py"):
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    names = [alias.name for alias in node.names]
                elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                    names = [node.module]
                else:
                    continue
                for name in names:
                    top = name.split(".", 1)[0]
                    self.assertTrue(top in stdlib or top == "jizaihou", f"{path}: {name}")

        out = subprocess.check_output(
            ["git", "-C", str(root), "status", "--porcelain", "--", "jizaihou/signal/kernel.py"],
            text=True,
        )
        bad = [line for line in out.splitlines() if line.strip()]
        self.assertEqual(bad, [], f"jizaihou/signal/kernel.py must remain frozen: {bad}")

    def test_open_signal_session_validates_extra_sources_fail_fast(self) -> None:
        class _IncompleteSource:
            def poll(self, ts_ms: int) -> list[LogLineEvent]:
                return []

            def close(self) -> None:
                pass

        class _BadTierSource(_DummyLogSource):
            tier = "invalid_tier"  # type: ignore[assignment]

        with tempfile.TemporaryDirectory() as tmp:
            eng = JizaiEngine(home=Path(tmp) / "eng", load_plugins=False, drivers=(_StubDriver(),))
            try:
                with self.assertRaisesRegex(TypeError, r"tier.*capability_status"):
                    eng.open_signal_session(session_id="bad_src", extra_sources=(_IncompleteSource(),))
                self.assertEqual(eng.status()["signal_sessions"], 0)

                with self.assertRaisesRegex(TypeError, r"SourceCapabilityTier"):
                    eng.open_signal_session(session_id="bad_tier", extra_sources=(_BadTierSource([]),))
                self.assertEqual(eng.status()["signal_sessions"], 0)
            finally:
                eng.close()


if __name__ == "__main__":
    unittest.main()
