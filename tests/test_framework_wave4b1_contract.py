"""Black-box contract tests for Wave 4B-1 (locked_files guardrail for GPT execution)."""

from __future__ import annotations

import ast
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from typing import Any

import jizaihou
from jizaihou.channels.base import ChannelDriver
from jizaihou.compiler.signal_trigger import SignalRuleTrigger, SignalTriggerRule
from jizaihou.core import (
    ActionIntent,
    ActionReceipt,
    ChannelTier,
    JizaiKernel,
    JizaiSQLiteHub,
    OriginTrust,
    PROVIDER_KINDS,
    SCHEMA_VERSION,
)
from jizaihou.engine import JizaiEngine
from jizaihou.security.taint_gate import CapabilityScope


class _StubDriver(ChannelDriver):
    name = "stub_wave4b1"
    tier = ChannelTier.TIER_0_PROGRAMMATIC

    def __init__(self, output: Any = "done") -> None:
        self.output = output
        self.seen_intents: list[ActionIntent] = []

    def supports(self, intent: ActionIntent) -> bool:
        return intent.domain == "demo"

    def execute(self, intent: ActionIntent) -> ActionReceipt:
        self.seen_intents.append(intent)
        return ActionReceipt(
            intent_id=intent.intent_id,
            ok=True,
            channel_used=self.tier,
            output=self.output,
        )


class Wave4B1ContractTests(unittest.TestCase):
    def test_provider_kinds_six_slots_and_bare_kernel_purity(self) -> None:
        self.assertEqual(
            PROVIDER_KINDS,
            (
                "channel_driver",
                "grounder",
                "policy_guard",
                "skill_compiler",
                "state_adapter",
                "escalation_advisor",
            ),
        )
        with tempfile.TemporaryDirectory() as tmp:
            kernel = JizaiKernel(home=Path(tmp) / "k", auto_load_plugins=False)
            try:
                self.assertIsNone(kernel.providers.get("escalation_advisor"))

                class _DummyAdvisor:
                    name = "dummy_advisor"

                    def advise(self, packet: Any) -> Any:
                        return None

                advisor = _DummyAdvisor()
                kernel.register_plugin(
                    lambda ctx: ctx.register_provider("escalation_advisor", "dummy", advisor, priority=10),
                    name="advisor_plugin",
                )
                self.assertIs(kernel.providers.get("escalation_advisor"), advisor)
                self.assertTrue(kernel.unload_plugin("advisor_plugin"))
                self.assertIsNone(kernel.providers.get("escalation_advisor"))
            finally:
                kernel.close()

    def test_escalation_contracts_exports_roundtrip_and_validation(self) -> None:
        from jizaihou.core import contracts as core_contracts
        from jizaihou import core as core_pkg

        for symbol in ("EscalationPacket", "PolicyPatch", "EscalationDecision", "EscalationAdvisor"):
            self.assertTrue(hasattr(core_contracts, symbol), f"missing core.contracts.{symbol}")
            self.assertTrue(hasattr(core_pkg, symbol), f"missing core.{symbol}")
            self.assertTrue(hasattr(jizaihou, symbol), f"missing jizaihou.{symbol}")
            self.assertIs(getattr(core_pkg, symbol), getattr(core_contracts, symbol))
            self.assertIs(getattr(jizaihou, symbol), getattr(core_contracts, symbol))

        EscalationPacket = core_contracts.EscalationPacket
        PolicyPatch = core_contracts.PolicyPatch
        EscalationDecision = core_contracts.EscalationDecision

        pkt = EscalationPacket(
            packet_id="pkt-1",
            session_id="sess-1",
            target_id="app-1",
            reason="blocked_yield",
            phase="blocked_yield",
            quiet_ms=1500,
            prompt_detected=True,
            net_waiting=False,
            spike=1,
            cold_start_sketch="p=blocked_yield;q=1500",
            top_templates=({"template": "Proceed? <*>", "count": 2},),
            sample_lines=("Proceed? [y/N]",),
            slots={"choice": "y/N"},
            available_actions=("demo.reply",),
            token_budget=500,
            created_at="2026-12-05T16:00:00+00:00",
        )
        pkt_roundtrip = EscalationPacket.from_dict(pkt.to_dict())
        self.assertEqual(pkt_roundtrip, pkt)

        with self.assertRaises(ValueError):
            EscalationPacket(packet_id="", session_id="s1")
        with self.assertRaises(ValueError):
            EscalationPacket(packet_id="p1", session_id="s1", quiet_ms=-1)
        with self.assertRaises(ValueError):
            EscalationPacket(packet_id="p1", session_id="s1", token_budget=0)

        patch = PolicyPatch(
            patch_id="patch-1",
            rule_id="rule-1",
            action="upsert",
            rule_payload={
                "rule_id": "rule-1",
                "domain": "demo",
                "operation": "reply",
                "target": "t1",
            },
            rationale="auto-reply on prompt",
            origin_trust=OriginTrust.ASSISTANT,
        )
        patch_roundtrip = PolicyPatch.from_dict(patch.to_dict())
        self.assertEqual(patch_roundtrip, patch)

        with self.assertRaises(ValueError):
            PolicyPatch(patch_id="p1", rule_id="r1", action="drop_all")

        intent = ActionIntent(
            intent_id="act-1",
            domain="demo",
            operation="reply",
            target="t1",
            params={"text": "yes"},
            origin_trust=OriginTrust.ASSISTANT,
        )
        decision = EscalationDecision(
            packet_id="pkt-1",
            advisor_name="stub_advisor",
            intents=(intent,),
            patches=(patch,),
            note="respond once and distill rule",
            metadata={"confidence": 0.9},
        )
        dec_roundtrip = EscalationDecision.from_dict(decision.to_dict())
        self.assertEqual(dec_roundtrip, decision)

    def test_sqlite_signal_rule_vault_crud_filtering_and_persistence(self) -> None:
        rule_a = SignalTriggerRule(
            rule_id="r_app1",
            domain="demo",
            operation="reply",
            target="slot_a",
            phases=("blocked_yield",),
            require_prompt=True,
            min_quiet_ms=200,
            slot_key="code",
            slot_equals="42",
            param_template={"answer": "${code}"},
            cooldown_ms=1000,
            edge_triggered=True,
            enabled=True,
            target_id="app1",
            post_condition={"kind": "output_equals", "value": "done"},
        )
        rule_global = SignalTriggerRule(
            rule_id="r_global",
            domain="demo",
            operation="ping",
            target="slot_g",
            enabled=True,
            target_id=None,
        )
        rule_disabled = SignalTriggerRule(
            rule_id="r_disabled",
            domain="demo",
            operation="noop",
            target="slot_d",
            enabled=False,
            target_id="app1",
        )

        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "vault.db"
            hub = JizaiSQLiteHub(db_path)
            try:
                hub.save_signal_rule(rule_a.to_dict())
                hub.save_signal_rule(rule_global.to_dict())
                hub.save_signal_rule(rule_disabled.to_dict())

                loaded = hub.get_signal_rule("r_app1")
                self.assertIsNotNone(loaded)
                self.assertEqual(SignalTriggerRule.from_dict(loaded), rule_a)
                self.assertIsNone(hub.get_signal_rule("missing_rule"))

                all_rules = hub.list_signal_rules()
                self.assertEqual({r["rule_id"] for r in all_rules}, {"r_app1", "r_global", "r_disabled"})

                enabled_only = hub.list_signal_rules(enabled_only=True)
                self.assertEqual({r["rule_id"] for r in enabled_only}, {"r_app1", "r_global"})

                app1_only = hub.list_signal_rules(target_id="app1")
                self.assertEqual({r["rule_id"] for r in app1_only}, {"r_app1", "r_disabled"})

                app1_with_global = hub.list_signal_rules(
                    target_id="app1",
                    enabled_only=True,
                    include_global=True,
                )
                self.assertEqual({r["rule_id"] for r in app1_with_global}, {"r_app1", "r_global"})

                # Upsert update
                updated_a = SignalTriggerRule.from_dict({**rule_a.to_dict(), "cooldown_ms": 2500})
                hub.save_signal_rule(updated_a.to_dict())
                self.assertEqual(SignalTriggerRule.from_dict(hub.get_signal_rule("r_app1")).cooldown_ms, 2500)

                stats = hub.stats()
                self.assertEqual(stats["schema_version"], SCHEMA_VERSION)
                self.assertEqual(stats["signal_rules"], 3)

                self.assertTrue(hub.delete_signal_rule("r_disabled"))
                self.assertFalse(hub.delete_signal_rule("r_disabled"))
                self.assertEqual(hub.stats()["signal_rules"], 2)
            finally:
                hub.close()

            # Reopen and verify persistence across restart
            reopened = JizaiSQLiteHub(db_path)
            try:
                self.assertEqual(reopened.stats()["signal_rules"], 2)
                persisted = reopened.get_signal_rule("r_app1")
                self.assertIsNotNone(persisted)
                self.assertEqual(SignalTriggerRule.from_dict(persisted).cooldown_ms, 2500)
            finally:
                reopened.close()

    def test_signal_trigger_disabled_serialization_and_post_condition_verify(self) -> None:
        rule_disabled = SignalTriggerRule(
            rule_id="r_off",
            domain="demo",
            operation="run",
            target="t1",
            phases=("settled",),
            enabled=False,
        )
        rule_active = SignalTriggerRule(
            rule_id="r_on",
            domain="demo",
            operation="run",
            target="t1",
            phases=("settled",),
            param_template={"item": "${job}"},
            post_condition={"kind": "output_equals", "value": "done:${job}"},
        )
        self.assertEqual(SignalTriggerRule.from_dict(rule_active.to_dict()), rule_active)

        packet = {
            "phase": "settled_done",
            "quiet_ms": 500,
            "prompt_detected": False,
            "net_waiting": False,
            "sketch": "ok",
            "top_templates": [
                {"sample_slots": {"matched": True, "named": {"job": "build-7"}}},
            ],
        }

        with tempfile.TemporaryDirectory() as tmp:
            driver = _StubDriver(output="done:build-7")
            eng = JizaiEngine(home=Path(tmp) / "eng", load_plugins=False, drivers=(driver,))
            try:
                trigger = SignalRuleTrigger([rule_disabled, rule_active], engine=eng)
                outcomes = trigger.evaluate(packet, scope=CapabilityScope(), now_ms=1000)
                self.assertEqual(len(outcomes), 2)

                off_out, on_out = outcomes
                self.assertEqual(off_out.rule_id, "r_off")
                self.assertFalse(off_out.matched)
                self.assertFalse(off_out.fired)
                self.assertEqual(off_out.skipped_reason, "disabled")

                self.assertEqual(on_out.rule_id, "r_on")
                self.assertTrue(on_out.matched)
                self.assertTrue(on_out.fired)
                self.assertEqual(len(driver.seen_intents), 1)
                self.assertEqual(
                    driver.seen_intents[0].params.get("expect"),
                    {"kind": "output_equals", "value": "done:build-7"},
                )
                receipt = on_out.execution_result
                self.assertTrue(receipt.ok)
                self.assertEqual(receipt.post_diff["expect_kind"], "output_equals")
                self.assertTrue(receipt.post_diff["verified"])

                out_dict = on_out.to_dict()
                self.assertEqual(out_dict["rule_id"], "r_on")
                self.assertTrue(out_dict["fired"])
            finally:
                eng.close()

    def test_core_boundary_stdlib_and_frozen_signal_gate(self) -> None:
        root = Path(__file__).resolve().parents[1]
        stdlib = set(sys.stdlib_module_names)
        for path in (
            *sorted((root / "jizaihou/core").glob("*.py")),
            root / "jizaihou/compiler/signal_trigger.py",
        ):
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
                    if path.parent.name == "core" and name.startswith("jizaihou."):
                        self.assertTrue(name.startswith("jizaihou.core."), f"{path}: {name}")

        out = subprocess.check_output(
            ["git", "-C", str(root), "status", "--porcelain", "--", "jizaihou/signal/kernel.py"],
            text=True,
        )
        bad = [line for line in out.splitlines() if line.strip()]
        self.assertEqual(bad, [], f"jizaihou/signal/kernel.py must remain frozen: {bad}")


if __name__ == "__main__":
    unittest.main()
