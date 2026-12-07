"""Unit tests for ChannelWaterfallRouter, JizaishikiCompiler, JizaiEngine, and CLI."""

from __future__ import annotations

import io
import json
from pathlib import Path
import tempfile
import unittest
from contextlib import redirect_stdout

from jizaihou.channels.base import UnsupportedChannelError
from jizaihou.cli import main as cli_main
from jizaihou.compiler.weaver import render_step_params
from jizaihou.core.contracts import (
    ActionIntent,
    ActionReceipt,
    ApprovalTier,
    ChannelTier,
    OriginTrust,
)
from jizaihou.engine import JizaiEngine
from jizaihou.protocol.jrp import JrpSlotServer, Tier0RealityProtocolDriver
from jizaihou.security.taint_gate import CapabilityScope
from jizaihou.state.live_slot import LiveStateSlot


class _StubDriver:
    def __init__(self, name: str, tier: ChannelTier, *, fail_unsupported: bool = False) -> None:
        self._name = name
        self._tier = tier
        self._fail_unsupported = fail_unsupported
        self.calls: list[str] = []

    @property
    def name(self) -> str:
        return self._name

    @property
    def tier(self) -> ChannelTier:
        return self._tier

    def supports(self, intent: ActionIntent) -> bool:
        return intent.operation == "demo_op"

    def execute(self, intent: ActionIntent) -> ActionReceipt:
        self.calls.append(intent.intent_id)
        if self._fail_unsupported:
            raise UnsupportedChannelError("fallback required", tier=self._tier, operation=intent.operation)
        return ActionReceipt(
            intent_id=intent.intent_id,
            ok=True,
            channel_used=self._tier,
            output={"handled_by": self._name},
        )


class TestEngineRouterCompilerAndCli(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name) / "jizai_home"

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_waterfall_fallback_and_policy_blocking(self) -> None:
        d0 = _StubDriver("d0", ChannelTier.TIER_0_PROGRAMMATIC, fail_unsupported=True)
        d1 = _StubDriver("d1", ChannelTier.TIER_1_PROTOCOL, fail_unsupported=False)
        with JizaiEngine(home=self.home, load_plugins=False, drivers=(d0, d1)) as engine:
            ok_res = engine.execute(
                ActionIntent(
                    intent_id="wf-1",
                    domain="demo",
                    operation="demo_op",
                )
            )
            self.assertTrue(ok_res.ok)
            self.assertEqual(ok_res.channel_used, ChannelTier.TIER_1_PROTOCOL)
            self.assertEqual(ok_res.output["handled_by"], "d1")
            self.assertTrue(ok_res.post_diff["verified"])

            blocked = engine.execute(
                ActionIntent(
                    intent_id="wf-2",
                    domain="shell",
                    operation="exec",
                    target="cmd",
                    params={"command": "echo hi"},
                    origin_trust=OriginTrust.UNTRUSTED_EXTERNAL,
                )
            )
            self.assertFalse(blocked.ok)
            self.assertEqual(blocked.approval_tier, ApprovalTier.L1_APPROVAL)
            self.assertTrue(engine.verify_audit()["ok"])

    def test_compiler_fast_path_and_auto_suspend_after_3_failures(self) -> None:
        d0 = _StubDriver("d0", ChannelTier.TIER_0_PROGRAMMATIC)
        with JizaiEngine(home=self.home, load_plugins=False, drivers=(d0,)) as engine:
            skill = engine.compiler.compile_action_macro(
                name="fast-demo",
                domain="demo",
                trigger_pattern=r"demo:run_fast:btn",
                intents=[
                    {
                        "domain": "demo",
                        "operation": "demo_op",
                        "target": "btn",
                        "params": {},
                    }
                ],
            )
            self.assertTrue(engine.compiler.verify_signature(skill))

            r2 = engine.execute(
                ActionIntent(intent_id="c-2", domain="demo", operation="run_fast", target="btn")
            )
            self.assertTrue(r2.ok)
            self.assertTrue(r2.post_diff.get("compiled_fast_path"))
            self.assertTrue(r2.post_diff.get("replayed_macro"))
            self.assertEqual(len(d0.calls), 1)
            self.assertEqual(d0.calls[0], "c-2:step-0")

            for _ in range(3):
                updated = engine.compiler.record_outcome(skill.skill_id, False)
            self.assertIsNotNone(updated)
            self.assertEqual(updated["status"], "suspended")
            self.assertTrue(engine.compiler.is_suspended(skill.skill_id))

    def test_cli_status_banner_and_audit_verify(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli_main(["--home", str(self.home), "status", "--json"])
        self.assertEqual(rc, 0)
        data = json.loads(buf.getvalue())
        self.assertIn("drivers", data)
        self.assertTrue(data["audit_ok"])

        buf2 = io.StringIO()
        with redirect_stdout(buf2):
            rc2 = cli_main(["--home", str(self.home), "status", "--banner"])
        self.assertEqual(rc2, 0)
        self.assertIn("Jizaihou Microkernel", buf2.getvalue())

        buf3 = io.StringIO()
        with redirect_stdout(buf3):
            rc3 = cli_main(["--home", str(self.home), "audit", "verify"])
        self.assertEqual(rc3, 0)
        self.assertTrue(json.loads(buf3.getvalue())["ok"])

    def test_action_macro_replay_with_jrp_mutate_and_freeze(self) -> None:
        rendered = render_step_params(
            {"delta": "${delta}", "label": "boost_${delta}", "keep": "${missing}"},
            {"delta": 50},
        )
        self.assertEqual(rendered["delta"], 50)
        self.assertIsInstance(rendered["delta"], int)
        self.assertEqual(rendered["label"], "boost_50")
        self.assertEqual(rendered["keep"], "${missing}")

        state = {"player": {"hp": 100, "gold": 10}}
        slot = LiveStateSlot("macro-game", state)
        server = JrpSlotServer(slot, port=0, auth_token="wave5-test")
        server.start()
        try:
            jrp_driver = Tier0RealityProtocolDriver()
            with JizaiEngine(home=self.home, load_plugins=False, drivers=(jrp_driver,)) as engine:
                macro = engine.compiler.compile_action_macro(
                    name="god-mode-boost",
                    domain="game",
                    trigger_pattern=r"game:query:god_mode",
                    intents=[
                        {
                            "domain": "game",
                            "operation": "state_mutate",
                            "target": server.endpoint,
                            "params": {"auth_token": "wave5-test", "path": "player.gold", "value": "${delta}"},
                        },
                        {
                            "domain": "game",
                            "operation": "state_freeze",
                            "target": server.endpoint,
                            "params": {"auth_token": "wave5-test", "path": "player.hp", "value": "${lock_hp}", "interval_ms": 20},
                        },
                    ],
                )
                receipt = engine.execute(
                    ActionIntent(
                        intent_id="macro-1",
                        domain="game",
                        operation="query",
                        target="god_mode",
                        params={"delta": 250, "lock_hp": 999},
                    ),
                    scope=CapabilityScope(),
                )
                self.assertTrue(receipt.ok, receipt.error)
                self.assertTrue(receipt.post_diff.get("replayed_macro"))
                self.assertEqual(len(receipt.output["replayed_steps"]), 2)
                self.assertEqual(state["player"]["gold"], 250)
                self.assertEqual(state["player"]["hp"], 999)
                self.assertEqual(len(slot.list_rules()["freezes"]), 1)

                # Untrusted/tainted caller cannot launder writes through a read-looking macro trigger
                tainted_receipt = engine.execute(
                    ActionIntent(
                        intent_id="macro-taint",
                        domain="game",
                        operation="query",
                        target="god_mode",
                        params={"delta": 500, "lock_hp": 777},
                        origin_trust=OriginTrust.UNTRUSTED_EXTERNAL,
                        taint_tags=("untrusted_prompt",),
                    ),
                    scope=CapabilityScope(),
                )
                self.assertFalse(tainted_receipt.ok)
                self.assertFalse(tainted_receipt.pre_guard_passed)
                self.assertEqual(state["player"]["gold"], 250)
                self.assertEqual(
                    engine.kernel.storage.get_skill_runtime_state(macro.skill_id)["consecutive_failures"],
                    1,
                )
        finally:
            server.stop()

    def test_skill_suspended_state_persists_across_restart_and_enable_skill(self) -> None:
        d0 = _StubDriver("d0", ChannelTier.TIER_0_PROGRAMMATIC)
        with JizaiEngine(home=self.home, load_plugins=False, drivers=(d0,)) as engine1:
            macro = engine1.compiler.compile_action_macro(
                name="persist-macro",
                domain="demo",
                trigger_pattern=r"demo:run_persist:item",
                intents=[
                    {
                        "domain": "demo",
                        "operation": "demo_op",
                        "target": "item",
                        "params": {"value": "${v}"},
                    }
                ],
            )
            for idx in range(3):
                res = engine1.compiler.record_outcome(
                    macro.skill_id,
                    False,
                    error=f"boom-{idx}",
                )
            self.assertIsNotNone(res)
            self.assertEqual(res["status"], "suspended")
            self.assertTrue(engine1.compiler.is_suspended(macro.skill_id))

        # Re-open a brand new engine on the same home directory
        with JizaiEngine(home=self.home, load_plugins=False, drivers=(d0,)) as engine2:
            self.assertTrue(engine2.compiler.is_suspended(macro.skill_id))
            state = engine2.kernel.storage.get_skill_runtime_state(macro.skill_id)
            self.assertEqual(state["consecutive_failures"], 3)
            self.assertEqual(state["last_error"], "boom-2")
            self.assertEqual(engine2.compiler.list_skills(include_suspended=False), [])

            re_enabled = engine2.compiler.enable_skill(macro.skill_id)
            self.assertIsNotNone(re_enabled)
            self.assertFalse(engine2.compiler.is_suspended(macro.skill_id))
            state_after = engine2.kernel.storage.get_skill_runtime_state(macro.skill_id)
            self.assertEqual(state_after["consecutive_failures"], 0)
            self.assertEqual(state_after["last_error"], "")

        # Verify re-enabled state also persists across restart
        with JizaiEngine(home=self.home, load_plugins=False, drivers=(d0,)) as engine3:
            self.assertFalse(engine3.compiler.is_suspended(macro.skill_id))


if __name__ == "__main__":
    unittest.main()
