"""Security regression tests for T01 foundation hardening.

Covers:
1. TaintGate blocking tainted write_text_atomic, run_argv, dispatch_click,
   insert_text, non-readonly cdp_call, and cross-tier shell/write bypasses.
2. Tier3VisualFallbackDriver refusing guard removal (guard=None) or downgrade
   override via intent.params["guard"].
3. ChannelWaterfallRouter refusing false-positive ok/verified fast-path for
   non-replayable receipt-only compiled skills.
"""

from __future__ import annotations

from pathlib import Path
import sys
import tempfile
import unittest
from typing import Any

from jizaihou.channels.tier0_programmatic import Tier0ProgrammaticDriver
from jizaihou.channels.tier3_visual import Tier3VisualFallbackDriver
from jizaihou.core.contracts import (
    ActionIntent,
    ActionReceipt,
    ApprovalTier,
    ChannelTier,
    OriginTrust,
)
from jizaihou.engine import JizaiEngine
from jizaihou.security.taint_gate import (
    CapabilityScope,
    TaintPolicyGate,
    _CDP_READONLY_METHODS,
)


_GUARD_TRACE: list[str] = []


class _SpyGuard:
    def __init__(self, *, allow: bool, reason: str = "blocked by spy guard", label: str = "spy") -> None:
        self.allow = allow
        self.reason = reason
        self.label = label
        self.calls: list[dict[str, Any]] = []

    def verify_before_dispatch(self, *, hwnd: int, action: dict[str, Any]) -> tuple[bool, str | None]:
        _GUARD_TRACE.append(self.label)
        self.calls.append({"hwnd": hwnd, "action": dict(action)})
        return (True, None) if self.allow else (False, self.reason)


class _SpyInputBackend:
    def __init__(self) -> None:
        self.actions: list[tuple[str, Any]] = []

    def click(self, hwnd: int, x: int, y: int, button: str = "left") -> dict[str, Any]:
        self.actions.append(("click", (hwnd, x, y, button)))
        return {"clicked": True, "x": x, "y": y}

    def type_text(self, hwnd: int, text: str) -> dict[str, Any]:
        self.actions.append(("type_text", (hwnd, text)))
        return {"typed": text}

    def key_press(self, hwnd: int, key: str) -> dict[str, Any]:
        self.actions.append(("key_press", (hwnd, key)))
        return {"key": key}


class _SpyRunner:
    def __init__(self) -> None:
        self.rule_calls = 0
        self.watch_calls = 0

    def execute_rule(self, rule: Any, **kwargs: Any) -> dict[str, Any]:
        self.rule_calls += 1
        return {"ok": True, "pre_guard_passed": True}

    def schedule_watch(self, job_id: str, rule: Any, **kwargs: Any) -> dict[str, Any]:
        self.watch_calls += 1
        return {"job_id": job_id, "scheduled": True}


class _CountingDriver:
    def __init__(self, *, ok: bool = True) -> None:
        self.ok = ok
        self.calls: list[str] = []

    @property
    def name(self) -> str:
        return "counting_stub"

    @property
    def tier(self) -> ChannelTier:
        return ChannelTier.TIER_0_PROGRAMMATIC

    def supports(self, intent: ActionIntent) -> bool:
        return intent.operation == "demo_op"

    def execute(self, intent: ActionIntent) -> ActionReceipt:
        self.calls.append(intent.intent_id)
        if not self.ok:
            return ActionReceipt(
                intent_id=intent.intent_id,
                ok=False,
                channel_used=self.tier,
                error="driver failed intentionally",
            )
        return ActionReceipt(
            intent_id=intent.intent_id,
            ok=True,
            channel_used=self.tier,
            output={"called": len(self.calls)},
        )


class TestFoundationHardeningSecurity(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name) / "jizai_home"
        self.gate = TaintPolicyGate()

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_taint_gate_blocks_write_text_atomic_and_run_argv_across_all_tiers(self) -> None:
        tiers = (
            ChannelTier.TIER_0_PROGRAMMATIC,
            ChannelTier.TIER_1_PROTOCOL,
            ChannelTier.TIER_2_SEMANTIC_AX,
            ChannelTier.TIER_3_VISUAL_GUI,
        )
        for tier in tiers:
            for op, params in (
                ("write_text_atomic", {"path": str(self.home / "pwn.txt"), "content": "x"}),
                ("run_argv", {"argv": [sys.executable, "-c", "print(1)"]}),
            ):
                intent = ActionIntent(
                    intent_id=f"taint-{op}-{tier.value}",
                    domain="fs" if op == "write_text_atomic" else "proc",
                    operation=op,
                    target="target",
                    params=params,
                    preferred_tier=tier,
                    max_tier=ChannelTier.TIER_3_VISUAL_GUI,
                    origin_trust=OriginTrust.UNTRUSTED_EXTERNAL,
                )
                verdict = self.gate.evaluate(intent, scope=CapabilityScope(max_tier=ChannelTier.TIER_3_VISUAL_GUI))
                self.assertFalse(verdict.allowed, msg=f"{op} at {tier} should be blocked")
                self.assertEqual(verdict.tier, ApprovalTier.L1_APPROVAL)

        # Tagged taint on ASSISTANT origin must also be blocked even on non-TIER_0 preferred_tier
        tagged = ActionIntent(
            intent_id="taint-tagged-hotkey",
            domain="ui",
            operation="hotkey",
            target="window",
            params={"hwnd": 100, "hotkey": "ctrl+a"},
            preferred_tier=ChannelTier.TIER_3_VISUAL_GUI,
            max_tier=ChannelTier.TIER_3_VISUAL_GUI,
            origin_trust=OriginTrust.ASSISTANT,
            taint_tags=("web_content",),
        )
        verdict = self.gate.evaluate(tagged, scope=CapabilityScope(max_tier=ChannelTier.TIER_3_VISUAL_GUI))
        self.assertFalse(verdict.allowed)
        self.assertEqual(verdict.tier, ApprovalTier.L1_APPROVAL)

        # Cross-tier COM / UIA / Visual write operations must all be blocked when tainted
        cross_tier_writes = (
            ("com", "com_invoke", ChannelTier.TIER_1_PROTOCOL, {"prog_id": "Scripting.FileSystemObject", "method": "DeleteFile"}),
            ("com", "com_set_property", ChannelTier.TIER_1_PROTOCOL, {"prog_id": "Word.Application", "property": "Visible", "value": False}),
            ("uia", "invoke", ChannelTier.TIER_2_SEMANTIC_AX, {"hwnd": 100}),
            ("uia", "set_value", ChannelTier.TIER_2_SEMANTIC_AX, {"hwnd": 100, "value": "x"}),
            ("ui", "click", ChannelTier.TIER_3_VISUAL_GUI, {"hwnd": 100, "x": 10, "y": 10}),
            ("ui", "type_text", ChannelTier.TIER_3_VISUAL_GUI, {"hwnd": 100, "text": "x"}),
            ("ui", "key_press", ChannelTier.TIER_3_VISUAL_GUI, {"hwnd": 100, "key": "enter"}),
            ("ui", "speculative_batch", ChannelTier.TIER_3_VISUAL_GUI, {"hwnd": 100, "actions": []}),
        )
        for domain, op, tier, params in cross_tier_writes:
            intent = ActionIntent(
                intent_id=f"taint-cross-{op}",
                domain=domain,
                operation=op,
                target="target",
                params=params,
                preferred_tier=tier,
                max_tier=ChannelTier.TIER_3_VISUAL_GUI,
                origin_trust=OriginTrust.UNTRUSTED_EXTERNAL,
            )
            verdict = self.gate.evaluate(intent, scope=CapabilityScope(max_tier=ChannelTier.TIER_3_VISUAL_GUI))
            self.assertFalse(verdict.allowed, msg=f"{op} at {tier} should be blocked when untrusted")
            self.assertEqual(verdict.tier, ApprovalTier.L1_APPROVAL)

    def test_taint_gate_blocks_non_readonly_cdp_and_cdp_input_ops(self) -> None:
        ws_url = "ws://127.0.0.1:9222/devtools/page/1"
        scope = CapabilityScope(max_tier=ChannelTier.TIER_3_VISUAL_GUI)

        # Non-readonly cdp_call methods (including Runtime.evaluate and malformed values) must be blocked
        for method in (
            "Runtime.evaluate",
            "Input.dispatchMouseEvent",
            "Page.navigate",
            " DOM.getDocument ",
            "",
            None,
            123,
        ):
            intent = ActionIntent(
                intent_id=f"cdp-bad-{method!r}",
                domain="cdp",
                operation="cdp_call",
                target=ws_url,
                params={"ws_url": ws_url, "method": method, "params": {"expression": "1+1"}},
                preferred_tier=ChannelTier.TIER_1_PROTOCOL,
                origin_trust=OriginTrust.UNTRUSTED_EXTERNAL,
            )
            verdict = self.gate.evaluate(intent, scope=scope)
            self.assertFalse(verdict.allowed, msg=f"cdp_call({method!r}) should be blocked when tainted")
            self.assertEqual(verdict.tier, ApprovalTier.L1_APPROVAL)

        # Readonly cdp_call whitelist methods remain allowed when tainted on loopback
        for method in sorted(_CDP_READONLY_METHODS):
            intent = ActionIntent(
                intent_id=f"cdp-ro-{method}",
                domain="cdp",
                operation="cdp_call",
                target=ws_url,
                params={"ws_url": ws_url, "method": method},
                preferred_tier=ChannelTier.TIER_1_PROTOCOL,
                origin_trust=OriginTrust.UNTRUSTED_EXTERNAL,
            )
            verdict = self.gate.evaluate(intent, scope=scope)
            self.assertTrue(verdict.allowed, msg=f"readonly cdp_call({method}) failed: {verdict.reason}")

        # Tainted dispatch_click and insert_text must be blocked regardless of preferred_tier
        for op, extra in (("dispatch_click", {"x": 10, "y": 20}), ("insert_text", {"text": "abc"})):
            intent = ActionIntent(
                intent_id=f"cdp-write-{op}",
                domain="cdp",
                operation=op,
                target=ws_url,
                params={"ws_url": ws_url, **extra},
                preferred_tier=ChannelTier.TIER_1_PROTOCOL,
                origin_trust=OriginTrust.UNTRUSTED_EXTERNAL,
            )
            verdict = self.gate.evaluate(intent, scope=scope)
            self.assertFalse(verdict.allowed, msg=f"{op} should be blocked when tainted")
            self.assertEqual(verdict.tier, ApprovalTier.L1_APPROVAL)

        # Trusted assistant intent retains access to write_text_atomic, run_argv, and cdp_call Runtime.evaluate
        trusted_cdp = ActionIntent(
            intent_id="cdp-trusted-eval",
            domain="cdp",
            operation="cdp_call",
            target=ws_url,
            params={"ws_url": ws_url, "method": "Runtime.evaluate", "params": {"expression": "1+1"}},
            preferred_tier=ChannelTier.TIER_1_PROTOCOL,
            origin_trust=OriginTrust.ASSISTANT,
        )
        self.assertTrue(self.gate.evaluate(trusted_cdp, scope=scope).allowed)

    def test_engine_blocks_tainted_tier0_write_text_atomic_and_run_argv_end_to_end(self) -> None:
        target_file = Path(self.tmp.name) / "must_not_exist.txt"
        driver = Tier0ProgrammaticDriver()
        with JizaiEngine(home=self.home, load_plugins=False, drivers=(driver,)) as engine:
            w_res = engine.execute(
                ActionIntent(
                    intent_id="e2e-write",
                    domain="fs",
                    operation="write_text_atomic",
                    target=str(target_file),
                    params={"path": str(target_file), "content": "pwned"},
                    origin_trust=OriginTrust.UNTRUSTED_EXTERNAL,
                )
            )
            self.assertFalse(w_res.ok)
            self.assertEqual(w_res.approval_tier, ApprovalTier.L1_APPROVAL)
            self.assertFalse(target_file.exists())

            r_res = engine.execute(
                ActionIntent(
                    intent_id="e2e-argv",
                    domain="proc",
                    operation="run_argv",
                    target="python",
                    params={"argv": [sys.executable, "-c", "print('should_not_run')"]},
                    origin_trust=OriginTrust.UNTRUSTED_EXTERNAL,
                )
            )
            self.assertFalse(r_res.ok)
            self.assertEqual(r_res.approval_tier, ApprovalTier.L1_APPROVAL)

    def test_tier3_visual_guard_cannot_be_removed_or_downgraded_by_params(self) -> None:
        _GUARD_TRACE.clear()
        host_guard = _SpyGuard(allow=False, reason="host guard locked", label="host_deny")
        permissive_guard = _SpyGuard(allow=True, label="param_allow")
        inp = _SpyInputBackend()
        runner = _SpyRunner()
        driver = Tier3VisualFallbackDriver(input_backend=inp, guard=host_guard, runner=runner)

        # Attempt 1: params={"guard": None} on click, speculative_batch, visual_rule, anchor_watch
        cases = (
            ActionIntent(
                intent_id="g-click-none",
                domain="gui",
                operation="click",
                target="btn",
                params={"hwnd": 42, "x": 10, "y": 20, "guard": None},
                preferred_tier=ChannelTier.TIER_3_VISUAL_GUI,
            ),
            ActionIntent(
                intent_id="g-click-downgrade",
                domain="gui",
                operation="click",
                target="btn",
                params={"hwnd": 42, "x": 10, "y": 20, "guard": permissive_guard},
                preferred_tier=ChannelTier.TIER_3_VISUAL_GUI,
            ),
            ActionIntent(
                intent_id="g-batch-none",
                domain="gui",
                operation="speculative_batch",
                target="win",
                params={
                    "hwnd": 42,
                    "guard": None,
                    "steps": [{"action": "click", "x": 1, "y": 2}],
                },
                preferred_tier=ChannelTier.TIER_3_VISUAL_GUI,
            ),
            ActionIntent(
                intent_id="g-rule-none",
                domain="gui",
                operation="visual_rule",
                target="win",
                params={"hwnd": 42, "guard": None, "rule": {"name": "r1"}},
                preferred_tier=ChannelTier.TIER_3_VISUAL_GUI,
            ),
            ActionIntent(
                intent_id="g-watch-downgrade",
                domain="gui",
                operation="anchor_watch",
                target="job-1",
                params={"hwnd": 42, "watch_action": "start", "guard": permissive_guard, "rule": {"name": "r1"}},
                preferred_tier=ChannelTier.TIER_3_VISUAL_GUI,
            ),
        )
        for intent in cases:
            receipt = driver.execute(intent)
            self.assertFalse(receipt.ok, msg=f"{intent.intent_id} bypassed host guard")
            self.assertFalse(receipt.pre_guard_passed)
            self.assertIn("host guard locked", receipt.error or "")

        self.assertEqual(len(host_guard.calls), len(cases))
        self.assertEqual(_GUARD_TRACE, ["host_deny"] * len(cases))
        self.assertEqual(inp.actions, [])
        self.assertEqual(runner.rule_calls, 0)
        self.assertEqual(runner.watch_calls, 0)

        # Additive stricter guard still works when host guard allows
        _GUARD_TRACE.clear()
        allow_host = _SpyGuard(allow=True, label="host_allow")
        deny_extra = _SpyGuard(allow=False, reason="extra guard blocked", label="param_deny")
        driver2 = Tier3VisualFallbackDriver(input_backend=inp, guard=allow_host)
        receipt2 = driver2.execute(
            ActionIntent(
                intent_id="g-additive",
                domain="gui",
                operation="click",
                target="btn",
                params={"hwnd": 42, "x": 5, "y": 6, "guard": deny_extra},
                preferred_tier=ChannelTier.TIER_3_VISUAL_GUI,
            )
        )
        self.assertFalse(receipt2.ok)
        self.assertFalse(receipt2.pre_guard_passed)
        self.assertIn("extra guard blocked", receipt2.error or "")
        self.assertEqual(len(allow_host.calls), 1)
        self.assertEqual(_GUARD_TRACE, ["host_allow", "param_deny"])
        self.assertEqual(inp.actions, [])

    def test_router_never_fakes_success_for_receipt_only_compiled_skill(self) -> None:
        d0 = _CountingDriver(ok=True)
        with JizaiEngine(home=self.home, load_plugins=False, drivers=(d0,)) as engine:
            r1 = engine.execute(
                ActionIntent(intent_id="rec-1", domain="demo", operation="demo_op", target="btn")
            )
            self.assertTrue(r1.ok)
            self.assertEqual(len(d0.calls), 1)

            skill = engine.compile_skill(
                name="receipt-only-demo",
                domain="demo",
                trigger_pattern=r"demo:demo_op:btn",
                receipts=[r1],
            )
            self.assertTrue(engine.compiler.verify_signature(skill))

            # Matching a receipt-only skill must fall through to real driver execution
            r2 = engine.execute(
                ActionIntent(intent_id="rec-2", domain="demo", operation="demo_op", target="btn")
            )
            self.assertTrue(r2.ok)
            self.assertEqual(len(d0.calls), 2)
            self.assertFalse(bool(r2.post_diff.get("compiled_fast_path")))

            # If real driver fails, receipt-only skill must NOT fabricate ok=True/verified=True
            d0.ok = False
            r3 = engine.execute(
                ActionIntent(intent_id="rec-3", domain="demo", operation="demo_op", target="btn")
            )
            self.assertFalse(r3.ok)
            self.assertEqual(len(d0.calls), 3)
            self.assertFalse(bool(r3.post_diff.get("compiled_fast_path")))
            self.assertFalse(bool(r3.post_diff.get("verified")))


if __name__ == "__main__":
    unittest.main()
