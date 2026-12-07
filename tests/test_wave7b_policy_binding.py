"""Regression tests for Wave 7B T02 (L02 policy binding & untrusted fail-closed).

Covers:
1. P01: Resource binding by actual operation regardless of domain label:
   - Cross-domain read_text / write_text_atomic / path-targeted operations obey allowed_paths.
   - Missing/empty paths on path-targeted operations fail closed when allowed_paths is set.
   - Cross-domain CDP host targets and run_argv process targets obey host/process constraints.
2. P38: Untrusted / tainted intents enforced via explicit read-only allowlist:
   - Unknown operations (e.g. custom_write) fail closed on TaintPolicyGate and JizaiEngine.
   - Explicit read-only allowlist operations remain allowed under safe scope.
   - Existing precedence (shell/write, cdp_call readonly methods, non-whitelisted host) preserved.
"""

from __future__ import annotations

from pathlib import Path
import tempfile
import unittest

from jizaihou.channels.tier0_programmatic import Tier0ProgrammaticDriver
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
    _PATH_TARGET_OPERATIONS,
    _READONLY_OPERATIONS,
    _SHELL_OPERATIONS,
    _WRITE_OPERATIONS,
)


class _CustomWriteDriver:
    """Stub driver handling a non-builtin operation to verify fail-closed taint gating."""

    def __init__(self) -> None:
        self.calls: list[str] = []

    @property
    def name(self) -> str:
        return "custom_write_stub"

    @property
    def tier(self) -> ChannelTier:
        return ChannelTier.TIER_0_PROGRAMMATIC

    def supports(self, intent: ActionIntent) -> bool:
        return intent.operation == "custom_write"

    def execute(self, intent: ActionIntent) -> ActionReceipt:
        self.calls.append(intent.intent_id)
        return ActionReceipt(
            intent_id=intent.intent_id,
            ok=True,
            channel_used=self.tier,
            output={"written": intent.target},
        )


class TestWave7BPolicyBinding(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.allowed_dir = self.root / "allowed"
        self.allowed_dir.mkdir()
        self.inside_file = self.allowed_dir / "inside.txt"
        self.outside_file = self.root / "outside.txt"
        self.outside_file.write_text("secret", encoding="utf-8")
        self.home = self.root / "jizai_home"
        self.gate = TaintPolicyGate()

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_readonly_allowlist_invariants(self) -> None:
        self.assertEqual(_READONLY_OPERATIONS & _SHELL_OPERATIONS, frozenset())
        self.assertEqual(_READONLY_OPERATIONS & _WRITE_OPERATIONS, frozenset())
        self.assertNotIn("state_heap_find", _READONLY_OPERATIONS)
        self.assertIn("write_text_atomic", _PATH_TARGET_OPERATIONS)
        self.assertIn("read_text", _PATH_TARGET_OPERATIONS)

    def test_p01_cross_domain_path_operations_enforced_by_allowed_paths(self) -> None:
        scope = CapabilityScope(allowed_paths=(str(self.allowed_dir),))

        # Cross-domain target-only read_text & write_text_atomic (and case variants) outside allowed_dir
        for domain, op, target, params in (
            ("custom", "write_text_atomic", str(self.outside_file), {"content": "pwn"}),
            ("demo", "read_text", str(self.outside_file), {}),
            ("http", "WRITE_TEXT_ATOMIC", str(self.outside_file), {"content": "pwn"}),
            ("custom", "write_text_atomic", str(self.outside_file), {"path": "", "content": "pwn"}),
            ("custom", "read_text", str(self.allowed_dir / ".." / "outside.txt"), {}),
            ("custom", "delete", str(self.outside_file), {}),
            ("custom", "read_text", "", {"path": self.outside_file}),  # PathLike param
        ):
            intent = ActionIntent(
                intent_id=f"p01-deny-{domain}-{op}",
                domain=domain,
                operation=op,
                target=target,
                params=params,
                origin_trust=OriginTrust.USER_VERIFIED,
            )
            verdict = self.gate.evaluate(intent, scope)
            self.assertFalse(verdict.allowed, msg=f"{domain}/{op}/{target} should be blocked")
            self.assertEqual(verdict.tier, ApprovalTier.L1_APPROVAL)

        # In-scope cross-domain read_text and write_text_atomic remain allowed for trusted origin
        for op, params in (
            ("write_text_atomic", {"content": "ok"}),
            ("read_text", {}),
        ):
            ok_intent = ActionIntent(
                intent_id=f"p01-allow-{op}",
                domain="custom",
                operation=op,
                target=str(self.inside_file),
                params=params,
                origin_trust=OriginTrust.USER_VERIFIED,
            )
            verdict = self.gate.evaluate(ok_intent, scope)
            self.assertTrue(verdict.allowed, msg=f"in-scope {op} failed: {verdict.reason}")
            self.assertEqual(verdict.tier, ApprovalTier.L0_SAFE)

    def test_p01_missing_path_fails_closed_when_allowed_paths_set(self) -> None:
        scope = CapabilityScope(allowed_paths=(str(self.allowed_dir),))
        for domain, op, target, params in (
            ("custom", "write_text_atomic", "", {"content": "pwn"}),
            ("fs", "write_text_atomic", "   ", {"path": "   ", "content": "pwn"}),
            ("custom", "read_text", "", {}),
            ("custom", "delete", "", {"path": 123}),
        ):
            intent = ActionIntent(
                intent_id=f"p01-missing-{domain}-{op}",
                domain=domain,
                operation=op,
                target=target,
                params=params,
                origin_trust=OriginTrust.USER_VERIFIED,
            )
            verdict = self.gate.evaluate(intent, scope)
            self.assertFalse(verdict.allowed, msg=f"missing path for {op} should fail closed")
            self.assertEqual(verdict.tier, ApprovalTier.L1_APPROVAL)

    def test_p01_cross_domain_cdp_host_and_run_argv_process_binding(self) -> None:
        # Cross-domain non-loopback CDP list_targets blocked even with empty allowed_hosts
        empty_host_scope = CapabilityScope(allowed_hosts=())
        cdp_target_bypass = ActionIntent(
            intent_id="p01-cdp-host",
            domain="custom",
            operation="list_targets",
            target="8.8.8.8:9222",
            params={"port": 9222},
            origin_trust=OriginTrust.USER_VERIFIED,
        )
        v_cdp = self.gate.evaluate(cdp_target_bypass, empty_host_scope)
        self.assertFalse(v_cdp.allowed)
        self.assertEqual(v_cdp.tier, ApprovalTier.L2_FORBIDDEN)

        cdp_non_str_host = ActionIntent(
            intent_id="p01-cdp-host-nonstr",
            domain="custom",
            operation="list_targets",
            target="",
            params={"port": 9222, "host": 123},
            origin_trust=OriginTrust.USER_VERIFIED,
        )
        v_cdp_bad = self.gate.evaluate(cdp_non_str_host, empty_host_scope)
        self.assertFalse(v_cdp_bad.allowed)
        self.assertEqual(v_cdp_bad.tier, ApprovalTier.L2_FORBIDDEN)

        # Cross-domain run_argv obeys allowed_processes
        proc_scope = CapabilityScope(allowed_processes=("notepad.exe",))
        bad_argv = ActionIntent(
            intent_id="p01-argv-bad",
            domain="custom",
            operation="run_argv",
            target="",
            params={"argv": ["calc.exe", "/c", "hi"]},
            origin_trust=OriginTrust.USER_VERIFIED,
        )
        v_bad_proc = self.gate.evaluate(bad_argv, proc_scope)
        self.assertFalse(v_bad_proc.allowed)
        self.assertEqual(v_bad_proc.tier, ApprovalTier.L1_APPROVAL)

        missing_argv = ActionIntent(
            intent_id="p01-argv-missing",
            domain="custom",
            operation="run_argv",
            target="",
            params={"argv": []},
            origin_trust=OriginTrust.USER_VERIFIED,
        )
        v_missing_proc = self.gate.evaluate(missing_argv, proc_scope)
        self.assertFalse(v_missing_proc.allowed)
        self.assertEqual(v_missing_proc.tier, ApprovalTier.L1_APPROVAL)

        ok_argv = ActionIntent(
            intent_id="p01-argv-ok",
            domain="custom",
            operation="run_argv",
            target="",
            params={"argv": ["C:/Windows/System32/notepad.exe", "notes.txt"]},
            origin_trust=OriginTrust.USER_VERIFIED,
        )
        v_ok_proc = self.gate.evaluate(ok_argv, proc_scope)
        self.assertTrue(v_ok_proc.allowed, msg=v_ok_proc.reason)

    def test_p01_engine_blocks_cross_domain_out_of_scope_write_and_read(self) -> None:
        scope = CapabilityScope(allowed_paths=(str(self.allowed_dir),))
        target_outside = self.root / "escaped.txt"
        driver = Tier0ProgrammaticDriver()

        with JizaiEngine(home=self.home, load_plugins=False, drivers=(driver,)) as engine:
            w_denied = engine.execute(
                ActionIntent(
                    intent_id="e2e-p01-write-escape",
                    domain="custom",
                    operation="write_text_atomic",
                    target=str(target_outside),
                    params={"content": "escaped"},
                    origin_trust=OriginTrust.USER_VERIFIED,
                ),
                scope=scope,
            )
            self.assertFalse(w_denied.ok)
            self.assertEqual(w_denied.approval_tier, ApprovalTier.L1_APPROVAL)
            self.assertFalse(target_outside.exists())

            r_denied = engine.execute(
                ActionIntent(
                    intent_id="e2e-p01-read-escape",
                    domain="custom",
                    operation="read_text",
                    target=str(self.outside_file),
                    origin_trust=OriginTrust.USER_VERIFIED,
                ),
                scope=scope,
            )
            self.assertFalse(r_denied.ok)
            self.assertEqual(r_denied.approval_tier, ApprovalTier.L1_APPROVAL)

            # In-scope cross-domain write + read still succeeds
            w_ok = engine.execute(
                ActionIntent(
                    intent_id="e2e-p01-write-ok",
                    domain="custom",
                    operation="write_text_atomic",
                    target=str(self.inside_file),
                    params={"content": "hello-bound"},
                    origin_trust=OriginTrust.USER_VERIFIED,
                ),
                scope=scope,
            )
            self.assertTrue(w_ok.ok, msg=w_ok.error)

            r_ok = engine.execute(
                ActionIntent(
                    intent_id="e2e-p01-read-ok",
                    domain="custom",
                    operation="read_text",
                    target=str(self.inside_file),
                    origin_trust=OriginTrust.USER_VERIFIED,
                ),
                scope=scope,
            )
            self.assertTrue(r_ok.ok, msg=r_ok.error)
            self.assertEqual(r_ok.output["text"], "hello-bound")

    def test_p38_untrusted_and_tainted_unknown_operations_fail_closed(self) -> None:
        scope = CapabilityScope(max_tier=ChannelTier.TIER_3_VISUAL_GUI)

        for op in ("custom_write", "CUSTOM_WRITE", "plugin_actuate", "exfil_blob", "state_heap_find"):
            untrusted = ActionIntent(
                intent_id=f"p38-untrusted-{op}",
                domain="custom",
                operation=op,
                target="slot_1",
                origin_trust=OriginTrust.UNTRUSTED_EXTERNAL,
            )
            v_u = self.gate.evaluate(untrusted, scope)
            self.assertFalse(v_u.allowed, msg=f"untrusted op={op!r} must be blocked")
            self.assertEqual(v_u.tier, ApprovalTier.L1_APPROVAL)

            tagged = ActionIntent(
                intent_id=f"p38-tagged-{op}",
                domain="custom",
                operation=op,
                target="slot_1",
                origin_trust=OriginTrust.ASSISTANT,
                taint_tags=("external_page",),
            )
            v_t = self.gate.evaluate(tagged, scope)
            self.assertFalse(v_t.allowed, msg=f"tainted op={op!r} must be blocked")
            self.assertEqual(v_t.tier, ApprovalTier.L1_APPROVAL)

        # Trusted origin with no taint tags remains allowed for custom_write
        trusted = ActionIntent(
            intent_id="p38-trusted-custom",
            domain="custom",
            operation="custom_write",
            target="slot_1",
            origin_trust=OriginTrust.USER_VERIFIED,
        )
        v_ok = self.gate.evaluate(trusted, scope)
        self.assertTrue(v_ok.allowed, msg=v_ok.reason)
        self.assertEqual(v_ok.tier, ApprovalTier.L0_SAFE)

    def test_p38_untrusted_readonly_allowlist_passes_and_host_precedence_kept(self) -> None:
        ws_url = "ws://127.0.0.1:9222/devtools/page/1"
        scope = CapabilityScope(
            allowed_paths=(str(self.allowed_dir),),
            allowed_hosts=("127.0.0.1", "localhost"),
            max_tier=ChannelTier.TIER_3_VISUAL_GUI,
        )

        allowed_cases = (
            ActionIntent(
                intent_id="ro-read-text",
                domain="fs",
                operation="read_text",
                target=str(self.inside_file),
                origin_trust=OriginTrust.UNTRUSTED_EXTERNAL,
            ),
            ActionIntent(
                intent_id="ro-get-local",
                domain="http",
                operation="get",
                params={"url": "http://localhost:8080/status"},
                preferred_tier=ChannelTier.TIER_1_PROTOCOL,
                origin_trust=OriginTrust.UNTRUSTED_EXTERNAL,
            ),
            ActionIntent(
                intent_id="ro-state-inspect",
                domain="state",
                operation="state_inspect",
                target="slot_1",
                origin_trust=OriginTrust.UNTRUSTED_EXTERNAL,
            ),
            ActionIntent(
                intent_id="ro-cdp-list",
                domain="cdp",
                operation="list_targets",
                params={"port": 9222, "host": "127.0.0.1"},
                preferred_tier=ChannelTier.TIER_1_PROTOCOL,
                origin_trust=OriginTrust.UNTRUSTED_EXTERNAL,
            ),
            ActionIntent(
                intent_id="ro-cdp-ax",
                domain="cdp",
                operation="get_compact_ax_tree",
                target=ws_url,
                params={"ws_url": ws_url},
                preferred_tier=ChannelTier.TIER_1_PROTOCOL,
                origin_trust=OriginTrust.UNTRUSTED_EXTERNAL,
            ),
            ActionIntent(
                intent_id="ro-cdp-call",
                domain="cdp",
                operation="cdp_call",
                target=ws_url,
                params={"ws_url": ws_url, "method": "DOM.getDocument"},
                preferred_tier=ChannelTier.TIER_1_PROTOCOL,
                origin_trust=OriginTrust.UNTRUSTED_EXTERNAL,
            ),
            ActionIntent(
                intent_id="ro-com-get",
                domain="office",
                operation="com_get_property",
                target="Excel.Application",
                params={"property": "Version"},
                preferred_tier=ChannelTier.TIER_1_PROTOCOL,
                origin_trust=OriginTrust.UNTRUSTED_EXTERNAL,
            ),
            ActionIntent(
                intent_id="ro-uia-snapshot",
                domain="uia",
                operation="snapshot",
                params={"hwnd": 100},
                preferred_tier=ChannelTier.TIER_2_SEMANTIC_AX,
                origin_trust=OriginTrust.UNTRUSTED_EXTERNAL,
            ),
            ActionIntent(
                intent_id="ro-visual-capture",
                domain="gui",
                operation="capture",
                params={"hwnd": 100},
                preferred_tier=ChannelTier.TIER_3_VISUAL_GUI,
                origin_trust=OriginTrust.UNTRUSTED_EXTERNAL,
            ),
        )
        for intent in allowed_cases:
            verdict = self.gate.evaluate(intent, scope)
            self.assertTrue(verdict.allowed, msg=f"{intent.intent_id} failed: {verdict.reason}")
            self.assertEqual(verdict.tier, ApprovalTier.L0_SAFE)

        # Untrusted readonly get to non-whitelisted host still reports host violation
        exfil = ActionIntent(
            intent_id="ro-get-evil",
            domain="http",
            operation="get",
            params={"url": "https://evil.example.com/exfil"},
            preferred_tier=ChannelTier.TIER_1_PROTOCOL,
            origin_trust=OriginTrust.UNTRUSTED_EXTERNAL,
        )
        v_exfil = self.gate.evaluate(exfil, scope)
        self.assertFalse(v_exfil.allowed)
        self.assertEqual(v_exfil.tier, ApprovalTier.L1_APPROVAL)
        self.assertIn("evil.example.com", v_exfil.reason)

        # Untrusted readonly read_text outside allowed_paths still blocked by P01 path scope
        outside_read = ActionIntent(
            intent_id="ro-read-outside",
            domain="custom",
            operation="read_text",
            target=str(self.outside_file),
            origin_trust=OriginTrust.UNTRUSTED_EXTERNAL,
        )
        v_outside = self.gate.evaluate(outside_read, scope)
        self.assertFalse(v_outside.allowed)
        self.assertEqual(v_outside.tier, ApprovalTier.L1_APPROVAL)

    def test_p38_engine_blocks_untrusted_and_tainted_custom_write(self) -> None:
        driver = _CustomWriteDriver()
        with JizaiEngine(home=self.home, load_plugins=False, drivers=(driver,)) as engine:
            res_untrusted = engine.execute(
                ActionIntent(
                    intent_id="e2e-p38-untrusted",
                    domain="custom",
                    operation="custom_write",
                    target="vault",
                    origin_trust=OriginTrust.UNTRUSTED_EXTERNAL,
                )
            )
            self.assertFalse(res_untrusted.ok)
            self.assertEqual(res_untrusted.approval_tier, ApprovalTier.L1_APPROVAL)

            res_tainted = engine.execute(
                ActionIntent(
                    intent_id="e2e-p38-tainted",
                    domain="custom",
                    operation="custom_write",
                    target="vault",
                    origin_trust=OriginTrust.ASSISTANT,
                    taint_tags=("untrusted_dom",),
                )
            )
            self.assertFalse(res_tainted.ok)
            self.assertEqual(res_tainted.approval_tier, ApprovalTier.L1_APPROVAL)
            self.assertEqual(driver.calls, [])

            res_trusted = engine.execute(
                ActionIntent(
                    intent_id="e2e-p38-trusted",
                    domain="custom",
                    operation="custom_write",
                    target="vault",
                    origin_trust=OriginTrust.USER_VERIFIED,
                )
            )
            self.assertTrue(res_trusted.ok, msg=res_trusted.error)
            self.assertEqual(driver.calls, ["e2e-p38-trusted"])

    def test_p38_untrusted_non_readonly_macro_trigger_blocks_at_outer_gate_without_suspending_skill(
        self,
    ) -> None:
        driver = _CustomWriteDriver()
        with JizaiEngine(home=self.home, load_plugins=False, drivers=(driver,)) as engine:
            macro = engine.compiler.compile_action_macro(
                name="custom-macro",
                domain="custom",
                trigger_pattern=r"custom:run_macro:vault",
                intents=[
                    {
                        "domain": "custom",
                        "operation": "custom_write",
                        "target": "vault",
                        "params": {},
                    }
                ],
            )
            for idx in range(4):
                denied = engine.execute(
                    ActionIntent(
                        intent_id=f"e2e-p38-macro-untrusted-{idx}",
                        domain="custom",
                        operation="run_macro",
                        target="vault",
                        origin_trust=OriginTrust.UNTRUSTED_EXTERNAL,
                    )
                )
                self.assertFalse(denied.ok)
                self.assertEqual(denied.approval_tier, ApprovalTier.L1_APPROVAL)
                self.assertFalse(denied.pre_guard_passed)

            # Untrusted outer-gate blocks must neither execute the macro nor DoS-suspend the skill
            self.assertEqual(driver.calls, [])
            runtime_state = engine.kernel.storage.get_skill_runtime_state(macro.skill_id)
            self.assertEqual(runtime_state["consecutive_failures"], 0)
            self.assertFalse(engine.compiler.is_suspended(macro.skill_id))

            allowed = engine.execute(
                ActionIntent(
                    intent_id="e2e-p38-macro-trusted",
                    domain="custom",
                    operation="run_macro",
                    target="vault",
                    origin_trust=OriginTrust.USER_VERIFIED,
                )
            )
            self.assertTrue(allowed.ok, msg=allowed.error)
            self.assertEqual(driver.calls, ["e2e-p38-macro-trusted:step-0"])


if __name__ == "__main__":
    unittest.main()
