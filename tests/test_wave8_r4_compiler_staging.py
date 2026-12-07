"""Wave 8 Round 4 black-box acceptance tests:
Staging/Quarantine promotion gate, OODA multi-key flights & budgets,
SignalRuleTrigger per-target breaker, DemonstrationRecorder concurrency & calibration,
JizaishikiCompiler trace distillation, and Router pre-dispatch placeholder validation.
"""

from __future__ import annotations

import threading
import tempfile
import time
import unittest
from pathlib import Path
from typing import Any
from unittest.mock import patch

from jizaihou.channels.base import ChannelDriver
from jizaihou.channels.tier3_visual import RgbaFrame
from jizaihou.compiler import DemoClickSample, DemonstrationRecorder, JizaishikiCompiler
from jizaihou.compiler.ooda_loop import OodaController
from jizaihou.compiler.signal_trigger import SignalRuleTrigger, SignalTriggerRule
from jizaihou.core.contracts import (
    ActionIntent,
    ActionReceipt,
    ApprovalTier,
    ChannelTier,
    EscalationDecision,
    EscalationPacket,
    OriginTrust,
    PolicyPatch,
    SemanticNode,
    execution_outcome_meta,
)
from jizaihou.core.storage import JizaiSQLiteHub
from jizaihou.engine import JizaiEngine
from jizaihou.security.taint_gate import CapabilityScope
from jizaihou.vision.patch_matcher import AnchorCatalog


class _MemoryDriver(ChannelDriver):
    tier = ChannelTier.TIER_0_PROGRAMMATIC
    name = "wave8_r4_mem"

    def __init__(self, *, ok: bool = True, post_diff: dict[str, Any] | None = None) -> None:
        self.ok = ok
        self.post_diff = dict(post_diff or {})
        self.calls: list[ActionIntent] = []
        self.fail_ops: set[str] = set()
        self.raise_ops: set[str] = set()

    def supports(self, intent: ActionIntent) -> bool:
        return True

    def execute(self, intent: ActionIntent) -> ActionReceipt:
        self.calls.append(intent)
        if intent.operation in self.raise_ops:
            raise RuntimeError(f"driver boom on {intent.operation}")
        ok = self.ok and intent.operation not in self.fail_ops
        return ActionReceipt(
            intent_id=intent.intent_id,
            ok=ok,
            channel_used=self.tier,
            approval_tier=ApprovalTier.L0_SAFE,
            pre_guard_passed=True,
            output={"echo": intent.target, "params": dict(intent.params)},
            post_diff=dict(self.post_diff),
            error=None if ok else f"failed:{intent.operation}",
        )


def _attach_advisor(engine: JizaiEngine, advisor: Any, name: str = "r4_advisor") -> None:
    engine.kernel.providers.register("escalation_advisor", name, advisor, priority=1)


class TestWave8R4StagingGate(unittest.TestCase):
    def test_staging_validation_gates_and_promotion_lifecycle(self) -> None:
        driver = _MemoryDriver(ok=True)
        with tempfile.TemporaryDirectory() as tmp:
            with JizaiEngine(home=Path(tmp) / "eng", load_plugins=False, drivers=(driver,)) as eng:
                # 1. Stage a valid read rule patch -> pending_review, NOT active
                patch_ok = PolicyPatch(
                    patch_id="p-read-1",
                    rule_id="rule_read_ok",
                    action="upsert",
                    rule_payload={
                        "rule_id": "rule_read_ok",
                        "domain": "demo",
                        "operation": "read",
                        "target": "slot_a",
                        "phases": ["blocked_yield"],
                        "target_id": "app1",
                        "cooldown_ms": 0,
                        "edge_triggered": False,
                    },
                )
                staged = eng.stage_candidate(
                    "policy_patch",
                    patch_ok,
                    target_id="app1",
                    source_kind="ooda_advisor",
                    source_id="adv1",
                )
                self.assertEqual(staged["status"], "pending_review")
                self.assertIsNone(eng.get_signal_rule("rule_read_ok"))
                self.assertEqual(len(eng.list_candidates(status="pending_review")), 1)

                # 2. Empty allowlist constraint MUST fail closed (never wildcard)
                cand_empty = eng.stage_candidate(
                    "policy_patch",
                    patch_ok,
                    target_id="app1",
                    source_kind="ooda_advisor",
                )
                val_empty = eng.validate_candidate(
                    cand_empty["candidate_id"],
                    scope=CapabilityScope(),
                    constraints={"allowed_operations": []},
                )
                self.assertEqual(val_empty["status"], "quarantined")
                with self.assertRaises(ValueError):
                    eng.promote_candidate(
                        cand_empty["candidate_id"],
                        expected_revision=val_empty["revision"],
                    )

                # 3. Unknown security field in rule_payload must be rejected (not silently ignored)
                bad_patch = PolicyPatch(
                    patch_id="p-bad-1",
                    rule_id="rule_bad_field",
                    action="upsert",
                    rule_payload={
                        "rule_id": "rule_bad_field",
                        "domain": "demo",
                        "operation": "read",
                        "target": "slot_a",
                        "bypass_policy_gate": True,
                    },
                )
                cand_bad = eng.stage_candidate("policy_patch", bad_patch, target_id="app1")
                val_bad = eng.validate_candidate(cand_bad["candidate_id"], scope=CapabilityScope())
                self.assertEqual(val_bad["status"], "quarantined")

                # 4. Rehearsal evidence: fake/missing receipt ID fails; genuine DB receipt passes
                cand_reh = eng.stage_candidate("policy_patch", patch_ok, target_id="app1")
                val_fake_reh = eng.validate_candidate(
                    cand_reh["candidate_id"],
                    scope=CapabilityScope(),
                    constraints={"require_rehearsal": True},
                    rehearsal_receipt_ids=[999999],
                )
                self.assertEqual(val_fake_reh["status"], "quarantined")

                # Execute genuine rehearsal action and capture DB receipt id
                eng.execute(
                    ActionIntent("reh-1", "demo", "read", "slot_a"),
                    scope=CapabilityScope(),
                )
                receipt_rows = eng.kernel.storage.list_receipts(intent_id="reh-1", limit=1)
                self.assertEqual(len(receipt_rows), 1)
                real_rid = receipt_rows[0]["id"]

                validated = eng.validate_candidate(
                    staged["candidate_id"],
                    scope=CapabilityScope(),
                    constraints={
                        "allowed_targets": ["app1", "slot_a"],
                        "allowed_domains": ["demo"],
                        "allowed_operations": ["read"],
                        "allowed_rule_ids": ["rule_read_ok"],
                        "require_rehearsal": True,
                    },
                    rehearsal_receipt_ids=[real_rid],
                )
                self.assertEqual(validated["status"], "validated")
                self.assertTrue(validated["validation_id"])
                self.assertIsNone(eng.get_signal_rule("rule_read_ok"))

                # Wrong validation_id or wrong expected_revision must fail
                with self.assertRaises(ValueError):
                    eng.promote_candidate(
                        staged["candidate_id"],
                        expected_revision=validated["revision"] + 99,
                        validation_id=validated["validation_id"],
                    )
                with self.assertRaises(ValueError):
                    eng.promote_candidate(
                        staged["candidate_id"],
                        expected_revision=validated["revision"],
                        validation_id="val-wrong",
                    )

                promoted = eng.promote_candidate(
                    staged["candidate_id"],
                    expected_revision=validated["revision"],
                    validation_id=validated["validation_id"],
                )
                self.assertEqual(promoted["status"], "promoted")
                self.assertEqual(promoted["activated_object_id"], "rule_read_ok")
                self.assertGreater(promoted["audit_seq"], 0)
                self.assertIsNotNone(eng.get_signal_rule("rule_read_ok"))

                # Reject lifecycle
                cand_rej = eng.stage_candidate("policy_patch", patch_ok, target_id="app1")
                rejected = eng.reject_candidate(
                    cand_rej["candidate_id"],
                    reason="not needed",
                    expected_revision=cand_rej["revision"],
                )
                self.assertEqual(rejected["status"], "rejected")
                self.assertTrue(eng.verify_audit()["ok"])

    def test_base_digest_conflict_blocks_stale_promotion(self) -> None:
        driver = _MemoryDriver(ok=True)
        with tempfile.TemporaryDirectory() as tmp:
            with JizaiEngine(home=Path(tmp) / "eng", load_plugins=False, drivers=(driver,)) as eng:
                eng.save_signal_rule(
                    SignalTriggerRule("r_base", "demo", "read", "slot_a", target_id="app1")
                )
                patch_disable = PolicyPatch(patch_id="p-dis", rule_id="r_base", action="disable")
                cand = eng.stage_candidate("policy_patch", patch_disable, target_id="app1")
                val = eng.validate_candidate(cand["candidate_id"], scope=CapabilityScope())
                self.assertEqual(val["status"], "validated")

                # Mutate live rule after staging -> base_digest no longer matches
                eng.save_signal_rule(
                    SignalTriggerRule("r_base", "demo", "read", "slot_b", target_id="app1")
                )
                with self.assertRaises(ValueError):
                    eng.promote_candidate(
                        cand["candidate_id"],
                        expected_revision=val["revision"],
                        validation_id=val["validation_id"],
                    )

    def test_dual_connection_concurrent_promote_only_one_succeeds(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "shared_home"
            eng1 = JizaiEngine(home=home, load_plugins=False, drivers=(_MemoryDriver(),))
            eng2 = JizaiEngine(home=home, load_plugins=False, drivers=(_MemoryDriver(),))
            try:
                patch_ok = PolicyPatch(
                    patch_id="p-cas-1",
                    rule_id="rule_cas_race",
                    action="upsert",
                    rule_payload={
                        "rule_id": "rule_cas_race",
                        "domain": "demo",
                        "operation": "read",
                        "target": "slot_x",
                        "target_id": "app1",
                    },
                )
                cand = eng1.stage_candidate("policy_patch", patch_ok, target_id="app1")
                val = eng1.validate_candidate(cand["candidate_id"], scope=CapabilityScope())
                self.assertEqual(val["status"], "validated")

                barrier = threading.Barrier(2)
                results: list[str] = []
                lock = threading.Lock()

                def _worker(engine: JizaiEngine) -> None:
                    barrier.wait(timeout=3.0)
                    try:
                        engine.promote_candidate(
                            cand["candidate_id"],
                            expected_revision=val["revision"],
                            validation_id=val["validation_id"],
                        )
                        outcome = "ok"
                    except Exception:
                        outcome = "conflict"
                    with lock:
                        results.append(outcome)

                t1 = threading.Thread(target=_worker, args=(eng1,))
                t2 = threading.Thread(target=_worker, args=(eng2,))
                t1.start()
                t2.start()
                t1.join(timeout=5.0)
                t2.join(timeout=5.0)

                self.assertEqual(sorted(results), ["conflict", "ok"])
                self.assertIsNotNone(eng1.get_signal_rule("rule_cas_race"))
                self.assertTrue(eng1.verify_audit()["ok"])
            finally:
                eng1.close()
                eng2.close()

    def test_audit_failure_rolls_back_promotion_atomically(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with JizaiEngine(home=Path(tmp) / "eng", load_plugins=False, drivers=(_MemoryDriver(),)) as eng:
                patch_ok = PolicyPatch(
                    patch_id="p-rb-1",
                    rule_id="rule_rollback_test",
                    action="upsert",
                    rule_payload={
                        "rule_id": "rule_rollback_test",
                        "domain": "demo",
                        "operation": "read",
                        "target": "slot_rb",
                        "target_id": "app1",
                    },
                )
                cand = eng.stage_candidate("policy_patch", patch_ok, target_id="app1")
                val = eng.validate_candidate(cand["candidate_id"], scope=CapabilityScope())
                self.assertEqual(val["status"], "validated")

                with patch.object(
                    eng.kernel.storage,
                    "append_audit_event",
                    side_effect=RuntimeError("simulated audit disk error"),
                ):
                    with self.assertRaises(RuntimeError):
                        eng.promote_candidate(
                            cand["candidate_id"],
                            expected_revision=val["revision"],
                            validation_id=val["validation_id"],
                        )

                # Live rule MUST NOT exist and candidate MUST remain validated!
                self.assertIsNone(eng.get_signal_rule("rule_rollback_test"))
                after = eng.get_candidate(cand["candidate_id"])
                self.assertIsNotNone(after)
                assert after is not None
                self.assertEqual(after["status"], "validated")
                self.assertEqual(after["revision"], val["revision"])
                self.assertTrue(eng.verify_audit()["ok"])


class TestWave8R4OodaFlightsAndBudgets(unittest.TestCase):
    def test_multi_key_parallel_flights_quota_and_backoff(self) -> None:
        entered_a = threading.Event()
        entered_b = threading.Event()
        release = threading.Event()
        calls: list[str] = []

        class _ParallelAdvisor:
            name = "parallel_adv"

            def advise(self, packet: EscalationPacket) -> EscalationDecision:
                calls.append(packet.target_id)
                if packet.target_id == "t1":
                    entered_a.set()
                elif packet.target_id == "t2":
                    entered_b.set()
                release.wait(timeout=3.0)
                return EscalationDecision(packet_id=packet.packet_id, advisor_name=self.name)

        with tempfile.TemporaryDirectory() as tmp:
            with JizaiEngine(home=Path(tmp) / "eng", load_plugins=False, drivers=(_MemoryDriver(),)) as eng:
                _attach_advisor(eng, _ParallelAdvisor())
                eng.ooda.configure_budgets(max_global_flights=2)
                eng.poll_signal_session = lambda sid: {"phase": "blocked_yield", "prompt_detected": True}  # type: ignore[method-assign]

                eng.ooda.start_loop("loop_a", "s1", target_id="t1", interval_sec=60)
                eng.ooda.start_loop("loop_b", "s2", target_id="t2", interval_sec=60)
                try:
                    self.assertTrue(entered_a.wait(timeout=2.0))
                    self.assertTrue(entered_b.wait(timeout=2.0))
                    # Both flights run concurrently and fill max_global_flights=2
                    status_c = eng.ooda.advisor_status("s3", target_id="t3", loop_key="loop_c")
                    self.assertFalse(status_c["available"])
                    self.assertEqual(status_c["active_flights"], 2)
                    self.assertEqual(status_c["max_global_flights"], 2)

                    # Third key blocked by global quota
                    out_c = eng.ooda.step(
                        "s3",
                        target_id="t3",
                        packet={"phase": "blocked_yield", "prompt_detected": True},
                        now_ms=1000,
                    )
                    self.assertFalse(out_c.escalated)
                finally:
                    release.set()
                    eng.ooda.stop_loop("loop_a")
                    eng.ooda.stop_loop("loop_b")

    def test_advisor_exponential_backoff_and_bounded_cancel(self) -> None:
        fail_count = 0

        class _FlakyAdvisor:
            name = "flaky_adv"

            def advise_bounded(
                self,
                packet: EscalationPacket,
                *,
                cancel_event: threading.Event,
                deadline_monotonic: float | None,
            ) -> EscalationDecision:
                nonlocal fail_count
                fail_count += 1
                raise RuntimeError(f"boom-{fail_count}")

            def advise(self, packet: EscalationPacket) -> EscalationDecision:
                raise AssertionError("should prefer advise_bounded when present")

        with tempfile.TemporaryDirectory() as tmp:
            with JizaiEngine(home=Path(tmp) / "eng", load_plugins=False, drivers=(_MemoryDriver(),)) as eng:
                _attach_advisor(eng, _FlakyAdvisor())
                eng.ooda.configure_budgets(
                    max_consecutive_failures=2,
                    base_backoff_ms=5000,
                    max_backoff_ms=20000,
                )
                pkt1 = {"phase": "blocked_yield", "prompt_detected": True, "slots": {"n": "1"}}
                pkt2 = {"phase": "blocked_yield", "prompt_detected": True, "slots": {"n": "2"}}
                pkt3 = {"phase": "blocked_yield", "prompt_detected": True, "slots": {"n": "3"}}

                o1 = eng.ooda.step("s1", target_id="t1", packet=pkt1, now_ms=1000)
                self.assertTrue(o1.escalated)
                self.assertEqual(fail_count, 1)

                # Within 5000ms backoff window -> suppressed
                o2 = eng.ooda.step("s1", target_id="t1", packet=pkt2, now_ms=3000)
                self.assertFalse(o2.escalated)
                self.assertEqual(fail_count, 1)

                # After 5000ms -> allowed again, fails second time -> backoff doubles to 10000ms
                o3 = eng.ooda.step("s1", target_id="t1", packet=pkt2, now_ms=6500)
                self.assertTrue(o3.escalated)
                self.assertEqual(fail_count, 2)

                o4 = eng.ooda.step("s1", target_id="t1", packet=pkt3, now_ms=12000)
                self.assertFalse(o4.escalated)
                self.assertEqual(fail_count, 2)

    def test_ooda_disable_and_delete_patches_stage_instead_of_direct_write(self) -> None:
        class _PatchOpsAdvisor:
            name = "patch_ops_adv"

            def advise(self, packet: EscalationPacket) -> EscalationDecision:
                return EscalationDecision(
                    packet_id=packet.packet_id,
                    advisor_name=self.name,
                    patches=(
                        PolicyPatch(patch_id="p-dis-1", rule_id="existing_r", action="disable"),
                        PolicyPatch(patch_id="p-del-1", rule_id="existing_r", action="delete"),
                    ),
                )

        with tempfile.TemporaryDirectory() as tmp:
            with JizaiEngine(home=Path(tmp) / "eng", load_plugins=False, drivers=(_MemoryDriver(),)) as eng:
                eng.save_signal_rule(
                    SignalTriggerRule("existing_r", "demo", "read", "slot_a", target_id="app1")
                )
                _attach_advisor(eng, _PatchOpsAdvisor())
                out = eng.step_ooda(
                    "s1",
                    target_id="app1",
                    packet={"phase": "stalled_drift", "quiet_ms": 2000},
                    now_ms=1000,
                    advisor_scope=CapabilityScope(),
                    allow_patch_persist=True,
                )
                self.assertEqual(out.applied_patches, ())
                self.assertEqual(len(out.staged_candidates), 2)
                live = eng.get_signal_rule("existing_r")
                self.assertIsNotNone(live)
                assert live is not None
                self.assertTrue(live.enabled)

                # Untrusted advisor (advisor_scope=None) issuing disable/delete on a write rule
                # MUST retain origin_trust=untrusted_external and be quarantined by validate_candidate.
                eng.save_signal_rule(
                    SignalTriggerRule("existing_w", "fs", "write_file", "target.txt", target_id="app1")
                )
                cand_dis = eng.stage_candidate(
                    "policy_patch",
                    PolicyPatch(patch_id="p-untrusted-dis", rule_id="existing_w", action="disable"),
                    target_id="app1",
                    force_untrusted=True,
                )
                self.assertEqual(cand_dis["payload"]["origin_trust"], "untrusted_external")
                val_dis = eng.validate_candidate(cand_dis["candidate_id"], scope=CapabilityScope())
                self.assertEqual(val_dis["status"], "quarantined")


class TestWave8R4SignalTriggerBreaker(unittest.TestCase):
    def test_target_isolation_breaker_and_outcome_unknown_permanent_block(self) -> None:
        driver = _MemoryDriver(ok=True)
        with tempfile.TemporaryDirectory() as tmp:
            with JizaiEngine(home=Path(tmp) / "eng", load_plugins=False, drivers=(driver,)) as eng:
                global_rule = SignalTriggerRule(
                    rule_id="g_rule",
                    domain="demo",
                    operation="read",
                    target="x",
                    phases=("blocked_yield",),
                    cooldown_ms=0,
                    edge_triggered=False,
                    target_id=None,
                )
                trig = SignalRuleTrigger([global_rule], engine=eng, max_consecutive_failures=3, breaker_cooldown_ms=30_000)

                # Fail 3 times on target A -> opens breaker for target A only
                driver.fail_ops.add("read")
                for idx in range(3):
                    res = trig.evaluate(
                        {"phase": "blocked_yield", "target_id": "target-A"},
                        scope=CapabilityScope(),
                        now_ms=1000 + idx * 100,
                    )
                    self.assertTrue(res[0].fired)
                    self.assertFalse(res[0].succeeded)

                # 4th tick on target A -> circuit_open
                res_open = trig.evaluate(
                    {"phase": "blocked_yield", "target_id": "target-A"},
                    scope=CapabilityScope(),
                    now_ms=2000,
                )
                self.assertFalse(res_open[0].fired)
                self.assertEqual(res_open[0].skipped_reason, "circuit_open")

                # Target B is isolated and succeeds!
                driver.fail_ops.clear()
                res_b = trig.evaluate(
                    {"phase": "blocked_yield", "target_id": "target-B"},
                    scope=CapabilityScope(),
                    now_ms=2100,
                )
                self.assertTrue(res_b[0].fired)
                self.assertTrue(res_b[0].succeeded)

                # dry_run does not mutate breaker state
                res_dry = trig.evaluate(
                    {"phase": "blocked_yield", "target_id": "target-A"},
                    scope=CapabilityScope(),
                    now_ms=2200,
                    dry_run=True,
                )
                self.assertFalse(res_dry[0].fired)

                # After breaker cooldown expires -> half_open single probe recovers on success
                res_probe = trig.evaluate(
                    {"phase": "blocked_yield", "target_id": "target-A"},
                    scope=CapabilityScope(),
                    now_ms=35_000,
                )
                self.assertTrue(res_probe[0].fired)
                self.assertTrue(res_probe[0].succeeded)

                # outcome_unknown blocks permanently even after cooldown elapses
                driver.ok = False
                driver.post_diff = execution_outcome_meta(
                    "outcome_unknown",
                    retryable=False,
                    fallback_allowed=False,
                    reason_code="dispatch_timeout_unknown",
                )
                res_unk = trig.evaluate(
                    {"phase": "blocked_yield", "target_id": "target-A"},
                    scope=CapabilityScope(),
                    now_ms=40_000,
                )
                self.assertTrue(res_unk[0].fired)

                driver.ok = True
                driver.post_diff = {}
                res_after = trig.evaluate(
                    {"phase": "blocked_yield", "target_id": "target-A"},
                    scope=CapabilityScope(),
                    now_ms=10_000_000,
                )
                self.assertFalse(res_after[0].fired)
                self.assertEqual(res_after[0].skipped_reason, "outcome_unknown_blocked")

    def test_update_rules_preserves_unchanged_and_isolates_errors(self) -> None:
        driver = _MemoryDriver(ok=True)
        driver.raise_ops.add("boom_op")
        with tempfile.TemporaryDirectory() as tmp:
            with JizaiEngine(home=Path(tmp) / "eng", load_plugins=False, drivers=(driver,)) as eng:
                r1 = SignalTriggerRule("r1", "demo", "boom_op", "x", phases=("blocked_yield",), cooldown_ms=5000, edge_triggered=False)
                r2 = SignalTriggerRule("r2", "demo", "read", "y", phases=("blocked_yield",), cooldown_ms=5000, edge_triggered=False)
                trig = SignalRuleTrigger([r1, r2], engine=eng)
                out = trig.evaluate({"phase": "blocked_yield", "target_id": "t1"}, scope=CapabilityScope(), now_ms=1000)
                self.assertEqual(len(out), 2)
                self.assertEqual(out[0].skipped_reason, "execution_error")
                self.assertTrue(out[1].succeeded)

                # Reorder rules without changing r2 -> r2 preserves cooldown
                trig.update_rules([r2, r1])
                out2 = trig.evaluate({"phase": "blocked_yield", "target_id": "t1"}, scope=CapabilityScope(), now_ms=2000)
                self.assertEqual(out2[0].rule_id, "r2")
                self.assertEqual(out2[0].skipped_reason, "cooldown")


class TestWave8R4DemoRecorderAndTraceCompiler(unittest.TestCase):
    def _make_frame(self, w: int = 80, h: int = 60) -> RgbaFrame:
        return RgbaFrame(width=w, height=h, rgba_bytes=bytes([100, 120, 140, 255] * (w * h)))

    def test_demo_concurrent_indices_window_rect_calibration_and_capacity(self) -> None:
        frame = self._make_frame()
        # Window at non-zero screen origin (200, 100); UIA node in screen coordinates (240, 130, 30, 20)
        nodes = [
            SemanticNode(
                node_id="uia:1:42",
                role="Button",
                name="Confirm",
                rect=(240, 130, 30, 20),
                actionable=True,
                patterns=("Invoke",),
            )
        ]

        class _CalibratedUia:
            def __init__(self) -> None:
                self.closed = False

            def collect_nodes(self, hwnd: int) -> list[SemanticNode]:
                return list(nodes)

            def get_window_rect(self, hwnd: int) -> tuple[int, int, int, int]:
                return (200, 100, 80, 60)

            def invoke_node(self, hwnd: int, node: SemanticNode) -> dict[str, Any]:
                return {"ok": True}

            def set_node_value(self, hwnd: int, node: SemanticNode, value: str) -> dict[str, Any]:
                return {"ok": True}

            def get_window_area(self, hwnd: int) -> int:
                return 80 * 60

            def close(self) -> None:
                self.closed = True

        class _FakeCap:
            def capture_window(self, hwnd: int) -> RgbaFrame:
                return frame

        uia = _CalibratedUia()
        with tempfile.TemporaryDirectory() as tmp:
            eng = JizaiEngine(
                home=Path(tmp) / "eng",
                load_plugins=False,
                capture_backend=_FakeCap(),  # type: ignore[arg-type]
                uia_backend=uia,  # type: ignore[arg-type]
            )
            try:
                # Engine passes full uia_backend to demo_recorder, enabling get_window_rect calibration!
                sample = eng.record_demo_click("cal-sess", hwnd=500, x=55, y=40, button="left", label="ok")
                self.assertEqual(sample["uia_node_id"], "uia:1:42")
                self.assertEqual(sample["uia_patterns"], ["Invoke"])

                # Stage demo session into automation_candidates without touching compiled_skills
                staged_skill = eng.compile_demo_session(
                    "cal-sess",
                    name="confirm_demo",
                    domain="desktop",
                    trigger_pattern="desktop:confirm",
                    prefer_uia_invoke=True,
                    stage_candidate=True,
                )
                self.assertEqual(staged_skill.steps[0]["operation"], "invoke")
                self.assertIsNone(eng.kernel.storage.get_skill(staged_skill.skill_id))
                cands = eng.list_candidates(kind="skill", status="pending_review")
                self.assertTrue(any(c["payload"].get("skill_id") == staged_skill.skill_id for c in cands))

                # Concurrent click recording yields unique contiguous step indices
                barrier = threading.Barrier(6)
                samples_out: list[DemoClickSample] = []
                out_lock = threading.Lock()

                def _click_worker(i: int) -> None:
                    barrier.wait(timeout=3.0)
                    s = eng.demo_recorder.record_click("conc-sess", hwnd=500, x=10 + i, y=10, label=f"c{i}")
                    with out_lock:
                        samples_out.append(s)

                threads = [threading.Thread(target=_click_worker, args=(i,)) for i in range(6)]
                for t in threads:
                    t.start()
                for t in threads:
                    t.join(timeout=5.0)
                self.assertEqual(sorted(s.step_index for s in samples_out), [0, 1, 2, 3, 4, 5])

                # Session capacity bound: evicts completed sessions, rejects overflow of active sessions
                small_rec = DemonstrationRecorder(
                    eng.compiler,
                    eng.anchor_catalog,
                    capture_backend=_FakeCap(),
                    uia_backend=uia,
                    max_sessions=2,
                )
                small_rec.record_click("s-1", hwnd=500, x=10, y=10)
                small_rec.record_click("s-2", hwnd=500, x=10, y=10)
                with self.assertRaises(RuntimeError):
                    small_rec.record_click("s-3", hwnd=500, x=10, y=10)
                # Compiling s-1 marks it completed -> s-3 can now evict s-1
                small_rec.compile_session("s-1", name="m1", trigger_pattern="t1")
                small_rec.record_click("s-3", hwnd=500, x=10, y=10)
                self.assertEqual(small_rec.get_session("s-1"), ())
                self.assertEqual(len(small_rec.get_session("s-3")), 1)
            finally:
                eng.close()
            # Engine.close() MUST close uia_backend!
            self.assertTrue(uia.closed)

    def test_compile_from_trace_real_distillation_redaction_and_router_placeholder_guard(self) -> None:
        driver = _MemoryDriver(ok=True)
        with tempfile.TemporaryDirectory() as tmp:
            with JizaiEngine(home=Path(tmp) / "eng", load_plugins=False, drivers=(driver,)) as eng:
                # 1. Execute a real action -> persisted to action_receipts
                r1 = eng.execute(
                    ActionIntent("trace-1", "demo", "read", "item_a", params={"key": "val1"}),
                    scope=CapabilityScope(),
                )
                self.assertTrue(r1.ok)

                # compile_skill distills real step from action_receipts into staging (NOT compiled_skills)
                skill = eng.compile_skill(
                    name="distilled_read",
                    domain="demo",
                    trigger_pattern=r"demo:read:item_a",
                    receipts=[r1],
                )
                self.assertTrue(eng.compiler.verify_signature(skill))
                self.assertEqual(skill.steps[0]["operation"], "read")
                self.assertEqual(skill.steps[0]["target"], "item_a")
                self.assertEqual(skill.steps[0]["params"], {"key": "val1"})
                self.assertIsNone(eng.kernel.storage.get_skill(skill.skill_id))
                self.assertIsNone(eng.compiler.enable_skill(skill.skill_id))

                # Unpromoted candidate does not match
                self.assertIsNone(
                    eng.compiler.match_skill(ActionIntent("probe-1", "demo", "read", "item_a"))
                )

                # Validate & promote -> now matches and replays!
                cands = eng.list_candidates(kind="skill", status="pending_review")
                cand = next(c for c in cands if c["payload"]["skill_id"] == skill.skill_id)
                val = eng.validate_candidate(cand["candidate_id"], scope=CapabilityScope())
                self.assertEqual(val["status"], "validated")
                prom = eng.promote_candidate(
                    cand["candidate_id"],
                    expected_revision=val["revision"],
                    validation_id=val["validation_id"],
                )
                self.assertEqual(prom["status"], "promoted")
                self.assertIsNotNone(
                    eng.compiler.match_skill(ActionIntent("probe-2", "demo", "read", "item_a"))
                )

                # 2. Missing receipt in storage -> rejected
                orphan_receipt = ActionReceipt(
                    intent_id="never-persisted",
                    ok=True,
                    channel_used=ChannelTier.TIER_0_PROGRAMMATIC,
                    approval_tier=ApprovalTier.L0_SAFE,
                    pre_guard_passed=True,
                )
                with self.assertRaises(ValueError):
                    eng.compile_skill("orphan", "demo", "demo:orphan", [orphan_receipt])

                # 3. Redacted / binary-summarized parameter -> missing_replay_parameter
                r_sec = eng.execute(
                    ActionIntent("trace-secret", "demo", "read", "vault", params={"api_key": "sk-super-secret"}),
                    scope=CapabilityScope(),
                )
                self.assertTrue(r_sec.ok)
                with self.assertRaisesRegex(ValueError, "missing_replay_parameter"):
                    eng.compile_skill("secret_skill", "demo", "demo:secret", [r_sec])

                r_bin = eng.execute(
                    ActionIntent("trace-bin", "demo", "read", "vault", params={"blob": b"\x00\x01\x02raw"}),
                    scope=CapabilityScope(),
                )
                self.assertTrue(r_bin.ok)
                with self.assertRaisesRegex(ValueError, "missing_replay_parameter"):
                    eng.compile_skill("bin_skill", "demo", "demo:bin", [r_bin])

                # 3b. Ambiguous duplicate intent_id in action_receipts -> rejected
                r_dup = eng.execute(
                    ActionIntent("dup-id", "demo", "read", "item_dup"),
                    scope=CapabilityScope(),
                )
                eng.kernel.storage.record_receipt(
                    ActionIntent("dup-id", "demo", "read", "item_dup"), r_dup
                )
                with self.assertRaises(ValueError):
                    eng.compile_skill("dup_skill", "demo", "demo:dup", [r_dup])

                # 3c. Invalid / catastrophic regex in skill candidate -> quarantined
                bad_rx_skill = eng.compile_action_macro(
                    name="bad_rx",
                    domain="demo",
                    trigger_pattern="(a+)+$",
                    intents=[ActionIntent("s0", "demo", "read", "item_x")],
                    stage_candidate=True,
                )
                bad_rx_cand = next(
                    c
                    for c in eng.list_candidates(kind="skill", status="pending_review")
                    if c["payload"]["skill_id"] == bad_rx_skill.skill_id
                )
                val_bad_rx = eng.validate_candidate(
                    bad_rx_cand["candidate_id"], scope=CapabilityScope()
                )
                self.assertEqual(val_bad_rx["status"], "quarantined")

                # 4. Macro with unresolved ${placeholder} MUST fail BEFORE dispatching any step!
                eng.compile_action_macro(
                    name="param_macro",
                    domain="macro",
                    trigger_pattern=r"macro:run:job",
                    intents=[
                        {
                            "domain": "demo",
                            "operation": "read",
                            "target": "step1",
                            "params": {"ok_param": "${a}"},
                        },
                        {
                            "domain": "demo",
                            "operation": "read",
                            "target": "${missing_target}",
                            "params": {"val": "${missing_var}"},
                        },
                    ],
                )
                before_calls = len(driver.calls)
                r_bad = eng.execute(
                    ActionIntent("m-1", "macro", "run", "job", params={"a": "1"}),
                    scope=CapabilityScope(),
                )
                self.assertFalse(r_bad.ok)
                self.assertEqual(len(driver.calls), before_calls)
                self.assertEqual(r_bad.post_diff.get("reason_code"), "unresolved_template_placeholder")

    def test_macro_failure_propagates_outcome_unknown_to_signal_trigger_permanent_block(self) -> None:
        driver = _MemoryDriver(ok=False)
        driver.post_diff = execution_outcome_meta(
            "outcome_unknown",
            retryable=False,
            fallback_allowed=False,
            reason_code="uia_timeout_unknown",
        )
        with tempfile.TemporaryDirectory() as tmp:
            with JizaiEngine(home=Path(tmp) / "eng", load_plugins=False, drivers=(driver,)) as eng:
                eng.compile_action_macro(
                    name="unknown_macro",
                    domain="macro",
                    trigger_pattern=r"macro:run:job_unk",
                    intents=[
                        {
                            "domain": "demo",
                            "operation": "read",
                            "target": "step_unk",
                            "params": {},
                        }
                    ],
                )
                rule = SignalTriggerRule(
                    rule_id="macro_unk_rule",
                    domain="macro",
                    operation="run",
                    target="job_unk",
                    phases=("blocked_yield",),
                    cooldown_ms=0,
                    edge_triggered=False,
                    target_id="target-U",
                )
                trig = SignalRuleTrigger([rule], engine=eng, max_consecutive_failures=3, breaker_cooldown_ms=1000)

                out1 = trig.evaluate(
                    {"phase": "blocked_yield", "target_id": "target-U"},
                    scope=CapabilityScope(),
                    now_ms=1000,
                )
                self.assertTrue(out1[0].fired)
                self.assertIsNotNone(out1[0].execution_result)
                outer_diff = out1[0].execution_result.post_diff
                self.assertEqual(outer_diff.get("execution_state"), "outcome_unknown")
                self.assertIs(outer_diff.get("retryable"), False)
                self.assertIs(outer_diff.get("fallback_allowed"), False)
                self.assertEqual(outer_diff.get("reason_code"), "uia_timeout_unknown")
                self.assertEqual(len(driver.calls), 1)

                # Even long after cooldown expires, macro MUST NOT be re-dispatched!
                out2 = trig.evaluate(
                    {"phase": "blocked_yield", "target_id": "target-U"},
                    scope=CapabilityScope(),
                    now_ms=10_000_000,
                )
                self.assertFalse(out2[0].fired)
                self.assertEqual(out2[0].skipped_reason, "outcome_unknown_blocked")
                self.assertEqual(len(driver.calls), 1)


if __name__ == "__main__":
    unittest.main()
