"""Deterministic unit tests for T02 security taint gate, audit ledger, and live guards."""

from __future__ import annotations

from pathlib import Path
import tempfile
import unittest

from jizaihou.core.contracts import (
    ActionIntent,
    ApprovalTier,
    ChannelTier,
    OriginTrust,
    WindowGeometry,
)
from jizaihou.core.storage import JizaiSQLiteHub
from jizaihou.security.live_guard import HumanYieldGuard, PreDispatchLiveGuard
from jizaihou.security.taint_gate import AuditChainLedger, CapabilityScope, TaintPolicyGate


class _FakeWindowProbe:
    def __init__(
        self,
        geometry: WindowGeometry | None,
        dpi_status: str = "per_monitor_v2",
    ) -> None:
        self._geometry = geometry
        self._dpi_status = dpi_status
        self.dpi_locked = False

    def lock_dpi_awareness(self) -> str:
        self.dpi_locked = True
        return self._dpi_status

    def get_window_geometry(self, hwnd: int) -> WindowGeometry | None:
        if self._geometry is None or self._geometry.hwnd != hwnd:
            return None
        return self._geometry


class _FakeInputProbe:
    def __init__(
        self,
        *,
        idle_sec: float = 1.0,
        cursor: tuple[int, int] = (500, 500),
        screen: tuple[int, int] = (1920, 1080),
    ) -> None:
        self.idle_sec = idle_sec
        self.cursor = cursor
        self.screen = screen

    def get_idle_seconds(self) -> float:
        return self.idle_sec

    def get_cursor_pos(self) -> tuple[int, int]:
        return self.cursor

    def get_screen_size(self) -> tuple[int, int]:
        return self.screen


class TestTaintPolicyGate(unittest.TestCase):
    def setUp(self) -> None:
        self.gate = TaintPolicyGate()

    def test_l2_forbidden_on_privacy_shield_marker(self) -> None:
        intent = ActionIntent(
            intent_id="i-priv-1",
            domain="fs",
            operation="read",
            target="C:/project/.allow_media",
            origin_trust=OriginTrust.USER_VERIFIED,
        )
        verdict = self.gate.evaluate(intent)
        self.assertEqual(verdict.tier, ApprovalTier.L2_FORBIDDEN)
        self.assertFalse(verdict.allowed)
        self.assertIn(".allow_media", verdict.reason)

    def test_l2_forbidden_on_agent_blindfold_and_escalation(self) -> None:
        blindfold_intent = ActionIntent(
            intent_id="i-priv-2",
            domain="fs",
            operation="edit",
            params={"path": "C:/workspace/demo/.gemini/config/agent-blindfold.json"},
        )
        v1 = self.gate.evaluate(blindfold_intent)
        self.assertEqual(v1.tier, ApprovalTier.L2_FORBIDDEN)
        self.assertFalse(v1.allowed)

        sudo_intent = ActionIntent(
            intent_id="i-priv-3",
            domain="shell",
            operation="run",
            params={"command": "runas /user:Administrator cmd.exe"},
        )
        v2 = self.gate.evaluate(sudo_intent)
        self.assertEqual(v2.tier, ApprovalTier.L2_FORBIDDEN)
        self.assertFalse(v2.allowed)

    def test_tainted_intent_blocked_from_tier0_shell_or_write(self) -> None:
        untrusted_shell = ActionIntent(
            intent_id="i-taint-1",
            domain="shell",
            operation="exec",
            params={"command": "echo hello"},
            preferred_tier=ChannelTier.TIER_0_PROGRAMMATIC,
            origin_trust=OriginTrust.UNTRUSTED_EXTERNAL,
        )
        v1 = self.gate.evaluate(untrusted_shell)
        self.assertEqual(v1.tier, ApprovalTier.L1_APPROVAL)
        self.assertFalse(v1.allowed)

        tagged_write = ActionIntent(
            intent_id="i-taint-2",
            domain="fs",
            operation="write_file",
            params={"path": "notes.txt"},
            preferred_tier=ChannelTier.TIER_0_PROGRAMMATIC,
            origin_trust=OriginTrust.ASSISTANT,
            taint_tags=("web_scrape",),
        )
        v2 = self.gate.evaluate(tagged_write)
        self.assertEqual(v2.tier, ApprovalTier.L1_APPROVAL)
        self.assertFalse(v2.allowed)

    def test_tainted_intent_blocked_on_non_whitelisted_host(self) -> None:
        intent = ActionIntent(
            intent_id="i-taint-host",
            domain="http",
            operation="get",
            params={"url": "https://evil.example.com/exfil"},
            preferred_tier=ChannelTier.TIER_1_PROTOCOL,
            origin_trust=OriginTrust.UNTRUSTED_EXTERNAL,
        )
        verdict = self.gate.evaluate(intent, CapabilityScope())
        self.assertEqual(verdict.tier, ApprovalTier.L1_APPROVAL)
        self.assertFalse(verdict.allowed)
        self.assertIn("evil.example.com", verdict.reason)

    def test_capability_scope_enforces_paths_processes_hosts_and_tier(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            allowed_dir = Path(tmpdir) / "allowed"
            allowed_dir.mkdir()
            inside_file = allowed_dir / "ok.txt"
            outside_file = Path(tmpdir) / "outside.txt"

            scope = CapabilityScope(
                allowed_paths=(str(allowed_dir),),
                allowed_processes=("notepad.exe",),
                allowed_hosts=("127.0.0.1", "localhost"),
                max_tier=ChannelTier.TIER_2_SEMANTIC_AX,
            )

            ok_intent = ActionIntent(
                intent_id="i-ok",
                domain="fs",
                operation="read",
                params={"path": str(inside_file), "process": "notepad", "url": "http://localhost:8080/ok"},
                preferred_tier=ChannelTier.TIER_1_PROTOCOL,
                origin_trust=OriginTrust.USER_VERIFIED,
            )
            v_ok = self.gate.evaluate(ok_intent, scope)
            self.assertEqual(v_ok.tier, ApprovalTier.L0_SAFE)
            self.assertTrue(v_ok.allowed)

            bad_path = ActionIntent(
                intent_id="i-bad-path",
                domain="fs",
                operation="read",
                params={"path": str(outside_file)},
                preferred_tier=ChannelTier.TIER_0_PROGRAMMATIC,
            )
            self.assertFalse(self.gate.evaluate(bad_path, scope).allowed)

            bad_proc = ActionIntent(
                intent_id="i-bad-proc",
                domain="window",
                operation="focus",
                target="calc.exe",
                preferred_tier=ChannelTier.TIER_2_SEMANTIC_AX,
            )
            self.assertFalse(self.gate.evaluate(bad_proc, scope).allowed)

            bad_tier = ActionIntent(
                intent_id="i-bad-tier",
                domain="gui",
                operation="click",
                preferred_tier=ChannelTier.TIER_3_VISUAL_GUI,
            )
            self.assertFalse(self.gate.evaluate(bad_tier, scope).allowed)


class TestAuditChainLedger(unittest.TestCase):
    def test_append_verify_and_detect_truncation_or_tamper(self) -> None:
        with JizaiSQLiteHub(":memory:") as hub:
            ledger = AuditChainLedger(hub)
            h1 = ledger.append("policy.allow", {"intent_id": "i-1"})
            h2 = ledger.append("policy.deny", {"intent_id": "i-2"})
            self.assertEqual(len(h1), 64)
            self.assertEqual(len(h2), 64)
            self.assertNotEqual(h1, h2)

            ok_report = ledger.verify()
            self.assertTrue(ok_report["ok"])
            self.assertEqual(ok_report["count"], 2)
            self.assertEqual(ok_report["tail_hash"], h2)

            # Simulate tail truncation (deleting the last audit event directly in SQLite)
            with hub.transaction() as conn:
                conn.execute("DELETE FROM audit_events WHERE seq = 2")

            trunc_report = ledger.verify()
            self.assertFalse(trunc_report["ok"])
            self.assertEqual(trunc_report["count"], 1)
            self.assertEqual(trunc_report["expected_count"], 2)
            self.assertIn("truncation", trunc_report["reason"].lower())


class TestPreDispatchLiveGuard(unittest.TestCase):
    def test_dpi_lock_and_drift_verification(self) -> None:
        expected = WindowGeometry(
            hwnd=1001,
            pid=4242,
            process_name="notepad.exe",
            title="Notes",
            left=100,
            top=200,
            width=800,
            height=600,
            dpi_scale=1.25,
            is_foreground=True,
        )
        near_actual = WindowGeometry(
            hwnd=1001,
            pid=4242,
            process_name="notepad.exe",
            title="Notes",
            left=106,
            top=204,
            width=800,
            height=600,
            dpi_scale=1.25,
            is_foreground=True,
        )
        probe = _FakeWindowProbe(near_actual)
        guard = PreDispatchLiveGuard(probe)

        self.assertEqual(guard.lock_dpi_awareness(), "per_monitor_v2")
        self.assertTrue(probe.dpi_locked)

        ok, msg, actual = guard.verify_before_dispatch(expected, max_drift_px=12, require_foreground=True)
        self.assertTrue(ok, msg)
        self.assertEqual(actual, near_actual)

        # Exceed drift threshold
        drifted = WindowGeometry(
            hwnd=1001,
            pid=4242,
            process_name="notepad.exe",
            title="Notes",
            left=120,
            top=200,
            width=800,
            height=600,
            is_foreground=True,
        )
        guard_drifted = PreDispatchLiveGuard(_FakeWindowProbe(drifted))
        ok2, msg2, _ = guard_drifted.verify_before_dispatch(expected, max_drift_px=12)
        self.assertFalse(ok2)
        self.assertIn("drifted", msg2.lower())

        # Foreground requirement failure
        bg_win = WindowGeometry(
            hwnd=1001,
            pid=4242,
            process_name="notepad.exe",
            title="Notes",
            left=100,
            top=200,
            width=800,
            height=600,
            is_foreground=False,
        )
        guard_bg = PreDispatchLiveGuard(_FakeWindowProbe(bg_win))
        ok3, msg3, _ = guard_bg.verify_before_dispatch(expected, require_foreground=True)
        self.assertFalse(ok3)
        self.assertIn("foreground", msg3.lower())


class TestHumanYieldGuard(unittest.TestCase):
    def test_idle_threshold_and_four_corner_failsafes(self) -> None:
        # Active human input (< 0.35s)
        active_guard = HumanYieldGuard(_FakeInputProbe(idle_sec=0.10, cursor=(500, 500)))
        ok, reason = active_guard.check_safe_to_act(min_idle_sec=0.35)
        self.assertFalse(ok)
        self.assertIn("human input active", reason.lower())

        # Idle and center cursor -> safe
        idle_guard = HumanYieldGuard(_FakeInputProbe(idle_sec=1.2, cursor=(960, 540)))
        ok2, _ = idle_guard.check_safe_to_act(min_idle_sec=0.35)
        self.assertTrue(ok2)
        self.assertFalse(idle_guard.is_corner_failsafe())

        # All four corners within <=4px must trigger failsafe
        corners = [(0, 0), (4, 4), (1919, 0), (1915, 4), (0, 1079), (4, 1075), (1919, 1079), (1916, 1076)]
        for pos in corners:
            corner_guard = HumanYieldGuard(_FakeInputProbe(idle_sec=5.0, cursor=pos, screen=(1920, 1080)))
            self.assertTrue(corner_guard.is_corner_failsafe(), f"Expected corner failsafe at {pos}")
            safe, msg = corner_guard.check_safe_to_act()
            self.assertFalse(safe)
            self.assertIn("failsafe", msg.lower())


if __name__ == "__main__":
    unittest.main()
