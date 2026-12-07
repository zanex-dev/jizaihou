"""Zero-syscall unit tests for VisualAnchorRunner, Tier3 hotkey/visual_rule, and taint gating."""

from __future__ import annotations

import tempfile
import threading
import time
import unittest
from pathlib import Path
from typing import Any

from jizaihou.backends.mock_actuation import MockWindowCanvasBackend
from jizaihou.channels.base import UnsupportedChannelError
from jizaihou.channels.tier3_visual import (
    RgbaFrame,
    Tier3VisualFallbackDriver,
)
from jizaihou.core.contracts import (
    ActionIntent,
    ApprovalTier,
    ChannelTier,
    OriginTrust,
)
from jizaihou.security.live_guard import HumanYieldGuard, PreDispatchLiveGuard
from jizaihou.security.taint_gate import TaintPolicyGate
from jizaihou.vision.patch_matcher import AnchorCatalog
from jizaihou.vision.workflow_runner import (
    ScheduledWatchJob,
    VisualAnchorRunner,
    VisualStepRule,
)


def _make_green_light_icon(width: int = 24, height: int = 24) -> RgbaFrame:
    """Create a high-contrast green indicator icon with a dark bezel and bright inner cross."""
    buf = bytearray(width * height * 4)
    cx, cy = width // 2, height // 2
    for y in range(height):
        for x in range(width):
            idx = (y * width + x) * 4
            dx = x - cx
            dy = y - cy
            dist_sq = dx * dx + dy * dy
            if dist_sq > (min(width, height) // 2) ** 2:
                rgba = (0, 0, 0, 0)
            elif abs(dx) <= 2 or abs(dy) <= 2:
                rgba = (220, 255, 220, 255)
            elif dist_sq >= (min(width, height) // 2 - 3) ** 2:
                rgba = (15, 65, 25, 255)
            else:
                rgba = (40, 210, 80, 255)
            buf[idx : idx + 4] = bytes(rgba)
    return RgbaFrame(width=width, height=height, rgba_bytes=bytes(buf))


def _make_error_badge_icon(width: int = 24, height: int = 24) -> RgbaFrame:
    """Create a distinct high-contrast red warning icon with diagonal stripes."""
    buf = bytearray(width * height * 4)
    for y in range(height):
        for x in range(width):
            idx = (y * width + x) * 4
            if x in {0, width - 1} or y in {0, height - 1}:
                rgba = (40, 10, 10, 255)
            elif ((x + y) // 4) % 2 == 0:
                rgba = (245, 50, 45, 255)
            else:
                rgba = (120, 20, 20, 255)
            buf[idx : idx + 4] = bytes(rgba)
    return RgbaFrame(width=width, height=height, rgba_bytes=bytes(buf))


def _make_save_button_icon(width: int = 32, height: int = 24) -> RgbaFrame:
    """Create a distinct textured button icon for target click grounding."""
    buf = bytearray(width * height * 4)
    for y in range(height):
        for x in range(width):
            idx = (y * width + x) * 4
            if x < 2 or x >= width - 2 or y < 2 or y >= height - 2:
                rgba = (230, 235, 245, 255)
            elif 6 <= x < width - 6 and 5 <= y < 11:
                rgba = (25, 35, 60, 255)
            elif 9 <= x < width - 9 and 14 <= y < height - 4:
                rgba = (250, 210, 80, 255)
            elif (x + y * 2) % 5 == 0:
                rgba = (70, 130, 220, 255)
            else:
                rgba = (45, 95, 185, 255)
            buf[idx : idx + 4] = bytes(rgba)
    return RgbaFrame(width=width, height=height, rgba_bytes=bytes(buf))


class _CountingCaptureProxy:
    """Wrap MockWindowCanvasBackend to count capture calls and optionally run a hook mid-capture."""

    def __init__(self, inner: MockWindowCanvasBackend, *, on_capture: Any = None) -> None:
        self._inner = inner
        self._on_capture = on_capture
        self.capture_count = 0

    def capture_window(self, hwnd: int) -> RgbaFrame:
        self.capture_count += 1
        frame = self._inner.capture_window(hwnd)
        if callable(self._on_capture):
            self._on_capture(self.capture_count, hwnd)
        return frame

    def get_window_geometry(self, hwnd: int) -> Any:
        return self._inner.get_window_geometry(hwnd)


class _MutableInputProbe:
    """Thread-safe zero-syscall InputProbe for HumanYieldGuard tests."""

    def __init__(
        self,
        *,
        idle_sec: float = 5.0,
        cursor_pos: tuple[int, int] = (500, 400),
        screen_size: tuple[int, int] = (1920, 1080),
    ) -> None:
        self._lock = threading.Lock()
        self._idle_sec = idle_sec
        self._cursor_pos = cursor_pos
        self._screen_size = screen_size

    def set_state(
        self,
        *,
        idle_sec: float | None = None,
        cursor_pos: tuple[int, int] | None = None,
    ) -> None:
        with self._lock:
            if idle_sec is not None:
                self._idle_sec = idle_sec
            if cursor_pos is not None:
                self._cursor_pos = cursor_pos

    def get_idle_seconds(self) -> float:
        with self._lock:
            return self._idle_sec

    def get_cursor_pos(self) -> tuple[int, int]:
        with self._lock:
            return self._cursor_pos

    def get_screen_size(self) -> tuple[int, int]:
        with self._lock:
            return self._screen_size


class _KeyPressOnlyInputBackend:
    """Minimal InputBackend without .hotkey() to verify fallback to key_press()."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, tuple[Any, ...], dict[str, Any]]] = []

    def click(self, hwnd: int, x: int, y: int, *, button: str = "left") -> dict[str, Any]:
        self.calls.append(("click", (hwnd, x, y), {"button": button}))
        return {"kind": "click", "hwnd": hwnd, "x": x, "y": y, "button": button}

    def type_text(self, hwnd: int, text: str) -> dict[str, Any]:
        self.calls.append(("type_text", (hwnd, text), {}))
        return {"kind": "type_text", "hwnd": hwnd, "text": text}

    def key_press(self, hwnd: int, key: str) -> dict[str, Any]:
        self.calls.append(("key_press", (hwnd, key), {}))
        return {"kind": "key_press", "hwnd": hwnd, "key": key, "fallback": True}


class TestVisualWorkflowRunner(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.anchor_dir = Path(self._tmp.name) / "anchors"
        self.catalog = AnchorCatalog(self.anchor_dir)

        self.green_icon = _make_green_light_icon()
        self.error_icon = _make_error_badge_icon()
        self.save_icon = _make_save_button_icon()

        self.catalog.register_bytes("green_light", self.green_icon.to_png(), threshold=0.90)
        self.catalog.register_bytes("error_banner", self.error_icon.to_png(), threshold=0.90)
        self.catalog.register_bytes("save_btn", self.save_icon.to_png(), threshold=0.90)

        self.hwnd = 4001
        self.backend = MockWindowCanvasBackend()
        self.backend.register_window(
            self.hwnd,
            320,
            200,
            background_rgba=(18, 22, 30, 255),
            left=100,
            top=80,
            pid=7777,
            process_name="studio_mock.exe",
            title="Mock Studio",
            is_foreground=True,
        )
        # Paste save button at (140, 80) -> center (156, 92)
        self.save_pos = (140, 80)
        self.save_center = (
            self.save_pos[0] + self.save_icon.width // 2,
            self.save_pos[1] + self.save_icon.height // 2,
        )
        self.backend.paste_frame(self.hwnd, self.save_icon, *self.save_pos)

        self.human_probe = _MutableInputProbe(idle_sec=5.0, cursor_pos=(500, 400))
        self.live_guard = PreDispatchLiveGuard(probe=self.backend)
        self.human_guard = HumanYieldGuard(input_probe=self.human_probe)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_precondition_gate_single_frame_reuse_and_combo_actuation(self) -> None:
        capture_proxy = _CountingCaptureProxy(self.backend)
        runner = VisualAnchorRunner(
            self.catalog,
            capture_proxy,
            self.backend,
            live_guard=self.live_guard,
            human_guard=self.human_guard,
        )
        rule = VisualStepRule(
            hwnd=self.hwnd,
            require_anchors=("green_light",),
            forbid_anchors=("error_banner",),
            target_anchor="save_btn",
            button="left",
            hotkey="ctrl+shift+s",
            type_text="release_v030",
        )

        # 1. Green light OFF -> must NOT trigger, zero input events, single capture
        res_off = runner.execute_rule(rule)
        self.assertFalse(res_off["ok"])
        self.assertFalse(res_off["triggered"])
        self.assertEqual(res_off["status"], "precondition_not_met")
        self.assertFalse(res_off["require_matches"]["green_light"]["found"])
        self.assertFalse(res_off["forbid_matches"]["error_banner"]["found"])
        self.assertEqual(len(self.backend.events), 0)
        self.assertEqual(capture_proxy.capture_count, 1)

        # 2. Turn green light ON -> single capture verifies require + forbid + target and runs combo
        self.backend.paste_frame(self.hwnd, self.green_icon, 24, 20, alpha_blend=True)
        res_on = runner.execute_rule(rule)
        self.assertTrue(res_on["ok"])
        self.assertTrue(res_on["triggered"])
        self.assertEqual(res_on["status"], "triggered")
        self.assertEqual(capture_proxy.capture_count, 2)  # strictly 1 capture for all 3 anchors
        self.assertTrue(res_on["require_matches"]["green_light"]["found"])
        self.assertGreaterEqual(res_on["require_matches"]["green_light"]["score"], 0.95)
        self.assertFalse(res_on["forbid_matches"]["error_banner"]["found"])
        self.assertEqual(res_on["target_coords"], self.save_center)

        self.assertEqual(len(self.backend.events), 3)
        self.assertEqual(self.backend.events[0]["kind"], "click")
        self.assertEqual((self.backend.events[0]["x"], self.backend.events[0]["y"]), self.save_center)
        self.assertEqual(self.backend.events[1]["kind"], "hotkey")
        self.assertEqual(self.backend.events[1]["chord"], "ctrl+shift+s")
        self.assertEqual(self.backend.events[2]["kind"], "type_text")
        self.assertEqual(self.backend.events[2]["text"], "release_v030")

    def test_forbid_anchor_blocks_execution(self) -> None:
        self.backend.paste_frame(self.hwnd, self.green_icon, 24, 20, alpha_blend=True)
        self.backend.paste_frame(self.hwnd, self.error_icon, 260, 20)

        runner = VisualAnchorRunner(
            self.catalog,
            self.backend,
            self.backend,
            live_guard=self.live_guard,
            human_guard=self.human_guard,
        )
        rule = VisualStepRule(
            hwnd=self.hwnd,
            require_anchors=("green_light",),
            forbid_anchors=("error_banner",),
            target_anchor="save_btn",
            hotkey="ctrl+shift+s",
        )

        res = runner.execute_rule(rule)
        self.assertFalse(res["ok"])
        self.assertFalse(res["triggered"])
        self.assertEqual(res["status"], "precondition_not_met")
        self.assertTrue(res["require_matches"]["green_light"]["found"])
        self.assertTrue(res["forbid_matches"]["error_banner"]["found"])
        self.assertEqual(len(self.backend.events), 0)

    def test_live_guard_blocks_mid_capture_window_drift(self) -> None:
        self.backend.paste_frame(self.hwnd, self.green_icon, 24, 20, alpha_blend=True)

        def _drift_window(_count: int, hwnd: int) -> None:
            # Shift window by 40px (> max_drift_px=12) while visual match is in flight
            self.backend.update_window(hwnd, left=140)

        capture_proxy = _CountingCaptureProxy(self.backend, on_capture=_drift_window)
        runner = VisualAnchorRunner(
            self.catalog,
            capture_proxy,
            self.backend,
            live_guard=self.live_guard,
            human_guard=self.human_guard,
        )
        rule = VisualStepRule(
            hwnd=self.hwnd,
            require_anchors=("green_light",),
            target_anchor="save_btn",
            hotkey="ctrl+shift+s",
            max_drift_px=12,
        )

        res = runner.execute_rule(rule)
        self.assertFalse(res["ok"])
        self.assertFalse(res["triggered"])
        self.assertFalse(res["pre_guard_passed"])
        self.assertEqual(res["guard_blocked"], "live_guard")
        self.assertEqual(res["status"], "aborted_live_guard")
        self.assertIn("drifted", str(res["error"]).lower())
        self.assertEqual(len(self.backend.events), 0)

    def test_human_yield_guard_stops_on_mouse_move_corner_and_mid_pipeline(self) -> None:
        self.backend.paste_frame(self.hwnd, self.green_icon, 24, 20, alpha_blend=True)
        rule = VisualStepRule(
            hwnd=self.hwnd,
            require_anchors=("green_light",),
            target_anchor="save_btn",
            hotkey="ctrl+shift+s",
        )

        # Case A: human active before capture (0ms bailout)
        self.human_probe.set_state(idle_sec=0.05)
        runner = VisualAnchorRunner(
            self.catalog,
            self.backend,
            self.backend,
            live_guard=self.live_guard,
            human_guard=self.human_guard,
        )
        res_active = runner.execute_rule(rule)
        self.assertFalse(res_active["ok"])
        self.assertFalse(res_active["pre_guard_passed"])
        self.assertEqual(res_active["guard_blocked"], "human_yield")
        self.assertEqual(len(self.backend.events), 0)

        # Case B: screen-corner failsafe even when idle is high
        self.human_probe.set_state(idle_sec=12.0, cursor_pos=(1, 2))
        res_corner = runner.execute_rule(rule)
        self.assertFalse(res_corner["ok"])
        self.assertEqual(res_corner["guard_blocked"], "human_yield")
        self.assertIn("corner", str(res_corner["error"]).lower())
        self.assertEqual(len(self.backend.events), 0)

        # Case C: human moves mouse mid-capture before dispatch
        self.human_probe.set_state(idle_sec=12.0, cursor_pos=(500, 400))

        def _human_moves_mid_capture(_count: int, _hwnd: int) -> None:
            self.human_probe.set_state(idle_sec=0.01)

        capture_proxy = _CountingCaptureProxy(self.backend, on_capture=_human_moves_mid_capture)
        runner_mid = VisualAnchorRunner(
            self.catalog,
            capture_proxy,
            self.backend,
            live_guard=self.live_guard,
            human_guard=self.human_guard,
        )
        res_mid = runner_mid.execute_rule(rule)
        self.assertFalse(res_mid["ok"])
        self.assertEqual(res_mid["guard_blocked"], "human_yield")
        self.assertEqual(res_mid["target_coords"], self.save_center)
        self.assertEqual(len(self.backend.events), 0)

    def test_scheduled_watch_auto_completes_after_two_runs_and_yields_to_human(self) -> None:
        done_event = threading.Event()
        triggered_results: list[dict[str, Any]] = []

        def _on_trigger(res: dict[str, Any]) -> None:
            triggered_results.append(res)
            if len(triggered_results) >= 2:
                done_event.set()

        rule = VisualStepRule(
            hwnd=self.hwnd,
            require_anchors=("green_light",),
            target_anchor="save_btn",
            hotkey="ctrl+shift+s",
        )

        with VisualAnchorRunner(
            self.catalog,
            self.backend,
            self.backend,
            live_guard=self.live_guard,
            human_guard=self.human_guard,
        ) as runner:
            initial = runner.schedule_watch(
                "watch_save_twice",
                rule,
                interval_sec=0.02,
                max_runs=2,
                on_trigger=_on_trigger,
            )
            self.assertEqual(initial["job_id"], "watch_save_twice")
            self.assertEqual(initial["max_runs"], 2)

            # Green light is still OFF -> polls occur but zero triggers
            time.sleep(0.08)
            self.assertEqual(len(triggered_results), 0)
            self.assertEqual(len(self.backend.events), 0)

            # Human moves mouse while green light turns ON -> must immediately yield (still 0 triggers)
            self.human_probe.set_state(idle_sec=0.01)
            self.backend.paste_frame(self.hwnd, self.green_icon, 24, 20, alpha_blend=True)
            time.sleep(0.08)
            self.assertEqual(len(triggered_results), 0)
            self.assertEqual(len(self.backend.events), 0)

            # Human becomes idle -> watch job triggers exactly 2 times and auto-completes
            self.human_probe.set_state(idle_sec=5.0)
            self.assertTrue(done_event.wait(timeout=3.0), "Scheduled watch job did not complete 2 runs")

            # Wait briefly to confirm no 3rd run happens
            time.sleep(0.08)
            self.assertEqual(len(triggered_results), 2)
            jobs = runner.list_jobs()
            self.assertEqual(len(jobs), 1)
            self.assertEqual(jobs[0]["runs"], 2)
            self.assertEqual(jobs[0]["status"], "completed")
            self.assertGreaterEqual(jobs[0]["checks"], 3)

            click_events = [e for e in self.backend.events if e["kind"] == "click"]
            hotkey_events = [e for e in self.backend.events if e["kind"] == "hotkey"]
            self.assertEqual(len(click_events), 2)
            self.assertEqual(len(hotkey_events), 2)
            self.assertTrue(all((e["x"], e["y"]) == self.save_center for e in click_events))
            self.assertTrue(all(e["chord"] == "ctrl+shift+s" for e in hotkey_events))

            # Verify cancel_job cleanly stops an unbounded watch job
            runner.schedule_watch("infinite_watch", rule, interval_sec=0.05, max_runs=None)
            cancelled = runner.cancel_job("infinite_watch")
            self.assertEqual(cancelled["status"], "cancelled")

    def test_wait_timeout_polls_until_green_light_appears(self) -> None:
        runner = VisualAnchorRunner(
            self.catalog,
            self.backend,
            self.backend,
            live_guard=self.live_guard,
            human_guard=self.human_guard,
        )
        rule = VisualStepRule(
            hwnd=self.hwnd,
            require_anchors=("green_light",),
            target_anchor="save_btn",
            hotkey="ctrl+shift+s",
        )

        timer = threading.Timer(
            0.06,
            lambda: self.backend.paste_frame(self.hwnd, self.green_icon, 24, 20, alpha_blend=True),
        )
        timer.daemon = True
        timer.start()
        try:
            res = runner.execute_rule(rule, wait_timeout_sec=1.5, poll_interval_sec=0.02)
        finally:
            timer.cancel()

        self.assertTrue(res["ok"])
        self.assertTrue(res["triggered"])
        self.assertGreaterEqual(res["attempts"], 2)
        self.assertEqual(res["target_coords"], self.save_center)

    def test_tier3_driver_hotkey_direct_fallback_and_visual_rule(self) -> None:
        self.backend.paste_frame(self.hwnd, self.green_icon, 24, 20, alpha_blend=True)
        runner = VisualAnchorRunner(
            self.catalog,
            self.backend,
            self.backend,
            live_guard=self.live_guard,
            human_guard=self.human_guard,
        )

        # 1. Direct hotkey via MockWindowCanvasBackend.hotkey
        driver = Tier3VisualFallbackDriver(
            capture_backend=self.backend,
            input_backend=self.backend,
            runner=runner,
        )
        hotkey_intent = ActionIntent(
            intent_id="t3-hk-1",
            domain="gui",
            operation="hotkey",
            target="editor",
            params={"hwnd": self.hwnd, "hotkey": "ctrl+shift+s"},
        )
        self.assertTrue(driver.supports(hotkey_intent))
        hk_receipt = driver.execute(hotkey_intent)
        self.assertTrue(hk_receipt.ok)
        self.assertEqual(hk_receipt.channel_used, ChannelTier.TIER_3_VISUAL_GUI)
        self.assertEqual(self.backend.events[-1]["kind"], "hotkey")
        self.assertEqual(self.backend.events[-1]["chord"], "ctrl+shift+s")

        # 2. Hotkey fallback to key_press when InputBackend lacks .hotkey()
        minimal_input = _KeyPressOnlyInputBackend()
        fallback_driver = Tier3VisualFallbackDriver(
            capture_backend=self.backend,
            input_backend=minimal_input,
        )
        fb_receipt = fallback_driver.execute(hotkey_intent)
        self.assertTrue(fb_receipt.ok)
        self.assertEqual(minimal_input.calls[0][0], "key_press")
        self.assertEqual(minimal_input.calls[0][1], (self.hwnd, "ctrl+shift+s"))

        # 3. visual_rule execution through mounted runner
        self.backend.clear_events()
        rule_intent = ActionIntent(
            intent_id="t3-vr-1",
            domain="gui",
            operation="visual_rule",
            target="save_flow",
            params={
                "hwnd": self.hwnd,
                "require_anchors": ["green_light"],
                "forbid_anchors": ["error_banner"],
                "target_anchor": "save_btn",
                "hotkey": "ctrl+shift+s",
            },
        )
        self.assertTrue(driver.supports(rule_intent))
        vr_receipt = driver.execute(rule_intent)
        self.assertTrue(vr_receipt.ok)
        self.assertTrue(vr_receipt.pre_guard_passed)
        self.assertEqual(vr_receipt.output["result"]["target_coords"], self.save_center)
        self.assertEqual([e["kind"] for e in self.backend.events], ["click", "hotkey"])

        # 4. visual_rule without runner configured raises UnsupportedChannelError
        no_runner_driver = Tier3VisualFallbackDriver(
            capture_backend=self.backend,
            input_backend=self.backend,
        )
        with self.assertRaises(UnsupportedChannelError):
            no_runner_driver.execute(rule_intent)

    def test_taint_gate_blocks_untrusted_visual_write_operations(self) -> None:
        gate = TaintPolicyGate()
        for op in ("hotkey", "visual_rule", "anchor_watch"):
            tainted_intent = ActionIntent(
                intent_id=f"taint-{op}",
                domain="gui",
                operation=op,
                target="window",
                params={"hwnd": self.hwnd},
                origin_trust=OriginTrust.UNTRUSTED_EXTERNAL,
                taint_tags=("untrusted_prompt",),
            )
            verdict = gate.evaluate(tainted_intent)
            self.assertFalse(verdict.allowed, f"Expected tainted {op} to be blocked")
            self.assertEqual(verdict.tier, ApprovalTier.L1_APPROVAL)

    def test_scheduled_watch_job_to_dict(self) -> None:
        rule = VisualStepRule(hwnd=self.hwnd, target_anchor="save_btn", hotkey="ctrl+s")
        job = ScheduledWatchJob(job_id="demo", rule=rule, interval_sec=0.5, max_runs=3)
        payload = job.to_dict()
        self.assertEqual(payload["job_id"], "demo")
        self.assertEqual(payload["rule"]["hotkey"], "ctrl+s")
        self.assertEqual(payload["max_runs"], 3)


if __name__ == "__main__":
    unittest.main()
