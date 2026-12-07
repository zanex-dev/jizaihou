"""Unit tests for PostConditionVerifier, self-healing router, and DemonstrationRecorder."""

from __future__ import annotations

from pathlib import Path
import tempfile
import unittest
from typing import Any

from jizaihou.channels.base import ChannelDriver
from jizaihou.channels.tier3_visual import RgbaFrame
from jizaihou.compiler import DemoClickSample, DemonstrationRecorder, JizaishikiCompiler
from jizaihou.core.contracts import (
    ActionIntent,
    ActionReceipt,
    ChannelTier,
    SemanticNode,
)
from jizaihou.router import ChannelWaterfallRouter, PostConditionVerifier
from jizaihou.core.storage import JizaiSQLiteHub
from jizaihou.vision.patch_matcher import AnchorCatalog
from jizaihou.vision.png_codec import decode_png_to_rgba


class _StubDriver(ChannelDriver):
    def __init__(self, tier: ChannelTier, handler: Any) -> None:
        self._tier = tier
        self._handler = handler
        self.calls: int = 0

    @property
    def tier(self) -> ChannelTier:
        return self._tier

    def supports(self, intent: ActionIntent) -> bool:
        return True

    def execute(self, intent: ActionIntent) -> ActionReceipt:
        self.calls += 1
        return self._handler(intent, self.calls)


class TestPostConditionVerifierAndRouter(unittest.TestCase):
    def test_no_expect_preserves_original_behavior(self) -> None:
        verifier = PostConditionVerifier()
        intent = ActionIntent(intent_id="i-1", domain="app", operation="ping")
        receipt = ActionReceipt(
            intent_id="i-1",
            ok=True,
            channel_used=ChannelTier.TIER_0_PROGRAMMATIC,
            output={"pong": True},
        )
        diff = verifier.verify(intent, receipt)
        self.assertTrue(diff["verified"])
        self.assertEqual(diff["operation"], "ping")
        self.assertEqual(diff["domain"], "app")
        self.assertEqual(diff["channel"], "tier0")
        self.assertNotIn("expect_kind", diff)

    def test_builtin_output_equals_and_receipt_field(self) -> None:
        verifier = PostConditionVerifier()
        intent_eq = ActionIntent(
            intent_id="i-2",
            domain="app",
            operation="read",
            params={"expect": {"kind": "output_equals", "value": {"status": "ready"}}},
        )
        ok_receipt = ActionReceipt(intent_id="i-2", ok=True, output={"status": "ready"})
        bad_receipt = ActionReceipt(intent_id="i-2", ok=True, output={"status": "busy"})
        self.assertTrue(verifier.verify(intent_eq, ok_receipt)["verified"])
        bad_diff = verifier.verify(intent_eq, bad_receipt)
        self.assertFalse(bad_diff["verified"])
        self.assertEqual(bad_diff["expect_kind"], "output_equals")

        intent_field = ActionIntent(
            intent_id="i-3",
            domain="app",
            operation="read",
            params={
                "expect": {
                    "kind": "receipt_field",
                    "field": "output.message",
                    "contains": "saved",
                }
            },
        )
        receipt_field = ActionReceipt(
            intent_id="i-3",
            ok=True,
            output={"message": "document saved successfully"},
        )
        self.assertTrue(verifier.verify(intent_field, receipt_field)["verified"])

    def test_registered_cross_layer_probes(self) -> None:
        verifier = PostConditionVerifier(
            probes={
                "jrp_equals": lambda intent, receipt, expect: (
                    expect.get("expected") == "ok",
                    {"source": "jrp"},
                )
            }
        )
        verifier.register_probe(
            "uia_present",
            lambda intent, receipt, expect: (True, {"node": expect.get("node_id")}),
        )
        verifier.register_probe(
            "anchor_present",
            lambda intent, receipt, expect: (False, {"reason": "anchor missing"}),
        )
        verifier.register_probe(
            "roi_changed",
            lambda intent, receipt, expect: (True, {"delta": 0.42}),
        )

        base_receipt = ActionReceipt(intent_id="p-1", ok=True, output="done")
        for kind, expected_ok in [
            ("jrp_equals", True),
            ("uia_present", True),
            ("anchor_present", False),
            ("roi_changed", True),
        ]:
            intent = ActionIntent(
                intent_id="p-1",
                domain="desktop",
                operation="click",
                params={"expect": {"kind": kind, "expected": "ok", "node_id": "btn-1"}},
            )
            diff = verifier.verify(intent, base_receipt)
            self.assertEqual(diff["verified"], expected_ok)
            self.assertEqual(diff["expect_kind"], kind)

    def test_router_retries_within_same_tier(self) -> None:
        def flaky_handler(intent: ActionIntent, call_num: int) -> ActionReceipt:
            return ActionReceipt(
                intent_id=intent.intent_id,
                ok=True,
                channel_used=ChannelTier.TIER_0_PROGRAMMATIC,
                output="ready" if call_num >= 3 else "pending",
            )

        driver = _StubDriver(ChannelTier.TIER_0_PROGRAMMATIC, flaky_handler)
        router = ChannelWaterfallRouter([driver])
        intent = ActionIntent(
            intent_id="r-retry",
            domain="app",
            operation="sync",
            params={
                "expect": {
                    "kind": "output_equals",
                    "value": "ready",
                    "retries": 2,
                }
            },
        )
        receipt = router.route(intent)
        self.assertTrue(receipt.ok)
        self.assertEqual(driver.calls, 3)
        assert receipt.post_diff is not None
        self.assertTrue(receipt.post_diff["verified"])
        self.assertEqual(receipt.post_diff["attempts"], 3)

    def test_router_falls_back_to_next_tier_on_post_condition_failure(self) -> None:
        tier0 = _StubDriver(
            ChannelTier.TIER_0_PROGRAMMATIC,
            lambda intent, _: ActionReceipt(
                intent_id=intent.intent_id,
                ok=True,
                channel_used=ChannelTier.TIER_0_PROGRAMMATIC,
                output="stale",
            ),
        )
        tier1 = _StubDriver(
            ChannelTier.TIER_1_PROTOCOL,
            lambda intent, _: ActionReceipt(
                intent_id=intent.intent_id,
                ok=True,
                channel_used=ChannelTier.TIER_1_PROTOCOL,
                output="fresh",
            ),
        )
        router = ChannelWaterfallRouter([tier0, tier1])
        intent = ActionIntent(
            intent_id="r-fallback",
            domain="app",
            operation="refresh",
            params={
                "expect": {
                    "kind": "output_equals",
                    "value": "fresh",
                    "retries": 1,
                    "fallback_on_fail": True,
                }
            },
        )
        receipt = router.route(intent)
        self.assertTrue(receipt.ok)
        self.assertEqual(receipt.channel_used, ChannelTier.TIER_1_PROTOCOL)
        self.assertEqual(tier0.calls, 2)
        self.assertEqual(tier1.calls, 1)

    def test_router_respects_fallback_on_fail_false(self) -> None:
        tier0 = _StubDriver(
            ChannelTier.TIER_0_PROGRAMMATIC,
            lambda intent, _: ActionReceipt(
                intent_id=intent.intent_id,
                ok=True,
                channel_used=ChannelTier.TIER_0_PROGRAMMATIC,
                output="wrong",
            ),
        )
        tier1 = _StubDriver(
            ChannelTier.TIER_1_PROTOCOL,
            lambda intent, _: ActionReceipt(
                intent_id=intent.intent_id,
                ok=True,
                channel_used=ChannelTier.TIER_1_PROTOCOL,
                output="right",
            ),
        )
        router = ChannelWaterfallRouter([tier0, tier1])
        intent = ActionIntent(
            intent_id="r-nofallback",
            domain="app",
            operation="refresh",
            params={
                "expect": {
                    "kind": "output_equals",
                    "value": "right",
                    "fallback_on_fail": False,
                }
            },
        )
        receipt = router.route(intent)
        self.assertFalse(receipt.ok)
        self.assertEqual(receipt.channel_used, ChannelTier.TIER_0_PROGRAMMATIC)
        self.assertEqual(tier1.calls, 0)
        assert receipt.post_diff is not None
        self.assertFalse(receipt.post_diff["verified"])


class TestDemonstrationRecorder(unittest.TestCase):
    def _make_gradient_frame(self, width: int, height: int) -> RgbaFrame:
        buf = bytearray(width * height * 4)
        for y in range(height):
            for x in range(width):
                idx = (y * width + x) * 4
                buf[idx] = x % 256
                buf[idx + 1] = y % 256
                buf[idx + 2] = (x + y) % 256
                buf[idx + 3] = 255
        return RgbaFrame(width=width, height=height, rgba_bytes=bytes(buf))

    def test_record_click_crops_patch_matches_smallest_uia_and_compiles(self) -> None:
        frame = self._make_gradient_frame(120, 100)
        nodes = [
            SemanticNode(
                node_id="win-root",
                role="Window",
                name="MainWindow",
                rect=(0, 0, 120, 100),
                actionable=False,
            ),
            SemanticNode(
                node_id="panel-1",
                role="Pane",
                name="Toolbar",
                rect=(10, 10, 80, 60),
                actionable=False,
            ),
            SemanticNode(
                node_id="btn-save",
                role="Button",
                name="Save",
                rect=(40, 30, 30, 20),
                actionable=True,
                patterns=("Invoke",),
            ),
        ]

        class _FakeCapture:
            def capture_window(self, hwnd: int) -> RgbaFrame:
                return frame

        class _FakeUia:
            def snapshot_window(self, hwnd: int) -> list[SemanticNode]:
                return nodes

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_path = Path(tmpdir)
            hub = JizaiSQLiteHub(tmp_path / "jizai.db")
            compiler = JizaishikiCompiler(hub, secret_key="unit-test-secret")
            catalog = AnchorCatalog(tmp_path / "anchors")

            recorder = DemonstrationRecorder(
                compiler,
                catalog,
                capture_backend=_FakeCapture(),
                uia_backend=_FakeUia(),
                patch_size=32,
            )

            sample = recorder.record_click(
                "sess-1",
                hwnd=1001,
                x=55,
                y=40,
                button="left",
                label="click save",
            )
            self.assertIsInstance(sample, DemoClickSample)
            self.assertEqual(sample.uia_node_id, "btn-save")
            self.assertEqual(sample.uia_role, "Button")
            self.assertEqual(sample.uia_name, "Save")
            self.assertIsNotNone(sample.anchor_id)
            assert sample.anchor_id is not None

            spec = catalog.get(sample.anchor_id)
            self.assertIsNotNone(spec)
            assert spec is not None
            self.assertEqual(spec.width, 32)
            self.assertEqual(spec.height, 32)
            decoded = decode_png_to_rgba(spec.png_bytes)
            self.assertEqual((decoded.width, decoded.height), (32, 32))
            # Center of 32x32 crop around (55, 40) starts at (39, 24)
            self.assertEqual(decoded.rgba_bytes[0:4], bytes([39, 24, (39 + 24) % 256, 255]))

            # Record a second click near edge (tests crop clamping & no UIA hit)
            sample2 = recorder.record_click(
                "sess-1",
                hwnd=1001,
                x=4,
                y=4,
                button="right",
                label="corner",
            )
            self.assertEqual(sample2.step_index, 1)
            self.assertEqual(sample2.uia_node_id, "win-root")
            self.assertIsNotNone(sample2.anchor_id)

            skill = recorder.compile_session(
                "sess-1",
                name="save_workflow",
                domain="desktop",
                trigger_pattern="save_doc",
            )
            self.assertTrue(compiler.verify_signature(skill))
            self.assertEqual(len(skill.steps), 2)
            self.assertEqual(skill.steps[0]["operation"], "click")
            self.assertEqual(skill.steps[0]["params"]["node_id"], "btn-save")
            self.assertEqual(skill.steps[0]["params"]["anchor_id"], sample.anchor_id)
            self.assertEqual(skill.steps[1]["params"]["button"], "right")

            with self.assertRaises(ValueError):
                recorder.compile_session(
                    "missing-session",
                    name="empty",
                    trigger_pattern="none",
                )
            hub.close()

    def test_compile_session_prefer_uia_invoke_respects_button_and_password(self) -> None:
        frame = self._make_gradient_frame(120, 100)
        nodes = [
            SemanticNode(
                node_id="btn-save",
                role="Button",
                name="Save",
                rect=(40, 30, 30, 20),
                actionable=True,
                patterns=("Invoke",),
            ),
            SemanticNode(
                node_id="edit-pwd",
                role="Edit",
                name="Password",
                rect=(10, 60, 60, 20),
                actionable=True,
                patterns=("Invoke", "Value"),
                is_password=True,
            ),
            SemanticNode(
                node_id="pane-nonactionable",
                role="Pane",
                name="Container",
                rect=(80, 10, 30, 30),
                actionable=False,
                patterns=("Invoke",),
            ),
        ]

        class _FakeCapture:
            def capture_window(self, hwnd: int) -> RgbaFrame:
                return frame

        class _FakeUia:
            def collect_nodes(self, hwnd: int) -> list[SemanticNode]:
                return nodes

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_path = Path(tmpdir)
            hub = JizaiSQLiteHub(tmp_path / "jizai.db")
            compiler = JizaishikiCompiler(hub, secret_key="unit-test-secret")
            catalog = AnchorCatalog(tmp_path / "anchors")
            recorder = DemonstrationRecorder(
                compiler,
                catalog,
                capture_backend=_FakeCapture(),
                uia_backend=_FakeUia(),
                patch_size=16,
            )
            s1 = recorder.record_click("s-inv", hwnd=2001, x=50, y=40, button="left", label="save")
            s2 = recorder.record_click("s-inv", hwnd=2001, x=50, y=40, button="right", label="ctx")
            s3 = recorder.record_click("s-inv", hwnd=2001, x=20, y=70, button="left", label="pwd")
            s4 = recorder.record_click("s-inv", hwnd=2001, x=90, y=20, button="left", label="pane")
            self.assertEqual(s1.uia_patterns, ("Invoke",))
            self.assertFalse(s1.is_password)
            self.assertTrue(s3.is_password)

            skill = recorder.compile_session(
                "s-inv",
                name="invoke_workflow",
                domain="desktop",
                trigger_pattern="invoke_doc",
                prefer_uia_invoke=True,
            )
            self.assertEqual(skill.steps[0]["operation"], "invoke")
            self.assertEqual(skill.steps[0]["params"]["node_id"], "btn-save")
            self.assertEqual(skill.steps[1]["operation"], "click")
            self.assertEqual(skill.steps[2]["operation"], "click")
            self.assertEqual(skill.steps[3]["operation"], "click")
            hub.close()


if __name__ == "__main__":
    unittest.main()
