"""Unit tests for Tier 2 UIA semantic pruning/actuation and Tier 3 visual fallback."""

from __future__ import annotations

import struct
import unittest
from typing import Any

from jizaihou.channels.base import UnsupportedChannelError
from jizaihou.channels.tier2_uia import SemanticTreePruner, Tier2SemanticUiaDriver
from jizaihou.channels.tier3_visual import (
    RgbaFrame,
    Tier3VisualFallbackDriver,
    encode_rgba_to_png,
)
from jizaihou.core.contracts import ActionIntent, ChannelTier, SemanticNode


class _MockUiaBackend:
    def __init__(self, nodes: tuple[SemanticNode, ...], window_area: int = 800 * 600) -> None:
        self.nodes = nodes
        self.window_area = window_area
        self.invoked: list[tuple[int, str]] = []
        self.values_set: list[tuple[int, str, str]] = []

    def get_window_area(self, hwnd: int) -> int:
        return self.window_area

    def collect_nodes(self, hwnd: int) -> tuple[SemanticNode, ...]:
        return self.nodes

    def invoke_node(self, hwnd: int, node: SemanticNode) -> dict[str, Any]:
        self.invoked.append((hwnd, node.node_id))
        return {"hwnd": hwnd, "node_id": node.node_id, "method": "InvokePattern"}

    def set_node_value(self, hwnd: int, node: SemanticNode, value: str) -> dict[str, Any]:
        self.values_set.append((hwnd, node.node_id, value))
        return {"hwnd": hwnd, "node_id": node.node_id, "value": value}


class _MockCaptureBackend:
    def __init__(self, width: int = 100, height: int = 80) -> None:
        self.frame = RgbaFrame(
            width=width,
            height=height,
            rgba_bytes=bytes([20, 40, 60, 255] * (width * height)),
        )
        self.captured_hwnds: list[int] = []

    def capture_window(self, hwnd: int) -> RgbaFrame:
        self.captured_hwnds.append(hwnd)
        return self.frame


class _MockInputBackend:
    def __init__(self) -> None:
        self.events: list[tuple[str, Any]] = []

    def click(self, hwnd: int, x: int, y: int, button: str = "left") -> dict[str, Any]:
        self.events.append(("click", (hwnd, x, y, button)))
        return {"clicked": [x, y]}

    def type_text(self, hwnd: int, text: str) -> dict[str, Any]:
        self.events.append(("type_text", (hwnd, text)))
        return {"typed": text}

    def key_press(self, hwnd: int, key: str) -> dict[str, Any]:
        self.events.append(("key_press", (hwnd, key)))
        return {"key": key}


class _MockGuard:
    def __init__(
        self,
        *,
        allow_dispatch: bool = True,
        safe_to_act: bool = True,
        fail_on_call: int | None = None,
    ) -> None:
        self.allow_dispatch = allow_dispatch
        self.safe_to_act = safe_to_act
        self.fail_on_call = fail_on_call
        self.calls = 0

    def verify_before_dispatch(self, expected: Any = None, **kwargs: Any) -> tuple[bool, str, Any]:
        self.calls += 1
        if self.fail_on_call is not None and self.calls >= self.fail_on_call:
            return False, "window_drifted", None
        if not self.allow_dispatch:
            return False, "window_drifted", None
        return True, "ok", expected

    def check_safe_to_act(self, **kwargs: Any) -> tuple[bool, str]:
        if not self.safe_to_act:
            return False, "human_active"
        return True, "safe"


class TestTier2UiaDriver(unittest.TestCase):
    def test_pruner_filters_containers_and_ranks_query(self) -> None:
        pruner = SemanticTreePruner()
        nodes = (
            SemanticNode(node_id="c1", role="pane", name="", rect=(0, 0, 800, 600), actionable=False),
            SemanticNode(node_id="tiny", role="button", name="Tiny", rect=(0, 0, 2, 2), actionable=True),
            SemanticNode(node_id="b1", role="button", name="Cancel", rect=(10, 10, 80, 30), actionable=True),
            SemanticNode(node_id="b2", role="button", name="Submit Order", rect=(100, 10, 120, 30), actionable=True),
        )
        pruned = pruner.prune(nodes, query="submit", max_nodes=10)
        ids = [n.node_id for n in pruned]
        self.assertNotIn("c1", ids)
        self.assertNotIn("tiny", ids)
        self.assertEqual(ids[0], "b2")

    def test_hollow_tree_raises_unsupported_for_tier3_fallback(self) -> None:
        hollow_nodes = (
            SemanticNode(node_id="root", role="window", name="GameCanvas", rect=(0, 0, 1280, 720), actionable=False),
        )
        driver = Tier2SemanticUiaDriver(backend=_MockUiaBackend(hollow_nodes, window_area=1280 * 720))
        with self.assertRaises(UnsupportedChannelError):
            driver.execute(
                ActionIntent(
                    intent_id="t2-hollow",
                    domain="desktop",
                    operation="snapshot",
                    target="1001",
                    params={"hwnd": 1001},
                )
            )

    def test_focus_free_invoke_and_set_value(self) -> None:
        nodes = (
            SemanticNode(node_id="btn-1", role="button", name="Save", rect=(10, 10, 80, 30), actionable=True),
            SemanticNode(node_id="inp-1", role="edit", name="Title", rect=(10, 50, 200, 30), actionable=True),
        )
        backend = _MockUiaBackend(nodes)
        driver = Tier2SemanticUiaDriver(backend=backend)

        inv = driver.execute(
            ActionIntent(
                intent_id="t2-inv",
                domain="desktop",
                operation="invoke",
                target="btn-1",
                params={"hwnd": 2002, "node_id": "btn-1"},
            )
        )
        self.assertTrue(inv.ok)
        self.assertEqual(inv.channel_used, ChannelTier.TIER_2_SEMANTIC_AX)
        self.assertEqual(backend.invoked, [(2002, "btn-1")])

        sv = driver.execute(
            ActionIntent(
                intent_id="t2-set",
                domain="desktop",
                operation="set_value",
                target="inp-1",
                params={"hwnd": 2002, "node_id": "inp-1", "value": "Hello"},
            )
        )
        self.assertTrue(sv.ok)
        self.assertEqual(backend.values_set, [(2002, "inp-1", "Hello")])


class TestTier3VisualFallback(unittest.TestCase):
    def test_encode_rgba_to_png_and_crop_roi(self) -> None:
        frame = RgbaFrame(width=10, height=10, rgba_bytes=bytes([255, 0, 0, 255] * 100))
        cropped = frame.crop_roi((2, 3, 4, 5))
        self.assertEqual((cropped.width, cropped.height), (4, 5))

        png = encode_rgba_to_png(cropped.width, cropped.height, cropped.rgba_bytes)
        self.assertTrue(png.startswith(b"\x89PNG\r\n\x1a\n"))
        w, h = struct.unpack(">II", png[16:24])
        self.assertEqual((w, h), (4, 5))

    def test_requires_explicit_hwnd_and_aborts_on_human_or_drift(self) -> None:
        cap = _MockCaptureBackend()
        inp = _MockInputBackend()
        driver = Tier3VisualFallbackDriver(capture_backend=cap, input_backend=inp)

        no_hwnd = driver.execute(
            ActionIntent(intent_id="t3-no-hwnd", domain="desktop", operation="capture", target="")
        )
        self.assertFalse(no_hwnd.ok)

        human_guard = _MockGuard(allow_dispatch=True, safe_to_act=False)
        driver_human = Tier3VisualFallbackDriver(capture_backend=cap, input_backend=inp, guard=human_guard)
        aborted = driver_human.execute(
            ActionIntent(
                intent_id="t3-human",
                domain="desktop",
                operation="click",
                target="3003",
                params={"hwnd": 3003, "x": 10, "y": 20},
            )
        )
        self.assertFalse(aborted.ok)
        self.assertEqual(inp.events, [])

        batch_guard = _MockGuard(allow_dispatch=True, safe_to_act=True, fail_on_call=2)
        driver_batch = Tier3VisualFallbackDriver(capture_backend=cap, input_backend=inp, guard=batch_guard)
        batch_res = driver_batch.execute(
            ActionIntent(
                intent_id="t3-batch",
                domain="desktop",
                operation="speculative_batch",
                target="3003",
                params={
                    "hwnd": 3003,
                    "steps": [
                        {"operation": "click", "x": 10, "y": 10},
                        {"operation": "type_text", "text": "aborted"},
                    ],
                },
            )
        )
        self.assertFalse(batch_res.ok)
        self.assertEqual(len(inp.events), 1)


if __name__ == "__main__":
    unittest.main()
