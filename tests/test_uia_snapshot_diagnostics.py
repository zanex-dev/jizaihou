"""UIA snapshot diagnostics on in-memory trees and the ctypes STA harness."""

import unittest
from unittest import mock

from jizaihou.backends.win32_uia import ERROR_TIMEOUT, Win32ComUiaBackend, Win32HybridUiaBackend, Win32NativeUiaBackend
from jizaihou.channels.base import UnsupportedChannelError
from jizaihou.channels.tier2_uia import Tier2SemanticUiaDriver
from jizaihou.core.contracts import ActionIntent, SemanticNode
from tests.test_tier2_tier3 import _MockUiaBackend
from tests.test_wave8_r3_win32_com_uia import _FakeComHarness, _FakeMinimalUser32, _link_siblings
from tests.test_win32_uia_backend import _FakeUser32


def _button(index, name="Cancel", **fields):
    return SemanticNode(node_id=str(index), role="button", name=name, rect=(0, 0, 80, 20),
                        actionable=True, patterns=("Invoke",), **fields)


def _element(index, *children, **fields):
    return dict(runtime_id=[42, index], invoke=True, children=children, **fields)


class TestUiaSnapshotDiagnostics(unittest.TestCase):
    def snapshot(self, backend, query="Message Body", **params):
        receipt = Tier2SemanticUiaDriver(backend).execute(ActionIntent(
            intent_id="observe", domain="desktop", operation="snapshot", target="1000",
            params={"hwnd": 1000, "query": query, **params}))
        self.assertTrue(receipt.ok)
        return receipt.output

    def com(self, tree, **limits):
        harness = _FakeComHarness({1000: _link_siblings(tree)})
        user32 = _FakeMinimalUser32({1000: (0, 0, 800, 600)})
        backend = Win32ComUiaBackend(ole32=harness.make_ole32(), oleaut32=harness.oleaut32,
                                     user32=user32, **limits)

        def close_and_check_refs():
            backend.close()
            self.assertFalse(any(obj["refcount"] for obj in harness.objects.values()))

        self.addCleanup(close_and_check_refs)
        return backend

    def test_no_match_still_returns_ranked_snapshot_with_default_limit(self):
        output = self.snapshot(_MockUiaBackend(tuple(_button(i) for i in range(70))))
        self.assertEqual((output["total_raw"], output["returned"]), (70, 40))
        self.assertEqual([n["node_id"] for n in output["nodes"]], [str(i) for i in range(40)])
        self.assertEqual(output["matched_count"], 0)
        self.assertTrue(output["truncated"])
        self.assertEqual(output["truncation_reason"], "max_nodes")

    def test_window_handle_is_not_an_implicit_control_query(self):
        backend = _MockUiaBackend((_button("uia:42-77", "Delete"), _button("uia:42-80", "Save")))
        driver = Tier2SemanticUiaDriver(backend=backend)
        def act(op, **params):
            return driver.execute(ActionIntent("test", "desktop", op, target="7", params={"hwnd": 7, **params}))
        self.assertEqual(act("snapshot").output["matched_count"], 0)
        self.assertFalse(act("invoke").ok)
        self.assertFalse(act("set_value", value="text").ok)
        self.assertEqual((backend.invoked, backend.values_set), ([], []))
        self.assertTrue(act("invoke", query="7").ok)
        self.assertEqual(backend.invoked, [(7, "uia:42-77")])

    def test_count_after_visibility_pruning_before_limit_and_without_baseline_score(self):
        nodes = (_button(1), _button(2, value="message"), _button(3, "MESSAGE BODY"),
                 SemanticNode(node_id="4", role="button", name="Body", rect=(0, 0, 1, 1)),
                 SemanticNode(node_id="message", role="pane", rect=(0, 0, 800, 600)))
        backend = _MockUiaBackend(nodes)
        output = self.snapshot(backend, max_nodes=1)
        self.assertEqual(output["nodes"][0]["node_id"], "3")
        self.assertEqual(output["matched_count"], 2)
        self.assertEqual(output["truncation_reason"], "max_nodes")
        output = self.snapshot(backend, query="   ", max_nodes=3)
        self.assertEqual((output["total_raw"], output["returned"], output["matched_count"]), (5, 3, 0))
        self.assertFalse(output["truncated"])
        self.assertIsNone(output["truncation_reason"])

    def test_com_limit_counts_offscreen_nodes_and_precedes_output_limit(self):
        tree = _element(1, _element(2, offscreen=True), _element(3), _element(4, name="Message Body"))
        com = self.com(tree, max_nodes=3)
        hybrid = Win32HybridUiaBackend(com_backend=com, native_backend=_MockUiaBackend(()))
        output = self.snapshot(hybrid, max_nodes=1)
        self.assertEqual((output["total_raw"], output["returned"], output["matched_count"]), (2, 1, 0))
        self.assertTrue(output["truncated"])
        self.assertEqual(output["truncation_reason"], "collection_max_nodes")

    def test_depth_limit_keeps_siblings_and_exact_limits_do_not_report_lost_nodes(self):
        branch = _element(2, _element(3))
        tree = _element(1, branch, _element(4, name="Message Body"))
        com = self.com(tree, max_depth=1, max_nodes=3)
        output = self.snapshot(com)
        self.assertEqual((output["returned"], output["matched_count"]), (3, 1))
        self.assertTrue(output["truncated"])
        self.assertEqual(output["truncation_reason"], "collection_max_depth")
        branch["children"] = ()
        output = self.snapshot(com)
        self.assertFalse(output["truncated"])
        self.assertIsNone(output["truncation_reason"])

    def test_delegated_collection_keeps_the_stronger_limit_with_the_original_nodes(self):
        tree = _element(1, _element(2, _element(3)), _element(4), _element(5))
        com = self.com(tree, max_depth=1, max_nodes=3)
        first = com.collect_nodes(1000)
        tree["children"] = ()
        self.assertFalse(self.snapshot(com)["truncated"])
        native = Win32NativeUiaBackend(user32=_FakeMinimalUser32({1000: (0, 0, 800, 600)}),
                                       custom_collector=lambda _: first)
        self.addCleanup(native.close)
        output = self.snapshot(native)
        self.assertEqual(output["returned"], 3)
        self.assertEqual(output["truncation_reason"], "collection_max_nodes")

    def test_com_partial_budget_and_hard_timeout_are_distinct(self):
        com = self.com(_element(1, _element(2)), max_nodes=1)
        perform = com._perform
        with mock.patch.object(com, "_perform", lambda *args: perform(*args[:-1], deadline=0)):
            output = self.snapshot(com)
            self.assertEqual(output["returned"], 1)
            self.assertTrue(output["truncated"])
            self.assertEqual(output["truncation_reason"], "collection_timeout")
        with mock.patch.object(com, "_perform", side_effect=TimeoutError):
            with self.assertRaises(UnsupportedChannelError) as raised:
                self.snapshot(com)
            self.assertFalse(raised.exception.fallback_allowed)
            self.assertEqual(raised.exception.reason_code, "dispatch_timeout_unknown")

    def test_hybrid_preserves_empty_partial_com_reason_and_propagates_timeout(self):
        com = self.com(_element(1, _element(2), offscreen=True), max_nodes=1)
        native = _MockUiaBackend((_button(3),))
        hybrid = Win32HybridUiaBackend(com_backend=com, native_backend=native)
        output = self.snapshot(hybrid)
        self.assertEqual(output["nodes"][0]["node_id"], "3")
        self.assertEqual(output["truncation_reason"], "collection_max_nodes")
        with mock.patch.object(com, "collect_nodes", side_effect=TimeoutError):
            with self.assertRaises(TimeoutError):
                self.snapshot(hybrid)

    def test_native_enumeration_distinguishes_exact_limit_from_extra_child(self):
        fake = _FakeUser32(rects={1000: (0, 0, 800, 600), 1: (0, 0, 60, 20)},
                           children={1000: [1, 2]}, visible={1: True}, classes={1: "Button"})
        native = Win32NativeUiaBackend(user32=fake, max_children=1)
        self.addCleanup(native.close)
        self.assertEqual(self.snapshot(native)["truncation_reason"], "collection_max_nodes")
        fake.children[1000].pop()
        self.assertFalse(self.snapshot(native)["truncated"])
        fake.timeout_hwnds.add(1)
        with mock.patch("ctypes.get_last_error", return_value=ERROR_TIMEOUT, create=True):
            self.assertEqual(self.snapshot(native)["truncation_reason"], "collection_timeout")
        # The previous call timed out. A new failure may leave the last error untouched.
        with (mock.patch.object(fake, "SendMessageTimeoutW", return_value=0),
              mock.patch("ctypes.get_last_error", return_value=ERROR_TIMEOUT, create=True) as last,
              mock.patch("ctypes.set_last_error", side_effect=lambda n: setattr(last, "return_value", n), create=True)):
            self.assertIsNone(self.snapshot(native)["truncation_reason"])


if __name__ == "__main__":
    unittest.main()
