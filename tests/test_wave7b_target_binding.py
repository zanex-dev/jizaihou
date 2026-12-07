"""Wave 7B T03 target binding security tests (P02 UIA match gating & P19 Win32 SendInput HWND guard)."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
import ctypes
from ctypes import wintypes
import sys
from types import SimpleNamespace
from typing import Any
import unittest
from unittest import mock

from jizaihou.backends.win32_actuation import (
    SM_CXVIRTUALSCREEN,
    SM_CYVIRTUALSCREEN,
    SM_XVIRTUALSCREEN,
    SM_YVIRTUALSCREEN,
    Win32InputBackend,
    _load_win32_user32_gdi32,
)
from jizaihou.channels.tier2_uia import SemanticTreePruner, Tier2SemanticUiaDriver
from jizaihou.core.contracts import ActionIntent, SemanticNode


class _RecordingUiaBackend:
    """In-memory UIA backend recording every invoke/set_value call."""

    def __init__(self, nodes: Sequence[SemanticNode], *, window_area: int = 1280 * 720) -> None:
        self._nodes = tuple(nodes)
        self._window_area = window_area
        self.invoked: list[tuple[int, str]] = []
        self.values_set: list[tuple[int, str, str]] = []

    def get_window_area(self, hwnd: int) -> int:
        return self._window_area

    def collect_nodes(self, hwnd: int) -> Sequence[SemanticNode]:
        return self._nodes

    def invoke_node(self, hwnd: int, node: SemanticNode) -> Mapping[str, Any]:
        self.invoked.append((hwnd, node.node_id))
        return {"ok": True, "node_id": node.node_id}

    def set_node_value(self, hwnd: int, node: SemanticNode, value: str) -> Mapping[str, Any]:
        self.values_set.append((hwnd, node.node_id, value))
        return {"ok": True, "node_id": node.node_id, "value": value}


def _hwnd_to_int(raw: Any) -> int:
    if hasattr(raw, "value"):
        raw = raw.value
    return int(raw or 0)


class _FakeUser32:
    """Zero-syscall fake user32 object for Win32InputBackend verification."""

    def __init__(
        self,
        *,
        valid_hwnds: set[int],
        foreground_hwnd: int | None,
        child_pairs: set[tuple[int, int]] | None = None,
    ) -> None:
        self.valid_hwnds = set(valid_hwnds)
        self.foreground_hwnd = foreground_hwnd
        self.child_pairs = set(child_pairs or ())
        self.send_input_calls = 0
        self.post_message_calls = 0

    def IsWindow(self, hwnd: Any) -> int:
        return 1 if _hwnd_to_int(hwnd) in self.valid_hwnds else 0

    def GetForegroundWindow(self) -> int | None:
        return self.foreground_hwnd

    def IsChild(self, parent: Any, child: Any) -> int:
        return 1 if (_hwnd_to_int(parent), _hwnd_to_int(child)) in self.child_pairs else 0

    def GetWindowRect(self, hwnd: Any, rect_ptr: Any) -> int:
        if _hwnd_to_int(hwnd) not in self.valid_hwnds:
            return 0
        rect = rect_ptr._obj
        rect.left = 100
        rect.top = 200
        rect.right = 900
        rect.bottom = 700
        return 1

    def ScreenToClient(self, hwnd: Any, pt_ptr: Any) -> int:
        pt = pt_ptr._obj
        pt.x -= 100
        pt.y -= 200
        return 1

    def GetSystemMetrics(self, idx: int) -> int:
        if idx == SM_XVIRTUALSCREEN:
            return 0
        if idx == SM_YVIRTUALSCREEN:
            return 0
        if idx == SM_CXVIRTUALSCREEN:
            return 1920
        if idx == SM_CYVIRTUALSCREEN:
            return 1080
        return 0

    def SendInput(self, count: int, inputs: Any, cb_size: int) -> int:
        self.send_input_calls += 1
        return int(count)

    def PostMessageW(self, hwnd: Any, msg: int, wparam: int, lparam: int) -> int:
        self.post_message_calls += 1
        return 1


class TestTier2UiaTargetBinding(unittest.TestCase):
    """P02: UIA target resolution must reject zero-match and ambiguous matches."""

    def test_query_match_score_excludes_actionability_baseline(self) -> None:
        delete_btn = SemanticNode(
            node_id="btn-delete",
            role="button",
            name="Delete all",
            rect=(10, 10, 120, 32),
            actionable=True,
            patterns=("Invoke",),
        )
        save_btn = SemanticNode(
            node_id="btn-save",
            role="button",
            name="Save document",
            rect=(140, 10, 120, 32),
            actionable=True,
            patterns=("Invoke",),
        )
        self.assertEqual(
            SemanticTreePruner.query_match_score(delete_btn, "save document", ("save", "document")),
            0,
        )
        self.assertEqual(SemanticTreePruner.query_match_score(delete_btn, "", ()), 0)
        self.assertGreater(
            SemanticTreePruner.query_match_score(save_btn, "save document", ("save", "document")),
            0,
        )

        # Verify prune() display behavior remains compatible with baseline actionability ranking
        pruner = SemanticTreePruner()
        pruned = pruner.prune((delete_btn, save_btn), query="save document", max_nodes=5)
        self.assertEqual([n.node_id for n in pruned], ["btn-save", "btn-delete"])

    def test_invoke_rejects_zero_match_against_unrelated_delete_button(self) -> None:
        nodes = (
            SemanticNode(
                node_id="btn-delete-all",
                role="button",
                name="Delete all",
                rect=(20, 20, 120, 36),
                actionable=True,
                patterns=("Invoke",),
            ),
        )
        backend = _RecordingUiaBackend(nodes)
        driver = Tier2SemanticUiaDriver(backend=backend)

        receipt = driver.execute(
            ActionIntent(
                intent_id="p02-zero-invoke",
                domain="desktop",
                operation="invoke",
                target="Save document",
                params={"hwnd": 1001},
            )
        )
        self.assertFalse(receipt.ok)
        self.assertIn("not found", (receipt.error or "").lower())
        self.assertEqual(backend.invoked, [])

    def test_set_value_rejects_zero_match_and_blank_query(self) -> None:
        nodes = (
            SemanticNode(
                node_id="btn-delete-all",
                role="button",
                name="Delete all",
                rect=(20, 20, 120, 36),
                actionable=True,
            ),
            SemanticNode(
                node_id="edt-search",
                role="edit",
                name="Search box",
                rect=(20, 70, 200, 30),
                actionable=True,
            ),
        )
        backend = _RecordingUiaBackend(nodes)
        driver = Tier2SemanticUiaDriver(backend=backend)

        r_nomatch = driver.execute(
            ActionIntent(
                intent_id="p02-zero-set",
                domain="desktop",
                operation="set_value",
                target="Password",
                params={"hwnd": 1001, "value": "secret"},
            )
        )
        self.assertFalse(r_nomatch.ok)
        self.assertIn("not found", (r_nomatch.error or "").lower())

        r_blank = driver.execute(
            ActionIntent(
                intent_id="p02-blank-set",
                domain="desktop",
                operation="set_value",
                target="   ",
                params={"hwnd": 1001, "query": "   ", "value": "secret"},
            )
        )
        self.assertFalse(r_blank.ok)
        self.assertIn("not found", (r_blank.error or "").lower())
        self.assertEqual(backend.values_set, [])

    def test_invoke_and_set_value_reject_ambiguous_equal_top_query_score(self) -> None:
        nodes = (
            SemanticNode(
                node_id="btn-save-1",
                role="button",
                name="Save",
                rect=(10, 10, 80, 30),
                actionable=True,
                patterns=("Invoke",),
            ),
            SemanticNode(
                node_id="btn-save-2",
                role="button",
                name="Save",
                rect=(100, 10, 80, 30),
                actionable=True,
                patterns=(),
            ),
            SemanticNode(
                node_id="edt-note-1",
                role="edit",
                name="Notes",
                rect=(10, 60, 200, 30),
                actionable=True,
            ),
            SemanticNode(
                node_id="edt-note-2",
                role="edit",
                name="Notes",
                rect=(10, 100, 200, 30),
                actionable=True,
            ),
        )
        backend = _RecordingUiaBackend(nodes)
        driver = Tier2SemanticUiaDriver(backend=backend)

        r_inv = driver.execute(
            ActionIntent(
                intent_id="p02-ambig-inv",
                domain="desktop",
                operation="invoke",
                target="Save",
                params={"hwnd": 1002},
            )
        )
        self.assertFalse(r_inv.ok)
        self.assertIn("ambiguous target", (r_inv.error or "").lower())
        self.assertEqual(backend.invoked, [])

        r_set = driver.execute(
            ActionIntent(
                intent_id="p02-ambig-set",
                domain="desktop",
                operation="set_value",
                target="Notes",
                params={"hwnd": 1002, "value": "hello"},
            )
        )
        self.assertFalse(r_set.ok)
        self.assertIn("ambiguous target", (r_set.error or "").lower())
        self.assertEqual(backend.values_set, [])

    def test_unique_top_score_and_exact_node_id_succeed(self) -> None:
        nodes = (
            SemanticNode(
                node_id="btn-save-short",
                role="button",
                name="Save",
                rect=(10, 10, 80, 30),
                actionable=True,
            ),
            SemanticNode(
                node_id="btn-save-doc",
                role="button",
                name="Save document",
                rect=(100, 10, 120, 30),
                actionable=True,
            ),
            SemanticNode(
                node_id="btn-save-hidden",
                role="button",
                name="Save document",
                rect=(0, 0, 0, 0),
                actionable=True,
            ),
            SemanticNode(
                node_id="btn-dup-1",
                role="button",
                name="Confirm",
                rect=(10, 60, 80, 30),
                actionable=True,
            ),
            SemanticNode(
                node_id="btn-dup-2",
                role="button",
                name="Confirm",
                rect=(100, 60, 80, 30),
                actionable=True,
            ),
        )
        backend = _RecordingUiaBackend(nodes)
        driver = Tier2SemanticUiaDriver(backend=backend)

        # Unique highest query_match_score (hidden duplicate is ignored because area == 0)
        r_unique = driver.execute(
            ActionIntent(
                intent_id="p02-unique",
                domain="desktop",
                operation="invoke",
                target="Save document",
                params={"hwnd": 1003},
            )
        )
        self.assertTrue(r_unique.ok, r_unique.error)
        self.assertEqual(backend.invoked, [(1003, "btn-save-doc")])

        # Exact node_id bypasses query ambiguity cleanly
        r_exact = driver.execute(
            ActionIntent(
                intent_id="p02-exact-id",
                domain="desktop",
                operation="invoke",
                target="Confirm",
                params={"hwnd": 1003, "node_id": "btn-dup-2"},
            )
        )
        self.assertTrue(r_exact.ok, r_exact.error)
        self.assertEqual(backend.invoked[-1], (1003, "btn-dup-2"))


class TestWin32SendInputTargetBinding(unittest.TestCase):
    """P19: Win32 SendInput path must enforce IsWindow and foreground HWND binding."""

    def test_invalid_hwnd_rejected_with_zero_send_input_calls(self) -> None:
        fake_user32 = _FakeUser32(valid_hwnds={100}, foreground_hwnd=100)
        backend = Win32InputBackend(background_message=False)

        with mock.patch(
            "jizaihou.backends.win32_actuation._load_win32_user32_gdi32",
            return_value=(fake_user32, None),
        ):
            with self.assertRaises(ValueError):
                backend.click(999, 10, 10)
            with self.assertRaises(ValueError):
                backend.hotkey(999, "ctrl+s")
            with self.assertRaises(ValueError):
                backend.key_press(999, "enter")
            with self.assertRaises(ValueError):
                backend.type_text(999, "hello")
            with self.assertRaises(ValueError):
                backend.type_text(999, "")

        self.assertEqual(fake_user32.send_input_calls, 0)

    def test_non_foreground_hwnd_rejected_with_zero_send_input_calls(self) -> None:
        fake_user32 = _FakeUser32(valid_hwnds={100, 200}, foreground_hwnd=200)
        backend = Win32InputBackend(background_message=False)

        with mock.patch(
            "jizaihou.backends.win32_actuation._load_win32_user32_gdi32",
            return_value=(fake_user32, None),
        ):
            with self.assertRaises(RuntimeError):
                backend.click(100, 10, 10)
            with self.assertRaises(RuntimeError):
                backend.hotkey(100, "ctrl+s")
            with self.assertRaises(RuntimeError):
                backend.key_press(100, "enter")
            with self.assertRaises(RuntimeError):
                backend.type_text(100, "hello")
            with self.assertRaises(RuntimeError):
                backend.type_text(100, "")

        self.assertEqual(fake_user32.send_input_calls, 0)

    def test_no_active_foreground_window_rejected(self) -> None:
        for fg_val in (0, None):
            fake_user32 = _FakeUser32(valid_hwnds={100}, foreground_hwnd=fg_val)
            backend = Win32InputBackend(background_message=False)
            with mock.patch(
                "jizaihou.backends.win32_actuation._load_win32_user32_gdi32",
                return_value=(fake_user32, None),
            ):
                with self.assertRaises(RuntimeError):
                    backend.click(100, 5, 5)
                with self.assertRaises(RuntimeError):
                    backend.hotkey(100, "ctrl+c")
                with self.assertRaises(RuntimeError):
                    backend.key_press(100, "esc")
                with self.assertRaises(RuntimeError):
                    backend.type_text(100, "abc")
            self.assertEqual(fake_user32.send_input_calls, 0)

    def test_matching_foreground_hwnd_allows_all_send_input_methods(self) -> None:
        fake_user32 = _FakeUser32(valid_hwnds={100}, foreground_hwnd=100)
        backend = Win32InputBackend(background_message=False)

        with mock.patch(
            "jizaihou.backends.win32_actuation._load_win32_user32_gdi32",
            return_value=(fake_user32, None),
        ):
            r_click = backend.click(100, 15, 20)
            r_hot = backend.hotkey(100, "ctrl+s")
            r_key = backend.key_press(100, "enter")
            r_txt = backend.type_text(100, "Hi")
            r_empty = backend.type_text(100, "")

        self.assertEqual(r_click["mode"], "send_input")
        self.assertEqual(r_click["events_sent"], 3)
        self.assertEqual(r_hot["mode"], "send_input")
        self.assertEqual(r_hot["events_sent"], 4)
        self.assertEqual(r_key["mode"], "send_input")
        self.assertEqual(r_key["events_sent"], 2)
        self.assertEqual(r_txt["mode"], "send_input")
        self.assertEqual(r_txt["events_sent"], 4)
        self.assertEqual(r_empty["mode"], "send_input")
        self.assertEqual(r_empty["events_sent"], 0)
        self.assertEqual(fake_user32.send_input_calls, 4)

    def test_child_and_parent_hwnd_relationship_allows_send_input(self) -> None:
        # Case 1: foreground is parent (100), target is child control (101)
        fake_user32_child = _FakeUser32(
            valid_hwnds={100, 101, 300},
            foreground_hwnd=100,
            child_pairs={(100, 101)},
        )
        backend = Win32InputBackend(background_message=False)
        with mock.patch(
            "jizaihou.backends.win32_actuation._load_win32_user32_gdi32",
            return_value=(fake_user32_child, None),
        ):
            self.assertEqual(backend.click(101, 10, 10)["events_sent"], 3)
            self.assertEqual(backend.hotkey(101, "ctrl+a")["events_sent"], 4)
            self.assertEqual(backend.key_press(101, "tab")["events_sent"], 2)
            self.assertEqual(backend.type_text(101, "ok")["events_sent"], 4)
            # Unrelated valid window 300 must still be rejected
            with self.assertRaises(RuntimeError):
                backend.hotkey(300, "ctrl+a")
        self.assertEqual(fake_user32_child.send_input_calls, 4)

        # Case 2: target is parent (100), foreground is child control (101)
        fake_user32_parent = _FakeUser32(
            valid_hwnds={100, 101},
            foreground_hwnd=101,
            child_pairs={(100, 101)},
        )
        with mock.patch(
            "jizaihou.backends.win32_actuation._load_win32_user32_gdi32",
            return_value=(fake_user32_parent, None),
        ):
            self.assertEqual(backend.hotkey(100, "ctrl+s")["events_sent"], 4)
            self.assertEqual(backend.type_text(100, "x")["events_sent"], 2)
        self.assertEqual(fake_user32_parent.send_input_calls, 2)

    def test_mock_user32_without_is_child_gracefully_falls_back(self) -> None:
        calls = {"send": 0}

        def _send_input(count: int, inputs: Any, cb_size: int) -> int:
            calls["send"] += 1
            return int(count)

        minimal_user32 = SimpleNamespace(
            IsWindow=lambda hwnd: 1 if _hwnd_to_int(hwnd) in {100, 200} else 0,
            GetForegroundWindow=lambda: 200,
            SendInput=_send_input,
        )
        backend = Win32InputBackend(background_message=False)

        with mock.patch(
            "jizaihou.backends.win32_actuation._load_win32_user32_gdi32",
            return_value=(minimal_user32, None),
        ):
            with self.assertRaises(RuntimeError):
                backend.hotkey(100, "ctrl+s")
            self.assertEqual(calls["send"], 0)

            res = backend.hotkey(200, "ctrl+s")
            self.assertEqual(res["events_sent"], 4)
            self.assertEqual(calls["send"], 1)

    def test_background_message_mode_allows_non_foreground_valid_hwnd_and_rejects_invalid(self) -> None:
        fake_user32 = _FakeUser32(valid_hwnds={100, 200}, foreground_hwnd=200)
        backend = Win32InputBackend(background_message=True)

        with mock.patch(
            "jizaihou.backends.win32_actuation._load_win32_user32_gdi32",
            return_value=(fake_user32, None),
        ):
            self.assertEqual(backend.click(100, 10, 10)["mode"], "post_message")
            self.assertEqual(backend.hotkey(100, "ctrl+s")["mode"], "post_message")
            self.assertEqual(backend.type_text(100, "ab")["mode"], "post_message")
            self.assertEqual(backend.type_text(100, "")["events_sent"], 0)
            with self.assertRaises(ValueError):
                backend.type_text(999, "")
            with self.assertRaises(ValueError):
                backend.hotkey(999, "ctrl+s")

        self.assertEqual(fake_user32.send_input_calls, 0)
        self.assertGreater(fake_user32.post_message_calls, 0)

    def test_load_win32_binds_get_foreground_window_and_is_child(self) -> None:
        if sys.platform != "win32":
            self.skipTest("Windows-only WinDLL binding verification")
        user32, _ = _load_win32_user32_gdi32()
        self.assertEqual(list(user32.GetForegroundWindow.argtypes), [])
        self.assertIs(user32.GetForegroundWindow.restype, wintypes.HWND)
        self.assertEqual(list(user32.IsChild.argtypes), [wintypes.HWND, wintypes.HWND])
        self.assertIs(user32.IsChild.restype, wintypes.BOOL)


if __name__ == "__main__":
    unittest.main()
