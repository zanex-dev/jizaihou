"""Unit tests for pure-stdlib ctypes Win32NativeUiaBackend and Tier 2 delegation."""

from __future__ import annotations

import ctypes
import unittest
from typing import Any
from unittest import mock

from jizaihou.backends import Win32NativeUiaBackend, map_win32_class_to_role
from jizaihou.backends.win32_uia import (
    BM_CLICK,
    ERROR_TIMEOUT,
    ES_PASSWORD,
    ES_READONLY,
    SMTO_ABORTIFHUNG,
    WM_GETTEXT,
    WM_SETTEXT,
    WS_DISABLED,
    resolve_target_hwnd,
)
from jizaihou.channels.tier2_uia import (
    Tier2SemanticUiaDriver,
    UiaBackend,
    Win32MessageUiaBackend,
)
from jizaihou.channels.base import UnsupportedChannelError
from jizaihou.core.contracts import ActionIntent, SemanticNode


class _FakeUser32:
    """In-memory fake user32 library for zero-syscall Win32 UIA testing."""

    def __init__(
        self,
        *,
        rects: dict[int, tuple[int, int, int, int]] | None = None,
        children: dict[int, list[int]] | None = None,
        visible: dict[int, bool] | None = None,
        classes: dict[int, str] | None = None,
        texts: dict[int, str] | None = None,
        valid_windows: set[int] | None = None,
        enabled: dict[int, bool] | None = None,
        styles: dict[int, int] | None = None,
        timeout_hwnds: set[int] | None = None,
    ) -> None:
        self.rects = dict(rects or {})
        self.children = {k: list(v) for k, v in (children or {}).items()}
        self.visible = dict(visible or {})
        self.classes = dict(classes or {})
        self.texts = dict(texts or {})
        self.valid_windows = set(valid_windows) if valid_windows is not None else None
        self.enabled = dict(enabled or {})
        self.styles = dict(styles or {})
        self.timeout_hwnds = set(timeout_hwnds or ())
        self.sent_messages: list[tuple[int, int, int, Any]] = []
        self.timeout_calls: list[tuple[int, int, int, int]] = []
        self.blocking_send_calls: int = 0

    def IsWindow(self, hwnd: int) -> int:
        if self.valid_windows is None:
            return 1 if int(hwnd) > 0 else 0
        return 1 if int(hwnd) in self.valid_windows else 0

    def IsWindowEnabled(self, hwnd: int) -> int:
        if not self.enabled.get(int(hwnd), True):
            return 0
        if self.styles.get(int(hwnd), 0) & WS_DISABLED:
            return 0
        return 1

    def GetWindowLongW(self, hwnd: int, index: int) -> int:
        _ = index
        return int(self.styles.get(int(hwnd), 0))

    def GetWindowLongPtrW(self, hwnd: int, index: int) -> int:
        _ = index
        return int(self.styles.get(int(hwnd), 0))

    def GetWindowRect(self, hwnd: int, rect_ptr: Any) -> int:
        box = self.rects.get(int(hwnd))
        if box is None:
            return 0
        rect_obj = rect_ptr._obj
        rect_obj.left, rect_obj.top, rect_obj.right, rect_obj.bottom = box
        return 1

    def EnumChildWindows(self, hwnd: int, callback: Any, lparam: int) -> int:
        for child_hwnd in self.children.get(int(hwnd), []):
            keep_going = callback(child_hwnd, lparam)
            if not keep_going:
                break
        return 1

    def IsWindowVisible(self, hwnd: int) -> int:
        return 1 if self.visible.get(int(hwnd), False) else 0

    def GetClassNameW(self, hwnd: int, buf: Any, max_len: int) -> int:
        cls_name = self.classes.get(int(hwnd), "")[: max(0, max_len - 1)]
        buf.value = cls_name
        return len(cls_name)

    def SendMessageW(self, hwnd: int, msg: int, wparam: int, lparam: Any) -> int:
        self.blocking_send_calls += 1
        raise AssertionError("Win32NativeUiaBackend must use SendMessageTimeoutW instead of blocking SendMessageW")

    def SendMessageTimeoutW(
        self,
        hwnd: int,
        msg: int,
        wparam: int,
        lparam: Any,
        flags: int,
        timeout_ms: int,
        result_ptr: Any,
    ) -> int:
        ihwnd = int(hwnd)
        self.timeout_calls.append((ihwnd, int(msg), int(flags), int(timeout_ms)))
        if ihwnd in self.timeout_hwnds:
            if hasattr(ctypes, "set_last_error"):
                ctypes.set_last_error(ERROR_TIMEOUT)
            return 0
        if msg == WM_GETTEXT:
            text = self.texts.get(ihwnd, "")[: max(0, int(wparam) - 1)]
            lparam.value = text
            res = len(text)
        else:
            value = lparam.value if isinstance(lparam, ctypes.c_wchar_p) else lparam
            self.sent_messages.append((ihwnd, int(msg), int(wparam), value))
            if msg == WM_SETTEXT and isinstance(value, str):
                self.texts[ihwnd] = value
            res = 1
        if result_ptr is not None:
            if hasattr(result_ptr, "_obj"):
                result_ptr._obj.value = res
            else:
                result_ptr[0] = res
        return 1


class TestWin32UiaBackend(unittest.TestCase):
    def test_map_win32_class_to_role(self) -> None:
        self.assertEqual(map_win32_class_to_role("Button"), "button")
        self.assertEqual(map_win32_class_to_role("EDIT"), "edit")
        self.assertEqual(map_win32_class_to_role("RichEdit20W"), "edit")
        self.assertEqual(map_win32_class_to_role("Static"), "text")
        self.assertEqual(map_win32_class_to_role("ComboBox"), "combobox")
        self.assertEqual(map_win32_class_to_role("SysListView32"), "list")
        self.assertEqual(map_win32_class_to_role("SysTreeView32"), "tree")
        self.assertEqual(map_win32_class_to_role("UnknownCustomCtrl"), "control")
        self.assertEqual(map_win32_class_to_role(""), "control")

    def test_resolve_target_hwnd(self) -> None:
        self.assertEqual(resolve_target_hwnd(1000, "hwnd:2002"), 2002)
        self.assertEqual(resolve_target_hwnd(1000, "hwnd:0x10"), 16)
        self.assertEqual(resolve_target_hwnd(1000, "node-plain"), 1000)
        self.assertEqual(resolve_target_hwnd(1000, "hwnd:not_an_int"), 1000)

    def test_protocol_conformance_and_window_area(self) -> None:
        fake = _FakeUser32(rects={1000: (10, 20, 410, 220)})
        backend = Win32NativeUiaBackend(user32=fake)
        self.assertIsInstance(backend, UiaBackend)
        self.assertEqual(backend.get_window_area(1000), 400 * 200)
        self.assertEqual(backend.get_window_area(9999), 0)

    def test_collect_nodes_filters_invisible_and_respects_max_children(self) -> None:
        fake = _FakeUser32(
            rects={
                1000: (0, 0, 800, 600),
                2001: (10, 10, 110, 40),
                2002: (10, 50, 210, 80),
                2003: (10, 90, 210, 120),
                2004: (10, 130, 110, 160),
            },
            children={1000: [2001, 2002, 2003, 2004]},
            visible={2001: True, 2002: False, 2003: True, 2004: True},
            classes={2001: "Button", 2002: "Button", 2003: "Edit", 2004: "Static"},
            texts={2001: "Submit", 2002: "Hidden", 2003: "hello", 2004: "Status"},
        )
        backend = Win32NativeUiaBackend(user32=fake, max_children=3)
        nodes = backend.collect_nodes(1000)
        # max_children=3 stops enumeration after [2001, 2002, 2003]; 2002 is invisible
        self.assertEqual([n.node_id for n in nodes], ["hwnd:2001", "hwnd:2003"])

        btn, edt = nodes
        self.assertEqual(btn.role, "button")
        self.assertEqual(btn.name, "Submit")
        self.assertEqual(btn.value, "Submit")
        self.assertEqual(btn.rect, (10, 10, 100, 30))
        self.assertTrue(btn.actionable)
        self.assertIn("Invoke", btn.patterns)

        self.assertEqual(edt.role, "edit")
        self.assertEqual(edt.name, "hello")
        self.assertEqual(edt.value, "hello")
        self.assertEqual(edt.rect, (10, 90, 200, 30))
        self.assertTrue(edt.actionable)
        self.assertIn("Value", edt.patterns)

    def test_custom_collector_override(self) -> None:
        custom_node = SemanticNode(
            node_id="custom:1",
            role="button",
            name="Custom",
            rect=(0, 0, 50, 20),
            actionable=True,
            patterns=("Invoke",),
        )
        backend = Win32NativeUiaBackend(custom_collector=lambda _hwnd: [custom_node])
        self.assertEqual(backend.collect_nodes(1000), (custom_node,))

    def test_non_win32_without_injection_raises_unsupported(self) -> None:
        backend = Win32NativeUiaBackend()
        with mock.patch("jizaihou.backends.win32_uia.sys.platform", "linux"):
            with self.assertRaises(UnsupportedChannelError):
                backend.collect_nodes(1000)

    def test_invoke_and_set_value_dispatch_to_child_hwnd_or_fallback(self) -> None:
        fake = _FakeUser32()
        backend = Win32NativeUiaBackend(user32=fake)

        child_btn = SemanticNode(node_id="hwnd:2001", role="button", name="OK", actionable=True)
        res_invoke = backend.invoke_node(1000, child_btn)
        self.assertEqual(res_invoke["hwnd"], 2001)
        self.assertEqual(fake.sent_messages[-1], (2001, BM_CLICK, 0, 0))

        child_edit = SemanticNode(node_id="hwnd:2003", role="edit", name="Input", actionable=True)
        res_set = backend.set_node_value(1000, child_edit, "updated")
        self.assertEqual(res_set["hwnd"], 2003)
        self.assertEqual(res_set["value"], "updated")
        self.assertEqual(fake.sent_messages[-1], (2003, WM_SETTEXT, 0, "updated"))

        plain_node = SemanticNode(node_id="legacy-id", role="button", name="Fallback", actionable=True)
        res_fallback = backend.invoke_node(1000, plain_node)
        self.assertEqual(res_fallback["hwnd"], 1000)
        self.assertEqual(fake.sent_messages[-1], (1000, BM_CLICK, 0, 0))

    def test_tier2_driver_with_win32_message_backend_end_to_end(self) -> None:
        fake = _FakeUser32(
            rects={
                1000: (0, 0, 640, 480),
                3001: (20, 20, 140, 60),
                3002: (20, 80, 260, 110),
            },
            children={1000: [3001, 3002]},
            visible={3001: True, 3002: True},
            classes={3001: "Button", 3002: "Edit"},
            texts={3001: "Run", 3002: "initial"},
        )
        backend = Win32MessageUiaBackend(user32=fake)
        driver = Tier2SemanticUiaDriver(backend=backend)

        snap = driver.execute(
            ActionIntent(
                intent_id="t01-snap",
                domain="ui",
                operation="snapshot",
                target="",
                params={"hwnd": 1000},
            )
        )
        self.assertTrue(snap.ok)
        self.assertEqual(len(snap.output["nodes"]), 2)

        inv = driver.execute(
            ActionIntent(
                intent_id="t01-inv",
                domain="ui",
                operation="invoke",
                target="hwnd:3001",
                params={"hwnd": 1000, "node_id": "hwnd:3001"},
            )
        )
        self.assertTrue(inv.ok)
        self.assertEqual(fake.sent_messages[-1], (3001, BM_CLICK, 0, 0))

        sv = driver.execute(
            ActionIntent(
                intent_id="t01-set",
                domain="ui",
                operation="set_value",
                target="hwnd:3002",
                params={"hwnd": 1000, "node_id": "hwnd:3002", "value": "new_val"},
            )
        )
        self.assertTrue(sv.ok)
        self.assertEqual(fake.sent_messages[-1], (3002, WM_SETTEXT, 0, "new_val"))
        self.assertEqual(fake.blocking_send_calls, 0)
        self.assertTrue(all(flags & SMTO_ABORTIFHUNG for _, _, flags, _ in fake.timeout_calls))

    def test_native_blocks_password_readonly_disabled_and_marks_timeout_unknown(self) -> None:
        fake = _FakeUser32(
            rects={
                1000: (0, 0, 800, 600),
                4001: (10, 10, 210, 40),
                4002: (10, 50, 210, 80),
                4003: (10, 90, 210, 120),
                4004: (10, 130, 210, 160),
            },
            children={1000: [4001, 4002, 4003, 4004]},
            visible={4001: True, 4002: True, 4003: True, 4004: True},
            classes={4001: "Edit", 4002: "Edit", 4003: "Button", 4004: "Edit"},
            texts={4001: "top-secret-pw", 4002: "locked", 4003: "DisabledBtn", 4004: "hung"},
            enabled={4003: False},
            styles={4001: ES_PASSWORD, 4002: ES_READONLY, 4003: WS_DISABLED},
            timeout_hwnds={4004},
        )
        backend = Win32NativeUiaBackend(user32=fake)
        self.assertEqual(backend.get_window_rect(1000), (0, 0, 800, 600))
        status = backend.capability_status()
        self.assertTrue(status["available"])

        nodes = {n.node_id: n for n in backend.collect_nodes(1000)}
        pwd_node = nodes["hwnd:4001"]
        self.assertTrue(pwd_node.is_password)
        self.assertEqual(pwd_node.name, "")
        self.assertIsNone(pwd_node.value)

        res_pwd = backend.set_node_value(1000, pwd_node, "overwrite")
        self.assertFalse(res_pwd["ok"])
        self.assertEqual(res_pwd["reason_code"], "unsafe_password_control")
        self.assertFalse(res_pwd["fallback_allowed"])
        self.assertEqual(fake.texts[4001], "top-secret-pw")

        res_ro = backend.set_node_value(1000, nodes["hwnd:4002"], "overwrite")
        self.assertFalse(res_ro["ok"])
        self.assertEqual(res_ro["reason_code"], "readonly_control")
        self.assertFalse(res_ro["fallback_allowed"])

        res_dis = backend.invoke_node(1000, nodes["hwnd:4003"])
        self.assertFalse(res_dis["ok"])
        self.assertEqual(res_dis["reason_code"], "disabled_control")
        self.assertFalse(res_dis["fallback_allowed"])

        res_timeout = backend.set_node_value(1000, nodes["hwnd:4004"], "maybe")
        self.assertFalse(res_timeout["ok"])
        self.assertEqual(res_timeout["execution_state"], "outcome_unknown")
        self.assertFalse(res_timeout["retryable"])
        self.assertFalse(res_timeout["fallback_allowed"])


if __name__ == "__main__":
    unittest.main()
