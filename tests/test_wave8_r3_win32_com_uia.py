"""Black-box unit tests for Wave 8 R3: non-blocking Win32 UIA, pure ctypes COM UIA, hybrid backend & router safety."""

from __future__ import annotations

import ctypes
import tempfile
import threading
import unittest
from typing import Any
from unittest import mock

from jizaihou.backends import (
    Win32ComUiaBackend,
    Win32HybridUiaBackend,
    Win32NativeUiaBackend,
)
from jizaihou.backends.win32_uia import (
    CLSID_CUIAutomation,
    IID_IUIAutomation,
    IID_IUIAutomationInvokePattern,
    IID_IUIAutomationValuePattern,
    UIA_ButtonControlTypeId,
    UIA_EditControlTypeId,
    UIA_InvokePatternId,
    UIA_PaneControlTypeId,
    UIA_ValuePatternId,
    UIA_WindowControlTypeId,
)
from jizaihou.channels.base import UnsupportedChannelError
from jizaihou.channels.tier2_uia import Tier2SemanticUiaDriver
from jizaihou.channels.tier3_visual import RgbaFrame, Tier3VisualFallbackDriver
from jizaihou.core.contracts import ActionIntent, ActionReceipt, ChannelTier, SemanticNode
from jizaihou.engine import JizaiEngine
from jizaihou.router import ChannelWaterfallRouter

_S_OK = 0
_E_NOINTERFACE = -2147467262
_E_FAIL = -2147467259

_CB = getattr(ctypes, "WINFUNCTYPE", ctypes.CFUNCTYPE)


class _COM_RECT(ctypes.Structure):
    _fields_ = [
        ("left", ctypes.c_long),
        ("top", ctypes.c_long),
        ("right", ctypes.c_long),
        ("bottom", ctypes.c_long),
    ]


class _COM_OBJ(ctypes.Structure):
    _fields_ = [("lpVtbl", ctypes.POINTER(ctypes.c_void_p))]


def _set_out(arg: Any, value: Any) -> None:
    if hasattr(arg, "_obj"):
        arg._obj.value = value
    else:
        arg[0] = value


def _get_in(arg: Any) -> int:
    obj = arg._obj if hasattr(arg, "_obj") else arg
    if hasattr(obj, "value"):
        return int(obj.value)
    return int(obj[0])


def _guid_bytes(arg: Any) -> bytes:
    obj = arg._obj if hasattr(arg, "_obj") else arg
    if isinstance(obj, ctypes.Array) or isinstance(obj, ctypes.Structure):
        return ctypes.string_at(ctypes.addressof(obj), 16)
    return ctypes.string_at(int(obj), 16)


class _FakeOleAut32:
    """In-memory BSTR + SAFEARRAY tracker verifying zero allocations remain unfreed."""

    def __init__(self) -> None:
        self._bstrs: dict[int, tuple[Any, str]] = {}
        self._safearrays: dict[int, list[int]] = {}
        self._next_sa = 0x500000
        self.bstr_allocs = 0
        self.bstr_frees = 0
        self.sa_allocs = 0
        self.sa_frees = 0

    def SysAllocString(self, text: str | None) -> int:
        if text is None:
            return 0
        if isinstance(text, ctypes.c_wchar_p):
            text = text.value or ""
        buf = ctypes.create_unicode_buffer(str(text))
        addr = ctypes.addressof(buf)
        self._bstrs[addr] = (buf, str(text))
        self.bstr_allocs += 1
        return addr

    def SysStringLen(self, bstr_addr: Any) -> int:
        addr = bstr_addr.value if isinstance(bstr_addr, ctypes.c_void_p) else int(bstr_addr or 0)
        entry = self._bstrs.get(addr)
        return len(entry[1]) if entry is not None else 0

    def SysFreeString(self, bstr_addr: Any) -> None:
        addr = bstr_addr.value if isinstance(bstr_addr, ctypes.c_void_p) else int(bstr_addr or 0)
        if addr and addr in self._bstrs:
            del self._bstrs[addr]
            self.bstr_frees += 1

    def alloc_safearray(self, values: list[int]) -> int:
        self._next_sa += 16
        addr = self._next_sa
        self._safearrays[addr] = list(values)
        self.sa_allocs += 1
        return addr

    def SafeArrayGetLBound(self, sa: Any, dim: int, plbound: Any) -> int:
        _ = dim
        addr = sa.value if isinstance(sa, ctypes.c_void_p) else int(sa or 0)
        if addr not in self._safearrays:
            return _E_FAIL
        _set_out(plbound, 0)
        return _S_OK

    def SafeArrayGetUBound(self, sa: Any, dim: int, pubound: Any) -> int:
        _ = dim
        addr = sa.value if isinstance(sa, ctypes.c_void_p) else int(sa or 0)
        arr = self._safearrays.get(addr)
        if arr is None:
            return _E_FAIL
        _set_out(pubound, len(arr) - 1)
        return _S_OK

    def SafeArrayGetElement(self, sa: Any, pindex: Any, pval: Any) -> int:
        addr = sa.value if isinstance(sa, ctypes.c_void_p) else int(sa or 0)
        arr = self._safearrays.get(addr)
        if arr is None:
            return _E_FAIL
        idx = _get_in(pindex)
        _set_out(pval, int(arr[idx]))
        return _S_OK

    def SafeArrayDestroy(self, sa: Any) -> int:
        addr = sa.value if isinstance(sa, ctypes.c_void_p) else int(sa or 0)
        if addr and addr in self._safearrays:
            del self._safearrays[addr]
            self.sa_frees += 1
        return _S_OK

    @property
    def outstanding_bstrs(self) -> int:
        return len(self._bstrs)

    @property
    def outstanding_safearrays(self) -> int:
        return len(self._safearrays)


class _FakeComHarness:
    """Real ctypes vtable COM harness enforcing TypeLib slot layout, refcounts & STA affinity."""

    def __init__(self, tree_by_hwnd: dict[int, dict[str, Any]]) -> None:
        self.oleaut32 = _FakeOleAut32()
        self.tree_by_hwnd = tree_by_hwnd
        self.coinit_threads: list[tuple[int, int]] = []
        self.counit_threads: list[int] = []
        self.vtable_threads: set[int] = set()
        self.objects: dict[int, dict[str, Any]] = {}
        self._keepalive: list[Any] = []
        self.invoked_ids: list[tuple[int, ...]] = []
        self.values_written: list[tuple[tuple[int, ...], str]] = []
        self.password_value_reads = 0

    def _record_thread(self) -> None:
        self.vtable_threads.add(threading.get_ident())

    def _make_com_obj(self, kind: str, payload: dict[str, Any], num_slots: int, handlers: dict[int, tuple[Any, Any]]) -> int:
        vtbl = (ctypes.c_void_p * num_slots)()
        obj = _COM_OBJ()
        obj.lpVtbl = ctypes.cast(vtbl, ctypes.POINTER(ctypes.c_void_p))
        addr = ctypes.addressof(obj)
        meta = {"kind": kind, "refcount": 1, "obj": obj, "vtbl": vtbl, **payload}
        self.objects[addr] = meta

        def _qi(this: int, _riid: int, ppv: Any) -> int:
            self._record_thread()
            if this not in self.objects:
                return _E_NOINTERFACE
            self.objects[this]["refcount"] += 1
            ppv[0] = this
            return _S_OK

        def _addref(this: int) -> int:
            self._record_thread()
            self.objects[this]["refcount"] += 1
            return self.objects[this]["refcount"]

        def _release(this: int) -> int:
            self._record_thread()
            if this not in self.objects:
                return 0
            self.objects[this]["refcount"] -= 1
            return max(0, self.objects[this]["refcount"])

        qi_cb = _CB(ctypes.c_long, ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p))(_qi)
        add_cb = _CB(ctypes.c_ulong, ctypes.c_void_p)(_addref)
        rel_cb = _CB(ctypes.c_ulong, ctypes.c_void_p)(_release)
        self._keepalive.extend([qi_cb, add_cb, rel_cb])
        vtbl[0] = ctypes.cast(qi_cb, ctypes.c_void_p).value
        vtbl[1] = ctypes.cast(add_cb, ctypes.c_void_p).value
        vtbl[2] = ctypes.cast(rel_cb, ctypes.c_void_p).value

        for slot_idx, (cb_type, fn) in handlers.items():
            cb = cb_type(fn)
            self._keepalive.append(cb)
            vtbl[slot_idx] = ctypes.cast(cb, ctypes.c_void_p).value

        return addr

    def _spawn_element(self, spec: dict[str, Any]) -> int:
        def _get_runtime_id(this: int, ppsa: Any) -> int:
            self._record_thread()
            node_spec = self.objects[this]["spec"]
            ppsa[0] = self.oleaut32.alloc_safearray(list(node_spec["runtime_id"]))
            return _S_OK

        def _get_pattern_as(this: int, pattern_id: int, riid: int, ppv: Any) -> int:
            self._record_thread()
            node_spec = self.objects[this]["spec"]
            riid_raw = _guid_bytes(riid)
            if pattern_id == 10015 and riid_raw == bytes.fromhex("5880cf948d9bb94a8bfd4cd0a33c8c70"):
                if "toggle" in node_spec:
                    ppv[0] = self._spawn_toggle(node_spec)
                    return _S_OK
            if pattern_id == 10010 and riid_raw == bytes.fromhex("6aa6efa8da0f1a42919438021f3578ea"):
                if "selected" in node_spec:
                    ppv[0] = self._spawn_selection_item(node_spec)
                    return _S_OK
            if pattern_id == UIA_InvokePatternId and riid_raw == bytes(IID_IUIAutomationInvokePattern):
                if not node_spec.get("invoke", False):
                    ppv[0] = None
                    return _E_NOINTERFACE
                ppv[0] = self._spawn_invoke(node_spec)
                return _S_OK
            if pattern_id == UIA_ValuePatternId and riid_raw == bytes(IID_IUIAutomationValuePattern):
                if "value" not in node_spec and not node_spec.get("value_pattern", False):
                    ppv[0] = None
                    return _E_NOINTERFACE
                ppv[0] = self._spawn_value(node_spec)
                return _S_OK
            ppv[0] = None
            return _E_NOINTERFACE

        def _get_ctrl_type(this: int, p_int: Any) -> int:
            self._record_thread()
            p_int[0] = int(self.objects[this]["spec"].get("control_type", UIA_PaneControlTypeId))
            return _S_OK

        def _get_name(this: int, p_bstr: Any) -> int:
            self._record_thread()
            name = self.objects[this]["spec"].get("name", "")
            p_bstr[0] = self.oleaut32.SysAllocString(name)
            return _S_OK

        def _get_enabled(this: int, p_bool: Any) -> int:
            self._record_thread()
            p_bool[0] = 1 if self.objects[this]["spec"].get("enabled", True) else 0
            return _S_OK

        def _get_auto_id(this: int, p_bstr: Any) -> int:
            self._record_thread()
            aid = self.objects[this]["spec"].get("automation_id", "")
            p_bstr[0] = self.oleaut32.SysAllocString(aid)
            return _S_OK

        def _get_class(this: int, p_bstr: Any) -> int:
            self._record_thread()
            cls = self.objects[this]["spec"].get("class_name", "")
            p_bstr[0] = self.oleaut32.SysAllocString(cls)
            return _S_OK

        def _get_is_password(this: int, p_bool: Any) -> int:
            self._record_thread()
            p_bool[0] = 1 if self.objects[this]["spec"].get("is_password", False) else 0
            return _S_OK

        def _get_native_hwnd(this: int, p_hwnd: Any) -> int:
            self._record_thread()
            p_hwnd[0] = int(self.objects[this]["spec"].get("hwnd", 0))
            return _S_OK

        def _get_offscreen(this: int, p_bool: Any) -> int:
            self._record_thread()
            p_bool[0] = 1 if self.objects[this]["spec"].get("offscreen", False) else 0
            return _S_OK

        def _get_rect(this: int, p_rect: Any) -> int:
            self._record_thread()
            l, t, r, b = self.objects[this]["spec"].get("rect", (0, 0, 100, 40))
            p_rect[0].left = l
            p_rect[0].top = t
            p_rect[0].right = r
            p_rect[0].bottom = b
            return _S_OK

        return self._make_com_obj(
            "element",
            {"spec": spec},
            60,
            {
                4: (_CB(ctypes.c_long, ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)), _get_runtime_id),
                14: (_CB(ctypes.c_long, ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)), _get_pattern_as),
                21: (_CB(ctypes.c_long, ctypes.c_void_p, ctypes.POINTER(ctypes.c_int)), _get_ctrl_type),
                23: (_CB(ctypes.c_long, ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)), _get_name),
                28: (_CB(ctypes.c_long, ctypes.c_void_p, ctypes.POINTER(ctypes.c_int)), _get_enabled),
                29: (_CB(ctypes.c_long, ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)), _get_auto_id),
                30: (_CB(ctypes.c_long, ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)), _get_class),
                35: (_CB(ctypes.c_long, ctypes.c_void_p, ctypes.POINTER(ctypes.c_int)), _get_is_password),
                36: (_CB(ctypes.c_long, ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)), _get_native_hwnd),
                38: (_CB(ctypes.c_long, ctypes.c_void_p, ctypes.POINTER(ctypes.c_int)), _get_offscreen),
                43: (_CB(ctypes.c_long, ctypes.c_void_p, ctypes.POINTER(_COM_RECT)), _get_rect),
            },
        )

    def _spawn_toggle(self, spec):
        def toggle(this):
            self._record_thread()
            spec["calls"] = spec.get("calls", 0) + 1
            spec["toggle"] = spec.get("next_state", 1 - spec["toggle"])
            return spec.get("toggle_hr", _S_OK)

        def current(this, result):
            self._record_thread()
            if spec.get("calls") and spec.get("readback_error"):
                return _E_FAIL
            if spec.get("calls") and spec.pop("delay_readback", False):
                result[0] = 1 - spec["toggle"]
                return _S_OK
            result[0] = spec["toggle"]
            return _S_OK

        return self._make_com_obj("toggle", {"spec": spec}, 6, {
            3: (_CB(ctypes.c_long, ctypes.c_void_p), toggle),
            4: (_CB(ctypes.c_long, ctypes.c_void_p, ctypes.POINTER(ctypes.c_int)), current),
        })

    def _spawn_selection_item(self, spec):
        def select(this):
            spec["selected"] = True
            return _S_OK

        def selected(this, result):
            result[0] = int(spec["selected"])
            return _S_OK

        return self._make_com_obj("selection", {"spec": spec}, 8, {
            3: (_CB(ctypes.c_long, ctypes.c_void_p), select),
            6: (_CB(ctypes.c_long, ctypes.c_void_p, ctypes.POINTER(ctypes.c_int)), selected),
        })

    def _spawn_invoke(self, spec: dict[str, Any]) -> int:
        def _invoke(this: int) -> int:
            self._record_thread()
            node_spec = self.objects[this]["spec"]
            self.invoked_ids.append(tuple(node_spec["runtime_id"]))
            return _S_OK

        return self._make_com_obj("invoke", {"spec": spec}, 6, {3: (_CB(ctypes.c_long, ctypes.c_void_p), _invoke)})

    def _spawn_value(self, spec: dict[str, Any]) -> int:
        def _set_value(this: int, bstr_val: int) -> int:
            self._record_thread()
            node_spec = self.objects[this]["spec"]
            length = self.oleaut32.SysStringLen(bstr_val)
            text = ctypes.wstring_at(bstr_val, length) if bstr_val else ""
            node_spec["value"] = text
            self.values_written.append((tuple(node_spec["runtime_id"]), text))
            return _S_OK

        def _get_value(this: int, p_bstr: Any) -> int:
            self._record_thread()
            node_spec = self.objects[this]["spec"]
            if node_spec.get("is_password", False):
                self.password_value_reads += 1
            p_bstr[0] = self.oleaut32.SysAllocString(node_spec.get("value", ""))
            return _S_OK

        def _is_readonly(this: int, p_bool: Any) -> int:
            self._record_thread()
            p_bool[0] = 1 if self.objects[this]["spec"].get("readonly", False) else 0
            return _S_OK

        return self._make_com_obj(
            "value",
            {"spec": spec},
            8,
            {
                3: (_CB(ctypes.c_long, ctypes.c_void_p, ctypes.c_void_p), _set_value),
                4: (_CB(ctypes.c_long, ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)), _get_value),
                5: (_CB(ctypes.c_long, ctypes.c_void_p, ctypes.POINTER(ctypes.c_int)), _is_readonly),
            },
        )

    def _spawn_walker(self) -> int:
        def _first_child(this: int, elem_addr: int, ppv: Any) -> int:
            self._record_thread()
            _ = this
            spec = self.objects[elem_addr]["spec"]
            children = spec.get("children", [])
            if not children:
                ppv[0] = None
                return _S_OK
            ppv[0] = self._spawn_element(children[0])
            return _S_OK

        def _next_sibling(this: int, elem_addr: int, ppv: Any) -> int:
            self._record_thread()
            _ = this
            spec = self.objects[elem_addr]["spec"]
            nxt = spec.get("_next_sibling")
            if nxt is None:
                ppv[0] = None
                return _S_OK
            ppv[0] = self._spawn_element(nxt)
            return _S_OK

        return self._make_com_obj(
            "walker",
            {},
            12,
            {
                4: (_CB(ctypes.c_long, ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)), _first_child),
                6: (_CB(ctypes.c_long, ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)), _next_sibling),
            },
        )

    def _spawn_uia(self) -> int:
        def _auto_focus(this, enabled):
            self._record_thread()
            self.objects[this]["auto_focus"] = bool(enabled)
            return _S_OK

        def _from_hwnd(this: int, hwnd: int, ppv: Any) -> int:
            self._record_thread()
            _ = this
            spec = self.tree_by_hwnd.get(int(hwnd or 0))
            if spec is None:
                ppv[0] = None
                return _E_FAIL
            ppv[0] = self._spawn_element(spec)
            return _S_OK

        def _get_walker(this: int, ppv: Any) -> int:
            self._record_thread()
            _ = this
            ppv[0] = self._spawn_walker()
            return _S_OK

        return self._make_com_obj(
            "uia",
            {"auto_focus": True},
            60,
            {
                6: (_CB(ctypes.c_long, ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)), _from_hwnd),
                14: (_CB(ctypes.c_long, ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)), _get_walker),
                59: (_CB(ctypes.c_long, ctypes.c_void_p, ctypes.c_int), _auto_focus),
            },
        )

    def make_ole32(self) -> Any:
        harness = self

        class _FakeOle32:
            def CoInitializeEx(self, _reserved: Any, flags: int) -> int:
                harness.coinit_threads.append((threading.get_ident(), int(flags)))
                return _S_OK

            def CoUninitialize(self) -> None:
                harness.counit_threads.append(threading.get_ident())

            def CoCreateInstance(self, rclsid: Any, _outer: Any, _clsctx: int, riid: Any, ppv: Any) -> int:
                from uuid import UUID
                if (_guid_bytes(rclsid), _guid_bytes(riid)) not in (
                    (bytes(CLSID_CUIAutomation), bytes(IID_IUIAutomation)),
                    (UUID("e22ad333-b25f-460c-83d0-0581107395c9").bytes_le,
                     UUID("34723aff-0c9d-49d0-9896-7ab52df8cd8a").bytes_le),
                ):
                    return _E_NOINTERFACE
                addr = harness._spawn_uia()
                _set_out(ppv, addr)
                return _S_OK

        return _FakeOle32()


def _link_siblings(node: dict[str, Any]) -> dict[str, Any]:
    children = node.get("children", [])
    for idx, child in enumerate(children):
        child["_next_sibling"] = children[idx + 1] if idx + 1 < len(children) else None
        _link_siblings(child)
    return node


class _FakeMinimalUser32:
    def __init__(self, rects: dict[int, tuple[int, int, int, int]]) -> None:
        self.rects = rects

    def IsWindow(self, hwnd: int) -> int:
        return 1 if int(hwnd) in self.rects else 0

    def IsWindowEnabled(self, hwnd: int) -> int:
        _ = hwnd
        return 1

    def GetWindowRect(self, hwnd: int, rect_ptr: Any) -> int:
        box = self.rects.get(int(hwnd))
        if box is None:
            return 0
        rect_ptr._obj.left, rect_ptr._obj.top, rect_ptr._obj.right, rect_ptr._obj.bottom = box
        return 1


class TestWave8R3Win32ComUia(unittest.TestCase):
    def test_default_engine_and_standalone_driver_read_com_before_visual_fallback(self) -> None:
        button = SemanticNode(node_id="uia:1:7", role="button", name="Seven",
                              rect=(0, 0, 40, 20), actionable=True)
        shell = SemanticNode(node_id="hwnd:1", role="window", rect=(0, 0, 100, 80))
        intent = ActionIntent(intent_id="calc", domain="desktop", operation="snapshot",
                              target="100", params={"hwnd": 100})
        capture = mock.Mock()
        capture.capture_window.return_value = RgbaFrame(width=1, height=1, rgba_bytes=bytes(4))
        with (
            mock.patch.object(Win32NativeUiaBackend, "is_window_minimized", return_value=False),
            mock.patch.object(Win32NativeUiaBackend, "get_window_area", return_value=8000),
            mock.patch.object(Win32NativeUiaBackend, "collect_nodes", return_value=(shell,)) as native,
            mock.patch.object(Win32ComUiaBackend, "collect_nodes", return_value=(button,)),
            tempfile.TemporaryDirectory() as home,
            JizaiEngine(home=home, load_plugins=False, capture_backend=capture,
                        input_backend=mock.Mock()) as engine,
        ):
            driver = Tier2SemanticUiaDriver()
            self.addCleanup(driver.close)
            for entry in (engine, driver):
                with self.subTest(entry=type(entry).__name__):
                    result = entry.execute(intent)
                    self.assertEqual(result.channel_used, ChannelTier.TIER_2_SEMANTIC_AX)
                    self.assertEqual(result.output["nodes"][0]["name"], "Seven")
            native.assert_not_called()
            capture.capture_window.assert_not_called()

    def test_hybrid_respects_com_no_fallback(self) -> None:
        com, native = mock.Mock(), mock.Mock()
        backend = Win32HybridUiaBackend(com_backend=com, native_backend=native)
        self.addCleanup(backend.close)
        for error in (UnsupportedChannelError("blocked", fallback_allowed=False),
                      UnsupportedChannelError("timeout", execution_state="outcome_unknown")):
            with self.subTest(error=str(error)):
                com.collect_nodes.side_effect = error
                with self.assertRaises(UnsupportedChannelError):
                    backend.collect_nodes(100)
        native.collect_nodes.assert_not_called()

    def toggle_fixture(self, **fields):
        spec = dict(runtime_id=[42, 9], name="Alerts", control_type=UIA_ButtonControlTypeId,
                    rect=(2, 2, 100, 34), **fields)
        harness = _FakeComHarness({1000: _link_siblings(spec)})
        backend = Win32ComUiaBackend(ole32=harness.make_ole32(), oleaut32=harness.oleaut32,
                                     user32=_FakeMinimalUser32({1000: (0, 0, 800, 600)}))

        def close_and_check_refs():
            backend.close()
            self.assertFalse(any(obj["refcount"] for obj in harness.objects.values()))

        self.addCleanup(close_and_check_refs)
        return spec, harness, backend

    def test_toggle_snapshot_reports_all_states_without_overwriting_value(self):
        spec, _, backend = self.toggle_fixture(toggle=1, value="", readonly=True)
        for state, label in enumerate(("off", "on", "indeterminate")):
            spec["toggle"] = state
            node, = backend.collect_nodes(1000)
            self.assertEqual(node.patterns, ("Value", "Toggle"))
            self.assertEqual(node.value, "")
            self.assertEqual(node.to_dict()["toggle_state"], label)
            self.assertEqual(SemanticNode.from_dict(node.to_dict()), node)
        del spec["toggle"]
        plain, = backend.collect_nodes(1000)
        self.assertNotIn("toggle_state", plain.to_dict())
        with self.assertRaises(ValueError):
            SemanticNode.from_dict(plain.to_dict() | {"toggle_state": "bogus"})
        self.assertNotIn("calls", spec)

    def test_toggle_set_value_uses_live_state_and_skips_repeated_writes(self):
        spec, harness, backend = self.toggle_fixture(toggle=1, value="", readonly=True)
        node, = backend.collect_nodes(1000)
        spec["toggle"] = 0  # The user changed it after the snapshot.
        same = backend.set_node_value(1000, node, False)
        self.assertTrue(same["ok"], same)
        self.assertFalse(same["changed"])
        self.assertNotIn("calls", spec)
        changed = backend.set_node_value(1000, node, True)
        self.assertTrue(changed["changed"])
        self.assertEqual((changed["before"], changed["after"]), ("off", "on"))
        self.assertTrue(any(obj["kind"] == "uia" and not obj["auto_focus"]
                            for obj in harness.objects.values()))
        self.assertFalse(backend.set_node_value(1000, node, True)["changed"])
        self.assertEqual(spec["calls"], 1)
        self.assertFalse(harness.invoked_ids or harness.values_written)

    def test_toggle_rejects_ambiguous_state_and_non_toggle_boolean(self):
        spec, harness, backend = self.toggle_fixture(toggle=2, value="original")
        driver = Tier2SemanticUiaDriver(backend)

        def set_value(value):
            return driver.execute(ActionIntent("test", "desktop", "set_value", "Alerts",
                                               {"hwnd": 1000, "value": value}))

        self.assertEqual(set_value(True).error, "toggle_state_ambiguous")
        self.assertFalse(set_value(1).ok)
        del spec["toggle"]
        self.assertEqual(set_value(False).error, "pattern_unavailable")
        self.assertNotIn("calls", spec)
        self.assertFalse(harness.values_written)
        self.assertTrue(set_value("false").ok)
        self.assertEqual(spec["value"], "false")

    def test_native_boolean_does_not_send_window_messages(self):
        user32 = mock.Mock()
        backend = Win32NativeUiaBackend(user32=user32)
        self.addCleanup(backend.close)
        result = backend.set_node_value(1000, SemanticNode("hwnd:1001", "button"), False)
        self.assertEqual(result["reason_code"], "pattern_unavailable")
        self.assertFalse(result["fallback_allowed"])
        user32.SendMessageTimeoutW.assert_not_called()

    def test_toggle_guards_and_missing_pattern_do_not_invoke_or_write_text(self):
        spec, harness, backend = self.toggle_fixture(toggle=1, value="keep", invoke=True)
        node, = backend.collect_nodes(1000)
        for field, reason in (("enabled", "disabled_control"), ("offscreen", "offscreen_control"),
                              ("is_password", "unsafe_password_control")):
            spec[field] = field != "enabled"
            self.assertEqual(backend.set_node_value(1000, node, False)["reason_code"], reason)
            del spec[field]
        del spec["toggle"]
        missing = backend.set_node_value(1000, node, False)
        self.assertEqual(missing["reason_code"], "pattern_unavailable")
        self.assertFalse(missing["fallback_allowed"])
        self.assertNotIn("calls", spec)
        self.assertFalse(harness.invoked_ids or harness.values_written)

    def test_toggle_unverified_dispatch_never_retries_or_falls_back(self):
        for fault in (dict(toggle_hr=_E_FAIL), dict(readback_error=True), dict(next_state=1), dict(next_state=2)):
            with self.subTest(fault=fault):
                spec, _, backend = self.toggle_fixture(toggle=1, **fault)
                driver = Tier2SemanticUiaDriver(backend)
                action = ActionIntent("toggle", "desktop", "set_value", "Alerts",
                                      {"hwnd": 1000, "value": False})
                receipt = driver.execute(action)
                self.assertFalse(receipt.ok)
                self.assertEqual(receipt.post_diff["execution_state"], "outcome_unknown")
                self.assertFalse(receipt.post_diff["fallback_allowed"] or receipt.post_diff["retryable"])
                self.assertEqual(spec["calls"], 1)

    def test_toggle_delayed_update_retries_the_read_only(self):
        spec, _, backend = self.toggle_fixture(toggle=0, delay_readback=True)
        node, = backend.collect_nodes(1000)
        result = backend.set_node_value(1000, node, True)
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["after"], "on")
        self.assertEqual(spec["calls"], 1)

    def test_desktop_mcp_observe_then_set_toggle(self):
        from jizaihou.bridges.mcp_stdio import build_jizai_tool_specs

        spec, harness, backend = self.toggle_fixture(toggle=1, value="", readonly=True)
        native = mock.Mock()
        native.is_window_minimized.return_value = False
        native.get_window_area.return_value = 800 * 600
        hybrid = Win32HybridUiaBackend(com_backend=backend, native_backend=native)
        with tempfile.TemporaryDirectory() as home, JizaiEngine(
            home=home, load_plugins=False, uia_backend=hybrid, input_backend=mock.Mock(),
        ) as engine:
            tools = {t.name: t.handler for t in build_jizai_tool_specs(engine, desktop_only=True)}
            node, = tools["jizai_observe"]({"hwnd": 1000})["output"]["nodes"]
            self.assertEqual(node["toggle_state"], "on")
            request = dict(domain="desktop", operation="set_value", target="1000",
                           params=dict(hwnd=1000, node_id=node["node_id"], value=False))
            receipt = tools["jizai_act"](request)
            self.assertTrue(receipt["ok"], receipt)
            self.assertEqual(receipt["channel_used"], "tier2")
            self.assertEqual(receipt["post_diff"]["before"], "on")
            self.assertEqual(receipt["post_diff"]["after"], "off")
            self.assertFalse(tools["jizai_act"](request)["output"]["backend_result"]["changed"])
            self.assertEqual(spec["calls"], 1)
            self.assertFalse(harness.invoked_ids or harness.values_written)
            native.set_node_value.assert_not_called()

    def test_tab_invoke_selects_and_reports_current_selection(self):
        tab = dict(runtime_id=[42, 7], name="second", control_type=50019,
                   rect=(1, 1, 101, 35), selected=False)
        harness = _FakeComHarness({1000: _link_siblings(tab)})
        backend = Win32ComUiaBackend(ole32=harness.make_ole32(), oleaut32=harness.oleaut32,
                                     user32=_FakeMinimalUser32({1000: (0, 0, 800, 600)}))
        self.addCleanup(backend.close)
        node, = backend.collect_nodes(1000)
        self.assertIn("SelectionItem", node.patterns)
        self.assertFalse(node.to_dict()["is_selected"])
        self.assertTrue(node.actionable)
        tab["enabled"] = False
        self.assertEqual(backend.invoke_node(1000, node)["reason_code"], "disabled_control")
        tab["enabled"] = True
        self.assertEqual(backend.invoke_node(1000, node)["method"], "UIAutomation.Select")
        current, = backend.collect_nodes(1000)
        self.assertTrue(SemanticNode.from_dict(current.to_dict()).is_selected)
        self.assertFalse(harness.invoked_ids)

    def test_com_uia_vtable_sta_affinity_memory_release_and_guards(self) -> None:
        caller_tid = threading.get_ident()
        tree = _link_siblings(
            {
                "runtime_id": [42, 1],
                "control_type": UIA_WindowControlTypeId,
                "name": "Main",
                "rect": (0, 0, 800, 600),
                "children": [
                    {
                        "runtime_id": [42, 2],
                        "control_type": UIA_ButtonControlTypeId,
                        "name": "Save",
                        "rect": (10, 10, 110, 40),
                        "invoke": True,
                        "enabled": True,
                    },
                    {
                        "runtime_id": [42, 3],
                        "control_type": UIA_EditControlTypeId,
                        "name": "Title",
                        "value": "old-title",
                        "rect": (10, 50, 210, 80),
                        "value_pattern": True,
                        "readonly": False,
                    },
                    {
                        "runtime_id": [42, 4],
                        "control_type": UIA_EditControlTypeId,
                        "name": "Secret",
                        "value": "super-secret",
                        "rect": (10, 90, 210, 120),
                        "value_pattern": True,
                        "is_password": True,
                    },
                    {
                        "runtime_id": [42, 5],
                        "control_type": UIA_EditControlTypeId,
                        "name": "ReadOnlyBox",
                        "value": "fixed",
                        "rect": (10, 130, 210, 160),
                        "value_pattern": True,
                        "readonly": True,
                    },
                    {
                        "runtime_id": [42, 6],
                        "control_type": UIA_ButtonControlTypeId,
                        "name": "DisabledBtn",
                        "rect": (10, 170, 110, 200),
                        "invoke": True,
                        "enabled": False,
                    },
                    {
                        "runtime_id": [42, 7],
                        "control_type": UIA_ButtonControlTypeId,
                        "name": "HiddenOffscreen",
                        "rect": (10, 210, 110, 240),
                        "offscreen": True,
                    },
                ],
            }
        )
        harness = _FakeComHarness({1000: tree})
        user32 = _FakeMinimalUser32({1000: (0, 0, 800, 600)})

        backend = Win32ComUiaBackend(ole32=harness.make_ole32(), oleaut32=harness.oleaut32, user32=user32)
        try:
            self.assertEqual(backend.get_window_rect(1000), (0, 0, 800, 600))
            status = backend.capability_status()
            self.assertTrue(status["available"])

            nodes = backend.collect_nodes(1000)
            by_name = {n.name: n for n in nodes}
            self.assertNotIn("HiddenOffscreen", by_name)
            self.assertTrue(by_name["Save"].node_id.startswith("uia:"))
            self.assertTrue(by_name["Secret"].is_password)
            self.assertIsNone(by_name["Secret"].value)
            self.assertEqual(harness.password_value_reads, 0)

            inv_ok = backend.invoke_node(1000, by_name["Save"])
            self.assertTrue(inv_ok["ok"])
            self.assertIn((42, 2), harness.invoked_ids)

            set_ok = backend.set_node_value(1000, by_name["Title"], "new-title")
            self.assertTrue(set_ok["ok"])
            self.assertIn(((42, 3), "new-title"), harness.values_written)

            pw_block = backend.set_node_value(1000, by_name["Secret"], "hacked")
            self.assertFalse(pw_block["ok"])
            self.assertEqual(pw_block["reason_code"], "unsafe_password_control")
            self.assertFalse(pw_block["fallback_allowed"])

            ro_block = backend.set_node_value(1000, by_name["ReadOnlyBox"], "hacked")
            self.assertFalse(ro_block["ok"])
            self.assertEqual(ro_block["reason_code"], "readonly_control")
            self.assertFalse(ro_block["fallback_allowed"])

            dis_block = backend.invoke_node(1000, by_name["DisabledBtn"])
            self.assertFalse(dis_block["ok"])
            self.assertEqual(dis_block["reason_code"], "disabled_control")
            self.assertFalse(dis_block["fallback_allowed"])
        finally:
            backend.close()
            backend.close()  # idempotent close

        self.assertEqual(len(harness.coinit_threads), 1)
        sta_tid, coinit_flag = harness.coinit_threads[0]
        self.assertNotEqual(sta_tid, caller_tid)
        self.assertEqual(coinit_flag, 2)  # COINIT_APARTMENTTHREADED
        self.assertEqual(harness.counit_threads, [sta_tid])
        self.assertEqual(harness.vtable_threads, {sta_tid})
        self.assertEqual(harness.oleaut32.outstanding_bstrs, 0)
        self.assertEqual(harness.oleaut32.outstanding_safearrays, 0)
        leaked_refs = {k: v["refcount"] for k, v in harness.objects.items() if v["refcount"] != 0}
        self.assertEqual(leaked_refs, {})

    def test_com_non_win32_controlled_fallback_and_hybrid_routing(self) -> None:
        backend = Win32ComUiaBackend()
        with mock.patch("jizaihou.backends.win32_uia.sys.platform", "linux"):
            status = backend.capability_status()
            self.assertFalse(status["available"])
            with self.assertRaises(UnsupportedChannelError):
                backend.collect_nodes(1000)
        backend.close()

        class _StubCom:
            def get_window_area(self, hwnd: int) -> int:
                return 8000

            def get_window_rect(self, hwnd: int) -> tuple[int, int, int, int]:
                return (0, 0, 100, 80)

            def collect_nodes(self, hwnd: int) -> tuple[SemanticNode, ...]:
                if hwnd == 1:
                    raise UnsupportedChannelError("com unavailable", tier=ChannelTier.TIER_2_SEMANTIC_AX, operation="snapshot")
                return (SemanticNode(node_id="uia:1:9", role="button", name="ComBtn", rect=(0, 0, 40, 20), actionable=True),)

            def invoke_node(self, hwnd: int, node: SemanticNode) -> dict[str, Any]:
                return {"ok": True, "via": "com", "node_id": node.node_id}

            def set_node_value(self, hwnd: int, node: SemanticNode, value: str) -> dict[str, Any]:
                return {"ok": False, "error": "blocked", "execution_state": "not_started", "retryable": False, "fallback_allowed": False, "reason_code": "readonly_control"}

            def capability_status(self) -> dict[str, Any]:
                return {"available": True}

            def close(self) -> None:
                pass

        class _StubNative:
            def get_window_area(self, hwnd: int) -> int:
                return 8000

            def get_window_rect(self, hwnd: int) -> tuple[int, int, int, int]:
                return (0, 0, 100, 80)

            def collect_nodes(self, hwnd: int) -> tuple[SemanticNode, ...]:
                return (SemanticNode(node_id="hwnd:2001", role="button", name="NativeBtn", rect=(0, 0, 40, 20), actionable=True),)

            def invoke_node(self, hwnd: int, node: SemanticNode) -> dict[str, Any]:
                return {"ok": True, "via": "native", "node_id": node.node_id}

            def set_node_value(self, hwnd: int, node: SemanticNode, value: str) -> dict[str, Any]:
                return {"ok": True, "via": "native", "value": value}

            def capability_status(self) -> dict[str, Any]:
                return {"available": True}

            def close(self) -> None:
                pass

        hybrid = Win32HybridUiaBackend(com_backend=_StubCom(), native_backend=_StubNative())
        self.assertEqual(hybrid.collect_nodes(1)[0].node_id, "hwnd:2001")
        self.assertEqual(hybrid.collect_nodes(2)[0].node_id, "uia:1:9")
        self.assertEqual(hybrid.invoke_node(2, SemanticNode(node_id="uia:1:9", role="button"))["via"], "com")
        self.assertEqual(hybrid.invoke_node(1, SemanticNode(node_id="hwnd:2001", role="button"))["via"], "native")
        blocked = hybrid.set_node_value(2, SemanticNode(node_id="uia:1:9", role="edit"), "x")
        self.assertFalse(blocked["ok"])
        self.assertEqual(blocked["reason_code"], "readonly_control")
        hybrid.close()

    def test_router_tier2_to_tier3_whitelist_and_no_set_value_downgrade(self) -> None:
        hollow = (SemanticNode(node_id="root", role="window", name="Canvas", rect=(0, 0, 800, 600), actionable=False),)

        class _HollowBackend:
            def get_window_area(self, hwnd: int) -> int:
                return 800 * 600

            def collect_nodes(self, hwnd: int) -> tuple[SemanticNode, ...]:
                return hollow

            def invoke_node(self, hwnd: int, node: SemanticNode) -> dict[str, Any]:
                return {"ok": True}

            def set_node_value(self, hwnd: int, node: SemanticNode, value: str) -> dict[str, Any]:
                return {"ok": True}

        class _Cap:
            def capture_window(self, hwnd: int) -> RgbaFrame:
                return RgbaFrame(width=10, height=10, rgba_bytes=b"\x01\x02\x03\xff" * 100)

        class _Inp:
            def __init__(self) -> None:
                self.calls: list[tuple[str, Any]] = []

            def click(self, hwnd: int, x: int, y: int, button: str = "left") -> dict[str, Any]:
                self.calls.append(("click", (hwnd, x, y)))
                return {"clicked": [x, y]}

            def type_text(self, hwnd: int, text: str) -> dict[str, Any]:
                self.calls.append(("type_text", (hwnd, text)))
                return {"typed": text}

            def key_press(self, hwnd: int, key: str) -> dict[str, Any]:
                return {}

        inp = _Inp()
        t2 = Tier2SemanticUiaDriver(backend=_HollowBackend())
        t3 = Tier3VisualFallbackDriver(capture_backend=_Cap(), input_backend=inp)
        router = ChannelWaterfallRouter((t2, t3))

        snap_res = router.route(ActionIntent(intent_id="s1", domain="ui", operation="snapshot", target="100", params={"hwnd": 100}))
        self.assertTrue(snap_res.ok)
        self.assertEqual(snap_res.channel_used, ChannelTier.TIER_3_VISUAL_GUI)

        inv_res = router.route(ActionIntent(intent_id="i1", domain="ui", operation="invoke", target="100", params={"hwnd": 100, "x": 15, "y": 25}))
        self.assertTrue(inv_res.ok)
        self.assertEqual(inv_res.channel_used, ChannelTier.TIER_3_VISUAL_GUI)
        self.assertEqual(inp.calls, [("click", (100, 15, 25))])

        sv_res = router.route(
            ActionIntent(
                intent_id="sv1",
                domain="ui",
                operation="set_value",
                target="100",
                params={"hwnd": 100, "value": "secret", "text": "secret", "expect": {"kind": "output_equals", "value": {}, "retries": 2, "fallback_on_fail": True}},
            )
        )
        self.assertFalse(sv_res.ok)
        self.assertNotIn(("type_text", (100, "secret")), inp.calls)

        # Password / outcome_unknown must never retry or fall back
        class _SafetyOutcomeBackend:
            def __init__(self) -> None:
                self.set_calls = 0

            def get_window_area(self, hwnd: int) -> int:
                return 800 * 600

            def collect_nodes(self, hwnd: int) -> tuple[SemanticNode, ...]:
                return (
                    SemanticNode(node_id="pw", role="edit", name="Pin", rect=(10, 10, 100, 30), actionable=True, is_password=True),
                    SemanticNode(node_id="hung", role="edit", name="Slow", rect=(10, 50, 100, 30), actionable=True),
                )

            def invoke_node(self, hwnd: int, node: SemanticNode) -> dict[str, Any]:
                return {"ok": True}

            def set_node_value(self, hwnd: int, node: SemanticNode, value: str) -> dict[str, Any]:
                self.set_calls += 1
                return {
                    "ok": False,
                    "error": "SendMessageTimeoutW timed out",
                    "execution_state": "outcome_unknown",
                    "retryable": False,
                    "fallback_allowed": False,
                    "reason_code": "dispatch_timeout_unknown",
                }

        sb = _SafetyOutcomeBackend()
        router2 = ChannelWaterfallRouter((Tier2SemanticUiaDriver(backend=sb), t3))
        pw_res = router2.route(
            ActionIntent(
                intent_id="pw1",
                domain="ui",
                operation="set_value",
                target="pw",
                params={"hwnd": 100, "node_id": "pw", "value": "1234", "text": "1234", "expect": {"kind": "output_equals", "value": {}, "retries": 3, "fallback_on_fail": True}},
            )
        )
        self.assertFalse(pw_res.ok)
        self.assertEqual(sb.set_calls, 0)
        self.assertEqual(pw_res.post_diff.get("reason_code"), "unsafe_password_control")

        hung_res = router2.route(
            ActionIntent(
                intent_id="h1",
                domain="ui",
                operation="set_value",
                target="hung",
                params={"hwnd": 100, "node_id": "hung", "value": "abc", "text": "abc", "expect": {"kind": "output_equals", "value": {}, "retries": 3, "fallback_on_fail": True}},
            )
        )
        self.assertFalse(hung_res.ok)
        self.assertEqual(sb.set_calls, 1)
        self.assertEqual(hung_res.post_diff.get("execution_state"), "outcome_unknown")
        self.assertEqual(inp.calls, [("click", (100, 15, 25))])  # no type_text fallback


if __name__ == "__main__":
    unittest.main()
