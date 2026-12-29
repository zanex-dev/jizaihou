"""Stdlib-only ctypes Win32 native child-window/UIA backend for focus-free Tier 2 control."""

from __future__ import annotations

import ctypes
import sys
from collections.abc import Callable, Mapping, Sequence
from contextlib import contextmanager
from typing import Any

from jizaihou.channels.base import UnsupportedChannelError
from jizaihou.core.contracts import ChannelTier, SemanticNode, execution_outcome_meta

WM_SETTEXT: int = 0x000C
WM_GETTEXT: int = 0x000D
WM_GETTEXTLENGTH: int = 0x000E
BM_CLICK: int = 0x00F5
SMTO_ABORTIFHUNG = 0x0002
GWL_STYLE = -16
WS_DISABLED = 0x08000000
ES_PASSWORD = 0x0020
ES_READONLY = 0x0800
ERROR_TIMEOUT = 1460
COINIT_APARTMENTTHREADED = 2


class GUID(ctypes.Structure):
    _fields_ = [("Data1", ctypes.c_uint32), ("Data2", ctypes.c_uint16),
                ("Data3", ctypes.c_uint16), ("Data4", ctypes.c_ubyte * 8)]

    def __init__(self, value: str) -> None:
        from uuid import UUID
        super().__init__()
        ctypes.memmove(ctypes.byref(self), UUID(value).bytes_le, 16)


CLSID_CUIAutomation = GUID("FF48DBA4-60EF-4201-AA87-54103EEF594E")
CLSID_CUIAutomation8 = GUID("E22AD333-B25F-460C-83D0-0581107395C9")
IID_IUIAutomation = GUID("30CBE57D-D9D0-452A-AB13-7AC5AC4825EE")
IID_IUIAutomation2 = GUID("34723AFF-0C9D-49D0-9896-7AB52DF8CD8A")
IID_IUIAutomationElement = GUID("D22108AA-8AC5-49A5-837B-37BBB3D7591E")
IID_IUIAutomationTreeWalker = GUID("4042C624-389C-4AFC-A630-9DF854A541FC")
IID_IUIAutomationInvokePattern = GUID("FB377FBE-8EA6-46D5-9C73-6499642D3059")
IID_IUIAutomationValuePattern = GUID("A94CD8B1-0844-4CD6-9D2D-640537AB39E9")
IID_IUIAutomationSelectionItemPattern = GUID("A8EFA66A-0FDA-421A-9194-38021F3578EA")
IID_IUIAutomationTogglePattern = GUID("94CF8058-9B8D-4AB9-8BFD-4CD0A33C8C70")
UIA_TogglePatternId = 10015
_TOGGLE_STATES = {0: "off", 1: "on", 2: "indeterminate"}
UIA_SelectionItemPatternId = 10010
UIA_InvokePatternId = 10000
UIA_ValuePatternId = 10002
UIA_ButtonControlTypeId = 50000
UIA_EditControlTypeId = 50004
UIA_WindowControlTypeId = 50032
UIA_PaneControlTypeId = 50033
_CONTROL_ROLES = dict(enumerate((
    "button", "calendar", "checkbox", "combobox", "edit", "link", "image",
    "listitem", "list", "menu", "menubar", "menuitem", "progressbar",
    "radiobutton", "scrollbar", "slider", "spinner", "statusbar", "tab",
    "tabitem", "text", "toolbar", "tooltip", "tree", "treeitem", "custom",
    "group", "thumb", "datagrid", "dataitem", "document", "splitbutton",
    "window", "pane", "header", "headeritem", "table", "titlebar", "separator",
), 50000))


def _blocked(reason: str, state: str = "not_started") -> dict[str, Any]:
    return {"ok": False, "error": reason, **execution_outcome_meta(
        state, retryable=False, fallback_allowed=False, reason_code=reason)}

_DEFAULT_CLASS_BUFFER_LEN = 256
_DEFAULT_TEXT_BUFFER_LEN = 512

_WIN32_CLASS_ROLE_MAP: dict[str, str] = {
    "button": "button",
    "edit": "edit",
    "static": "text",
    "combobox": "combobox",
    "comboboxex32": "combobox",
    "listbox": "list",
    "syslistview32": "list",
    "systreeview32": "tree",
    "systabcontrol32": "tab",
    "msctls_trackbar32": "slider",
    "msctls_progress32": "progressbar",
    "scrollbar": "scrollbar",
    "toolbarwindow32": "toolbar",
    "msctls_statusbar32": "statusbar",
    "syslink": "link",
    "mdiclient": "pane",
    "#32770": "pane",
}

_ROLE_ACTION_SPEC: dict[str, tuple[bool, tuple[str, ...]]] = {
    "button": (True, ("Invoke",)),
    "link": (True, ("Invoke",)),
    "toolbar": (True, ("Invoke",)),
    "edit": (True, ("Value", "Invoke")),
    "combobox": (True, ("Value", "ExpandCollapse", "Selection")),
    "list": (True, ("Selection",)),
    "tree": (True, ("Selection",)),
    "tab": (True, ("Selection",)),
    "slider": (True, ("RangeValue",)),
    "scrollbar": (True, ("RangeValue",)),
}


class _RECT(ctypes.Structure):
    _fields_ = [
        ("left", ctypes.c_long),
        ("top", ctypes.c_long),
        ("right", ctypes.c_long),
        ("bottom", ctypes.c_long),
    ]


_ENUM_WINDOWS_PROC = getattr(ctypes, "WINFUNCTYPE", ctypes.CFUNCTYPE)(
    ctypes.c_int,
    ctypes.c_void_p,
    ctypes.c_void_p,
)


def map_win32_class_to_role(class_name: str) -> str:
    """Map a Win32 window class name to a normalized semantic UI role."""
    normalized = (class_name or "").strip().lower()
    if not normalized:
        return "control"
    if normalized in _WIN32_CLASS_ROLE_MAP:
        return _WIN32_CLASS_ROLE_MAP[normalized]
    if normalized.startswith("richedit"):
        return "edit"
    if "button" in normalized:
        return "button"
    if "edit" in normalized:
        return "edit"
    return "control"


def resolve_target_hwnd(root_hwnd: int, node_id: str) -> int:
    """Extract child HWND from 'hwnd:<id>' node_id, falling back to root_hwnd."""
    raw = (node_id or "").strip()
    if raw.lower().startswith("hwnd:"):
        suffix = raw[5:].strip()
        try:
            parsed = int(suffix, 0)
            if parsed > 0:
                return parsed
        except ValueError:
            pass
    return root_hwnd


def _load_win32_user32() -> Any:
    if sys.platform != "win32":
        raise UnsupportedChannelError(
            "Win32NativeUiaBackend requires Windows (sys.platform == 'win32') or an injected user32",
            tier=ChannelTier.TIER_2_SEMANTIC_AX,
            operation="snapshot",
        )

    user32 = ctypes.WinDLL("user32", use_last_error=True)

    is_iconic = getattr(user32, "IsIconic", None)
    if is_iconic is not None:
        is_iconic.argtypes, is_iconic.restype = [ctypes.c_void_p], ctypes.c_int

    user32.GetWindowRect.argtypes = [ctypes.c_void_p, ctypes.POINTER(_RECT)]
    user32.GetWindowRect.restype = ctypes.c_int

    user32.EnumChildWindows.argtypes = [ctypes.c_void_p, _ENUM_WINDOWS_PROC, ctypes.c_void_p]
    user32.EnumChildWindows.restype = ctypes.c_int

    for name in ("IsWindowVisible", "IsWindow", "IsWindowEnabled"):
        fn = getattr(user32, name)
        fn.argtypes = [ctypes.c_void_p]
        fn.restype = ctypes.c_int
    for name in ("GetWindowLongW", "GetWindowLongPtrW"):
        fn = getattr(user32, name, user32.GetWindowLongW)
        fn.argtypes = [ctypes.c_void_p, ctypes.c_int]
        fn.restype = ctypes.c_long if name == "GetWindowLongW" else ctypes.c_ssize_t

    user32.GetClassNameW.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p, ctypes.c_int]
    user32.GetClassNameW.restype = ctypes.c_int

    user32.SendMessageTimeoutW.argtypes = [
        ctypes.c_void_p,
        ctypes.c_uint,
        ctypes.c_size_t,
        ctypes.c_void_p,
        ctypes.c_uint, ctypes.c_uint, ctypes.POINTER(ctypes.c_size_t),
    ]
    user32.SendMessageTimeoutW.restype = ctypes.c_ssize_t

    return user32


class _CollectedNodes(tuple[SemanticNode, ...]):
    """Keep traversal diagnostics with this request's nodes across the STA and hybrid backend."""

    truncation_reason: str | None

    def __new__(cls, nodes: Sequence[SemanticNode], reason: str | None = None):
        result = super().__new__(cls, nodes)
        result.truncation_reason = reason
        return result


class Win32NativeUiaBackend:
    """Pure-stdlib ctypes Win32 child-window collector & message actuator for Tier 2."""

    def __init__(
        self,
        user32: Any = None,
        *,
        custom_collector: Callable[[int], Sequence[SemanticNode]] | None = None,
        max_children: int = 256,
        timeout_ms: int = 2000,
    ) -> None:
        for name, value in (("max_children", max_children), ("timeout_ms", timeout_ms)):
            if type(value) is not int or value <= 0:
                raise ValueError(f"{name} must be a positive integer")
        self._user32 = user32
        self._custom_collector = custom_collector
        self._max_children = int(max_children)
        self._timeout_ms = timeout_ms
        self._closed = False

    def _require_user32(self, operation: str) -> Any:
        if self._closed:
            raise UnsupportedChannelError("UIA backend is closed", fallback_allowed=False,
                                          reason_code="backend_closed", execution_state="not_started")
        if self._user32 is not None:
            return self._user32
        if sys.platform != "win32":
            raise UnsupportedChannelError(
                "Win32NativeUiaBackend requires Windows (sys.platform == 'win32') or an injected user32",
                tier=ChannelTier.TIER_2_SEMANTIC_AX,
                operation=operation,
            )
        self._user32 = _load_win32_user32()
        return self._user32

    def is_window_minimized(self, hwnd: int) -> bool:
        from jizaihou.backends.win32_actuation import is_window_minimized
        if self._closed or (self._user32 is None and sys.platform != "win32"):
            return False
        return is_window_minimized(hwnd, self._require_user32("snapshot"))

    def get_window_area(self, hwnd: int) -> int:
        rect = self.get_window_rect(hwnd)
        return rect[2] * rect[3] if rect else 0

    def get_window_rect(self, hwnd: int) -> tuple[int, int, int, int] | None:
        if type(hwnd) is not int or hwnd <= 0:
            return None
        user32 = self._require_user32("snapshot")
        rect = _RECT()
        ok = user32.GetWindowRect(hwnd, ctypes.byref(rect))
        if not ok:
            return None
        width = max(0, int(rect.right) - int(rect.left))
        height = max(0, int(rect.bottom) - int(rect.top))
        return (int(rect.left), int(rect.top), width, height)

    def capability_status(self) -> dict[str, Any]:
        return {"available": not self._closed and (self._user32 is not None or sys.platform == "win32")}

    def close(self) -> None:
        self._closed = True

    def collect_nodes(self, hwnd: int) -> Sequence[SemanticNode]:
        if self._custom_collector is not None and not self._closed:
            collected = self._custom_collector(hwnd)
            return _CollectedNodes(collected, getattr(collected, "truncation_reason", None))

        user32 = self._require_user32("snapshot")
        child_hwnds: list[int] = []
        truncation_reason = None

        def _enum_cb(child_hwnd: int, _lparam: int) -> int:
            nonlocal truncation_reason
            if len(child_hwnds) >= self._max_children:
                truncation_reason = "collection_max_nodes"
                return 0
            if child_hwnd:
                child_hwnds.append(int(child_hwnd))
            return 1

        callback = _ENUM_WINDOWS_PROC(_enum_cb)
        user32.EnumChildWindows(hwnd, callback, 0)

        nodes: list[SemanticNode] = []
        for child_hwnd in child_hwnds:
            if not user32.IsWindowVisible(child_hwnd):
                continue

            cls_buf = ctypes.create_unicode_buffer(_DEFAULT_CLASS_BUFFER_LEN)
            user32.GetClassNameW(child_hwnd, cls_buf, _DEFAULT_CLASS_BUFFER_LEN)
            role = map_win32_class_to_role(cls_buf.value)

            style = user32.GetWindowLongW(child_hwnd, GWL_STYLE)
            is_password = bool(style & ES_PASSWORD)
            text = ""
            if not is_password:
                text_buf = ctypes.create_unicode_buffer(_DEFAULT_TEXT_BUFFER_LEN)
                result = ctypes.c_size_t()
                if hasattr(ctypes, "set_last_error"):
                    ctypes.set_last_error(0)
                if user32.SendMessageTimeoutW(child_hwnd, WM_GETTEXT, _DEFAULT_TEXT_BUFFER_LEN,
                                             text_buf, SMTO_ABORTIFHUNG, self._timeout_ms, ctypes.byref(result)):
                    text = text_buf.value
                elif hasattr(ctypes, "get_last_error") and ctypes.get_last_error() == ERROR_TIMEOUT:
                    truncation_reason = "collection_timeout"

            rect = _RECT()
            if user32.GetWindowRect(child_hwnd, ctypes.byref(rect)):
                left = int(rect.left)
                top = int(rect.top)
                width = max(0, int(rect.right) - left)
                height = max(0, int(rect.bottom) - top)
                node_rect = (left, top, width, height)
            else:
                node_rect = (0, 0, 0, 0)

            actionable, patterns = _ROLE_ACTION_SPEC.get(role, (False, ()))
            nodes.append(
                SemanticNode(
                    node_id=f"hwnd:{child_hwnd}",
                    role=role,
                    name=text,
                    value=text or None,
                    rect=node_rect,
                    actionable=actionable,
                    patterns=patterns,
                    is_password=is_password,
                )
            )
        return _CollectedNodes(nodes, truncation_reason)

    def invoke_node(self, hwnd: int, node: SemanticNode) -> Mapping[str, Any]:
        return self._dispatch(hwnd, node, None)

    def set_node_value(
        self,
        hwnd: int,
        node: SemanticNode,
        value: str | bool,
    ) -> Mapping[str, Any]:
        if isinstance(value, bool):
            return _blocked("pattern_unavailable")
        if not isinstance(value, str):
            return _blocked("invalid_value")
        return self._dispatch(hwnd, node, value)

    def _dispatch(self, hwnd: int, node: SemanticNode, value: str | None) -> Mapping[str, Any]:
        if type(hwnd) is not int or hwnd <= 0:
            return _blocked("invalid_window")
        user32 = self._require_user32("invoke" if value is None else "set_value")
        target_hwnd = resolve_target_hwnd(hwnd, node.node_id)
        if not user32.IsWindow(hwnd) or not user32.IsWindow(target_hwnd):
            return _blocked("invalid_window")
        style = user32.GetWindowLongW(target_hwnd, GWL_STYLE)
        if not user32.IsWindowEnabled(target_hwnd) or style & WS_DISABLED:
            return _blocked("disabled_control")
        if value is not None:
            if node.is_password or style & ES_PASSWORD:
                return _blocked("unsafe_password_control")
            if style & ES_READONLY:
                return _blocked("readonly_control")
        result = ctypes.c_size_t()
        if not user32.SendMessageTimeoutW(target_hwnd, BM_CLICK if value is None else WM_SETTEXT,
                                         0, 0 if value is None else ctypes.c_wchar_p(value),
                                         SMTO_ABORTIFHUNG, self._timeout_ms, ctypes.byref(result)):
            return _blocked("dispatch_timeout_unknown", "outcome_unknown")
        return {
            "ok": True,
            "method": "SendMessageTimeoutW(BM_CLICK)" if value is None else "SendMessageTimeoutW(WM_SETTEXT)",
            "hwnd": target_hwnd,
            "root_hwnd": hwnd,
            "node_id": node.node_id,
            "value": value,
        }


def _check_hr(hr: int) -> None:
    if ctypes.c_int32(hr).value < 0:
        raise OSError(f"UIAutomation HRESULT 0x{hr & 0xffffffff:08x}")


def _com_call(ptr: Any, slot: int, types: tuple[Any, ...], *args: Any) -> int:
    vtable = ctypes.cast(ptr, ctypes.POINTER(ctypes.POINTER(ctypes.c_void_p)))[0]
    fn = getattr(ctypes, "WINFUNCTYPE", ctypes.CFUNCTYPE)(ctypes.c_long, ctypes.c_void_p, *types)(vtable[slot])
    return fn(ptr, *args)


@contextmanager
def _com_pointer(ptr: Any, slot: int, types: tuple[Any, ...] = (), *args: Any, optional: bool = False):
    out = ctypes.c_void_p()
    try:
        hr = _com_call(ptr, slot, (*types, ctypes.POINTER(ctypes.c_void_p)), *args, ctypes.byref(out))
        if not (optional and hr & 0xffffffff == 0x80004002):
            _check_hr(hr)
        yield out
    finally:
        if out.value:
            _com_call(out, 2, ())


def _com_scalar(ptr: Any, slot: int, kind: Any = ctypes.c_int) -> Any:
    out = kind()
    _check_hr(_com_call(ptr, slot, (ctypes.POINTER(kind),), ctypes.byref(out)))
    return out.value


def _load_ole(name: str) -> Any:
    dll = ctypes.WinDLL(name, use_last_error=True)
    p = ctypes.c_void_p
    signatures = {
        "ole32": {"CoInitializeEx": ([p, ctypes.c_uint], ctypes.c_long),
                  "CoUninitialize": ([], None),
                  "CoCreateInstance": ([p, p, ctypes.c_uint, p, ctypes.POINTER(p)], ctypes.c_long)},
        "oleaut32": {"SysAllocString": ([ctypes.c_wchar_p], p), "SysFreeString": ([p], None),
                     "SysStringLen": ([p], ctypes.c_uint),
                     "SafeArrayGetLBound": ([p, ctypes.c_uint, ctypes.POINTER(ctypes.c_long)], ctypes.c_long),
                     "SafeArrayGetUBound": ([p, ctypes.c_uint, ctypes.POINTER(ctypes.c_long)], ctypes.c_long),
                     "SafeArrayGetElement": ([p, ctypes.POINTER(ctypes.c_long), p], ctypes.c_long),
                     "SafeArrayDestroy": ([p], ctypes.c_long)},
    }
    for method, (args, result) in signatures[name].items():
        fn = getattr(dll, method)
        fn.argtypes, fn.restype = args, result
    return dll


class Win32ComUiaBackend:
    """UIAutomation COM interfaces owned exclusively by one lazy STA worker."""

    def __init__(self, *, ole32: Any = None, oleaut32: Any = None, user32: Any = None,
                 max_nodes: int = 256, max_depth: int = 12, timeout_ms: int = 2000) -> None:
        import queue
        import threading
        from uuid import uuid4
        for name, value in (("max_nodes", max_nodes), ("max_depth", max_depth), ("timeout_ms", timeout_ms)):
            if type(value) is not int or value <= 0:
                raise ValueError(f"{name} must be a positive integer")
        self._ole32, self._oleaut32 = ole32, oleaut32
        self._geometry = Win32NativeUiaBackend(user32=user32)
        self._max_nodes, self._max_depth, self._timeout_ms = max_nodes, max_depth, timeout_ms
        self._generation = uuid4().hex
        self._queue = queue.Queue()
        self._lock = threading.Lock()
        self._thread = None
        self._closed = False

    def capability_status(self) -> dict[str, Any]:
        return {"available": not self._closed and (self._ole32 is not None or sys.platform == "win32")}

    def get_window_rect(self, hwnd: int) -> tuple[int, int, int, int] | None:
        return self._geometry.get_window_rect(hwnd)

    def get_window_area(self, hwnd: int) -> int:
        return self._geometry.get_window_area(hwnd)

    def is_window_minimized(self, hwnd: int) -> bool:
        return not self._closed and self._geometry.is_window_minimized(hwnd)

    def _request(self, hwnd: int, node: SemanticNode | None = None, value: str | bool | None = None) -> Any:
        import threading
        import time
        from concurrent.futures import Future, TimeoutError
        if type(hwnd) is not int or hwnd <= 0:
            if node is not None:
                return _blocked("invalid_window")
            raise UnsupportedChannelError("Invalid window handle", reason_code="invalid_window",
                                          fallback_allowed=False, execution_state="not_started")
        future = Future()
        with self._lock:
            if not self.capability_status()["available"]:
                raise UnsupportedChannelError("COM UIA unavailable or closed", tier=ChannelTier.TIER_2_SEMANTIC_AX,
                                              fallback_allowed=not self._closed, reason_code="com_unavailable")
            if self._thread is None:
                self._thread = threading.Thread(target=self._worker, name="jizai-uia-sta", daemon=True)
                self._thread.start()
            self._queue.put((future, hwnd, node, value, time.monotonic() + self._timeout_ms / 1000))
        try:
            return future.result(self._timeout_ms / 1000)
        except TimeoutError:
            cancelled = future.cancel()
            if node is not None:
                return _blocked("dispatch_timeout_not_started" if cancelled else "dispatch_timeout_unknown",
                                "not_started" if cancelled else "outcome_unknown")
            raise UnsupportedChannelError("COM UIA request timed out", tier=ChannelTier.TIER_2_SEMANTIC_AX,
                                          reason_code="dispatch_timeout_unknown", fallback_allowed=False,
                                          execution_state="outcome_unknown")
        except OSError as exc:
            if node is None:
                raise
            return {**_blocked("com_lookup_failed"), "error": str(exc)}

    def _create_uia(self, clsid: GUID, iid: GUID) -> ctypes.c_void_p:
        uia = ctypes.c_void_p()
        _check_hr(self._ole32.CoCreateInstance(ctypes.byref(clsid), None, 1, ctypes.byref(iid), ctypes.byref(uia)))
        if not uia.value:
            raise OSError("CoCreateInstance returned a null UIAutomation interface")
        return uia

    def _worker(self) -> None:
        uia = toggle_uia = None
        initialized = False
        init_error = None
        try:
            try:
                if self._ole32 is None:
                    self._ole32 = _load_ole("ole32")
                if self._oleaut32 is None:
                    self._oleaut32 = _load_ole("oleaut32")
                _check_hr(self._ole32.CoInitializeEx(None, COINIT_APARTMENTTHREADED))
                initialized = True
                uia = self._create_uia(CLSID_CUIAutomation, IID_IUIAutomation)
            except Exception as exc:
                init_error = exc
            while (task := self._queue.get()) is not None:
                future, hwnd, node, value, deadline = task
                if not future.set_running_or_notify_cancel():
                    continue
                try:
                    if init_error is not None:
                        raise init_error
                    client = uia
                    if not self._closed and isinstance(value, bool):
                        # IUIAutomation2::put_AutoSetFocus(FALSE) is per client.
                        # Leave the existing Invoke, Select and text client unchanged.
                        if toggle_uia is None:
                            toggle_uia = self._create_uia(CLSID_CUIAutomation8, IID_IUIAutomation2)
                        _check_hr(_com_call(toggle_uia, 59, (ctypes.c_int,), 0))
                        client = toggle_uia
                    result = _blocked("backend_closed") if self._closed else self._perform(client, hwnd, node, value, deadline)
                except Exception as exc:
                    future.set_exception(exc)
                else:
                    future.set_result(result)
        finally:
            try:
                if toggle_uia is not None:
                    _com_call(toggle_uia, 2, ())
                if uia is not None:
                    _com_call(uia, 2, ())
            finally:
                if initialized:
                    self._ole32.CoUninitialize()

    def _bstr(self, ptr: Any, slot: int) -> str:
        out = ctypes.c_void_p()
        try:
            _check_hr(_com_call(ptr, slot, (ctypes.POINTER(ctypes.c_void_p),), ctypes.byref(out)))
            return ctypes.wstring_at(out, self._oleaut32.SysStringLen(out)) if out.value else ""
        finally:
            if out.value:
                self._oleaut32.SysFreeString(out)

    def _runtime_id(self, element: Any) -> tuple[int, ...]:
        array = ctypes.c_void_p()
        try:
            _check_hr(_com_call(element, 4, (ctypes.POINTER(ctypes.c_void_p),), ctypes.byref(array)))
            if not array.value:
                raise OSError("UIAutomation returned a null runtime ID")
            lo, hi = ctypes.c_long(), ctypes.c_long()
            _check_hr(self._oleaut32.SafeArrayGetLBound(array, 1, ctypes.byref(lo)))
            _check_hr(self._oleaut32.SafeArrayGetUBound(array, 1, ctypes.byref(hi)))
            values = []
            for index in range(lo.value, hi.value + 1):
                value = ctypes.c_int()
                _check_hr(self._oleaut32.SafeArrayGetElement(array, ctypes.byref(ctypes.c_long(index)), ctypes.byref(value)))
                values.append(value.value)
            return tuple(values)
        finally:
            if array.value:
                self._oleaut32.SafeArrayDestroy(array)

    def _set_toggle(self, pattern: Any, value: bool, deadline: float) -> dict[str, Any]:
        import time

        # Read on the STA immediately before dispatch. The snapshot may already be stale.
        before = _TOGGLE_STATES.get(_com_scalar(pattern, 4))
        desired = "on" if value else "off"
        if before == desired:
            return {"ok": True, "changed": False, "before": before, "after": before}
        if before not in ("on", "off"):
            return {**_blocked("toggle_state_ambiguous"), "before": before}
        if self._closed or time.monotonic() >= deadline:
            return _blocked("dispatch_cancelled")
        try:
            _check_hr(_com_call(pattern, 3, ()))
            # Providers can publish the new state asynchronously. Retry only the read.
            until = min(deadline, time.monotonic() + 0.25)
            after = _TOGGLE_STATES.get(_com_scalar(pattern, 4))
            while after == before and not self._closed and time.monotonic() < until:
                time.sleep(0.01)
                after = _TOGGLE_STATES.get(_com_scalar(pattern, 4))
        except OSError:
            return {**_blocked("dispatch_failed_unknown", "outcome_unknown"), "before": before}
        if after != desired:
            return {**_blocked("toggle_unconfirmed", "outcome_unknown"), "before": before, "after": after}
        return {"ok": True, "changed": True, "before": before, "after": after}

    def _perform(self, uia: Any, hwnd: int, target: SemanticNode | None, value: str | bool | None, deadline: float) -> Any:
        import time
        nodes = []
        visited = 0
        truncation_reason = None
        p = ctypes.c_void_p
        pattern_types = (ctypes.c_int, p)

        def stop_walk() -> bool:
            nonlocal truncation_reason
            if target is not None:
                return visited >= self._max_nodes or time.monotonic() >= deadline
            if time.monotonic() >= deadline:
                truncation_reason = "collection_timeout"
            return truncation_reason in ("collection_timeout", "collection_max_nodes")

        def visit(element: Any, walker: Any, depth: int) -> Any:
            nonlocal visited, truncation_reason
            visited += 1
            node_id = f"uia:{self._generation}:{'-'.join(map(str, self._runtime_id(element)))}"
            offscreen = bool(_com_scalar(element, 38))
            if target is not None and target.node_id == node_id:
                if offscreen:
                    return _blocked("offscreen_control")
                if not _com_scalar(element, 28):
                    return _blocked("disabled_control")
                password = bool(_com_scalar(element, 35))
                if value is not None and (target.is_password or password):
                    return _blocked("unsafe_password_control")
                if isinstance(value, bool):
                    pid, iid, method = UIA_TogglePatternId, IID_IUIAutomationTogglePattern, "Toggle"
                elif value is not None:
                    pid, iid, method = UIA_ValuePatternId, IID_IUIAutomationValuePattern, "SetValue"
                elif target.role == "tabitem" and "SelectionItem" in target.patterns:
                    pid, iid, method = UIA_SelectionItemPatternId, IID_IUIAutomationSelectionItemPattern, "Select"
                else:
                    pid, iid, method = UIA_InvokePatternId, IID_IUIAutomationInvokePattern, "Invoke"
                with _com_pointer(element, 14, pattern_types, pid, ctypes.byref(iid), optional=True) as pattern:
                    if not pattern.value:
                        return _blocked("pattern_unavailable")
                    if isinstance(value, bool):
                        return {"method": "UIAutomation." + method, "root_hwnd": hwnd, "hwnd": hwnd,
                                "node_id": node_id, **self._set_toggle(pattern, value, deadline)}
                    if value is not None and _com_scalar(pattern, 5):
                        return _blocked("readonly_control")
                    if self._closed or time.monotonic() >= deadline:
                        return _blocked("dispatch_cancelled")
                    try:
                        if value is None:
                            _check_hr(_com_call(pattern, 3, ()))
                        else:
                            text = self._oleaut32.SysAllocString(value)
                            try:
                                if not text:
                                    raise MemoryError("SysAllocString failed")
                                _check_hr(_com_call(pattern, 3, (p,), text))
                            finally:
                                if text:
                                    self._oleaut32.SysFreeString(text)
                    except OSError:
                        return _blocked("dispatch_failed_unknown", "outcome_unknown")
                    return {"ok": True, "method": "UIAutomation." + method,
                            "root_hwnd": hwnd, "hwnd": hwnd, "node_id": node_id}
            if target is None and not offscreen:
                password = bool(_com_scalar(element, 35))
                role = _CONTROL_ROLES.get(_com_scalar(element, 21), "control")
                text, patterns, selected, toggle_state = None, [], None, None
                if role == "tabitem":
                    with _com_pointer(element, 14, pattern_types, UIA_SelectionItemPatternId,
                                      ctypes.byref(IID_IUIAutomationSelectionItemPattern), optional=True) as item:
                        if item.value:
                            patterns.append("SelectionItem")
                            selected = bool(_com_scalar(item, 6))
                for pid, iid, label in ((UIA_InvokePatternId, IID_IUIAutomationInvokePattern, "Invoke"),
                                        (UIA_ValuePatternId, IID_IUIAutomationValuePattern, "Value"),
                                        (UIA_TogglePatternId, IID_IUIAutomationTogglePattern, "Toggle")):
                    with _com_pointer(element, 14, pattern_types, pid, ctypes.byref(iid), optional=True) as pattern:
                        if pattern.value:
                            patterns.append(label)
                            if label == "Value" and not password:
                                text = self._bstr(pattern, 4)
                            elif label == "Toggle" and not password:
                                toggle_state = _TOGGLE_STATES.get(_com_scalar(pattern, 4))
                rect = _RECT()
                _check_hr(_com_call(element, 43, (ctypes.POINTER(_RECT),), ctypes.byref(rect)))
                nodes.append(SemanticNode(node_id=node_id, role=role, is_selected=selected, toggle_state=toggle_state,
                                          name=self._bstr(element, 23), value=text, is_password=password,
                                          rect=(rect.left, rect.top, max(0, rect.right - rect.left), max(0, rect.bottom - rect.top)),
                                          actionable=bool(patterns), patterns=tuple(patterns)))
            if (target is not None and depth >= self._max_depth) or stop_walk():
                return None
            with _com_pointer(walker, 4, (p,), element) as first:
                child = first
                # Own every acquired sibling even when traversal exits early.
                from contextlib import ExitStack
                with ExitStack() as siblings:
                    while child.value:
                        # A snapshot at the exact limit is complete if no child or sibling remains.
                        if target is None and stop_walk():
                            break
                        if visited >= self._max_nodes:
                            truncation_reason = "collection_max_nodes"
                            break
                        if depth >= self._max_depth:
                            truncation_reason = "collection_max_depth"
                            break
                        result = visit(child, walker, depth + 1)
                        if result is not None:
                            return result
                        if stop_walk():
                            break
                        child = siblings.enter_context(_com_pointer(walker, 6, (p,), child))
            return None

        with _com_pointer(uia, 6, (p,), hwnd) as root, _com_pointer(uia, 14) as walker:
            if not root.value or not walker.value:
                raise OSError("UIAutomation returned a null element or walker")
            result = visit(root, walker, 0)
        return _CollectedNodes(nodes, truncation_reason) if target is None else result or _blocked("stale_node")

    def collect_nodes(self, hwnd: int) -> Sequence[SemanticNode]:
        return self._request(hwnd)

    def invoke_node(self, hwnd: int, node: SemanticNode) -> Mapping[str, Any]:
        return self._request(hwnd, node)

    def set_node_value(self, hwnd: int, node: SemanticNode, value: str | bool) -> Mapping[str, Any]:
        if not isinstance(value, (str, bool)):
            return _blocked("invalid_value")
        return self._request(hwnd, node, value)

    def close(self) -> None:
        with self._lock:
            if not self._closed:
                self._closed = True
                self._queue.put(None)
            thread = self._thread
        self._geometry.close()
        if thread is not None:
            thread.join(self._timeout_ms / 1000)


class Win32HybridUiaBackend:
    """Prefer COM collection; retain the selected backend for every action."""

    def __init__(self, *, com_backend: Any = None, native_backend: Any = None) -> None:
        self._com = com_backend if com_backend is not None else Win32ComUiaBackend()
        self._native = native_backend if native_backend is not None else Win32NativeUiaBackend()
        self._closed = False

    def get_window_rect(self, hwnd: int) -> tuple[int, int, int, int] | None:
        return self._native.get_window_rect(hwnd)

    def get_window_area(self, hwnd: int) -> int:
        return self._native.get_window_area(hwnd)

    def is_window_minimized(self, hwnd: int) -> bool:
        check = getattr(self._native, "is_window_minimized", None)
        return bool(not self._closed and callable(check) and check(hwnd))

    def collect_nodes(self, hwnd: int) -> Sequence[SemanticNode]:
        if self._closed:
            raise UnsupportedChannelError("UIA backend is closed", fallback_allowed=False)
        try:
            nodes = self._com.collect_nodes(hwnd)
        except UnsupportedChannelError as exc:
            if not exc.fallback_allowed or exc.execution_state == "outcome_unknown":
                raise
            nodes = ()
        except TimeoutError:
            raise
        except OSError:
            nodes = ()
        if nodes:
            return nodes
        native = self._native.collect_nodes(hwnd)
        reason = getattr(nodes, "truncation_reason", None)
        if not reason:
            return native
        # A truncated COM walk can be empty when all visited elements were offscreen.
        reasons = (reason, getattr(native, "truncation_reason", None))
        priority = ("collection_timeout", "collection_max_nodes", "collection_max_depth")
        return _CollectedNodes(native, next((r for r in priority if r in reasons), reason))

    def invoke_node(self, hwnd: int, node: SemanticNode) -> Mapping[str, Any]:
        if self._closed:
            return _blocked("backend_closed")
        if not node.node_id.startswith(("uia:", "hwnd:")):
            return _blocked("invalid_node_id")
        return (self._com if node.node_id.startswith("uia:") else self._native).invoke_node(hwnd, node)

    def set_node_value(self, hwnd: int, node: SemanticNode, value: str | bool) -> Mapping[str, Any]:
        if self._closed:
            return _blocked("backend_closed")
        if not node.node_id.startswith(("uia:", "hwnd:")):
            return _blocked("invalid_node_id")
        return (self._com if node.node_id.startswith("uia:") else self._native).set_node_value(hwnd, node, value)

    def capability_status(self) -> dict[str, Any]:
        return {"available": not self._closed and (self._com.capability_status()["available"]
                                                  or self._native.capability_status()["available"])}

    def close(self) -> None:
        if not self._closed:
            self._closed = True
            try:
                self._com.close()
            finally:
                self._native.close()


__all__ = [
    "GUID", "CLSID_CUIAutomation", "CLSID_CUIAutomation8", "IID_IUIAutomation", "IID_IUIAutomation2", "IID_IUIAutomationElement",
    "IID_IUIAutomationTreeWalker", "IID_IUIAutomationInvokePattern", "IID_IUIAutomationValuePattern",
    "IID_IUIAutomationSelectionItemPattern", "UIA_SelectionItemPatternId",
    "IID_IUIAutomationTogglePattern", "UIA_TogglePatternId",
    "UIA_InvokePatternId", "UIA_ValuePatternId", "UIA_ButtonControlTypeId", "UIA_EditControlTypeId",
    "UIA_WindowControlTypeId", "UIA_PaneControlTypeId", "SMTO_ABORTIFHUNG", "GWL_STYLE",
    "WS_DISABLED", "ES_PASSWORD", "ES_READONLY", "ERROR_TIMEOUT",
    "Win32ComUiaBackend", "Win32HybridUiaBackend",
    "BM_CLICK",
    "WM_GETTEXT",
    "WM_GETTEXTLENGTH",
    "WM_SETTEXT",
    "Win32NativeUiaBackend",
    "map_win32_class_to_role",
    "resolve_target_hwnd",
]
