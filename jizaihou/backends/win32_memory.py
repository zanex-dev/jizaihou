"""Standard user-mode process memory access; mock backend makes no OS calls."""
from __future__ import annotations

from dataclasses import dataclass
import ntpath
import os
from typing import Protocol


@dataclass(frozen=True, slots=True)
class ProcessInfo:
    pid: int
    name: str
    exe_path: str = ""


@dataclass(frozen=True, slots=True)
class ModuleInfo:
    name: str
    base_address: int
    size: int


@dataclass(frozen=True, slots=True)
class MemoryRegion:
    base_address: int
    size: int
    protect: int
    writable: bool


@dataclass(slots=True)
class ProcessHandle:
    pid: int
    raw_handle: int
    writable: bool
    closed: bool = False


class MemoryBackendError(RuntimeError):
    """Process enumeration or handle operation failed."""


class AntiCheatBlockedError(MemoryBackendError):
    def __init__(self, rule: str, reason: str):
        self.rule, self.reason = rule, reason
        super().__init__(f"Anti-cheat rule {rule!r}: {reason}")


class MemoryAccessError(MemoryBackendError):
    """Closed/foreign handle, inaccessible memory, or incomplete transfer."""


def _pid(pid):
    if type(pid) is not int or not 0 < pid <= 0xFFFFFFFF:
        raise ValueError("pid must be a positive DWORD integer")


def _bounds(address, size):
    if (type(address) is not int or type(size) is not int or address <= 0
            or size <= 0 or address + size > 1 << 64):
        raise MemoryAccessError("Invalid memory address or size")


class AntiCheatGuard:
    RULES = ("easyanticheat", "eac", "beservice", "battleye", "vgk", "vgc",
             "vanguard", "sguard", "ace-guard", "gameguard", "nprotect",
             "xigncode", "ricochet", "mhyprot", "hoyokprotect")

    def check(self, backend: ProcessMemoryBackend, pid: int) -> None:
        _pid(pid)
        processes = backend.list_processes()
        if not any(p.pid == pid for p in processes):
            raise MemoryBackendError(f"Process {pid} was not found")
        names = [(p.name, f"running process {p.pid}") for p in processes]
        names += [(p.exe_path, f"process {p.pid} executable") for p in processes]
        for name, source in names:
            self._check_name(name, source)
        for module in backend.list_modules(pid):
            self._check_name(module.name, f"module of process {pid}")

    def _check_name(self, name, source):
        normalized = ntpath.basename(name).casefold().replace("_", "-")
        for rule in self.RULES:
            if rule in normalized:
                raise AntiCheatBlockedError(rule, f"{source}: {name}")


class ProcessMemoryBackend(Protocol):
    def list_processes(self) -> list[ProcessInfo]: ...
    def list_modules(self, pid: int) -> list[ModuleInfo]: ...
    def open_process(self, pid: int, *, writable: bool = False) -> ProcessHandle: ...
    def close_process(self, handle: ProcessHandle) -> None: ...
    def query_regions(self, handle: ProcessHandle) -> list[MemoryRegion]: ...
    def read_bytes(self, handle: ProcessHandle, address: int, size: int) -> bytes: ...
    def write_bytes(self, handle: ProcessHandle, address: int, data: bytes) -> None: ...


class MockProcessMemoryBackend:
    def __init__(self, processes=(), modules=None):
        self.processes = list(processes)
        self.modules = {pid: list(items) for pid, items in (modules or {}).items()}
        self.memory = {}
        self.handles = {}
        self.open_calls = []
        self._next_handle = 1

    def add_region(self, pid, address, data, *, writable=True, protect=None):
        _pid(pid)
        _bounds(address, len(data))
        if type(writable) is not bool:
            raise TypeError("writable must be a boolean")
        regions = self.memory.setdefault(pid, [])
        if any(address < r.base_address + r.size and r.base_address < address + len(data)
               for r, _ in regions):
            raise ValueError("Mock regions must not overlap")
        buffer = bytearray(data)
        regions.append((MemoryRegion(address, len(data), protect if protect is not None
                                     else (4 if writable else 2), writable), buffer))
        return buffer

    def list_processes(self):
        return list(self.processes)

    def list_modules(self, pid):
        _pid(pid)
        return list(self.modules.get(pid, ()))

    def open_process(self, pid, *, writable=False):
        if type(writable) is not bool:
            raise TypeError("writable must be a boolean")
        AntiCheatGuard().check(self, pid)
        handle = ProcessHandle(pid, self._next_handle, writable)
        self._next_handle += 1
        self.handles[handle.raw_handle] = handle
        self.open_calls.append((pid, writable))
        return handle

    def _check_handle(self, handle):
        if handle.closed or self.handles.get(handle.raw_handle) is not handle:
            raise MemoryAccessError("Closed or foreign process handle")

    def close_process(self, handle):
        if handle.closed:
            return
        self._check_handle(handle)
        del self.handles[handle.raw_handle]
        handle.closed = True

    def query_regions(self, handle):
        self._check_handle(handle)
        return sorted((r for r, _ in self.memory.get(handle.pid, ())
                       if not r.protect & 0x101 and r.protect & 0xFF in (2, 4, 8, 32, 64, 128)),
                      key=lambda r: r.base_address)

    def _buffer(self, handle, address, size):
        self._check_handle(handle)
        _bounds(address, size)
        for region in self.query_regions(handle):
            if region.base_address <= address and address + size <= region.base_address + region.size:
                buffer = next(b for r, b in self.memory[handle.pid] if r is region)
                return region, buffer, address - region.base_address
        raise MemoryAccessError(f"Unreadable memory at {address:#x}, size={size}")

    def read_bytes(self, handle, address, size):
        _, buffer, offset = self._buffer(handle, address, size)
        return bytes(buffer[offset:offset + size])

    def write_bytes(self, handle, address, data):
        if not isinstance(data, (bytes, bytearray)):
            raise TypeError("data must be bytes")
        region, buffer, offset = self._buffer(handle, address, len(data))
        if not handle.writable or not region.writable or region.protect & 0xFF not in (4, 8, 64, 128):
            raise MemoryAccessError("Memory or process handle is read-only")
        buffer[offset:offset + len(data)] = data


class Win32ProcessMemoryBackend:
    def __init__(self):
        if os.name != "nt":
            raise MemoryBackendError("Win32 process memory requires Windows")
        import ctypes as c
        from ctypes import wintypes as w
        self._c = c
        self._w = w
        self._api = c.WinDLL("kernel32", use_last_error=True)
        self.handles = {}
        class ProcessEntry(c.Structure):
            _fields_ = [("dwSize", w.DWORD), ("cntUsage", w.DWORD), ("pid", w.DWORD),
                        ("heap", c.c_size_t), ("module", w.DWORD), ("threads", w.DWORD),
                        ("parent", w.DWORD), ("priority", w.LONG), ("flags", w.DWORD),
                        ("name", w.WCHAR * 260)]
        class ModuleEntry(c.Structure):
            _fields_ = [("dwSize", w.DWORD), ("id", w.DWORD), ("pid", w.DWORD),
                        ("global_count", w.DWORD), ("process_count", w.DWORD),
                        ("base", c.c_void_p), ("size", w.DWORD), ("module", w.HMODULE),
                        ("name", w.WCHAR * 256), ("path", w.WCHAR * 260)]
        class MemoryInfo(c.Structure):
            _fields_ = [("base", c.c_void_p), ("allocation", c.c_void_p), ("allocation_protect", w.DWORD)]
            if c.sizeof(c.c_void_p) == 8:
                _fields_ += [("partition", w.WORD)]
            _fields_ += [("size", c.c_size_t), ("state", w.DWORD), ("protect", w.DWORD), ("type", w.DWORD)]
        self._process_entry, self._module_entry, self._memory_info = ProcessEntry, ModuleEntry, MemoryInfo
        signatures = {
            "CreateToolhelp32Snapshot": ([w.DWORD, w.DWORD], w.HANDLE),
            "OpenProcess": ([w.DWORD, w.BOOL, w.DWORD], w.HANDLE),
            "CloseHandle": ([w.HANDLE], w.BOOL),
            "QueryFullProcessImageNameW": ([w.HANDLE, w.DWORD, w.LPWSTR, c.POINTER(w.DWORD)], w.BOOL),
            "VirtualQueryEx": ([w.HANDLE, c.c_void_p, c.POINTER(MemoryInfo), c.c_size_t], c.c_size_t),
            "ReadProcessMemory": ([w.HANDLE, c.c_void_p, c.c_void_p, c.c_size_t, c.POINTER(c.c_size_t)], w.BOOL),
            "WriteProcessMemory": ([w.HANDLE, c.c_void_p, c.c_void_p, c.c_size_t, c.POINTER(c.c_size_t)], w.BOOL),
        }
        for prefix, entry in (("Process32", ProcessEntry), ("Module32", ModuleEntry)):
            for suffix in ("FirstW", "NextW"):
                signatures[prefix + suffix] = ([w.HANDLE, c.POINTER(entry)], w.BOOL)
        for name, (args, result) in signatures.items():
            fn = getattr(self._api, name)
            fn.argtypes, fn.restype = args, result

    def _snapshot(self, pid, modules):
        c, api = self._c, self._api
        snapshot = api.CreateToolhelp32Snapshot(0x18 if modules else 2, pid)
        if snapshot == c.c_void_p(-1).value or snapshot is None:
            raise MemoryBackendError(f"CreateToolhelp32Snapshot failed: {c.get_last_error()}")
        try:
            entry = (self._module_entry if modules else self._process_entry)()
            entry.dwSize = c.sizeof(entry)
            prefix = "Module32" if modules else "Process32"
            result = []
            ok = getattr(api, prefix + "FirstW")(snapshot, c.byref(entry))
            while ok:
                result.append(ModuleInfo(entry.name, entry.base or 0, entry.size) if modules
                              else ProcessInfo(entry.pid, entry.name))
                ok = getattr(api, prefix + "NextW")(snapshot, c.byref(entry))
            if c.get_last_error() != 18:  # ERROR_NO_MORE_FILES is the only successful end.
                raise MemoryBackendError(f"{prefix} enumeration failed: {c.get_last_error()}")
            return result
        finally:
            if not api.CloseHandle(snapshot):
                raise MemoryBackendError(f"CloseHandle(snapshot) failed: {c.get_last_error()}")

    def _query_exe_path(self, pid):
        if pid <= 0:
            return ""
        c, w, api = self._c, self._w, self._api
        try:
            raw = api.OpenProcess(0x1000, False, pid)
        except OSError:
            return ""
        if not raw:
            return ""
        try:
            for capacity in (1024, 32768):
                buf = c.create_unicode_buffer(capacity)
                size = w.DWORD(capacity)
                try:
                    ok = api.QueryFullProcessImageNameW(raw, 0, buf, c.byref(size))
                except OSError:
                    return ""
                if ok:
                    return buf.value
                if c.get_last_error() != 122:  # ERROR_INSUFFICIENT_BUFFER
                    return ""
            return ""
        finally:
            try:
                api.CloseHandle(raw)
            except OSError:
                pass

    def list_processes(self):
        return [
            ProcessInfo(proc.pid, proc.name, self._query_exe_path(proc.pid))
            for proc in self._snapshot(0, False)
        ]

    def list_modules(self, pid):
        _pid(pid)
        return self._snapshot(pid, True)

    def open_process(self, pid, *, writable=False):
        if type(writable) is not bool:
            raise TypeError("writable must be a boolean")
        AntiCheatGuard().check(self, pid)
        raw = self._api.OpenProcess(0x410 | (0x28 if writable else 0), False, pid)
        if not raw:
            raise MemoryAccessError(f"OpenProcess failed: {self._c.get_last_error()}")
        handle = ProcessHandle(pid, raw, writable)
        self.handles[raw] = handle
        return handle

    def _check_handle(self, handle):
        if handle.closed or self.handles.get(handle.raw_handle) is not handle:
            raise MemoryAccessError("Closed or foreign process handle")

    def close_process(self, handle):
        if handle.closed:
            return
        self._check_handle(handle)
        if not self._api.CloseHandle(handle.raw_handle):
            raise MemoryBackendError(f"CloseHandle failed: {self._c.get_last_error()}")
        handle.closed = True
        del self.handles[handle.raw_handle]

    def query_regions(self, handle):
        self._check_handle(handle)
        c, cursor, result = self._c, 0, []
        while cursor < 1 << (8 * c.sizeof(c.c_void_p)):
            info = self._memory_info()
            if not self._api.VirtualQueryEx(handle.raw_handle, cursor, c.byref(info), c.sizeof(info)):
                if c.get_last_error() == 87:  # Above the highest accessible address.
                    break
                raise MemoryAccessError(f"VirtualQueryEx failed: {c.get_last_error()}")
            end = (info.base or 0) + info.size
            if end <= cursor:
                raise MemoryAccessError("VirtualQueryEx did not advance")
            if info.state == 0x1000 and not info.protect & 0x101 and info.protect & 0xFF in (2, 4, 8, 32, 64, 128):
                result.append(MemoryRegion(info.base or 0, info.size, info.protect,
                                           info.protect & 0xFF in (4, 8, 64, 128)))
            cursor = end
        return result

    def read_bytes(self, handle, address, size):
        self._check_handle(handle)
        _bounds(address, size)
        c = self._c
        if address + size > 1 << (8 * c.sizeof(c.c_void_p)):
            raise MemoryAccessError("Address exceeds host pointer width")
        buffer, transferred = c.create_string_buffer(size), c.c_size_t()
        ok = self._api.ReadProcessMemory(handle.raw_handle, address, buffer, size, c.byref(transferred))
        if not ok or transferred.value != size:
            raise MemoryAccessError(f"ReadProcessMemory incomplete: {transferred.value}/{size}")
        return buffer.raw

    def write_bytes(self, handle, address, data):
        self._check_handle(handle)
        if not isinstance(data, (bytes, bytearray)):
            raise TypeError("data must be bytes")
        _bounds(address, len(data))
        if not handle.writable or not any(r.writable and r.base_address <= address
                and address + len(data) <= r.base_address + r.size for r in self.query_regions(handle)):
            raise MemoryAccessError("Memory or process handle is read-only")
        c, transferred = self._c, self._c.c_size_t()
        buffer = c.create_string_buffer(bytes(data))
        ok = self._api.WriteProcessMemory(handle.raw_handle, address, buffer, len(data), c.byref(transferred))
        if not ok or transferred.value != len(data):
            raise MemoryAccessError(f"WriteProcessMemory incomplete: {transferred.value}/{len(data)}")
