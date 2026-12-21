"""分级只读采集源与统一事实包；判定全部交给既有信号内核。"""

from __future__ import annotations

from collections import Counter, deque
from collections.abc import Sequence
import ctypes
from dataclasses import asdict, dataclass, replace
from enum import StrEnum
import math
import os
from pathlib import Path
import re
import stat
import time
from typing import Any, Protocol

from .detector import JointSignalDetector
from .phases import _PROMPT, _PROMPT_LITERALS
from .sanitizer import SignalSanitizer
from .schema import EpisodeMeta, LogLineEvent, ProcessPulseSample, SignalPhase
from .templates import extract_template_slots


class SourceCapabilityTier(StrEnum):
    REQUIRED = 'required'
    RECOMMENDED = 'recommended'
    OPTIONAL = 'optional'


class SignalSourceProtocol(Protocol):
    tier: SourceCapabilityTier

    def poll(self, ts_ms: int) -> Sequence[ProcessPulseSample | LogLineEvent]: ...
    def capability_status(self) -> dict[str, Any]: ...
    def close(self) -> None: ...


def _status(status: str, reason: str | None = None) -> dict[str, Any]:
    return {'status': status, **({'reason': reason} if reason else {})}


def _positive(value: int, name: str, *, minimum: int = 1) -> None:
    if type(value) is not int or value < minimum:
        raise ValueError(f'{name} 须为不小于 {minimum} 的整数')


_PID_DEGRADED_REASONS = frozenset({
    'identity_unavailable',
    'process_unavailable_or_access_denied',
    'pid_identity_changed',
    'exit_status_unavailable',
})
_SKETCH_SPIKE = re.compile(r'(?:^|;\s*)spike=([1-9]\d*)(?:;|\s|$)')


def _looks_like_prompt(text: str) -> bool:
    lower = text.lower()
    return any(word in lower for word in _PROMPT_LITERALS) or bool(_PROMPT.search(text))


class _ContextSource:
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


class _NativePidProbe:
    """持有一个最小权限根句柄；子进程句柄取完创建时间即关闭。"""

    def __init__(self, pid):
        self.pid = pid
        self.kernel = None
        self.handle = None
        self._status = _status('active')
        if os.name == 'nt':
            from ctypes import wintypes as w

            class Io(ctypes.Structure):
                _fields_ = [(n, ctypes.c_ulonglong) for n in
                            ('read_ops', 'write_ops', 'other_ops', 'read', 'write', 'other')]

            class Memory(ctypes.Structure):
                _fields_ = [('cb', w.DWORD), ('faults', w.DWORD)] + [
                    (n, ctypes.c_size_t) for n in ('peak_rss', 'rss', 'peak_paged', 'paged',
                                                 'peak_nonpaged', 'nonpaged', 'pagefile', 'peak_pagefile')]

            class Entry(ctypes.Structure):
                _fields_ = [('size', w.DWORD), ('usage', w.DWORD), ('pid', w.DWORD),
                            ('heap', ctypes.c_size_t), ('module', w.DWORD), ('threads', w.DWORD),
                            ('parent', w.DWORD), ('priority', w.LONG), ('flags', w.DWORD),
                            ('exe', w.WCHAR * 260)]

            self.Io, self.Memory, self.Entry, self.FileTime = Io, Memory, Entry, w.FILETIME
            self.kernel = ctypes.WinDLL('kernel32', use_last_error=True)
            for name, args, result in (
                ('OpenProcess', [w.DWORD, w.BOOL, w.DWORD], w.HANDLE),
                ('CloseHandle', [w.HANDLE], w.BOOL),
                ('GetProcessTimes', [w.HANDLE] + [ctypes.POINTER(w.FILETIME)] * 4, w.BOOL),
                ('GetExitCodeProcess', [w.HANDLE, ctypes.POINTER(w.DWORD)], w.BOOL),
                ('GetProcessIoCounters', [w.HANDLE, ctypes.POINTER(Io)], w.BOOL),
                ('K32GetProcessMemoryInfo', [w.HANDLE, ctypes.POINTER(Memory), w.DWORD], w.BOOL),
                ('CreateToolhelp32Snapshot', [w.DWORD, w.DWORD], w.HANDLE),
                ('Process32FirstW', [w.HANDLE, ctypes.POINTER(Entry)], w.BOOL),
                ('Process32NextW', [w.HANDLE, ctypes.POINTER(Entry)], w.BOOL),
            ):
                method = getattr(self.kernel, name)
                method.argtypes, method.restype = args, result
            self.handle = self.kernel.OpenProcess(0x1000, False, pid)
            if not self.handle:
                self._status = _status('degraded', 'process_unavailable_or_access_denied')

    @staticmethod
    def _stat(pid):
        return Path(f'/proc/{pid}/stat').read_text(encoding='utf-8').rsplit(')', 1)[1].split()

    def _times(self, handle):
        values = [self.FileTime() for _ in range(4)]
        if not handle or not self.kernel.GetProcessTimes(handle, *(ctypes.byref(v) for v in values)):
            raise PermissionError('process_times_unavailable')
        return [(v.dwHighDateTime << 32) | v.dwLowDateTime for v in values]

    def creation_time(self):
        if self.kernel is not None:
            return self._times(self.handle)[0]
        return int(self._stat(self.pid)[19])

    def descendants(self, baseline):
        parents = {}
        if self.kernel is not None:
            snapshot = self.kernel.CreateToolhelp32Snapshot(2, 0)
            if snapshot in (None, ctypes.c_void_p(-1).value):
                raise OSError('process_tree_unavailable')
            try:
                entry = self.Entry()
                entry.size = ctypes.sizeof(entry)
                ok = self.kernel.Process32FirstW(snapshot, ctypes.byref(entry))
                while ok:
                    parents[entry.pid] = entry.parent
                    ok = self.kernel.Process32NextW(snapshot, ctypes.byref(entry))
            finally:
                self.kernel.CloseHandle(snapshot)
        else:
            for path in Path('/proc').iterdir():
                if path.name.isdecimal():
                    try:
                        parents[int(path.name)] = int(self._stat(int(path.name))[1])
                    except (OSError, ValueError, IndexError):
                        continue
        children = {}
        for child, parent in parents.items():
            children.setdefault(parent, []).append(child)
        created, pending = {self.pid: baseline}, [self.pid]
        while pending:
            parent = pending.pop()
            for child in children.get(parent, ()):
                if child in created:
                    continue
                handle = None
                try:
                    if self.kernel is not None:
                        handle = self.kernel.OpenProcess(0x1000, False, child)
                        birth = self._times(handle)[0]
                    else:
                        birth = int(self._stat(child)[19])
                    if birth < created[parent]:
                        continue
                    created[child] = birth
                    pending.append(child)
                except (OSError, ValueError, IndexError):
                    continue
                finally:
                    if handle:
                        self.kernel.CloseHandle(handle)
        return set(created)

    def sample(self, ts_ms):
        cpu, read, written, rss, exit_code = 0.0, 0, 0, None, None
        missing = []
        if self.kernel is not None:
            from ctypes import wintypes as w
            values = self._times(self.handle)
            cpu = sum(values[2:]) / 10000
            code = w.DWORD()
            if not self.kernel.GetExitCodeProcess(self.handle, ctypes.byref(code)):
                raise OSError('exit_status_unavailable')
            alive = code.value == 259
            exit_code = None if alive else code.value
            io, memory = self.Io(), self.Memory()
            memory.cb = ctypes.sizeof(memory)
            if self.kernel.GetProcessIoCounters(self.handle, ctypes.byref(io)):
                read, written = io.read, io.write
            else:
                missing.append('io')
            if self.kernel.K32GetProcessMemoryInfo(self.handle, ctypes.byref(memory), memory.cb):
                rss = memory.rss
            else:
                missing.append('rss')
        else:
            values = self._stat(self.pid)
            alive = values[0] not in {'Z', 'X'}
            cpu = (int(values[11]) + int(values[12])) * 1000 / os.sysconf('SC_CLK_TCK')
            if not alive and len(values) > 49:
                exit_code = os.waitstatus_to_exitcode(int(values[49]))
            try:
                rss = int(Path(f'/proc/{self.pid}/statm').read_text(encoding='utf-8').split()[1]) * os.sysconf('SC_PAGE_SIZE')
            except (OSError, ValueError, IndexError):
                missing.append('rss')
            try:
                io = dict(line.split(':', 1) for line in
                          Path(f'/proc/{self.pid}/io').read_text(encoding='utf-8').splitlines())
                read, written = int(io['read_bytes']), int(io['write_bytes'])
            except (OSError, ValueError, KeyError):
                missing.append('io')
        self._status = _status('degraded', 'unavailable: ' + ','.join(missing)) if missing else _status('active')
        return ProcessPulseSample(ts_ms, self.pid, alive, 0, cpu, read, written, exit_code, rss)

    def window(self, pids):
        if self.kernel is None:
            raise OSError('win32_unavailable')
        from ctypes import wintypes as w
        user = ctypes.WinDLL('user32', use_last_error=True)
        callback_type = ctypes.WINFUNCTYPE(w.BOOL, w.HWND, w.LPARAM)
        for name, args, result in (
            ('EnumWindows', [callback_type, w.LPARAM], w.BOOL),
            ('GetWindowThreadProcessId', [w.HWND, ctypes.POINTER(w.DWORD)], w.DWORD),
            ('IsWindowVisible', [w.HWND], w.BOOL), ('IsHungAppWindow', [w.HWND], w.BOOL),
            ('GetWindowTextW', [w.HWND, w.LPWSTR, ctypes.c_int], ctypes.c_int),
        ):
            method = getattr(user, name)
            method.argtypes, method.restype = args, result
        windows = []

        @callback_type
        def visit(hwnd, _):
            owner = w.DWORD()
            user.GetWindowThreadProcessId(hwnd, ctypes.byref(owner))
            # 自身窗口的 GetWindowText 可能触发宿主窗口过程，跳过以保持无头采样。
            if owner.value in pids and owner.value != os.getpid() and user.IsWindowVisible(hwnd):
                text = ctypes.create_unicode_buffer(1024)
                user.GetWindowTextW(hwnd, text, len(text))
                windows.append((not bool(user.IsHungAppWindow(hwnd)), text.value))
            return True

        if not user.EnumWindows(visit, 0):
            raise OSError('window_enumeration_unavailable')
        return (all(ok for ok, _ in windows), windows[0][1]) if windows else (None, None)

    def network(self, pids):
        if self.kernel is None:
            raise OSError('win32_unavailable')
        from ctypes import wintypes as w
        api = ctypes.WinDLL('iphlpapi', use_last_error=True).GetExtendedTcpTable
        api.argtypes = [w.LPVOID, ctypes.POINTER(w.DWORD), w.BOOL, w.ULONG, ctypes.c_int, w.ULONG]
        api.restype = w.DWORD
        active, complete = False, True
        for family, row_size, state_offset, pid_offset in ((2, 24, 0, 20), (23, 56, 48, 52)):
            size = w.DWORD()
            result = api(None, ctypes.byref(size), False, family, 5, 0)
            buffer = None
            for _ in range(3):
                if result not in (0, 122) or not 4 <= size.value <= 16 * 1024 * 1024:
                    break
                buffer = ctypes.create_string_buffer(size.value)
                result = api(buffer, ctypes.byref(size), False, family, 5, 0)
                if result != 122:
                    break
            if result != 0 or buffer is None:
                complete = False
                continue
            raw = buffer.raw
            count = int.from_bytes(raw[:4], 'little')
            if 4 + count * row_size > len(raw):
                complete = False
                continue
            for index in range(count):
                start = 4 + index * row_size
                state = int.from_bytes(raw[start + state_offset:start + state_offset + 4], 'little')
                owner = int.from_bytes(raw[start + pid_offset:start + pid_offset + 4], 'little')
                active |= owner in pids and state in (3, 5)
        if not complete:
            raise OSError('tcp_table_unavailable')
        return bool(active)

    def capability_status(self):
        return self._status.copy()

    def close(self):
        if self.handle:
            self.kernel.CloseHandle(self.handle)
            self.handle = None


class PidAttachSource(_ContextSource):
    """只读 PID 源；probe 注入遵循 _NativePidProbe 的窄后端接口。"""

    tier = SourceCapabilityTier.REQUIRED

    def __init__(self, pid: int, *, enable_recommended: bool = True, probe=None,
                 sanitizer: SignalSanitizer | None = None):
        _positive(pid, 'pid')
        self.pid, self.enable_recommended = pid, enable_recommended
        self.sanitizer = sanitizer or SignalSanitizer()
        self.probe = probe if probe is not None else _NativePidProbe(pid)
        self._closed, self._exited = False, False
        self._last = ProcessPulseSample(0, pid, False, 0, 0, 0, 0)
        self._caps = {'required': {'process': _status('active')}, 'recommended': {
            name: _status('active' if enable_recommended else 'disabled',
                          None if enable_recommended else 'disabled_by_caller')
            for name in ('window', 'network')}}
        try:
            self._creation_time = self.probe.creation_time()
            if self._creation_time is None:
                raise OSError('creation_time_unavailable')
        except (OSError, ValueError, IndexError):
            self._creation_time = None
            self._caps['required']['process'] = _status('degraded', 'identity_unavailable')
            if enable_recommended:
                self._caps['recommended'] = {
                    name: _status('degraded', 'identity_unavailable') for name in ('window', 'network')}

    def _inactive(self, ts_ms):
        self._last = replace(self._last, ts_ms=ts_ms, alive=False, child_count=0,
                             net_active=None, window_responding=None, window_title=None)
        return (self._last,)

    def poll(self, ts_ms):
        if self._closed:
            raise ValueError('采集源已关闭')
        if self._creation_time is None or self._exited:
            return self._inactive(ts_ms)
        try:
            if self.probe.creation_time() != self._creation_time:
                self._exited = True
                self._caps['required']['process'] = _status('degraded', 'pid_identity_changed')
                return self._inactive(ts_ms)
            sample = self.probe.sample(ts_ms)
            self._caps['required']['process'] = self.probe.capability_status()
            pids = {self.pid}
            if sample.alive:
                try:
                    pids = self.probe.descendants(self._creation_time)
                    self._caps['required'].pop('children', None)
                except (OSError, ValueError, IndexError):
                    self._caps['required']['children'] = _status('degraded', 'process_tree_unavailable')
            sample = replace(sample, child_count=max(0, len(pids) - 1),
                             net_active=None, window_responding=None, window_title=None)
            if self.enable_recommended and sample.alive:
                for name in ('window', 'network'):
                    try:
                        if name == 'window':
                            responding, title = self.probe.window(pids)
                            sample = replace(sample, window_responding=responding, window_title=(
                                self.sanitizer.sanitize_text(title) if title is not None else None))
                        else:
                            sample = replace(sample, net_active=self.probe.network(pids))
                        self._caps['recommended'][name] = _status('active')
                    except (OSError, AttributeError):
                        self._caps['recommended'][name] = _status('degraded', 'unsupported_or_access_denied')
            # Linux 的路径会随 PID 复用改变，末端再次复核，整帧丢弃。
            if self.probe.creation_time() != self._creation_time:
                self._exited = True
                self._caps['required']['process'] = _status('degraded', 'pid_identity_changed')
                return self._inactive(ts_ms)
            self._last = sample
            self._exited = not sample.alive
            if self._exited and sample.exit_code is None:
                self._caps['required']['process'] = _status('degraded', 'exit_status_unavailable')
            return (sample,)
        except (OSError, ValueError, IndexError):
            self._caps['required']['process'] = _status('degraded', 'process_unavailable_or_access_denied')
            return self._inactive(ts_ms)

    def capability_status(self):
        return {group: {name: value.copy() for name, value in items.items()}
                for group, items in self._caps.items()}

    def close(self):
        if not self._closed:
            self._closed = True
            self.probe.close()


class FileTailSource(_ContextSource):
    tier = SourceCapabilityTier.REQUIRED

    def __init__(self, log_path: str | Path, *, stream: str = 'file', from_end: bool = False,
                 max_line_bytes: int = 16384, max_read_bytes: int = 262144,
                 sanitizer: SignalSanitizer | None = None):
        self.path = Path(log_path)
        if self.path.suffix.lower() not in {'.log', '.txt', '.jsonl', '.json', '.out', '.err', '.csv'}:
            raise ValueError('仅允许明文日志后缀')
        _positive(max_line_bytes, 'max_line_bytes')
        _positive(max_read_bytes, 'max_read_bytes')
        self.stream, self.from_end = stream, from_end
        self.max_line_bytes, self.max_read_bytes = max_line_bytes, max_read_bytes
        self.sanitizer = sanitizer or SignalSanitizer()
        self.offset, self._identity = 0, None
        self._pending = bytearray()
        self._cr, self._closed, self._binary = False, False, False
        self._status = _status('waiting', 'file_not_created')

    def poll(self, ts_ms):
        if self._closed:
            raise ValueError('采集源已关闭')
        if self._binary:
            raise ValueError('拒绝含空字节的二进制日志')
        try:
            if not stat.S_ISREG(self.path.stat().st_mode):
                raise OSError('regular_log_file_required')
            # O_NONBLOCK 避免检查后文件被换成 FIFO 时阻塞；fstat 再验证实际句柄。
            descriptor = os.open(self.path, os.O_RDONLY | getattr(os, 'O_BINARY', 0)
                                 | getattr(os, 'O_NONBLOCK', 0))
            with os.fdopen(descriptor, 'rb') as handle:
                info = os.fstat(handle.fileno())
                if not stat.S_ISREG(info.st_mode):
                    raise OSError('regular_log_file_required')
                identity = info.st_dev, info.st_ino
                if identity != self._identity or info.st_size < self.offset:
                    self.offset = info.st_size if self.from_end and self._identity is None else 0
                    self._pending.clear()
                    self._cr = False
                    self._identity = identity
                handle.seek(self.offset)
                data = handle.read(self.max_read_bytes)
                if b'\x00' in data:
                    self._binary = True
                    self._pending.clear()
                    self._status = _status('disabled', 'binary_data_rejected')
                    raise ValueError('拒绝含空字节的二进制日志')
                self.offset += len(data)
        except FileNotFoundError:
            self._status = _status('waiting', 'file_not_created')
            return ()
        except OSError:
            self._status = _status('degraded', 'file_unavailable_or_access_denied')
            return ()
        events = []

        def emit(carriage):
            text = bytes(self._pending).decode('utf-8-sig', errors='replace')
            text = self.sanitizer.sanitize_text(text)
            events.append(LogLineEvent(ts_ms, self.sanitizer.sanitize_text(self.stream), text,
                                       'file', carriage))
            self._pending.clear()

        for value in data:
            if self._cr:
                emit(value != 10)
                self._cr = False
                if value == 10:
                    continue
            if value == 13:
                self._cr = True
            elif value == 10:
                emit(False)
            elif len(self._pending) < self.max_line_bytes:
                self._pending.append(value)
        if not data and self._cr:
            emit(True)
            self._cr = False
        elif not data and self._pending:
            try:
                candidate = bytes(self._pending).decode('utf-8')
            except UnicodeDecodeError:
                candidate = None
            if candidate and _looks_like_prompt(candidate):
                emit(False)
        self._status = _status('active')
        return tuple(events)

    def capability_status(self):
        return self._status.copy()

    def close(self):
        self._closed = True
        self._pending.clear()


@dataclass(frozen=True, slots=True)
class SignalFactPacket:
    ts_ms: int
    phase: SignalPhase
    quiet_ms: int
    net_waiting: bool
    prompt_detected: bool
    settled_at_ms: int | None
    vitals: dict[str, Any] | None
    sketch: str
    top_templates: tuple[dict[str, Any], ...]
    capabilities: dict[str, Any]
    spike: int = 0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def observed_process_signal(prediction, pulse, *, unavailable=False, error_pending=False):
    """Reconcile a live observation with process evidence, without changing offline replay."""
    phase, settled = prediction.final_phase, prediction.settled_at_ms
    sketch = prediction.cold_start_sketch
    if unavailable or (pulse is not None and not pulse.alive and pulse.exit_code is None):
        phase, settled = SignalPhase.STALLED_DRIFT, None
    elif pulse is not None and not pulse.alive and phase == SignalPhase.BLOCKED_YIELD:
        # A closed process cannot be waiting on stdin. Keep unresolved failures.
        if pulse.exit_code == 0 and not error_pending:
            phase, settled = SignalPhase.SETTLED_DONE, pulse.ts_ms
        else:
            phase, settled = SignalPhase.STALLED_DRIFT, None
    if phase != prediction.final_phase and sketch.startswith(f'phase={prediction.final_phase};'):
        sketch = f'phase={phase};' + sketch.partition(';')[2]
    return phase, settled, sketch


class LiveSignalSession(_ContextSource):
    def __init__(self, *, pid: int | None = None, log_paths: Sequence[str | Path] = (),
                 extra_sources: Sequence[SignalSourceProtocol] = (), enable_recommended: bool = True,
                 from_end: bool = False, window_size: int = 1024, sample_limit: int = 16,
                 top_k: int = 5, long_lived: bool = True, detector: JointSignalDetector | None = None,
                 pid_source: SignalSourceProtocol | None = None, sanitizer: SignalSanitizer | None = None,
                 quiet_ms: int | None = None):
        if pid is None and not log_paths and not extra_sources and pid_source is None:
            raise ValueError('至少提供一个 PID、日志或外部采集源')
        _positive(window_size, 'window_size')
        _positive(sample_limit, 'sample_limit', minimum=0)
        _positive(top_k, 'top_k', minimum=0)
        if quiet_ms is not None:
            _positive(quiet_ms, 'quiet_ms')
        self.sanitizer = sanitizer or SignalSanitizer()
        self.top_k, self._closed = top_k, False
        self._sources = []
        self._times = deque(maxlen=window_size)
        self._start = time.monotonic()
        self._ts_ms, self._pulse = 0, None
        try:
            if pid_source is not None:
                self._sources.append(pid_source)
            elif pid is not None:
                self._sources.append(PidAttachSource(pid, enable_recommended=enable_recommended,
                                                     sanitizer=self.sanitizer))
            for path in log_paths:
                self._sources.append(FileTailSource(path, from_end=from_end, sanitizer=self.sanitizer))
            self._sources.extend(extra_sources)
            meta = EpisodeMeta('live', 'A', 'dual', 'process', 'text', long_lived,
                               SignalPhase.STREAMING, 0, 0, 'live_read_only')
            self.kernel = (detector if detector is not None else JointSignalDetector()).open(
                meta, window_size=window_size, sample_limit=sample_limit, quiet_ms=quiet_ms)
        except BaseException:
            self.close()
            raise

    def _clean(self, value):
        if isinstance(value, str):
            return self.sanitizer.sanitize_text(value)
        if isinstance(value, dict):
            return {self._clean(key): self._clean(item) for key, item in value.items()}
        if isinstance(value, (tuple, list)):
            return type(value)(self._clean(item) for item in value)
        return value

    def poll(self, ts_ms: int | None = None) -> SignalFactPacket:
        if self._closed:
            raise ValueError('采集会话已关闭')
        if ts_ms is None:
            ts_ms = int((time.monotonic() - self._start) * 1000)
        _positive(ts_ms, 'ts_ms', minimum=0)
        ts_ms = max(ts_ms, self._ts_ms)
        events = []
        for source in self._sources:
            for event in source.poll(ts_ms):
                if not isinstance(event, (LogLineEvent, ProcessPulseSample)):
                    raise TypeError('采集源须返回标准日志或脉冲事件')
                _positive(event.ts_ms, 'event.ts_ms', minimum=0)
                event = replace(event, ts_ms=max(self._ts_ms, event.ts_ms))
                if isinstance(event, LogLineEvent):
                    event = replace(event, raw_line=self._clean(event.raw_line), stream=self._clean(event.stream),
                                    source_id=self._clean(event.source_id))
                elif event.window_title is not None:
                    event = replace(event, window_title=self._clean(event.window_title))
                events.append(event)
        events.sort(key=lambda event: (event.ts_ms, isinstance(event, ProcessPulseSample)))
        for event in events:
            if isinstance(event, LogLineEvent):
                self._times.append(event.ts_ms)
            else:
                # Polling still returns the latest vitals. Feed only the first
                # confirmed exit, never an unavailable probe's placeholder.
                previous = self._pulse
                if (not event.alive and previous is not None and not previous.alive
                        and previous.pid == event.pid and previous.exit_code == event.exit_code):
                    continue
                self._pulse = event
                if not event.alive and event.exit_code is None:
                    continue
            self.kernel.feed(event)
        self._ts_ms = max(ts_ms, self.kernel.ts_ms)
        prediction = self.kernel.snapshot(self._ts_ms)
        counts = Counter(prediction.template_ids)
        last_times = (dict(zip(prediction.template_ids, self._times))
                      if len(prediction.template_ids) == len(self._times) else {})
        samples = self.kernel.recent_samples() if self.top_k else {}
        extract = getattr(self.kernel.miner, 'extract', extract_template_slots)
        top = tuple({'template': label, 'count': count, 'last_ts_ms': last_times.get(label, self._ts_ms),
                     'sample_slots': asdict(extract(samples.get(label, ''), label))}
                    for label, count in counts.most_common(self.top_k))
        capabilities = {tier.value: {} for tier in SourceCapabilityTier}
        pid_degraded = False
        for index, source in enumerate(self._sources):
            status = source.capability_status()
            if isinstance(source, PidAttachSource):
                for tier, values in status.items():
                    capabilities[tier][f'pid:{source.pid}'] = values
                proc_status = status.get('required', {}).get('process', {})
                if (isinstance(proc_status, dict)
                        and proc_status.get('status') == 'degraded'
                        and proc_status.get('reason') in _PID_DEGRADED_REASONS):
                    pid_degraded = True
            else:
                capabilities[SourceCapabilityTier(source.tier).value][f'source:{index}'] = status
                if (isinstance(status, dict)
                        and status.get('status') == 'degraded'
                        and status.get('reason') in _PID_DEGRADED_REASONS):
                    pid_degraded = True
        diagnostics = getattr(self.kernel.phase, 'diagnostics', None)
        facts = diagnostics(self._ts_ms) if diagnostics else {}
        phase, settled_at_ms, sketch_raw = observed_process_signal(
            prediction, self._pulse, unavailable=pid_degraded,
            error_pending=getattr(self.kernel.phase, 'crash', True))
        prompt = bool(facts.get('prompt_detected')) and (self._pulse is None or self._pulse.alive)
        vitals = asdict(self._pulse) if self._pulse is not None else None
        if vitals is not None:
            vitals.pop('ts_ms')
        raw_spike = getattr(self.kernel.sketch, 'last_spike', None)
        if raw_spike is None:
            raw_spike = getattr(self.kernel.sketch, 'spike', None)
        if raw_spike is not None:
            spike = int(bool(raw_spike))
        else:
            header = sketch_raw.split('focus=', 1)[0]
            spike = 1 if _SKETCH_SPIKE.search(header) else 0
        sketch = self._clean(sketch_raw).encode('utf-8')[:512].decode('utf-8', errors='ignore')
        return SignalFactPacket(self._ts_ms, phase, prediction.quiet_ms,
                                prediction.net_waiting, prompt,
                                settled_at_ms, self._clean(vitals), sketch,
                                self._clean(top), self._clean(capabilities), spike)

    def close(self):
        if not self._closed:
            self._closed = True
            try:
                first_error = None
                for source in self._sources:
                    try:
                        source.close()
                    except Exception as exc:
                        if first_error is None:
                            first_error = exc
                if first_error is not None:
                    raise first_error
            finally:
                self._sources.clear()


def capture_signal_snapshot(*, pid=None, log_paths=(), extra_sources=(), enable_recommended=True,
                            from_end=False, duration_sec: float = 0.0, interval_ms: int = 100,
                            window_size: int = 1024, sample_limit: int = 16, top_k: int = 5,
                            detector=None, pid_source=None) -> SignalFactPacket:
    if type(duration_sec) not in (int, float) or not math.isfinite(duration_sec) or duration_sec < 0:
        raise ValueError('duration_sec 须为非负有限数')
    _positive(interval_ms, 'interval_ms')
    session = LiveSignalSession(pid=pid, log_paths=log_paths, extra_sources=extra_sources,
                                enable_recommended=enable_recommended, from_end=from_end,
                                window_size=window_size, sample_limit=sample_limit, top_k=top_k,
                                detector=detector, pid_source=pid_source)
    try:
        deadline = time.monotonic() + duration_sec
        while True:
            packet = session.poll()
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return packet
            time.sleep(min(interval_ms / 1000, remaining))
    finally:
        session.close()
