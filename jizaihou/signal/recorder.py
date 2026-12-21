"""零依赖进程生命体征与原始日志双轨录制器，仅访问显式指定的日志。"""

from __future__ import annotations

import codecs
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import replace
from datetime import datetime, timedelta, timezone
import json
import math
import os
from pathlib import Path
import queue
import re
import signal
import subprocess
import threading
import time
from typing import Any, Protocol

from .sanitizer import SignalSanitizer
from .schema import (
    EpisodeBundle, EpisodeMeta, EpisodeTruth, LogLineEvent, ProcessPulseSample,
    SignalPhase, save_episode_bundle, validate_episode_bundle,
)


class ProcessVitalProbe(Protocol):
    def sample(self, pid: int, ts_ms: int) -> ProcessPulseSample: ...


class NativeProcessVitalProbe:
    """Win32 原生计数器或 Linux /proc；受限、退出时返回可用的部分数据。"""

    def __init__(self) -> None:
        self._kernel = None
        if os.name == "nt":
            import ctypes
            from ctypes import wintypes

            class IoCounters(ctypes.Structure):
                _fields_ = [(name, ctypes.c_ulonglong) for name in (
                    "read_ops", "write_ops", "other_ops", "read_bytes", "write_bytes", "other_bytes",
                )]

            class ProcessEntry(ctypes.Structure):
                _fields_ = [
                    ("dwSize", wintypes.DWORD), ("cntUsage", wintypes.DWORD),
                    ("th32ProcessID", wintypes.DWORD), ("th32DefaultHeapID", ctypes.c_size_t),
                    ("th32ModuleID", wintypes.DWORD), ("cntThreads", wintypes.DWORD),
                    ("th32ParentProcessID", wintypes.DWORD), ("pcPriClassBase", wintypes.LONG),
                    ("dwFlags", wintypes.DWORD), ("szExeFile", wintypes.WCHAR * 260),
                ]

            self._io_type, self._entry_type, self._filetime_type = IoCounters, ProcessEntry, wintypes.FILETIME
            kernel = ctypes.WinDLL("kernel32", use_last_error=True)
            signatures = {
                "OpenProcess": ([wintypes.DWORD, wintypes.BOOL, wintypes.DWORD], wintypes.HANDLE),
                "CloseHandle": ([wintypes.HANDLE], wintypes.BOOL),
                "GetExitCodeProcess": ([wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)], wintypes.BOOL),
                "GetProcessTimes": ([wintypes.HANDLE] + [ctypes.POINTER(wintypes.FILETIME)] * 4, wintypes.BOOL),
                "GetProcessIoCounters": ([wintypes.HANDLE, ctypes.POINTER(IoCounters)], wintypes.BOOL),
                "CreateToolhelp32Snapshot": ([wintypes.DWORD, wintypes.DWORD], wintypes.HANDLE),
                "Process32FirstW": ([wintypes.HANDLE, ctypes.POINTER(ProcessEntry)], wintypes.BOOL),
                "Process32NextW": ([wintypes.HANDLE, ctypes.POINTER(ProcessEntry)], wintypes.BOOL),
                "TerminateProcess": ([wintypes.HANDLE, wintypes.UINT], wintypes.BOOL),
                "CreateJobObjectW": ([wintypes.LPVOID, wintypes.LPCWSTR], wintypes.HANDLE),
                "AssignProcessToJobObject": ([wintypes.HANDLE, wintypes.HANDLE], wintypes.BOOL),
                "TerminateJobObject": ([wintypes.HANDLE, wintypes.UINT], wintypes.BOOL),
            }
            for name, (args, result) in signatures.items():
                method = getattr(kernel, name)
                method.argtypes, method.restype = args, result
            self._kernel = kernel

    def _handle_creation_time(self, handle: int) -> int | None:
        if self._kernel is None or not handle:
            return None
        import ctypes

        times = [self._filetime_type() for _ in range(4)]
        if not self._kernel.GetProcessTimes(handle, *(ctypes.byref(t) for t in times)):
            return None
        return (times[0].dwHighDateTime << 32) | times[0].dwLowDateTime

    def _creation_time(self, pid: int) -> int | None:
        if type(pid) is not int or pid <= 0:
            return None
        if self._kernel is not None:
            handle = self._kernel.OpenProcess(0x1000, False, pid)
            if not handle:
                return None
            try:
                return self._handle_creation_time(handle)
            finally:
                self._kernel.CloseHandle(handle)
        try:
            fields = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
            return int(fields[19])
        except (OSError, ValueError, IndexError):
            return None

    def _parents(self) -> dict[int, int]:
        parents: dict[int, int] = {}
        if self._kernel is not None:
            import ctypes

            kernel = self._kernel
            handle = kernel.CreateToolhelp32Snapshot(2, 0)
            if handle in (None, ctypes.c_void_p(-1).value):
                return parents
            try:
                entry = self._entry_type()
                entry.dwSize = ctypes.sizeof(entry)
                success = kernel.Process32FirstW(handle, ctypes.byref(entry))
                while success:
                    parents[entry.th32ProcessID] = entry.th32ParentProcessID
                    success = kernel.Process32NextW(handle, ctypes.byref(entry))
            finally:
                kernel.CloseHandle(handle)
        else:
            try:
                for entry in Path("/proc").iterdir():
                    if entry.name.isdecimal():
                        try:
                            fields = (entry / "stat").read_text().rsplit(")", 1)[1].split()
                            parents[int(entry.name)] = int(fields[1])
                        except (OSError, ValueError, IndexError):
                            continue
            except OSError:
                pass
        return parents

    def _descendants(self, pid: int) -> list[int]:
        root_created = self._creation_time(pid)
        if root_created is None:
            return []
        children: dict[int, list[int]] = {}
        for child, parent in self._parents().items():
            children.setdefault(parent, []).append(child)
        seen, pending, result = {pid}, [pid], []
        created: dict[int, int] = {pid: root_created}
        while pending:
            current = pending.pop()
            parent_created = created[current]
            for child in children.get(current, ()):
                if child in seen:
                    continue
                child_created = self._creation_time(child)
                # 防止 OS 复用旧父进程 PID 后把更早启动的无关孤儿树误判为后代。
                if child_created is None or child_created < parent_created:
                    continue
                seen.add(child)
                created[child] = child_created
                pending.append(child)
                result.append(child)
        return result

    def sample(self, pid: int, ts_ms: int) -> ProcessPulseSample:
        if type(pid) is not int or pid <= 0:
            raise ValueError("pid 必须是正整数")
        alive, cpu, read, written, exit_code = False, 0.0, 0, 0, None
        if self._kernel is not None:
            import ctypes
            from ctypes import wintypes

            kernel = self._kernel
            handle = kernel.OpenProcess(0x1000, False, pid)
            if handle:
                try:
                    code = wintypes.DWORD()
                    if kernel.GetExitCodeProcess(handle, ctypes.byref(code)):
                        alive = code.value == 259
                        exit_code = None if alive else code.value
                    times = [wintypes.FILETIME() for _ in range(4)]
                    if kernel.GetProcessTimes(handle, *(ctypes.byref(t) for t in times)):
                        cpu = sum((t.dwHighDateTime << 32) | t.dwLowDateTime for t in times[2:]) / 10000
                    counters = self._io_type()
                    if kernel.GetProcessIoCounters(handle, ctypes.byref(counters)):
                        read, written = counters.read_bytes, counters.write_bytes
                finally:
                    kernel.CloseHandle(handle)
            elif ctypes.get_last_error() == 5:
                alive = pid in self._parents()
        else:
            try:
                fields = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
                alive = fields[0] not in {"Z", "X"}
                cpu = (int(fields[11]) + int(fields[12])) * 1000 / os.sysconf("SC_CLK_TCK")
            except FileNotFoundError:
                if not Path("/proc").is_dir():
                    alive = self._posix_alive(pid)
            except (OSError, ValueError, IndexError, AttributeError):
                alive = self._posix_alive(pid)
            try:
                values = dict(line.split(":", 1) for line in Path(f"/proc/{pid}/io").read_text().splitlines())
                read, written = int(values.get("read_bytes", 0)), int(values.get("write_bytes", 0))
            except (OSError, ValueError):
                pass
        return ProcessPulseSample(ts_ms, pid, alive, len(self._descendants(pid)), cpu, read, written, exit_code)

    @staticmethod
    def _posix_alive(pid: int) -> bool:
        try:
            os.kill(pid, 0)
            return True
        except PermissionError:
            return True
        except OSError:
            return False


class _LogFrames:
    """增量 UTF-8 解码；跨块 CRLF 为一个事件，单独 CR 为进度帧。"""

    def __init__(self, *, errors: str = "replace") -> None:
        self._decoder = codecs.getincrementaldecoder("utf-8-sig")(errors=errors)
        self._pending = ""

    def feed(self, data: bytes = b"", *, final: bool = False) -> Iterator[tuple[str, bool]]:
        self._pending += self._decoder.decode(data, final=final)
        start, position = 0, 0
        text = self._pending
        while position < len(text):
            char = text[position]
            if char not in "\r\n":
                position += 1
                continue
            if char == "\r" and position + 1 == len(text) and not final:
                break
            end = position + 1
            carriage = char == "\r" and (end == len(text) or text[end] != "\n")
            if char == "\r" and not carriage:
                end += 1
            yield text[start:end], carriage
            start = position = end
        self._pending = text[start:]
        if final and self._pending:
            yield self._pending, False
            self._pending = ""


_ISO_PREFIX = re.compile(
    r"^\s*\[?(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}"
    r"(?:[.,]\d{1,6})?(?:Z|[+-]\d{2}:?\d{2})?)(?=\s|\]|$)"
)


def _log_time(line: str) -> tuple[str, int] | None:
    """Accept explicit clocks only. Never guess the unit of a bare number."""
    if line.lstrip().startswith("{"):
        try:
            data = json.loads(line)
        except (ValueError, RecursionError):
            return None
        ms = data.get("ts_ms")
        if type(ms) is int and ms >= 0:
            return "ts_ms", ms
        line = data.get("timestamp")
        if not isinstance(line, str):
            return None
    match = _ISO_PREFIX.match(line)
    if not match:
        return None
    try:
        stamp = datetime.fromisoformat(match[1])
    except ValueError:
        return None
    zone = timezone.utc if stamp.tzinfo is not None else None
    delta = stamp - datetime(1970, 1, 1, tzinfo=zone)
    return ("iso8601" if zone else "iso8601_local"), delta // timedelta(milliseconds=1)


def _import_clock(logs: list[LogLineEvent]) -> str:
    # Preserve the entire ordinal timeline if any timestamp is missing,
    # ambiguous or out of order. Never mix line numbers with elapsed time.
    basis = "ordinal"
    times = []
    for log in logs:
        point = _log_time(log.raw_line)
        if point is None or (times and (point[0] != basis or point[1] < times[-1])):
            return "ordinal"
        basis, ms = point
        times.append(ms)
    for i, ms in enumerate(times):
        logs[i] = replace(logs[i], ts_ms=ms - times[0])
    return basis


class ScopeFlightRecorder:
    """按块读取两个输出流；无 stdin_text 时保留打开的 stdin 以观测等待输入。"""

    def __init__(self, probe: ProcessVitalProbe | None = None,
                 sanitizer: SignalSanitizer | None = None) -> None:
        self.probe = probe if probe is not None else NativeProcessVitalProbe()
        self.sanitizer = sanitizer if sanitizer is not None else SignalSanitizer()

    @staticmethod
    def _episode_id(value: str) -> None:
        if not isinstance(value, str) or not value.strip() or value in {".", ".."} or any(
            char in value for char in '/\\:*?"<>|\x00'
        ):
            raise ValueError("episode_id 必须是可安全保存的单个文件名")

    def _finish(self, bundle: EpisodeBundle, out_dir: str | Path | None) -> EpisodeBundle:
        bundle = self.sanitizer.sanitize_bundle(bundle)
        errors = validate_episode_bundle(bundle)
        if errors:
            raise ValueError("无效录制结果：" + "; ".join(errors))
        if out_dir is not None:
            self._episode_id(bundle.meta.episode_id)
            save_episode_bundle(bundle, Path(out_dir) / (bundle.meta.episode_id + ".json"))
        return bundle

    @staticmethod
    def _truth(phase: SignalPhase, exit_code: int | None, duration_ms: int,
               extra_truth: Mapping[str, Any] | None, *, timed_out: bool = False) -> EpisodeTruth:
        extra = dict(extra_truth or {})
        variables = dict(extra.pop("key_variables", None) or {})
        if timed_out:
            variables["timed_out"] = True
        return EpisodeTruth(
            final_phase=phase, exit_code=exit_code,
            settled_at_ms=extra.pop("settled_at_ms", duration_ms if phase == SignalPhase.SETTLED_DONE else None),
            blocked_at_ms=extra.pop("blocked_at_ms", duration_ms if phase == SignalPhase.BLOCKED_YIELD else None),
            deep_compute_windows=tuple(tuple(window) for window in extra.pop("deep_compute_windows", ())),
            template_ground_truth=extra.pop("template_ground_truth", None),
            key_variables=(variables | extra) or None,
        )

    @staticmethod
    def _attach_job(process: subprocess.Popen, native: NativeProcessVitalProbe) -> int | None:
        if os.name != "nt" or native._kernel is None:
            return None
        proc_handle = getattr(process, "_handle", None)
        if not proc_handle:
            return None
        kernel = native._kernel
        job = kernel.CreateJobObjectW(None, None)
        if not job:
            return None
        if not kernel.AssignProcessToJobObject(job, int(proc_handle)):
            kernel.CloseHandle(job)
            return None
        return job

    @staticmethod
    def _stop(
        process: subprocess.Popen,
        native: NativeProcessVitalProbe,
        *,
        job: int | None = None,
        root_created: int | None = None,
    ) -> None:
        if os.name == "nt":
            kernel = native._kernel
            terminated_by_job = bool(job and kernel is not None and kernel.TerminateJobObject(job, 1))
            if not terminated_by_job and kernel is not None:
                min_created = root_created if root_created is not None else native._creation_time(process.pid)
                if min_created is not None:
                    for pid in reversed(native._descendants(process.pid)):
                        # 同一内核句柄上复核 CreationTime，彻底消除 PID 复用 TOCTOU 误杀。
                        handle = kernel.OpenProcess(0x1001, False, pid)
                        if handle:
                            try:
                                child_created = native._handle_creation_time(handle)
                                if child_created is not None and child_created >= min_created:
                                    kernel.TerminateProcess(handle, 1)
                            finally:
                                kernel.CloseHandle(handle)
            if process.poll() is None:
                process.terminate()
        else:
            try:
                os.killpg(process.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass

    def record_command(
        self, argv: Sequence[str], *, episode_id: str, tier: str | int, track: str,
        software: str, log_format: str, out_dir: str | Path | None = None,
        sample_interval_ms: int = 50, timeout_sec: float = 30.0,
        stdin_text: str | None = None, expected_phase: SignalPhase | str | None = None,
        extra_truth: Mapping[str, Any] | None = None,
    ) -> EpisodeBundle:
        self._episode_id(episode_id)
        if isinstance(argv, (str, bytes)) or not argv:
            raise ValueError("argv 必须是非空参数序列")
        if type(sample_interval_ms) is not int or sample_interval_ms <= 0:
            raise ValueError("sample_interval_ms 必须是正整数")
        if not math.isfinite(timeout_sec) or timeout_sec <= 0:
            raise ValueError("timeout_sec 必须是有限正数")
        if stdin_text is not None and not isinstance(stdin_text, str):
            raise TypeError("stdin_text 必须是字符串或 None")
        phase = SignalPhase(expected_phase) if expected_phase is not None else None
        native = self.probe if isinstance(self.probe, NativeProcessVitalProbe) else NativeProcessVitalProbe()
        started = time.monotonic()
        process = subprocess.Popen(
            list(argv), stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            bufsize=0, env=dict(os.environ, PYTHONIOENCODING="utf-8"),
            start_new_session=os.name != "nt",
            creationflags=subprocess.CREATE_NEW_PROCESS_GROUP if os.name == "nt" else 0,
        )
        job = self._attach_job(process, native)
        root_created = native._creation_time(process.pid)
        events: queue.Queue = queue.Queue()
        logs: list[LogLineEvent] = []
        pulses: list[ProcessPulseSample] = []
        parsers = {stream: _LogFrames() for stream in ("stdout", "stderr")}

        def elapsed() -> int:
            return max(0, int((time.monotonic() - started) * 1000))

        def reader(pipe, stream: str) -> None:
            try:
                while block := os.read(pipe.fileno(), 4096):
                    events.put((elapsed(), stream, block))
            except OSError:
                pass
            finally:
                pipe.close()
                events.put((elapsed(), stream, None))

        def writer() -> None:
            try:
                data = memoryview(stdin_text.encode("utf-8"))
                while data:
                    data = data[os.write(process.stdin.fileno(), data):]
            except (OSError, ValueError):
                pass
            finally:
                process.stdin.close()

        readers = [threading.Thread(target=reader, args=(pipe, stream), daemon=True)
                   for pipe, stream in ((process.stdout, "stdout"), (process.stderr, "stderr"))]
        for thread in readers:
            thread.start()
        input_thread = None
        if stdin_text is not None:
            input_thread = threading.Thread(target=writer, daemon=True)
            input_thread.start()

        def pulse() -> None:
            # Pipe readers can still be draining after the process has exited.
            if pulses and not pulses[-1].alive:
                return
            ts = elapsed()
            try:
                sample = self.probe.sample(process.pid, ts)
            except OSError:
                sample = ProcessPulseSample(ts, process.pid, process.poll() is None, 0, 0, 0, 0)
            previous = pulses[-1] if pulses else sample
            code = process.poll()
            pulses.append(replace(
                sample, ts_ms=ts, pid=process.pid, alive=code is None, exit_code=code,
                cpu_total_ms=max(previous.cpu_total_ms, sample.cpu_total_ms),
                io_read_bytes=max(previous.io_read_bytes, sample.io_read_bytes),
                io_write_bytes=max(previous.io_write_bytes, sample.io_write_bytes),
            ))

        timed_out, closed, next_sample = False, set(), started
        deadline = started + timeout_sec
        try:
            while process.poll() is None or len(closed) < 2:
                now = time.monotonic()
                if now >= next_sample:
                    pulse()
                    next_sample = time.monotonic() + sample_interval_ms / 1000
                if now >= deadline:
                    timed_out = True
                    self._stop(process, native, job=job, root_created=root_created)
                    try:
                        process.wait(timeout=0.2)
                    except subprocess.TimeoutExpired:
                        process.kill()
                    if os.name != "nt":
                        # 包括忽略 SIGTERM、仍持有输出管道的后代。
                        try:
                            os.killpg(process.pid, signal.SIGKILL)
                        except ProcessLookupError:
                            pass
                    deadline = float("inf")
                    stop_deadline = time.monotonic() + 0.5
                if timed_out and time.monotonic() >= stop_deadline:
                    break
                wait = min(0.02, max(0, next_sample - time.monotonic()))
                try:
                    ts, stream, data = events.get(timeout=wait)
                except queue.Empty:
                    continue
                for line, carriage in parsers[stream].feed(data or b"", final=data is None):
                    logs.append(LogLineEvent(ts, stream, line, is_carriage_update=carriage))
                if data is None:
                    closed.add(stream)
            process.wait(timeout=1)
            pulse()
        finally:
            if process.poll() is None:
                self._stop(process, native, job=job, root_created=root_created)
                try:
                    process.wait(timeout=0.2)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=1)
            if job and native._kernel is not None:
                native._kernel.CloseHandle(job)
            if input_thread is not None:
                input_thread.join(timeout=0.2)
            if input_thread is None or not input_thread.is_alive():
                process.stdin.close()
            for thread in readers:
                thread.join(timeout=0.2)
        logs.sort(key=lambda event: event.ts_ms)
        duration = elapsed()
        failed = timed_out or process.returncode != 0
        final_phase = phase or (SignalPhase.STALLED_DRIFT if failed else SignalPhase.SETTLED_DONE)
        # Duration includes draining and cleanup. The first observed exit does not.
        outcome_ms = pulses[-1].ts_ms if final_phase == SignalPhase.SETTLED_DONE else duration
        return self._finish(EpisodeBundle(
            EpisodeMeta(episode_id, tier, track, software, log_format, timed_out,
                        final_phase, duration, len(logs), "command"),
            tuple(pulses), tuple(logs),
            self._truth(final_phase, process.returncode, outcome_ms, extra_truth, timed_out=timed_out),
        ), out_dir)

    def ingest_log_file(
        self, log_path: str | Path, *, episode_id: str, tier: str | int, track: str,
        software: str, log_format: str, expected_phase: SignalPhase | str,
        out_dir: str | Path | None = None, max_lines: int = 2000,
        long_lived: bool = False, extra_truth: Mapping[str, Any] | None = None,
        exit_code: int | None = None,
    ) -> EpisodeBundle:
        path = Path(log_path)
        if path.suffix.lower() not in {".log", ".txt", ".jsonl", ".json", ".out", ".err", ".csv"}:
            raise ValueError("仅允许明文日志后缀；拒绝图片、音视频及其他类型")
        self._episode_id(episode_id)
        phase = SignalPhase(expected_phase)
        if type(max_lines) is not int or max_lines <= 0:
            raise ValueError("max_lines 必须是正整数")
        if exit_code is not None and type(exit_code) is not int:
            raise ValueError("exit_code 必须为整数或 None")
        parser = _LogFrames(errors="strict")
        logs: list[LogLineEvent] = []
        with path.open("rb") as handle:
            while len(logs) < max_lines:
                block = handle.read(4096)
                if b"\x00" in block:
                    raise ValueError("日志含二进制 NUL，拒绝导入")
                for line, carriage in parser.feed(block, final=not block):
                    logs.append(LogLineEvent(len(logs), "file", line, "import", carriage))
                    if len(logs) >= max_lines:
                        break
                if not block:
                    break
        basis = _import_clock(logs)
        duration = logs[-1].ts_ms if logs else 0
        truth = self._truth(phase, exit_code, duration, {**(extra_truth or {}), "time_basis": basis})
        return self._finish(EpisodeBundle(
            EpisodeMeta(episode_id, tier, track, software, log_format, long_lived, phase,
                        duration, len(logs), "log_file"),
            (), tuple(logs), truth,
        ), out_dir)
