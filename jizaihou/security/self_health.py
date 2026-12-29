"""Read-only self-health telemetry and opt-in top resource process radar (pure stdlib)."""

from __future__ import annotations

from datetime import UTC, datetime
import json
import math
import os
from pathlib import Path
import stat
import subprocess
import sys
import threading
import time
from typing import Any, Callable, Mapping, Sequence

from jizaihou.core.storage import resolve_jizai_home

DEFAULT_WAL_WARNING_BYTES = 32 * 1024 * 1024  # 32 MiB
DEFAULT_RSS_WARNING_BYTES = 512 * 1024 * 1024  # 512 MiB
DEFAULT_THREAD_WARNING_COUNT = 64

HIGH_CPU_PERCENT_THRESHOLD = 80.0
HIGH_CPU_SEC_THRESHOLD = 600.0
HIGH_RSS_BYTES_THRESHOLD = 1024 * 1024 * 1024  # 1 GiB
HIGH_IO_BYTES_THRESHOLD = 512 * 1024 * 1024  # 512 MiB


def _utc_now() -> str:
    return datetime.now(UTC).isoformat()


def _is_symlink_or_junction(path: Path) -> bool:
    if path.is_symlink():
        return True
    is_junction = getattr(path, "is_junction", None)
    return bool(is_junction()) if callable(is_junction) else False


def _regular_file_size(path: Path | None) -> int:
    if path is None:
        return 0
    try:
        if _is_symlink_or_junction(path):
            return 0
        st = os.lstat(path)
        return int(st.st_size) if stat.S_ISREG(st.st_mode) else 0
    except OSError:
        return 0


def _read_self_rss_bytes() -> int | None:
    """Read current process resident memory safely without inspecting any other process."""
    if os.name == "nt":
        try:
            import ctypes
            from ctypes import wintypes

            class _ProcessMemoryCounters(ctypes.Structure):
                _fields_ = [
                    ("cb", wintypes.DWORD),
                    ("PageFaultCount", wintypes.DWORD),
                    ("PeakWorkingSetSize", ctypes.c_size_t),
                    ("WorkingSetSize", ctypes.c_size_t),
                    ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                    ("PagefileUsage", ctypes.c_size_t),
                    ("PeakPagefileUsage", ctypes.c_size_t),
                ]

            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            kernel32.GetCurrentProcess.argtypes = ()
            kernel32.GetCurrentProcess.restype = wintypes.HANDLE
            get_mem = getattr(kernel32, "K32GetProcessMemoryInfo", None)
            if get_mem is None:
                psapi = ctypes.WinDLL("psapi", use_last_error=True)
                get_mem = psapi.GetProcessMemoryInfo
            get_mem.argtypes = (
                wintypes.HANDLE,
                ctypes.POINTER(_ProcessMemoryCounters),
                wintypes.DWORD,
            )
            get_mem.restype = wintypes.BOOL
            counters = _ProcessMemoryCounters()
            counters.cb = ctypes.sizeof(counters)
            handle = kernel32.GetCurrentProcess()
            if get_mem(handle, ctypes.byref(counters), counters.cb):
                return int(counters.WorkingSetSize)
        except Exception:
            return None
        return None

    # Linux /proc/self/status -> VmRSS
    try:
        status_path = Path("/proc/self/status")
        if status_path.is_file():
            for line in status_path.read_text(encoding="utf-8", errors="ignore").splitlines():
                if line.startswith("VmRSS:"):
                    parts = line.split()
                    if len(parts) >= 2 and parts[1].isdigit():
                        return int(parts[1]) * 1024
    except OSError:
        pass

    # POSIX fallback via resource.getrusage (self only)
    try:
        import resource

        usage = resource.getrusage(resource.RUSAGE_SELF)
        rss = int(usage.ru_maxrss)
        if rss > 0:
            return rss if sys.platform == "darwin" else rss * 1024
    except Exception:
        pass
    return None


def collect_self_health(
    hub: Any = None,
    *,
    home: str | Path | None = None,
    active_sessions: int | Mapping[str, Any] | None = None,
    wal_warning_bytes: int = DEFAULT_WAL_WARNING_BYTES,
) -> dict[str, Any]:
    """Collect lightweight, read-only health metrics for the current jizaihou process."""
    if type(wal_warning_bytes) is not int or wal_warning_bytes < 1:
        raise ValueError("wal_warning_bytes must be a positive integer")

    normalized_sessions: int | dict[str, int]
    if active_sessions is None:
        normalized_sessions = 0
    elif type(active_sessions) is int:
        if active_sessions < 0:
            raise ValueError("active_sessions must be >= 0")
        normalized_sessions = active_sessions
    elif isinstance(active_sessions, Mapping):
        normalized_sessions = {}
        for k, v in active_sessions.items():
            if type(v) is not int or v < 0:
                raise ValueError(f"active_sessions[{k!r}] must be a non-negative integer")
            normalized_sessions[str(k)] = v
    else:
        raise TypeError("active_sessions must be None, int, or a Mapping of non-negative ints")

    db_path: Path | None = None
    db_mode = "none"
    if hub is not None:
        raw_db_path = getattr(hub, "db_path", None)
        if isinstance(raw_db_path, Path):
            db_path = raw_db_path
            db_mode = "file"
        elif isinstance(raw_db_path, str):
            if raw_db_path == ":memory:":
                db_mode = "memory"
            elif raw_db_path.strip():
                db_path = Path(raw_db_path).expanduser()
                db_mode = "file"
    elif home is not None:
        db_path = resolve_jizai_home(home) / "jizaihou.db"
        db_mode = "file"

    db_bytes = _regular_file_size(db_path)
    wal_bytes = _regular_file_size(Path(f"{db_path}-wal") if db_path is not None else None)
    shm_bytes = _regular_file_size(Path(f"{db_path}-shm") if db_path is not None else None)

    rss_bytes = _read_self_rss_bytes()
    rss_mb = round(rss_bytes / (1024 * 1024), 2) if rss_bytes is not None else None
    thread_count = int(threading.active_count())
    wal_warning = wal_bytes > wal_warning_bytes

    warnings: list[str] = []
    if wal_warning:
        wal_mb = round(wal_bytes / (1024 * 1024), 2)
        thresh_mb = round(wal_warning_bytes / (1024 * 1024), 2)
        warnings.append(
            f"WAL size ({wal_mb} MiB) exceeds {thresh_mb} MiB threshold; consider checkpointing SQLite WAL"
        )
    if rss_bytes is not None and rss_bytes > DEFAULT_RSS_WARNING_BYTES:
        warnings.append(
            f"Self RSS ({rss_mb} MiB) exceeds {DEFAULT_RSS_WARNING_BYTES // (1024 * 1024)} MiB soft threshold"
        )
    if thread_count > DEFAULT_THREAD_WARNING_COUNT:
        warnings.append(
            f"Active thread count ({thread_count}) exceeds {DEFAULT_THREAD_WARNING_COUNT} soft threshold"
        )

    return {
        "pid": os.getpid(),
        "status": "warn" if warnings else "ok",
        "rss_bytes": rss_bytes,
        "rss_mb": rss_mb,
        "thread_count": thread_count,
        "db_mode": db_mode,
        "db_bytes": db_bytes,
        "wal_bytes": wal_bytes,
        "shm_bytes": shm_bytes,
        "wal_warning": wal_warning,
        "wal_warning_threshold_bytes": wal_warning_bytes,
        "active_sessions": normalized_sessions,
        "warnings": warnings,
        "collected_at": _utc_now(),
    }


def _opt_int(value: Any) -> int | None:
    if value is None or type(value) is bool:
        return None
    if isinstance(value, int):
        return value if value >= 0 else None
    if isinstance(value, float) and math.isfinite(value) and value >= 0:
        return int(value)
    if isinstance(value, str):
        text = value.strip()
        if text.isdigit():
            return int(text)
    return None


def _opt_float(value: Any) -> float | None:
    if value is None or type(value) is bool:
        return None
    if isinstance(value, (int, float)):
        fval = float(value)
        return round(fval, 3) if math.isfinite(fval) and fval >= 0.0 else None
    if isinstance(value, str):
        try:
            fval = float(value.strip())
            return round(fval, 3) if math.isfinite(fval) and fval >= 0.0 else None
        except ValueError:
            return None
    return None


def _probe_windows_cim(timeout_sec: float) -> list[dict[str, Any]]:
    script = (
        "Get-CimInstance Win32_Process | "
        "Select-Object ProcessId,Name,WorkingSetSize,KernelModeTime,UserModeTime,"
        "ReadTransferCount,WriteTransferCount,ThreadCount | "
        "ConvertTo-Json -Compress"
    )
    cmd = [
        "powershell.exe",
        "-NoProfile",
        "-NonInteractive",
        "-Command",
        script,
    ]
    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    proc = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout_sec,
        creationflags=creationflags,
    )
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr.strip() or f"powershell exited with code {proc.returncode}")
    raw_out = proc.stdout.strip()
    if not raw_out:
        return []
    parsed = json.loads(raw_out)
    items = [parsed] if isinstance(parsed, dict) else (parsed if isinstance(parsed, list) else [])
    rows: list[dict[str, Any]] = []
    for item in items:
        if not isinstance(item, Mapping):
            continue
        pid = _opt_int(item.get("ProcessId"))
        if pid is None or pid <= 0:
            continue
        kernel_100ns = _opt_int(item.get("KernelModeTime")) or 0
        user_100ns = _opt_int(item.get("UserModeTime")) or 0
        cpu_sec = round((kernel_100ns + user_100ns) / 10_000_000.0, 3)
        read_bytes = _opt_int(item.get("ReadTransferCount"))
        write_bytes = _opt_int(item.get("WriteTransferCount"))
        io_bytes: int | None = None
        if read_bytes is not None or write_bytes is not None:
            io_bytes = (read_bytes or 0) + (write_bytes or 0)
        rows.append(
            {
                "pid": pid,
                "name": str(item.get("Name") or f"pid-{pid}"),
                "cpu_sec": cpu_sec,
                "cpu_percent": None,
                "rss_bytes": _opt_int(item.get("WorkingSetSize")),
                "io_bytes": io_bytes,
                "threads": _opt_int(item.get("ThreadCount")),
            }
        )
    return rows


def _probe_linux_procfs(deadline: float) -> list[dict[str, Any]]:
    ticks_per_sec = float(os.sysconf("SC_CLK_TCK")) if hasattr(os, "sysconf") else 100.0
    page_size = int(os.sysconf("SC_PAGE_SIZE")) if hasattr(os, "sysconf") else 4096
    rows: list[dict[str, Any]] = []
    proc_root = Path("/proc")
    if not proc_root.is_dir():
        return rows
    for entry in proc_root.iterdir():
        if time.monotonic() > deadline:
            break
        if not entry.name.isdecimal():
            continue
        pid = int(entry.name)
        try:
            stat_text = (entry / "stat").read_text(encoding="utf-8", errors="ignore")
            lpar = stat_text.find("(")
            rpar = stat_text.rfind(")")
            if lpar < 0 or rpar <= lpar:
                continue
            name = stat_text[lpar + 1 : rpar]
            fields = stat_text[rpar + 2 :].split()
            utime = int(fields[11])
            stime = int(fields[12])
            threads = int(fields[17])
            rss_pages = int(fields[21])
            cpu_sec = round((utime + stime) / max(1.0, ticks_per_sec), 3)
            rss_bytes = max(0, rss_pages * page_size)
        except (OSError, ValueError, IndexError):
            continue

        io_bytes: int | None = None
        try:
            read_b = 0
            write_b = 0
            saw_io = False
            for line in (entry / "io").read_text(encoding="utf-8", errors="ignore").splitlines():
                if line.startswith("read_bytes:"):
                    read_b = int(line.split(":", 1)[1].strip())
                    saw_io = True
                elif line.startswith("write_bytes:"):
                    write_b = int(line.split(":", 1)[1].strip())
                    saw_io = True
            if saw_io:
                io_bytes = read_b + write_b
        except (OSError, ValueError):
            io_bytes = None

        rows.append(
            {
                "pid": pid,
                "name": name,
                "cpu_sec": cpu_sec,
                "cpu_percent": None,
                "rss_bytes": rss_bytes,
                "io_bytes": io_bytes,
                "threads": threads,
            }
        )
    return rows


def _probe_posix_ps(timeout_sec: float) -> list[dict[str, Any]]:
    proc = subprocess.run(
        ["ps", "-axo", "pid=,pcpu=,rss=,comm="],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout_sec,
    )
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr.strip() or f"ps exited with code {proc.returncode}")
    rows: list[dict[str, Any]] = []
    for line in proc.stdout.splitlines():
        parts = line.strip().split(None, 3)
        if len(parts) < 4:
            continue
        pid = _opt_int(parts[0])
        if pid is None or pid <= 0:
            continue
        cpu_pct = _opt_float(parts[1])
        rss_kb = _opt_int(parts[2])
        rows.append(
            {
                "pid": pid,
                "name": parts[3].strip(),
                "cpu_sec": None,
                "cpu_percent": cpu_pct,
                "rss_bytes": rss_kb * 1024 if rss_kb is not None else None,
                "io_bytes": None,
                "threads": None,
            }
        )
    return rows


def _default_system_probe(sample_sec: float, timeout_sec: float) -> tuple[str, list[dict[str, Any]]]:
    if os.name == "nt":
        source = "win32_cim"
        first = _probe_windows_cim(timeout_sec)
        if sample_sec <= 0.0:
            return source, first
        t0 = time.monotonic()
        time.sleep(sample_sec)
        elapsed = max(0.05, time.monotonic() - t0)
        second = _probe_windows_cim(timeout_sec)
        prev_by_pid = {row["pid"]: row for row in first}
        merged: list[dict[str, Any]] = []
        for row in second:
            prev = prev_by_pid.get(row["pid"])
            updated = dict(row)
            if prev is not None and prev.get("cpu_sec") is not None and row.get("cpu_sec") is not None:
                delta_cpu = max(0.0, float(row["cpu_sec"]) - float(prev["cpu_sec"]))
                updated["cpu_percent"] = round((delta_cpu / elapsed) * 100.0, 2)
            merged.append(updated)
        return source, merged

    if Path("/proc").is_dir():
        source = "procfs"
        first = _probe_linux_procfs(time.monotonic() + timeout_sec)
        if sample_sec <= 0.0:
            return source, first
        t0 = time.monotonic()
        time.sleep(sample_sec)
        elapsed = max(0.05, time.monotonic() - t0)
        second = _probe_linux_procfs(time.monotonic() + timeout_sec)
        prev_by_pid = {row["pid"]: row for row in first}
        merged = []
        for row in second:
            prev = prev_by_pid.get(row["pid"])
            updated = dict(row)
            if prev is not None and prev.get("cpu_sec") is not None and row.get("cpu_sec") is not None:
                delta_cpu = max(0.0, float(row["cpu_sec"]) - float(prev["cpu_sec"]))
                updated["cpu_percent"] = round((delta_cpu / elapsed) * 100.0, 2)
            merged.append(updated)
        return source, merged

    return "ps", _probe_posix_ps(timeout_sec)


def _normalize_process_row(row: Mapping[str, Any], *, self_pid: int) -> dict[str, Any] | None:
    pid = _opt_int(row.get("pid") if "pid" in row else row.get("ProcessId"))
    if pid is None or pid <= 0:
        return None
    name = str(row.get("name") or row.get("Name") or f"pid-{pid}").strip() or f"pid-{pid}"
    cpu_sec = _opt_float(row.get("cpu_sec"))
    cpu_percent = _opt_float(row.get("cpu_percent"))
    rss_bytes = _opt_int(
        row.get("rss_bytes") if "rss_bytes" in row else row.get("working_set_bytes")
    )
    io_bytes = _opt_int(row.get("io_bytes"))
    if io_bytes is None:
        io_r = _opt_int(row.get("io_read_bytes"))
        io_w = _opt_int(row.get("io_write_bytes"))
        if io_r is not None or io_w is not None:
            io_bytes = (io_r or 0) + (io_w or 0)
    threads = _opt_int(row.get("threads"))

    anomalies: list[str] = []
    if (cpu_percent is not None and cpu_percent >= HIGH_CPU_PERCENT_THRESHOLD) or (
        cpu_sec is not None and cpu_sec >= HIGH_CPU_SEC_THRESHOLD
    ):
        anomalies.append("high_cpu")
    if rss_bytes is not None and rss_bytes >= HIGH_RSS_BYTES_THRESHOLD:
        anomalies.append("high_rss")
    if io_bytes is not None and io_bytes >= HIGH_IO_BYTES_THRESHOLD:
        anomalies.append("high_io")

    score = round(
        (cpu_percent or 0.0)
        + min((cpu_sec or 0.0) / 10.0, 200.0)
        + ((io_bytes or 0) / (64 * 1024 * 1024))
        + ((rss_bytes or 0) / (256 * 1024 * 1024)),
        3,
    )
    return {
        "pid": pid,
        "name": name,
        "cpu_sec": cpu_sec,
        "cpu_percent": cpu_percent,
        "rss_bytes": rss_bytes,
        "io_bytes": io_bytes,
        "threads": threads,
        "is_self": pid == self_pid,
        "anomaly_score": score,
        "anomalies": anomalies,
    }


def sample_top_resource_processes(
    *,
    limit: int = 8,
    sample_sec: float = 0.0,
    timeout_sec: float = 4.0,
    probe: Callable[[], Sequence[Mapping[str, Any]]] | None = None,
) -> dict[str, Any]:
    """Sample top CPU / I/O / memory processes read-only with strict timeout protection.

    Intended strictly for opt-in diagnostic inspection (never called by default engine.status()).
    """
    if type(limit) is not int or not 1 <= limit <= 64:
        raise ValueError("limit must be an integer in 1..64")
    if type(sample_sec) not in (int, float) or not math.isfinite(float(sample_sec)) or not 0.0 <= float(sample_sec) <= 5.0:
        raise ValueError("sample_sec must be a finite number in 0.0..5.0")
    if type(timeout_sec) not in (int, float) or not math.isfinite(float(timeout_sec)) or not 0.2 <= float(timeout_sec) <= 30.0:
        raise ValueError("timeout_sec must be a finite number in 0.2..30.0")
    if probe is not None and not callable(probe):
        raise TypeError("probe must be callable or None")

    sample_f = float(sample_sec)
    timeout_f = float(timeout_sec)
    self_pid = os.getpid()
    source = "injected_probe" if probe is not None else "system"

    try:
        if probe is not None:
            raw_rows = list(probe())
        else:
            source, raw_rows = _default_system_probe(sample_f, timeout_f)
    except subprocess.TimeoutExpired:
        return {
            "ok": False,
            "source": source,
            "sampled_at": _utc_now(),
            "sample_sec": sample_f,
            "limit": limit,
            "total_scanned": 0,
            "anomalous_count": 0,
            "processes": [],
            "error": f"process_probe_timeout ({timeout_f}s)",
        }
    except Exception as exc:
        return {
            "ok": False,
            "source": source,
            "sampled_at": _utc_now(),
            "sample_sec": sample_f,
            "limit": limit,
            "total_scanned": 0,
            "anomalous_count": 0,
            "processes": [],
            "error": str(exc),
        }

    normalized: list[dict[str, Any]] = []
    for raw in raw_rows:
        if not isinstance(raw, Mapping):
            continue
        item = _normalize_process_row(raw, self_pid=self_pid)
        if item is not None:
            normalized.append(item)

    normalized.sort(
        key=lambda item: (
            1 if item["anomalies"] else 0,
            item["anomaly_score"],
            item["cpu_percent"] or 0.0,
            item["io_bytes"] or 0,
            item["cpu_sec"] or 0.0,
            item["rss_bytes"] or 0,
            -item["pid"],
        ),
        reverse=True,
    )
    top = normalized[:limit]
    return {
        "ok": True,
        "source": source,
        "sampled_at": _utc_now(),
        "sample_sec": sample_f,
        "limit": limit,
        "total_scanned": len(normalized),
        "anomalous_count": sum(1 for item in top if item["anomalies"]),
        "processes": top,
        "error": None,
    }


__all__ = [
    "DEFAULT_RSS_WARNING_BYTES",
    "DEFAULT_THREAD_WARNING_COUNT",
    "DEFAULT_WAL_WARNING_BYTES",
    "HIGH_CPU_PERCENT_THRESHOLD",
    "HIGH_CPU_SEC_THRESHOLD",
    "HIGH_IO_BYTES_THRESHOLD",
    "HIGH_RSS_BYTES_THRESHOLD",
    "collect_self_health",
    "sample_top_resource_processes",
]
