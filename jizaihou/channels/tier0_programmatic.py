"""Tier 0 programmatic channel driver: structured text I/O and restricted argv subprocesses."""

from __future__ import annotations

import difflib
import os
from pathlib import Path
import subprocess
import tempfile
import time
from typing import Any, Iterable, Mapping, Sequence

from jizaihou.core.contracts import (
    ActionIntent,
    ActionReceipt,
    ApprovalTier,
    ChannelTier,
)

DEFAULT_MEDIA_SUFFIXES: frozenset[str] = frozenset(
    {
        ".jpg",
        ".jpeg",
        ".png",
        ".gif",
        ".webp",
        ".bmp",
        ".ico",
        ".heic",
        ".heif",
        ".avif",
        ".mp4",
        ".mkv",
        ".avi",
        ".mov",
        ".webm",
        ".flv",
        ".wmv",
        ".mp3",
        ".wav",
        ".flac",
        ".m4a",
        ".ogg",
        ".aac",
    }
)

RUNTIME_LOCKED_FILENAMES: frozenset[str] = frozenset(
    {
        "cookies",
        "history",
        "login data",
        "web data",
        "local state",
        "preferences",
        "bookmarks",
        "places.sqlite",
        "cookies.sqlite",
        "sessionstore.jsonlz4",
        "lockfile",
        "singletonlock",
        "singletoncookie",
        "singletonsocket",
        "parent.lock",
    }
)

RUNTIME_LOCKED_SUFFIXES: frozenset[str] = frozenset(
    {
        ".lock",
        ".lck",
        ".wal",
        ".shm",
        ".journal",
        ".db-wal",
        ".db-shm",
        ".db-journal",
        ".sqlite-wal",
        ".sqlite-shm",
    }
)

SUPPORTED_OPERATIONS: frozenset[str] = frozenset(
    {"read_text", "write_text_atomic", "run_argv"}
)


def is_blocked_media_path(
    path: str | os.PathLike[str],
    *,
    media_suffixes: Iterable[str] = DEFAULT_MEDIA_SUFFIXES,
) -> bool:
    """Return True if path has a binary media suffix blocked by default."""
    suffix = Path(path).suffix.lower()
    if not suffix:
        return False
    return suffix in {s.lower() for s in media_suffixes}


def is_runtime_locked_path(path: str | os.PathLike[str]) -> bool:
    """Return True if path targets a browser/app runtime-locked private state file."""
    p = Path(path)
    name_lower = p.name.lower()
    if name_lower in RUNTIME_LOCKED_FILENAMES:
        return True
    for locked_suffix in RUNTIME_LOCKED_SUFFIXES:
        if name_lower.endswith(locked_suffix):
            return True
    return False


def _evaluate_duck_guard(
    intent: ActionIntent,
    guard: Any,
) -> tuple[bool, ApprovalTier, str | None]:
    """Optional duck-typed policy guard check without importing T02."""
    if guard is None:
        return True, ApprovalTier.L0_SAFE, None
    check_fn = getattr(guard, "evaluate", None) or getattr(guard, "check", None)
    if check_fn is None:
        return True, ApprovalTier.L0_SAFE, None
    verdict = check_fn(intent)
    if isinstance(verdict, bool):
        if verdict:
            return True, ApprovalTier.L0_SAFE, None
        return False, ApprovalTier.L2_FORBIDDEN, "Blocked by policy guard"
    allowed = getattr(verdict, "allowed", True)
    tier = getattr(verdict, "approval_tier", ApprovalTier.L0_SAFE)
    if not isinstance(tier, ApprovalTier):
        try:
            tier = ApprovalTier(str(tier))
        except ValueError:
            tier = ApprovalTier.L0_SAFE
    reason = getattr(verdict, "reason", None)
    if not allowed or tier == ApprovalTier.L2_FORBIDDEN:
        return False, tier, reason or "Blocked by policy guard"
    return True, tier, None


def _check_duck_scope_path(path: Path, scope: Any) -> tuple[bool, str | None]:
    """Optional duck-typed path scope check without importing T02."""
    if scope is None:
        return True, None
    for attr in ("allows_path", "check_path", "is_path_allowed"):
        fn = getattr(scope, attr, None)
        if callable(fn):
            res = fn(path)
            if isinstance(res, bool):
                return (True, None) if res else (False, f"Path outside scope: {path}")
            allowed = getattr(res, "allowed", True)
            if not allowed:
                return False, getattr(res, "reason", f"Path outside scope: {path}")
            return True, None
    return True, None


class Tier0ProgrammaticDriver:
    """Tier 0 driver for safe text file I/O and shell=False argv execution."""

    def __init__(
        self,
        *,
        media_suffixes: Iterable[str] = DEFAULT_MEDIA_SUFFIXES,
        default_timeout: float = 30.0,
        max_read_bytes: int = 1024 * 1024,
    ) -> None:
        self._media_suffixes = frozenset(s.lower() for s in media_suffixes)
        self._default_timeout = float(default_timeout)
        self._max_read_bytes = int(max_read_bytes)

    @property
    def name(self) -> str:
        return "tier0_programmatic"

    @property
    def tier(self) -> ChannelTier:
        return ChannelTier.TIER_0_PROGRAMMATIC

    def supports(self, intent: ActionIntent) -> bool:
        return intent.operation in SUPPORTED_OPERATIONS

    def read_text(
        self,
        path: str | os.PathLike[str],
        *,
        encoding: str = "utf-8",
        max_bytes: int | None = None,
        allow_media: bool = False,
    ) -> str:
        target = Path(path)
        if not allow_media and is_blocked_media_path(target, media_suffixes=self._media_suffixes):
            raise PermissionError(f"Binary media file read blocked by policy: {target.name}")
        limit = self._max_read_bytes if max_bytes is None else int(max_bytes)
        raw = target.read_bytes()
        if len(raw) > limit:
            raise ValueError(f"File size ({len(raw)} bytes) exceeds max_bytes ({limit})")
        return raw.decode(encoding)

    def write_text_atomic(
        self,
        path: str | os.PathLike[str],
        content: str,
        *,
        encoding: str = "utf-8",
        dry_run: bool = False,
        create_parents: bool = True,
        allow_media: bool = False,
    ) -> dict[str, Any]:
        target = Path(path)
        if not allow_media and is_blocked_media_path(target, media_suffixes=self._media_suffixes):
            raise PermissionError(f"Binary media file write blocked by policy: {target.name}")
        if is_runtime_locked_path(target):
            raise PermissionError(
                f"Refusing to overwrite runtime-locked private state file: {target.name}"
            )
        if not isinstance(content, str):
            raise TypeError("content must be a str")

        old_text = ""
        existed = target.exists()
        if existed:
            old_text = target.read_text(encoding=encoding)

        diff_lines = list(
            difflib.unified_diff(
                old_text.splitlines(keepends=True),
                content.splitlines(keepends=True),
                fromfile=f"a/{target.name}",
                tofile=f"b/{target.name}",
            )
        )
        diff_text = "".join(diff_lines)
        encoded = content.encode(encoding)

        if dry_run:
            return {
                "path": str(target),
                "dry_run": True,
                "existed": existed,
                "changed": old_text != content or not existed,
                "bytes": len(encoded),
                "diff": diff_text,
            }

        if create_parents:
            target.parent.mkdir(parents=True, exist_ok=True)

        tmp_path: str | None = None
        try:
            with tempfile.NamedTemporaryFile(
                mode="wb",
                dir=str(target.parent),
                prefix=f".{target.name}.",
                suffix=".tmp",
                delete=False,
            ) as tmp:
                tmp.write(encoded)
                tmp.flush()
                os.fsync(tmp.fileno())
                tmp_path = tmp.name
            os.replace(tmp_path, target)
            tmp_path = None
        finally:
            if tmp_path is not None:
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass

        return {
            "path": str(target),
            "dry_run": False,
            "existed": existed,
            "changed": old_text != content or not existed,
            "bytes": len(encoded),
            "diff": diff_text,
        }

    def run_argv(
        self,
        argv: Sequence[str],
        *,
        cwd: str | os.PathLike[str] | None = None,
        timeout: float | None = None,
        env: Mapping[str, str] | None = None,
        max_output_chars: int = 65536,
    ) -> dict[str, Any]:
        if isinstance(argv, (str, bytes)) or not isinstance(argv, Sequence) or len(argv) == 0:
            raise ValueError("argv must be a non-empty sequence of strings (shell=False)")
        cmd = [str(arg) for arg in argv]
        eff_timeout = self._default_timeout if timeout is None else float(timeout)
        if eff_timeout <= 0:
            raise ValueError("timeout must be > 0")

        proc_env = None if env is None else {str(k): str(v) for k, v in env.items()}
        try:
            completed = subprocess.run(
                cmd,
                cwd=None if cwd is None else str(cwd),
                env=proc_env,
                shell=False,
                capture_output=True,
                text=True,
                timeout=eff_timeout,
                check=False,
            )
            return {
                "argv": cmd,
                "returncode": completed.returncode,
                "stdout": completed.stdout[:max_output_chars],
                "stderr": completed.stderr[:max_output_chars],
                "timed_out": False,
            }
        except subprocess.TimeoutExpired as exc:
            stdout = exc.stdout if isinstance(exc.stdout, str) else (
                exc.stdout.decode("utf-8", errors="replace") if exc.stdout else ""
            )
            stderr = exc.stderr if isinstance(exc.stderr, str) else (
                exc.stderr.decode("utf-8", errors="replace") if exc.stderr else ""
            )
            return {
                "argv": cmd,
                "returncode": None,
                "stdout": stdout[:max_output_chars],
                "stderr": stderr[:max_output_chars],
                "timed_out": True,
            }

    def execute(
        self,
        intent: ActionIntent,
        *,
        scope: Any = None,
        guard: Any = None,
    ) -> ActionReceipt:
        t0 = time.perf_counter()
        guard_ok, approval_tier, guard_err = _evaluate_duck_guard(intent, guard)
        if not guard_ok:
            return ActionReceipt(
                intent_id=intent.intent_id,
                ok=False,
                channel_used=self.tier,
                approval_tier=approval_tier,
                pre_guard_passed=False,
                error=guard_err,
                elapsed_ms=(time.perf_counter() - t0) * 1000.0,
            )

        op = intent.operation
        params = intent.params
        try:
            if op == "read_text":
                target_path = Path(params.get("path") or intent.target)
                scope_ok, scope_err = _check_duck_scope_path(target_path, scope)
                if not scope_ok:
                    return ActionReceipt(
                        intent_id=intent.intent_id,
                        ok=False,
                        channel_used=self.tier,
                        approval_tier=approval_tier,
                        pre_guard_passed=False,
                        error=scope_err,
                        elapsed_ms=(time.perf_counter() - t0) * 1000.0,
                    )
                text = self.read_text(
                    target_path,
                    encoding=params.get("encoding", "utf-8"),
                    max_bytes=params.get("max_bytes"),
                    allow_media=bool(params.get("allow_media", False)),
                )
                return ActionReceipt(
                    intent_id=intent.intent_id,
                    ok=True,
                    channel_used=self.tier,
                    approval_tier=approval_tier,
                    pre_guard_passed=True,
                    output={"path": str(target_path), "text": text},
                    elapsed_ms=(time.perf_counter() - t0) * 1000.0,
                )

            if op == "write_text_atomic":
                target_path = Path(params.get("path") or intent.target)
                scope_ok, scope_err = _check_duck_scope_path(target_path, scope)
                if not scope_ok:
                    return ActionReceipt(
                        intent_id=intent.intent_id,
                        ok=False,
                        channel_used=self.tier,
                        approval_tier=approval_tier,
                        pre_guard_passed=False,
                        error=scope_err,
                        elapsed_ms=(time.perf_counter() - t0) * 1000.0,
                    )
                result = self.write_text_atomic(
                    target_path,
                    params["content"],
                    encoding=params.get("encoding", "utf-8"),
                    dry_run=bool(params.get("dry_run", False)),
                    create_parents=bool(params.get("create_parents", True)),
                    allow_media=bool(params.get("allow_media", False)),
                )
                return ActionReceipt(
                    intent_id=intent.intent_id,
                    ok=True,
                    channel_used=self.tier,
                    approval_tier=approval_tier,
                    pre_guard_passed=True,
                    output=result,
                    post_diff={"diff": result["diff"], "changed": result["changed"]},
                    elapsed_ms=(time.perf_counter() - t0) * 1000.0,
                )

            if op == "run_argv":
                cwd = params.get("cwd")
                if cwd is not None:
                    scope_ok, scope_err = _check_duck_scope_path(Path(cwd), scope)
                    if not scope_ok:
                        return ActionReceipt(
                            intent_id=intent.intent_id,
                            ok=False,
                            channel_used=self.tier,
                            approval_tier=approval_tier,
                            pre_guard_passed=False,
                            error=scope_err,
                            elapsed_ms=(time.perf_counter() - t0) * 1000.0,
                        )
                result = self.run_argv(
                    params["argv"],
                    cwd=cwd,
                    timeout=params.get("timeout"),
                    env=params.get("env"),
                    max_output_chars=int(params.get("max_output_chars", 65536)),
                )
                ok = not result["timed_out"] and result["returncode"] == 0
                err = None
                if result["timed_out"]:
                    err = "Subprocess timed out"
                elif result["returncode"] != 0:
                    err = f"Subprocess exited with code {result['returncode']}"
                return ActionReceipt(
                    intent_id=intent.intent_id,
                    ok=ok,
                    channel_used=self.tier,
                    approval_tier=approval_tier,
                    pre_guard_passed=True,
                    output=result,
                    error=err,
                    elapsed_ms=(time.perf_counter() - t0) * 1000.0,
                )

            return ActionReceipt(
                intent_id=intent.intent_id,
                ok=False,
                channel_used=self.tier,
                approval_tier=approval_tier,
                pre_guard_passed=True,
                error=f"Unsupported Tier 0 operation: {op}",
                elapsed_ms=(time.perf_counter() - t0) * 1000.0,
            )
        except Exception as exc:
            return ActionReceipt(
                intent_id=intent.intent_id,
                ok=False,
                channel_used=self.tier,
                approval_tier=approval_tier,
                pre_guard_passed=True,
                error=f"{type(exc).__name__}: {exc}",
                elapsed_ms=(time.perf_counter() - t0) * 1000.0,
            )
