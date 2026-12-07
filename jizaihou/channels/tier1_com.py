"""Tier 1 Windows COM automation bridge with injectable ComBackend and ProgID allowlist."""

from __future__ import annotations

import json
import re
import subprocess
import sys
import time
from typing import Any, Iterable, Mapping, Protocol, Sequence, runtime_checkable

from jizaihou.channels.base import UnsupportedChannelError
from jizaihou.channels.tier0_programmatic import _evaluate_duck_guard
from jizaihou.core.contracts import (
    ActionIntent,
    ActionReceipt,
    ApprovalTier,
    ChannelTier,
)

DEFAULT_COM_ALLOWLIST: frozenset[str] = frozenset(
    {
        "Excel.Application",
        "Word.Application",
        "PowerPoint.Application",
        "Outlook.Application",
        "Shell.Application",
        "Scripting.FileSystemObject",
    }
)

SUPPORTED_COM_OPERATIONS: frozenset[str] = frozenset(
    {"com_invoke", "com_get_property", "com_set_property"}
)

_IDENTIFIER_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")

# Fixed PowerShell bridge script: reads structured JSON from stdin, never interpolates user strings.
_PS_COM_BRIDGE_SCRIPT = (
    "$ErrorActionPreference = 'Stop'; "
    "$raw = [Console]::In.ReadToEnd(); "
    "$req = $raw | ConvertFrom-Json; "
    "$obj = New-Object -ComObject $req.prog_id; "
    "if ($req.action -eq 'get_property') { "
    "  $res = $obj.($req.member); "
    "} elseif ($req.action -eq 'set_property') { "
    "  $obj.($req.member) = $req.value; "
    "  $res = $true; "
    "} else { "
    "  $argsList = @(); "
    "  if ($null -ne $req.args) { $argsList = @($req.args) }; "
    "  $res = $obj.PSObject.Methods[$req.member].Invoke($argsList); "
    "} "
    "@{ ok = $true; result = $res } | ConvertTo-Json -Compress -Depth 6"
)


def _validate_identifier(name: str, field_name: str) -> str:
    if not isinstance(name, str) or not _IDENTIFIER_RE.match(name):
        raise ValueError(f"Invalid COM {field_name}: {name!r}")
    return name


@runtime_checkable
class ComBackend(Protocol):
    """Injectable backend for executing COM operations."""

    def invoke(
        self,
        prog_id: str,
        action: str,
        member: str,
        *,
        args: Sequence[Any] = (),
        value: Any = None,
        timeout: float = 15.0,
    ) -> Any:
        ...


class PowerShellComBackend:
    """Windows-only COM backend using parameterized JSON over stdin to powershell."""

    def __init__(self, *, executable: str = "powershell", platform: str | None = None) -> None:
        self._executable = executable
        self._platform = sys.platform if platform is None else platform

    def build_command(self) -> list[str]:
        return [
            self._executable,
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            _PS_COM_BRIDGE_SCRIPT,
        ]

    def invoke(
        self,
        prog_id: str,
        action: str,
        member: str,
        *,
        args: Sequence[Any] = (),
        value: Any = None,
        timeout: float = 15.0,
    ) -> Any:
        if self._platform != "win32":
            raise UnsupportedChannelError(
                f"Tier 1 COM bridge is only supported on Windows (current: {self._platform})",
                tier=ChannelTier.TIER_1_PROTOCOL,
                operation=action,
            )
        _validate_identifier(member, "member")
        payload = json.dumps(
            {
                "prog_id": prog_id,
                "action": action,
                "member": member,
                "args": list(args),
                "value": value,
            },
            separators=(",", ":"),
        )
        completed = subprocess.run(
            self.build_command(),
            input=payload,
            shell=False,
            capture_output=True,
            text=True,
            timeout=float(timeout),
            check=False,
        )
        if completed.returncode != 0:
            raise RuntimeError(
                f"PowerShell COM bridge failed (rc={completed.returncode}): {completed.stderr.strip()}"
            )
        stdout = completed.stdout.strip()
        if not stdout:
            return None
        parsed = json.loads(stdout)
        return parsed.get("result")


class Tier1ComDriver:
    """Tier 1 ChannelDriver for allowlisted Windows COM automation."""

    def __init__(
        self,
        *,
        backend: ComBackend | None = None,
        allowlist: Iterable[str] | None = None,
        platform: str | None = None,
        default_timeout: float = 15.0,
    ) -> None:
        self._platform = sys.platform if platform is None else platform
        self._backend: ComBackend = backend or PowerShellComBackend(platform=self._platform)
        self._custom_backend = backend is not None
        self._allowlist = frozenset(
            DEFAULT_COM_ALLOWLIST if allowlist is None else allowlist
        )
        self._default_timeout = float(default_timeout)

    @property
    def name(self) -> str:
        return "tier1_com"

    @property
    def tier(self) -> ChannelTier:
        return ChannelTier.TIER_1_PROTOCOL

    def supports(self, intent: ActionIntent) -> bool:
        return intent.operation in SUPPORTED_COM_OPERATIONS

    def execute(
        self,
        intent: ActionIntent,
        *,
        scope: Any = None,
        guard: Any = None,
    ) -> ActionReceipt:
        t0 = time.perf_counter()
        if self._platform != "win32" and not self._custom_backend:
            raise UnsupportedChannelError(
                f"Tier 1 COM driver requires Windows (current: {self._platform})",
                tier=self.tier,
                operation=intent.operation,
            )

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

        params = intent.params
        prog_id = str(params.get("prog_id") or intent.target)
        if prog_id not in self._allowlist:
            return ActionReceipt(
                intent_id=intent.intent_id,
                ok=False,
                channel_used=self.tier,
                approval_tier=ApprovalTier.L2_FORBIDDEN,
                pre_guard_passed=False,
                error=f"COM ProgID {prog_id!r} is not in allowlist",
                elapsed_ms=(time.perf_counter() - t0) * 1000.0,
            )

        op = intent.operation
        timeout = float(params.get("timeout", self._default_timeout))
        try:
            if op == "com_invoke":
                member = _validate_identifier(str(params["method"]), "method")
                args = params.get("args", ())
                res = self._backend.invoke(
                    prog_id, "invoke", member, args=args, timeout=timeout
                )
            elif op == "com_get_property":
                member = _validate_identifier(str(params["property"]), "property")
                res = self._backend.invoke(
                    prog_id, "get_property", member, timeout=timeout
                )
            elif op == "com_set_property":
                member = _validate_identifier(str(params["property"]), "property")
                res = self._backend.invoke(
                    prog_id,
                    "set_property",
                    member,
                    value=params.get("value"),
                    timeout=timeout,
                )
            else:
                return ActionReceipt(
                    intent_id=intent.intent_id,
                    ok=False,
                    channel_used=self.tier,
                    approval_tier=approval_tier,
                    pre_guard_passed=True,
                    error=f"Unsupported Tier 1 COM operation: {op}",
                    elapsed_ms=(time.perf_counter() - t0) * 1000.0,
                )

            return ActionReceipt(
                intent_id=intent.intent_id,
                ok=True,
                channel_used=self.tier,
                approval_tier=approval_tier,
                pre_guard_passed=True,
                output={"prog_id": prog_id, "result": res},
                elapsed_ms=(time.perf_counter() - t0) * 1000.0,
            )
        except UnsupportedChannelError:
            raise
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
