"""Base protocol and exception contracts for tiered actuation channel drivers."""

from __future__ import annotations

from typing import Protocol, runtime_checkable

from jizaihou.core.contracts import ActionIntent, ActionReceipt, ChannelTier


class UnsupportedChannelError(RuntimeError):
    """Raised when a channel driver cannot execute an intent on the current host."""

    def __init__(
        self,
        message: str,
        *,
        tier: ChannelTier | None = None,
        operation: str | None = None,
        reason_code: str | None = None,
        fallback_allowed: bool = True,
        execution_state: str = "failed",
    ) -> None:
        super().__init__(message)
        self.tier = tier
        self.operation = operation
        self.reason_code = reason_code
        self.fallback_allowed = fallback_allowed
        self.execution_state = execution_state


@runtime_checkable
class ChannelDriver(Protocol):
    """Minimal protocol implemented by Tier-0 through Tier-3 actuation drivers."""

    @property
    def name(self) -> str:
        """Unique driver identifier."""
        ...

    @property
    def tier(self) -> ChannelTier:
        """Actuation tier owned by this driver."""
        ...

    def supports(self, intent: ActionIntent) -> bool:
        """Return True if this driver can handle the given ActionIntent."""
        ...

    def execute(self, intent: ActionIntent) -> ActionReceipt:
        """Execute the ActionIntent and return an immutable ActionReceipt."""
        ...
