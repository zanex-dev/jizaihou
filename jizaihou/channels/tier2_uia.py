"""Tier 2 compact UIA semantic tree pruning and focus-free actuation driver."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
import time
from typing import Any, Protocol, runtime_checkable

from jizaihou.channels.base import UnsupportedChannelError
from jizaihou.core.contracts import (
    ActionIntent,
    ActionReceipt,
    ChannelTier,
    SemanticNode,
    execution_outcome_meta,
)

_CONTAINER_ROLES: frozenset[str] = frozenset(
    {
        "pane",
        "group",
        "container",
        "window",
        "custom",
        "generic",
        "region",
        "document",
    }
)

_TIER2_OPERATIONS: frozenset[str] = frozenset({"snapshot", "invoke", "set_value"})

_BM_CLICK = 0x00F5
_WM_SETTEXT = 0x000C


def _node_query(intent: ActionIntent) -> str:
    query = intent.params.get("query")
    if query is None:
        # Hosts often repeat the window handle in target. It cannot identify a control.
        query = "" if intent.target.strip() == str(intent.params["hwnd"]) else intent.target
    return str(query).strip()


def _node_area(node: SemanticNode) -> int:
    _, _, width, height = node.rect
    if width <= 0 or height <= 0:
        return 0
    return width * height


class SemanticTreePruner:
    """Prunes raw UIA/accessibility trees into compact token-efficient snapshots."""

    def prune(
        self,
        nodes: Sequence[SemanticNode],
        *,
        query: str = "",
        max_nodes: int = 40,
        min_area: int = 16,
    ) -> tuple[SemanticNode, ...]:
        """Filter invisible/tiny container nodes and rank by query match + actionability."""
        if max_nodes <= 0:
            return ()

        normalized_query = query.strip().lower()
        query_tokens = tuple(tok for tok in normalized_query.split() if tok)

        scored: list[tuple[int, int, SemanticNode]] = []
        for idx, node in enumerate(nodes):
            area = _node_area(node)
            if area < min_area:
                continue

            role_lower = node.role.strip().lower()
            has_text = bool(node.name.strip() or (node.value is not None and node.value.strip()))

            # Drop passive structural containers that carry no semantic text.
            if not node.actionable and role_lower in _CONTAINER_ROLES and not has_text:
                continue

            score = self._score_node(node, normalized_query, query_tokens)
            scored.append((score, -idx, node))

        scored.sort(key=lambda item: (item[0], item[1]), reverse=True)
        return tuple(item[2] for item in scored[:max_nodes])

    @staticmethod
    def query_match_score(
        node: SemanticNode,
        normalized_query: str,
        query_tokens: tuple[str, ...],
    ) -> int:
        """Score pure query match without actionability/pattern baseline points."""
        if not normalized_query:
            return 0

        score = 0
        name_lower = node.name.lower()
        value_lower = (node.value or "").lower()
        role_lower = node.role.lower()
        id_lower = node.node_id.lower()

        if normalized_query in name_lower:
            score += 100
        if normalized_query in value_lower:
            score += 60
        if normalized_query in role_lower or normalized_query in id_lower:
            score += 40

        for token in query_tokens:
            if token in name_lower:
                score += 25
            elif token in value_lower:
                score += 15
            elif token in role_lower or token in id_lower:
                score += 10

        return score

    @classmethod
    def _score_node(
        cls,
        node: SemanticNode,
        normalized_query: str,
        query_tokens: tuple[str, ...],
    ) -> int:
        score = 0
        if node.actionable:
            score += 30
        if node.patterns:
            score += 10
        if node.name.strip() or (node.value is not None and node.value.strip()):
            score += 5

        if not normalized_query:
            return score

        return score + cls.query_match_score(node, normalized_query, query_tokens)

    @staticmethod
    def is_hollow_tree(nodes: Sequence[SemanticNode], window_area: int) -> bool:
        """Detect custom-drawn hollow windows that require Tier 3 visual fallback."""
        if not nodes:
            return True

        visible_nodes = [node for node in nodes if _node_area(node) > 0]
        if not visible_nodes:
            return True

        actionable_visible = [node for node in visible_nodes if node.actionable]
        if not actionable_visible:
            return True

        # A single giant container covering >=85% of the window is typically a canvas shell.
        if len(visible_nodes) == 1 and window_area > 0:
            only = visible_nodes[0]
            if (
                only.role.strip().lower() in _CONTAINER_ROLES
                and _node_area(only) >= int(window_area * 0.85)
            ):
                return True

        return False


@runtime_checkable
class UiaBackend(Protocol):
    """Pluggable backend protocol for Tier 2 semantic UIA operations."""

    def get_window_area(self, hwnd: int) -> int:
        """Return the target window area in square pixels."""
        ...

    def collect_nodes(self, hwnd: int) -> Sequence[SemanticNode]:
        """Collect raw semantic nodes for the target window."""
        ...

    def invoke_node(self, hwnd: int, node: SemanticNode) -> Mapping[str, Any]:
        """Trigger a node without moving the physical mouse cursor."""
        ...

    def set_node_value(
        self,
        hwnd: int,
        node: SemanticNode,
        value: str | bool,
    ) -> Mapping[str, Any]:
        """Set text or a Toggle's boolean target. Toggle success reports before, after and changed."""
        ...


class Win32MessageUiaBackend:
    """Stdlib-only Win32 native UIA/child-window backend delegating to Win32NativeUiaBackend."""

    def __init__(
        self,
        user32: Any = None,
        *,
        custom_collector: Any = None,
        max_children: int = 256,
    ) -> None:
        from jizaihou.backends.win32_uia import Win32NativeUiaBackend

        self._native = Win32NativeUiaBackend(
            user32=user32,
            custom_collector=custom_collector,
            max_children=max_children,
        )

    def get_window_area(self, hwnd: int) -> int:
        return self._native.get_window_area(hwnd)

    def is_window_minimized(self, hwnd: int) -> bool:
        return self._native.is_window_minimized(hwnd)

    def get_window_rect(self, hwnd: int) -> tuple[int, int, int, int] | None:
        return self._native.get_window_rect(hwnd)

    def capability_status(self) -> dict[str, Any]:
        return self._native.capability_status()

    def close(self) -> None:
        self._native.close()

    def collect_nodes(self, hwnd: int) -> Sequence[SemanticNode]:
        return self._native.collect_nodes(hwnd)

    def invoke_node(self, hwnd: int, node: SemanticNode) -> Mapping[str, Any]:
        return self._native.invoke_node(hwnd, node)

    def set_node_value(
        self,
        hwnd: int,
        node: SemanticNode,
        value: str | bool,
    ) -> Mapping[str, Any]:
        return self._native.set_node_value(hwnd, node, value)


class Tier2SemanticUiaDriver:
    """Tier 2 semantic UIA driver: pruned snapshots and focus-free invoke/set_value."""

    def __init__(
        self,
        backend: UiaBackend | None = None,
        *,
        pruner: SemanticTreePruner | None = None,
    ) -> None:
        if backend is None:
            from jizaihou.backends.win32_uia import Win32HybridUiaBackend

            backend = Win32HybridUiaBackend()
        self._backend: UiaBackend = backend
        self._pruner: SemanticTreePruner = pruner if pruner is not None else SemanticTreePruner()

    def get_window_rect(self, hwnd: int) -> tuple[int, int, int, int] | None:
        method = getattr(self._backend, "get_window_rect", None)
        return method(hwnd) if method is not None else None

    def capability_status(self) -> dict[str, Any]:
        method = getattr(self._backend, "capability_status", None)
        return dict(method()) if method is not None else {"available": True}

    def close(self) -> None:
        method = getattr(self._backend, "close", None)
        if method is not None:
            method()

    @property
    def name(self) -> str:
        return "tier2_semantic_uia"

    @property
    def tier(self) -> ChannelTier:
        return ChannelTier.TIER_2_SEMANTIC_AX

    def supports(self, intent: ActionIntent) -> bool:
        return intent.operation in _TIER2_OPERATIONS

    def execute(self, intent: ActionIntent) -> ActionReceipt:
        started = time.perf_counter()
        if not self.supports(intent):
            raise UnsupportedChannelError(
                f"Tier2SemanticUiaDriver does not support operation {intent.operation!r}",
                tier=self.tier,
                operation=intent.operation,
            )

        hwnd = intent.params.get("hwnd")
        if isinstance(hwnd, bool) or not isinstance(hwnd, int) or hwnd <= 0:
            elapsed_ms = (time.perf_counter() - started) * 1000.0
            return ActionReceipt(
                intent_id=intent.intent_id,
                ok=False,
                channel_used=self.tier,
                pre_guard_passed=False,
                error="params.hwnd must be a positive integer",
                elapsed_ms=elapsed_ms,
            )

        minimized = getattr(self._backend, "is_window_minimized", None)
        if callable(minimized) and minimized(hwnd):
            from jizaihou.backends.win32_actuation import WINDOW_STATE_HOST_HINT
            return ActionReceipt(
                intent_id=intent.intent_id, ok=False, channel_used=self.tier, pre_guard_passed=False,
                error=f"Window {hwnd} is minimized", elapsed_ms=(time.perf_counter() - started) * 1000.0,
                post_diff={"window_state": "minimized", "host_hint": WINDOW_STATE_HOST_HINT,
                           **execution_outcome_meta("not_started", retryable=True, fallback_allowed=False,
                                                    reason_code="window_minimized")})
        collected = self._backend.collect_nodes(hwnd)
        raw_nodes = tuple(collected)
        window_area = self._backend.get_window_area(hwnd)
        if self._pruner.is_hollow_tree(raw_nodes, window_area):
            raise UnsupportedChannelError(
                f"Hollow semantic tree detected for hwnd={hwnd}; escalate to Tier 3 visual fallback",
                tier=self.tier,
                operation=intent.operation,
                reason_code="hollow_tree_set_value_blocked" if intent.operation == "set_value" else "hollow_tree",
                fallback_allowed=intent.operation != "set_value",
            )

        if intent.operation == "snapshot":
            return self._exec_snapshot(intent, hwnd, raw_nodes, started,
                                       getattr(collected, "truncation_reason", None))
        if intent.operation == "invoke":
            return self._exec_invoke(intent, hwnd, raw_nodes, started)
        return self._exec_set_value(intent, hwnd, raw_nodes, started)

    def _exec_snapshot(
        self,
        intent: ActionIntent,
        hwnd: int,
        raw_nodes: tuple[SemanticNode, ...],
        started: float,
        truncation_reason: str | None,
    ) -> ActionReceipt:
        query = _node_query(intent)
        max_nodes = max(0, int(intent.params.get("max_nodes", 40)))
        min_area = int(intent.params.get("min_area", 16))
        # Count query hits after visibility pruning but before limiting the ranked output.
        ranked = self._pruner.prune(raw_nodes, query=query, max_nodes=len(raw_nodes), min_area=min_area)
        normalized = query.lower()
        tokens = tuple(normalized.split())
        matched_count = sum(self._pruner.query_match_score(node, normalized, tokens) > 0 for node in ranked)
        pruned = ranked[:max_nodes]
        if not truncation_reason and len(ranked) > max_nodes:
            truncation_reason = "max_nodes"
        elapsed_ms = (time.perf_counter() - started) * 1000.0
        return ActionReceipt(
            intent_id=intent.intent_id,
            ok=True,
            channel_used=self.tier,
            output={
                "hwnd": hwnd,
                "nodes": [node.to_dict() for node in pruned],
                "total_raw": len(raw_nodes),
                "returned": len(pruned),
                "matched_count": matched_count,
                "truncated": truncation_reason is not None,
                "truncation_reason": truncation_reason,
            },
            elapsed_ms=elapsed_ms,
        )

    def _exec_invoke(
        self,
        intent: ActionIntent,
        hwnd: int,
        raw_nodes: tuple[SemanticNode, ...],
        started: float,
    ) -> ActionReceipt:
        node, err_reason = self._resolve_target_node(intent, raw_nodes)
        if node is None:
            elapsed_ms = (time.perf_counter() - started) * 1000.0
            return ActionReceipt(
                intent_id=intent.intent_id,
                ok=False,
                channel_used=self.tier,
                error=err_reason or f"Target semantic node not found: {intent.params.get('node_id') or intent.target!r}",
                elapsed_ms=elapsed_ms,
            )

        result = dict(self._backend.invoke_node(hwnd, node))
        elapsed_ms = (time.perf_counter() - started) * 1000.0
        return ActionReceipt(
            intent_id=intent.intent_id,
            ok=result.get("ok") is not False,
            channel_used=self.tier,
            output={
                "hwnd": hwnd,
                "node_id": node.node_id,
                "action": "invoke",
                "backend_result": result,
            },
            post_diff=result if result.get("ok") is False else None,
            error=str(result.get("error", "UIA invoke failed")) if result.get("ok") is False else None,
            elapsed_ms=elapsed_ms,
        )

    def _exec_set_value(
        self,
        intent: ActionIntent,
        hwnd: int,
        raw_nodes: tuple[SemanticNode, ...],
        started: float,
    ) -> ActionReceipt:
        new_value = intent.params.get("value")
        if not isinstance(new_value, (str, bool)):
            elapsed_ms = (time.perf_counter() - started) * 1000.0
            return ActionReceipt(
                intent_id=intent.intent_id,
                ok=False,
                channel_used=self.tier,
                error="params.value must be a string for text or a boolean for Toggle",
                elapsed_ms=elapsed_ms,
            )

        node, err_reason = self._resolve_target_node(intent, raw_nodes)
        if node is None:
            elapsed_ms = (time.perf_counter() - started) * 1000.0
            return ActionReceipt(
                intent_id=intent.intent_id,
                ok=False,
                channel_used=self.tier,
                error=err_reason or f"Target semantic node not found: {intent.params.get('node_id') or intent.target!r}",
                elapsed_ms=elapsed_ms,
            )

        is_toggle = isinstance(new_value, bool)
        if node.is_password:
            result = {"ok": False, "error": "unsafe_password_control", **execution_outcome_meta(
                "not_started", retryable=False, fallback_allowed=False, reason_code="unsafe_password_control")}
        elif is_toggle and "Toggle" not in node.patterns:
            result = {"ok": False, "error": "pattern_unavailable", **execution_outcome_meta(
                "not_started", retryable=False, fallback_allowed=False, reason_code="pattern_unavailable")}
        else:
            result = dict(self._backend.set_node_value(hwnd, node, new_value))
        if result.get("ok") is False:
            diff = result
        elif is_toggle:
            diff = {"node_id": node.node_id, "before": result["before"], "after": result["after"],
                    "changed": result["changed"]}
        else:
            diff = {"node_id": node.node_id, "before": node.value, "after": new_value}
        elapsed_ms = (time.perf_counter() - started) * 1000.0
        return ActionReceipt(
            intent_id=intent.intent_id,
            ok=result.get("ok") is not False,
            channel_used=self.tier,
            output={
                "hwnd": hwnd,
                "node_id": node.node_id,
                "action": "set_value",
                "value": new_value,
                "backend_result": result,
            },
            post_diff=diff,
            error=str(result.get("error", "UIA set_value failed")) if result.get("ok") is False else None,
            elapsed_ms=elapsed_ms,
        )

    def _resolve_target_node(
        self,
        intent: ActionIntent,
        raw_nodes: tuple[SemanticNode, ...],
    ) -> tuple[SemanticNode | None, str | None]:
        node_id = intent.params.get("node_id")
        if isinstance(node_id, str) and node_id:
            for node in raw_nodes:
                if node.node_id == node_id:
                    return node, None
            return None, f"Target semantic node not found: {node_id!r}"

        query = _node_query(intent)
        if not query:
            return None, f"Target semantic node not found: {intent.target!r}"

        normalized_query = query.lower()
        query_tokens = tuple(tok for tok in normalized_query.split() if tok)

        matches: list[tuple[int, int, SemanticNode]] = []
        for idx, node in enumerate(raw_nodes):
            if _node_area(node) < 1:
                continue
            role_lower = node.role.strip().lower()
            has_text = bool(node.name.strip() or (node.value is not None and node.value.strip()))
            if not node.actionable and role_lower in _CONTAINER_ROLES and not has_text:
                continue

            q_score = self._pruner.query_match_score(node, normalized_query, query_tokens)
            if q_score > 0:
                matches.append((q_score, -idx, node))

        if not matches:
            return None, f"Target semantic node not found: {query!r}"

        matches.sort(key=lambda item: (item[0], item[1]), reverse=True)
        if len(matches) >= 2 and matches[0][0] == matches[1][0]:
            top_score = matches[0][0]
            tied_ids = [item[2].node_id for item in matches if item[0] == top_score]
            preview = ", ".join(tied_ids[:5])
            if len(tied_ids) > 5:
                preview += f", ... (+{len(tied_ids) - 5} more)"
            return (
                None,
                f"ambiguous target semantic node for query {query!r}: "
                f"{len(tied_ids)} candidates tied at query_score={top_score} ({preview}); specify params.node_id",
            )

        return matches[0][2], None
