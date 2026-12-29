"""Immutable actuation, perception, and compiled-skill contracts for jizaihou."""

from __future__ import annotations

import copy
import json
from dataclasses import asdict, dataclass, field
from enum import StrEnum
import math
from typing import Any, Iterable, Mapping, Protocol, Self


class ChannelTier(StrEnum):
    """Four-tier actuation hierarchy ordered from programmatic to visual GUI."""

    TIER_0_PROGRAMMATIC = "tier0"
    TIER_1_PROTOCOL = "tier1"
    TIER_2_SEMANTIC_AX = "tier2"
    TIER_3_VISUAL_GUI = "tier3"


class OriginTrust(StrEnum):
    """Trust level of the origin that produced an ActionIntent."""

    USER_VERIFIED = "user_verified"
    ASSISTANT = "assistant"
    UNTRUSTED_EXTERNAL = "untrusted_external"


class ApprovalTier(StrEnum):
    """Risk classification returned by policy guards."""

    L0_SAFE = "L0"
    L1_APPROVAL = "L1"
    L2_FORBIDDEN = "L2"


CHANNEL_TIER_ORDER: tuple[ChannelTier, ...] = (
    ChannelTier.TIER_0_PROGRAMMATIC,
    ChannelTier.TIER_1_PROTOCOL,
    ChannelTier.TIER_2_SEMANTIC_AX,
    ChannelTier.TIER_3_VISUAL_GUI,
)

PROVIDER_KINDS: tuple[str, ...] = (
    "channel_driver",
    "grounder",
    "policy_guard",
    "skill_compiler",
    "state_adapter",
    "escalation_advisor",
)

EXECUTION_STATES: frozenset[str] = frozenset({
    "not_started", "completed", "failed", "outcome_unknown",
})


def execution_outcome_meta(
    execution_state: str, *, retryable: bool, fallback_allowed: bool, reason_code: str,
) -> dict[str, Any]:
    _require_str(execution_state, "execution_state")
    if execution_state not in EXECUTION_STATES:
        raise ValueError(f"Invalid execution_state: {execution_state!r}")
    return {
        "execution_state": execution_state,
        "retryable": _require_bool(retryable, "retryable"),
        "fallback_allowed": _require_bool(fallback_allowed, "fallback_allowed"),
        "reason_code": _require_non_empty_str(reason_code, "reason_code"),
    }


@dataclass(slots=True)
class TargetHandle:
    """跨通道目标的增量绑定视图；资源仍由引擎原有字典持有。"""

    target_id: str
    kind: str = "composite"
    app_name: str = ""
    slot_id: str | None = None
    pid: int | None = None
    hwnd: int | None = None
    endpoint: str | None = None
    ws_url: str | None = None
    signal_session_id: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return json.loads(json.dumps(
            {name: getattr(self, name) for name in self.__dataclass_fields__},
            ensure_ascii=False, default=str, allow_nan=False,
        ))

_TIER_RANK: dict[ChannelTier, int] = {
    tier: idx for idx, tier in enumerate(CHANNEL_TIER_ORDER)
}


def tier_rank(tier: ChannelTier) -> int:
    """Return the 0-based rank of a ChannelTier (lower is more direct)."""
    return _TIER_RANK[ChannelTier(tier)]


def _require_non_empty_str(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field_name} must be a non-empty string")
    return value


def _require_str(value: Any, field_name: str) -> str:
    if not isinstance(value, str):
        raise TypeError(f"{field_name} must be a string")
    return value


def _require_optional_str(value: Any, field_name: str) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise TypeError(f"{field_name} must be None or a string")
    return value


def _require_int(value: Any, field_name: str, *, min_value: int | None = None) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{field_name} must be an int")
    if min_value is not None and value < min_value:
        raise ValueError(f"{field_name} must be >= {min_value}")
    return value


def _require_bool(value: Any, field_name: str) -> bool:
    if not isinstance(value, bool):
        raise TypeError(f"{field_name} must be a bool")
    return value


def _require_finite_float(
    value: Any,
    field_name: str,
    *,
    min_value: float | None = None,
    strict_min: float | None = None,
) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise TypeError(f"{field_name} must be a finite number")
    result = float(value)
    if not math.isfinite(result):
        raise ValueError(f"{field_name} must be finite")
    if min_value is not None and result < min_value:
        raise ValueError(f"{field_name} must be >= {min_value}")
    if strict_min is not None and result <= strict_min:
        raise ValueError(f"{field_name} must be > {strict_min}")
    return result


def _require_mapping_copy(value: Any, field_name: str) -> dict[str, Any]:
    if not isinstance(value, Mapping):
        raise TypeError(f"{field_name} must be a mapping")
    return copy.deepcopy(dict(value))


def _require_str_tuple(value: Any, field_name: str) -> tuple[str, ...]:
    if isinstance(value, (str, bytes)) or not isinstance(value, Iterable):
        raise TypeError(f"{field_name} must be an iterable of strings")
    items = tuple(value)
    for item in items:
        if not isinstance(item, str) or not item.strip():
            raise ValueError(f"All items in {field_name} must be non-empty strings")
    return items


def _require_rect(value: Any, field_name: str = "rect") -> tuple[int, int, int, int]:
    if isinstance(value, (str, bytes)) or not isinstance(value, Iterable):
        raise TypeError(f"{field_name} must be a 4-tuple of ints")
    items = tuple(value)
    if len(items) != 4:
        raise ValueError(f"{field_name} must have exactly 4 integers")
    return (
        _require_int(items[0], f"{field_name}[0]"),
        _require_int(items[1], f"{field_name}[1]"),
        _require_int(items[2], f"{field_name}[2]"),
        _require_int(items[3], f"{field_name}[3]"),
    )


def _coerce_enum[E: StrEnum](value: Any, enum_cls: type[E], field_name: str) -> E:
    if isinstance(value, enum_cls):
        return value
    if isinstance(value, str):
        try:
            return enum_cls(value)
        except ValueError as exc:
            choices = ", ".join(member.value for member in enum_cls)
            raise ValueError(
                f"Invalid {field_name} {value!r}; expected one of: {choices}"
            ) from exc
    raise TypeError(f"{field_name} must be a {enum_cls.__name__} or str")


def _require_mapping_input(data: Any, cls_name: str) -> Mapping[str, Any]:
    if not isinstance(data, Mapping):
        raise TypeError(f"{cls_name}.from_dict expects a mapping")
    return data


@dataclass(frozen=True, slots=True)
class WindowGeometry:
    """Immutable snapshot of a native window's bounding box and DPI state."""

    hwnd: int
    pid: int
    process_name: str
    title: str
    left: int
    top: int
    width: int
    height: int
    dpi_scale: float = 1.0
    is_foreground: bool = False

    def __post_init__(self) -> None:
        object.__setattr__(self, "hwnd", _require_int(self.hwnd, "hwnd"))
        object.__setattr__(self, "pid", _require_int(self.pid, "pid", min_value=0))
        object.__setattr__(self, "process_name", _require_str(self.process_name, "process_name"))
        object.__setattr__(self, "title", _require_str(self.title, "title"))
        object.__setattr__(self, "left", _require_int(self.left, "left"))
        object.__setattr__(self, "top", _require_int(self.top, "top"))
        object.__setattr__(self, "width", _require_int(self.width, "width", min_value=0))
        object.__setattr__(self, "height", _require_int(self.height, "height", min_value=0))
        object.__setattr__(
            self,
            "dpi_scale",
            _require_finite_float(self.dpi_scale, "dpi_scale", strict_min=0.0),
        )
        object.__setattr__(
            self,
            "is_foreground",
            _require_bool(self.is_foreground, "is_foreground"),
        )

    @property
    def rect(self) -> tuple[int, int, int, int]:
        return (self.left, self.top, self.width, self.height)

    def to_dict(self) -> dict[str, Any]:
        return {
            "hwnd": self.hwnd,
            "pid": self.pid,
            "process_name": self.process_name,
            "title": self.title,
            "left": self.left,
            "top": self.top,
            "width": self.width,
            "height": self.height,
            "dpi_scale": self.dpi_scale,
            "is_foreground": self.is_foreground,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> Self:
        raw = _require_mapping_input(data, cls.__name__)
        return cls(
            hwnd=raw["hwnd"],
            pid=raw["pid"],
            process_name=raw["process_name"],
            title=raw["title"],
            left=raw["left"],
            top=raw["top"],
            width=raw["width"],
            height=raw["height"],
            dpi_scale=raw.get("dpi_scale", 1.0),
            is_foreground=raw.get("is_foreground", False),
        )


@dataclass(frozen=True, slots=True)
class SemanticNode:
    """Immutable semantic UI/accessibility node."""

    node_id: str
    role: str
    name: str = ""
    value: str | None = None
    rect: tuple[int, int, int, int] = (0, 0, 0, 0)
    actionable: bool = False
    patterns: tuple[str, ...] = ()
    is_password: bool = False
    is_selected: bool | None = None
    toggle_state: str | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "node_id", _require_non_empty_str(self.node_id, "node_id"))
        object.__setattr__(self, "role", _require_non_empty_str(self.role, "role"))
        object.__setattr__(self, "name", _require_str(self.name, "name"))
        object.__setattr__(self, "value", _require_optional_str(self.value, "value"))
        object.__setattr__(self, "rect", _require_rect(self.rect, "rect"))
        object.__setattr__(self, "actionable", _require_bool(self.actionable, "actionable"))
        object.__setattr__(self, "patterns", _require_str_tuple(self.patterns, "patterns"))
        _require_bool(self.is_password, "is_password")
        if self.is_selected is not None:
            _require_bool(self.is_selected, "is_selected")
        if self.toggle_state not in (None, "off", "on", "indeterminate"):
            raise ValueError("toggle_state must be off, on, indeterminate or None")

    def to_dict(self) -> dict[str, Any]:
        return {
            "node_id": self.node_id,
            "role": self.role,
            "name": self.name,
            "value": self.value,
            "rect": list(self.rect),
            "actionable": self.actionable,
            "patterns": list(self.patterns),
            "is_password": self.is_password,
            **({"is_selected": self.is_selected} if self.is_selected is not None else {}),
            **({"toggle_state": self.toggle_state} if self.toggle_state is not None else {}),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> Self:
        raw = _require_mapping_input(data, cls.__name__)
        return cls(
            node_id=raw["node_id"],
            role=raw["role"],
            name=raw.get("name", ""),
            value=raw.get("value"),
            rect=raw.get("rect", (0, 0, 0, 0)),
            actionable=raw.get("actionable", False),
            patterns=raw.get("patterns", ()),
            is_password=raw.get("is_password", False),
            is_selected=raw.get("is_selected"),
            toggle_state=raw.get("toggle_state"),
        )


@dataclass(frozen=True, slots=True)
class ActionIntent:
    """Immutable intent routed across the four-tier actuation pipeline."""

    intent_id: str
    domain: str
    operation: str
    target: str = ""
    params: dict[str, Any] = field(default_factory=dict)
    preferred_tier: ChannelTier = ChannelTier.TIER_0_PROGRAMMATIC
    max_tier: ChannelTier = ChannelTier.TIER_3_VISUAL_GUI
    origin_trust: OriginTrust = OriginTrust.ASSISTANT
    taint_tags: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        object.__setattr__(self, "intent_id", _require_non_empty_str(self.intent_id, "intent_id"))
        object.__setattr__(self, "domain", _require_non_empty_str(self.domain, "domain"))
        object.__setattr__(self, "operation", _require_non_empty_str(self.operation, "operation"))
        object.__setattr__(self, "target", _require_str(self.target, "target"))
        object.__setattr__(self, "params", _require_mapping_copy(self.params, "params"))
        preferred = _coerce_enum(self.preferred_tier, ChannelTier, "preferred_tier")
        maximum = _coerce_enum(self.max_tier, ChannelTier, "max_tier")
        if tier_rank(preferred) > tier_rank(maximum):
            raise ValueError(
                f"preferred_tier ({preferred.value}) cannot exceed max_tier ({maximum.value})"
            )
        object.__setattr__(self, "preferred_tier", preferred)
        object.__setattr__(self, "max_tier", maximum)
        object.__setattr__(
            self,
            "origin_trust",
            _coerce_enum(self.origin_trust, OriginTrust, "origin_trust"),
        )
        object.__setattr__(self, "taint_tags", _require_str_tuple(self.taint_tags, "taint_tags"))

    def to_dict(self) -> dict[str, Any]:
        return {
            "intent_id": self.intent_id,
            "domain": self.domain,
            "operation": self.operation,
            "target": self.target,
            "params": copy.deepcopy(self.params),
            "preferred_tier": self.preferred_tier.value,
            "max_tier": self.max_tier.value,
            "origin_trust": self.origin_trust.value,
            "taint_tags": list(self.taint_tags),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> Self:
        raw = _require_mapping_input(data, cls.__name__)
        return cls(
            intent_id=raw["intent_id"],
            domain=raw["domain"],
            operation=raw["operation"],
            target=raw.get("target", ""),
            params=raw.get("params", {}),
            preferred_tier=raw.get("preferred_tier", ChannelTier.TIER_0_PROGRAMMATIC),
            max_tier=raw.get("max_tier", ChannelTier.TIER_3_VISUAL_GUI),
            origin_trust=raw.get("origin_trust", OriginTrust.ASSISTANT),
            taint_tags=raw.get("taint_tags", ()),
        )


@dataclass(frozen=True, slots=True)
class EscalationPacket:
    packet_id: str
    session_id: str
    target_id: str = ""
    reason: str = ""
    phase: str = ""
    quiet_ms: int = 0
    prompt_detected: bool = False
    net_waiting: bool = False
    spike: int = 0
    cold_start_sketch: str = ""
    top_templates: tuple[dict[str, Any], ...] = ()
    sample_lines: tuple[str, ...] = ()
    slots: dict[str, Any] = field(default_factory=dict)
    available_actions: tuple[str, ...] = ()
    token_budget: int = 500
    created_at: str = ""

    def __post_init__(self) -> None:
        for name in ("packet_id", "session_id"):
            _require_non_empty_str(getattr(self, name), name)
        for name in ("target_id", "reason", "phase", "cold_start_sketch", "created_at"):
            _require_str(getattr(self, name), name)
        for name in ("quiet_ms", "spike", "token_budget"):
            _require_int(getattr(self, name), name, min_value=1 if name == "token_budget" else 0)
        for name in ("prompt_detected", "net_waiting"):
            _require_bool(getattr(self, name), name)
        for name in ("sample_lines", "available_actions"):
            object.__setattr__(self, name, _require_str_tuple(getattr(self, name), name))
        if not isinstance(self.top_templates, (list, tuple)):
            raise TypeError("top_templates must be a sequence of mappings")
        object.__setattr__(self, "top_templates", tuple(
            _require_mapping_copy(item, "top_templates") for item in self.top_templates))
        object.__setattr__(self, "slots", _require_mapping_copy(self.slots, "slots"))

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> Self:
        return cls(**_require_mapping_input(data, cls.__name__))


@dataclass(frozen=True, slots=True)
class PolicyPatch:
    patch_id: str
    rule_id: str
    action: str = "upsert"
    rule_payload: dict[str, Any] = field(default_factory=dict)
    rationale: str = ""
    origin_trust: OriginTrust = OriginTrust.ASSISTANT

    def __post_init__(self) -> None:
        for name in ("patch_id", "rule_id"):
            _require_non_empty_str(getattr(self, name), name)
        if _require_str(self.action, "action") not in {"upsert", "disable", "delete"}:
            raise ValueError("action must be upsert, disable, or delete")
        _require_str(self.rationale, "rationale")
        object.__setattr__(self, "rule_payload", _require_mapping_copy(self.rule_payload, "rule_payload"))
        object.__setattr__(self, "origin_trust", _coerce_enum(self.origin_trust, OriginTrust, "origin_trust"))

    def to_dict(self) -> dict[str, Any]:
        return {**asdict(self), "origin_trust": self.origin_trust.value}

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> Self:
        return cls(**_require_mapping_input(data, cls.__name__))


@dataclass(frozen=True, slots=True)
class EscalationDecision:
    packet_id: str
    advisor_name: str
    intents: tuple[ActionIntent, ...] = ()
    patches: tuple[PolicyPatch, ...] = ()
    note: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        for name in ("packet_id", "advisor_name"):
            _require_non_empty_str(getattr(self, name), name)
        _require_str(self.note, "note")
        for name, kind in (("intents", ActionIntent), ("patches", PolicyPatch)):
            items = getattr(self, name)
            if not isinstance(items, (list, tuple)) or any(not isinstance(item, kind) for item in items):
                raise TypeError(f"{name} must be a sequence of {kind.__name__}")
            object.__setattr__(self, name, tuple(items))
        object.__setattr__(self, "metadata", _require_mapping_copy(self.metadata, "metadata"))

    def to_dict(self) -> dict[str, Any]:
        return {"packet_id": self.packet_id, "advisor_name": self.advisor_name,
                "intents": [item.to_dict() for item in self.intents],
                "patches": [item.to_dict() for item in self.patches],
                "note": self.note, "metadata": copy.deepcopy(self.metadata)}

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> Self:
        raw = dict(_require_mapping_input(data, cls.__name__))
        for name, kind in (("intents", ActionIntent), ("patches", PolicyPatch)):
            items = raw.get(name, ())
            if not isinstance(items, (list, tuple)):
                raise TypeError(f"{name} must be a sequence")
            raw[name] = tuple(kind.from_dict(item) for item in items)
        return cls(**raw)


class EscalationAdvisor(Protocol):
    name: str

    def advise(self, packet: EscalationPacket) -> EscalationDecision | None: ...


@dataclass(frozen=True, slots=True)
class ActionReceipt:
    """Immutable execution outcome produced by a channel driver or policy guard."""

    intent_id: str
    ok: bool
    channel_used: ChannelTier | None = None
    approval_tier: ApprovalTier = ApprovalTier.L0_SAFE
    pre_guard_passed: bool = True
    output: Any = None
    post_diff: dict[str, Any] | None = None
    error: str | None = None
    elapsed_ms: float = 0.0

    def __post_init__(self) -> None:
        object.__setattr__(self, "intent_id", _require_non_empty_str(self.intent_id, "intent_id"))
        object.__setattr__(self, "ok", _require_bool(self.ok, "ok"))
        if self.channel_used is None:
            object.__setattr__(self, "channel_used", None)
        else:
            object.__setattr__(
                self,
                "channel_used",
                _coerce_enum(self.channel_used, ChannelTier, "channel_used"),
            )
        object.__setattr__(
            self,
            "approval_tier",
            _coerce_enum(self.approval_tier, ApprovalTier, "approval_tier"),
        )
        object.__setattr__(
            self,
            "pre_guard_passed",
            _require_bool(self.pre_guard_passed, "pre_guard_passed"),
        )
        object.__setattr__(self, "output", copy.deepcopy(self.output))
        if self.post_diff is None:
            object.__setattr__(self, "post_diff", None)
        else:
            object.__setattr__(
                self,
                "post_diff",
                _require_mapping_copy(self.post_diff, "post_diff"),
            )
        object.__setattr__(self, "error", _require_optional_str(self.error, "error"))
        object.__setattr__(
            self,
            "elapsed_ms",
            _require_finite_float(self.elapsed_ms, "elapsed_ms", min_value=0.0),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "intent_id": self.intent_id,
            "ok": self.ok,
            "channel_used": None if self.channel_used is None else self.channel_used.value,
            "approval_tier": self.approval_tier.value,
            "pre_guard_passed": self.pre_guard_passed,
            "output": copy.deepcopy(self.output),
            "post_diff": None if self.post_diff is None else copy.deepcopy(self.post_diff),
            "error": self.error,
            "elapsed_ms": self.elapsed_ms,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> Self:
        raw = _require_mapping_input(data, cls.__name__)
        return cls(
            intent_id=raw["intent_id"],
            ok=raw["ok"],
            channel_used=raw.get("channel_used"),
            approval_tier=raw.get("approval_tier", ApprovalTier.L0_SAFE),
            pre_guard_passed=raw.get("pre_guard_passed", True),
            output=raw.get("output"),
            post_diff=raw.get("post_diff"),
            error=raw.get("error"),
            elapsed_ms=raw.get("elapsed_ms", 0.0),
        )


@dataclass(frozen=True, slots=True)
class CompiledJizaishiki:
    """Immutable compiled skill (自在式) sealed with an HMAC digest."""

    skill_id: str
    name: str
    domain: str
    trigger_pattern: str
    tier: ChannelTier = ChannelTier.TIER_0_PROGRAMMATIC
    steps: tuple[dict[str, Any], ...] = ()
    input_schema: dict[str, Any] = field(default_factory=dict)
    seal_hmac: str = ""

    def __post_init__(self) -> None:
        object.__setattr__(self, "skill_id", _require_non_empty_str(self.skill_id, "skill_id"))
        object.__setattr__(self, "name", _require_non_empty_str(self.name, "name"))
        object.__setattr__(self, "domain", _require_non_empty_str(self.domain, "domain"))
        object.__setattr__(
            self,
            "trigger_pattern",
            _require_non_empty_str(self.trigger_pattern, "trigger_pattern"),
        )
        object.__setattr__(self, "tier", _coerce_enum(self.tier, ChannelTier, "tier"))
        if isinstance(self.steps, (str, bytes)) or not isinstance(self.steps, Iterable):
            raise TypeError("steps must be an iterable of mappings")
        normalized_steps = tuple(
            _require_mapping_copy(step, f"steps[{idx}]")
            for idx, step in enumerate(self.steps)
        )
        object.__setattr__(self, "steps", normalized_steps)
        object.__setattr__(
            self,
            "input_schema",
            _require_mapping_copy(self.input_schema, "input_schema"),
        )
        object.__setattr__(self, "seal_hmac", _require_str(self.seal_hmac, "seal_hmac"))

    def to_dict(self) -> dict[str, Any]:
        return {
            "skill_id": self.skill_id,
            "name": self.name,
            "domain": self.domain,
            "trigger_pattern": self.trigger_pattern,
            "tier": self.tier.value,
            "steps": [copy.deepcopy(step) for step in self.steps],
            "input_schema": copy.deepcopy(self.input_schema),
            "seal_hmac": self.seal_hmac,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> Self:
        raw = _require_mapping_input(data, cls.__name__)
        return cls(
            skill_id=raw["skill_id"],
            name=raw["name"],
            domain=raw["domain"],
            trigger_pattern=raw["trigger_pattern"],
            tier=raw.get("tier", ChannelTier.TIER_0_PROGRAMMATIC),
            steps=raw.get("steps", ()),
            input_schema=raw.get("input_schema", {}),
            seal_hmac=raw.get("seal_hmac", ""),
        )
