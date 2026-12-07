"""外置信号声明式触发器；执行唯一出口为注入的 engine.execute。"""

from __future__ import annotations

import copy
from dataclasses import asdict, dataclass, field
import threading
import time
from typing import Any, Callable, Mapping, Sequence
import uuid

from jizaihou.core.contracts import ActionIntent, OriginTrust
from jizaihou.compiler.weaver import render_step_params

from jizaihou.signal.sources import SignalFactPacket
from jizaihou.security.taint_gate import CapabilityScope


def _phase(value: Any) -> str:
    value = str(value).lower()
    return {'settled': 'settled_done', 'prompt': 'blocked_yield',
            'active': 'streaming'}.get(value, value)


def _slots(packet: Mapping[str, Any]) -> dict[str, Any]:
    slots: dict[str, Any] = {}
    # The first (most frequent) template wins ambiguous names.
    for item in reversed(packet.get('top_templates', ())):
        sample = item.get('sample_slots', {})
        if sample.get('matched', True):
            slots.update(sample.get('named', {}))
    return slots


@dataclass(frozen=True)
class SignalTriggerRule:
    rule_id: str
    domain: str
    operation: str
    target: str
    phases: tuple[str, ...] = ()
    require_prompt: bool | None = None
    require_net_waiting: bool | None = None
    min_quiet_ms: int = 0
    slot_key: str | None = None
    slot_equals: str | None = None
    slot_contains: str | None = None
    param_template: dict[str, Any] = field(default_factory=dict)
    cooldown_ms: int = 5000
    edge_triggered: bool = True
    enabled: bool = True
    target_id: str | None = None
    post_condition: dict[str, Any] = field(default_factory=dict)
    source_trust: str = OriginTrust.ASSISTANT.value

    def __post_init__(self):
        if not all(isinstance(v, str) and v.strip() for v in
                   (self.rule_id, self.domain, self.operation, self.target)):
            raise ValueError('规则 ID、域、操作与目标须为非空字符串')
        if any(type(v) is not int or v < 0 for v in (self.cooldown_ms, self.min_quiet_ms)):
            raise ValueError('冷却与静默窗口须为非负整数')
        if (self.slot_equals is not None or self.slot_contains is not None) and not self.slot_key:
            raise ValueError('槽条件须提供 slot_key')
        if not isinstance(self.enabled, bool):
            raise TypeError('enabled must be a bool')
        if self.target_id is not None and not isinstance(self.target_id, str):
            raise TypeError('target_id must be None or a string')
        if self.target_id == '':
            object.__setattr__(self, 'target_id', None)
        if not isinstance(self.post_condition, Mapping):
            raise TypeError('post_condition must be a mapping')
        object.__setattr__(self, 'post_condition', copy.deepcopy(dict(self.post_condition)))
        if not isinstance(self.source_trust, str):
            raise TypeError('source_trust must be a string')
        trust_val = self.source_trust.value if isinstance(self.source_trust, OriginTrust) else self.source_trust
        if trust_val not in (OriginTrust.ASSISTANT.value, OriginTrust.UNTRUSTED_EXTERNAL.value):
            raise ValueError('source_trust must be assistant or untrusted_external')
        object.__setattr__(self, 'source_trust', str(trust_val))

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> SignalTriggerRule:
        if not isinstance(data, Mapping):
            raise TypeError('SignalTriggerRule.from_dict expects a mapping')
        raw = {k: copy.deepcopy(v) for k, v in data.items() if k in cls.__dataclass_fields__}
        if not isinstance(raw.get('phases', ()), (tuple, list)):
            raise TypeError('phases must be a sequence of strings')
        raw['phases'] = tuple(raw.get('phases', ()))
        return cls(**raw)


@dataclass(frozen=True)
class SignalTriggerOutcome:
    rule_id: str
    matched: bool
    fired: bool
    skipped_reason: str | None = None
    intent_id: str | None = None
    execution_result: Any = None

    @property
    def succeeded(self) -> bool:
        return self.fired and getattr(self.execution_result, 'ok', False) is True

    @property
    def verified(self) -> bool:
        diff = getattr(self.execution_result, 'post_diff', None) or {}
        return self.succeeded and bool(diff.get('expect_kind')) and diff.get('verified') is True

    def to_dict(self) -> dict[str, Any]:
        result = asdict(self)
        result.update(attempted=self.fired, succeeded=self.succeeded, verified=self.verified)
        if hasattr(self.execution_result, 'to_dict'):
            result['execution_result'] = self.execution_result.to_dict()
        return result


class SignalRuleTrigger:
    def __init__(self, rules: Sequence[SignalTriggerRule], *, engine: Any | None = None,
                 max_consecutive_failures: int = 3, breaker_cooldown_ms: int = 30_000):
        self.rules, self.engine = tuple(rules), engine
        if len({r.rule_id for r in self.rules}) != len(self.rules):
            raise ValueError('规则 ID 不可重复')
        if type(max_consecutive_failures) is not int or max_consecutive_failures < 1 or type(breaker_cooldown_ms) is not int or breaker_cooldown_ms < 0:
            raise ValueError('invalid trigger breaker limits')
        self._max_failures, self._breaker_cooldown = max_consecutive_failures, breaker_cooldown_ms
        self._states: dict[tuple[str, str], dict[str, Any]] = {}
        self._lock = threading.RLock()

    @property
    def _matched(self):
        return {k: s['matched'] for k, s in self._states.items()}

    @property
    def _fired_at(self):
        return {k: s['fired_at'] for k, s in self._states.items() if s['fired_at'] is not None}

    @staticmethod
    def _fingerprints(rule):
        fields = rule.to_dict()
        conditions = {k: fields.pop(k) for k in ('phases', 'require_prompt', 'require_net_waiting',
            'min_quiet_ms', 'slot_key', 'slot_equals', 'slot_contains', 'target_id', 'enabled', 'edge_triggered', 'cooldown_ms')}
        return conditions, fields

    def update_rules(self, rules: Sequence[SignalTriggerRule]) -> None:
        rules = tuple(rules)
        if len({r.rule_id for r in rules}) != len(rules):
            raise ValueError('规则 ID 不可重复')
        with self._lock:
            current = {r.rule_id: r for r in rules}
            for key, state in tuple(self._states.items()):
                if key[1] not in current:
                    del self._states[key]
                    continue
                condition, action = self._fingerprints(current[key[1]])
                if state['condition_fingerprint'] != condition:
                    state['matched'] = False
                if state['action_fingerprint'] != action:
                    state.update(matched=False, fired_at=None, consecutive_failures=0,
                                 breaker_state='closed', open_until_ms=0, last_error='')
                state.update(condition_fingerprint=condition, action_fingerprint=action)
            self.rules = rules

    def evaluate(self, packet: SignalFactPacket | Mapping[str, Any], *,
                 engine: Any | None = None, scope: CapabilityScope | None = None,
                 now_ms: int | None = None, dry_run: bool = False,
                  target_id: str | None = None,
                 should_stop: Callable[[], bool] | None = None) -> list[SignalTriggerOutcome]:
        data = dict(packet) if isinstance(packet, Mapping) else packet.to_dict()
        slots = _slots(data)
        context = {**slots, **{k: data.get(k) for k in
                   ('phase', 'quiet_ms', 'sketch', 'prompt_detected', 'net_waiting')}}
        now = int(time.monotonic() * 1000) if now_ms is None else now_ms
        target_engine = engine if engine is not None else self.engine
        outcomes = []
        with self._lock:
            for rule in self.rules:
                if should_stop is not None and should_stop():
                    break
                if rule.enabled is False:
                    outcomes.append(SignalTriggerOutcome(rule.rule_id, False, False, 'disabled'))
                    continue
                value = slots.get(rule.slot_key)
                matched = (
                    (not rule.phases or _phase(data.get('phase')) in {_phase(p) for p in rule.phases})
                    and (rule.require_prompt is None or data.get('prompt_detected') == rule.require_prompt)
                    and (rule.require_net_waiting is None or data.get('net_waiting') == rule.require_net_waiting)
                    and (data.get('quiet_ms') or 0) >= rule.min_quiet_ms
                    and (rule.slot_key is None or rule.slot_key in slots)
                    and (rule.slot_equals is None or str(value) == rule.slot_equals)
                    and (rule.slot_contains is None or rule.slot_contains in str(value)))
                key = (str(target_id or data.get('target_id') or rule.target_id or ''), rule.rule_id)
                condition, action = self._fingerprints(rule)
                state = self._states.get(key, dict(condition_fingerprint=condition, action_fingerprint=action,
                    matched=False, fired_at=None, consecutive_failures=0, breaker_state='closed',
                    open_until_ms=0, last_error=''))
                previous = state['matched']
                half_open = state['breaker_state'] == 'open' and now >= state['open_until_ms']
                reason = None
                if not matched:
                    reason = 'not_matched'
                elif state['breaker_state'] == 'blocked_unknown':
                    reason = 'outcome_unknown_blocked'
                elif state['breaker_state'] == 'open' and not half_open:
                    reason = 'circuit_open'
                elif state['breaker_state'] == 'half_open':
                    reason = 'circuit_open'
                elif rule.edge_triggered and previous and not half_open:
                    reason = 'no_edge'
                elif state['fired_at'] is not None and now - state['fired_at'] < rule.cooldown_ms and not half_open:
                    reason = 'cooldown'
                elif dry_run:
                    reason = 'dry_run'
                elif target_engine is None:
                    raise ValueError('触发执行须提供 engine')
                if reason:
                    if not dry_run:
                        state['matched'] = matched
                        self._states[key] = state
                    outcomes.append(SignalTriggerOutcome(rule.rule_id, matched, False, reason))
                    continue
                try:
                    params = render_step_params(rule.param_template, context, strict=True)
                    if not isinstance(params, Mapping):
                        raise TypeError('rule parameters must be a mapping')
                    if rule.post_condition:
                        params.setdefault('expect', render_step_params(rule.post_condition, context, strict=True))
                except (TypeError, ValueError, AttributeError) as exc:
                    state['last_error'] = str(exc)
                    self._states[key] = state
                    outcomes.append(SignalTriggerOutcome(rule.rule_id, matched, False, 'template_error'))
                    continue
                untrusted_rule = rule.source_trust == OriginTrust.UNTRUSTED_EXTERNAL.value
                origin_trust = (OriginTrust.UNTRUSTED_EXTERNAL
                                if untrusted_rule or scope is None
                                else OriginTrust.ASSISTANT)
                taint_tags = ('untrusted_rule_patch',) if untrusted_rule else ()
                intent = ActionIntent(intent_id=uuid.uuid4().hex, domain=rule.domain,
                                      operation=rule.operation, target=rule.target,
                                      # Explicit scope authorizes assistant rules, but untrusted rule
                                      # patches must never be laundered back into ASSISTANT trust.
                                      origin_trust=origin_trust,
                                      taint_tags=taint_tags,
                                      params=params)
                if should_stop is not None and should_stop():
                    break
                # Reserve before dispatch, including denied attempts, to prevent retry storms.
                state.update(matched=matched, fired_at=now, breaker_state='half_open' if half_open else 'closed')
                self._states[key] = state
                try:
                    result = target_engine.execute(intent, scope=scope)
                    outcome = SignalTriggerOutcome(rule.rule_id, True, True,
                        skipped_reason='action_denied' if getattr(result, 'ok', True) is False else None,
                        intent_id=intent.intent_id, execution_result=result)
                    failed = getattr(result, 'ok', True) is False or bool(rule.post_condition and not outcome.verified)
                    state['last_error'] = str(getattr(result, 'error', '') or '') if failed else ''
                except Exception as exc:
                    failed, result = True, None
                    state['last_error'] = str(exc)
                    outcome = SignalTriggerOutcome(rule.rule_id, True, True, 'execution_error', intent.intent_id)
                outcomes.append(outcome)
                state['consecutive_failures'] = state['consecutive_failures'] + 1 if failed else 0
                if (getattr(result, 'post_diff', None) or {}).get('execution_state') == 'outcome_unknown':
                    state['breaker_state'] = 'blocked_unknown'
                elif failed and (half_open or state['consecutive_failures'] >= self._max_failures):
                    state.update(breaker_state='open', open_until_ms=now + self._breaker_cooldown)
                elif not failed:
                    state.update(breaker_state='closed', open_until_ms=0)
        return outcomes
