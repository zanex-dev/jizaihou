"""Reactive signal rules, bounded advisor handoff, and managed OODA loops."""

from collections.abc import Mapping
from dataclasses import asdict, dataclass, replace
import json
import hashlib
import math
import re
import threading
import time
import uuid

from jizaihou.compiler.signal_trigger import SignalRuleTrigger, SignalTriggerOutcome, SignalTriggerRule
from jizaihou.core.contracts import ActionReceipt, EscalationDecision, EscalationPacket, OriginTrust


@dataclass(frozen=True)
class OodaStepOutcome:
    session_id: str
    target_id: str = ""
    phase: str = ""
    spike: int = 0
    trigger_outcomes: tuple[SignalTriggerOutcome, ...] = ()
    escalated: bool = False
    escalation_reason: str | None = None
    escalation_packet: EscalationPacket | None = None
    escalation_decision: EscalationDecision | None = None
    advisor_receipts: tuple[ActionReceipt, ...] = ()
    applied_patches: tuple[str, ...] = ()
    errors: tuple[str, ...] = ()
    staged_candidates: tuple[str, ...] = ()

    def to_dict(self):
        result = asdict(self)
        for name in ('trigger_outcomes', 'advisor_receipts'):
            result[name] = [item.to_dict() for item in getattr(self, name)]
        for name in ('escalation_packet', 'escalation_decision'):
            value = getattr(self, name)
            result[name] = value.to_dict() if value is not None else None
        return result


def build_escalation_packet(packet, *, session_id, target_id="", reason="",
                            available_actions=(), token_budget=500) -> EscalationPacket:
    from jizaihou.signal.sanitizer import SignalSanitizer

    data = dict(packet) if isinstance(packet, Mapping) else packet.to_dict()
    sanitizer = SignalSanitizer()

    def clean(value):
        if isinstance(value, str):
            return sanitizer.sanitize_text(value)
        if isinstance(value, Mapping):
            return {clean(k): clean(v) for k, v in value.items()}
        if isinstance(value, (tuple, list)):
            return tuple(clean(v) for v in value)
        return value

    slots = dict(data.get('slots') or {})
    top_templates = data.get('top_templates') or ()
    for item in reversed(top_templates):
        sample = item.get('sample_slots') or {}
        if sample.get('matched', True):
            slots.update(sample.get('named') or {})
    sketch = data.get('cold_start_sketch')
    if sketch is None:
        sketch = data.get('sketch') or ''
    pkt = EscalationPacket(
        packet_id=uuid.uuid4().hex, session_id=session_id, target_id=target_id,
        reason=clean(reason), phase=data.get('phase') or '', quiet_ms=data.get('quiet_ms') or 0,
        prompt_detected=bool(data.get('prompt_detected')), net_waiting=bool(data.get('net_waiting')),
        spike=_extract_spike(data), cold_start_sketch=clean(sketch),
        top_templates=clean(top_templates), sample_lines=clean(data.get('sample_lines') or ()),
        slots=clean(slots), available_actions=clean(available_actions), token_budget=token_budget)
    # Shrink in priority order; JSON escaping is included in every size check.
    for name in ('sample_lines', 'top_templates', 'slots', 'cold_start_sketch', 'available_actions', 'reason'):
        while len(json.dumps(pkt.to_dict(), ensure_ascii=False, separators=(',', ':')).encode('utf-8')) > token_budget * 4:
            value = getattr(pkt, name)
            if not value:
                break
            smaller = dict(list(value.items())[:len(value) // 2]) if isinstance(value, dict) else value[:len(value) // 2]
            pkt = replace(pkt, **{name: smaller})
    if len(json.dumps(pkt.to_dict(), ensure_ascii=False, separators=(',', ':')).encode('utf-8')) > token_budget * 4:
        raise ValueError('token_budget cannot fit escalation packet metadata')
    return pkt


_SKETCH_SPIKE = re.compile(r'(?:^|;\s*)spike=([1-9]\d*)(?:;|\s|$)')


def _extract_spike(data: Mapping) -> int:
    raw = data.get('spike')
    if raw is not None and int(raw) >= 1:
        return int(raw)
    sketch = data.get('cold_start_sketch')
    if sketch is None:
        sketch = data.get('sketch') or ''
    if isinstance(sketch, str):
        header = sketch.split('focus=', 1)[0]
        match = _SKETCH_SPIKE.search(header)
        if match:
            return int(match.group(1))
    return 0


def should_escalate(packet, trigger_outcomes, *, escalate_on_spike=True) -> str | None:
    if any(outcome.skipped_reason == 'action_denied' for outcome in trigger_outcomes):
        return 'action_denied'
    data = dict(packet) if isinstance(packet, Mapping) else packet.to_dict()
    phase = str(data.get('phase') or '').strip().lower()
    if phase == 'stalled_drift' and not any(outcome.verified for outcome in trigger_outcomes):
        return 'stalled_drift'
    if any(outcome.succeeded for outcome in trigger_outcomes):
        return None
    if phase in ('blocked_yield', 'prompt') or data.get('prompt_detected'):
        return 'blocked_yield'
    if phase == 'stalled_drift':
        return 'stalled_drift'
    if escalate_on_spike and _extract_spike(data) >= 1:
        return 'high_surprise_spike'
    return None


class OodaController:
    def __init__(self, engine):
        self.engine = engine
        self._triggers = {}
        self._escalated_at = {}
        self._loops = {}
        self._fingerprints = {}
        self._flights = {}
        self._usage = {}
        self._lock = threading.RLock()
        self._closed = False
        self.configure_budgets()

    @property
    def _inflight(self):
        with self._lock:
            return next(reversed(self._flights.values()), None)

    def configure_budgets(self, *, max_global_flights=4, max_calls_per_loop=None,
                          max_iterations_per_loop=None, max_runtime_sec_per_loop=None,
                          max_consecutive_failures=3, base_backoff_ms=1000,
                          max_backoff_ms=60000, advisor_timeout_sec=None):
        values = dict(max_global_flights=max_global_flights, max_calls_per_loop=max_calls_per_loop,
            max_iterations_per_loop=max_iterations_per_loop, max_runtime_sec_per_loop=max_runtime_sec_per_loop,
            max_consecutive_failures=max_consecutive_failures, base_backoff_ms=base_backoff_ms,
            max_backoff_ms=max_backoff_ms, advisor_timeout_sec=advisor_timeout_sec)
        for key, value in values.items():
            if value is None and key in ('max_calls_per_loop', 'max_iterations_per_loop', 'max_runtime_sec_per_loop', 'advisor_timeout_sec'):
                continue
            floating = key in ('max_runtime_sec_per_loop', 'advisor_timeout_sec')
            if (isinstance(value, bool) or not isinstance(value, (int, float) if floating else int)
                    or not math.isfinite(value) or value < (0 if key.endswith('_ms') else 1 if not floating else 0)
                    or (floating and value == 0)):
                raise ValueError(f'invalid OODA budget: {key}')
        if max_backoff_ms < base_backoff_ms:
            raise ValueError('max_backoff_ms must cover base_backoff_ms')
        with self._lock:
            self._budgets = values

    def _advisor_status(self, key, now):
        usage, budgets = self._usage.get(key, {}), self._budgets
        reason = ''
        if self._closed:
            reason = 'closed'
        elif self.engine.escalation_advisor is None:
            reason = 'no_advisor'
        elif key in self._flights:
            reason = 'inflight'
        elif len(self._flights) >= budgets['max_global_flights']:
            reason = 'global_flight_limit'
        elif now < usage.get('backoff_until_ms', 0):
            reason = 'backoff'
        elif usage.get('failures', 0) >= budgets['max_consecutive_failures']:
            reason = 'failure_budget_exhausted'
        elif budgets['max_calls_per_loop'] is not None and usage.get('calls', 0) >= budgets['max_calls_per_loop']:
            reason = 'call_budget_exhausted'
        elif budgets['max_iterations_per_loop'] is not None and usage.get('iterations', 0) > budgets['max_iterations_per_loop']:
            reason = 'iteration_budget_exhausted'
        elif budgets['max_runtime_sec_per_loop'] is not None and time.monotonic() - usage.get('started', time.monotonic()) >= budgets['max_runtime_sec_per_loop']:
            reason = 'runtime_budget_exhausted'
        return dict(available=not reason, reason=reason, key=key, active_flights=len(self._flights),
            max_global_flights=budgets['max_global_flights'], backoff_until_ms=usage.get('backoff_until_ms', 0),
            consecutive_failures=usage.get('failures', 0), loop_calls_used=usage.get('calls', 0),
            max_calls_per_loop=budgets['max_calls_per_loop'])

    def advisor_status(self, session_id, *, target_id=None, loop_key=None):
        key = loop_key if loop_key is not None else (session_id, target_id)
        with self._lock:
            return self._advisor_status(key, self._usage.get(key, {}).get('now', int(time.monotonic() * 1000)))

    @property
    def advisor_available(self):
        with self._lock:
            return not self._closed and not self._flights and self.engine.escalation_advisor is not None

    def step(self, session_id, *, target_id=None, scope=None, advisor_scope=None,
             allow_patch_persist=False, packet=None, now_ms=None, dry_run=False,
             escalation_cooldown_ms=0, token_budget=500, escalate_on_spike=True,
             loop_key=None) -> OodaStepOutcome:
        with self._lock:
            if self._closed:
                raise RuntimeError('OODA controller is closed')
        if target_id is None:
            targets = [t['target_id'] for t in self.engine.list_targets()
                       if t.get('signal_session_id') == session_id]
            if len(targets) != 1:
                raise ValueError('session requires exactly one target binding')
            target_id = targets[0]
        if not isinstance(target_id, str) or not target_id.strip():
            raise ValueError('target_id must be a non-empty string')
        data = self.engine.poll_signal_session(session_id) if packet is None else packet
        data = dict(data) if isinstance(data, Mapping) else data.to_dict()
        key = loop_key if loop_key is not None else (session_id, target_id)
        now = int(time.monotonic() * 1000) if now_ms is None else now_ms
        rules = tuple(self.engine.list_signal_rules(target_id=target_id, enabled_only=True,
                                                    include_global=bool(target_id)))
        with self._lock:
            trigger = self._triggers.get(key)
            job = self._loops.get(loop_key) if loop_key is not None else None
            if self._closed or (loop_key is not None and (job is None or job[1].is_set())):
                raise RuntimeError('OODA generation stopped')
            if trigger is None:
                trigger = self._triggers[key] = SignalRuleTrigger(rules, engine=self.engine)
            usage = self._usage.get(key)
            if usage is None:
                usage = dict(calls=0, iterations=0, started=time.monotonic(), failures=0, backoff_until_ms=0, now=now)
                if not dry_run:
                    self._usage[key] = usage
            if not dry_run:
                usage['now'] = now
                usage['iterations'] += 1
            budgets = self._budgets
            if ((budgets['max_iterations_per_loop'] is not None and usage['iterations'] > budgets['max_iterations_per_loop'])
                    or (budgets['max_runtime_sec_per_loop'] is not None and time.monotonic() - usage['started'] >= budgets['max_runtime_sec_per_loop'])):
                if job is not None and not dry_run:
                    job[1].set()
                    job[0]['status'] = 'stopping'
                return OodaStepOutcome(session_id, target_id, errors=('OODA loop budget exhausted',))
        trigger.update_rules(rules)
        def _is_stopped():
            with self._lock:
                return self._closed or (job is not None and (
                    job[1].is_set() or self._loops.get(loop_key) is not job))

        # Host callbacks may query the controller while holding the trigger lock.
        # Wait for the trigger first, then recheck cancellation before executing.
        with trigger._lock:
            if _is_stopped():
                raise RuntimeError('OODA generation stopped')
            outcomes = tuple(trigger.evaluate(data, scope=scope, now_ms=now, dry_run=dry_run,
                                              target_id=target_id,
                                              should_stop=_is_stopped))
        errors, receipts, applied, staged = [], [], [], []

        def audit(event, payload):
            try:
                self.engine.audit_ledger.append(event, payload)
            except Exception as exc:
                errors.append(f'{event}: {exc}')

        for outcome in outcomes:
            if outcome.fired and not dry_run:
                audit('ooda_rule_fire', {'session_id': session_id, **outcome.to_dict()})
        reason = should_escalate(data, outcomes, escalate_on_spike=escalate_on_spike)
        advisor = self.engine.escalation_advisor
        escalated, esc_packet, decision = False, None, None
        # Counts, timestamps and quiet duration are intentionally absent: a stable
        # incident must not ask the advisor again merely because its cooldown elapsed.
        fingerprint = hashlib.sha256(json.dumps([
            target_id, reason, data.get('phase'), data.get('prompt_detected'), data.get('net_waiting'),
            [(t.get('template'), t.get('sample_slots')) for t in data.get('top_templates') or ()],
            data.get('slots'), [r.to_dict() for r in rules], repr(advisor_scope), allow_patch_persist,
            id(advisor)], sort_keys=True, default=str).encode()).hexdigest()
        flight, claimed = None, None
        with self._lock:
            if _is_stopped():
                return OodaStepOutcome(session_id, target_id, data.get('phase', ''), _extract_spike(data),
                                       outcomes, errors=tuple(errors))
            if not dry_run and reason is None:
                self._fingerprints.pop(key, None)
            current = self._flights.get(key)
            if not dry_run and current is not None:
                if current['deadline'] is not None and time.monotonic() >= current['deadline']:
                    current['cancel'].set()
                if not current['cancel'].is_set() and (
                        reason is None or data.get('phase') == 'settled_done'
                        or current['fingerprint'] != fingerprint or current['target_id'] != target_id
                        or current['advisor_scope'] != advisor_scope
                        or current['allow_patch_persist'] != allow_patch_persist or current['advisor'] is not advisor):
                    current['cancel'].set()
                    audit('ooda_escalation', {'session_id': session_id, 'stale_dropped': True})
                if current['done'].is_set() and not current.get('claimed'):
                    if current['cancel'].is_set():
                        self._flights.pop(key, None)
                    else:
                        current['claimed'] = True
                        claimed = current
                        esc_packet, decision = current['packet'], current['decision']
                        errors.extend(current['errors'])
                        if current['errors'] or decision is not None:
                            audit('ooda_escalation', {'session_id': session_id, 'reason': current['reason'],
                                  'async_completed': True, 'errors': list(current['errors'])})
            ready = key not in self._escalated_at or now - self._escalated_at[key] >= escalation_cooldown_ms
            if (reason and advisor is not None and not dry_run and ready and current is None
                    and self._advisor_status(key, now)['available']
                    and self._fingerprints.get(key) != fingerprint):
                esc_packet = build_escalation_packet(data, session_id=session_id,
                    target_id=target_id, reason=reason,
                    available_actions=tuple(f'{r.domain}.{r.operation}' for r in rules), token_budget=token_budget)
                flight = dict(key=key, session_id=session_id, target_id=target_id, advisor=advisor,
                              cancel=threading.Event(), done=threading.Event(), packet=esc_packet,
                              decision=None, errors=[], reason=reason, fingerprint=fingerprint,
                              advisor_scope=advisor_scope, allow_patch_persist=allow_patch_persist,
                              deadline=(time.monotonic() + self._budgets['advisor_timeout_sec']
                                        if self._budgets['advisor_timeout_sec'] is not None else None))
                self._flights[key] = flight
                usage['calls'] += 1
                self._escalated_at[key] = now
                self._fingerprints[key] = fingerprint
                escalated = True
        if flight is not None:
            timer = None
            if flight['deadline'] is not None:
                timer = threading.Timer(max(0, flight['deadline'] - time.monotonic()), flight['cancel'].set)
                timer.daemon = True
                timer.start()
            def ask():
                try:
                    with self._lock:
                        if _is_stopped():
                            flight['cancel'].set()
                        if flight['cancel'].is_set():
                            return
                    bounded = getattr(type(advisor), 'advise_bounded', None) or getattr(advisor, '__dict__', {}).get('advise_bounded')
                    answer = (advisor.advise_bounded(flight['packet'], cancel_event=flight['cancel'],
                              deadline_monotonic=flight['deadline']) if bounded else advisor.advise(flight['packet']))
                    if flight['deadline'] is not None and time.monotonic() >= flight['deadline']:
                        flight['cancel'].set()
                        raise TimeoutError('advisor deadline exceeded')
                    if answer is not None and (not isinstance(answer, EscalationDecision)
                                               or answer.packet_id != flight['packet'].packet_id):
                        raise ValueError('advisor returned an invalid or mismatched decision')
                    flight['decision'] = answer
                except Exception as exc:
                    flight['errors'].append(f'ooda_escalation: {exc}')
                finally:
                    if timer is not None:
                        timer.cancel()
                    with self._lock:
                        if flight['errors']:
                            usage['failures'] += 1
                            delay = min(self._budgets['max_backoff_ms'], self._budgets['base_backoff_ms'] * (2 ** (usage['failures'] - 1)))
                            usage['backoff_until_ms'] = now + delay
                            self._fingerprints.pop(key, None)
                        elif not flight['cancel'].is_set():
                            usage.update(failures=0, backoff_until_ms=0)
                        flight['done'].set()
                        if flight['cancel'].is_set() and self._flights.get(key) is flight:
                            self._flights.pop(key, None)
            if loop_key is not None or flight['deadline'] is not None:
                with self._lock:
                    if _is_stopped():
                        flight['cancel'].set()
                        ask()  # Finalize cancellation without starting an advisor thread.
                    else:
                        flight['thread'] = threading.Thread(target=ask, name=f'ooda-advisor:{key}', daemon=True)
                        flight['thread'].start()
            if loop_key is None:
                if flight['deadline'] is not None:
                    if not flight['done'].wait(max(0, flight['deadline'] - time.monotonic())):
                        flight['cancel'].set()
                        errors.append('ooda_escalation: advisor deadline exceeded')
                else:
                    flight['thread'] = threading.current_thread()
                    ask()
                with self._lock:
                    if flight['done'].is_set():
                        flight['claimed'] = True
                        claimed = flight
                    errors.extend(flight['errors'])
                    if not self._closed and not flight['cancel'].is_set() and self.engine.escalation_advisor is advisor:
                        decision = flight['decision']
            audit('ooda_escalation', {'session_id': session_id, 'reason': reason, 'errors': list(errors)})
        def active():
            context = flight if flight is not None else current
            return (reason is not None and data.get('phase') != 'settled_done'
                    and not _is_stopped() and self.engine.escalation_advisor is advisor
                    and context['fingerprint'] == fingerprint and context['target_id'] == target_id
                    and context['advisor_scope'] == advisor_scope
                    and context['allow_patch_persist'] == allow_patch_persist and not context['cancel'].is_set())
        if decision is not None and not dry_run:
            for intent in decision.intents:
                if not active():
                    break
                try:
                    trust = (OriginTrust.UNTRUSTED_EXTERNAL if advisor_scope is None
                             or intent.origin_trust == OriginTrust.UNTRUSTED_EXTERNAL else OriginTrust.ASSISTANT)
                    guarded = replace(intent, origin_trust=trust,
                                      taint_tags=(tuple(dict.fromkeys((*intent.taint_tags, 'escalation_advisor')))
                                                  if advisor_scope is None else intent.taint_tags))
                    receipts.append(self.engine.execute(guarded, scope=advisor_scope))
                except Exception as exc:
                    errors.append(f'advisor intent {intent.intent_id}: {exc}')
            for patch in decision.patches if allow_patch_persist else ():
                if not active():
                    break
                try:
                    if patch.action == 'upsert':
                        if set(patch.rule_payload) - (set(SignalTriggerRule.__dataclass_fields__) | {'created_at', 'updated_at'}):
                            raise ValueError('unknown rule fields')
                        rule = SignalTriggerRule.from_dict(patch.rule_payload)
                        if rule.rule_id != patch.rule_id:
                            raise ValueError('patch rule_id mismatch')
                        if advisor_scope is None or patch.origin_trust == OriginTrust.UNTRUSTED_EXTERNAL:
                            rule = replace(rule, source_trust=OriginTrust.UNTRUSTED_EXTERNAL.value)
                    else:
                        rule = self.engine.get_signal_rule(patch.rule_id)
                        if rule is None:
                            raise ValueError('patch rule does not exist')
                    if hasattr(self.engine, 'stage_candidate'):
                        candidate = self.engine.stage_candidate('policy_patch', patch, target_id=target_id,
                            source_kind='ooda_advisor', source_id=decision.advisor_name,
                            force_untrusted=(advisor_scope is None or patch.origin_trust == OriginTrust.UNTRUSTED_EXTERNAL))
                        staged.append(candidate['candidate_id'])
                        audit('ooda_policy_patch_staged', {'candidate_id': candidate['candidate_id'], **patch.to_dict()})
                    else:
                        if patch.action == 'upsert':
                            self.engine.save_signal_rule(rule)
                        elif patch.action == 'disable':
                            self.engine.save_signal_rule(replace(rule, enabled=False))
                        elif patch.action == 'delete':
                            self.engine.delete_signal_rule(patch.rule_id)
                        else:
                            raise ValueError('invalid patch action')
                        applied.append(patch.patch_id)
                        audit('ooda_policy_patch', patch.to_dict())
                except Exception as exc:
                    errors.append(f'patch {patch.patch_id}: {exc}')
        with self._lock:
            if claimed is not None and self._flights.get(key) is claimed:
                self._flights.pop(key, None)
        return OodaStepOutcome(session_id, target_id or '', data.get('phase', ''), _extract_spike(data),
            outcomes, escalated, reason, esc_packet, decision, tuple(receipts), tuple(applied), tuple(errors), tuple(staged))

    def start_loop(self, loop_id, session_id, *, interval_sec=0.1, target_id=None, **options):
        if not isinstance(loop_id, str) or not loop_id.strip():
            raise ValueError('loop_id must be a non-empty string')
        if isinstance(interval_sec, bool) or not isinstance(interval_sec, (int, float)) or not math.isfinite(interval_sec) or interval_sec <= 0:
            raise ValueError('interval_sec must be finite and positive')
        with self._lock:
            if self._closed:
                raise RuntimeError('OODA controller is closed')
            if loop_id in self._loops:
                raise ValueError('loop_id already active')
            event = threading.Event()
            info = dict(loop_id=loop_id, session_id=session_id, target_id=target_id,
                        last_error=None, error_count=0, status='running')

            def run():
                while not event.is_set():
                    try:
                        outcome = self.step(session_id, target_id=target_id, loop_key=loop_id, **options)
                        error = '; '.join(outcome.errors) or None
                    except Exception as exc:
                        error = str(exc)
                    with self._lock:
                        info['last_error'] = error
                        info['error_count'] += int(error is not None)
                        usage, budgets = self._usage.get(loop_id, {}), self._budgets
                        exhausted = ((usage.get('failures', 0) >= budgets['max_consecutive_failures'])
                            or (budgets['max_iterations_per_loop'] is not None and usage.get('iterations', 0) >= budgets['max_iterations_per_loop'])
                            or (budgets['max_calls_per_loop'] is not None and usage.get('calls', 0) >= budgets['max_calls_per_loop'] and loop_id not in self._flights))
                        wait = interval_sec
                        if budgets['max_runtime_sec_per_loop'] is not None:
                            wait = min(wait, max(0, budgets['max_runtime_sec_per_loop'] - (time.monotonic() - usage.get('started', time.monotonic()))))
                    if exhausted:
                        self.stop_loop(loop_id)
                    if event.wait(wait):
                        break

            thread = threading.Thread(target=run, name=f'ooda:{loop_id}', daemon=True)
            self._loops[loop_id] = (info, event, thread)
            thread.start()
            return dict(info)

    def stop_loop(self, loop_id):
        with self._lock:
            job = self._loops.get(loop_id)
            if job is None:
                return False
            job[1].set()
            job[0]['status'] = 'stopping'
        self._cancel_flights(lambda f: f['key'] == loop_id)
        if job[2] is not threading.current_thread():
            job[2].join(timeout=0.2)
        self.list_loops()
        with self._lock:
            return 'stopping' if loop_id in self._loops else True

    def stop_for_target(self, target_id=None, session_id=None):
        self._cancel_flights(lambda f: (target_id is not None and f['target_id'] == target_id)
                            or (session_id is not None and f['session_id'] == session_id))
        for info in self.list_loops():
            if ((target_id is not None and info['target_id'] == target_id)
                    or (session_id is not None and info['session_id'] == session_id)):
                self.stop_loop(info['loop_id'])

    def _cancel_flights(self, matches):
        with self._lock:
            flights = [f for f in self._flights.values() if matches(f)]
            for flight in flights:
                flight['cancel'].set()
        for flight in flights:
            thread = flight.get('thread')
            if thread is not None and thread is not threading.current_thread():
                thread.join(timeout=0.2)
        with self._lock:
            for flight in flights:
                if flight['done'].is_set() and self._flights.get(flight['key']) is flight:
                    self._flights.pop(flight['key'], None)

    def list_loops(self):
        with self._lock:
            for key, job in tuple(self._loops.items()):
                busy = key in self._flights
                if job[1].is_set() and not job[2].is_alive() and not busy:
                    del self._loops[key]
                    self._triggers.pop(key, None)
                    self._escalated_at.pop(key, None)
                    self._fingerprints.pop(key, None)
                    self._usage.pop(key, None)
            return [dict(job[0]) for job in self._loops.values()]

    def close(self):
        with self._lock:
            self._closed = True
        self._cancel_flights(lambda f: True)
        for info in self.list_loops():
            self.stop_loop(info['loop_id'])
        with self._lock:
            self._triggers.clear()
            self._escalated_at.clear()
            self._fingerprints.clear()
            self._usage.clear()
