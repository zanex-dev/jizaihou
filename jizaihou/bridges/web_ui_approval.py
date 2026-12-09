"""Target-armed candidate decisions and declarative rule management."""
from contextlib import ExitStack
import math
import re
from urllib.parse import parse_qs, urlsplit

from jizaihou.bridges.web_ui import HttpJsonError, read_json_body
from jizaihou.bridges.web_ui_audit import _redact
from jizaihou.compiler.signal_trigger import SignalTriggerRule
from jizaihou.core.contracts import ActionIntent, OriginTrust
from jizaihou.security.taint_gate import CapabilityScope
from jizaihou.signal.sanitizer import SignalSanitizer


def register_approval_plugin(workbench):
    engine = workbench.engine
    # Preserve permanent breaker facts when a stopped loop retires its trigger.
    with engine.ooda._lock:
        permanent_blocks = engine.__dict__.setdefault("_web_approval_blocked_rules", set())
    statuses = {"pending_review", "validated", "quarantined", "promoted", "rejected"}

    sanitizer = SignalSanitizer(extra_secrets=tuple(t for t in (workbench.token, workbench.read_only_token) if t))

    def clean(value):
        if isinstance(value, dict): return {clean(str(k)): clean(v) for k, v in value.items()}
        if isinstance(value, (list, tuple)): return [clean(v) for v in value]
        if isinstance(value, str):
            value = re.sub(r'(?<![\w])(?:[A-Za-z]:[/\\]|\\\\|/)[^\s"\'<>|]+', "[path]", value)
            return sanitizer.sanitize_text(value)
        return None if isinstance(value, float) and not math.isfinite(value) else value

    def text(value):
        if not isinstance(value, str) or not value.strip() or len(value) > 500:
            raise HttpJsonError(400, "invalid_text")
        return value.strip()

    def slot_id(target):
        handle = engine.get_target(target)
        return handle.slot_id if handle else target

    def authorize(request, targets):
        if not any(p["id"] == "trainer_write" and p["status"] == "active" for p in workbench.manifest()["plugins"]):
            raise HttpJsonError(409, "not_armed")
        targets = [text(value) for value in targets if value]
        if not targets:
            raise HttpJsonError(400, "target_required")
        sid, _ = workbench._trainer_write_authorize(request, targets[0])
        if any(slot_id(target) != sid for target in targets):
            raise HttpJsonError(403, "arm_target_mismatch")
        return sid

    def blockers(stack):
        with engine.ooda._lock:
            triggers = tuple(engine.ooda._triggers.values())
        blocked = set()
        for trigger in sorted(set(triggers), key=id):
            stack.enter_context(trigger._lock)
            blocked.update(key[1] for key, state in trigger._states.items()
                           if state["breaker_state"] == "blocked_unknown")
        hub = engine.kernel.storage
        with hub._lock:
            blocked.update(row[0] for row in hub._conn.execute(
                "SELECT DISTINCT json_extract(payload_json, '$.rule_id') FROM audit_events "
                "WHERE event_type='ooda_rule_fire' AND "
                "json_extract(payload_json, '$.execution_result.post_diff.execution_state')='outcome_unknown'")
                if isinstance(row[0], str))
        with engine.ooda._lock:
            permanent_blocks.update(blocked)
            return set(permanent_blocks)

    def dispatch(request):
        parsed = urlsplit(request.path)
        action = parsed.path.removeprefix("/api/approval/")
        if request.command == "GET":
            query = parse_qs(parsed.query, keep_blank_values=True)
            if query.keys() - ({"status"} if action == "candidates" else set()) or any(len(v) != 1 for v in query.values()):
                raise HttpJsonError(400, "invalid_query")
            if action == "candidates":
                status = query.get("status", [None])[0]
                if status is not None and status not in statuses:
                    raise HttpJsonError(400, "invalid_status")
                candidates = engine.list_candidates(status=status, limit=200)
                for row in candidates:
                    payload = row["payload"]
                    if row["kind"] == "policy_patch":
                        current = engine.get_signal_rule(payload["rule_id"])
                        before = current.to_dict() if current else {}
                        after = payload.get("rule_payload", {}) if payload.get("action") == "upsert" else {}
                    else:
                        current = engine.kernel.storage.get_skill(payload["skill_id"])
                        before = current.to_dict() if current else {}
                        after = payload
                    row["payload_diff"] = {key: dict(before=before.get(key), after=after.get(key))
                                           for key in before.keys() | after.keys() if before.get(key) != after.get(key)}
                return dict(candidates=candidates)
            if action == "ooda":
                with ExitStack() as stack:
                    blockers(stack)
                    return dict(loops=engine.list_ooda_loops())
            with ExitStack() as stack:
                blocked = blockers(stack)
                return dict(rules=[dict(rule.to_dict(), breaker_blocked=rule.rule_id in blocked,
                                        breaker_hint="outcome_unknown" if rule.rule_id in blocked else "")
                                   for rule in engine.list_signal_rules(include_global=True)])
        body = read_json_body(request)
        allowed = ({"loop_id"} if action == "ooda/stop" else {"rule", "rule_id", "enabled", "target"} if action == "rules"
                   else {"candidate_id", "reason", "target"})
        if body.keys() - allowed:
            raise HttpJsonError(400, "unknown_field")
        if action == "ooda/stop":
            with ExitStack() as stack:
                blockers(stack)
                return dict(stopped=engine.stop_ooda_loop(text(body.get("loop_id"))))
        if action.startswith("candidates/"):
            cid = text(body.get("candidate_id"))
            candidate = engine.get_candidate(cid)
            if candidate is None:
                raise HttpJsonError(404, "candidate_not_found")
            operation = action.split("/")[-1]
            if operation == "validate":
                return dict(candidate=engine.validate_candidate(cid, scope=CapabilityScope()))
            reason = clean(text(body.get("reason")))[:500]
            payload = candidate["payload"]
            rule = payload.get("rule_payload", {}) if candidate["kind"] == "policy_patch" else {}
            existing = engine.get_signal_rule(payload["rule_id"]) if candidate["kind"] == "policy_patch" else None
            targets = [candidate.get("target_id"), rule.get("target_id"), rule.get("target")]
            if existing: targets += [existing.target_id, existing.target]
            targets += [step.get("target") for step in payload.get("steps", [])]
            if not any(targets): targets.append(body.get("target"))
            with workbench._trainer_write_lock, ExitStack() as stack:
                authorize(request, targets)
                blocked = blockers(stack)
                if operation == "promote":
                    if payload.get("rule_id") in blocked:
                        raise HttpJsonError(409, "outcome_unknown_blocked")
                    result = engine.promote_candidate(cid, expected_revision=candidate["revision"],
                                                       validation_id=candidate["validation_id"], reason=reason)
                else:
                    result = engine.reject_candidate(cid, reason=reason, expected_revision=candidate["revision"])
            return dict(candidate=result, reason=reason)
        if request.command == "POST":
            raw = body.get("rule")
            toggle = "enabled" in body
            if toggle:
                if "rule" in body or type(body["enabled"]) is not bool:
                    raise HttpJsonError(400, "invalid_rule_toggle")
                existing = engine.get_signal_rule(text(body.get("rule_id")))
                if existing is None: raise HttpJsonError(404, "rule_not_found")
                raw = {**existing.to_dict(), "enabled": body["enabled"]}
            if not isinstance(raw, dict) or raw.keys() - set(SignalTriggerRule.__dataclass_fields__):
                raise HttpJsonError(400, "invalid_rule")
            rule = SignalTriggerRule.from_dict(raw)
        else:
            rule = engine.get_signal_rule(text(body.get("rule_id")))
            if rule is None: raise HttpJsonError(404, "rule_not_found")
        with workbench._trainer_write_lock, ExitStack() as stack:
            authorize(request, [rule.target_id, rule.target])
            if rule.rule_id in blockers(stack):
                raise HttpJsonError(409, "outcome_unknown_blocked")
            existing = engine.get_signal_rule(rule.rule_id)
            if existing:
                authorize(request, [existing.target_id, existing.target, rule.target_id, rule.target])
            if request.command == "POST" and (not toggle or rule.enabled):
                intent = ActionIntent("approval-rule", rule.domain, rule.operation, rule.target, rule.param_template,
                                      origin_trust=OriginTrust(rule.source_trust))
                verdict = engine.policy_gate.evaluate(intent)
                if not verdict.allowed:
                    raise HttpJsonError(403, verdict.reason)
            if request.command == "POST":
                result = engine.save_signal_rule(rule).to_dict()
            else:
                result = dict(deleted=engine.delete_signal_rule(rule.rule_id))
            engine.audit_ledger.append("approval_rule_saved" if request.command == "POST" else "approval_rule_deleted",
                                       dict(rule_id=rule.rule_id))
            return result

    def handle(request):
        try:
            if (request.command != "GET" and not urlsplit(request.path).path.endswith(("/validate", "/ooda/stop"))
                    and not hasattr(workbench, "_trainer_write_lock")):
                raise HttpJsonError(409, "not_armed")
            return clean(_redact(dispatch(request)))
        except HttpJsonError:
            raise
        except (ValueError, TypeError, KeyError):
            raise HttpJsonError(400, "invalid_approval") from None

    workbench.register_ui_plugin("approval", title="审批台", module_url="/plugins/approval.js",
                                 order=45, icon="审", plugin_name="approval")
    for method, action in (("GET", "candidates"), ("POST", "candidates/validate"), ("POST", "candidates/promote"),
                           ("POST", "candidates/reject"), ("GET", "rules"), ("POST", "rules"),
                           ("DELETE", "rules"), ("GET", "ooda"), ("POST", "ooda/stop")):
        workbench.register_api_route(method, "/api/approval/" + action, handle, plugin_name="approval")
