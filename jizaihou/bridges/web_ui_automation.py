"""One-shot scoped arming, quarantined demonstrations and controlled actuation."""
import hmac
from contextlib import nullcontext
import math
from pathlib import Path
import re
import secrets
import threading
import time
from urllib.parse import urlsplit

from jizaihou.bridges.web_ui import HttpJsonError, _redact, read_json_body, send_json
from jizaihou.bridges.web_ui_audit import _redact as redact_audit
from jizaihou.compiler.ooda_loop import OodaController
from jizaihou.compiler.weaver import validate_trigger_pattern
from jizaihou.core.contracts import ActionIntent, ActionReceipt, CompiledJizaishiki, PolicyPatch, CHANNEL_TIER_ORDER
from jizaihou.security.taint_gate import CapabilityScope


def register_automation_plugin(workbench, *, ooda_factory=None):
    engine, lock = workbench.engine, threading.RLock()
    storage = engine.kernel.storage
    home = str(Path(engine.kernel.home).resolve())
    # Budget changes belong to this UI's controller, never to the engine's shared loops.
    ooda = (ooda_factory or OodaController)(engine)
    arm, closed = None, False
    observe_scope = CapabilityScope(read_only=True, allowed_paths=(home,), max_tier=CHANNEL_TIER_ORDER[0])

    def budgets(steps=50):
        ooda.configure_budgets(max_global_flights=1, max_calls_per_loop=2, max_iterations_per_loop=steps,
                              max_runtime_sec_per_loop=60, advisor_timeout_sec=2)
    budgets()

    def text(value, limit=128, *, empty=False):
        if not isinstance(value, str) or len(value) > limit or "\x00" in value or (not empty and not value.strip()):
            raise HttpJsonError(400, "invalid_text")
        return value

    def integer(value, low, high):
        if type(value) is not int or not low <= value <= high: raise HttpJsonError(400, "invalid_integer")
        return value

    def validate_steps(value, domain):
        if not isinstance(value, list) or not 1 <= len(value) <= 100: raise HttpJsonError(400, "invalid_steps")
        result = []
        for item in value:
            if not isinstance(item, dict) or item.keys() - ActionIntent.__dataclass_fields__.keys():
                raise HttpJsonError(400, "invalid_step")
            for key in ("domain", "operation", "target", "intent_id"):
                if key in item: text(item[key], 500, empty=key == "target")
            intent = ActionIntent.from_dict(dict(intent_id="compile", domain=domain) | item)
            result.append(dict(domain=intent.domain, operation=intent.operation, target=intent.target, params=intent.params))
        return result

    def bindings(target):
        return tuple(getattr(target, key) for key in ("hwnd", "pid", "slot_id", "endpoint", "ws_url"))

    def authorize(request, scope):
        nonlocal arm
        headers = request.headers.get_all("X-Jizai-Arm", [])
        token = headers[0] if len(headers) == 1 else ""
        if arm is None or not hmac.compare_digest(token.encode(), arm["token"].encode()): raise HttpJsonError(409, "not_armed")
        if time.monotonic() >= arm["expires"]:
            arm = None
            raise HttpJsonError(409, "arm_expired")
        if arm["scope"] != scope: raise HttpJsonError(403, "arm_scope_mismatch")
        if scope.startswith("act:"):
            target = engine.get_target(scope[4:])
            if target is not arm["target"] or bindings(target) != arm["bindings"]:
                arm = None
                raise HttpJsonError(409, "target_changed")
        arm = None

    def live_blocked(skill_id):
        for controller in (engine.ooda, ooda):
            with controller._lock: triggers = list(controller._triggers.values())
            for trigger in triggers:
                with trigger._lock:
                    ids = {skill_id} | {r.rule_id for r in trigger.rules if r.target == skill_id or r.param_template.get("skill_id") == skill_id}
                    if any(key[1] in ids and state["breaker_state"] == "blocked_unknown" for key, state in trigger._states.items()): return True
        return False

    def stored_blocked(skill_id, conn):
        state = storage.get_skill_runtime_state(skill_id)
        if any(marker in state["last_error"].lower() for marker in ("outcome_unknown", "blocked_unknown")): return True
        # Search the full durable history: an old unknown outcome cannot age out of a UI page.
        return conn.execute("""SELECT 1 FROM action_receipts
            WHERE (json_extract(receipt_json, '$.post_diff.skill_id') = ?
                   OR json_extract(receipt_json, '$.output.compiled_skill_id') = ?)
              AND (json_extract(receipt_json, '$.post_diff.execution_state') = 'outcome_unknown'
                   OR json_extract(receipt_json, '$.output.execution_state') = 'outcome_unknown') LIMIT 1""",
                            (skill_id, skill_id)).fetchone() is not None

    def dispatch(request, action, body):
        nonlocal arm
        if action == "arm":
            scope = text(body.get("scope_key"), 256)
            if scope == "disarm": arm = None; return dict(armed=False)
            target = None
            if scope.startswith("act:"):
                target = engine.get_target(text(scope[4:]))
                if target is None: raise HttpJsonError(404, "target_not_found")
            elif scope not in ("demo", "skills", "ooda"): raise HttpJsonError(400, "invalid_scope")
            arm = dict(scope=scope, target=target, bindings=bindings(target) if target is not None else None,
                       token=secrets.token_hex(32), expires=time.monotonic() + 60)
            return dict(arm_token=arm["token"], scope_key=scope, expires_in=60)
        if action == "skills/status":
            if engine.compiler is None: return dict(skills=[], supported=False)
            result = []
            for skill in engine.compiler.list_skills():
                blocked = live_blocked(skill.skill_id)
                with storage.transaction() as conn: blocked = blocked or stored_blocked(skill.skill_id, conn)
                result.append(dict(skill_id=skill.skill_id, blocked_unknown=blocked))
            return dict(skills=result)
        group = "act:" + text(body.get("target")) if action == "act" else (
            "skills" if action in ("skill/compile", "macro/compile", "candidates/stage") else action.split("/")[0])
        authorize(request, group)
        if action in ("skill/compile", "macro/compile", "candidates/stage"):
            if body.get("confirm") != action: raise HttpJsonError(400, "confirmation_required")
            if action == "candidates/stage":
                kind, payload = body.get("kind"), body.get("payload")
                if not isinstance(kind, str) or kind not in ("policy_patch", "skill") or not isinstance(payload, dict):
                    raise HttpJsonError(400, "invalid_candidate")
                contract = PolicyPatch if kind == "policy_patch" else CompiledJizaishiki
                if payload.keys() - contract.__dataclass_fields__.keys(): raise HttpJsonError(400, "invalid_payload")
                candidate_payload = contract.from_dict(payload)
                if kind == "skill":
                    validate_steps(payload.get("steps"), text(candidate_payload.domain))
                    validate_trigger_pattern(text(candidate_payload.trigger_pattern, 500))
                options = {key: text(body[key], 128, empty=True) for key in ("target_id", "source_kind", "source_id") if key in body}
                candidate = engine.stage_candidate(kind, candidate_payload, **options)
                result = dict(candidate_id=candidate["candidate_id"], status=candidate["status"], next_panel="approval")
            else:
                if engine.compiler is None: raise HttpJsonError(503, "compiler_unavailable")
                name, domain, pattern = (text(body.get(key), 500 if key == "trigger_pattern" else 128)
                                         for key in ("name", "domain", "trigger_pattern"))
                validate_trigger_pattern(pattern)
                schema, staged = body.get("input_schema"), body.get("stage_candidate", True)
                if schema is not None and not isinstance(schema, dict): raise HttpJsonError(400, "invalid_schema")
                if type(staged) is not bool: raise HttpJsonError(400, "invalid_boolean")
                if action == "macro/compile":
                    skill = engine.compile_action_macro(name, domain, pattern, validate_steps(body.get("intents"), domain),
                                                        schema, stage_candidate=staged)
                else:
                    raw, receipts = body.get("receipts"), []
                    if not isinstance(raw, list) or len(raw) > 100: raise HttpJsonError(400, "invalid_receipts")
                    for item in raw:
                        if not isinstance(item, dict) or item.keys() - ActionReceipt.__dataclass_fields__.keys():
                            raise HttpJsonError(400, "invalid_receipt")
                        text(item.get("intent_id"))
                        elapsed = item.get("elapsed_ms", 0)
                        if type(elapsed) not in (int, float) or not 0 <= elapsed <= 3_600_000 or not math.isfinite(elapsed):
                            raise HttpJsonError(400, "invalid_elapsed_ms")
                        receipts.append(ActionReceipt.from_dict(item))
                    override = body.get("steps_override")
                    if override is not None: override = validate_steps(override, domain)
                    if not receipts and not override: raise HttpJsonError(400, "empty_trace")
                    skill = engine.compile_skill(name, domain, pattern, receipts, schema, steps_override=override, stage_candidate=staged)
                cid = None
                if staged:
                    with storage.transaction() as conn:
                        row = conn.execute("SELECT candidate_id FROM automation_candidates WHERE kind='skill' AND json_extract(payload_json, '$.skill_id')=? ORDER BY created_at DESC LIMIT 1", (skill.skill_id,)).fetchone()
                    if row is None: raise HttpJsonError(503, "candidate_not_staged")
                    cid = row["candidate_id"]
                result = dict(skill_id=skill.skill_id, candidate_id=cid, status="pending_review" if staged else "compiled",
                              next_panel="approval" if staged else "automation")
            engine.audit_ledger.append("automation_" + action.replace("/", "_"), result)
            return result
        if action == "demo/record-click":
            button = body.get("button", "left")
            if not isinstance(button, str) or button not in ("left", "right", "middle"): raise HttpJsonError(400, "invalid_button")
            return dict(sample=engine.record_demo_click(text(body.get("session_id")), hwnd=integer(body.get("hwnd"), 1, 2**63 - 1),
                        x=integer(body.get("x"), -(2**31), 2**31 - 1), y=integer(body.get("y"), -(2**31), 2**31 - 1),
                        button=button, label=text(body.get("label", ""), 120, empty=True)))
        if action == "demo/compile":
            prefer = body.get("prefer_uia_invoke", False)
            if type(prefer) is not bool: raise HttpJsonError(400, "invalid_boolean")
            skill = engine.compile_demo_session(text(body.get("session_id")), name=text(body.get("name")),
                         domain=text(body.get("domain", "desktop")), trigger_pattern=text(body.get("trigger_pattern"), 500),
                         prefer_uia_invoke=prefer, stage_candidate=True)
            with storage.transaction() as conn:
                row = conn.execute("SELECT candidate_id FROM automation_candidates WHERE kind='skill' AND json_extract(payload_json, '$.skill_id')=? ORDER BY created_at DESC LIMIT 1", (skill.skill_id,)).fetchone()
            if row is None: raise HttpJsonError(503, "candidate_not_staged")
            result = dict(candidate_id=row["candidate_id"], skill_id=skill.skill_id, name=skill.name, status="pending_review", next_panel="approval")
            engine.audit_ledger.append("automation_demo_compiled", result)
            return result
        if action == "skills/toggle":
            if engine.compiler is None: raise HttpJsonError(503, "compiler_unavailable")
            sid = text(body.get("skill_id")); reason = text(body.get("reason"), 500)
            enabled = body.get("enabled")
            if type(enabled) is not bool: raise HttpJsonError(400, "invalid_boolean")
            if enabled and live_blocked(sid): raise HttpJsonError(409, "outcome_unknown_blocked")
            with storage.transaction(mode="IMMEDIATE") as conn:
                if enabled and stored_blocked(sid, conn): raise HttpJsonError(409, "outcome_unknown_blocked")
                skill = (engine.compiler.enable_skill if enabled else engine.compiler.disable_skill)(sid)
                if skill is None: raise HttpJsonError(404, "skill_not_found")
                result = _redact(redact_audit(dict(skill_id=sid, enabled=enabled, reason=reason)))
                engine.audit_ledger.append("automation_skill_toggled", result)
            return result
        if action.startswith("ooda/"):
            if body.get("allow_patch_persist", False) is not False: raise HttpJsonError(400, "patch_persist_forbidden")
            session = text(body.get("session_id"))
            targets = [target for target in engine.list_targets() if target.get("signal_session_id") == session]
            if len(targets) != 1: raise HttpJsonError(400, "session_target_required")
            options = dict(target_id=targets[0]["target_id"], scope=observe_scope, advisor_scope=observe_scope, allow_patch_persist=False, token_budget=500)
            if action == "ooda/step":
                result = ooda.step(session, **options)
                return result.to_dict() if hasattr(result, "to_dict") else result
            interval = body.get("interval_sec", 1.0)
            if type(interval) not in (int, float) or not math.isfinite(interval) or not 1 <= interval <= 300: raise HttpJsonError(400, "invalid_interval")
            steps = integer(body.get("max_steps", 10), 1, 50)
            if ooda.list_loops(): raise HttpJsonError(409, "ooda_in_progress")
            budgets(steps)
            result = ooda.start_loop(text(body.get("loop_id")), session, interval_sec=interval, **options)
            engine.audit_ledger.append("automation_ooda_started", dict(loop_id=body["loop_id"], session_id=session, max_steps=steps))
            return result
        reason = text(body.get("reason"), 500)
        domain, operation, target = (text(body.get(key)) for key in ("domain", "operation", "target"))
        if body.get("confirm") != f"{domain}:{operation}:{target}": raise HttpJsonError(400, "confirmation_required")
        if domain not in ("desktop", "uia", "visual", "cdp", "trainer", "jrp", "com"): raise HttpJsonError(400, "invalid_domain")
        if operation not in ("click", "type_text", "key_press", "hotkey", "window_restore", "window_focus", "invoke", "set_value",
                             "evaluate_js", "dispatch_click", "insert_text", "get", "set", "describe", "snapshot", "get_compact_ax_tree",
                             "state_table", "state_inspect", "state_mutate", "state_undo", "state_redo", "state_commit",
                             "com_invoke", "com_get_property", "com_set_property"):
            raise HttpJsonError(400, "single_step_required")
        params = body.get("params", {})
        if not isinstance(params, dict): raise HttpJsonError(400, "invalid_params")
        params = dict(params)
        if type(params.get("ignore_human_yield", False)) is not bool:
            raise HttpJsonError(400, "invalid_ignore_human_yield")
        if "await_user_focus_ms" in params: integer(params["await_user_focus_ms"], 0, 30000)
        if "expect" in params: raise HttpJsonError(400, "single_step_required")
        if operation.startswith("com_"):
            prog_id = text(params.get("prog_id", target))
            member = text(params.get("method" if operation == "com_invoke" else "property"))
            if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)+", prog_id) or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", member):
                raise HttpJsonError(400, "invalid_com_identifier")
            args, timeout = params.get("args", []), params.get("timeout", 15)
            if not isinstance(args, list) or len(args) > 16: raise HttpJsonError(400, "invalid_args")
            if type(timeout) not in (int, float) or not 0.1 <= timeout <= 15: raise HttpJsonError(400, "invalid_timeout")
            if operation == "com_set_property" and "value" not in params: raise HttpJsonError(400, "value_required")
        handle = engine.get_target(target)
        if handle is None: raise HttpJsonError(404, "target_not_found")
        for key in ("hwnd", "pid", "slot_id", "endpoint", "ws_url"):
            bound = getattr(handle, key)
            if key in params and (bound is None or type(params[key]) is not type(bound) or params[key] != bound):
                raise HttpJsonError(403, "target_binding_mismatch")
            if bound is not None: params[key] = bound
        tier = CHANNEL_TIER_ORDER[integer(body.get("max_tier", 3), 0, 3)]
        intent = ActionIntent("automation-" + secrets.token_hex(12), domain, operation, target, params, max_tier=tier)
        if engine.compiler is not None and engine.compiler.match_skill(intent) is not None: raise HttpJsonError(409, "macro_not_single_step")
        scope = CapabilityScope(allowed_paths=(home,), allowed_operations=(operation,), max_tier=tier)
        receipt = engine.execute(intent, scope=scope)
        result = _redact(redact_audit(receipt.to_dict()))
        engine.audit_ledger.append("automation_act", _redact(redact_audit(dict(domain=domain, operation=operation, target=target, reason=reason, receipt=result))))
        if not receipt.pre_guard_passed:
            send_json(request, 403, dict(error="policy_denied", receipt=result))
            return None
        return dict(receipt=result)

    allowed = {"arm": {"scope_key"}, "skills/status": set(),
               "skill/compile": {"name", "domain", "trigger_pattern", "receipts", "input_schema", "steps_override", "stage_candidate", "confirm"},
               "macro/compile": {"name", "domain", "trigger_pattern", "intents", "input_schema", "stage_candidate", "confirm"},
               "candidates/stage": {"kind", "payload", "target_id", "source_kind", "source_id", "confirm"},
               "demo/record-click": {"session_id", "hwnd", "x", "y", "button", "label"},
               "demo/compile": {"session_id", "name", "domain", "trigger_pattern", "prefer_uia_invoke", "stage_candidate"},
               "skills/toggle": {"skill_id", "enabled", "reason"}, "ooda/start": {"loop_id", "session_id", "interval_sec", "max_steps", "allow_patch_persist"},
               "ooda/step": {"session_id", "allow_patch_persist"}, "act": {"domain", "operation", "target", "params", "max_tier", "reason", "confirm"}}

    def handle(request):
        if request.token_role != "admin" and request.command != "GET": raise HttpJsonError(403, "readonly_token")
        action = urlsplit(request.path).path.removeprefix("/api/automation/")
        body = {} if request.command == "GET" else read_json_body(request)
        if body.keys() - allowed[action]: raise HttpJsonError(400, "unknown_field")
        with lock, (engine._target_lock if action in ("arm", "act") else nullcontext()):
            if closed: raise HttpJsonError(503, "automation_stopped")
            try:
                result = dispatch(request, action, body)
                if action == "arm": return result
                return _redact(redact_audit(result)) if result is not None else None
            except HttpJsonError: raise
            except PermissionError: raise HttpJsonError(403, "permission_denied") from None
            except (TypeError, ValueError, KeyError): raise HttpJsonError(400, "invalid_automation_request") from None
            except (OSError, RuntimeError): raise HttpJsonError(503, "automation_unavailable") from None

    def stop():
        nonlocal closed, arm
        with lock: closed, arm = True, None
        with ooda._lock:
            threads = [job[2] for job in ooda._loops.values()]
            threads += [flight["thread"] for flight in ooda._flights.values() if flight.get("thread") is not None]
        ooda.close()
        for thread in threads:
            if thread is not threading.current_thread(): thread.join()

    workbench.register_ui_plugin("automation", title="自动化与试探", module_url="/plugins/automation.js", order=47, icon="X", plugin_name="automation")
    for action in allowed:
        workbench.register_api_route("GET" if action == "skills/status" else "POST", "/api/automation/" + action,
                                     handle, plugin_name="automation", read_only=action == "skills/status")
    workbench.register_stop_hook(stop, plugin_name="automation")
