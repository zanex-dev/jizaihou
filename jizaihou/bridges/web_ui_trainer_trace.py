"""Bounded Python/CDP trace ownership and target-armed heap radar."""
import math
import json
import re
import secrets
import threading
from urllib.parse import parse_qs, urlsplit

from jizaihou.bridges.web_ui import HttpJsonError, read_json_body
from jizaihou.bridges.web_ui_audit import _redact
from jizaihou.core.contracts import ActionIntent
from jizaihou.protocol.cdp_bridge import CdpVirtualStateSlot
from jizaihou.security.taint_gate import CapabilityScope
from jizaihou.signal.sanitizer import SignalSanitizer
from jizaihou.state.live_slot import LiveStateSlot


def register_trainer_trace_plugin(workbench):
    engine = workbench.engine
    lock = threading.RLock()
    traces = {}
    closed = False
    sanitizer = SignalSanitizer(extra_secrets=tuple(t for t in (workbench.token, workbench.read_only_token) if t))

    def clean(value):
        if isinstance(value, dict): return {clean(str(k)): clean(v) for k, v in value.items()}
        if isinstance(value, (list, tuple)): return [clean(v) for v in value]
        if isinstance(value, str):
            value = re.sub(r'(?<![\w])(?:[A-Za-z]:[/\\]|\\\\|/)[^\s"\'<>|]+', "[path]", value)
            return sanitizer.sanitize_text(value)
        return None if isinstance(value, float) and not math.isfinite(value) else value

    def text(value):
        if not isinstance(value, str) or not value.strip() or len(value) > 2048:
            raise HttpJsonError(400, "invalid_text")
        return value.strip()

    def resolve(target):
        target = text(target)
        handle = engine.get_target(target)
        sid = handle.slot_id if handle else target
        with engine._provider_lock: slot = engine.state_slots.get(sid)
        if slot is None: raise HttpJsonError(404, "slot_not_found")
        if not isinstance(slot, (LiveStateSlot, CdpVirtualStateSlot)):
            raise HttpJsonError(400, "unsupported_slot")
        return sid, slot

    def execute(sid, operation, params):
        result = engine.execute(ActionIntent("trace-ui-" + secrets.token_hex(8), "reality", operation, sid, params),
                                scope=CapabilityScope(allowed_operations=(operation,)))
        if not result.ok:
            raise HttpJsonError(403 if not result.pre_guard_passed else 400, result.error or "trace_failed")
        return result.output

    def owns(record):
        slot = record["slot"]
        if isinstance(slot, LiveStateSlot):
            return slot._tracer is record["tracer"] and slot._tracer._deadline == record["deadline"]
        return slot._session.evaluate_json(
            "Boolean(globalThis.__JIZAI_TRACE__ && globalThis.__JIZAI_TRACE__.__ui_owner === " + json.dumps(record["owner"]) + ")")

    def finish(sid, slot):
        with workbench._trainer_write_lock, engine._provider_lock, lock:
            record = traces.get(sid)
            if record is None or record["slot"] is not slot or not record["active"]:
                return record["report"] if record else dict(active=False, events=[])
            record["timer"].cancel()
            if not owns(record):
                record.update(active=False, report=dict(active=False, events=[], error="trace_replaced"))
                return record["report"]
            try:
                with engine._provider_lock:
                    result = execute(sid, "state_trace_stop", {}) if engine.state_slots.get(sid) is slot else slot.trace_stop()
                record["report"] = result
                return result
            finally: record["active"] = False

    def deadline(sid, record):
        with workbench._trainer_write_lock, engine._provider_lock, lock:
            if traces.get(sid) is not record or not record["active"]:
                return
            try:
                finish(sid, record["slot"])
                workbench.publish_event("trainer", dict(kind="trace_stopped", target=sid))
            except Exception as exc:
                record["report"] = dict(active=False, events=[], error=type(exc).__name__)
                workbench.publish_event("trainer", dict(kind="trace_error", target=sid, error=type(exc).__name__))

    def stop():
        nonlocal closed
        with lock:
            closed = True
            records = tuple(traces.items())
            for _, record in records: record["timer"].cancel()
        # Deadline callbacks may be waiting for the trace lock.
        for _, record in records:
            if record["timer"] is not threading.current_thread(): record["timer"].join()
        errors = []
        for sid, record in records:
            try: finish(sid, record["slot"])
            except Exception as exc: errors.append(exc)
        if errors: raise ExceptionGroup("Trace cleanup failed", errors)

    def dispatch(request):
        parsed = urlsplit(request.path)
        action = parsed.path.removeprefix("/api/trainer/")
        body = read_json_body(request) if request.command != "GET" else {}
        query = parse_qs(parsed.query, keep_blank_values=True)
        if action == "trace/hits":
            if query.keys() - {"target", "after"} or any(len(v) != 1 for v in query.values()):
                raise HttpJsonError(400, "invalid_query")
            sid, slot = resolve(query.get("target", [None])[0])
            after = query.get("after", ["0"])[0]
            if not re.fullmatch(r"[0-9]{1,4}", after) or int(after) > 500:
                raise HttpJsonError(400, "invalid_after")
            with lock:
                record = traces.get(sid)
                if record is None or record["slot"] is not slot:
                    return dict(active=False, events=[], next_after=0)
                if record["active"] and not owns(record):
                    record.update(active=False, report=dict(events=[], error="trace_replaced"))
                if record["active"]:
                    if isinstance(slot, LiveStateSlot):
                        with slot._tracer._lock: report = slot._tracer._build_report_locked()
                    else:
                        with slot._lock:
                            report = dict(events=slot._session.evaluate_json(
                                "(globalThis.__JIZAI_TRACE__ && globalThis.__JIZAI_TRACE__.events || []).slice(0,500)"))
                else: report = record["report"]
                events = report.get("events", [])[:record["max_hits"]]
                return dict(active=record["active"], events=[dict(item, sequence=i+1) for i, item in enumerate(events) if i >= int(after)],
                            next_after=len(events), error=report.get("error"))
        fields = {"trace/start": {"target", "path", "max_hits", "duration_s"}, "trace/stop": {"target"},
                  "radar/find": {"target", "type_name", "limit"}, "radar/promote": {"target", "path", "name", "confirm"}}
        if body.keys() - fields[action]: raise HttpJsonError(400, "unknown_field")
        sid, slot = resolve(body.get("target"))
        if not any(p["id"] == "trainer_write" and p["status"] == "active" for p in workbench.manifest()["plugins"]):
            raise HttpJsonError(409, "not_armed")
        with workbench._trainer_write_lock, engine._provider_lock:
            _, authorized = workbench._trainer_write_authorize(request, sid)
            if authorized is not slot or engine.state_slots.get(sid) is not slot:
                raise HttpJsonError(409, "not_armed")
            with lock:
                if closed: raise HttpJsonError(503, "trace_stopped")
                if action == "trace/start":
                    hits, duration = body.get("max_hits", 200), body.get("duration_s", 5)
                    if (type(hits) is not int or not 1 <= hits <= 500 or type(duration) not in (int, float)
                            or not math.isfinite(duration) or not 0 < duration <= 60):
                        raise HttpJsonError(400, "invalid_trace_limit")
                    path = text(body.get("path"))
                    if (sid in traces and traces[sid]["active"] or
                            isinstance(slot, LiveStateSlot) and slot._tracer.is_active or
                            isinstance(slot, CdpVirtualStateSlot) and getattr(slot, "_trace_active", False)):
                        raise HttpJsonError(409, "trace_in_use")
                    if sid not in traces and len(traces) >= 8:
                        inactive = next((key for key, row in traces.items() if not row["active"]), None)
                        if inactive is None: raise HttpJsonError(429, "trace_limit")
                        del traces[inactive]
                    params = dict(watch_paths=[path], max_events=hits, duration_sec=duration)
                    if isinstance(slot, CdpVirtualStateSlot): params = dict(target_path=path, max_events=hits)
                    result = execute(sid, "state_trace_start", params)
                    record = dict(slot=slot, active=True, max_hits=hits, report=dict(events=[]))
                    if isinstance(slot, LiveStateSlot):
                        record.update(tracer=slot._tracer, deadline=slot._tracer._deadline)
                    else:
                        record["owner"] = secrets.token_hex(16)
                        slot._session.evaluate_json(
                            "Boolean(globalThis.__JIZAI_TRACE__ && (globalThis.__JIZAI_TRACE__.__ui_owner = " + json.dumps(record["owner"]) + "))")
                    timer = threading.Timer(duration, deadline, args=(sid, record)); timer.daemon = True
                    record["timer"] = timer
                    traces[sid] = record
                    timer.start()
                    return result
                if action == "trace/stop": return finish(sid, slot)
                if action == "radar/find":
                    limit = body.get("limit", 20)
                    if type(limit) is not int or not 1 <= limit <= 200: raise HttpJsonError(400, "invalid_limit")
                    return execute(sid, "state_heap_find", dict(class_name=text(body.get("type_name")), max_results=limit,
                                                               mount_prefix="radar_"))
                if body.get("confirm") != sid: raise HttpJsonError(400, "confirmation_required")
                path, name = text(body.get("path")), text(body.get("name"))
                intent = ActionIntent("radar-promote", "reality", "state_register_entry", sid, dict(path=path, name=name))
                verdict = engine.policy_gate.evaluate(intent)
                if not verdict.allowed: raise HttpJsonError(403, verdict.reason)
                result = engine.promote_scanned_address(sid, path, name=name, writable=False)
                engine.audit_ledger.append("trainer_radar_promoted", dict(target=sid, name=name))
                return result

    def handle(request):
        try: return clean(_redact(dispatch(request)))
        except HttpJsonError: raise
        except (ValueError, TypeError, KeyError): raise HttpJsonError(400, "invalid_trace_request") from None

    workbench.register_ui_plugin("trainer_trace", title="追踪与堆雷达", module_url="/plugins/trainer_trace.js",
                                 order=37, icon="追", plugin_name="trainer_trace")
    for action in ("trace/start", "trace/stop", "radar/find", "radar/promote"):
        workbench.register_api_route("POST", "/api/trainer/" + action, handle, plugin_name="trainer_trace")
    workbench.register_api_route("GET", "/api/trainer/trace/hits", handle, plugin_name="trainer_trace")
    workbench.register_stop_hook(stop, plugin_name="trainer_trace")
