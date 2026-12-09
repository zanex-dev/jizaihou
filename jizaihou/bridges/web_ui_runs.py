"""Revisioned CLI cards and lifecycle ownership for UI-started demos."""
from pathlib import Path
import re
import secrets
import threading
from urllib.parse import parse_qs, urlsplit

from jizaihou.bridges.web_ui import HttpJsonError, _redact, read_json_body, send_json
from jizaihou.bridges.web_ui_audit import _redact as redact_audit
from jizaihou.launcher.cli_runner import ControlledCliRunner
from jizaihou.protocol.run_events import RunEventBridge, TERMINAL_STATES


def register_runs_plugin(workbench, *, runner_factory=None):
    engine = workbench.engine
    storage = engine.kernel.storage
    home = Path(engine.kernel.home).resolve()
    # Loading cards must never recover, probe or alter another running owner's snapshots.
    bridge = RunEventBridge(storage, recover_on_init=False)
    runner = (runner_factory or ControlledCliRunner)(bridge)
    owned, lock = set(), threading.RLock()
    closed = False

    def text(value, limit=128):
        if not isinstance(value, str) or not value.strip() or len(value) > limit or any(ord(c) < 32 for c in value):
            raise HttpJsonError(400, "invalid_text")
        return value

    def snapshot(run_id):
        run = storage.get_run(text(run_id))
        if run is None: raise HttpJsonError(404, "run_not_found")
        return run

    def clean(run):
        result = _redact(redact_audit(run))
        for key in ("cwd", "log_path"):
            if result.get(key): result[key] = "[path]"
        result["log_tail"] = str(result.get("log_tail", "")).encode("utf-8")[-8192:].decode("utf-8", errors="ignore")
        result["signal_sketch"] = str(result.get("signal_sketch", "")).encode("utf-8")[:512].decode("utf-8", errors="ignore")
        needed = run.get("needs_user")
        result["needs_user"] = bool(run.get("pending")) or (needed is True or isinstance(needed, str) and needed not in ("", "无需操作"))
        return result

    def demo_path(value):
        raw = Path(text(value, 2048))
        path = home / raw
        if ".." in path.parts or not path.is_relative_to(home) or any(p.is_symlink() or p.is_junction() for p in (path, *path.parents)):
            raise HttpJsonError(400, "path_forbidden")
        path = path.resolve()
        if not path.is_relative_to(home) or path == home or (path.exists() and (not path.is_dir() or any(path.iterdir()))):
            raise HttpJsonError(400, "empty_demo_directory_required")
        return path

    def dispatch(request, action, body, query):
        if action == "list":
            raw = query.get("limit", ["50"])[0]
            if not re.fullmatch(r"[0-9]{1,3}", raw) or not 1 <= int(raw) <= 200: raise HttpJsonError(400, "invalid_limit")
            keys = ("run_id", "target_id", "stage", "attempt", "state", "revision", "progress", "signal_phase", "waiting_reason", "needs_user", "cwd", "log_path")
            return dict(runs=[{k: v for k, v in clean(run).items() if k in keys} for run in storage.list_runs()[:int(raw)]], limit=int(raw))
        if action == "detail":
            run = snapshot(query.get("run_id", [None])[0])
            return dict(run=clean(run), handoffs=_redact(redact_audit(storage.list_run_handoffs(run["run_id"]))))
        if action == "respond":
            run_id = text(body.get("run_id")); decision = text(body.get("decision_id"))
            revision = body.get("expected_revision")
            if type(revision) is not int or revision < 1: raise HttpJsonError(400, "invalid_revision")
            answer = text(body.get("answer"), 2000)
            run = snapshot(run_id)
            if revision != run["revision"]: raise HttpJsonError(409, "revision_conflict")
            result = runner.bridge.respond(run_id, decision, revision, answer)
            if result["status"] == "stale": raise HttpJsonError(409, "revision_conflict")
            if result["status"] not in ("applied", "already_applied"): raise HttpJsonError(400, "response_rejected")
            engine.audit_ledger.append("runs_responded", _redact(redact_audit(dict(run_id=run_id, decision_id=decision, expected_revision=revision, answer=answer))))
            workbench.publish_event("runs", dict(kind="responded", run_id=run_id, revision=result["revision"]))
            return result
        if action == "start-demo":
            if body.get("confirm") != "start_demo": raise HttpJsonError(400, "confirmation_required")
            rid = text(body.get("run_id", secrets.token_hex(12)))
            if not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", rid): raise HttpJsonError(400, "invalid_run_id")
            if storage.get_run(rid) is not None: raise HttpJsonError(409, "run_exists")
            path = demo_path(body.get("cwd", "runs-demo/" + rid))
            if sum(snapshot(run_id)["state"] not in TERMINAL_STATES or run_id in runner._jobs for run_id in owned) >= 2:
                raise HttpJsonError(429, "run_limit")
            runner.start_demo(path, run_id=rid); owned.add(rid)
            run = snapshot(rid)
            engine.audit_ledger.append("runs_demo_started", dict(run_id=rid))
            send_json(request, 201, dict(run_id=rid, state=run["state"]))
            return None
        run_id = text(body.get("run_id")); snapshot(run_id)
        if run_id not in owned: raise HttpJsonError(409, "run_not_managed")
        state = runner.cancel(run_id)
        engine.audit_ledger.append("runs_cancelled", dict(run_id=run_id, state=state))
        workbench.publish_event("runs", dict(kind="cancelled", run_id=run_id, state=state))
        return dict(run_id=run_id, state=state)

    allowed = {"list": set(), "detail": set(), "respond": {"run_id", "decision_id", "expected_revision", "answer"},
               "start-demo": {"confirm", "cwd", "run_id"}, "cancel": {"run_id"}}

    def handle(request):
        parsed = urlsplit(request.path); action = parsed.path.removeprefix("/api/runs/")
        body = {} if request.command == "GET" else read_json_body(request)
        if body.keys() - allowed[action]: raise HttpJsonError(400, "unknown_field")
        with lock:
            if closed: raise HttpJsonError(503, "runs_stopped")
            try: return dispatch(request, action, body, parse_qs(parsed.query, keep_blank_values=True))
            except HttpJsonError: raise
            except PermissionError: raise HttpJsonError(403, "permission_denied") from None
            except (ValueError, TypeError, KeyError): raise HttpJsonError(400, "invalid_run_request") from None
            except OSError: raise HttpJsonError(503, "runner_unavailable") from None

    def stop():
        nonlocal closed
        with lock:
            closed = True
            with runner._lock: threads = [job["thread"] for job in runner._jobs.values()]
            runner.close()
        # Runner.close only briefly joins; the UI must await the owned observers' final cleanup.
        for thread in threads: thread.join()

    workbench.register_ui_plugin("runs", title="运行卡片", module_url="/plugins/runs.js", order=15, icon="R", plugin_name="runs")
    for action in allowed:
        workbench.register_api_route("GET" if action in ("list", "detail") else "POST", "/api/runs/" + action,
                                     handle, plugin_name="runs", read_only=action in ("list", "detail"))
    workbench.register_stop_hook(stop, plugin_name="runs")
