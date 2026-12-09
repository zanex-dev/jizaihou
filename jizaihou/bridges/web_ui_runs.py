"""Revisioned CLI cards and lifecycle ownership for UI-started demos."""
from pathlib import Path
import json
import re
import secrets
from socket import create_connection
import threading
import time
from urllib.parse import parse_qs, urlsplit

from jizaihou.bridges.web_ui import HttpJsonError, _local_endpoint, _redact, read_json_body, send_json
from jizaihou.bridges.web_ui_audit import _redact as redact_audit
from jizaihou.launcher.cli_runner import ControlledCliRunner, load_run_profile
from jizaihou.protocol.jrp import JrpLoopbackClient, JrpProtocolError, parse_loopback_endpoint, _redact_run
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
        if action == "watch":
            endpoint = body.get("endpoint")
            if not _local_endpoint(endpoint): raise HttpJsonError(400, "invalid_loopback_endpoint")
            rid = text(body.get("run_id"))
            if not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", rid): raise HttpJsonError(400, "invalid_run_id")
            token = body.get("auth_token")
            if token is not None: text(token, 4096)
            epoch, seq, limit = body.get("after_epoch"), body.get("after_seq", 0), body.get("max_events", 100)
            if epoch is not None: text(epoch)
            if type(seq) is not int or seq < 0 or type(limit) is not int or not 1 <= limit <= 200 or epoch is None and seq != 0:
                raise HttpJsonError(400, "invalid_cursor_or_limit")
            client = JrpLoopbackClient(timeout=1)
            try:
                snap = client.run_snapshot(endpoint, rid, auth_token=token)
                cursor = snap["cursor"]
                if (not isinstance(cursor, dict) or not isinstance(cursor.get("epoch"), str)
                        or type(cursor.get("seq")) is not int or cursor["seq"] < 0): raise ValueError("invalid snapshot cursor")
                events = []
                if epoch is None:
                    events.append(dict(kind="snapshot", snapshot=snap, cursor=cursor))
                elif cursor != dict(epoch=epoch, seq=seq):
                    cursor = dict(epoch=epoch, seq=seq)
                    # iter_run_events disables socket timeouts after its acknowledgement.
                    # A short HTTP pull instead bounds this subscription, including idle runs.
                    with create_connection(parse_loopback_endpoint(endpoint), timeout=1) as sock:
                        payload = dict(jsonrpc="2.0", id=1, method="jrp.listen", params=dict(run_id=rid, after=cursor), auth_token=token)
                        sock.sendall((json.dumps(payload) + "\n").encode("utf-8"))
                        deadline = time.monotonic() + 0.5
                        with sock.makefile("rb") as stream:
                            for _ in range(limit + 1):
                                remaining = deadline - time.monotonic()
                                if remaining <= 0: break
                                sock.settimeout(remaining)
                                try: raw = stream.readline(1048577)
                                except TimeoutError: break
                                if not raw: break
                                if len(raw) > 1048576: raise ValueError("event too large")
                                frame = json.loads(raw)
                                if not isinstance(frame, dict) or frame.get("error"): raise ValueError("invalid frame")
                                if frame.get("method") != "jrp.event":
                                    if frame.get("id") != 1 or not isinstance(frame.get("result"), dict): raise ValueError("invalid acknowledgement")
                                    continue
                                event = frame["params"]
                                if not isinstance(event, dict) or event.get("run_id") != rid: raise ValueError("invalid event")
                                next_cursor = event["cursor"]
                                if event.get("kind") == "resync_required":
                                    event["snapshot"] = client.run_snapshot(endpoint, rid, auth_token=token)
                                    next_cursor = event["snapshot"]["cursor"]
                                    event["cursor"] = next_cursor
                                if (not isinstance(next_cursor, dict) or not isinstance(next_cursor.get("epoch"), str)
                                        or type(next_cursor.get("seq")) is not int or next_cursor["seq"] < 0
                                        or event.get("kind") != "resync_required" and (next_cursor["epoch"] != cursor["epoch"] or next_cursor["seq"] <= cursor["seq"])):
                                    raise ValueError("invalid cursor")
                                events.append(event); cursor = next_cursor
                                if len(events) >= limit or event.get("kind") == "resync_required": break
                return _redact(redact_audit(_redact_run(dict(events=events, epoch=cursor["epoch"], seq=cursor["seq"]), token)))
            except (OSError, JrpProtocolError):
                raise HttpJsonError(503, "remote_run_unavailable") from None
            except (ValueError, TypeError, KeyError):
                raise HttpJsonError(502, "invalid_remote_run") from None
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
        if action in ("start-demo", "start-profile"):
            if body.get("confirm") != action.replace("-", "_"): raise HttpJsonError(400, "confirmation_required")
            rid = text(body.get("run_id", secrets.token_hex(12)))
            if not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", rid): raise HttpJsonError(400, "invalid_run_id")
            if storage.get_run(rid) is not None: raise HttpJsonError(409, "run_exists")
            if action == "start-profile":
                paths = {}
                for key in ("cwd", "profile_file", "frozen_root"):
                    raw = Path(text(body.get(key), 2048))
                    path = home / raw
                    if (".." in raw.parts or any(":" in p for p in raw.parts if p != raw.anchor)
                            or not path.is_relative_to(home) or any(p.is_symlink() or p.is_junction() for p in (path, *path.parents))):
                        raise HttpJsonError(400, "path_forbidden")
                    path = path.resolve()
                    if not path.is_relative_to(home): raise HttpJsonError(400, "path_forbidden")
                    paths[key] = path
                if not paths["cwd"].is_dir() or not paths["profile_file"].is_file(): raise HttpJsonError(400, "invalid_profile_path")
                frozen_run = paths["frozen_root"] / rid
                if frozen_run.exists() or frozen_run.is_symlink() or frozen_run.is_junction() or not frozen_run.resolve().is_relative_to(home):
                    raise HttpJsonError(400, "path_forbidden")
                profile = load_run_profile(paths["profile_file"])
                path = paths["cwd"]
            else:
                path = demo_path(body.get("cwd", "runs-demo/" + rid))
            if sum(snapshot(run_id)["state"] not in TERMINAL_STATES or run_id in runner._jobs for run_id in owned) >= 2:
                raise HttpJsonError(429, "run_limit")
            if action == "start-profile":
                runner.start_profile(path, profile, run_id=rid, frozen_root=paths["frozen_root"])
            else:
                runner.start_demo(path, run_id=rid)
            owned.add(rid)
            run = snapshot(rid)
            engine.audit_ledger.append("runs_profile_started" if action == "start-profile" else "runs_demo_started", dict(run_id=rid))
            send_json(request, 201, dict(run_id=rid, state=run["state"]))
            return None
        run_id = text(body.get("run_id")); snapshot(run_id)
        if run_id not in owned: raise HttpJsonError(409, "run_not_managed")
        state = runner.cancel(run_id)
        engine.audit_ledger.append("runs_cancelled", dict(run_id=run_id, state=state))
        workbench.publish_event("runs", dict(kind="cancelled", run_id=run_id, state=state))
        return dict(run_id=run_id, state=state)

    allowed = {"list": set(), "detail": set(), "respond": {"run_id", "decision_id", "expected_revision", "answer"},
               "start-demo": {"confirm", "cwd", "run_id"}, "cancel": {"run_id"},
               "start-profile": {"confirm", "cwd", "profile_file", "frozen_root", "run_id"},
               "watch": {"endpoint", "run_id", "auth_token", "after_epoch", "after_seq", "max_events"}}

    def handle(request):
        parsed = urlsplit(request.path); action = parsed.path.removeprefix("/api/runs/")
        body = {} if request.command == "GET" else read_json_body(request)
        if body.keys() - allowed[action]: raise HttpJsonError(400, "unknown_field")
        if action == "watch":
            if parsed.query: raise HttpJsonError(400, "query_forbidden")
            return dispatch(request, action, body, {})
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
                                     handle, plugin_name="runs", read_only=action in ("list", "detail", "watch"))
    workbench.register_stop_hook(stop, plugin_name="runs")
