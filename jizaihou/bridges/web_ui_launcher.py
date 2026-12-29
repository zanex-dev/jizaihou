"""Local CDP and explicitly confirmed, inspect-only managed Python launches."""
import json
import math
from pathlib import Path
import re
import secrets
import threading
import time
from urllib.parse import parse_qs, urlsplit

from jizaihou.bridges.web_ui import HttpJsonError, _redact, read_json_body
from jizaihou.bridges.web_ui_audit import _redact as redact_audit
from jizaihou.bridges.web_ui_trainer import _jrp_endpoint
from jizaihou.core.contracts import ActionIntent
from jizaihou.cdp_connections import ConnectionOwner
from jizaihou.protocol.cdp_bridge import CdpVirtualStateSlot
from jizaihou.security.taint_gate import CapabilityScope


def register_launcher_plugin(workbench):
    engine = workbench.engine
    manager = getattr(engine, "cdp_connections", None)
    if manager:
        owner = workbench.cdp_owner = ConnectionOwner()
    lock = threading.RLock()
    processes = {}
    closed = False
    root = Path(engine.kernel.home).resolve()

    def text(value, *, empty=False, limit=2048):
        if not isinstance(value, str) or len(value) > limit or "\x00" in value or (not empty and not value.strip()):
            raise HttpJsonError(400, "invalid_text")
        return value

    def ws_url(value):
        value = text(value)
        if any(c.isspace() or ord(c) < 32 for c in value): raise HttpJsonError(400, "invalid_ws_url")
        parsed = urlsplit(value)
        if parsed.scheme != "ws": raise HttpJsonError(400, "invalid_ws_scheme")
        if parsed.hostname not in ("127.0.0.1", "localhost", "::1"):
            raise HttpJsonError(403, "non_loopback_ws")
        if parsed.username is not None or parsed.password is not None or parsed.fragment or (parsed.port is not None and not 1 <= parsed.port <= 65535):
            raise HttpJsonError(400, "invalid_ws_url")
        return value

    def path(value, *, directory=False):
        value = text(value)
        candidate = Path(value)
        if ".." in candidate.parts: raise HttpJsonError(400, "path_forbidden")
        candidate = (root / candidate).resolve()
        if not candidate.is_relative_to(root) or not (candidate.is_dir() if directory else candidate.is_file()):
            raise HttpJsonError(400, "path_forbidden")
        return str(candidate)

    def authorized(request, target):
        if not hasattr(workbench, "_trainer_write_authorize"):
            raise HttpJsonError(503, "trainer_write_unavailable")
        sid, slot = workbench._trainer_write_authorize(request, text(target))
        if engine.state_slots.get(sid) is not slot and engine.cdp_slot(sid) is not slot:
            raise HttpJsonError(409, "slot_changed")
        return sid, slot

    def terminate(launch_id):
        record = processes.get(launch_id)
        if record is None: raise HttpJsonError(404, "launch_not_found")
        proc = record["process"]
        connections = getattr(workbench, "_trainer_jrp_connections", {})
        binding = connections.get(proc.slot_id)
        if (binding is not None and engine.managed_processes.get(proc.slot_id) is proc
                and engine.get_target(proc.slot_id) is binding[0] and binding[0].endpoint == binding[1]):
            release = getattr(workbench, "_trainer_write_release", None)
            if release:
                release(proc.slot_id)
        # A retained process identity never grants permission to close a replacement slot/target.
        proc.terminate()
        if binding is not None and connections.get(proc.slot_id) is binding:
            connections.pop(proc.slot_id)
        with engine._provider_lock, engine._target_lock:
            owned = engine.managed_processes.get(proc.slot_id) is proc
            if owned: del engine.managed_processes[proc.slot_id]
            target = engine.get_target(proc.slot_id)
            if (owned and target is not None and target.pid == proc.pid and target.endpoint == proc.endpoint
                    and target.slot_id == proc.slot_id and target.hwnd is None and target.ws_url is None
                    and target.signal_session_id is None and proc.slot_id not in engine.state_slots):
                del engine.targets[proc.slot_id]
                engine._auto_session_targets.discard(proc.slot_id)
        del processes[launch_id]
        return dict(stopped=True, launch_id=launch_id)

    def stop():
        nonlocal closed
        with lock:
            closed = True
            if manager:
                manager.release(owner)
            errors = []
            for launch_id in list(processes):
                try: terminate(launch_id)
                except Exception as exc: errors.append(exc)
            if errors: raise ExceptionGroup("Launcher cleanup failed", errors)

    def dispatch(request, action, body, query):
        if action == "cdp/status":
            status = manager.status(owner)
            if request.token_role != "admin":
                return {key: status[key] for key in ("state", "keepalive_available")}
            return status
        if action == "cdp/connection":
            op = body.get("action")
            if op == "connect" and body.keys() == {"action", "port"}:
                return manager.connect(owner, body["port"])
            if op not in ("keepalive", "disconnect"):
                raise HttpJsonError(400, "invalid_connection_action")
            cid = text(body.get("connection_id"))
            if cid != manager.status(owner)["connection_id"]:
                raise HttpJsonError(409, "connection_changed")
            if op == "disconnect" and body.keys() == {"action","connection_id"}:
                return manager.disconnect(owner, cid)
            if op == "keepalive" and body.keys() == {"action","connection_id","hold_s"}:
                try:
                    return manager.set_hold(owner, cid, body["hold_s"])
                except LookupError:
                    raise HttpJsonError(503, "keepalive_unavailable") from None
            raise HttpJsonError(400, "invalid_connection_fields")
        if action == "cdp/page":
            if request.token_role != "admin":
                raise HttpJsonError(403, "permission_denied")
            if text(body.get("connection_id")) != manager.status(owner)["connection_id"]:
                raise HttpJsonError(409, "connection_changed")
            return engine.manage_cdp_page(**body)
        if action == "cdp/targets":
            if manager and request.token_role == "admin":
                state = manager.status(owner)
                if state["state"] == "connected":
                    pages = manager.pages(owner, state["connection_id"])
                    return dict(targets=_redact(redact_audit(pages)), diagnostics=[],
                                connection_id=state["connection_id"])
            ports = query.get("ports", [None])[0]
            ports = None if ports is None else [int(p) for p in ports.split(",")]
            timeout = float(query.get("timeout", ["0.5"])[0])
            if (ports is not None and (not 1 <= len(ports) <= 16 or any(not 1 <= p <= 65535 for p in ports))) or not math.isfinite(timeout) or not 0.1 <= timeout <= 1:
                raise HttpJsonError(400, "invalid_scan")
            found = engine.discover_cdp_targets(ports, timeout=timeout)
            targets = []
            diagnostics = [target for target in found if target.get("reason_code")]
            for target in found:
                value = target.get("webSocketDebuggerUrl") or target.get("ws_url")
                try: url = ws_url(value)
                except HttpJsonError: continue  # Discovery may include remote or non-page entries.
                if urlsplit(url).query: continue  # Credential-bearing URLs are never echoed to the browser.
                targets.append(dict(title=_redact(redact_audit(target.get("title", ""))), ws_url=url))
            return dict(targets=targets, diagnostics=_redact(redact_audit(diagnostics)))
        if action == "cdp/mount":
            sid = text(body.get("slot_id"), limit=128)
            if not re.fullmatch(r"[\w.-]+", sid): raise HttpJsonError(400, "invalid_slot_id")
            if manager and ("connection_id" in body or "target_ref" in body):
                if body.keys() != {"connection_id","target_ref","slot_id"}:
                    raise HttpJsonError(400, "invalid_page_binding")
                if manager.status(owner)["connection_id"] != body["connection_id"]:
                    raise HttpJsonError(409, "connection_changed")
                if engine.cdp_slot(sid):
                    raise HttpJsonError(409, "slot_exists")
                engine.mount_cdp_page(body["connection_id"], body["target_ref"], sid)
                return dict(slot_id=sid, target=sid)
            url = ws_url(body.get("ws_url"))
            with engine._provider_lock, engine._target_lock:
                if sid in engine.state_slots or engine.get_target(sid) is not None:
                    raise HttpJsonError(409, "slot_exists")
                engine.mount_cdp_slot(sid, url, app_name=text(body.get("app_name", "cdp_app")), root_expr=text(body.get("root_expr", "globalThis")))
            workbench.publish_event("trainer", dict(kind="slot_attached", target=sid, slot_id=sid))
            return dict(slot_id=sid, target=sid)
        if action == "python/processes":
            return dict(processes=[dict(launch_id=lid, pid=r["process"].pid, slot_id=r["process"].slot_id,
                        app_name=r["process"].app_name, alive=r["process"].is_alive(), access_mode=r["access_mode"], started_at=r["started_at"])
                        for lid, r in processes.items()])
        if action == "python/start":
            if "inspect_only" in body and type(body["inspect_only"]) is not bool:
                raise HttpJsonError(400, "invalid_inspect_only")
            if body.get("access_mode", "inspect_only") not in ("inspect_only", "mutable", "read_write"):
                raise HttpJsonError(400, "invalid_access_mode")
            mutable = body.get("inspect_only", True) is False or body.get("access_mode", "inspect_only") in ("mutable", "read_write")
            if mutable and (getattr(request, "token_role", None) != "admin" or body.get("allow_read_write") is not True
                            or body.get("read_write_confirm") != "enable_read_write"):
                raise HttpJsonError(403, "readonly_enforced")
            access_mode = "mutable" if mutable else "inspect_only"
            token = secrets.token_hex(32) if mutable else None
            if body.get("confirm") != "launch": raise HttpJsonError(400, "confirmation_required")
            if len(processes) >= 4: raise HttpJsonError(429, "launch_limit")
            script, module = body.get("script"), body.get("module")
            if bool(script) == bool(module): raise HttpJsonError(400, "script_or_module_required")
            if script is not None: script = path(script)
            if module is not None and not re.fullmatch(r"[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*", text(module)):
                raise HttpJsonError(400, "invalid_module")
            args = body.get("args", [])
            if not isinstance(args, list) or len(args) > 32: raise HttpJsonError(400, "invalid_args")
            for arg in args: text(arg, empty=True)
            timeout = body.get("wait_timeout", 5)
            if type(timeout) not in (int, float) or not math.isfinite(timeout) or not 1 <= timeout <= 15:
                raise HttpJsonError(400, "invalid_wait_timeout")
            proc = engine.launch_python_target(script=script, module=module, args=args,
                    app_name=text(body["app_name"]) if "app_name" in body else None,
                    cwd=path(body.get("cwd", str(root)), directory=True), root_expr=text(body.get("root_expr", ""), empty=True),
                    wait_timeout=timeout, access_mode=access_mode, detached=False,
                    **({"auth_token": token} if token else {}))
            target = engine.get_target(proc.slot_id)
            if target is not None:
                target.metadata["inspect_only"] = not mutable
                if not hasattr(workbench, "_trainer_jrp_connections"):
                    workbench._trainer_jrp_connections = {}
                workbench._trainer_jrp_connections[proc.slot_id] = (target, _jrp_endpoint(proc.endpoint), token)
            lid = secrets.token_hex(12)
            processes[lid] = dict(process=proc, started_at=time.time(), access_mode=access_mode)
            engine.audit_ledger.append("launcher_started", dict(launch_id=lid, pid=proc.pid, slot_id=proc.slot_id, access_mode=access_mode))
            return dict(launch_id=lid, pid=proc.pid, slot_id=proc.slot_id, access_mode=access_mode)
        if action == "python/stop":
            return terminate(text(body.get("launch_id")))
        if not hasattr(workbench, "_trainer_write_lock"):
            raise HttpJsonError(503, "trainer_write_unavailable")
        with workbench._trainer_write_lock, engine._provider_lock:
            sid, slot = authorized(request, body.get("target"))
            if action == "cdp/eval":
                if not isinstance(slot, CdpVirtualStateSlot): raise HttpJsonError(400, "cdp_slot_required")
                if body.get("confirm") != sid: raise HttpJsonError(400, "confirmation_required")
                expression = text(body.get("expression"), limit=4096)
                params = {"expression": expression}
                if not manager or engine.cdp_slot(sid) is not slot:
                    if engine.cdp_sessions.get(sid) is not slot._session:
                        raise HttpJsonError(409, "session_changed")
                    params["ws_url"] = ws_url(slot._session.ws_url)
                receipt = engine.execute(ActionIntent("launcher-" + secrets.token_hex(8), "cdp", "evaluate_js",
                            sid, params), scope=CapabilityScope(allowed_operations=("evaluate_js",)))
                if not receipt.ok: raise HttpJsonError(403 if not receipt.pre_guard_passed else 400, "cdp_evaluation_failed")
                clean = _redact(redact_audit(receipt.output))
                encoded = json.dumps(dict(result=clean), ensure_ascii=True)
                engine.audit_ledger.append("launcher_cdp_evaluated", dict(target=sid, expression_length=len(expression)))
                if len(encoded) > 32768:
                    return dict(truncated=True, preview=json.dumps(clean, ensure_ascii=False).encode("utf-8")[:4000].decode("utf-8", errors="ignore"))
                return dict(result=clean)
            fields = {key: text(value, empty=key in ("name", "summary")) for key, value in body.items() if key != "target"}
            result = engine.distill_traced_command(sid, **fields)
            engine.audit_ledger.append("launcher_trace_distilled", dict(target=sid, call_path=fields["call_path"]))
            return _redact(redact_audit(result))

    allowed = {"cdp/targets": set(), "cdp/mount": {"slot_id", "ws_url", "app_name", "root_expr"},
               "cdp/eval": {"target", "expression", "confirm"}, "python/processes": set(),
               "python/start": {"script", "module", "args", "app_name", "cwd", "root_expr", "wait_timeout", "confirm", "inspect_only", "access_mode", "allow_read_write", "read_write_confirm"},
               "python/stop": {"launch_id"}, "trace/distill": {"target", "call_path", "name", "app_name", "category", "effect", "summary"}}

    if manager:
        allowed["cdp/connection"] = {"action","port","connection_id","hold_s"}
        allowed["cdp/status"] = set()
        allowed["cdp/page"] = {"action", "connection_id", "target_ref", "url", "new_window", "background"}
        allowed["cdp/mount"].update({"connection_id","target_ref"})

    def handle(request):
        parsed = urlsplit(request.path)
        action = parsed.path.removeprefix("/api/launcher/")
        body = {} if request.command == "GET" else read_json_body(request)
        if body.keys() - allowed[action]: raise HttpJsonError(400, "unknown_field")
        try:
            with lock:
                if closed: raise HttpJsonError(503, "launcher_stopped")
                if manager and action.startswith("cdp/") and request.token_role == "admin":
                    with engine.cdp_scope(owner):
                        return dispatch(request, action, body, parse_qs(parsed.query, keep_blank_values=True))
                return dispatch(request, action, body, parse_qs(parsed.query, keep_blank_values=True))
        except HttpJsonError:
            raise
        except PermissionError:
            raise HttpJsonError(403, "permission_denied") from None
        except (ValueError, TypeError, KeyError):
            raise HttpJsonError(400, "invalid_launcher_request") from None
        except (OSError, RuntimeError):
            raise HttpJsonError(503, "launcher_unavailable") from None

    workbench.register_ui_plugin("launcher", title="启动与挂载", module_url="/plugins/launcher.js", order=28, icon="L", plugin_name="launcher")
    for action in allowed:
        workbench.register_api_route("GET" if action in ("cdp/targets", "cdp/status", "python/processes") else "POST",
                    "/api/launcher/" + action, handle, plugin_name="launcher")
    workbench.register_stop_hook(stop, plugin_name="launcher")
