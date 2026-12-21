"""Optional read-only memory observation; one bounded watch worker per workbench."""

from collections import deque
import math
import re
import secrets
import struct
import threading
import time
from urllib.parse import parse_qs, urlsplit

from jizaihou.backends.win32_memory import AntiCheatBlockedError, MemoryBackendError, Win32ProcessMemoryBackend
from jizaihou.bridges.web_ui import HttpJsonError, read_json_body, send_json
from jizaihou.core.contracts import ActionIntent, ChannelTier
from jizaihou.protocol.jrp import JRP_METHODS, parse_loopback_endpoint, _redact_auth
from jizaihou.security.taint_gate import CapabilityScope


def _jrp_endpoint(value):
    if (not isinstance(value, str) or len(value) > 2048
            or any(c.isspace() or ord(c) < 32 for c in value)):
        raise HttpJsonError(400, "invalid_endpoint")
    parsed = urlsplit(value if "://" in value else "tcp://" + value)
    if parsed.username is not None or parsed.password is not None or parsed.path or parsed.query or parsed.fragment:
        raise HttpJsonError(400, "invalid_endpoint")
    try:
        host, port = parse_loopback_endpoint(value)
    except ValueError:
        raise HttpJsonError(400, "invalid_endpoint") from None
    return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"


def _jrp_params(workbench, target):
    record = getattr(workbench, "_trainer_jrp_connections", {}).get(target)
    if record is None:
        handle = workbench.engine.get_target(target)
        return {"endpoint": _jrp_endpoint(handle.endpoint)} if handle and handle.endpoint else {}
    handle, endpoint, token = record
    if workbench.engine.get_target(target) is not handle or handle.endpoint != endpoint:
        raise HttpJsonError(409, "jrp_target_changed")
    return dict(endpoint=endpoint, auth_token=token)


def _jrp_summary(handshake, token):
    """Keep only known protocol fields. A missing methods list differs from an empty list."""
    if not isinstance(handshake, dict):
        return {}
    peer = {}
    version = handshake.get("version")
    if isinstance(version, str) and re.fullmatch(r"[0-9]{1,3}\.[0-9]{1,3}", version) and not (token and token in version):
        peer["version"] = version
    mode = handshake.get("access_mode")
    if mode in ("inspect_only", "mutable"):
        peer["access_mode"] = mode
    elif type(handshake.get("inspect_only")) is bool:
        peer["access_mode"] = "inspect_only" if handshake["inspect_only"] else "mutable"
    methods = handshake.get("methods")
    if isinstance(methods, list):
        peer["methods"] = sorted({m for m in methods if isinstance(m, str) and m in JRP_METHODS})
    flags = handshake.get("capabilities")
    if isinstance(flags, dict):
        peer["capabilities"] = {k: flags[k] for k in ("inspect_batch", "dry_run", "strict_expected_rev", "expected_rev_required")
                                if type(flags.get(k)) is bool}
        for key, choices in (("commit_mode", ("none", "hook", "ack")),
                             ("root_kind", ("snapshot", "keys", "scene")),
                             ("path_mode", ("root", "dotted", "indexed")),
                             ("rev_scope", ("slot", "publish"))):
            if flags.get(key) in choices:
                peer["capabilities"][key] = flags[key]
    return peer


def _remote_capabilities(peer):
    return [name for name in ("inspect", "inspect_batch", "scan_first", "scan_next", "scan_reset")
            if "jrp." + name in peer.get("methods", ()) and peer.get("capabilities", {}).get(name) is not False]


def _safe_values(value):
    if isinstance(value, float) and not math.isfinite(value):
        return None
    if isinstance(value, dict):
        return {k: _safe_values(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_safe_values(v) for v in value]
    return value


def register_trainer_plugin(workbench, *, process_backend_factory=None):
    engine = workbench.engine
    watches = {}
    lock = threading.RLock()
    lifecycle_lock = threading.Lock()
    wake, closed = threading.Event(), threading.Event()
    worker = None
    connections = workbench._trainer_jrp_connections = getattr(workbench, "_trainer_jrp_connections", {})

    def text(value, name):
        if not isinstance(value, str) or not value.strip() or len(value) > 2048:
            raise HttpJsonError(400, "invalid_" + name)
        return value.strip()

    def integer(value, low, high, name):
        if type(value) is not int or not low <= value <= high:
            raise HttpJsonError(400, "invalid_" + name)
        return value

    def paths(body, limit):
        values = body.get("paths", [body.get("path", ".")])
        if not isinstance(values, list) or not 1 <= len(values) <= limit:
            raise HttpJsonError(400, "invalid_paths")
        return list(dict.fromkeys(text(p, "path") for p in values))

    def slots():
        with engine._provider_lock:
            return dict(engine.state_slots)

    def resolve(sid):
        sid = text(sid, "target")
        mounted = slots()
        slot = mounted.get(sid)
        target = engine.get_target(sid)
        if slot is None and target and target.slot_id in mounted:
            sid, slot = target.slot_id, mounted[target.slot_id]
        if target is None:
            target = next((engine.get_target(t["target_id"]) for t in engine.list_targets() if t["slot_id"] == sid), None)
        if slot is None and not (target and target.endpoint):
            raise HttpJsonError(404, "slot_not_found")
        return sid, slot, target

    def summary(sid, slot, target=None):
        return dict(slot_id=sid, slot_type=getattr(slot, "slot_type", None) or (target.kind if target and target.kind in ("python", "cdp") else "live"),
                    pid=getattr(slot, "pid", None) or (target.pid if target else None),
                    app_name=getattr(slot, "app_name", "") or (target.app_name if target else ""),
                    inspect_only=getattr(slot, "inspect_only", None), rev=getattr(slot, "rev", None),
                    commit_mode=getattr(slot, "commit_mode", None),
                    capabilities=[name for name in ("inspect", "describe_path", "scan_first", "scan_next", "scan_reset")
                                  if callable(getattr(slot, name, None))])

    def execute(sid, operation, params):
        params = {**_jrp_params(workbench, sid), **params}
        receipt = engine.execute(ActionIntent(intent_id="trainer-" + secrets.token_hex(8), domain="reality",
                                             operation=operation, target=sid, params=params,
                                             max_tier=ChannelTier.TIER_0_PROGRAMMATIC), scope=CapabilityScope(read_only=True))
        if not receipt.ok:
            raise HttpJsonError(403 if not receipt.pre_guard_passed else 400, receipt.error or "read_failed")
        return receipt.output

    def watch_summary(record, history=False):
        data = {k: v for k, v in record.items() if k not in {"history", "due", "sampling"}}
        if history:
            data["history"] = list(record["history"])
        return data

    def owns_slot():
        if closed.is_set() or workbench._stopped.is_set():
            return False
        with workbench._condition:
            return any(p == "trainer" and cb is stop for p, cb in workbench._stop_hooks)

    def close_watch(wid):
        with lock:
            if watches.pop(wid, None) is None:
                raise HttpJsonError(404, "watch_not_found")
            workbench.publish_event("trainer", dict(kind="watch_closed", watch_id=wid))
            wake.set()

    def poll(wid):
        with lock:
            record = watches.get(wid)
            if record is None or not owns_slot():
                raise HttpJsonError(404, "watch_not_found")
            if record.get("sampling"):
                raise HttpJsonError(409, "watch_busy")
            record["sampling"] = True
            baseline = {}
            for tick in reversed(record["history"]):
                if not tick.get("truncated"):
                    for p, value in tick["current"].items():
                        baseline.setdefault(p, value)
                    if len(baseline) == len(record["paths"]):
                        break
        try:
            resolve(record["target"])
            diff = engine.watch_diff(record["target"], record["paths"], baseline=baseline,
                                     **_jrp_params(workbench, record["target"]))
            with lock:
                if not owns_slot() or watches.get(wid) is not record:
                    raise HttpJsonError(404, "watch_not_found")
                if not record["history"]:
                    diff["changed_count"] = 0
                    for change in diff["changes"]:
                        if change["status"] != "error":
                            change.update(before=change["after"], delta=0 if type(change["after"]) in (int, float) else None,
                                          status="unchanged")
                frame = _safe_values(dict(kind="watch_tick", watch_id=wid, target=record["target"],
                                          rev=diff.get("rev"), truncated=diff.get("truncated", False),
                                          ts=time.time_ns() // 1_000_000, sequence=record["poll_count"] + 1,
                                          changed_count=diff["changed_count"], changes=diff["changes"], current=diff["current"]))
                if not owns_slot():
                    raise HttpJsonError(404, "watch_not_found")
                record["history"].append(frame)
                record["poll_count"] += 1
                record["due"] = time.monotonic() + record["poll_interval_ms"] / 1000
                workbench.publish_event("trainer", frame)
                return frame
        finally:
            with lock:
                record.pop("sampling", None)

    def run():
        nonlocal worker
        while not closed.is_set():
            with lock:
                if closed.is_set() or not watches:
                    worker = None
                    return
                if not owns_slot():
                    watches.clear()
                    worker = None
                    return
                wake.clear()
                now = time.monotonic()
                due = []
                for wid, record in watches.items():
                    if record["due"] > now:
                        continue
                    record["due"] = now + record["poll_interval_ms"] / 1000
                    if workbench.has_subscribers("trainer") and not record.get("sampling"):
                        due.append(wid)
                timeout = min(0.25, max(0, min((r["due"] for r in watches.values()), default=now + .25) - time.monotonic()))
            for wid in due:
                try:
                    poll(wid)
                except (HttpJsonError, MemoryBackendError, OSError, ValueError, TypeError, RuntimeError) as exc:
                    with lock:
                        if closed.is_set() or wid not in watches or (isinstance(exc, HttpJsonError) and exc.status == 409):
                            continue
                        workbench.publish_event("trainer", dict(kind="watch_error", watch_id=wid, error=str(exc)))
                        close_watch(wid)
            wake.wait(timeout)

    def stop():
        closed.set()
        wake.set()
        with workbench._condition:
            if getattr(workbench, "_trainer_stop", None) is stop:
                workbench._trainer_stop = None
        with lock:
            thread = worker
            watches.clear()
        if thread is not None:
            thread.join(timeout=2.0)
        release = getattr(workbench, "_trainer_write_release", None)
        if release:
            for sid in tuple(connections):
                release(sid)
        connections.clear()

    def dispatch(request, body, query, path):
        nonlocal worker
        if path == "processes":
            limit = integer(int(query.get("limit", ["200"])[0]), 1, 200, "limit")
            search = query.get("q", [""])[0].casefold()
            try:
                backend = process_backend_factory() if process_backend_factory else Win32ProcessMemoryBackend()
                processes = backend.list_processes()
                windows = engine.list_windows()
            except (MemoryBackendError, OSError, NotImplementedError) as exc:
                return dict(processes=[], hint=str(exc))
            mounted = slots()
            attached = {getattr(s, "pid", None) for s in mounted.values()} | {
                t["pid"] for t in engine.list_targets() if t["slot_id"] in mounted or (t["kind"] == "python" and t["endpoint"])}
            result = []
            for p in processes:
                titles = [w["title"] for w in windows if w.get("pid") == p.pid and w.get("title")]
                if search in " ".join([str(p.pid), p.name, *titles]).casefold():
                    result.append(dict(pid=p.pid, name=p.name, titles=titles, attached=p.pid in attached))
            return dict(processes=result[:limit])
        if path == "slots":
            with lock:
                count = len(watches)
            result = dict(slots=[summary(sid, s, engine.get_target(sid)) for sid, s in slots().items()],
                          active_watches_count=count)
            for sid, (target, endpoint, token) in tuple(connections.items()):
                if engine.get_target(sid) is target and target.endpoint == endpoint:
                    peer = _jrp_summary(target.metadata.get("jrp"), token)
                    result["slots"].append(dict(slot_id=sid, slot_type=target.kind, app_name=target.app_name,
                                               inspect_only=target.metadata["inspect_only"], jrp=peer,
                                               capabilities=_remote_capabilities(peer)))
            if query.get("discover") == ["1"]:
                result.update(live_slots=engine.list_live_slots(), cdp_targets=engine.discover_cdp_targets())
            return result
        if path == "attach":
            mode = text(body.get("mode", "native"), "mode")
            app = body.get("app_name", "")
            if not isinstance(app, str) or len(app) > 2048 or mode not in ("native", "python", "jrp"):
                raise HttpJsonError(400, "invalid_attach")
            mutable = body.get("inspect_only", True) is False or body.get("access_mode", "inspect_only") in ("mutable", "read_write")
            if mode == "jrp":
                endpoint = _jrp_endpoint(body.get("endpoint"))
                token = body.get("auth_token")
                if token is not None and (not isinstance(token, str) or len(token) > 2048):
                    raise HttpJsonError(400, "invalid_auth_token")
                sid = text(body.get("target_id", body.get("slot_id")), "target_id")
                with engine._provider_lock, engine._target_lock:
                    if sid in slots() or engine.get_target(sid):
                        raise HttpJsonError(409, "slot_in_use")
                    try:
                        handshake = engine.jrp_client.handshake(endpoint, auth_token=token)
                    except (RuntimeError, ValueError, OSError):
                        raise HttpJsonError(400, "jrp_handshake_failed") from None
                    if handshake.get("inspect_only") is not True and not mutable:
                        raise HttpJsonError(403, "readonly_enforced")
                    peer = _jrp_summary(handshake, token)
                    target = engine.register_target(target_id=sid, kind="jrp", app_name=app, slot_id=sid,
                                                    endpoint=endpoint, metadata={"inspect_only": not mutable, "jrp": peer})
                    connections[sid] = (target, endpoint, token)
                data = dict(slot_id=sid, slot_type="jrp", app_name=app, inspect_only=not mutable,
                            jrp=peer, capabilities=_remote_capabilities(peer))
                engine.audit_ledger.append("trainer_jrp_attached", dict(target=sid, inspect_only=not mutable))
                send_json(request, 201, data)
                return
            pid = integer(body.get("pid"), 1, 0xFFFFFFFF, "pid")
            sid = body.get("slot_id")
            if sid is not None:
                sid = text(sid, "slot_id")
            if mode == "native":
                sid = sid or f"native:{pid}"
                mounted, target = slots(), engine.get_target(sid)
                if sid in mounted or (target and (target.kind != "native" or target.pid != pid or target.slot_id in mounted)):
                    raise HttpJsonError(400, "slot_in_use")
                kwargs = {"backend": process_backend_factory()} if process_backend_factory else {}
                slot = engine.attach_native_pid(pid, slot_id=sid, app_name=app, inspect_only=not mutable, **kwargs)
                data = summary(slot.slot_id, slot)
            else:
                if sid is not None:
                    raise HttpJsonError(400, "python_slot_id_is_automatic")
                token = body.get("auth_token")
                if token is not None and (not isinstance(token, str) or len(token) > 2048):
                    raise HttpJsonError(400, "invalid_auth_token")
                if mutable and not token:
                    token = secrets.token_hex(32)
                credentials = {"auth_token": token} if token is not None else {}
                handle = engine.attach_python_pid(pid, app_name=app, access_mode="mutable" if mutable else "inspect_only", **credentials)
                handshake = engine.jrp_client.handshake(handle.endpoint, **credentials)
                if handshake.get("inspect_only") is not (not mutable):
                    raise HttpJsonError(403, "readonly_enforced")
                peer = _jrp_summary(handshake, token)
                target = engine.get_target(handle.slot_id)
                if target is not None:
                    target.metadata["inspect_only"] = not mutable
                    target.metadata["jrp"] = peer
                    connections[handle.slot_id] = (target, handle.endpoint, token)
                data = dict(slot_id=handle.slot_id, slot_type="python", pid=pid, app_name=handle.app_name,
                            inspect_only=not mutable, rev=handshake.get("rev") if type(handshake.get("rev")) is int else None,
                            jrp=peer, capabilities=_remote_capabilities(peer))
            if mutable:
                engine.audit_ledger.append("trainer_read_write_enabled", dict(slot_id=data["slot_id"], mode=mode))
            send_json(request, 201, data)
            return
        if path == "detach":
            if ("slot_id" in body) == ("pid" in body):
                raise HttpJsonError(400, "one_detach_target_required")
            mounted = slots()
            if "pid" in body:
                pid = integer(body["pid"], 1, 0xFFFFFFFF, "pid")
                matches = [sid for sid, s in mounted.items() if getattr(s, "pid", None) == pid]
                matches += [t["slot_id"] for t in engine.list_targets() if t["kind"] == "python" and t["pid"] == pid and t["slot_id"] not in matches]
                if len(matches) != 1:
                    raise HttpJsonError(400 if matches else 404, "ambiguous_or_missing_pid")
                sid = matches[0]
            else:
                sid = text(body["slot_id"], "slot_id")
            sid, slot, target = resolve(sid)
            from jizaihou.state.native_slot import NativeProcessSlot
            from jizaihou.state.live_slot import LiveStateSlot
            from jizaihou.protocol.cdp_bridge import CdpVirtualStateSlot
            if target and target.kind == "jrp":
                release = getattr(workbench, "_trainer_write_release", None)
                if release:
                    release(target.target_id)
                result = engine.close_target(target.target_id)
                connections.pop(target.target_id, None)
            elif isinstance(slot, NativeProcessSlot):
                result = engine.detach_native_pid(sid)
            elif target and target.kind == "python" and target.pid:
                if any(t["pid"] == target.pid and t["kind"] != "python" for t in engine.list_targets()):
                    raise HttpJsonError(400, "shared_pid")
                release = getattr(workbench, "_trainer_write_release", None)
                if release:
                    release(sid)
                result = engine.detach_python_pid(target.pid)
                if not result.get("detached"):
                    raise HttpJsonError(400, "detach_unconfirmed")
                connections.pop(sid, None)
            elif isinstance(slot, (LiveStateSlot, CdpVirtualStateSlot)) and target:
                result = engine.close_target(target.target_id)
            else:
                raise HttpJsonError(400, "unsupported_detach")
            removed = set(mounted) - set(slots())
            if slot is None:
                removed.add(sid)
            with lock:
                for wid, record in list(watches.items()):
                    if record["target"] in removed:
                        close_watch(wid)
                for key in removed:
                    workbench.publish_event("trainer", dict(kind="slot_detached", slot_id=key))
            return result
        if path == "watch-diff":
            target = text(body.get("target", body.get("endpoint")), "target")
            if "endpoint" not in body:
                target, _, _ = resolve(target)
            delay = body.get("sample_delay_sec", 0.0)
            if type(delay) not in (int, float) or not math.isfinite(delay) or not 0 <= delay <= 10:
                raise HttpJsonError(400, "invalid_sample_delay_sec")
            if "paths" not in body or ("baseline" in body and not isinstance(body["baseline"], dict)):
                raise HttpJsonError(400, "invalid_baseline_or_paths")
            remote = _jrp_params(workbench, target)
            if "endpoint" in body:
                remote = {"endpoint": _jrp_endpoint(body["endpoint"])}
            if "auth_token" in body:
                if not isinstance(body["auth_token"], str) or len(body["auth_token"]) > 2048:
                    raise HttpJsonError(400, "invalid_auth_token")
                remote["auth_token"] = body["auth_token"]
            try:
                result = engine.watch_diff(target, paths(body, 64), baseline=body.get("baseline"), sample_delay_sec=delay, **remote)
            except (RuntimeError, ValueError, OSError):
                raise HttpJsonError(400, "watch_diff_failed") from None
            return _redact_auth(result, remote.get("auth_token"), text_scope=False)
        if path == "scan":
            sid, slot, _ = resolve(body.get("target"))
            action = text(body.get("action", "first"), "action")
            mode = text(body.get("mode", "exact"), "mode")
            kind = text(body.get("value_type", "i32"), "value_type")
            if mode in ("utf8", "utf16le"):
                kind, mode = mode, "text"
            if action not in ("first", "next", "reset") or mode not in ("exact", "range", "aob", "unknown", "text", "changed", "unchanged", "increased", "decreased") or kind not in ("i32", "u32", "i64", "u64", "f32", "f64", "ruby_fixnum", "v8_smi", "bytes", "utf8", "utf16le"):
                raise HttpJsonError(400, "invalid_scan")
            params = {k: v for k, v in body.items() if k not in {"target", "action"}}
            params.update(mode=mode, value_type=kind)
            case = params.pop("case_sensitive", True)
            if type(case) is not bool:
                raise HttpJsonError(400, "invalid_case_sensitive")
            params["max_results"] = integer(body.get("max_results", 50), 1, 200, "max_results")
            if "alignment" in body:
                integer(body["alignment"], 1, 65536, "alignment")
            if "writable_only" in body and type(body["writable_only"]) is not bool:
                raise HttpJsonError(400, "invalid_writable_only")
            for key in ("value", "min_value", "max_value", "tolerance"):
                value = body.get(key)
                if value is None:
                    continue
                if key == "value" and kind in ("utf8", "utf16le"):
                    text(value, "value")
                    continue
                if key == "value" and kind == "bytes":
                    if not isinstance(value, list) or not 1 <= len(value) <= 256 or any(type(v) is not int or not 0 <= v <= 255 for v in value):
                        raise HttpJsonError(400, "invalid_bytes")
                    continue
                if type(value) not in (int, float) or not math.isfinite(value):
                    raise HttpJsonError(400, "invalid_" + key)
                if key == "tolerance":
                    if value < 0:
                        raise HttpJsonError(400, "invalid_tolerance")
                else:
                    if kind in ("ruby_fixnum", "v8_smi"):
                        if type(value) is not int or not -(1 << 30) <= value <= (1 << 30) - 1:
                            raise HttpJsonError(400, "invalid_" + key)
                    else:
                        struct.pack("<" + {"i32": "i", "u32": "I", "i64": "q", "u64": "Q", "f32": "f", "f64": "d", "bytes": "d"}[kind], value)
            if kind == "bytes":
                params["value_type"] = f"bytes:{len(body['value'])}" if isinstance(body.get("value"), list) else "bytes:1"
            if mode == "aob" and (not isinstance(body.get("pattern"), str) or not 1 <= len(body["pattern"].split()) <= 256):
                raise HttpJsonError(400, "invalid_pattern")
            if action == "first" and mode not in ("exact", "range", "aob", "unknown", "text"):
                raise HttpJsonError(400, "invalid_initial_mode")
            if action != "reset":
                if mode in ("exact", "text") and body.get("value") is None:
                    raise HttpJsonError(400, "value_required")
                if mode == "range" and ((body.get("min_value") is None and body.get("max_value") is None)
                                        or (body.get("min_value") is not None and body.get("max_value") is not None
                                            and body["min_value"] > body["max_value"])):
                    raise HttpJsonError(400, "invalid_range")
                if mode == "range":
                    params.pop("value", None)
                if getattr(slot, "slot_type", "") != "native":
                    if mode in ("aob", "unknown", "text") or kind in ("bytes", "utf8", "utf16le", "ruby_fixnum", "v8_smi") or (action == "next" and mode == "range"):
                        raise HttpJsonError(400, "unsupported_scan_mode")
                    params["value_type"] = "float" if kind.startswith("f") else "int"
            if action == "first" and kind in ("utf8", "utf16le") and getattr(slot, "slot_type", "") == "native":
                intent = ActionIntent("trainer-text-" + secrets.token_hex(8), "reality", "state_scan_first", sid, params)
                verdict = engine.policy_gate.evaluate(intent, scope=CapabilityScope(read_only=True))
                if not verdict.allowed:
                    raise HttpJsonError(403, verdict.reason)
                result = slot.scan_first(ignore_case=not case, **params)
            else:
                result = execute(sid, "state_scan_" + action, {} if action == "reset" else params)
            if "candidates" in result:
                result["candidates"] = result["candidates"][:params["max_results"]]
            return result
        if path in ("inspect", "describe"):
            sid, slot, target = resolve(body.get("target") if path == "inspect" else query.get("target", [None])[0])
            if path == "describe":
                if not callable(getattr(slot, "describe_path", None)):
                    raise HttpJsonError(400, "describe_unavailable")
                data = slot.describe_path(text(query.get("path", ["."])[0], "path"))
                data["entries"] = slot.table.get("entries", {})
                rules = getattr(slot, "freeze_list", None) or getattr(slot, "list_rules", None)
                data["rules"] = rules() if rules else []
                return data
            results, errors = {}, {}
            requested = paths(body, 32)
            peer = target.metadata.get("jrp", {}) if target and slot is None else {}
            flags = peer.get("capabilities", {})
            if flags.get("path_mode") == "root" and flags.get("root_kind") == "snapshot" and len(requested) > 1:
                batch = execute(sid, "state_inspect_batch", {"paths": requested})
                for p in requested:
                    if p in batch["values"]:
                        results[p] = dict(path=p, value=batch["values"][p], rev=batch["rev"],
                                          truncated=batch.get("truncated", False))
                    else:
                        errors[p] = batch.get("errors", {}).get(p, "Path missing from batch response")
                return dict(target=sid, results=results, errors=errors)
            for p in requested:
                try:
                    results[p] = execute(sid, "state_inspect", {"path": p})
                except HttpJsonError as exc:
                    if exc.status == 403:
                        raise
                    errors[p] = exc.error
                except (MemoryBackendError, ValueError, TypeError, OSError) as exc:
                    errors[p] = str(exc)
            return dict(target=sid, results=results, errors=errors)
        if request.command == "GET":
            wid = query.get("id", [None])[0]
            with lock:
                if wid is None:
                    return dict(watches=[watch_summary(r) for r in watches.values()])
                if wid not in watches:
                    raise HttpJsonError(404, "watch_not_found")
                return watch_summary(watches[wid], query.get("include_history") == ["1"])
        if path != "watches" or request.command == "DELETE":
            wid = text(body.get("watch_id", query.get("id", [None])[0]), "watch_id")
            if path == "watches/poll":
                return poll(wid)
            close_watch(wid)
            return dict(watch_id=wid, closed=True)
        watch_paths = paths(body, 64)
        interval = integer(body.get("poll_interval_ms", 500), 250, 5000, "poll_interval_ms")
        label = body.get("label", "")
        if not isinstance(label, str) or len(label) > 2048:
            raise HttpJsonError(400, "invalid_label")
        with lock:
            if closed.is_set():
                raise HttpJsonError(503, "trainer_stopped")
            sid, _, _ = resolve(body.get("target"))
            if len(watches) >= 8:
                raise HttpJsonError(429, "watch_limit")
            wid = secrets.token_hex(8)
            watches[wid] = dict(watch_id=wid, target=sid, paths=watch_paths, label=label, poll_interval_ms=interval,
                                poll_count=0, history=deque(maxlen=120), due=time.monotonic() + interval / 1000)
            if worker is None:
                worker = threading.Thread(target=run, name="jizai-trainer-poll", daemon=True)
                worker.start()
            wake.set()
            data = watch_summary(watches[wid])
        send_json(request, 201, data)

    def handle(request):
        parsed = urlsplit(request.path)
        path = parsed.path.removeprefix("/api/trainer/")
        query = parse_qs(parsed.query)
        body = {} if request.command == "GET" else read_json_body(request)
        if "inspect_only" in body and type(body["inspect_only"]) is not bool:
            raise HttpJsonError(400, "readonly_enforced")
        if "access_mode" in body and body["access_mode"] not in ("inspect_only", "mutable", "read_write"):
            raise HttpJsonError(400, "readonly_enforced")
        mutable = body.get("inspect_only", True) is False or body.get("access_mode", "inspect_only") in ("mutable", "read_write")
        if mutable and (getattr(request, "token_role", None) != "admin" or body.get("allow_read_write") is not True
                        or body.get("confirm") != "enable_read_write"):
            raise HttpJsonError(403, "readonly_enforced")
        allowed = {"attach": {"mode", "pid", "slot_id", "app_name", "inspect_only", "access_mode", "allow_read_write", "confirm", "endpoint", "auth_token", "target_id"},
                   "detach": {"slot_id", "pid"}, "scan": {"target", "action", "mode", "value", "min_value", "max_value", "value_type", "pattern", "case_sensitive", "alignment", "writable_only", "tolerance", "max_results"},
                   "watch-diff": {"target", "paths", "baseline", "sample_delay_sec", "endpoint", "auth_token"},
                   "inspect": {"target", "path", "paths"}, "watches": {"target", "path", "paths", "poll_interval_ms", "label"} if request.command == "POST" else {"watch_id"},
                   "watches/poll": {"watch_id"}, "watches/close": {"watch_id"}}
        if body.keys() - allowed.get(path, set()):
            raise HttpJsonError(400, "unknown_field")
        try:
            if path in ("attach", "detach"):
                with lifecycle_lock:
                    if closed.is_set():
                        raise HttpJsonError(503, "trainer_stopped")
                    return _safe_values(dispatch(request, body, query, path))
            if closed.is_set():
                raise HttpJsonError(503, "trainer_stopped")
            return _safe_values(dispatch(request, body, query, path))
        except HttpJsonError:
            raise
        except AntiCheatBlockedError as exc:
            send_json(request, 403, dict(error="anticheat_blocked", detail=str(exc)))
        except PermissionError as exc:
            raise HttpJsonError(403, str(exc)) from None
        except (KeyError, ProcessLookupError) as exc:
            raise HttpJsonError(404, str(exc)) from None
        except (ValueError, TypeError, OverflowError, struct.error, MemoryBackendError, OSError, RuntimeError) as exc:
            raise HttpJsonError(400, str(exc)) from None

    workbench.register_ui_plugin("trainer", title="Memory", module_url="/plugins/trainer.js", order=30,
                                 icon="trainer", popouts=[{"id": "memory-watch", "title": "Memory Watch"}], plugin_name="trainer")
    for method, path in (("GET", "processes"), ("GET", "slots"), ("POST", "attach"), ("POST", "detach"),
                         ("POST", "scan"), ("POST", "inspect"), ("GET", "describe"), ("GET", "watches"),
                         ("POST", "watch-diff"),
                         ("POST", "watches"), ("POST", "watches/poll"), ("POST", "watches/close"), ("DELETE", "watches")):
        workbench.register_api_route(method, "/api/trainer/" + path, handle, plugin_name="trainer", read_only=path == "watch-diff")
    workbench.register_stop_hook(stop, plugin_name="trainer")
    with workbench._condition:
        prev = getattr(workbench, "_trainer_stop", None)
        workbench._trainer_stop = stop
    if prev is not None and prev is not stop:
        prev()
