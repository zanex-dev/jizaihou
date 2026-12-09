"""Read-only bounded native scan laboratory."""
import math
from pathlib import Path
import re
import secrets
from urllib.parse import urlsplit

from jizaihou.analyzer.jct_bundle import load_jct_bundle, rebind_bundle_to_slot
from jizaihou.backends.win32_memory import AntiCheatBlockedError, MemoryBackendError
from jizaihou.bridges.web_ui import HttpJsonError, _redact, read_json_body
from jizaihou.bridges.web_ui_trainer import _jrp_endpoint, _jrp_params
from jizaihou.protocol.jrp import _redact_auth
from jizaihou.core.contracts import ActionIntent
from jizaihou.security.taint_gate import CapabilityScope
from jizaihou.signal.sanitizer import SignalSanitizer


def register_scan_plugin(workbench):
    engine = workbench.engine
    sanitizer = SignalSanitizer(extra_secrets=tuple(x for x in (workbench.token, workbench.read_only_token) if x))
    fields = {
        "session": {"target", "mode", "value", "min_value", "max_value", "value_type", "pattern",
                    "case_sensitive", "alignment", "writable_only", "max_results"},
        "filter": {"target", "action", "mode", "value", "min_value", "max_value", "tolerance", "max_results"},
        "pointer-chains": {"target", "target_address", "max_depth", "max_offset", "max_results"},
        "jct/rebind-preview": {"target", "filename"},
        "heap-find": {"target", "endpoint", "auth_token", "class_name", "module_prefix", "attr_names", "constructor_expr", "mount_prefix", "max_results", "confirm"}}

    def integer(value, low, high):
        if type(value) is not int or not low <= value <= high:
            raise HttpJsonError(400, "invalid_scan_limit")
        return value

    def clean(value):
        if isinstance(value, dict):
            return {k: clean(v) for k, v in value.items()}
        if isinstance(value, (list, tuple)):
            return [clean(v) for v in value]
        if isinstance(value, str):
            value = re.sub(r'(?<![\w])(?:[A-Za-z]:[/\\]|\\\\|/)[^\s"\'<>|]+', "[path]", value)
            return sanitizer.sanitize_text(value)
        return None if isinstance(value, float) and not math.isfinite(value) else value

    def export_path(filename):
        root = Path(engine.kernel.home).resolve() / "exports"
        if (not isinstance(filename, str) or ".." in filename or len(filename) > 200
                or not re.fullmatch(r"[A-Za-z0-9._-]+\.jct\.json", filename)):
            raise HttpJsonError(403, "path_forbidden")
        path = root / filename
        if (root.is_symlink() or root.is_junction() or root.resolve() != root
                or path.is_symlink() or path.is_junction() or path.resolve().parent != root):
            raise HttpJsonError(403, "path_forbidden")
        return path

    def dispatch(request, action, body):
        if body.keys() - fields[action]:
            raise HttpJsonError(400, "unknown_field")
        target = body.get("target", body.get("endpoint"))
        if not isinstance(target, str) or not target.strip() or len(target) > 2048:
            raise HttpJsonError(400, "invalid_target")
        if action == "heap-find":
            prefix = body.get("mount_prefix", "")
            for key in ("class_name", "module_prefix", "constructor_expr", "mount_prefix"):
                value = body.get(key, "")
                if not isinstance(value, str) or len(value) > 2048 or "\x00" in value:
                    raise HttpJsonError(400, "invalid_" + key)
            if not body.get("class_name", "").strip():
                raise HttpJsonError(400, "class_name_required")
            attrs = body.get("attr_names", [])
            if not isinstance(attrs, list) or len(attrs) > 64 or any(not isinstance(v, str) or not v or len(v) > 128 for v in attrs):
                raise HttpJsonError(400, "invalid_attr_names")
            if prefix:
                if getattr(request, "token_role", None) != "admin":
                    raise HttpJsonError(403, "readonly_token")
                if body.get("confirm") != "mount_heap":
                    raise HttpJsonError(400, "confirmation_required")
            params = _jrp_params(workbench, target)
            if "endpoint" in body:
                params = {"endpoint": _jrp_endpoint(body["endpoint"])}
            if "auth_token" in body:
                if not isinstance(body["auth_token"], str) or len(body["auth_token"]) > 2048:
                    raise HttpJsonError(400, "invalid_auth_token")
                params["auth_token"] = body["auth_token"]
            params.update({k: v for k, v in body.items() if k not in {"target", "endpoint", "auth_token", "confirm", "module_prefix"}})
            params.update(module_filter=body.get("module_prefix", ""), max_results=integer(body.get("max_results", 20), 1, 200))
            handle = engine.get_target(target)
            sid = handle.slot_id if handle and handle.slot_id else target
            with engine._provider_lock:
                slot = engine.state_slots.get(sid)
                if slot is not None and not callable(getattr(slot, "find_heap_instances", None)):
                    raise HttpJsonError(400, "heap_find_unavailable")
            # The policy classifies heap_find as a write even without mounting. The prefix gate
            # above grants only this operation after validating the complete request.
            receipt = engine.execute(ActionIntent("heap-ui-" + secrets.token_hex(8), "reality", "state_heap_find", sid, params),
                                     scope=CapabilityScope(allowed_operations=("state_heap_find",)))
            if not receipt.ok:
                raise HttpJsonError(403 if not receipt.pre_guard_passed else 400, "heap_find_failed")
            if prefix:
                engine.audit_ledger.append("scan_heap_mounted", dict(target=target, max_results=params["max_results"]))
            return _redact_auth(receipt.output, params.get("auth_token"), text_scope=False)
        handle = engine.get_target(target)
        sid = handle.slot_id if handle else target
        with engine._provider_lock:
            slot = engine.state_slots.get(sid)
            if slot is None:
                raise HttpJsonError(404, "slot_not_found")
            if getattr(slot, "slot_type", "") != "native":
                raise HttpJsonError(400, "unsupported_slot")
            intent = ActionIntent("scan-ui-" + secrets.token_hex(8), "reality", "state_scan_first", sid,
                                  {key: value for key, value in body.items() if key != "target"})
            verdict = engine.policy_gate.evaluate(intent, scope=CapabilityScope(read_only=True))
            if not verdict.allowed:
                raise HttpJsonError(403, verdict.reason)
            with slot._lock:
                if action == "jct/rebind-preview":
                    path = export_path(body.get("filename"))
                    if not path.is_file():
                        raise HttpJsonError(404, "file_not_found")
                    if path.stat().st_size > 1024 * 1024:
                        raise HttpJsonError(400, "bundle_too_large")
                    bundle = load_jct_bundle(path)
                    if len(bundle.table.addresses) > 200:
                        raise HttpJsonError(400, "too_many_entries")
                    # Signature probes use scan_first internally; preserve the active scan.
                    saved = {key: getattr(slot, key, None) for key in
                             ("_candidates", "_scan_round", "_truncated", "_scan_type", "_scan_size")}
                    try:
                        _, report = rebind_bundle_to_slot(bundle, slot)
                    finally:
                        for key, value in saved.items():
                            setattr(slot, key, value)
                    entries = [dict(entry_id=m.source_key, status="rebound" if m.strategy == "signature" else "exact",
                                    new_address=m.target_key, reason=m.reason) for m in report.matches]
                    for key, reason in report.unresolved_reasons.items():
                        entries.append(dict(entry_id=key, status="ambiguous" if "ambiguous" in reason else "unresolved",
                                            reason=reason))
                    return dict(entries=entries)
                if action == "pointer-chains":
                    args = dict(target_address=integer(body.get("target_address"), 1, 2**64-1),
                                max_depth=integer(body.get("max_depth", 3), 1, 5),
                                max_offset=integer(body.get("max_offset", 4096), 0, 2**32-1),
                                max_chains=integer(body.get("max_results", 50), 1, 100))
                    result = slot.scan_pointer_chains(**args)
                    for chain in result["chains"]:
                        chain["resolved_address"] = chain.pop("verified_address")
                        chain["value_preview"] = slot.inspect(chain["path"])["value"]
                    return result
                limit = integer(body.get("max_results", 200), 1, 200)
                args = {k: v for k, v in body.items() if k not in {"target", "action", "max_results"}}
                if action == "session":
                    mode = args.pop("mode", "exact")
                    if mode not in ("unknown", "utf8", "utf16le", "exact", "range", "aob"):
                        raise HttpJsonError(400, "invalid_mode")
                    if mode in ("utf8", "utf16le"):
                        args["value_type"] = mode
                        mode = "text"
                    case = args.pop("case_sensitive", True)
                    if type(case) is not bool:
                        raise HttpJsonError(400, "invalid_case_sensitive")
                    if "alignment" in args: integer(args["alignment"], 1, 65536)
                    if "writable_only" in args and type(args["writable_only"]) is not bool:
                        raise HttpJsonError(400, "invalid_writable_only")
                    result = slot.scan_first(mode=mode, max_results=limit, ignore_case=not case, **args)
                else:
                    operation = body.get("action", "next")
                    if operation not in ("next", "reset"):
                        raise HttpJsonError(400, "invalid_action")
                    result = slot.scan_reset() if operation == "reset" else slot.scan_next(**args)
                result["candidate_count"] = result["total_matches"]
                result["candidates"] = result["candidates"][:limit]
                return result

    def handle(request):
        action = urlsplit(request.path).path.removeprefix("/api/scan/")
        try:
            if action == "jct/files":
                root = Path(engine.kernel.home).resolve() / "exports"
                if root.is_symlink() or root.is_junction():
                    raise HttpJsonError(403, "path_forbidden")
                return dict(files=[p.name for p in sorted(root.glob("*.jct.json"))[:200]
                                   if not p.is_symlink() and not p.is_junction()])
            return clean(_redact(dispatch(request, action, read_json_body(request))))
        except AntiCheatBlockedError:
            raise HttpJsonError(403, "anticheat_blocked") from None
        except HttpJsonError:
            raise
        except (ValueError, TypeError, MemoryBackendError, OverflowError):
            raise HttpJsonError(400, "invalid_scan") from None

    workbench.register_ui_plugin("scan_lab", title="扫描实验室", module_url="/plugins/scan_lab.js",
                                 order=35, icon="扫", plugin_name="scan_lab")
    for action in fields:
        workbench.register_api_route("POST", "/api/scan/" + action, handle, plugin_name="scan_lab", read_only=True)
    workbench.register_api_route("GET", "/api/scan/jct/files", handle, plugin_name="scan_lab")
