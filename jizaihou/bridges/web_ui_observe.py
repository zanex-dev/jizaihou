"""Window inspection and explicitly armed, single-step UIA/COM operations."""

import hmac
from pathlib import Path
import re
import secrets
import sys
import threading
import time
from urllib.parse import parse_qs, urlsplit
from uuid import uuid4

from jizaihou.core.contracts import ActionIntent, ChannelTier, OriginTrust
from jizaihou.security.taint_gate import CapabilityScope
from .web_ui import HttpJsonError, _redact, read_json_body, send_json
from .web_ui_audit import _redact as redact_audit


def _integer(value, low, high, name):
    if type(value) is not int or not low <= value <= high:
        raise HttpJsonError(400, "invalid_" + name)
    return value


def _bounded_tree(source, limit):
    """Copy at most limit nodes; bound nesting before JSON serialization/redaction."""
    roots = source if isinstance(source, list) else [source]
    result, count, reason = [], 0, None
    stack = [(iter(roots), result, 0)]
    while stack:
        items, destination, depth = stack[-1]
        item = next(items, None)
        if item is None:
            stack.pop()
            continue
        if not isinstance(item, dict):
            continue
        if count >= limit or depth >= 128:
            reason = "max_nodes" if count >= limit else "web_max_depth"
            stack.pop()
            continue
        node = {key: value for key, value in item.items() if key != "children"}
        if item.get("is_password"):
            node.update(name="[redacted]", value="[redacted]")
        destination.append(_redact(node))
        count += 1
        if isinstance(item.get("children"), list):
            node = destination[-1]
            node["children"] = []
            stack.append((iter(item["children"]), node["children"], depth + 1))
    return result, reason


def register_observe_plugin(workbench):
    engine = workbench.engine
    lock, arm, closed = threading.RLock(), None, False

    def text(value, limit=200, *, empty=False):
        if not isinstance(value, str) or len(value) > limit or "\x00" in value or (not empty and not value.strip()):
            raise HttpJsonError(400, "invalid_text")
        return value

    def act(request):
        nonlocal arm
        if request.token_role != "admin": raise HttpJsonError(403, "readonly_token")
        action = urlsplit(request.path).path.rsplit("/", 1)[-1]
        allowed = {"arm": {"scope_key"}, "uia-act": {"hwnd", "node_id", "query", "operation", "value", "confirm"},
                   "com-probe": {"prog_id", "member", "action", "args", "value", "confirm"}}
        body = read_json_body(request)
        if body.keys() - allowed[action]: raise HttpJsonError(400, "unknown_field")
        with lock:
            if closed: raise HttpJsonError(503, "observe_stopped")
            if action == "arm":
                scope = text(body.get("scope_key"))
                if scope == "disarm": arm = None; return dict(armed=False)
                if scope not in ("uia-act", "com-probe"): raise HttpJsonError(400, "invalid_scope")
                arm = dict(token=secrets.token_hex(32), scope=scope, expires=time.monotonic() + 60)
                return dict(arm_token=arm["token"], scope_key=scope, expires_in=60)
            headers = request.headers.get_all("X-Jizai-Arm", [])
            if arm is None or len(headers) != 1 or not hmac.compare_digest(headers[0].encode(), arm["token"].encode()):
                raise HttpJsonError(409, "not_armed")
            if time.monotonic() >= arm["expires"]:
                arm = None
                raise HttpJsonError(409, "arm_expired")
            if arm["scope"] != action: raise HttpJsonError(403, "arm_scope_mismatch")
            arm = None
            if action == "uia-act":
                hwnd = _integer(body.get("hwnd"), 1, sys.maxsize, "hwnd")
                operation = text(body.get("operation"))
                if operation not in ("invoke", "set_value"): raise HttpJsonError(400, "invalid_operation")
                params = dict(hwnd=hwnd)
                for key in ("node_id", "query"):
                    if key in body: params[key] = text(body[key], empty=True)
                if not (params.get("node_id") or params.get("query")): raise HttpJsonError(400, "node_required")
                if operation == "set_value":
                    value = body.get("value")
                    params["value"] = value if isinstance(value, bool) else text(value, 4096, empty=True)
                expected = f"uia:{operation}:{hwnd}"
                domain, target, tier = "uia", str(hwnd), ChannelTier.TIER_2_SEMANTIC_AX
            else:
                prog_id, member = text(body.get("prog_id"), 128), text(body.get("member"), 128)
                if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)+", prog_id) or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", member):
                    raise HttpJsonError(400, "invalid_com_identifier")
                verb = text(body.get("action"))
                if verb not in ("get", "describe", "inspect", "invoke", "set"): raise HttpJsonError(400, "invalid_action")
                args = body.get("args", [])
                if not isinstance(args, list) or len(args) > 16: raise HttpJsonError(400, "invalid_args")
                operation = {"invoke": "com_invoke", "set": "com_set_property"}.get(verb, "com_get_property")
                params = dict(prog_id=prog_id, **{"method" if verb == "invoke" else "property": member})
                if verb == "invoke": params["args"] = args
                if verb == "set":
                    if "value" not in body: raise HttpJsonError(400, "value_required")
                    params["value"] = body["value"]
                expected = f"com:{verb}:{prog_id}:{member}"
                domain, target, tier = "com", prog_id, ChannelTier.TIER_1_PROTOCOL
            if body.get("confirm") != expected: raise HttpJsonError(400, "confirmation_required")
            intent = ActionIntent("observe-" + uuid4().hex, domain, operation, target, params, max_tier=tier)
            if engine.compiler is not None and engine.compiler.match_skill(intent) is not None:
                raise HttpJsonError(409, "macro_not_single_step")
            scope = CapabilityScope(allowed_paths=(str(Path(engine.kernel.home).resolve()),), allowed_operations=(operation,), max_tier=tier)
            receipt = engine.execute(intent, scope=scope)
            result = _redact(redact_audit(receipt.to_dict()))
            engine.audit_ledger.append("observe_" + action.replace("-", "_"), dict(domain=domain, operation=operation, target=target, receipt=result))
            if not receipt.pre_guard_passed:
                send_json(request, 403, dict(error="policy_denied", receipt=result))
                return None
            return dict(receipt=result)

    def stop():
        nonlocal arm, closed
        with lock: arm, closed = None, True

    def handle(request):
        parsed = urlsplit(request.path)
        query = parse_qs(parsed.query, keep_blank_values=True)
        allowed = {"windows": {"q", "limit", "visible_only"}, "cdp": {"ports", "timeout"}}
        endpoint = parsed.path.rsplit("/", 1)[-1]
        if set(query) - allowed.get(endpoint, set()) or any(len(values) != 1 for values in query.values()):
            raise HttpJsonError(400, "invalid_query_parameters")
        query = {key: values[0] for key, values in query.items()}
        supported = sys.platform == "win32"
        if endpoint == "windows":
            q, raw_limit, visible = query.get("q", ""), query.get("limit", "100"), query.get("visible_only", "1")
            if len(q) > 200 or not raw_limit.isascii() or not raw_limit.isdecimal() or len(raw_limit) > 3 or visible not in {"0", "1"}:
                raise HttpJsonError(400, "invalid_window_query")
            limit = _integer(int(raw_limit), 1, 300, "limit")
            windows = engine.list_windows() if supported else []
            windows = [row for row in windows if (visible == "0" or row.get("visible", row.get("is_visible", True)))
                       and any(q.casefold() in str(row.get(key, "")).casefold() for key in ("title", "process_name", "pid"))]
            return {"windows": _redact(windows[:limit]), "platform_supported": supported}
        if endpoint == "snapshot":
            body = read_json_body(request)
            if set(body) - {"hwnd", "query", "max_nodes"}:
                raise HttpJsonError(400, "invalid_snapshot_fields")
            hwnd = _integer(body.get("hwnd"), 1, sys.maxsize, "hwnd")
            q, limit = body.get("query", ""), _integer(body.get("max_nodes", 200), 1, 2000, "max_nodes")
            if not isinstance(q, str) or len(q) > 200:
                raise HttpJsonError(400, "invalid_query")
            if not supported:
                return dict(hwnd=hwnd, ok=False, tier=None, nodes=[], truncated=False,
                            error="platform_unsupported", platform_supported=False)
            # Hollow UIA trees must never fall through to capture. Taint also blocks
            # write steps if the existing compiler matches a macro for this intent.
            receipt = engine.execute(ActionIntent(
                intent_id="observe-" + uuid4().hex, domain="desktop", operation="snapshot", target=str(hwnd),
                params={"hwnd": hwnd, "query": q}, max_tier=ChannelTier.TIER_2_SEMANTIC_AX,
                origin_trust=OriginTrust.UNTRUSTED_EXTERNAL))
            output = receipt.output if isinstance(receipt.output, dict) else {}
            key = "tree" if "tree" in output else "nodes"
            nodes, limit_reason = _bounded_tree(output.get(key, []), limit)
            reason = output.get("truncation_reason") or limit_reason
            if not reason and output.get("truncated", output.get("total_raw", 0) > output.get("returned", len(nodes))):
                reason = "upstream"
            return _redact(dict(hwnd=hwnd, ok=receipt.ok, tier=receipt.channel_used, **{key: nodes},
                                matched_count=output.get("matched_count"), truncated=bool(reason), truncation_reason=reason,
                                error=receipt.error or (None if receipt.ok else "snapshot_failed"),
                                platform_supported=True))
        if endpoint == "cdp":
            raw_ports = query.get("ports", "9222,9229").split(",")
            if len(raw_ports) > 16 or any(not p.isascii() or not p.isdecimal() or len(p) > 5 for p in raw_ports):
                raise HttpJsonError(400, "invalid_ports")
            ports = [_integer(int(p), 1, 65535, "port") for p in raw_ports]
            try:
                timeout = float(query.get("timeout", "0.5"))
            except ValueError:
                raise HttpJsonError(400, "invalid_timeout") from None
            if not 0.1 <= timeout <= 1.0:
                raise HttpJsonError(400, "invalid_timeout")
            targets = []
            found = engine.discover_cdp_targets(ports=ports, timeout=timeout) if supported else []
            diagnostics = [target for target in found if target.get("reason_code")]
            for target in found:
                websocket = target.get("webSocketDebuggerUrl", "")
                try:
                    ws = urlsplit(websocket) if isinstance(websocket, str) else urlsplit("")
                    local = (ws.scheme in {"ws", "wss"} and ws.hostname in {"127.0.0.1", "localhost", "::1"}
                             and ws.username is None and ws.password is None
                             and (ws.port is None or 1 <= ws.port <= 65535) and not any(c.isspace() for c in websocket))
                except ValueError:
                    local = False
                targets.append({**{k: _redact(target[k]) if isinstance(target.get(k), str) else ""
                                   for k in ("id", "type", "title", "url")},
                                "has_websocket_debugger_url": local,
                                **({"discovery": _redact(target["discovery"])} if isinstance(target.get("discovery"), str) else {})})
            return {"targets": targets, "platform_supported": supported, "diagnostics": _redact(redact_audit(diagnostics))}
        windows = engine.list_windows() if supported else []
        return {"supported": any("is_foreground" in row for row in windows), "platform_supported": supported,
                "window": _redact(next((row for row in windows if row.get("is_foreground")), None))}

    workbench.register_ui_plugin("observe", title="Observe", module_url="/plugins/observe.js", order=25,
                                 icon="察", popouts=[{"id": "window-inspector", "title": "Window Inspector"}],
                                 plugin_name="observe")
    for method, path in (("GET", "windows"), ("POST", "snapshot"), ("GET", "cdp"), ("GET", "focus")):
        workbench.register_api_route(method, "/api/observe/" + path, handle, plugin_name="observe")
    for path in ("arm", "uia-act", "com-probe"):
        workbench.register_api_route("POST", "/api/observe/" + path, act, plugin_name="observe", read_only=False)
    workbench.register_stop_hook(stop, plugin_name="observe")
