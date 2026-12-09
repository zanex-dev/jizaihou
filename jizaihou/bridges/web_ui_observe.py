"""Read-only window, UIA and loopback CDP inspection for the web workbench."""

import sys
from urllib.parse import parse_qs, urlsplit
from uuid import uuid4

from jizaihou.core.contracts import ActionIntent, ChannelTier, OriginTrust
from .web_ui import HttpJsonError, _redact, read_json_body


def _integer(value, low, high, name):
    if type(value) is not int or not low <= value <= high:
        raise HttpJsonError(400, "invalid_" + name)
    return value


def _bounded_tree(source, limit):
    """Copy at most limit nodes; bound nesting before JSON serialization/redaction."""
    roots = source if isinstance(source, list) else [source]
    result, count, truncated = [], 0, False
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
            truncated = True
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
    return result, truncated


def register_observe_plugin(workbench):
    engine = workbench.engine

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
            nodes, truncated = _bounded_tree(output.get(key, []), limit)
            truncated |= bool(output.get("truncated")) or output.get("total_raw", 0) > output.get("returned", len(nodes))
            return _redact(dict(hwnd=hwnd, ok=receipt.ok, tier=receipt.channel_used, **{key: nodes},
                                truncated=truncated, error=receipt.error or (None if receipt.ok else "snapshot_failed"),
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
            for target in engine.discover_cdp_targets(ports=ports, timeout=timeout) if supported else []:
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
                                "has_websocket_debugger_url": local})
            return {"targets": targets, "platform_supported": supported}
        windows = engine.list_windows() if supported else []
        return {"supported": any("is_foreground" in row for row in windows), "platform_supported": supported,
                "window": _redact(next((row for row in windows if row.get("is_foreground")), None))}

    workbench.register_ui_plugin("observe", title="Observe", module_url="/plugins/observe.js", order=25,
                                 icon="察", popouts=[{"id": "window-inspector", "title": "Window Inspector"}],
                                 plugin_name="observe")
    for method, path in (("GET", "windows"), ("POST", "snapshot"), ("GET", "cdp"), ("GET", "focus")):
        workbench.register_api_route(method, "/api/observe/" + path, handle, plugin_name="observe")
