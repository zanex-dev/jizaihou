"""Redacted JSON evidence attachments assembled without server-side files."""
from datetime import UTC, datetime, timedelta
import getpass
import hashlib
import json
import math
import re
from types import SimpleNamespace

from jizaihou.bridges.web_ui import HttpJsonError, read_json_body
from jizaihou.bridges.web_ui_audit import _redact
from jizaihou.signal.sanitizer import SignalSanitizer


def redact_evidence(package, extra_secrets):
    sanitizer = SignalSanitizer(extra_secrets=tuple(x for x in
        (*extra_secrets, getpass.getuser()) if x))

    def clean(value):
        if isinstance(value, dict):
            return {clean(str(key)): clean(item) for key, item in value.items()}
        if isinstance(value, (list, tuple)):
            return [clean(item) for item in value]
        if isinstance(value, str):
            value = re.sub(r'(?<![\w])(?:[A-Za-z]:[/\\]|\\\\|/)[^\s"\'<>|]+', "[path]", value)
            return sanitizer.sanitize_text(value)
        return None if isinstance(value, float) and not math.isfinite(value) else value

    package = clean(_redact(package))
    package["manifest"] = {name: hashlib.sha256(json.dumps(value, ensure_ascii=False, sort_keys=True,
        separators=(",", ":"), allow_nan=False).encode("utf-8")).hexdigest()
        for name, value in package["sections"].items()}
    return package


def register_evidence_plugin(workbench):
    engine = workbench.engine

    def handle(request):
        body = read_json_body(request)
        sections, window = body.get("sections"), body.get("window_ms")
        if (body.keys() - {"sections", "window_ms", "note"} or not isinstance(sections, list)
                or not 1 <= len(sections) <= 6 or any(not isinstance(s, str) for s in sections)
                or len(set(sections)) != len(sections)
                or set(sections) - {"status", "signal", "trainer", "observe", "audit", "wal"}
                or (window is not None and (type(window) is not int or not 1 <= window <= 86400000))
                or not isinstance(body.get("note", ""), str) or len(body.get("note", "")) > 500):
            raise HttpJsonError(400, "invalid_evidence_request")
        now = datetime.now(UTC)
        providers = {"status": ("status", {}), "signal": ("signal_snapshot", {}),
                     "trainer": ("list_live_slots", {}), "observe": ("list_windows", {}),
                     "audit": ("verify_audit", {}), "wal": ("list_native_wal", {"limit": 200})}
        payload = {}
        for name in sections:
            method, options = providers[name]
            provider = getattr(engine, method, None)
            if not callable(provider):
                continue
            if name == "signal":
                route = workbench._routes.get(("GET", "/api/signal/sessions"))
                if route is None:
                    continue
                value = route[1](SimpleNamespace(path="/api/signal/sessions", command="GET"))
            else:
                value = provider(**options)
            if name == "wal" and window is not None:
                cutoff = (now - timedelta(milliseconds=window)).isoformat()
                value = [row for row in value if row.get("created_at", "") >= cutoff]
            payload[name] = value
        package = redact_evidence(dict(schema_version=1, created_at=now.isoformat(), host_redacted=True,
            sections=payload, note=body.get("note", "")), (workbench.token, workbench.read_only_token))
        filename = "jizai-evidence-" + now.strftime("%Y%m%dT%H%M%S%f") + ".json"
        request._send(200, json.dumps(package, ensure_ascii=False, allow_nan=False).encode("utf-8"),
                      "application/json; charset=utf-8", headers={"Content-Disposition": "attachment; filename=" + filename})

    workbench.register_ui_plugin("evidence", title="证据包", module_url="/plugins/evidence.js",
                                 order=80, icon="证", plugin_name="evidence")
    workbench.register_api_route("POST", "/api/evidence/export", handle, plugin_name="evidence", read_only=True)
