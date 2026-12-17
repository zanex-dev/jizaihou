"""Loopback workbench. Extension handlers accept an HTTP request and return JSON.

External bundles enter through JS activate(ctx), using the same four shell slots.
The optional pulse descriptor uses {host, port, token} or {url, token}.
"""

from __future__ import annotations

from contextlib import suppress
import hmac
import http.client
import importlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import logging
import os
from pathlib import Path
import queue
import re
import secrets
import sys
import socket
import threading
import time
from urllib.parse import parse_qs, unquote, urlsplit

from jizaihou import __version__
from jizaihou.core.kernel import get_disabled_plugin_names, is_plugins_disabled
from jizaihou.security.taint_gate import CapabilityScope

_ASSETS = Path(__file__).with_name("ui_assets")
_LOOPBACK = {"127.0.0.1", "::1", "localhost"}
_MIME = {".js": "text/javascript; charset=utf-8", ".css": "text/css; charset=utf-8",
         ".json": "application/json; charset=utf-8", ".html": "text/html; charset=utf-8",
         ".svg": "image/svg+xml"}
_CORE = {"/api/ui/manifest", "/api/status", "/api/targets", "/api/events", "/api/mystes/pulse", "/api/providers/refresh"}
_RESERVED = {"api", "v1", "health", "state", "events", "chat", "sleep", "mcp", "ui"}
_SLUG = re.compile(r"[a-z0-9][a-z0-9_-]*\Z")
_BUILTIN_UI_PLUGINS = (
    ("signal", "jizaihou.bridges.web_ui_signal", "register_signal_plugin"),
    ("trainer", "jizaihou.bridges.web_ui_trainer", "register_trainer_plugin"),
    ("observe", "jizaihou.bridges.web_ui_observe", "register_observe_plugin"),
    ("audit", "jizaihou.bridges.web_ui_audit", "register_audit_plugin"),
    ("trainer_write", "jizaihou.bridges.web_ui_trainer_write", "register_trainer_write_plugin"),
    ("scan_lab", "jizaihou.bridges.web_ui_scan", "register_scan_plugin"),
    ("daemon", "jizaihou.bridges.web_ui_daemon", "register_daemon_plugin"),
    ("evidence", "jizaihou.bridges.web_ui_evidence", "register_evidence_plugin"),
    ("approval", "jizaihou.bridges.web_ui_approval", "register_approval_plugin"),
    ("trainer_trace", "jizaihou.bridges.web_ui_trainer_trace", "register_trainer_trace_plugin"),
    ("wal", "jizaihou.bridges.web_ui_wal", "register_wal_plugin"),
    ("ct_table", "jizaihou.bridges.web_ui_ct", "register_ct_plugin"),
    ("launcher", "jizaihou.bridges.web_ui_launcher", "register_launcher_plugin"),
    ("vision", "jizaihou.bridges.web_ui_vision", "register_vision_plugin"),
    ("analyzer", "jizaihou.bridges.web_ui_analyzer", "register_analyzer_plugin"),
    ("signal_lab", "jizaihou.bridges.web_ui_signal_lab", "register_signal_lab_plugin"),
    ("runs", "jizaihou.bridges.web_ui_runs", "register_runs_plugin"),
    ("automation", "jizaihou.bridges.web_ui_automation", "register_automation_plugin"),
)
_CSP = "default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; object-src 'none'; frame-ancestors 'none'"
_READ_ONLY_API = {
    (method, "/api/trainer/" + path)
    for method, path in (("POST", "attach"), ("POST", "detach"), ("POST", "scan"),
                         ("POST", "inspect"), ("POST", "watches"), ("POST", "watches/poll"),
                         ("POST", "watches/close"), ("DELETE", "watches"))
} | {("POST", "/api/observe/snapshot"), ("POST", "/api/signal/snapshot"),
     ("POST", "/api/signal/sessions"), ("POST", "/api/signal/sessions/poll"),
     ("POST", "/api/signal/sessions/close"), ("DELETE", "/api/signal/sessions")}


class HttpJsonError(ValueError):
    def __init__(self, status: int, error: str):
        super().__init__(error)
        self.status, self.error = status, error


def read_json_body(handler, *, max_bytes: int = 65536) -> dict:
    lengths = handler.headers.get_all("Content-Length", [])
    if len(lengths) > 1 or handler.headers.get("Transfer-Encoding") is not None:
        raise HttpJsonError(400, "invalid_content_length")
    raw = lengths[0] if lengths else "0"
    if not re.fullmatch(r"[0-9]+", raw):
        raise HttpJsonError(400, "invalid_content_length")
    raw = raw.lstrip("0") or "0"
    if len(raw) > len(str(max_bytes)) or int(raw) > max_bytes:
        raise HttpJsonError(413, "payload_too_large")
    length = int(raw)
    if not length:
        return {}
    def invalid_constant(value):
        raise ValueError(value)
    try:
        body = handler.rfile.read(length)
        if len(body) != length:
            raise ValueError("incomplete body")
        data = json.loads(body.decode("utf-8"), parse_constant=invalid_constant)
        if not isinstance(data, dict):
            raise ValueError("object required")
        return data
    except (ValueError, RecursionError):
        raise HttpJsonError(400, "invalid_json") from None


def send_json(handler, status: int, payload: dict):
    handler._send(status, payload)


def _safe_file(root, relative):
    if not isinstance(relative, str):
        raise ValueError("static path must be a string")
    relative = unquote(relative)
    # `_versions/` 为留底冷备目录，禁止经静态路由外泄
    if (not relative or any(p in {"", ".", "..", "_versions"} for p in relative.split("/"))
            or "\\" in relative or ":" in relative):
        raise ValueError("unsafe static path")
    path = (root / relative).resolve()
    if not path.is_relative_to(root.resolve()) or not path.is_file() or path.suffix.lower() not in _MIME:
        raise ValueError("unsafe static file")
    return path


def _local_url(value, *, origin=False):
    if any(c.isspace() or ord(c) < 32 for c in value):
        return False
    parsed = urlsplit(value if origin else "//" + value)
    if (parsed.hostname not in _LOOPBACK or parsed.username is not None or parsed.password is not None
            or parsed.path != "" or parsed.query or parsed.fragment
            or (origin and parsed.scheme not in {"http", "https"})):
        return False
    return parsed.port is None or 0 < parsed.port <= 65535


def _asset_url(value, suffix):
    if not isinstance(value, str) or not value.startswith("/") or value.startswith("//"):
        raise ValueError("asset URL must be same-origin")
    parsed = urlsplit(value)
    path = unquote(parsed.path)
    if (parsed.query or parsed.fragment or "\\" in path or ":" in path or ".." in path.split("/")
            or path.split("/")[1] in _RESERVED or not path.endswith(suffix)):
        raise ValueError("unsafe asset URL")
    return value


def _local_endpoint(value, *, websocket=False):
    if (not isinstance(value, str) or not value or len(value) > 2048 or "?" in value or "#" in value
            or any(c.isspace() or ord(c) < 32 for c in value)):
        return False
    try:
        parsed = urlsplit(value if "://" in value else "//" + value)
        return (parsed.scheme in ({"ws", "wss"} if websocket else {"", "tcp", "jrp"})
                and _local_url(parsed.netloc) and parsed.port is not None
                and (websocket or not parsed.path) and not parsed.query and not parsed.fragment)
    except ValueError:
        return False


def _redact(value):
    if isinstance(value, dict):
        return {k: _redact(v) for k, v in value.items()
                if not any(word in k.lower() for word in ("token", "secret", "password", "authorization", "api_key"))}
    if isinstance(value, (list, tuple)):
        return [_redact(v) for v in value]
    if isinstance(value, str):
        return re.sub(r"(?i)([?&#](?:token|auth_token|api_key)=)[^&#\s]*", r"\1[redacted]", value)
    return value


class JizaiWebWorkbench:
    """Four-slot UI host. stop/close are terminal; the caller owns the engine."""

    def __init__(self, engine, host="127.0.0.1", port=0, token=None, plugin_dirs=None, suite_home=None,
                 read_only_token=None):
        if not isinstance(host, str) or host.lower() not in _LOOPBACK:
            raise ValueError("workbench requires a loopback host")
        if type(port) is not int or not 0 <= port <= 65535:
            raise ValueError("invalid port")
        token = secrets.token_hex(32) if token is None else token
        if not isinstance(token, str) or not token or any(not 32 < ord(c) < 127 for c in token):
            raise ValueError("token must be non-empty ASCII without whitespace")
        if read_only_token is not None and (not isinstance(read_only_token, str) or not read_only_token
                or any(not 32 < ord(c) < 127 for c in read_only_token) or read_only_token == token):
            raise ValueError("read_only_token must be distinct non-empty ASCII without whitespace")
        self.read_only_token = read_only_token
        self.engine, self.host, self.port, self.token = engine, host.lower(), port, token
        self.engine_mode = getattr(engine, "engine_mode", "with_mcp" if "--with-mcp" in sys.argv else "standalone")
        self._attached_daemon = self.engine_mode == "attached_daemon"
        self.plugins_disabled = is_plugins_disabled()
        self._disabled = get_disabled_plugin_names()
        self._condition = threading.Condition(threading.RLock())
        self._stopped = threading.Event()
        self._server = self._thread = None
        self._subscribers = set()
        self._stop_hooks = []
        self._plugins, self._roots = [], {}
        self._routes = {("GET", "/api/ui/manifest"): (None, lambda request: self.manifest(request.token_role)),
                        ("GET", "/api/status"): (None, lambda request: self.snapshot()),
                        ("GET", "/api/targets"): (None, lambda request: self.targets()),
                        ("GET", "/api/events"): (None, None),
                        ("GET", "/api/mystes/pulse"): (None, lambda request: self._pulse()),
                        ("POST", "/api/providers/refresh"): ("builtin",
                            engine.web_request if self._attached_daemon else self._refresh_providers, False)}
        if not self._attached_daemon or self.plugins_disabled:
            if self._attached_daemon:
                engine.open_web_client()
            for action in ("register", "close"):
                self.register_api_route("POST", "/api/targets/" + action,
                                        engine.web_request if self._attached_daemon else self._manage_target)
        self.suite_home = suite_home or os.environ.get("JIZAIHOU_SUITE_HOME") or os.environ.get("SHINOBU_SUITE_HOME")
        self.register_ui_plugin("overview", title="总览", module_url="/plugins/overview.js", order=0,
                                icon="◈", popouts=[{"id": "live-pulse", "title": "实时诊断"}])
        self.register_theme("bare-default", title="工程裸皮", css_url="/themes/bare-default.css", presets=["bare"])
        self.register_theme("mystes-pack", title="密斯提斯", css_url="/themes/mystes-pack.css",
                            presets=["moss-tactical", "endfield-paper", "monet-linen", "phantom-crimson",
                                     "between-light", "between-night"])
        if not self.plugins_disabled:
            if self._attached_daemon:
                remote = engine.open_web_client()
                existing = {p["id"] for p in self._plugins}
                for plugin in remote["plugins"]:
                    if plugin["id"] in existing or plugin["id"] == "daemon":
                        continue
                    if self._skipped(plugin["id"], plugin["plugin_name"]):
                        plugin["status"] = "skipped"
                    self._plugins.append(plugin)
                for route in remote["routes"]:
                    if route["path"] not in _CORE and route["path"] != "/api/daemon/status":
                        self.register_api_route(route["method"], route["path"], engine.web_request,
                                                plugin_name=route["owner"], read_only=route["read_only"])
            for plugin_id, module, entry in _BUILTIN_UI_PLUGINS:
                if self._attached_daemon and plugin_id != "daemon":
                    continue
                if plugin_id in self._disabled:
                    self._plugins.append(dict(id=plugin_id, plugin_name=plugin_id, status="skipped"))
                    continue
                try:
                    getattr(importlib.import_module(module), entry)(self)
                except Exception:
                    self.unregister_plugin(plugin_id)
                    self._plugins.append(dict(id=plugin_id, plugin_name=plugin_id, status="failed", error="builtin registration failed"))
        for directory in plugin_dirs or ():
            self._load_external(Path(directory))
        if not self.plugins_disabled and not self._attached_daemon:
            result = engine.kernel.hooks.emit("workbench.init", workbench=self)
            for error in result.errors:
                if error.plugin_name:
                    self.unregister_plugin(error.plugin_name)
                self._plugins.append({"id": error.plugin_name or "hook", "plugin_name": (error.plugin_name or "hook").strip().lower(),
                                      "status": "failed", "error": "workbench.init failed"})

    def _skipped(self, plugin_id, owner):
        owner = owner.strip().lower()
        return (plugin_id.strip().lower() in self._disabled or owner in self._disabled
                or (self.plugins_disabled and owner != "builtin"))

    def register_api_route(self, method, path, handler, *, plugin_name="builtin", read_only=False):
        """Register handler(request) -> JSON. All extension methods share the API gate."""
        if (not isinstance(method, str) or method.upper() not in {"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}
                or not isinstance(path, str) or not re.fullmatch(r"/api/[A-Za-z0-9_/-]+", path)
                or path in _CORE or not callable(handler) or not isinstance(plugin_name, str) or not plugin_name.strip()
                or type(read_only) is not bool):
            raise ValueError("invalid or reserved API registration")
        with self._condition:
            if self._stopped.is_set():
                raise RuntimeError("workbench is closed")
            if self._skipped(plugin_name, plugin_name):
                return
            key = (method.upper(), path)
            if key in self._routes:
                raise ValueError("API route already registered")
            self._routes[key] = (plugin_name.strip().lower(), handler, read_only or key in _READ_ONLY_API)

    def _register(self, record, owner):
        if (not isinstance(record["id"], str) or not _SLUG.fullmatch(record["id"])
                or not isinstance(owner, str) or not owner.strip() or not isinstance(record["title"], str)):
            raise ValueError("invalid plugin metadata")
        with self._condition:
            if self._stopped.is_set():
                raise RuntimeError("workbench is closed")
            if any(p["id"] == record["id"] and p["status"] != "failed" for p in self._plugins):
                raise ValueError("plugin ID already registered")
            existing = {p["id"] for item in self._plugins if item["status"] == "active" for p in item.get("popouts", [])}
            ids = [p["id"] for p in record.get("popouts", [])]
            if len(set(ids)) != len(ids) or existing.intersection(ids):
                raise ValueError("duplicate popout ID")
            record.update(plugin_name=owner.strip().lower(), status="skipped" if self._skipped(record["id"], owner) else "active")
            self._plugins.append(record)

    def register_ui_plugin(self, plugin_id, *, title, module_url, order=100, icon="", popouts=None, plugin_name="builtin"):
        if type(order) is not int or not isinstance(icon, str) or (popouts is not None and not isinstance(popouts, list)):
            raise ValueError("invalid panel metadata")
        if any(not isinstance(p, dict) or not isinstance(p.get("id"), str) or not _SLUG.fullmatch(p["id"])
               or not isinstance(p.get("title"), str) for p in (popouts or [])):
            raise ValueError("invalid popout")
        popouts = [{"id": p["id"], "title": p["title"]} for p in (popouts or [])]
        self._register(dict(id=plugin_id, title=title, kind="panel", module_url=_asset_url(module_url, ".js"),
                            order=order, icon=icon, popouts=popouts), plugin_name)

    def register_theme(self, theme_id, *, title, css_url, presets=None, plugin_name="builtin"):
        presets = ["bare"] if presets is None else presets
        if not isinstance(presets, list) or not presets or any(not isinstance(p, str) or not _SLUG.fullmatch(p) for p in presets):
            raise ValueError("invalid theme presets")
        self._register(dict(id=theme_id, title=title, kind="theme", css_url=_asset_url(css_url, ".css"),
                            presets=list(presets)), plugin_name)

    def unregister_plugin(self, plugin_name):
        if not isinstance(plugin_name, str) or not plugin_name.strip():
            raise ValueError("plugin_name must be non-empty")
        with self._condition:
            owner = plugin_name.strip().lower()
            self._routes = {k: v for k, v in self._routes.items() if v[0] != owner}
            self._plugins[:] = [p for p in self._plugins if p.get("plugin_name") != owner]
            self._roots = {k: v for k, v in self._roots.items() if v[0] != owner}
            self._stop_hooks[:] = [(p, cb) for p, cb in self._stop_hooks if p != owner]

    def register_stop_hook(self, callback, *, plugin_name="builtin"):
        if not callable(callback) or not isinstance(plugin_name, str) or not plugin_name.strip():
            raise ValueError("invalid stop hook")
        with self._condition:
            if self._stopped.is_set():
                raise RuntimeError("workbench is closed")
            if not self._skipped(plugin_name, plugin_name):
                self._stop_hooks.append((plugin_name.strip().lower(), callback))

    def has_subscribers(self, topic=None) -> bool:
        with self._condition:
            return not self._stopped.is_set() and any(not topic or not t or t == topic for _, t in self._subscribers)

    def _load_external(self, root):
        plugin_id = root.name
        if self.plugins_disabled:
            if not any(p["id"] == plugin_id for p in self._plugins):
                self._plugins.append(dict(id=plugin_id, plugin_name=plugin_id.lower(), status="skipped"))
            return
        try:
            data = json.loads(_safe_file(root, "jizai-ui-plugin.json").read_text(encoding="utf-8"))
            if not isinstance(data, dict) or not isinstance(data.get("id"), str) or not _SLUG.fullmatch(data["id"]):
                raise ValueError("invalid manifest")
            plugin_id = data["id"]
            if any(p["id"] == plugin_id for p in self._plugins):
                return
            if self._skipped(plugin_id, plugin_id):
                self._plugins.append(dict(id=plugin_id, plugin_name=plugin_id, status="skipped"))
                return
            entry, kind = data["entry"], data["kind"]
            path = _safe_file(root, entry)
            url = f"/ext/{plugin_id}/{entry}"
            with self._condition:
                if kind == "theme" and path.suffix == ".css":
                    self.register_theme(plugin_id, title=data["title"], css_url=url,
                                        presets=data.get("presets"), plugin_name=plugin_id)
                elif kind in {"panel", "bundle"} and path.suffix == ".js":
                    self.register_ui_plugin(plugin_id, title=data["title"], module_url=url, order=data.get("order", 100),
                                            popouts=data.get("popouts"), plugin_name=plugin_id)
                else:
                    raise ValueError("invalid plugin kind/entry")
                self._roots[plugin_id] = (plugin_id, root.resolve())
        except (OSError, ValueError, KeyError, TypeError, RecursionError):
            if not any(p["id"] == plugin_id for p in self._plugins):
                self._plugins.append(dict(id=plugin_id, plugin_name=plugin_id.lower(), status="failed", error="invalid external manifest"))

    def manifest(self, auth_role="admin"):
        with self._condition:
            plugins = json.loads(json.dumps(self._plugins))
            themes = [p for p in plugins if p.get("kind") == "theme" and p["status"] == "active"]
            default = next((t for t in themes if t["id"] == "mystes-pack"), themes[0] if themes else None)
            return dict(version=__version__, engine_mode=self.engine_mode, auth_role=auth_role, read_only=auth_role == "read_only",
                        plugins_disabled=self.plugins_disabled, plugins=plugins, themes=themes,
                        suite_configured=bool(self.suite_home),
                        popouts=[{**p, "plugin_id": item["id"]} for item in plugins if item["status"] == "active"
                                 for p in item.get("popouts", [])],
                        api_routes=[{"method": m, "path": p} for m, p in sorted(self._routes)],
                        default_theme=default["id"] if default else None,
                        default_preset=default["presets"][0] if default else None)

    def targets(self):
        if self._attached_daemon:
            slots = [{"slot_id": key} for key in sorted(self.engine.state_slots)]
        else:
            with self.engine._provider_lock:
                slots = [{"slot_id": key} for key in sorted(self.engine.state_slots)]
        fields = {"target_id", "app_name", "kind", "slot_id", "pid", "hwnd", "signal_session_id"}
        return {"slots": slots, "targets": [{k: v for k, v in t.items() if k in fields}
                                             for t in self.engine.list_targets()], "windows": self.engine.list_windows()}

    def _manage_target(self, request):
        body = read_json_body(request)
        closing = urlsplit(request.path).path.endswith("/close")
        allowed = {"target_id", "confirm"} if closing else {
            "target_id", "kind", "app_name", "slot_id", "pid", "hwnd", "endpoint", "ws_url", "signal_session_id", "metadata"}
        if body.keys() - allowed:
            raise HttpJsonError(400, "unknown_field")
        for key, value in body.items():
            if key in {"confirm", "metadata"}: continue
            if key in {"pid", "hwnd"}:
                valid = value is None or type(value) is int and value > 0
            else:
                valid = (value is None and key not in {"target_id", "kind", "app_name"}
                         or isinstance(value, str) and len(value) <= 2048
                         and (bool(value.strip()) or key == "app_name") and not any(ord(c) < 32 for c in value))
            if not valid:
                raise HttpJsonError(400, "invalid_target_field")
        if "metadata" in body and not isinstance(body["metadata"], dict):
            raise HttpJsonError(400, "invalid_metadata")
        for key in ("endpoint", "ws_url"):
            if body.get(key) is not None and not _local_endpoint(body[key], websocket=key == "ws_url"):
                raise HttpJsonError(400, "invalid_loopback_endpoint")
        if closing:
            target_id = body.get("target_id")
            if not target_id or not (body.get("confirm") is True or body.get("confirm") == target_id):
                raise HttpJsonError(400, "confirmation_required")
            if self.engine.get_target(target_id) is None:
                raise HttpJsonError(404, "target_not_found")
            result = _redact(self.engine.close_target(target_id))
        else:
            target = self.engine.register_target(**body).to_dict()
            result = {"target": {k: v for k, v in target.items() if k not in {"metadata", "endpoint", "ws_url"}}}
            target_id = target["target_id"]
        ledger = getattr(self.engine, "audit_ledger", None)
        if ledger is not None:
            ledger.append("target_closed" if closing else "target_registered", {"target_id": target_id})
        self.publish_event("targets", {"target_id": target_id, "kind": "closed" if closing else "registered"})
        return result

    def _refresh_providers(self, request):
        if request.token_role != "admin":
            raise HttpJsonError(403, "readonly_token")
        body = read_json_body(request)
        if body:
            raise HttpJsonError(400, "unknown_field")
        self.engine.refresh_providers()
        return self.snapshot()

    def snapshot(self):
        status = _redact(self.engine.status())
        status["audit_entries"] = self.engine.verify_audit()["count"]
        return {"status": status, "slots": [{"slot_id": key} for key in status["state_slots"]]}

    def publish_event(self, topic, payload):
        if not isinstance(topic, str) or not re.fullmatch(r"[A-Za-z0-9_.-]+", topic):
            raise ValueError("invalid event topic")
        frame = f"event: {topic}\ndata: {json.dumps(payload, ensure_ascii=False, allow_nan=False)}\n\n".encode("utf-8")
        with self._condition:
            if not self._stopped.is_set():
                for subscriber, topic_filter in self._subscribers:
                    if not topic_filter or topic_filter == topic:
                        if subscriber.full():
                            with suppress(queue.Empty):
                                subscriber.get_nowait()
                        subscriber.put_nowait(frame)

    def _pulse(self):
        standalone = {"connected": False, "mode": "standalone"}
        if not self.suite_home:
            return standalone
        conn = timer = None
        expired = threading.Event()
        try:
            with (Path(self.suite_home) / "shinobu/runtime/endpoint.json").open("rb") as source:
                data = json.loads(source.read(1024 * 1024 + 1))
            if not isinstance(data, dict):
                return standalone
            endpoint = urlsplit(data["url"]) if "url" in data else None
            host = endpoint.hostname if endpoint else data.get("host", "127.0.0.1")
            port = endpoint.port if endpoint else data.get("port")
            if (host not in _LOOPBACK or type(port) is not int or not 0 < port <= 65535
                    or (endpoint and (endpoint.scheme != "http" or endpoint.username or endpoint.password
                                      or endpoint.query or endpoint.fragment))):
                return standalone
            host = "127.0.0.1" if host == "localhost" else host
            conn = http.client.HTTPConnection(host, port, timeout=0.25)
            conn.connect()
            conn.sock.settimeout(0.5)
            def expire(sock):
                expired.set()
                with suppress(OSError):
                    sock.shutdown(socket.SHUT_RDWR)
            timer = threading.Timer(0.5, expire, args=(conn.sock,))
            timer.daemon = True
            timer.start()
            headers = {"Authorization": "Bearer " + data["token"]} if data.get("token") else {}
            conn.request("GET", endpoint.path or "/api/pulse" if endpoint else "/api/pulse", headers=headers)
            with conn.getresponse() as response:
                body = response.read(1024 * 1024 + 1)
                if response.status == 200 and len(body) <= 1024 * 1024 and not expired.is_set():
                    return {"connected": True, "pulse": _redact(json.loads(body))}
        except (OSError, ValueError, TypeError, http.client.HTTPException, RecursionError):
            return standalone
        finally:
            if timer:
                timer.cancel()
                timer.join()
            if conn:
                conn.close()
        return standalone

    @property
    def url(self):
        return f"http://{'[' + self.host + ']' if self.host == '::1' else self.host}:{self.port}/"

    def start(self):
        with self._condition:
            if self._stopped.is_set():
                raise RuntimeError("workbench is closed")
            if self._server is None:
                self._server = _Server(self)
                self.port = self._server.server_port
                self._thread = threading.Thread(target=self._server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
                self._thread.start()
        return self

    def wait(self):
        self._stopped.wait()

    def stop(self):
        with self._condition:
            if self._stopped.is_set():
                return
            self._stopped.set()
            hooks, self._stop_hooks = self._stop_hooks, []
            for subscriber, _ in self._subscribers:
                if subscriber.full():
                    with suppress(queue.Empty):
                        subscriber.get_nowait()
                subscriber.put_nowait(None)
            server, self._server = self._server, None
        for _, callback in reversed(hooks):
            try:
                callback()
            except Exception:
                logging.getLogger(__name__).error("Workbench stop hook failed")
        if not self.plugins_disabled and not self._attached_daemon:
            try:
                self.engine.kernel.hooks.emit("workbench.stop", workbench=self)
            except Exception:
                logging.getLogger(__name__).error("Workbench stop event failed")
        if server:
            server.shutdown()
            server.server_close()
            self._thread.join()
        with self._condition:
            self._condition.wait_for(lambda: not self._subscribers, timeout=1)
        if self._attached_daemon:
            self.engine.close_web_client()

    close = stop

    def __enter__(self):
        return self.start()

    def __exit__(self, *exc):
        self.close()


class _Server(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, workbench):
        self.workbench = workbench
        self.address_family = socket.AF_INET6 if workbench.host == "::1" else socket.AF_INET
        super().__init__(("127.0.0.1" if workbench.host == "localhost" else workbench.host, workbench.port), _Handler)


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        """Do not log request URLs or credentials."""

    def finish(self):
        super().finish()
        # Bounded drain prevents Windows resetting responses with unread request bodies.
        remaining, deadline = 1024 * 1024, time.monotonic() + 0.05
        with suppress(OSError):
            self.connection.shutdown(socket.SHUT_WR)
            while remaining and (timeout := deadline - time.monotonic()) > 0:
                self.connection.settimeout(timeout)
                chunk = self.connection.recv(min(8192, remaining))
                if not chunk:
                    break
                remaining -= len(chunk)

    def _send(self, status, body, mime="application/json; charset=utf-8", headers=None):
        if not isinstance(body, bytes):
            body = json.dumps(body, ensure_ascii=False, allow_nan=False).encode("utf-8")
        if status == 200 and urlsplit(self.path).path == "/api/evidence/export":
            from jizaihou.bridges.web_ui_evidence import redact_evidence
            ui = self.server.workbench
            package = redact_evidence(json.loads(body), (ui.token, ui.read_only_token,
                ui.engine.token if ui._attached_daemon else None))
            body = json.dumps(package, ensure_ascii=False, allow_nan=False).encode("utf-8")
            filename = "jizai-evidence-" + re.sub("[^0-9T]", "", package["created_at"]) + ".json"
            headers = {**(headers or {}), "Content-Disposition": "attachment; filename=" + filename}
        self.send_response(status)
        for name, value in {"Content-Type": mime, "Content-Length": str(len(body)), "Connection": "close",
                            "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff",
                            "Content-Security-Policy": _CSP,
                            "Referrer-Policy": "no-referrer", **(headers or {})}.items():
            self.send_header(name, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _dispatch(self):
        self.connection.settimeout(1)
        ui = self.server.workbench
        try:
            path = urlsplit(self.path).path
            if path == "/favicon.ico" and self.command in {"GET", "HEAD"}:
                self._send(204, b"")
                return
            if path == "/health" and self.command in {"GET", "HEAD"}:
                self._send(200, dict(ok=True, service="jizai-workbench", version=__version__))
                return
            if path == "/api" or path.startswith("/api/"):
                auth = self.headers.get_all("Authorization", [])
                supplied = auth[0].encode() if len(auth) == 1 else b""
                admin = hmac.compare_digest(supplied, ("Bearer " + ui.token).encode())
                reader = hmac.compare_digest(supplied, ("Bearer " + (ui.read_only_token or "")).encode())
                if len(auth) != 1 or not (admin or (ui.read_only_token is not None and reader)):
                    self._send(401, {"error": "unauthorized"})
                    return
                self.token_role = "admin" if admin else "read_only"
                self.capability_scope = CapabilityScope(read_only=not admin)
                try:
                    hosts, origins = self.headers.get_all("Host", []), self.headers.get_all("Origin", [])
                    safe = len(hosts) == 1 and _local_url(hosts[0]) and len(origins) <= 1 and (not origins or _local_url(origins[0], origin=True))
                except ValueError:
                    safe = False
                if not safe:
                    self._send(403, {"error": "forbidden_origin_or_host"})
                    return
                if any(p in {"..", "."} for p in unquote(path).split("/")):
                    self._send(403, {"error": "unsafe_or_missing_static_file"})
                    return
                with ui._condition:
                    route = ui._routes.get((self.command, path))
                if route is None:
                    self._send(404, {"error": "api_route_not_found"})
                elif self.token_role == "read_only" and self.command not in {"GET", "HEAD"} and not route[2]:
                    self._send(403, {"error": "readonly_token"})
                elif path == "/api/events":
                    self._events(ui)
                else:
                    try:
                        result = route[1](self)
                    except HttpJsonError as exc:
                        send_json(self, exc.status, {"error": exc.error})
                    except Exception:
                        logging.getLogger(__name__).error("Workbench API handler failed: %s %s", self.command, path)
                        self._send(500, {"error": "api_handler_failed"})
                    else:
                        if result is not None:
                            send_json(self, 200, result)
                return
            if self.command not in {"GET", "HEAD"}:
                self._send(405, {"error": "method_not_allowed"})
                return
            try:
                relative = unquote(path).lstrip("/") or "index.html"
                if relative.split("/")[0] in _RESERVED or path.startswith("//"):
                    raise ValueError("reserved path")
                if relative.startswith("ext/"):
                    _, plugin_id, relative = relative.split("/", 2)
                    with ui._condition:
                        root = ui._roots[plugin_id][1]
                else:
                    root = _ASSETS
                file = _safe_file(root, relative)
                body = file.read_bytes()
            except (OSError, ValueError, KeyError):
                self._send(403, {"error": "unsafe_or_missing_static_file"})
                return
            headers, status = {"Accept-Ranges": "bytes"}, 200
            value = self.headers.get("Range")
            if value:
                match = re.fullmatch(r"bytes=(\d*)-(\d*)", value)
                size = len(body)
                start, end = 0, -1
                if match and any(match.groups()):
                    left, right = match.groups()
                    start = int(left) if left else max(0, size - int(right))
                    end = min(int(right), size - 1) if left and right else size - 1
                if start > end or start >= size:
                    self._send(416, b"", headers={"Content-Range": f"bytes */{size}"})
                    return
                headers["Content-Range"] = f"bytes {start}-{end}/{size}"
                status, body = 206, body[start:end + 1]
            self._send(status, body, _MIME[file.suffix.lower()], headers)
        except (OSError, ValueError):
            self.close_connection = True

    def _events(self, ui):
        subscriber = queue.Queue(maxsize=64)
        topic = parse_qs(urlsplit(self.path).query).get("topic", [""])[0]
        entry = (subscriber, topic)
        with ui._condition:
            if ui._stopped.is_set():
                self._send(503, {"error": "workbench_stopped"})
                return
            ui._subscribers.add(entry)
        try:
            snapshot = ui.snapshot()
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Content-Security-Policy", _CSP)
            self.send_header("Cache-Control", "no-store")
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(f"event: hello\ndata: {json.dumps(snapshot, ensure_ascii=False)}\n\n".encode("utf-8"))
            self.wfile.flush()
            while not ui._stopped.is_set():
                try:
                    frame = subscriber.get(timeout=10)
                except queue.Empty:
                    frame = b": heartbeat\n\n"
                if frame is None:
                    break
                self.wfile.write(frame)
                self.wfile.flush()
        except OSError:
            self.close_connection = True
        finally:
            with ui._condition:
                ui._subscribers.discard(entry)
                ui._condition.notify_all()

    do_GET = do_HEAD = do_POST = do_PUT = do_PATCH = do_DELETE = do_OPTIONS = _dispatch
