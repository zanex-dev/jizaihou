"""Static source analysis and confined single-file adapter exports."""
from dataclasses import asdict
import os
from pathlib import Path
import re
import threading
from urllib.parse import urlsplit

from jizaihou.analyzer.trainer_table import DEFAULT_SKIP_DIRS
from jizaihou.bridges.web_ui import HttpJsonError, _redact, read_json_body
from jizaihou.bridges.web_ui_audit import _redact as redact_audit
from jizaihou.launcher.adapter_emitter import ADAPTER_TARGETS, _FILENAME_MAP


def register_analyzer_plugin(workbench):
    engine = workbench.engine
    home = Path(engine.kernel.home).resolve()
    lock = threading.RLock()
    closed = False

    def text(value, limit=2048):
        if not isinstance(value, str) or not value.strip() or len(value) > limit or any(ord(c) < 32 for c in value):
            raise HttpJsonError(400, "invalid_text")
        return value

    def integer(value, low, high):
        if type(value) is not int or not low <= value <= high:
            raise HttpJsonError(400, "invalid_integer")
        return value

    def repository(value):
        path = Path(text(value)).absolute()
        if ".." in path.parts or any(p.is_symlink() or p.is_junction() for p in (path, *path.parents)):
            raise HttpJsonError(400, "path_forbidden")
        path = path.resolve()
        private = Path.home().resolve()
        sensitive = [private / name for name in ("Pictures", "Videos", "Music", "Desktop", "Downloads", "Documents", ".ssh", ".aws")]
        sensitive += [Path(os.environ[key]).resolve() for key in ("SYSTEMROOT", "PROGRAMFILES", "PROGRAMDATA") if key in os.environ]
        if (not path.is_dir() or path == Path(path.anchor) or private.is_relative_to(path)
                or any(path.is_relative_to(p) for p in sensitive)):
            raise HttpJsonError(400, "path_forbidden")
        # The underlying lexical scanner follows directories; reject links before handing it a tree.
        for current, dirs, files in os.walk(path, followlinks=False):
            dirs[:] = [d for d in dirs if d not in DEFAULT_SKIP_DIRS and not d.startswith(".")]
            if any(p.is_symlink() or p.is_junction() for p in (Path(current) / n for n in dirs + files)):
                raise HttpJsonError(400, "path_forbidden")
        return path

    def export_dir():
        path = home / "exports/adapters"
        if any(p.is_symlink() or p.is_junction() for p in (home / "exports", path)) or not path.resolve().is_relative_to(home):
            raise HttpJsonError(400, "path_forbidden")
        return path

    def relative(value, root):
        path = Path(value)
        if path.is_absolute():
            resolved = path.resolve()
            return resolved.relative_to(root).as_posix() if resolved.is_relative_to(root) else "[external]"
        return value if ".." not in path.parts else "[external]"

    def dispatch(request, action, body):
        if action in ("scan", "dig"):
            save = body.get("save_to_ct", False)
            if type(save) is not bool or type(body.get("force_rescan", False)) is not bool:
                raise HttpJsonError(400, "invalid_boolean")
            if save and request.token_role != "admin": raise HttpJsonError(403, "readonly_token")
            root = repository(body.get("repo_root"))
            count = integer(body.get("max_files", 150), 1, 150)
            if action == "scan":
                app = text(body["app_name"], 120) if "app_name" in body else None
                cached = False
                if save:
                    table, cached = engine.build_or_load_ct_table(root, app_name=app, max_files=count, force_rescan=body.get("force_rescan", False))
                else:
                    table = engine.scan_trainer_table(root, max_files=count)
                raw = table.to_dict()
                entries = (raw["addresses"] + raw["commands"])[:200]
                for item in entries: item["source_file"] = relative(item.get("source_file", ""), root)
                return dict(app_name=app or raw["app_name"], saved=save, cached=cached,
                            summary=dict(addresses=len(raw["addresses"]), commands=len(raw["commands"]), languages=raw["languages"]), entries=entries)
            slices = engine.dig_deeper(root, text(body.get("goal"), 500), top_k=integer(body.get("top_k", 5), 1, 10), max_files=count)
            result = []
            for item in sorted(slices, key=lambda s: s.score, reverse=True)[:body.get("top_k", 5)]:
                raw = asdict(item); raw["source_file"] = relative(raw["source_file"], root)
                raw = _redact(redact_audit(raw))
                raw["snippet"] = raw["snippet"].encode("utf-8")[:4096].decode("utf-8", errors="ignore")
                result.append(raw)
            return dict(slices=result)
        directory = export_dir()
        if action == "adapters":
            return dict(adapters=[dict(kind=k, filename=_FILENAME_MAP[k]) for k in ADAPTER_TARGETS],
                        files=sorted(p.name for p in directory.iterdir() if p.is_file() and not p.is_symlink())[:100] if directory.exists() else [])
        kind = body.get("kind")
        if not isinstance(kind, str) or kind not in ADAPTER_TARGETS: raise HttpJsonError(400, "invalid_kind")
        app = text(body.get("app_name"), 120)
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,119}", app): raise HttpJsonError(400, "invalid_app_name")
        port = integer(body.get("port", 0), 0, 65535)
        target = directory / _FILENAME_MAP[kind]
        if target.exists() or target.is_symlink(): raise HttpJsonError(409, "adapter_exists")
        emitted = engine.emit_jrp_adapter(kind, directory, app_name=app, port=port)
        preview = "\n".join(emitted.read_text(encoding="utf-8").splitlines()[:120])
        instructions = {"node_preload": "node --import ./" + target.name + " app.mjs",
                        "blender_addon": "Blender: Preferences > Add-ons > Install " + target.name,
                        "godot_autoload": "Godot: Project Settings > Autoload > " + target.name,
                        "python_embed": "Python: import " + target.stem}
        return dict(filename=target.name, kind=kind, preview=preview, integration=instructions[kind])

    allowed = {"scan": {"repo_root", "app_name", "max_files", "save_to_ct", "force_rescan"},
               "dig": {"repo_root", "goal", "top_k", "max_files"},
               "adapters": set(), "adapters/emit": {"kind", "app_name", "port"}}

    def handle(request):
        action = urlsplit(request.path).path.removeprefix("/api/analyzer/")
        with lock:
            if closed: raise HttpJsonError(503, "analyzer_stopped")
            body = {} if request.command == "GET" else read_json_body(request)
            if body.keys() - allowed[action]: raise HttpJsonError(400, "unknown_field")
            try: return _redact(redact_audit(dispatch(request, action, body)))
            except PermissionError: raise HttpJsonError(403, "permission_denied") from None
            except (OSError, ValueError) as exc:
                if isinstance(exc, HttpJsonError): raise
                raise HttpJsonError(400, "invalid_analyzer_request") from None

    def stop():
        nonlocal closed
        with lock: closed = True

    workbench.register_ui_plugin("analyzer", title="源码与适配器", module_url="/plugins/analyzer.js", order=38, icon="A", plugin_name="analyzer")
    for action in allowed:
        workbench.register_api_route("GET" if action == "adapters" else "POST", "/api/analyzer/" + action,
                                     handle, plugin_name="analyzer", read_only=action in ("scan", "dig", "adapters"))
    workbench.register_stop_hook(stop, plugin_name="analyzer")
