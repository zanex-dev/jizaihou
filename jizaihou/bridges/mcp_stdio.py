"""Stdio MCP server bridge for jizaihou supporting auto/ndjson/content-length framing."""

from __future__ import annotations

import base64
import copy
from dataclasses import asdict, dataclass, replace
import json
import math
import sys
from typing import Any, Callable, Mapping
import uuid

from jizaihou import __version__
from jizaihou.cdp_connections import ConnectionOwner
from jizaihou.core.contracts import ActionIntent
from jizaihou.engine import JizaiEngine
from jizaihou.protocol.jrp import parse_json_bounded
from jizaihou.security.taint_gate import CapabilityScope

_DESKTOP_TOOLS = {"jizai_act", "jizai_visual_act", "jizai_demo_compile"}
_DESKTOP_OPERATIONS = ("snapshot", "invoke", "set_value", "capture", "click",
                       "type_text", "key_press", "hotkey", "window_restore", "window_focus")


@dataclass(frozen=True, slots=True)
class JizaiToolSpec:
    name: str
    description: str
    input_schema: dict[str, Any]
    read_only: bool
    handler: Callable[[Mapping[str, Any]], Any]
    annotations: dict[str, Any] | None = None


_SAFE_DIAGNOSTIC_TOOLS = frozenset({
    "jizai_windows",
    "jizai_cdp_targets",
    "jizai_pulse",
    "jizai_skills",
})
_SENSITIVE_READ_ONLY_TOOLS = frozenset({
    "jizai_observe",
    "jizai_signal_snapshot",
    "jizai_roi_read",
    "jizai_anchor_locate",
    "jizai_trainer_scan",
    "jizai_trainer_dig",
    "jizai_trainer_slots",
    "jizai_state_inspect",
    "jizai_state_watch_diff",
})
_SAFE_DIAGNOSTIC_ANNOTATIONS: dict[str, bool] = {
    "readOnlyHint": True,
    "destructiveHint": False,
    "idempotentHint": True,
    "openWorldHint": False,
}
_SENSITIVE_READ_ONLY_ANNOTATIONS: dict[str, bool] = {
    "readOnlyHint": False,
    "destructiveHint": False,
    "openWorldHint": True,
}
_MUTATING_TOOL_ANNOTATIONS: dict[str, bool] = {
    "readOnlyHint": False,
    "destructiveHint": True,
    "openWorldHint": False,
}


def _resolve_tool_annotations(spec: JizaiToolSpec) -> dict[str, Any]:
    """Return tiered MCP annotations; high-sensitivity read-only tools never get readOnlyHint=True."""
    if spec.annotations is not None:
        return copy.deepcopy(spec.annotations)
    if not spec.read_only:
        return dict(_MUTATING_TOOL_ANNOTATIONS)
    if spec.name in _SAFE_DIAGNOSTIC_TOOLS:
        return dict(_SAFE_DIAGNOSTIC_ANNOTATIONS)
    if spec.name in _SENSITIVE_READ_ONLY_TOOLS:
        return dict(_SENSITIVE_READ_ONLY_ANNOTATIONS)
    return dict(_SENSITIVE_READ_ONLY_ANNOTATIONS)


def build_jizai_tool_specs(
    engine: JizaiEngine,
    *,
    read_only: bool = False,
    desktop_only: bool = False,
    cdp_owner=None,
) -> list[JizaiToolSpec]:
    local = getattr(engine, "__dict__", {})
    manager = local.get("cdp_connections")
    managed = bool(manager or local.get("cdp_reuse")) and not (read_only or desktop_only)
    owner = (cdp_owner or ConnectionOwner()) if managed else None

    def check_fields(args, required):
        if owner is None or not manager:
            raise PermissionError("Full MCP with --cdp-reuse required")
        if set(args) != set(required.split()):
            raise ValueError("Invalid browser arguments")

    def _dispatch(intent: ActionIntent) -> dict[str, Any]:
        if desktop_only:
            # Macro expansion must not broaden the requested operation.
            scope = CapabilityScope(allowed_operations=(intent.operation,))
            return engine.execute(intent, scope=scope).to_dict()
        if owner and manager:
            with engine.cdp_scope(owner):
                return engine.execute(intent).to_dict()
        return engine.execute(intent).to_dict()

    def _signal_snapshot(args: Mapping[str, Any]) -> Any:
        from jizaihou.signal import SignalSanitizer, capture_signal_snapshot

        duration = args.get("duration_sec", 0.0)
        interval = args.get("interval_ms", 100)
        if (type(duration) not in (int, float) or not math.isfinite(duration)
                or not 0 <= duration <= 10.0):
            raise ValueError("duration_sec 须在 0 到 10 秒之间")
        if type(interval) is not int or interval < 50:
            raise ValueError("interval_ms 须为不小于 50 的整数")
        pid, paths = args.get("pid"), args.get("log_paths", [])
        if pid is not None and (type(pid) is not int or pid <= 0):
            raise ValueError("pid 须为正整数")
        if not isinstance(paths, list) or any(not isinstance(path, str) for path in paths):
            raise ValueError("log_paths 须为字符串数组")
        hwnd, roi, lang = args.get('roi_hwnd'), args.get('roi'), args.get('roi_lang', '')
        if hwnd is not None and (type(hwnd) is not int or hwnd <= 0):
            raise ValueError('roi_hwnd 须为正整数')
        if roi is not None:
            if (not isinstance(roi, list) or len(roi) != 4
                    or any(type(v) is not int for v in roi) or roi[2] <= 0 or roi[3] <= 0):
                raise ValueError('roi 须为四元整数数组，宽高须为正数')
            roi = tuple(roi)
        if not isinstance(lang, str):
            raise ValueError('roi_lang 须为字符串')
        if pid is None and not paths and hwnd is None:
            raise ValueError('至少提供 pid、log_paths 或 roi_hwnd')
        for name in ("from_end", "enable_recommended"):
            if name in args and type(args[name]) is not bool:
                raise ValueError(f"{name} 须为布尔值")
        try:
            kwargs = dict(
                pid=pid, log_paths=paths, duration_sec=duration, interval_ms=interval,
                from_end=args.get("from_end", False),
                enable_recommended=args.get("enable_recommended", True),
                top_k=args.get("top_k", 5),
            )
            snapshot = getattr(engine, 'signal_snapshot', None)
            if callable(snapshot):
                return snapshot(**kwargs, roi_hwnd=hwnd, roi=roi, roi_lang=lang)
            if hwnd is not None:
                from jizaihou.vision.signal_source import VisionRoiSignalSource

                kwargs['extra_sources'] = (VisionRoiSignalSource(
                    hwnd, roi, lang=lang, roi_reader=getattr(engine, 'roi_reader', None)),)
            return capture_signal_snapshot(**kwargs).to_dict()
        except (OSError, ValueError, TypeError) as exc:
            raise ValueError(SignalSanitizer().sanitize_text(str(exc))) from None

    def _windows(_args: Mapping[str, Any]) -> Any:
        return {"windows": engine.list_windows()}

    def _observe(args: Mapping[str, Any]) -> Any:
        hwnd = int(args["hwnd"])
        params = {"hwnd": hwnd, "query": str(args.get("query", ""))}
        if "max_nodes" in args:
            limit = args["max_nodes"]
            if type(limit) is not int or limit < 1:
                raise ValueError("max_nodes must be a positive integer")
            params["max_nodes"] = limit
        intent = ActionIntent(
            intent_id=f"mcp-obs-{uuid.uuid4().hex[:8]}",
            domain="desktop",
            operation="snapshot",
            target=str(hwnd),
            params=params,
        )
        return _dispatch(intent)

    def _act(args: Mapping[str, Any]) -> Any:
        if desktop_only and (args.get("domain") != "desktop" or args.get("operation") not in _DESKTOP_OPERATIONS):
            raise ValueError("Expected an allowed desktop operation")
        params = dict(args.get("params") or {})
        if type(params.get("ignore_human_yield", False)) is not bool:
            raise ValueError("ignore_human_yield must be a boolean")
        intent = ActionIntent(
            intent_id=f"mcp-act-{uuid.uuid4().hex[:8]}",
            domain=str(args["domain"]),
            operation=str(args["operation"]),
            target=str(args.get("target", "")),
            params=params,
        )
        return _dispatch(intent)

    def _cdp_eval(args: Mapping[str, Any]) -> Any:
        if "slot_id" in args:
            check_fields(args, "slot_id expression")
            sid = args["slot_id"]
            with engine.cdp_scope(owner):
                if not isinstance(sid, str) or not engine.cdp_slot(sid):
                    raise ValueError("Unknown managed slot")
                receipt = engine.execute(ActionIntent(
                    f"mcp-cdp-{uuid.uuid4().hex[:8]}", "cdp", "evaluate_js", sid,
                    {"expression": str(args["expression"])}))
                return receipt.output if receipt.ok else {"ok":False, "error":receipt.error, "details":receipt.output}
        if managed:
            check_fields(args, "ws_url expression")
        ws_url = str(args["ws_url"])
        receipt = engine.execute(ActionIntent(
            intent_id=f"mcp-cdp-{uuid.uuid4().hex[:8]}", domain="cdp", operation="evaluate_js",
            target=ws_url, params={"ws_url": ws_url, "expression": str(args["expression"])},
        ))
        return (receipt.output if receipt.ok else
                {"ok": False, "error": receipt.error, "receipt": receipt.to_dict()})

    def _skills(_args: Mapping[str, Any]) -> Any:
        return {"skills": [s.to_dict() for s in engine.compiler.list_skills()]}

    def _pulse(_args: Mapping[str, Any]) -> Any:
        return {
            "banner": engine.render_pulse_banner(),
            "status": engine.status(),
        }

    def _trainer_scan(args: Mapping[str, Any]) -> Any:
        max_files = int(args.get("max_files", 150))
        table = engine.scan_trainer_table(str(args["repo"]), max_files=max_files)
        return table.to_dict()

    def _trainer_dig(args: Mapping[str, Any]) -> Any:
        top_k = int(args.get("top_k", 5))
        goal = str(args["goal"])
        slices = engine.dig_deeper(str(args["repo"]), goal, top_k=top_k)
        return {
            "goal": goal,
            "slices": [asdict(s) for s in slices],
        }

    def _state_inspect(args: Mapping[str, Any]) -> Any:
        params: dict[str, Any] = {"path": str(args.get("path", "."))}
        if args.get("endpoint"):
            params["endpoint"] = str(args["endpoint"])
        if args.get("auth_token"):
            params["auth_token"] = str(args["auth_token"])
        intent = ActionIntent(
            intent_id=f"mcp-insp-{uuid.uuid4().hex[:8]}",
            domain="reality",
            operation="state_inspect",
            target=str(args["target"]),
            params=params,
        )
        return _dispatch(intent)

    def _state_mutate(args: Mapping[str, Any]) -> Any:
        action = str(args["action"]).strip().lower()
        if action not in ("mutate", "undo", "redo", "commit"):
            raise ValueError(
                f"Unsupported action {action!r}; expected one of 'mutate', 'undo', 'redo', 'commit'"
            )
        operation = f"state_{action}"
        params: dict[str, Any] = {}
        if args.get("endpoint"):
            params["endpoint"] = str(args["endpoint"])
        if args.get("auth_token"):
            params["auth_token"] = str(args["auth_token"])
        if args.get("expected_rev") is not None:
            if type(args["expected_rev"]) is not int:
                raise TypeError("expected_rev must be an integer")
            params["expected_rev"] = args["expected_rev"]
        if action == "mutate":
            if "path" in args and args["path"] is not None:
                params["path"] = str(args["path"])
            if "value" in args:
                params["value"] = args["value"]
            if "command" in args and args["command"] is not None:
                params["command"] = str(args["command"])
            if "args" in args and args["args"] is not None:
                params["args"] = dict(args["args"])
            if "dry_run" in args:
                params["dry_run"] = bool(args["dry_run"])
            if "effect" in args and args["effect"] is not None:
                params["effect"] = str(args["effect"])
        intent = ActionIntent(
            intent_id=f"mcp-state-{uuid.uuid4().hex[:8]}",
            domain="reality",
            operation=operation,
            target=str(args["target"]),
            params=params,
        )
        return engine.execute(intent).to_dict()

    def _anchor_register(args: Mapping[str, Any]) -> Any:
        anchor_id = str(args["anchor_id"])
        threshold = float(args.get("threshold", 0.88))
        raw_offset = args.get("offset")
        if raw_offset is not None:
            offset = (int(raw_offset[0]), int(raw_offset[1]))
        else:
            offset = (int(args.get("offset_x", 0)), int(args.get("offset_y", 0)))
        raw_roi = args.get("roi_hint")
        roi_hint = (
            (int(raw_roi[0]), int(raw_roi[1]), int(raw_roi[2]), int(raw_roi[3]))
            if raw_roi is not None
            else None
        )
        if args.get("png_base64"):
            png_bytes = base64.b64decode(str(args["png_base64"]))
            spec = engine.anchor_catalog.register_bytes(
                anchor_id,
                png_bytes,
                threshold=threshold,
                offset=offset,
                roi_hint=roi_hint,
            )
        elif args.get("png_path"):
            spec = engine.anchor_catalog.register_file(
                anchor_id,
                str(args["png_path"]),
                threshold=threshold,
                offset=offset,
                roi_hint=roi_hint,
            )
        else:
            raise ValueError("Either 'png_path' or 'png_base64' must be provided")
        return {
            "anchor_id": spec.anchor_id,
            "width": spec.width,
            "height": spec.height,
            "threshold": spec.threshold,
            "offset": list(spec.offset),
            "roi_hint": list(spec.roi_hint) if spec.roi_hint is not None else None,
            "byte_length": len(spec.png_bytes),
        }

    def _anchor_locate(args: Mapping[str, Any]) -> Any:
        hwnd = int(args["hwnd"])
        anchor_id = str(args["anchor_id"])
        raw_roi = args.get("roi")
        roi = (
            (int(raw_roi[0]), int(raw_roi[1]), int(raw_roi[2]), int(raw_roi[3]))
            if raw_roi is not None
            else None
        )
        return engine.locate_anchor(hwnd, anchor_id, roi=roi)

    def _visual_act(args: Mapping[str, Any]) -> Any:
        ignore_human_yield = args.get("ignore_human_yield", False)
        if type(ignore_human_yield) is not bool:
            raise ValueError("ignore_human_yield must be a boolean")
        mode = str(args.get("mode", "once")).strip().lower()
        if mode == "once":
            hwnd = int(args["hwnd"])
            params: dict[str, Any] = {
                "hwnd": hwnd,
                "require_anchors": list(args.get("require_anchors") or ()),
                "forbid_anchors": list(args.get("forbid_anchors") or ()),
                "target_anchor": args.get("target_anchor"),
                "button": str(args.get("button", "left")),
                "double": bool(args.get("double", False)),
                "hotkey": str(args.get("hotkey", "")),
                "type_text": str(args.get("type_text", "")),
                "max_drift_px": int(args.get("max_drift_px", 12)),
                "wait_timeout_sec": float(args.get("wait_timeout_sec", 0.0)),
                "poll_interval_sec": float(args.get("poll_interval_sec", 0.1)),
                "ignore_human_yield": ignore_human_yield,
            }
            if "require_foreground" in args:
                params["require_foreground"] = bool(args["require_foreground"])
            if "min_idle_sec" in args:
                params["min_idle_sec"] = float(args["min_idle_sec"])
            if "scales" in args and args["scales"] is not None:
                params["scales"] = [float(s) for s in args["scales"]]
            intent = ActionIntent(
                intent_id=f"mcp-vis-{uuid.uuid4().hex[:8]}",
                domain="desktop",
                operation="visual_rule",
                target=str(hwnd),
                params=params,
            )
            return _dispatch(intent)

        if desktop_only:
            raise ValueError("Desktop MCP only supports one-shot visual actions")
        if mode in ("watch_start", "watch_cancel", "watch_list"):
            watch_action = mode.removeprefix("watch_")
            w_params: dict[str, Any] = {"watch_action": watch_action}
            target = ""
            if watch_action == "start":
                hwnd = int(args["hwnd"])
                job_id = str(args.get("job_id") or f"watch-{uuid.uuid4().hex[:8]}")
                target = job_id
                w_params.update(
                    {
                        "hwnd": hwnd,
                        "job_id": job_id,
                        "interval_sec": float(args.get("interval_sec", 1.0)),
                        "ignore_human_yield": ignore_human_yield,
                        "require_anchors": list(args.get("require_anchors") or ()),
                        "forbid_anchors": list(args.get("forbid_anchors") or ()),
                        "target_anchor": args.get("target_anchor"),
                        "button": str(args.get("button", "left")),
                        "double": bool(args.get("double", False)),
                        "hotkey": str(args.get("hotkey", "")),
                        "type_text": str(args.get("type_text", "")),
                        "max_drift_px": int(args.get("max_drift_px", 12)),
                    }
                )
                if "max_runs" in args and args["max_runs"] is not None:
                    w_params["max_runs"] = int(args["max_runs"])
                if "require_foreground" in args:
                    w_params["require_foreground"] = bool(args["require_foreground"])
                if "min_idle_sec" in args:
                    w_params["min_idle_sec"] = float(args["min_idle_sec"])
                if "scales" in args and args["scales"] is not None:
                    w_params["scales"] = [float(s) for s in args["scales"]]
            elif watch_action == "cancel":
                job_id = str(args["job_id"])
                target = job_id
                w_params["job_id"] = job_id
            intent = ActionIntent(
                intent_id=f"mcp-watch-{uuid.uuid4().hex[:8]}",
                domain="desktop",
                operation="anchor_watch",
                target=target,
                params=w_params,
            )
            return engine.execute(intent).to_dict()

        raise ValueError(
            f"Unsupported mode {mode!r}; expected one of 'once', 'watch_start', 'watch_cancel', 'watch_list'"
        )

    def _trainer_slots(args: Mapping[str, Any]) -> Any:
        action = args.get("action", "list")
        if action == "wal_list":
            return {"records": engine.list_native_wal(slot_id=args.get("slot_id"),
                                                      status=args.get("status"), limit=args.get("limit", 50))}
        if action != "list":
            raise ValueError("Unsupported slots action")
        app_name = str(args["app_name"]) if args.get("app_name") else None
        probe = bool(args.get("probe_handshake", False))
        slots = engine.list_live_slots(app_name=app_name, probe_handshake=probe)
        known = {item["slot_id"] for item in slots}
        with engine._provider_lock:
            for sid, slot in engine.state_slots.items():
                if sid not in known and (app_name is None or slot.app_name == app_name):
                    slots.append(dict(slot_id=sid, app_name=slot.app_name, rev=slot.rev,
                                      slot_type=getattr(slot, "slot_type", "python"),
                                      inspect_only=getattr(slot, "inspect_only", False), mounted=True))
        return {"slots": slots}

    def _trainer_ct(args: Mapping[str, Any]) -> Any:
        action = str(args["action"]).strip().lower()
        if action == "wal_recover":
            return engine.recover_native_wal(slot_id=args.get("slot_id"), wal_id=args.get("wal_id"),
                                              dry_run=args.get("dry_run", False))
        if action == "list":
            return {"tables": engine.kernel.storage.list_trainer_tables()}
        if action == "show":
            app_name = str(args["app_name"])
            return {"record": engine.kernel.storage.get_trainer_table(app_name)}
        if action == "scan_save":
            repo = str(args["repo"])
            app_name = str(args["app_name"]) if args.get("app_name") else None
            max_files = int(args.get("max_files", 150))
            force_rescan = bool(args.get("force_rescan", False))
            table, cached = engine.build_or_load_ct_table(
                repo,
                app_name=app_name,
                max_files=max_files,
                force_rescan=force_rescan,
            )
            return {"cached": cached, "table": table.to_dict()}
        if action == "delete":
            app_name = str(args["app_name"])
            deleted = engine.kernel.storage.delete_trainer_table(app_name)
            return {"app_name": app_name, "deleted": deleted}
        if action == "export_jct":
            app_name = str(args["app_name"])
            output_path = str(args["output_path"])
            return engine.export_jct_file(
                app_name,
                output_path,
                author=str(args.get("author") or ""),
                notes=str(args.get("notes") or ""),
            )
        if action == "import_jct":
            jct_path = str(args["jct_path"])
            return engine.import_jct_file(
                jct_path,
                app_name=str(args["app_name"]) if args.get("app_name") else None,
                rebind_repo=str(args["rebind_repo"]) if args.get("rebind_repo") else None,
                min_confidence=float(args.get("min_confidence", 0.65)),
                save=bool(args.get("save", True)),
            )
        raise ValueError(
            f"Unsupported action {action!r}; expected one of 'list', 'show', 'scan_save', 'delete', 'export_jct', 'import_jct'"
        )

    def _trainer_launch(args: Mapping[str, Any]) -> Any:
        proc = engine.launch_python_target(
            script=str(args["script"]) if args.get("script") else None,
            module=str(args["module"]) if args.get("module") else None,
            args=tuple(str(a) for a in (args.get("args") or ())),
            app_name=str(args["app_name"]) if args.get("app_name") else None,
            cwd=str(args["cwd"]) if args.get("cwd") else None,
            root_expr=str(args.get("root_expr") or ""),
            auth_token=str(args["auth_token"]) if args.get("auth_token") else None,
            wait_timeout=float(args.get("wait_timeout", 5.0)),
            access_mode=str(args.get("access_mode") or "mutable"),
        )
        return {
            "pid": proc.pid,
            "slot_id": proc.slot_id,
            "app_name": proc.app_name,
            "endpoint": proc.endpoint,
            "access_mode": str(args.get("access_mode") or "mutable"),
        }

    def _trainer_adapter(args: Mapping[str, Any]) -> Any:
        kind = str(args["kind"])
        output_dir = str(args["output_dir"])
        app_name = str(args.get("app_name") or "app")
        port = int(args.get("port", 0))
        out_path = engine.emit_jrp_adapter(kind, output_dir, app_name=app_name, port=port)
        return {
            "kind": kind,
            "path": str(out_path),
            "app_name": app_name,
            "port": port,
        }

    def _cdp_targets(args: Mapping[str, Any]) -> Any:
        if "status_only" in args:
            check_fields(args, "status_only include_skill" if "include_skill" in args else "status_only")
            include_skill = args.get("include_skill", False)
            if args["status_only"] is not True or type(include_skill) is not bool:
                raise ValueError("Expected status_only=true and optional boolean include_skill")
            status = manager.status(owner)
            status["keepalive_active"] = (status["state"] == "connected" and status["keepalive_available"]
                                          and (status["remaining_s"] or 0) > 0)
            if include_skill:
                skill = engine.kernel.commands.get("connection.keepalive.browser_skill")
                status["browser_skill"] = skill.handler() if skill else None
            return status
        if "connection_id" in args:
            check_fields(args, "connection_id")
            return {"targets": manager.pages(owner, args["connection_id"])}
        if args.keys() - {"ports", "timeout"}:
            raise ValueError("Invalid discovery arguments")
        raw_ports = args.get("ports")
        ports = [int(p) for p in raw_ports] if raw_ports else None
        timeout = float(args.get("timeout", 0.5))
        return {"targets": engine.discover_cdp_targets(ports=ports, timeout=timeout)}

    def _trainer_attach(args: Mapping[str, Any]) -> Any:
        action = str(args["action"]).strip().lower()
        if action == "cdp_connect":
            check_fields(args, "action port")
            return manager.connect(owner, args["port"])
        if action in ("cdp_open", "cdp_activate", "cdp_close"):
            if not managed or "connection_id" not in args:
                raise ValueError("Expected a managed browser connection")
            with engine.cdp_scope(owner):
                return engine.manage_cdp_page(**dict(args, action=action))
        if action == "cdp_keepalive":
            check_fields(args, "action connection_id hold_s")
            return manager.set_hold(owner, args["connection_id"], args["hold_s"])
        if action == "cdp_disconnect":
            check_fields(args, "action connection_id")
            return manager.disconnect(owner, args["connection_id"])
        if action == "mount_cdp" and ("connection_id" in args or "target_ref" in args):
            check_fields(args, "action connection_id target_ref slot_id")
            with engine.cdp_scope(owner):
                slot = engine.mount_cdp_page(args["connection_id"], args["target_ref"], args["slot_id"])
                return {"slot_id": slot.slot_id, "connection_id": args["connection_id"]}
        is_native = bool(args.get("native", False))
        if action == "attach_pid":
            if is_native:
                access_mode = str(args.get("access_mode") or "inspect_only")
                slot = engine.attach_native_pid(
                    int(args["pid"]),
                    slot_id=str(args["slot_id"]) if args.get("slot_id") else None,
                    app_name=str(args["app_name"]) if args.get("app_name") else "",
                    inspect_only=(access_mode != "mutable"),
                )
                return {
                    "slot_id": slot.slot_id,
                    "pid": slot.pid,
                    "app_name": slot.app_name,
                    "slot_type": "native",
                    "inspect_only": slot.inspect_only,
                }
            handle = engine.attach_python_pid(
                int(args["pid"]),
                app_name=str(args["app_name"]) if args.get("app_name") else None,
                root_expr=str(args.get("root_expr") or ""),
                auth_token=str(args["auth_token"]) if args.get("auth_token") else None,
                wait_timeout=float(args.get("wait_timeout", 5.0)),
                access_mode=str(args.get("access_mode") or "mutable"),
            )
            return handle.to_dict()
        if action == "detach_pid":
            if is_native:
                target_key: int | str = (
                    str(args["slot_id"]) if args.get("slot_id") else int(args["pid"])
                )
                return engine.detach_native_pid(target_key)
            return engine.detach_python_pid(
                int(args["pid"]),
                wait_timeout=float(args.get("wait_timeout", 3.0)),
            )
        if action == "mount_cdp":
            if managed and args.keys() - {"action", "slot_id", "ws_url", "app_name", "root_expr"}:
                raise ValueError("Invalid page binding arguments")
            slot_id = str(args["slot_id"])
            ws_url = str(args["ws_url"])
            app_name = str(args.get("app_name") or "cdp_app")
            root_expr = str(args.get("root_expr") or "globalThis")
            slot = engine.mount_cdp_slot(
                slot_id,
                ws_url,
                app_name=app_name,
                root_expr=root_expr,
            )
            return {
                "slot_id": slot_id,
                "app_name": slot.app_name,
                "ws_url": ws_url,
                "root_expr": root_expr,
            }
        raise ValueError(
            f"Unsupported action {action!r}; expected one of 'attach_pid', 'detach_pid', 'mount_cdp'"
        )

    def _state_freeze(args: Mapping[str, Any]) -> Any:
        action = str(args["action"]).strip().lower()
        op_map = {
            "freeze": "state_freeze",
            "unfreeze": "state_unfreeze",
            "watch": "state_watch",
            "unwatch": "state_unwatch",
            "list": "state_rules",
        }
        if action not in op_map:
            raise ValueError(
                f"Unsupported action {action!r}; expected one of 'freeze', 'unfreeze', 'watch', 'unwatch', 'list'"
            )
        target = str(args.get("target") or args.get("endpoint") or "")
        params: dict[str, Any] = {}
        for key in (
            "endpoint",
            "auth_token",
            "path",
            "value",
            "interval",
            "rule_id",
            "condition",
            "threshold",
            "action_kind",
            "action_path",
            "action_value",
        ):
            if key in args and args[key] is not None:
                if key == "action_kind":
                    params["action"] = args[key]
                else:
                    params[key] = args[key]
        intent = ActionIntent(
            intent_id=f"mcp-frz-{uuid.uuid4().hex[:8]}",
            domain="reality",
            operation=op_map[action],
            target=target,
            params=params,
        )
        return engine.execute(intent).to_dict()

    def _trainer_radar(args: Mapping[str, Any]) -> Any:
        action = str(args["action"]).strip().lower()
        target = str(args.get("target") or args.get("endpoint") or "")
        struct_only_keys = ("anchor", "from_candidates", "base_offset", "fields", "extract", "max_anchor_hits")
        has_range_bound = ("start_address" in args) or ("end_address" in args)
        has_preview_limit = "preview_limit" in args
        has_struct_arg = any(k in args for k in struct_only_keys)
        slot = engine.state_slots.get(target)
        is_native_slot = getattr(slot, "slot_type", "") == "native"
        if has_struct_arg and not is_native_slot:
            raise ValueError("Advanced memory scans require a mounted native slot")
        if has_struct_arg and action != "struct_scan":
            raise ValueError(
                "anchor, from_candidates, base_offset, fields, extract, and max_anchor_hits "
                "are only supported for native struct_scan"
            )
        if has_range_bound and action not in ("scan_first", "struct_scan"):
            raise ValueError("start_address and end_address are only supported for native scan_first and struct_scan")
        if has_preview_limit and action not in ("scan_first", "scan_next", "struct_scan"):
            raise ValueError("preview_limit is only supported for native scan_first, scan_next, and struct_scan")
        if "start_address" in args and (type(args["start_address"]) is not int):
            raise ValueError("start_address must be an integer")
        if "end_address" in args and (type(args["end_address"]) is not int):
            raise ValueError("end_address must be an integer")
        if has_preview_limit and (type(args["preview_limit"]) is not int or not 0 <= args["preview_limit"] <= 1000):
            raise ValueError("preview_limit must be an integer between 0 and 1000")
        if action == "promote":
            return engine.promote_scanned_address(
                target,
                str(args["path"]),
                name=str(args["name"]),
                app_name=str(args["app_name"]) if args.get("app_name") else None,
                writable=bool(args.get("writable", True)),
                on_mutated=str(args.get("on_mutated") or ""),
                summary=str(args.get("summary") or ""),
                endpoint=str(args["endpoint"]) if args.get("endpoint") else None,
                auth_token=str(args["auth_token"]) if args.get("auth_token") else None,
            )
        op_map = {
            "heap_find": "state_heap_find",
            "scan_first": "state_scan_first",
            "scan_next": "state_scan_next",
            "scan_reset": "state_scan_reset",
            "pointer_scan": "state_scan_first",
            "struct_scan": "state_scan_first",
        }
        if action not in op_map:
            raise ValueError(
                f"Unsupported radar action {action!r}"
            )
        params: dict[str, Any] = {}
        for key in (
            "endpoint",
            "auth_token",
            "class_name",
            "module_prefix",
            "attr_names",
            "constructor_expr",
            "mount_prefix",
            "max_results",
            "root_path",
            "value",
            "mode",
            "min_value",
            "max_value",
            "range",
            "value_type",
            "native",
            "pattern",
            "alignment",
            "writable_only",
            "ignore_case",
            "max_scan_bytes",
            "start_address",
            "end_address",
            "preview_limit",
            "target_address",
            "max_offset",
            "max_chains",
            "pointer_size",
            "max_region_bytes",
            "max_iterations",
            "tolerance",
            "max_depth",
            "max_candidates",
            "anchor",
            "from_candidates",
            "base_offset",
            "fields",
            "extract",
            "max_anchor_hits",
        ):
            if key in args and args[key] is not None:
                params[key] = args[key]
        native_scan = is_native_slot and action in (
            "scan_first", "scan_next", "scan_reset", "pointer_scan", "struct_scan")
        if native_scan:
            params.update(native=True, action=action)
        elif (action in ("pointer_scan", "struct_scan") or has_struct_arg
              or "ignore_case" in params or "max_scan_bytes" in params
              or has_range_bound or has_preview_limit
              or params.get("mode") in ("unknown", "text") or params.get("value_type") in ("utf8", "utf16le")):
            raise ValueError("Advanced memory scans require a mounted native slot")
        intent = ActionIntent(
            intent_id=f"mcp-rad-{uuid.uuid4().hex[:8]}",
            domain="reality",
            operation=op_map[action],
            target=target,
            params=params,
        )
        if native_scan:
            from jizaihou.core.contracts import ActionReceipt, ChannelTier

            verdict = engine.policy_gate.evaluate(intent)
            if not verdict.allowed:
                raise PermissionError(verdict.reason)
            engine.kernel.hooks.emit("before_act", {"intent": intent.to_dict()})
            if action == "pointer_scan":
                keys = ("target_address", "max_depth", "max_offset", "max_chains", "pointer_size",
                        "max_region_bytes", "max_scan_bytes", "max_iterations")
                result = slot.scan_pointer_chains(**{k: params[k] for k in keys if k in params})
            elif action == "struct_scan":
                keys = (
                    "anchor", "from_candidates", "base_offset", "fields", "extract",
                    "pointer_size", "alignment", "writable_only", "max_results",
                    "max_scan_bytes", "max_anchor_hits", "start_address", "end_address",
                )
                scan_args = {k: args[k] for k in keys if k in args}
                if "max_results" not in scan_args and "max_candidates" in params:
                    scan_args["max_results"] = params["max_candidates"]
                result = slot.scan_struct(**scan_args)
            else:
                keys = (("value", "value_type", "mode", "min_value", "max_value", "pattern", "alignment",
                         "max_results", "writable_only", "ignore_case", "max_scan_bytes",
                         "start_address", "end_address") if action == "scan_first"
                        else ("mode", "value", "min_value", "max_value", "tolerance") if action == "scan_next" else ())
                scan_args = {k: params[k] for k in keys if k in params}
                if action != "scan_reset":
                    if isinstance(params.get("range"), (list, tuple)) and len(params["range"]) == 2:
                        for key, bound in zip(("min_value", "max_value"), params["range"]):
                            scan_args.setdefault(key, bound)
                    if "mode" not in scan_args and any(k in scan_args for k in ("min_value", "max_value")):
                        scan_args["mode"] = "range"
                    if action == "scan_first" and "max_results" not in scan_args and "max_candidates" in params:
                        scan_args["max_results"] = params["max_candidates"]
                result = getattr(slot, action)(**scan_args)
            if action in ("scan_first", "scan_next", "struct_scan") and isinstance(result, dict) and isinstance(result.get("candidates"), list):
                preview_limit = params.get("preview_limit", 50)
                full_candidates = result["candidates"]
                stored = len(full_candidates)
                max_preview_bytes = 2 * 1024 * 1024
                preview_items: list[Any] = []
                preview_bytes = 2  # "[]"
                for item in full_candidates[:preview_limit]:
                    sep_bytes = 2 if preview_items else 0  # ", "
                    # Match handle_request (ensure_ascii=False, default separators) -> serve_stdio (ensure_ascii=True).
                    item_inner = json.dumps(item, ensure_ascii=False)
                    item_bytes = len(json.dumps(item_inner, ensure_ascii=True).encode("utf-8")) - 2
                    if preview_bytes + sep_bytes + item_bytes > max_preview_bytes:
                        break
                    preview_items.append(item)
                    preview_bytes += sep_bytes + item_bytes
                result["candidates"] = preview_items
                result["stored_candidates"] = stored
                result["returned_candidates"] = len(preview_items)
                result["candidates_truncated_in_response"] = len(preview_items) < stored
            receipt = ActionReceipt(intent_id=intent.intent_id, ok=True, output=result,
                                    channel_used=ChannelTier.TIER_0_PROGRAMMATIC)
            engine.audit_ledger.append("action_executed", {"intent_id": intent.intent_id, "operation": intent.operation,
                                                         "target": target, "action": action, "ok": True})
            engine.kernel.storage.record_receipt(intent, receipt)
            engine.kernel.hooks.emit("after_act", {"receipt": receipt.to_dict()})
            return receipt.to_dict()
        return engine.execute(intent).to_dict()

    def _state_watch_diff(args: Mapping[str, Any]) -> Any:
        target = str(args.get("target") or args.get("endpoint") or "")
        paths = [str(p) for p in (args.get("paths") or ())]
        baseline = args.get("baseline")
        return engine.watch_diff(
            target,
            paths,
            baseline=baseline if isinstance(baseline, Mapping) else None,
            sample_delay_sec=float(args.get("sample_delay_sec", 0.0)),
            endpoint=str(args["endpoint"]) if args.get("endpoint") else None,
            auth_token=str(args["auth_token"]) if args.get("auth_token") else None,
        )

    def _trainer_trace(args: Mapping[str, Any]) -> Any:
        action = str(args["action"]).strip().lower()
        target = str(args.get("target") or args.get("endpoint") or "app")
        if action == "distill":
            params_schema = args.get("params_schema")
            return engine.distill_traced_command(
                target,
                str(args["call_path"]),
                name=str(args.get("name") or ""),
                app_name=str(args["app_name"]) if args.get("app_name") else None,
                category=str(args.get("category") or "mutate"),
                effect=str(args.get("effect") or "external_io"),
                params_schema=params_schema if isinstance(params_schema, Mapping) else None,
                summary=str(args.get("summary") or ""),
            )
        if action == "start":
            params: dict[str, Any] = {
                "watch_paths": [str(p) for p in (args.get("watch_paths") or ())],
                "module_filter": str(args.get("module_filter") or ""),
                "max_events": int(args.get("max_events", 200)),
                "duration_sec": float(args.get("duration_sec", 5.0)),
            }
            if args.get("endpoint"):
                params["endpoint"] = str(args["endpoint"])
            if args.get("auth_token"):
                params["auth_token"] = str(args["auth_token"])
            intent = ActionIntent(
                intent_id=f"mcp-trace-start-{uuid.uuid4().hex[:10]}",
                domain="reality",
                operation="state_trace_start",
                target=target,
                params=params,
            )
            return engine.execute(intent).to_dict()
        if action == "stop":
            params = {}
            if args.get("endpoint"):
                params["endpoint"] = str(args["endpoint"])
            if args.get("auth_token"):
                params["auth_token"] = str(args["auth_token"])
            intent = ActionIntent(
                intent_id=f"mcp-trace-stop-{uuid.uuid4().hex[:10]}",
                domain="reality",
                operation="state_trace_stop",
                target=target,
                params=params,
            )
            return engine.execute(intent).to_dict()
        raise ValueError(
            f"Unsupported action {action!r}; expected one of 'start', 'stop', 'distill'"
        )

    def _roi_read(args: Mapping[str, Any]) -> Any:
        hwnd = int(args["hwnd"])
        roi_raw = args.get("roi")
        roi_tuple: tuple[int, int, int, int] | None = None
        if isinstance(roi_raw, (list, tuple)) and len(roi_raw) == 4:
            roi_tuple = (int(roi_raw[0]), int(roi_raw[1]), int(roi_raw[2]), int(roi_raw[3]))
        lang = str(args.get("lang") or "")
        return engine.read_window_roi(hwnd, roi=roi_tuple, lang=lang)

    def _demo_compile(args: Mapping[str, Any]) -> Any:
        if desktop_only and args.get("domain", "desktop") != "desktop":
            raise ValueError("Desktop MCP only supports desktop demonstrations")
        action = str(args.get("action") or "compile").strip().lower()
        session_id = str(args["session_id"])
        if action == "record_click":
            return engine.record_demo_click(
                session_id,
                hwnd=int(args["hwnd"]),
                x=int(args["x"]),
                y=int(args["y"]),
                button=str(args.get("button") or "left"),
                label=str(args.get("label") or ""),
            )
        if action == "compile":
            skill = engine.compile_demo_session(
                session_id,
                name=str(args["name"]),
                domain=str(args.get("domain") or "desktop"),
                trigger_pattern=str(args.get("trigger_pattern") or ""),
            )
            return skill.to_dict()
        raise ValueError(f"Unsupported action {action!r}; expected 'record_click' or 'compile'")

    all_specs = [
        JizaiToolSpec(
            name="jizai_signal_snapshot",
            description="只读采集本机 PID、明文日志与窗口 ROI OCR 第三轨，返回脱敏信号事实包。",
            input_schema={
                "type": "object",
                "properties": {
                    "pid": {"type": "integer", "minimum": 1},
                    "log_paths": {"type": "array", "items": {"type": "string"}},
                    "roi_hwnd": {"type": "integer", "minimum": 1},
                    "roi": {"type": "array", "items": {"type": "integer"}, "minItems": 4, "maxItems": 4},
                    "roi_lang": {"type": "string"},
                    "duration_sec": {"type": "number", "minimum": 0, "maximum": 10.0},
                    "interval_ms": {"type": "integer", "minimum": 50},
                    "from_end": {"type": "boolean"},
                    "enable_recommended": {"type": "boolean", "default": True},
                    "top_k": {"type": "integer", "minimum": 0, "default": 5},
                },
            },
            read_only=True,
            handler=_signal_snapshot,
        ),
        JizaiToolSpec(
            name="jizai_windows",
            description="List visible native windows with geometry and DPI metadata.",
            input_schema={"type": "object", "properties": {}},
            read_only=True,
            handler=_windows,
        ),
        JizaiToolSpec(
            name="jizai_observe",
            description=("Capture a compact pruned UIA semantic snapshot for a target HWND. "
                         "Query ranks nodes. Check output.matched_count and truncation_reason even on success. "
                         "Tab items with SelectionItem report is_selected. Use invoke on their node_id to select. "
                         "Toggle controls report toggle_state (on, off, indeterminate). "
                         "Use set_value with a boolean to request a specific state."),
            input_schema={
                "type": "object",
                "properties": {
                    "hwnd": {"type": "integer", "minimum": 1},
                    "query": {"type": "string", "description": "Rank by name, role, value or node ID."},
                    "max_nodes": {"type": "integer", "minimum": 1, "default": 40,
                                  "description": "Limit returned nodes. Collection depth and time limits still apply."},
                },
                "required": ["hwnd"],
            },
            read_only=True,
            handler=_observe,
        ),
        JizaiToolSpec(
            name="jizai_act",
            description=(("Execute a single desktop action on params.hwnd." if desktop_only else
                         "Route and execute a structured ActionIntent through the four-tier waterfall. "
                         "On CDP pages use domain=cdp, target=slot_id. Prefer dispatch_click with params.selector "
                         "(unique CSS) or insert_text with selector and text to replace a field, including in "
                         "background tabs. Inspect again before retrying an uncertain outcome.") +
                         " For desktop Toggle controls use set_value with params.hwnd, node_id and boolean value. "
                         "Matching states are skipped. Check post_diff for the observed result."),
            input_schema={
                "type": "object",
                "properties": {
                    "domain": {"type": "string"},
                    "operation": {"type": "string", "description": "Desktop operations include " + ", ".join(_DESKTOP_OPERATIONS) + "."},
                    "target": {"type": "string", "description": "For UIA omit target. Use params.hwnd and specify node_id or a unique query for invoke and set_value."},
                    "params": {"type": "object", "properties": {
                        "hwnd": {"type": "integer", "minimum": 1, "description": "Desktop window from jizai_windows."},
                        "node_id": {"type": "string", "description": "Current jizai_observe ID for invoke or set_value."},
                        "query": {"type": "string", "description": "Rank a snapshot or identify a unique UIA target."},
                        "value": {"description": "UIA set_value accepts a string for text or a boolean for Toggle."},
                        "max_nodes": {"type": "integer", "description": "Snapshot output limit, default 40 for UIA."},
                        "min_area": {"type": "integer", "description": "Minimum UIA node area in square pixels."},
                        "text": {"type": "string", "description": "Text to type with type_text or insert with insert_text."},
                        "key": {"type": "string", "description": "Single key for key_press, e.g. enter."},
                        "hotkey": {"oneOf": [{"type": "string"}, {"type": "array", "items": {"type": "string"}}],
                                   "description": "Key chord for hotkey, e.g. ctrl+shift+p."},
                        "x": {"type": "integer" if desktop_only else "number",
                              "description": "Desktop click offset in physical pixels from the window's left edge."},
                        "y": {"type": "integer" if desktop_only else "number",
                              "description": "Desktop click offset in physical pixels from the window's top edge."},
                        "button": {"type": "string", "description": "Desktop click button (left, middle or right)."},
                        "roi": {"type": "array", "items": {"type": "integer"}, "minItems": 4, "maxItems": 4,
                                "description": "Capture or locate within [x, y, width, height] relative to the window."},
                        "background_message": {"type": "boolean", "description": "Use Win32 window messages on supported controls."},
                        "ignore_human_yield": {"type": "boolean", "default": False,
                            "description": "Only for approved uninterrupted input. Skip idle checks, possibly taking over the mouse. Focus checks and screen-corner stop remain active."},
                        "await_user_focus_ms": {"type": "integer", "minimum": 0, "maximum": 30000, "default": 0,
                            "description": "Desktop input waits passively for foreground and 800 ms idle within this budget. Zero checks 350 ms idle immediately. Only window_focus requests focus. Inspect post_diff.waited_ms and phase."}}},
                },
                "required": ["domain", "operation"],
            },
            read_only=False,
            handler=_act,
        ),
        JizaiToolSpec(
            name="jizai_cdp_eval",
            description="Evaluate a JavaScript expression on a loopback Chrome DevTools target.",
            input_schema={
                "type": "object",
                "properties": {
                    "ws_url": {"type": "string"},
                    "expression": {"type": "string"},
                },
                "required": ["ws_url", "expression"],
            },
            read_only=False,
            handler=_cdp_eval,
        ),
        JizaiToolSpec(
            name="jizai_skills",
            description="List compiled Jizaishiki skills and their status.",
            input_schema={"type": "object", "properties": {}},
            read_only=True,
            handler=_skills,
        ),
        JizaiToolSpec(
            name="jizai_pulse",
            description="Inspect Jizaihou microkernel status, drivers, and SHA-256 audit health.",
            input_schema={"type": "object", "properties": {}},
            read_only=True,
            handler=_pulse,
        ),
        JizaiToolSpec(
            name="jizai_trainer_scan",
            description="Quick-scan a polyglot repository (Python/JS/TS/Rust/Go/C#/GDScript/C++) to build a base JizaiTrainerTable of state addresses and commands.",
            input_schema={
                "type": "object",
                "properties": {
                    "repo": {"type": "string"},
                    "max_files": {"type": "integer"},
                },
                "required": ["repo"],
            },
            read_only=True,
            handler=_trainer_scan,
        ),
        JizaiToolSpec(
            name="jizai_trainer_dig",
            description="Plan high-relevance source code slices in a repository for a natural-language goal.",
            input_schema={
                "type": "object",
                "properties": {
                    "repo": {"type": "string"},
                    "goal": {"type": "string"},
                    "top_k": {"type": "integer"},
                },
                "required": ["repo", "goal"],
            },
            read_only=True,
            handler=_trainer_dig,
        ),
        JizaiToolSpec(
            name="jizai_state_inspect",
            description=(
                "Inspect a live state slot, JRP/1.1 loopback endpoint (object path), or NativeProcessSlot "
                "(hex address / pointer chain path, e.g. '0x1000:u32' or '[mod.exe+0x10]@4+0x8:ruby_fixnum')."
            ),
            input_schema={
                "type": "object",
                "properties": {
                    "target": {"type": "string"},
                    "path": {"type": "string"},
                    "endpoint": {"type": "string"},
                    "auth_token": {"type": "string"},
                },
                "required": ["target"],
            },
            read_only=True,
            handler=_state_inspect,
        ),
        JizaiToolSpec(
            name="jizai_state_mutate",
            description=(
                "Mutate, undo, redo, or commit a live state slot, JRP/1.1 endpoint (object path), or "
                "mutable NativeProcessSlot (hex address / pointer chain path) through the taint gate, WAL, and audit ledger."
            ),
            input_schema={
                "type": "object",
                "properties": {
                    "target": {"type": "string"},
                    "action": {
                        "type": "string",
                        "enum": ["mutate", "undo", "redo", "commit"],
                    },
                    "endpoint": {"type": "string"},
                    "path": {"type": "string"},
                    "value": {},
                    "command": {"type": "string"},
                    "args": {"type": "object"},
                    "expected_rev": {"type": "integer"},
                    "dry_run": {"type": "boolean"},
                    "effect": {"type": "string", "enum": ["pure", "memory_only", "external_io"]},
                    "auth_token": {"type": "string"},
                },
                "required": ["target", "action"],
            },
            read_only=False,
            handler=_state_mutate,
        ),
        JizaiToolSpec(
            name="jizai_anchor_register",
            description="Register a local PNG patch (via png_path or png_base64) into the visual anchor catalog.",
            input_schema={
                "type": "object",
                "properties": {
                    "anchor_id": {"type": "string"},
                    "png_path": {"type": "string"},
                    "png_base64": {"type": "string"},
                    "threshold": {"type": "number"},
                    "offset": {"type": "array", "items": {"type": "integer"}},
                    "offset_x": {"type": "integer"},
                    "offset_y": {"type": "integer"},
                    "roi_hint": {"type": "array", "items": {"type": "integer"}},
                },
                "required": ["anchor_id"],
            },
            read_only=False,
            handler=_anchor_register,
        ),
        JizaiToolSpec(
            name="jizai_anchor_locate",
            description="Locate a registered visual anchor patch inside a target HWND without triggering input.",
            input_schema={
                "type": "object",
                "properties": {
                    "hwnd": {"type": "integer"},
                    "anchor_id": {"type": "string"},
                    "roi": {"type": "array", "items": {"type": "integer"}},
                },
                "required": ["hwnd", "anchor_id"],
            },
            read_only=True,
            handler=_anchor_locate,
        ),
        JizaiToolSpec(
            name="jizai_visual_act",
            description=(
                "Execute a single guarded visual desktop action." if desktop_only else
                "Execute a guarded 0-token visual precondition + anchor-click/hotkey combo or manage "
                "background watch jobs through the taint gate and SHA-256 audit ledger."
            ),
            input_schema={
                "type": "object",
                "properties": {
                    "mode": {
                        "type": "string",
                        "enum": ["once", "watch_start", "watch_cancel", "watch_list"],
                    },
                    "hwnd": {"type": "integer"},
                    "require_anchors": {"type": "array", "items": {"type": "string"}},
                    "forbid_anchors": {"type": "array", "items": {"type": "string"}},
                    "target_anchor": {"type": "string"},
                    "button": {"type": "string"},
                    "double": {"type": "boolean"},
                    "hotkey": {"type": "string"},
                    "type_text": {"type": "string"},
                    "max_drift_px": {"type": "integer"},
                    "wait_timeout_sec": {"type": "number"},
                    "poll_interval_sec": {"type": "number"},
                    "ignore_human_yield": {"type": "boolean", "default": False,
                        "description": "Skip human idle yield; may take over the mouse. Screen-corner emergency stop remains active."},
                    "job_id": {"type": "string"},
                    "interval_sec": {"type": "number"},
                    "max_runs": {"type": "integer"},
                },
            },
            read_only=False,
            handler=_visual_act,
        ),
        JizaiToolSpec(
            name="jizai_trainer_slots",
            description=(
                "List active discovered local JRP/1.1 loopback slots (action='list', optional probe_handshake) "
                "or list native write-ahead log transactions (action='wal_list')."
            ),
            input_schema={
                "type": "object",
                "properties": {
                    "action": {"type": "string", "enum": ["list", "wal_list"]},
                    "slot_id": {"type": "string"},
                    "status": {"type": "string", "enum": ["pending", "committed", "failed", "rolled_back"]},
                    "limit": {"type": "integer"},
                    "app_name": {"type": "string"},
                    "probe_handshake": {"type": "boolean"},
                },
            },
            read_only=True,
            handler=_trainer_slots,
        ),
        JizaiToolSpec(
            name="jizai_trainer_ct",
            description=(
                "Manage persisted SQLite .CT trainer tables and native WAL recovery "
                "(list, show, scan_save with fingerprint cache, delete, export_jct, import_jct, wal_recover)."
            ),
            input_schema={
                "type": "object",
                "properties": {
                    "action": {
                        "type": "string",
                        "enum": ["list", "show", "scan_save", "delete", "export_jct", "import_jct", "wal_recover"],
                    },
                    "app_name": {"type": "string"},
                    "repo": {"type": "string"},
                    "max_files": {"type": "integer"},
                    "force_rescan": {"type": "boolean"},
                    "output_path": {"type": "string"},
                    "author": {"type": "string"},
                    "notes": {"type": "string"},
                    "jct_path": {"type": "string"},
                    "rebind_repo": {"type": "string"},
                    "min_confidence": {"type": "number"},
                    "save": {"type": "boolean"},
                    "slot_id": {"type": "string"},
                    "wal_id": {"type": "string"},
                    "dry_run": {"type": "boolean"},
                },
                "required": ["action"],
            },
            read_only=False,
            handler=_trainer_ct,
        ),
        JizaiToolSpec(
            name="jizai_trainer_launch",
            description="Launch an unmodified Python script or module with an injected JRP/1.0 loopback slot.",
            input_schema={
                "type": "object",
                "properties": {
                    "script": {"type": "string"},
                    "module": {"type": "string"},
                    "args": {"type": "array", "items": {"type": "string"}},
                    "app_name": {"type": "string"},
                    "cwd": {"type": "string"},
                    "root_expr": {"type": "string"},
                    "auth_token": {"type": "string"},
                    "access_mode": {"type": "string", "enum": ["mutable", "inspect_only"]},
                    "wait_timeout": {"type": "number"},
                },
            },
            read_only=False,
            handler=_trainer_launch,
        ),
        JizaiToolSpec(
            name="jizai_trainer_adapter",
            description="Emit a standalone zero-dependency single-file JRP/1.0 bridge adapter for Node, Blender, Godot, or Python.",
            input_schema={
                "type": "object",
                "properties": {
                    "kind": {
                        "type": "string",
                        "enum": ["node_preload", "blender_addon", "godot_autoload", "python_embed"],
                    },
                    "output_dir": {"type": "string"},
                    "app_name": {"type": "string"},
                    "port": {"type": "integer"},
                },
                "required": ["kind", "output_dir"],
            },
            read_only=False,
            handler=_trainer_adapter,
        ),
        JizaiToolSpec(
            name="jizai_cdp_targets",
            description="Scan local loopback debugging ports to discover Electron/Chromium/Node CDP targets.",
            input_schema={
                "type": "object",
                "properties": {
                    "ports": {"type": "array", "items": {"type": "integer"}},
                    "timeout": {"type": "number"},
                },
            },
            read_only=True,
            handler=_cdp_targets,
        ),
        JizaiToolSpec(
            name="jizai_trainer_attach",
            description=(
                "Attach/detach a live native OS process PID as a guarded NativeProcessSlot "
                "(native=true, access_mode='inspect_only' default or 'mutable'), hot-attach/detach "
                "JRP/1.0 on a live Python PID via sys.remote_exec, or mount a CDP WebSocket target "
                "as a virtual state slot."
            ),
            input_schema={
                "type": "object",
                "properties": {
                    "action": {
                        "type": "string",
                        "enum": ["attach_pid", "detach_pid", "mount_cdp"],
                    },
                    "pid": {"type": "integer"},
                    "native": {
                        "type": "boolean",
                        "description": "Attach/detach a native OS process PID via NativeProcessSlot instead of Python sys.remote_exec.",
                    },
                    "slot_id": {"type": "string"},
                    "ws_url": {"type": "string"},
                    "app_name": {"type": "string"},
                    "root_expr": {"type": "string"},
                    "auth_token": {"type": "string"},
                    "access_mode": {"type": "string", "enum": ["mutable", "inspect_only"]},
                    "wait_timeout": {"type": "number"},
                },
                "required": ["action"],
            },
            read_only=False,
            handler=_trainer_attach,
        ),
        JizaiToolSpec(
            name="jizai_state_freeze",
            description=(
                "Manage 0-token state freeze/unfreeze and conditional watch/unwatch rules on a JRP/1.1 slot, "
                "endpoint, or mutable NativeProcessSlot (object path or hex/pointer-chain path)."
            ),
            input_schema={
                "type": "object",
                "properties": {
                    "action": {
                        "type": "string",
                        "enum": ["freeze", "unfreeze", "watch", "unwatch", "list"],
                    },
                    "target": {"type": "string"},
                    "endpoint": {"type": "string"},
                    "auth_token": {"type": "string"},
                    "path": {"type": "string"},
                    "value": {},
                    "interval": {"type": "number"},
                    "rule_id": {"type": "string"},
                    "condition": {"type": "string"},
                    "threshold": {},
                    "action_kind": {"type": "string"},
                    "action_path": {"type": "string"},
                    "action_value": {},
                },
                "required": ["action"],
            },
            read_only=False,
            handler=_state_freeze,
        ),
        JizaiToolSpec(
            name="jizai_trainer_radar",
            description=(
                "Find live heap instances, run Cheat Engine style differential value scans, pointer chain scans, "
                "and native cross-pointer compound structure scans (struct_scan), and promote discovered addresses "
                "into the active slot and SQLite .CT vault."
            ),
            input_schema={
                "type": "object",
                "properties": {
                    "action": {
                        "type": "string",
                        "enum": ["heap_find", "scan_first", "scan_next", "scan_reset", "pointer_scan", "struct_scan", "promote"],
                    },
                    "target": {"type": "string"},
                    "endpoint": {"type": "string"},
                    "auth_token": {"type": "string"},
                    "class_name": {"type": "string"},
                    "module_prefix": {"type": "string"},
                    "attr_names": {"type": "array", "items": {"type": "string"}},
                    "constructor_expr": {"type": "string"},
                    "mount_prefix": {"type": "string"},
                    "max_results": {"type": "integer"},
                    "root_path": {"type": "string"},
                    "value": {},
                    "mode": {"type": "string"},
                    "min_value": {},
                    "max_value": {},
                    "range": {"type": "array", "items": {"type": "number"}, "minItems": 2, "maxItems": 2},
                    "value_type": {"type": "string"},
                    "native": {"type": "boolean"},
                    "pattern": {"type": "string"},
                    "alignment": {"type": "integer"},
                    "writable_only": {"type": "boolean"},
                    "ignore_case": {"type": "boolean", "description": "ASCII text matching only"},
                    "max_scan_bytes": {"type": "integer"},
                    "start_address": {"type": "integer", "description": "Inclusive start address for native scan_first/struct_scan ([start_address, end_address))."},
                    "end_address": {"type": "integer", "description": "Exclusive end address for native scan_first/struct_scan ([start_address, end_address))."},
                    "preview_limit": {"type": "integer", "minimum": 0, "maximum": 1000, "default": 50, "description": "Max candidates returned in MCP response for native scan_first/scan_next/struct_scan (subject also to a 2 MiB JSON byte ceiling); slot retains full stored candidates."},
                    "anchor": {
                        "type": "object",
                        "description": "Anchor specification for native struct_scan (mode: exact/aob/text/range, value/pattern/min_value/max_value, value_type, ignore_case).",
                        "properties": {
                            "mode": {"type": "string", "enum": ["exact", "aob", "text", "range"]},
                            "value": {},
                            "value_type": {"type": "string"},
                            "pattern": {"type": "string"},
                            "min_value": {"type": "number"},
                            "max_value": {"type": "number"},
                            "ignore_case": {"type": "boolean"},
                        },
                    },
                    "from_candidates": {
                        "type": "boolean",
                        "default": False,
                        "description": "For native struct_scan, filter existing slot candidates instead of scanning process memory from an anchor.",
                    },
                    "base_offset": {
                        "type": "integer",
                        "default": 0,
                        "description": "Signed byte offset added to each anchor/candidate hit address to obtain the structure base address (struct_scan).",
                    },
                    "fields": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "properties": {
                                "name": {"type": "string"},
                                "offset": {"type": "integer"},
                                "offsets": {"type": "array", "items": {"type": "integer"}, "minItems": 1, "maxItems": 5},
                                "pointer_size": {"type": "integer", "enum": [4, 8]},
                                "value_type": {"type": "string"},
                                "eq": {},
                                "ne": {},
                                "min": {"type": "number"},
                                "max": {"type": "number"},
                                "in": {"type": "array"},
                                "mask": {"type": "integer", "minimum": 0},
                                "masked_eq": {"type": "integer"},
                                "readable_ptr": {"type": "boolean"},
                                "writable_ptr": {"type": "boolean"},
                                "non_null_ptr": {"type": "boolean"},
                            },
                        },
                        "maxItems": 32,
                        "description": "Compound structure field predicates (AND-combined; supports single offset or 1..5-element pointer chain offsets) for native struct_scan.",
                    },
                    "extract": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "properties": {
                                "name": {"type": "string"},
                                "offset": {"type": "integer"},
                                "offsets": {"type": "array", "items": {"type": "integer"}, "minItems": 1, "maxItems": 5},
                                "pointer_size": {"type": "integer", "enum": [4, 8]},
                                "value_type": {"type": "string"},
                            },
                            "required": ["name"],
                        },
                        "maxItems": 32,
                        "description": "Named fields to read and attach to each matched candidate in native struct_scan.",
                    },
                    "max_anchor_hits": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 500000,
                        "default": 50000,
                        "description": "Maximum number of anchor/candidate hits inspected per native struct_scan call.",
                    },
                    "target_address": {"type": "integer"},
                    "max_offset": {"type": "integer"},
                    "max_chains": {"type": "integer"},
                    "pointer_size": {"type": "integer", "enum": [4, 8]},
                    "max_region_bytes": {"type": "integer"},
                    "max_iterations": {"type": "integer"},
                    "tolerance": {"type": "number"},
                    "max_depth": {"type": "integer"},
                    "max_candidates": {"type": "integer"},
                    "path": {"type": "string"},
                    "name": {"type": "string"},
                    "app_name": {"type": "string"},
                    "writable": {"type": "boolean"},
                    "on_mutated": {"type": "string"},
                    "summary": {"type": "string"},
                },
                "required": ["action"],
            },
            read_only=False,
            handler=_trainer_radar,
        ),
        JizaiToolSpec(
            name="jizai_state_watch_diff",
            description="Batch-inspect multiple state paths and diff them against a baseline, remembered snapshot, or delayed second sample.",
            input_schema={
                "type": "object",
                "properties": {
                    "target": {"type": "string"},
                    "endpoint": {"type": "string"},
                    "auth_token": {"type": "string"},
                    "paths": {"type": "array", "items": {"type": "string"}},
                    "baseline": {"type": "object"},
                    "sample_delay_sec": {"type": "number"},
                },
                "required": ["paths"],
            },
            read_only=True,
            handler=_state_watch_diff,
        ),
        JizaiToolSpec(
            name="jizai_trainer_trace",
            description="Record what-writes business calls/state mutations (start, stop) and distill traced commands into the SQLite .CT vault.",
            input_schema={
                "type": "object",
                "properties": {
                    "action": {
                        "type": "string",
                        "enum": ["start", "stop", "distill"],
                    },
                    "target": {"type": "string"},
                    "endpoint": {"type": "string"},
                    "auth_token": {"type": "string"},
                    "watch_paths": {"type": "array", "items": {"type": "string"}},
                    "module_filter": {"type": "string"},
                    "max_events": {"type": "integer"},
                    "duration_sec": {"type": "number"},
                    "call_path": {"type": "string"},
                    "name": {"type": "string"},
                    "app_name": {"type": "string"},
                    "category": {"type": "string"},
                    "effect": {"type": "string"},
                    "params_schema": {"type": "object"},
                    "summary": {"type": "string"},
                },
                "required": ["action"],
            },
            read_only=False,
            handler=_trainer_trace,
        ),
        JizaiToolSpec(
            name="jizai_roi_read",
            description="Read text and numeric values from a window ROI via zero-dependency OCR.",
            input_schema={
                "type": "object",
                "properties": {
                    "hwnd": {"type": "integer"},
                    "roi": {
                        "type": "array",
                        "items": {"type": "integer"},
                        "minItems": 4,
                        "maxItems": 4,
                    },
                    "lang": {"type": "string"},
                },
                "required": ["hwnd"],
            },
            read_only=True,
            handler=_roi_read,
        ),
        JizaiToolSpec(
            name="jizai_demo_compile",
            description="Record human demonstration clicks or compile a session into a signed Jizaishiki skill.",
            input_schema={
                "type": "object",
                "properties": {
                    "action": {
                        "type": "string",
                        "enum": ["record_click", "compile"],
                    },
                    "session_id": {"type": "string"},
                    "hwnd": {"type": "integer"},
                    "x": {"type": "integer"},
                    "y": {"type": "integer"},
                    "button": {"type": "string"},
                    "label": {"type": "string"},
                    "name": {"type": "string"},
                    "domain": {"type": "string"},
                    "trigger_pattern": {"type": "string"},
                },
                "required": ["session_id"],
            },
            read_only=False,
            handler=_demo_compile,
        ),
    ]
    if managed:
        schemas = {s.name:s.input_schema for s in all_specs}
        schemas["jizai_act"]["properties"]["params"]["properties"]["selector"] = {
            "type": "string", "minLength": 1,
            "description": "CDP only. Unique CSS selector for dispatch_click or insert_text (replace text)."}
        attach = schemas["jizai_trainer_attach"]["properties"]
        attach["action"]["enum"].extend(["cdp_connect", "cdp_keepalive", "cdp_disconnect",
                                        "cdp_open", "cdp_activate", "cdp_close"])
        attach.update(port={"type":"integer", "minimum":1, "maximum":65535},
                      connection_id={"type":"string"}, target_ref={"type":"string"},
                      url={"type":"string", "description":"HTTP(S) URL or about:blank for cdp_open."},
                      new_window={"type":"boolean", "default":False},
                      background={"type":"boolean", "default":True},
                      hold_s={"type":"integer", "minimum":0, "description":"Seconds to hold. Zero stops keepalive."})
        schemas["jizai_cdp_targets"]["properties"].update(
            status_only={"type":"boolean", "description":"Check this task's connection and keepalive_active without dialing."},
            include_skill={"type":"boolean", "description":"With status_only=true, read the packaged browser skill if installed."},
            connection_id={"type":"string", "description":"List approved pages for this connection."})
        evaluation = schemas["jizai_cdp_eval"]
        evaluation["properties"]["slot_id"] = {"type":"string"}
        evaluation["required"] = ["expression"]
        evaluation["oneOf"] = [{"required":["slot_id"]}, {"required":["ws_url"]}]
        for index, spec in enumerate(all_specs):
            if spec.name == "jizai_trainer_attach":
                all_specs[index] = replace(spec, description=spec.description +
                    " To connect a CDP browser such as Chrome or Edge use cdp_connect(port), then jizai_cdp_targets(status_only=true) "
                    "and jizai_cdp_targets(connection_id). Use mount_cdp(connection_id,target_ref,slot_id), "
                    "cdp_keepalive(connection_id,hold_s), cdp_disconnect(connection_id). "
                    "cdp_open(connection_id,url?,new_window?,background?) returns a target_ref for mounting. "
                    "cdp_activate and cdp_close require connection_id and target_ref. cdp_close closes the actual tab.")
    annotated_specs = [
        replace(s, annotations=_resolve_tool_annotations(s))
        for s in all_specs
    ]
    if read_only:
        return [s for s in annotated_specs if s.read_only]
    if desktop_only:
        specs = [s for s in annotated_specs if s.read_only or s.name in _DESKTOP_TOOLS]
        for spec in specs:
            if spec.name in ("jizai_act", "jizai_demo_compile"):
                spec.input_schema["properties"]["domain"]["enum"] = ["desktop"]
            if spec.name == "jizai_act":
                spec.input_schema["properties"]["operation"]["enum"] = list(_DESKTOP_OPERATIONS)
                spec.input_schema["properties"]["params"]["properties"]["value"]["type"] = ["string", "boolean"]
            elif spec.name == "jizai_visual_act":
                spec.input_schema["properties"]["mode"]["enum"] = ["once"]
        return specs
    return annotated_specs


class JizaiMcpServer:
    """Zero-dependency JSON-RPC 2.0 MCP server over stdio."""

    def __init__(
        self,
        engine: JizaiEngine,
        *,
        read_only: bool = False,
        desktop_only: bool = False,
        framing: str = "auto",
        cdp_owner=None,
    ) -> None:
        if desktop_only:
            from jizaihou.bridges.engine_daemon import DaemonEngineClient

            if isinstance(engine, DaemonEngineClient):
                raise ValueError("Desktop MCP requires a local engine")
        self._engine = engine
        self._read_only = bool(read_only)
        self._desktop_only = bool(desktop_only)
        self._framing = framing
        self._owns_cdp = cdp_owner is None and not (read_only or desktop_only)
        self.cdp_owner = cdp_owner or ConnectionOwner()
        self._specs = {
            spec.name: spec
            for spec in build_jizai_tool_specs(engine, read_only=self._read_only, desktop_only=desktop_only,
                                               cdp_owner=self.cdp_owner)
        }

    @property
    def tool_names(self) -> tuple[str, ...]:
        return tuple(self._specs.keys())

    def _instructions(self) -> str:
        if self._desktop_only:
            return (
                "Jizaihou desktop-only MCP profile: follow read-first cost waterfall "
                "(jizai_windows -> jizai_observe UIA -> jizai_signal_snapshot -> jizai_roi_read OCR). "
                "Confirm with the user before desktop input (jizai_act / jizai_visual_act); "
                "human-yield and screen-corner emergency stop stay active."
            )
        attach = self._specs.get("jizai_trainer_attach")
        browser = ""
        if attach and "cdp_open" in attach.input_schema["properties"]["action"]["enum"]:
            browser = (
                "- For browser tasks check jizai_cdp_targets(status_only=true) first. Add include_skill=true "
                "for the browser workflow. keepalive_active reports an active hold. Reuse an approved "
                "connection_id with jizai_trainer_attach actions cdp_open (background by default), mount_cdp, "
                "cdp_activate or cdp_close (closes the real tab). Prefer a unique CSS selector in jizai_act "
                "for CDP dispatch_click or insert_text. Windows tabs with SelectionItem support UIA invoke.\n"
            )
        return (
            "Jizaihou four-tier microkernel MCP: prefer read-only Tier 0 (JRP/NativeProcessSlot) -> "
            "Tier 1 (CDP/COM) -> Tier 2 (UIA) -> signal snapshot before visual OCR/actuation.\n"
            f"{browser}"
            "- Native OS process memory (non-Python 32/64-bit .exe): "
            "jizai_trainer_attach(action='attach_pid', native=True, access_mode='inspect_only', pid=...) -> "
            "jizai_trainer_radar(action='scan_first'|'struct_scan'|'pointer_scan') -> "
            "jizai_state_inspect(target=slot_id, path='0x1000:u32' or '[mod.exe+0x10]@4+0x8:ruby_fixnum'). "
            "Supported scalar types: i8..u64, f32, f64, ruby_fixnum, v8_smi, bytes:N, utf8, utf16le.\n"
            "- Native write recovery: jizai_trainer_slots(action='wal_list') -> "
            "jizai_trainer_ct(action='wal_recover', slot_id=..., wal_id=..., dry_run=True).\n"
            "- Always ask user confirmation before mutating process memory or emitting desktop input."
        )

    def handle_request(self, message: Mapping[str, Any]) -> dict[str, Any] | None:
        method = str(message.get("method", ""))
        req_id = message.get("id")
        params = message.get("params")
        if params is None:
            params = {}
        if not isinstance(params, Mapping):
            return {"jsonrpc": "2.0", "id": req_id,
                    "error": {"code": -32602, "message": "Invalid Params"}}

        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": "2024-11-05",
                    "serverInfo": {"name": "jizaihou", "version": __version__},
                    "capabilities": {"tools": {}},
                    "instructions": self._instructions(),
                },
            }

        if method == "notifications/initialized":
            return None

        if method == "tools/list":
            tools = []
            for spec in self._specs.values():
                tool_payload: dict[str, Any] = {
                    "name": spec.name,
                    "description": spec.description,
                    "inputSchema": spec.input_schema,
                }
                if spec.annotations is not None:
                    tool_payload["annotations"] = copy.deepcopy(spec.annotations)
                tools.append(tool_payload)
            return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": tools}}

        if method == "tools/call":
            name = str(params.get("name", ""))
            arguments = params.get("arguments") or {}
            spec = self._specs.get(name)
            if spec is None:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32601, "message": f"Unknown tool: {name}"},
                }
            try:
                from jizaihou.bridges.engine_daemon import DaemonEngineClient

                if isinstance(self._engine, DaemonEngineClient):
                    return self._engine.mcp_request(message, read_only=self._read_only)
                result = spec.handler(arguments)
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [
                            {"type": "text", "text": json.dumps(result, ensure_ascii=False)}
                        ]
                    },
                }
            except Exception as exc:  # noqa: BLE001
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32000, "message": str(exc)},
                }

        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32601, "message": f"Method not found: {method}"},
        }

    def serve_stdio(self, stdin: Any = None, stdout: Any = None) -> None:
        try:
            self._serve_stdio(stdin, stdout)
        finally:
            if self._owns_cdp and isinstance(self._engine, JizaiEngine) and self._engine.cdp_connections:
                self._engine.cdp_connections.release(self.cdp_owner)

    def _serve_stdio(self, stdin, stdout):
        in_stream = stdin or sys.stdin.buffer
        out_stream = stdout or sys.stdout.buffer
        detected = self._framing
        max_frame_bytes = 8 * 1024 * 1024

        while True:
            line = in_stream.readline(max_frame_bytes + 1)
            if not line:
                break
            stripped = line.strip()
            if not stripped and len(line) <= max_frame_bytes:
                continue

            frame_complete = True
            try:
                if len(line) > max_frame_bytes:
                    frame_complete = False
                    raise ValueError('Line exceeds frame limit')
                if stripped.lower().startswith(b"content-length:"):
                    detected = "content-length" if self._framing == "auto" else self._framing
                    frame_complete = False
                    raw_length = stripped.split(b":", 1)[1].strip()
                    if not raw_length.isdigit() or len(raw_length) > 10:
                        raise ValueError('Invalid Content-Length')
                    length = int(raw_length)
                    while True:
                        hdr = in_stream.readline(65537)
                        if (not hdr or len(hdr) > 65536
                                or hdr.strip().lower().startswith(b'content-length:')):
                            raise ValueError('Invalid or incomplete frame headers')
                        if hdr in (b"\r\n", b"\n"):
                            break
                    if length > max_frame_bytes:
                        remaining = length
                        while remaining:
                            chunk = in_stream.read(min(remaining, 65536))
                            if not chunk:
                                raise ValueError('Incomplete frame')
                            remaining -= len(chunk)
                        frame_complete = True
                        raise ValueError('Content-Length exceeds frame limit')
                    body = in_stream.read(length)
                    if len(body) != length:
                        raise ValueError('Incomplete frame')
                    frame_complete = True
                else:
                    detected = "ndjson" if self._framing == "auto" else self._framing
                    body = stripped
                msg = parse_json_bounded(body)
            except (ValueError, RecursionError):
                resp = {"jsonrpc": "2.0", "id": None,
                        "error": {"code": -32700, "message": "Parse Error"}}
            else:
                resp = self.handle_request(msg) if isinstance(msg, Mapping) else {
                    "jsonrpc": "2.0", "id": None,
                    "error": {"code": -32600, "message": "Invalid Request"}}
            if resp is None:
                continue
            try:
                encoded = json.dumps(resp, ensure_ascii=True).encode("utf-8")
            except (TypeError, ValueError, RecursionError) as exc:
                safe_id = resp.get("id")
                try:
                    json.dumps(safe_id, ensure_ascii=True)
                except (TypeError, ValueError, RecursionError):
                    safe_id = None
                encoded = json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": safe_id,
                        "error": {"code": -32603, "message": f"Response serialization error: {exc}"},
                    },
                    ensure_ascii=True,
                ).encode("utf-8")
            if detected == "content-length":
                out_stream.write(f"Content-Length: {len(encoded)}\r\n\r\n".encode("ascii"))
                out_stream.write(encoded)
            else:
                out_stream.write(encoded + b"\n")
            out_stream.flush()
            if not frame_complete:
                break
