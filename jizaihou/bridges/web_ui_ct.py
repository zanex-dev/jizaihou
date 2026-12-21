"""SQLite CT editing and read-only binding; writes reuse the trainer route."""
from copy import copy
from io import BytesIO
import json
import ntpath
import re
from urllib.parse import parse_qs, urlsplit

from jizaihou.bridges.web_ui import HttpJsonError, _redact, read_json_body
from jizaihou.state.live_slot import ObjectGraphResolver


def register_ct_plugin(workbench):
    engine = workbench.engine
    storage = engine.kernel.storage

    def text(value, *, name="text", empty=False):
        if not isinstance(value, str) or len(value) > 2048 or "\x00" in value or (not empty and not value.strip()):
            raise HttpJsonError(400, "invalid_" + name)
        return value

    def app_name(value):
        if not isinstance(value, str) or not re.fullmatch(r"[\w-][\w .-]{0,127}", value) or ".." in value:
            raise HttpJsonError(400, "invalid_app_name")
        return value

    def entries(raw):
        return raw.get("entries", [dict(entry_id=item["address"], alias=item["address"],
                    path=item.get("runtime_hint") or item["address"], value_type=item.get("value_type", ""), group="")
                    for item in raw.get("addresses", [])])

    def display(value):
        if isinstance(value, dict):
            return {k: ntpath.basename(v.rstrip("/\\")) if k in {"repo_root", "source_file", "root_hint"} and isinstance(v, str)
                    else display(v) for k, v in value.items()}
        if isinstance(value, list):
            return [display(v) for v in value]
        return value

    def table(name):
        record = storage.get_trainer_table(app_name(name))
        if record is None:
            raise HttpJsonError(404, "ct_not_found")
        raw = record["table"]
        return dict(raw, entries=entries(raw), groups=raw.get("groups", []))

    def handle(request):
        parsed = urlsplit(request.path)
        action = parsed.path.removeprefix("/api/ct/")
        query = parse_qs(parsed.query)
        body = {} if request.command == "GET" else read_json_body(request, max_bytes=512000)
        allowed = {"tables": {"app_name", "entries", "groups", "version"} if request.command == "POST" else {"app_name"},
                   "table": set(), "bind": {"app_name", "target"},
                   "apply-entry": {"target", "path", "action", "value", "value_type", "interval_ms", "rule_id", "dry_run", "expected_rev"}}
        if body.keys() - allowed[action]:
            raise HttpJsonError(400, "unknown_field")
        try:
            if action == "apply-entry":
                operation = body.pop("action", None)
                if operation not in ("mutate", "freeze", "unfreeze"):
                    raise HttpJsonError(400, "invalid_action")
                # The original handler retains arm binding, limits, WAL, audit and owned-freeze cleanup.
                route = "/api/trainer/write/" + operation
                with workbench._condition:
                    registered = workbench._routes.get(("POST", route))
                if registered is None or not hasattr(workbench, "_trainer_write_authorize"):
                    raise HttpJsonError(503, "trainer_write_unavailable")
                raw = json.dumps(body).encode("utf-8")
                headers = copy(request.headers)
                if "Content-Length" in headers: del headers["Content-Length"]
                headers["Content-Length"] = str(len(raw))
                original = request.path, request.headers, request.rfile
                try:
                    request.path, request.headers, request.rfile = route, headers, BytesIO(raw)
                    return registered[1](request)
                finally:
                    request.rfile.close()
                    request.path, request.headers, request.rfile = original
            if action == "table":
                result = dict(table=table(query.get("app_name", [None])[0]))
            elif action == "bind":
                raw = table(body.get("app_name"))
                target = text(body.get("target"), name="target")
                with engine._provider_lock:
                    handle = engine.get_target(target)
                    slot = engine.state_slots.get(target) or engine.state_slots.get(handle.slot_id if handle else "")
                    if slot is None: raise HttpJsonError(404, "slot_not_found")
                    items = entries(raw)
                    values = slot.inspect_many([item["path"] for item in items])
                result = dict(entries=[dict(entry_id=item["entry_id"], path=item["path"],
                              resolved=item["path"] in values["values"], value=values["values"].get(item["path"]),
                              status="ok" if item["path"] in values["values"] else "unresolved") for item in items])
            elif request.command == "GET":
                limit = int(query.get("limit", ["100"])[0])
                if not 1 <= limit <= 200: raise HttpJsonError(400, "invalid_limit")
                result = dict(tables=storage.list_trainer_tables(limit=limit), limit=limit)
            elif request.command == "DELETE":
                name = app_name(body.get("app_name", query.get("app_name", [None])[0]))
                if not storage.delete_trainer_table(name): raise HttpJsonError(404, "ct_not_found")
                engine.audit_ledger.append("ct_deleted", dict(app_name=name))
                result = dict(deleted=True, app_name=name)
            else:
                name = app_name(body.get("app_name"))
                items, groups = body.get("entries", []), body.get("groups", [])
                if not isinstance(items, list) or len(items) > 500 or not isinstance(groups, list) or len(groups) > 500:
                    raise HttpJsonError(400, "invalid_entries")
                for group in groups: text(group, name="group")
                if len(set(groups)) != len(groups): raise HttpJsonError(400, "duplicate_group")
                normalized, addresses, seen = [], [], set()
                for index, item in enumerate(items):
                    if not isinstance(item, dict) or item.keys() - {"entry_id", "path", "alias", "group", "value_type"}:
                        raise HttpJsonError(400, "invalid_entry")
                    path = text(item.get("path"), name="path")
                    kind = text(item.get("value_type", ""), empty=True, name="value_type")
                    if not re.fullmatch(r"(?:int|float|str|bool|json|[iu](?:8|16|32|64)|f32|f64|ruby_fixnum|v8_smi|bytes:[1-9][0-9]*)?", kind):
                        raise HttpJsonError(400, "invalid_value_type")
                    if not re.fullmatch(r"(?:0[xX][0-9a-fA-F]+|[\w.-]+\+0[xX][0-9a-fA-F]+)(?::(?:[iu](?:8|16|32|64)|f32|f64|ruby_fixnum|v8_smi|bytes:[1-9][0-9]*))?", path):
                        ObjectGraphResolver().parse(path)
                    elif kind and kind not in ("int", "float", "str", "bool", "json"):
                        if ":" not in path: path += ":" + kind
                        elif not path.endswith(":" + kind): raise HttpJsonError(400, "value_type_mismatch")
                    eid = text(item.get("entry_id", "entry-" + str(index)), name="entry_id")
                    if eid in seen: raise HttpJsonError(400, "duplicate_entry")
                    seen.add(eid)
                    alias = text(item.get("alias", eid), empty=True)
                    group = text(item.get("group", ""), empty=True)
                    if group and group not in groups: groups.append(group)
                    normalized.append(dict(entry_id=eid, path=path, alias=alias, group=group, value_type=kind))
                    addresses.append(dict(address=eid, runtime_hint=path, kind="state", source_file="web_ct", lineno=index + 1,
                                          value_type=kind if kind not in ("int", "float", "str", "bool", "json") else ""))
                version = body.get("version", 1)
                if type(version) is not int or version < 1: raise HttpJsonError(400, "invalid_version")
                previous = storage.get_trainer_table(name)
                raw = dict(previous["table"]) if previous else {}
                raw.update(app_name=name, entries=normalized, groups=groups, addresses=addresses, version=version)
                result = storage.save_trainer_table(raw, repo_root=previous["repo_root"] if previous else "")
                engine.audit_ledger.append("ct_saved", dict(app_name=name, entries=len(items)))
            return _redact(display(result))
        except HttpJsonError:
            raise
        except PermissionError:
            raise HttpJsonError(403, "permission_denied") from None
        except (ValueError, TypeError, KeyError):
            raise HttpJsonError(400, "invalid_ct") from None

    workbench.register_ui_plugin("ct_table", title="CT 地址表", module_url="/plugins/ct_table.js", order=32, icon="CT", plugin_name="ct_table")
    for method, action, readonly in [("GET", "tables", True), ("GET", "table", True), ("POST", "tables", False),
                                     ("DELETE", "tables", False), ("POST", "bind", True), ("POST", "apply-entry", False)]:
        workbench.register_api_route(method, "/api/ct/" + action, handle, plugin_name="ct_table", read_only=readonly)
