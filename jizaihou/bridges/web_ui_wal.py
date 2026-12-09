"""Bounded native WAL views and recovery through the existing armed-write gate."""
import math
import ntpath
import re
from urllib.parse import parse_qs, urlsplit

from jizaihou.backends.win32_memory import AntiCheatBlockedError
from jizaihou.bridges.web_ui import HttpJsonError, _redact, read_json_body
from jizaihou.signal.sanitizer import SignalSanitizer


def register_wal_plugin(workbench):
    engine = workbench.engine
    sanitizer = SignalSanitizer(extra_secrets=tuple(
        token for token in (workbench.token, workbench.read_only_token) if token), strip_ansi=True)
    statuses = {"pending": "pending", "applied": "committed", "rolled_back": "rolled_back", "rejected": "failed", "all": None}

    def clean(value):
        if isinstance(value, dict):
            return {key: clean(item) for key, item in value.items()}
        if isinstance(value, (list, tuple)):
            return [clean(item) for item in value]
        if isinstance(value, str):
            value = re.sub(r'(?<![\w])(?:[A-Za-z]:[/\\]|\\\\|/)[^\s\"\'<>|]+',
                           lambda match: "[path]/" + ntpath.basename(match[0].replace("/", "\\")), value)
            return sanitizer.sanitize_text(value)
        return None if isinstance(value, float) and not math.isfinite(value) else value

    def record(row):
        result = {key: row.get(key) for key in ("wal_id", "target", "path", "before", "after", "source", "status", "created_at")}
        result["rejected_reason"] = row.get("reason") or row.get("error") or ""
        return result

    def pending(row):
        return row["status"] == "pending" or row["status"] == "committed" and row["source"] in {"mutate", "freeze", "redo"}

    def target(value):
        if value is None:
            return None
        if not isinstance(value, str) or not value.strip() or len(value) > 2048:
            raise HttpJsonError(400, "invalid_target")
        value = value.strip()
        handle = engine.get_target(value)
        return handle.slot_id if handle else value

    def query(request):
        values = parse_qs(urlsplit(request.path).query, keep_blank_values=True)
        if values.keys() - {"target", "status", "pending_only", "limit"} or any(len(v) != 1 for v in values.values()):
            raise HttpJsonError(400, "invalid_query")
        args = {key: value[0] for key, value in values.items()}
        limit = int(args.get("limit", "50"))
        status, pending_only = args.get("status", "all"), args.get("pending_only", "0")
        if not 1 <= limit <= 200 or status not in statuses or pending_only not in ("0", "1"):
            raise HttpJsonError(400, "invalid_query")
        rows = engine.list_native_wal(slot_id=target(args.get("target")), limit=1000)
        count = sum(pending(row) for row in rows)
        filtered = [row for row in rows if (statuses[status] is None or row["status"] == statuses[status])
                    and (pending_only == "0" or pending(row))]
        return dict(records=[record(row) for row in filtered[:limit]], pending_count=count,
                    window_limit=1000, window_full=len(rows) == 1000, has_more=len(filtered) > limit)

    def recover(request):
        body = read_json_body(request)
        if body.keys() - {"wal_ids", "target", "dry_run"} or type(body.get("dry_run", False)) is not bool:
            raise HttpJsonError(400, "invalid_recovery")
        ids = body.get("wal_ids")
        if ids is not None and (not isinstance(ids, list) or not 1 <= len(ids) <= 1000 or len(set(
                item for item in ids if isinstance(item, str))) != len(ids)
                or any(not isinstance(item, str) or not re.fullmatch(r"[0-9a-f]{32}", item) for item in ids)):
            raise HttpJsonError(400, "invalid_wal_ids")
        sid, dry_run = target(body.get("target")), body.get("dry_run", False)
        rows = engine.list_native_wal(slot_id=sid, limit=1000)
        selected = [row for row in rows if row["wal_id"] in ids] if ids is not None else [
            row for row in rows if (sid is None or row["slot_id"] == sid) and pending(row)]
        if ids is not None and len(selected) != len(ids):
            if sid is not None and any(row["wal_id"] in ids and row["slot_id"] != sid
                                       for row in engine.list_native_wal(limit=1000)):
                raise HttpJsonError(403, "arm_target_mismatch")
            raise HttpJsonError(404, "wal_not_found")
        if sid is not None and any(row["slot_id"] != sid for row in selected):
            raise HttpJsonError(403, "arm_target_mismatch")
        if not dry_run:
            if not any(p["id"] == "trainer_write" and p["status"] == "active" for p in workbench.manifest()["plugins"]):
                raise HttpJsonError(409, "not_armed")
            if sid is None:
                targets = {row["slot_id"] for row in selected}
                if len(targets) != 1:
                    raise HttpJsonError(409, "target_required")
                sid = targets.pop()
            with workbench._trainer_write_lock:
                sid, slot = workbench._trainer_write_authorize(request, sid)
                with engine._provider_lock, slot._lock:
                    if engine.state_slots.get(sid) is not slot:
                        raise HttpJsonError(409, "not_armed")
                    before = slot.rev
                    result = apply(sid, ids, False)
                    workbench._trainer_local_revisions.extend((sid, slot, rev) for rev in range(before + 1, slot.rev + 1))
            engine.audit_ledger.append("native_wal_recovered", dict(target=sid,
                recovered_count=result["recovered_count"], rejected_count=result["rejected_count"]))
            workbench.publish_event("trainer", dict(kind="wal_recovered",
                recovered_count=result["recovered_count"], rejected_count=result["rejected_count"]))
        else:
            result = apply(sid, ids, True)
        return result

    def apply(sid, ids, dry_run):
        results = []
        rows = engine.list_native_wal(slot_id=sid, limit=1000)
        complete = sid is not None and ids is not None and set(ids) == {row["wal_id"] for row in rows if pending(row)}
        if ids is None or complete:
            raw = engine.recover_native_wal(slot_id=sid, dry_run=dry_run)
            results = raw["results"]
        else:
            # Preserve the engine's newest-first ordering for overlapping writes.
            ordered = [row["wal_id"] for row in rows if row["wal_id"] in ids]
            previews = [engine.recover_native_wal(slot_id=sid, wal_id=wid, dry_run=True)["results"][0]
                        for wid in ordered]
            for row in previews:
                if dry_run or not row["eligible"]:
                    results.append(row)
                else:
                    results.extend(engine.recover_native_wal(slot_id=sid, wal_id=row["wal_id"])["results"])
        return dict(dry_run=dry_run, results=[{**record(row), "eligible": row["eligible"], "reason": row["reason"]}
                                            for row in results],
                    recovered_count=sum(row["eligible"] for row in results) if not dry_run else 0,
                    rejected_count=sum(not row["eligible"] for row in results))

    def handle(request):
        try:
            result = query(request) if request.command == "GET" else recover(request)
            return clean(_redact(result))
        except HttpJsonError:
            raise
        except AntiCheatBlockedError:
            raise HttpJsonError(403, "anticheat_blocked") from None
        except (ValueError, TypeError):
            raise HttpJsonError(400, "invalid_wal_request") from None

    workbench._register(dict(id="wal", title="Native WAL", kind="capability"), "wal")
    workbench.register_api_route("GET", "/api/trainer/wal", handle, plugin_name="wal")
    workbench.register_api_route("POST", "/api/trainer/write/recover", handle, plugin_name="wal")
