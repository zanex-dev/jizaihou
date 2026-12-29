"""Audit-chain, skills, receipts, and opt-in auto-backup UI plugin."""

from datetime import UTC, datetime
from json import JSONDecodeError
import re
from urllib.parse import parse_qs, urlsplit

from jizaihou.bridges.web_ui import HttpJsonError, read_json_body
from jizaihou.signal.sanitizer import SignalSanitizer

_BACKUP_POLICY_FIELDS = frozenset({
    "enabled",
    "min_interval_sec",
    "audit_delta_threshold",
    "backup_on_close",
    "include_signal_corpus",
    "max_snapshots",
    "max_total_mb",
})


def _redact(value):
    sensitive = re.compile(r"params|param_template|token|secret|password|authorization|cookie|api.?key", re.I)
    assignment = re.compile(r'''(?i)\b(?:password|secret|(?:auth[_-]?|access[_-]?|refresh[_-]?)?token|api[_-]?key|authorization|cookie)["']?\s*[:=]\s*("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[^&\s,;}]+)''')
    auth = re.compile(r"(?i)\b(?:Bearer|Basic|Token|ApiKey)[ \t]+([a-z0-9._~+/=-]+)")
    ansi = re.compile(r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b\[[0-?]*[ -/]*[@-~]|\x1b[@-_]")
    secrets = []

    def collect(item, private=False):
        if isinstance(item, dict):
            for key, val in item.items():
                collect(val, private or bool(sensitive.search(ansi.sub("", str(key)))))
        elif isinstance(item, (list, tuple)):
            for val in item:
                collect(val, private)
        elif isinstance(item, str):
            item = ansi.sub("", item)
            if private and item:
                secrets.append(item)
            secrets.extend(m[1].strip("\"'") for m in assignment.finditer(item) if m[1].strip("\"'"))
            secrets.extend(m[1] for m in auth.finditer(item))

    collect(value)
    sanitizer = SignalSanitizer(extra_secrets=secrets, strip_ansi=True)

    def clean(item, key=""):
        if isinstance(item, dict):
            result = {}
            for key, val in item.items():
                key = ansi.sub("", str(key))
                result[key] = "[REDACTED]" if sensitive.search(key) else clean(val, key)
            return result
        if isinstance(item, (list, tuple)):
            return [clean(val) for val in item]
        if isinstance(item, str):
            if key.endswith(("hash", "hmac", "sha256")) and re.fullmatch(r"[a-fA-F0-9]{12}(?:[a-fA-F0-9]{52})?", item):
                return item
            return assignment.sub("[REDACTED]", sanitizer.sanitize_text(item))
        return item

    return clean(value)


def register_audit_plugin(workbench):
    engine = workbench.engine
    workbench.register_ui_plugin("audit", title="Audit", module_url="/plugins/audit.js", order=40, icon="audit",
        popouts=[{"id": "audit-tail", "title": "Audit Tail"}], plugin_name="audit")

    def verify():
        result = dict(engine.verify_audit())
        result.update(checked_at=datetime.now(UTC).isoformat(), broken_at=None, broken_hashes=None)
        if not result["ok"]:
            match = re.search(r"\bseq=(\d+)", result["reason"])
            if match:
                result["broken_at"] = int(match[1])
            try:
                events = engine.kernel.storage.list_audit_events(limit=500)
            except JSONDecodeError:
                result["detail_error"] = "audit_payload_not_json"
                return result
            if not match and result["count"] < result["expected_count"]:
                result["broken_at"] = events[0]["seq"] + 1 if events else 1
            broken = next((e for e in events if e["seq"] == result["broken_at"]), None)
            previous = next((e for e in events if e["seq"] == result["broken_at"] - 1), None) if result["broken_at"] else None
            following = next((e for e in events if e["seq"] == result["broken_at"] + 1), None) if result["broken_at"] else None
            if broken:
                result["broken_hashes"] = {"hash": broken["event_hash"][:12], "prev_hash": broken["prev_hash"][:12],
                    "previous_hash": previous["event_hash"][:12] if previous else ("0" * 12 if broken["seq"] == 1 else None),
                    "next_prev_hash": following["prev_hash"][:12] if following else None}
            result["hash_window_limit"] = 500
        return result

    def skills():
        compiler = engine.compiler
        if compiler is None:
            return {"skills": [], "supported": False}
        return _redact({"supported": True, "skills": [{"skill_id": s.skill_id, "name": s.name, "domain": s.domain,
            "trigger_pattern": s.trigger_pattern, "enabled": not compiler.is_suspended(s.skill_id),
            "signature_valid": bool(re.fullmatch(r"[a-fA-F0-9]{64}", s.seal_hmac) and compiler.verify_signature(s)), "seal_hmac": s.seal_hmac,
            "source": "unknown", "compiled_at": None} for s in compiler.list_skills()]})

    def handle(request):
        path = urlsplit(request.path).path
        allowed = {"limit", "before", "after", "domain", "operation", "ok"} if path.endswith("/records") else (
            {"limit", "before"} if path.endswith("/receipts") else set())
        try:
            query = parse_qs(urlsplit(request.path).query, keep_blank_values=True, max_num_fields=12, strict_parsing=True)
        except ValueError:
            raise HttpJsonError(400, "invalid_query") from None
        if set(query) - allowed or any(len(v) != 1 or len(v[0]) > 256 for v in query.values()):
            raise HttpJsonError(400, "invalid_query")
        query = {k: v[0] for k, v in query.items()}
        for name in ("limit", "before", "after"):
            if name in query:
                val = query[name]
                if not re.fullmatch(r"[0-9]{1,19}", val) or not (0 if name == "after" else 1) <= int(val) <= (200 if name == "limit" else 2**63 - 1):
                    raise HttpJsonError(400, "invalid_" + name)
                query[name] = int(val)
        if ("before" in query and "after" in query) or ("ok" in query and query["ok"] not in {"0", "1"}):
            raise HttpJsonError(400, "invalid_cursor_or_ok")
        hub = engine.kernel.storage
        if path == "/api/audit/verify":
            return verify()
        if path == "/api/skills/list":
            return skills()
        if path == "/api/audit/overview":
            candidates = engine.list_candidates(limit=500)
            counts = dict(staged=0, quarantined=0, promoted=0, rejected=0)
            summaries = []
            for item in candidates:
                bucket = "staged" if item["status"] in {"pending_review", "validated"} else item["status"]
                counts[bucket] = counts.get(bucket, 0) + 1
                summaries.append({k: item.get(k) for k in ("candidate_id", "kind", "status", "source_kind", "source_id", "target_id", "created_at")})
            rules = [r.to_dict() for r in engine.list_signal_rules(include_global=True)]
            loops = engine.list_ooda_loops()
            return _redact({"skill_count": len(skills()["skills"]), "candidate_counts": counts, "candidates": summaries,
                "candidate_window_limit": 500, "candidates_window_full": len(candidates) == 500,
                "signal_rule_count": len(rules), "signal_rules": rules, "ooda_loop_count": len(loops), "ooda_loops": loops,
                "audit": verify()})
        read_receipts = getattr(hub, "list_receipts", None)
        if path.endswith("/receipts") and not callable(read_receipts):
            return {"supported": False, "receipts": []}
        receipts = read_receipts(limit=500) if callable(read_receipts) else []
        if path.endswith("/receipts"):
            rows = [{"id": r["id"], "ts": r["created_at"], "intent_id": r["receipt"].intent_id,
                "domain": r["intent"].domain, "operation": r["intent"].operation,
                "tier": r["receipt"].channel_used.value if r["receipt"].channel_used else None,
                "ok": r["receipt"].ok, "duration_ms": r["receipt"].elapsed_ms, "error": r["receipt"].error} for r in receipts]
            cursor_key, key = "id", "receipts"
        else:
            # Router audit events carry intent_id but omit domain and target.
            by_intent = {r["intent"].intent_id: r["intent"] for r in reversed(receipts)}
            rows = []
            try:
                events = hub.list_audit_events(limit=500)
            except JSONDecodeError:
                raise HttpJsonError(409, "audit_payload_not_json") from None
            for event in events:
                payload = event["payload"] if isinstance(event["payload"], dict) else {}
                intent = by_intent.get(event["intent_id"] or payload.get("intent_id"))
                ok = payload.get("ok", False if event["event_type"] in {"policy_blocked", "route_exhausted"} else None)
                rows.append({"seq": event["seq"], "ts": event["created_at"], "domain": payload.get("domain", intent.domain if intent else ""),
                    "operation": payload.get("operation", event["event_type"]), "target": payload.get("target", intent.target if intent else ""),
                    "ok": ok if type(ok) is bool else None,
                    "hash": event["event_hash"], "prev_hash": event["prev_hash"], "raw": event})
            cursor_key, key = "seq", "records"
        window_full = len(rows) == 500
        window_start = rows[-1][cursor_key] if rows else None
        if "before" in query:
            rows = [r for r in rows if r[cursor_key] < query["before"]]
        if "after" in query:
            rows = [r for r in rows if r[cursor_key] > query["after"]]
        for field in ("domain", "operation"):
            if query.get(field):
                rows = [r for r in rows if r[field] == query[field]]
        if "ok" in query:
            rows = [r for r in rows if r["ok"] is (query["ok"] == "1")]
        limit = query.get("limit", 50)
        page = rows[-limit:] if "after" in query else rows[:limit]
        return _redact({"supported": True, key: page, "has_more": len(rows) > limit,
            "next_before": page[-1][cursor_key] if page else None,
            "next_after": page[0][cursor_key] if page else query.get("after"),
            "window_limit": 500, "window_full": window_full, "window_start": window_start,
            "gap": bool(window_full and "after" in query and query["after"] < window_start - 1)})

    for path in ("/api/audit/verify", "/api/audit/records", "/api/audit/receipts", "/api/skills/list", "/api/audit/overview"):
        workbench.register_api_route("GET", path, handle, plugin_name="audit")

    def _self_health_snapshot():
        from jizaihou.security.self_health import collect_self_health

        sig_sessions = getattr(engine, "signal_sessions", None)
        cdp_sessions = getattr(engine, "cdp_sessions", None)
        active_sessions = (
            (len(sig_sessions) if isinstance(sig_sessions, dict) else 0)
            + (len(cdp_sessions) if isinstance(cdp_sessions, dict) else 0)
        )
        kernel = getattr(engine, "kernel", None)
        hub_obj = getattr(kernel, "storage", None)
        home_obj = getattr(kernel, "home", None)
        return collect_self_health(
            hub=hub_obj,
            home=home_obj,
            active_sessions=active_sessions,
        )

    def handle_health(request):
        parsed = urlsplit(request.path)
        try:
            query = parse_qs(parsed.query, keep_blank_values=True, max_num_fields=4, strict_parsing=True)
        except ValueError:
            raise HttpJsonError(400, "invalid_query") from None
        if set(query) - {"top_processes"} or any(len(v) != 1 or len(v[0]) > 16 for v in query.values()):
            raise HttpJsonError(400, "invalid_query")
        include_top = False
        if "top_processes" in query:
            raw_top = query["top_processes"][0]
            if raw_top not in {"0", "1"}:
                raise HttpJsonError(400, "invalid_top_processes")
            include_top = raw_top == "1"
        payload = {"ok": True, "self_health": _self_health_snapshot()}
        if include_top:
            from jizaihou.security.self_health import sample_top_resource_processes

            payload["top_processes"] = sample_top_resource_processes()
        return _redact(payload)

    def handle_backup(request):
        from jizaihou.security.backup import BackupError

        parsed = urlsplit(request.path)
        path = parsed.path
        mgr = getattr(engine, "backup_manager", None)
        if mgr is None:
            raise HttpJsonError(503, "backup_unavailable")

        if path == "/api/audit/backup/status":
            try:
                query = parse_qs(parsed.query, keep_blank_values=True, max_num_fields=4, strict_parsing=True)
            except ValueError:
                raise HttpJsonError(400, "invalid_query") from None
            if set(query) - {"limit"} or any(len(v) != 1 or len(v[0]) > 32 for v in query.values()):
                raise HttpJsonError(400, "invalid_query")
            limit = 30
            if "limit" in query:
                raw_limit = query["limit"][0]
                if not re.fullmatch(r"[0-9]{1,4}", raw_limit) or not 1 <= int(raw_limit) <= 200:
                    raise HttpJsonError(400, "invalid_limit")
                limit = int(raw_limit)
            return _redact(
                {
                    **mgr.status(),
                    "snapshots": mgr.list_snapshots(limit=limit),
                    "self_health": _self_health_snapshot(),
                    "supported": True,
                }
            )

        if parsed.query:
            raise HttpJsonError(400, "invalid_query")
        body = read_json_body(request)

        if path == "/api/audit/backup/config":
            if getattr(request, "token_role", None) != "admin":
                raise HttpJsonError(403, "readonly_token")
            if not body:
                raise HttpJsonError(400, "empty_config_update")
            if body.keys() - _BACKUP_POLICY_FIELDS:
                raise HttpJsonError(400, "unknown_field")
            try:
                updated = mgr.update_policy(body, persist=True)
            except (ValueError, TypeError, BackupError):
                raise HttpJsonError(400, "invalid_backup_config") from None
            ledger = getattr(engine, "audit_ledger", None)
            if ledger is not None:
                ledger.append(
                    "backup_config_updated",
                    {
                        "changed_fields": sorted(body.keys()),
                        "policy": updated.to_dict(),
                        "actor_role": request.token_role,
                    },
                    actor="web_ui",
                )
            return _redact(
                {
                    "ok": True,
                    **mgr.status(),
                    "snapshots": mgr.list_snapshots(limit=30),
                    "self_health": _self_health_snapshot(),
                }
            )

        if path == "/api/audit/backup/run":
            if getattr(request, "token_role", None) != "admin":
                raise HttpJsonError(403, "readonly_token")
            if body.keys() - {"reason", "verify_audit"}:
                raise HttpJsonError(400, "unknown_field")
            reason = body.get("reason", "manual_ui")
            if not isinstance(reason, str) or not reason.strip() or len(reason) > 64 or any(ord(c) < 32 for c in reason):
                raise HttpJsonError(400, "invalid_reason")
            verify_audit = body.get("verify_audit", True)
            if type(verify_audit) is not bool:
                raise HttpJsonError(400, "invalid_verify_audit")
            try:
                snap = mgr.backup_now(reason=reason.strip(), verify_audit=verify_audit)
            except (ValueError, TypeError):
                raise HttpJsonError(400, "invalid_backup_request") from None
            except BackupError:
                raise HttpJsonError(409, "backup_run_failed") from None
            ledger = getattr(engine, "audit_ledger", None)
            if ledger is not None:
                ledger.append(
                    "backup_snapshot_created",
                    {
                        "snapshot_id": snap["snapshot_id"],
                        "reason": snap["reason"],
                        "audit_verified": snap["audit_verified"],
                        "audit_count": snap["audit_count"],
                        "size_bytes": snap["size_bytes"],
                        "corpus_included": bool(snap.get("corpus", {}).get("included", False)),
                        "actor_role": request.token_role,
                    },
                    actor="web_ui",
                )
            return _redact(
                {
                    "ok": True,
                    "snapshot": snap,
                    "status": mgr.status(),
                    "snapshots": mgr.list_snapshots(limit=30),
                    "self_health": _self_health_snapshot(),
                }
            )

        if path == "/api/audit/backup/verify":
            if body.keys() - {"snapshot_id"}:
                raise HttpJsonError(400, "unknown_field")
            snapshot_id = body.get("snapshot_id")
            if not isinstance(snapshot_id, str) or not snapshot_id.strip() or len(snapshot_id) > 128:
                raise HttpJsonError(400, "invalid_snapshot_id")
            try:
                report = mgr.verify_snapshot(snapshot_id)
            except (BackupError, ValueError, TypeError):
                raise HttpJsonError(400, "invalid_snapshot_id") from None
            return _redact(report)

        if path == "/api/audit/backup/restore":
            if getattr(request, "token_role", None) != "admin":
                raise HttpJsonError(403, "readonly_token")
            if body.keys() - {"snapshot_id", "dry_run", "allow_active_daemon"}:
                raise HttpJsonError(400, "unknown_field")
            snapshot_id = body.get("snapshot_id")
            if not isinstance(snapshot_id, str) or not snapshot_id.strip() or len(snapshot_id) > 128:
                raise HttpJsonError(400, "invalid_snapshot_id")
            dry_run = body.get("dry_run", True)
            if type(dry_run) is not bool:
                raise HttpJsonError(400, "invalid_dry_run")
            allow_active_daemon = body.get("allow_active_daemon", False)
            if type(allow_active_daemon) is not bool:
                raise HttpJsonError(400, "invalid_allow_active_daemon")
            try:
                result = mgr.restore_snapshot(
                    snapshot_id,
                    dry_run=dry_run,
                    allow_active_daemon=allow_active_daemon,
                )
            except (ValueError, TypeError):
                raise HttpJsonError(400, "invalid_restore_request") from None
            except BackupError as exc:
                err_code = getattr(exc, "code", None)
                if err_code == "invalid_snapshot_id":
                    raise HttpJsonError(400, "invalid_snapshot_id") from None
                if err_code == "snapshot_not_found":
                    raise HttpJsonError(404, "snapshot_not_found") from None
                if err_code in {
                    "active_daemon_locked",
                    "snapshot_verification_failed",
                    "in_memory_db_unsupported",
                    "post_restore_verify_failed",
                }:
                    raise HttpJsonError(409, err_code) from None
                raise HttpJsonError(409, "backup_restore_failed") from None
            if not dry_run:
                ledger = getattr(engine, "audit_ledger", None)
                if ledger is not None:
                    ledger.append(
                        "backup_snapshot_restored",
                        {
                            "snapshot_id": result["snapshot_id"],
                            "pre_restore_snapshot_id": result.get("pre_restore_snapshot_id"),
                            "post_verify_ok": bool(result.get("post_verify_ok")),
                            "allow_active_daemon": bool(allow_active_daemon),
                            "actor_role": request.token_role,
                        },
                        actor="web_ui",
                    )
                return _redact(
                    {
                        **result,
                        "status": mgr.status(),
                        "snapshots": mgr.list_snapshots(limit=30),
                        "self_health": _self_health_snapshot(),
                    }
                )
            return _redact(result)

        raise HttpJsonError(404, "api_route_not_found")

    workbench.register_api_route("GET", "/api/audit/health", handle_health, plugin_name="audit", read_only=True)
    workbench.register_api_route("GET", "/api/audit/backup/status", handle_backup, plugin_name="audit", read_only=True)
    workbench.register_api_route("POST", "/api/audit/backup/config", handle_backup, plugin_name="audit", read_only=False)
    workbench.register_api_route("POST", "/api/audit/backup/run", handle_backup, plugin_name="audit", read_only=False)
    workbench.register_api_route("POST", "/api/audit/backup/verify", handle_backup, plugin_name="audit", read_only=True)
    workbench.register_api_route("POST", "/api/audit/backup/restore", handle_backup, plugin_name="audit", read_only=False)
