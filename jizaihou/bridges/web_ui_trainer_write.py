"""Armed trainer operations through the engine's policy, audit and WAL paths."""
from collections import deque
import hmac
import math
from pathlib import Path
import re
import secrets
import threading
import time
from urllib.parse import parse_qs, urlsplit

from jizaihou.backends.win32_memory import AntiCheatBlockedError, MemoryBackendError
from jizaihou.bridges.web_ui import HttpJsonError, _redact, read_json_body
from jizaihou.bridges.web_ui_trainer import _jrp_params
from jizaihou.core.contracts import ActionIntent, ChannelTier
from jizaihou.security.taint_gate import CapabilityScope
from jizaihou.state.live_slot import RevisionConflictError


def register_trainer_write_plugin(workbench):
    engine = workbench.engine
    lock = threading.RLock()
    local_revisions = deque(maxlen=128)
    local_freeze_rules = deque(maxlen=128)
    arms, buckets, owned_freezes = {}, {}, {}
    owned_watches = {}
    closed = False

    def text(value):
        if not isinstance(value, str) or not value.strip() or len(value) > 2048:
            raise HttpJsonError(400, "invalid_text")
        return value.strip()

    def slots():
        with engine._provider_lock:
            mounted = dict(engine.state_slots)
        for sid, (handle, endpoint, _) in tuple(getattr(workbench, "_trainer_jrp_connections", {}).items()):
            if engine.get_target(sid) is handle and handle.endpoint == endpoint:
                mounted.setdefault(sid, handle)
        return mounted

    def resolve(target):
        target = text(target)
        if getattr(workbench, "cdp_owner", None) is not None:
            page = engine.cdp_slot(target)
            if page is not None:
                return target, page
        mounted = slots()
        handle = engine.get_target(target)
        sid = target if target in mounted else handle.slot_id if handle else target
        if sid not in mounted:
            raise HttpJsonError(404, "slot_not_found")
        return sid, mounted[sid]

    def execute(sid, operation, params):
        slot = engine.state_slots.get(sid)
        params = {**_jrp_params(workbench, sid), **params}
        receipt = engine.execute(ActionIntent(
            "trainer-write-" + secrets.token_hex(8), "reality", operation, sid, params,
            max_tier=ChannelTier.TIER_0_PROGRAMMATIC),
            scope=CapabilityScope(allowed_operations=(operation,)))
        if not receipt.ok:
            message = receipt.error or "write_failed"
            if "revision conflict" in message.lower():
                raise HttpJsonError(409, "rev_conflict")
            raise HttpJsonError(403 if not receipt.pre_guard_passed else 400, message)
        if (operation in {"state_mutate", "state_undo", "state_redo"}
                and not params.get("dry_run") and receipt.output.get("diff") is not None):
            local_revisions.append((sid, slot, receipt.output["rev"]))
        if operation == "state_freeze" and slot is not None:
            freezer = vars(slot).get("_freezer")
            if freezer is not None:
                with freezer._lock:
                    rule = freezer._freezes.get(receipt.output["rule"]["rule_id"])
                    if rule is not None and rule._instance_id == receipt.output["rule"]["instance_id"]:
                        local_freeze_rules.append((sid, slot, rule))
        return receipt.output

    def authorize(request, target):
        token = request.headers.get("X-Jizai-Arm", "")
        binding = next(((sid, arm) for sid, arm in arms.items()
                        if hmac.compare_digest(token.encode(), arm["token"].encode())), None)
        if binding is None:
            raise HttpJsonError(409, "not_armed")
        sid, arm = binding
        if time.monotonic() >= arm["expires"]:
            raise HttpJsonError(409, "arm_expired")
        resolved, slot = resolve(target)
        if sid != resolved:
            raise HttpJsonError(403, "arm_target_mismatch")
        if slot is not arm["slot"]:
            arms.pop(sid, None)
            raise HttpJsonError(409, "not_armed")
        if getattr(slot, "inspect_only", getattr(slot, "metadata", {}).get("inspect_only", False)):
            raise HttpJsonError(403, "readonly_slot")
        return sid, slot

    def rules(sid):
        result = execute(sid, "state_rules", {})
        return result if isinstance(result, dict) else dict(freezes=result, watches=[])

    def stop_writer(slot, *, only_if_empty=False):
        freezer = getattr(slot, "_freezer", None)
        if freezer is None:
            return
        with freezer._lock, slot._lock:
            if slot._freezer is not freezer:
                return
            remaining = freezer.list_rules()
            if only_if_empty and (remaining["freezes"] or remaining["watches"]):
                return
            slot._freezer = None
        freezer.close()

    def panic():
        frozen = 0
        unwatched = 0
        count = len(arms)
        arms.clear()
        buckets.clear()
        failed = []
        for sid, slot in slots().items():
            try:
                active = rules(sid)
                for rule in active.get("freezes", []):
                    execute(sid, "state_unfreeze", {"rule_id": rule["rule_id"]})
                    frozen += 1
                for rule in active.get("watches", []):
                    execute(sid, "state_unwatch", {"rule_id": rule["rule_id"]})
                    unwatched += 1
                # Closing a writer releases its worker; no memory assignment occurs here.
                stop_writer(slot)
                owned_freezes.pop(sid, None)
                owned_watches.pop(sid, None)
            except (HttpJsonError, MemoryBackendError, OSError, RuntimeError) as exc:
                failed.append(dict(target=sid, error=type(exc).__name__))
        if failed:
            engine.audit_ledger.append("trainer_panic_incomplete", dict(failed=failed))
            raise HttpJsonError(503, "panic_incomplete")
        result = dict(unfrozen_count=frozen, unwatched_count=unwatched, disarmed_count=count)
        workbench.publish_event("trainer", dict(kind="panic", **result))
        return result

    def release_target(sid):
        with lock:
            for operation, owned in (("state_unfreeze", owned_freezes), ("state_unwatch", owned_watches)):
                record = owned.get(sid)
                if record is not None:
                    slot, ids = record
                    if slots().get(sid) is slot:
                        for rid in ids:
                            if operation == "state_unwatch" and ids[rid] is not None:
                                freezer = getattr(slot, "_freezer", None)
                                if freezer is None or freezer._watches.get(rid) is not ids[rid]:
                                    continue
                            execute(sid, operation, {"rule_id": rid})
                        stop_writer(slot, only_if_empty=True)
                    owned.pop(sid)
            arms.pop(sid, None)
            buckets.pop(sid, None)

    def stop():
        nonlocal closed
        with lock:
            if closed:
                return
            closed = True
            arms.clear()
            buckets.clear()
            errors = []
            for sid in set(owned_freezes) | set(owned_watches):
                try:
                    release_target(sid)
                except Exception as exc:
                    errors.append(exc)
            owned_freezes.clear()
            owned_watches.clear()
            if errors:
                raise ExceptionGroup("Trainer writer cleanup failed", errors)

    def export_path(filename):
        if (not isinstance(filename, str) or len(filename) > 200 or ".." in filename
                or not re.fullmatch(r"[A-Za-z0-9._-]+\.jct\.json", filename)):
            raise HttpJsonError(403, "path_forbidden")
        home = Path(engine.kernel.home).resolve()
        root = home / "exports"
        path = root / filename
        if root.is_symlink() or root.is_junction() or path.is_symlink() or path.is_junction():
            raise HttpJsonError(403, "path_forbidden")
        if root.resolve() != root or path.resolve().parent != root:
            raise HttpJsonError(403, "path_forbidden")
        root.mkdir(exist_ok=True)
        return path

    def dispatch(request, action, body, query):
        if action == "panic":
            return panic()
        if action == "disarm":
            if "target" in body:
                sid, _ = resolve(body["target"])
                arms.pop(sid, None)
            else:
                arms.clear()
            return dict(disarmed=True)
        if action == "jct/files":
            root = Path(engine.kernel.home) / "exports"
            return dict(files=[p.name for p in sorted(root.glob("*.jct.json"))
                               if not p.is_symlink() and not p.is_junction()][:200]
                        if root.is_dir() and not root.is_symlink() and not root.is_junction() else [])
        if action in ("jct/export", "jct/import"):
            path = export_path(body.get("filename"))
            if action == "jct/export":
                if path.exists():
                    raise HttpJsonError(409, "export_exists")
                author, notes = body.get("author", ""), body.get("notes", "")
                if not isinstance(author, str) or not isinstance(notes, str) or max(len(author), len(notes)) > 2048:
                    raise HttpJsonError(400, "invalid_metadata")
                result = engine.export_jct_file(text(body.get("app_name")), path, author=author, notes=notes)
            else:
                confidence, save = body.get("min_confidence", .65), body.get("save", True)
                if type(confidence) not in (int, float) or not math.isfinite(confidence) or not 0 <= confidence <= 1 or type(save) is not bool:
                    raise HttpJsonError(400, "invalid_import_options")
                repo, slot = None, None
                if "rebind_repo" in body:
                    relative = Path(text(body["rebind_repo"]))
                    root = Path(engine.kernel.home).resolve()
                    repo = (root / relative).resolve()
                    if ".." in relative.parts or not repo.is_relative_to(root) or not repo.is_dir():
                        raise HttpJsonError(403, "path_forbidden")
                if "rebind_slot" in body:
                    sid, slot = resolve(body["rebind_slot"])
                    if sid not in engine.state_slots:
                        raise HttpJsonError(400, "local_slot_required")
                if repo is not None and slot is not None:
                    raise HttpJsonError(400, "one_rebind_target_required")
                result = engine.import_jct_file(path, app_name=text(body["app_name"]) if "app_name" in body else None,
                                                rebind_repo=repo, rebind_slot=slot, min_confidence=confidence, save=save)
            return _redact({k: v for k, v in result.items() if k != "output_path"})
        if action == "rules":
            target = query.get("target", [None])[0]
            ids = [resolve(target)[0]] if target is not None else list(slots())
            active = {sid: rules(sid) for sid in ids}
            freezes = [dict(rule, target=sid) for sid, result in active.items() for rule in result.get("freezes", [])]
            return dict(rules=freezes, freezes=freezes,
                        watches=[dict(rule, target=sid) for sid, result in active.items() for rule in result.get("watches", [])])
        if action == "history":
            sid, slot = resolve(query.get("target", [None])[0])
            if getattr(slot, "slot_type", "") != "native":
                return dict(supported=False, undo=[], redo=[])
            with slot._lock:
                return dict(supported=True, rev=slot.rev,
                            **{name: [dict(path=item[0], source=item[3]) for item in list(stack)[-128:]]
                               for name, stack in (("undo", slot._undo), ("redo", slot._redo))})
        sid, slot = resolve(body.get("target"))
        if action == "arm":
            token = secrets.token_hex(16)
            arms[sid] = dict(token=token, expires=time.monotonic() + 60, slot=slot)
            workbench.publish_event("trainer", dict(kind="armed", target=sid, expires_in=60))
            return dict(arm_token=token, target=sid, expires_in=60)
        if action == "toggle-writable":
            if type(body.get("writable")) is not bool or body.get("confirm") != sid:
                raise HttpJsonError(400, "confirmation_required")
            if getattr(slot, "slot_type", "") != "native":
                raise HttpJsonError(400, "native_slot_required")
            slot.inspect_only = not body["writable"]
            return dict(target=sid, inspect_only=slot.inspect_only)
        sid, slot = authorize(request, sid)
        params = {k: v for k, v in body.items() if k != "target"}
        if "expected_rev" in params and type(params["expected_rev"]) is not int:
            raise HttpJsonError(400, "invalid_expected_rev")
        if action == "mutate":
            path = text(body.get("path"))
            kind = params.pop("value_type", None)
            if kind is not None:
                if not isinstance(kind, str) or not re.fullmatch(r"[iu](8|16|32|64)|f32|f64|ruby_fixnum|v8_smi|bytes:[1-9][0-9]*", kind):
                    raise HttpJsonError(400, "invalid_value_type")
                if getattr(slot, "slot_type", "") == "native" and path in slot.table["entries"]:
                    if slot.inspect(path)["value_type"] != kind:
                        raise HttpJsonError(400, "value_type_mismatch")
                elif ":" not in path:
                    params["path"] = path + ":" + kind
                elif not path.endswith(":" + kind):
                    raise HttpJsonError(400, "value_type_mismatch")
            if type(params.get("dry_run", False)) is not bool:
                raise HttpJsonError(400, "invalid_dry_run")
            if "value" not in params:
                raise HttpJsonError(400, "value_required")
        if action == "freeze":
            if "rule_id" in params:
                text(params["rule_id"])
            interval = params.get("interval_ms", 500)
            if type(interval) is not int or not 1 <= interval <= 60000:
                raise HttpJsonError(400, "invalid_interval_ms")
            text(params.get("path"))
            if "value" not in params:
                raise HttpJsonError(400, "value_required")
            existing = {key: rules(key).get("freezes", []) for key in slots()}
            if len(existing[sid]) >= 32 or sum(map(len, existing.values())) >= 128:
                raise HttpJsonError(429, "freeze_limit")
        if action == "unfreeze":
            text(params.get("rule_id"))
        if action == "watch":
            if sid in engine.state_slots and not callable(getattr(slot, "watch", None)):
                raise HttpJsonError(400, "watch_unavailable")
            text(params.get("watch_path"))
            if params.get("op") not in ("eq", "ne", "lt", "le", "gt", "ge") or "threshold" not in params:
                raise HttpJsonError(400, "invalid_condition")
            interval, cooldown, maximum = params.get("interval_ms", 500), params.get("cooldown_sec", 0), params.get("max_triggers")
            if type(interval) is not int or not 1 <= interval <= 60000:
                raise HttpJsonError(400, "invalid_interval_ms")
            if type(cooldown) not in (int, float) or not math.isfinite(cooldown) or not 0 <= cooldown <= 86400:
                raise HttpJsonError(400, "invalid_cooldown_sec")
            if maximum is not None and (type(maximum) is not int or not 1 <= maximum <= 1000000):
                raise HttpJsonError(400, "invalid_max_triggers")
            for key in ("action_path", "action_command", "rule_id"):
                if key in params and (not isinstance(params[key], str) or len(params[key]) > 2048):
                    raise HttpJsonError(400, "invalid_" + key)
            if "action_args" in params and not isinstance(params["action_args"], dict):
                raise HttpJsonError(400, "invalid_action_args")
            existing = {key: rules(key).get("watches", []) for key in slots()}
            if len(existing[sid]) >= 32 or sum(map(len, existing.values())) >= 128:
                raise HttpJsonError(429, "watch_limit")
        if action == "unwatch":
            text(params.get("rule_id"))
        # Rule declarations have separate 32/128 bounds; value/history writes use the bucket.
        if action in ("mutate", "undo", "redo", "commit", "watch", "unwatch"):
            now = time.monotonic()
            tokens, updated = buckets.get(sid, (20.0, now))
            tokens = min(20.0, tokens + (now - updated) * 20)
            if tokens < 1:
                buckets[sid] = (tokens, now)
                raise HttpJsonError(429, "rate_limited")
            buckets[sid] = (tokens - 1, now)
        result = execute(sid, "state_" + action, params)
        if action == "freeze":
            owned_freezes.setdefault(sid, (slot, set()))[1].add(result["rule"]["rule_id"])
        if action == "unfreeze" and sid in owned_freezes:
            owned_freezes[sid][1].discard(params["rule_id"])
        if action == "watch":
            rid = result["rule"]["rule_id"]
            freezer = getattr(slot, "_freezer", None)
            if sid not in owned_watches or owned_watches[sid][0] is not slot:
                owned_watches[sid] = (slot, {})
            owned_watches[sid][1][rid] = freezer._watches.get(rid) if freezer else None
        if action == "unwatch" and sid in owned_watches:
            owned_watches[sid][1].pop(params["rule_id"], None)
        if action == "mutate":
            result = {**result, **(result.get("diff") or {})}
        return result

    allowed = {"arm": {"target"}, "disarm": {"target"}, "toggle-writable": {"target", "writable", "confirm"},
               "mutate": {"target", "path", "value", "value_type", "expected_rev", "dry_run"},
               "undo": {"target", "expected_rev"}, "redo": {"target", "expected_rev"}, "commit": {"target", "expected_rev"},
               "freeze": {"target", "path", "value", "interval_ms", "rule_id"}, "unfreeze": {"target", "rule_id"},
               "watch": {"target", "watch_path", "op", "threshold", "action_path", "action_value", "action_command", "action_args", "interval_ms", "cooldown_sec", "max_triggers", "rule_id"},
               "unwatch": {"target", "rule_id"},
               "panic": set(), "rules": set(), "history": set(), "jct/files": set(),
               "jct/export": {"app_name", "filename", "author", "notes"}, "jct/import": {"filename", "app_name", "rebind_repo", "rebind_slot", "min_confidence", "save"}}

    def handle(request):
        parsed = urlsplit(request.path)
        action = parsed.path.removeprefix("/api/trainer/write/")
        body = {} if request.command == "GET" else read_json_body(request)
        if body.keys() - allowed[action]:
            raise HttpJsonError(400, "unknown_field")
        try:
            with lock:
                if closed:
                    raise HttpJsonError(503, "trainer_write_stopped")
                owner = getattr(workbench, "cdp_owner", None)
                if owner and action == "arm" and request.token_role == "admin":
                    with engine.cdp_scope(owner):
                        return dispatch(request, action, body, parse_qs(parsed.query))
                result = dispatch(request, action, body, parse_qs(parsed.query))
                return result if action == "arm" else _redact(result)
        except HttpJsonError:
            raise
        except AntiCheatBlockedError:
            raise HttpJsonError(403, "anticheat_blocked") from None
        except RevisionConflictError:
            raise HttpJsonError(409, "rev_conflict") from None
        except PermissionError:
            raise HttpJsonError(403, "permission_denied") from None
        except (KeyError, FileNotFoundError):
            raise HttpJsonError(404, "not_found") from None
        except (ValueError, TypeError, MemoryBackendError):
            raise HttpJsonError(400, "invalid_write") from None

    # A capability record has no second frontend module or duplicate Memory panel.
    workbench._register(dict(id="trainer_write", title="Trainer writes", kind="capability"), "trainer_write")
    for action in allowed:
        workbench.register_api_route("GET" if action in ("rules", "history", "jct/files") else "POST",
                                    "/api/trainer/write/" + action, handle, plugin_name="trainer_write")
    workbench.register_stop_hook(stop, plugin_name="trainer_write")
    workbench._trainer_write_lock = lock
    workbench._trainer_local_revisions = local_revisions
    workbench._trainer_local_freeze_rules = local_freeze_rules
    workbench._trainer_write_authorize = authorize
    workbench._trainer_write_release = release_target
