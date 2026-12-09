"""Armed trainer operations through the engine's policy, audit and WAL paths."""
from collections import deque
import hmac
from pathlib import Path
import re
import secrets
import threading
import time
from urllib.parse import parse_qs, urlsplit

from jizaihou.backends.win32_memory import AntiCheatBlockedError, MemoryBackendError
from jizaihou.bridges.web_ui import HttpJsonError, _redact, read_json_body
from jizaihou.core.contracts import ActionIntent, ChannelTier
from jizaihou.security.taint_gate import CapabilityScope
from jizaihou.state.live_slot import RevisionConflictError


def register_trainer_write_plugin(workbench):
    engine = workbench.engine
    lock = threading.RLock()
    local_revisions = deque(maxlen=128)
    local_freeze_rules = deque(maxlen=128)
    arms, buckets, owned_freezes = {}, {}, {}
    closed = False

    def text(value):
        if not isinstance(value, str) or not value.strip() or len(value) > 2048:
            raise HttpJsonError(400, "invalid_text")
        return value.strip()

    def slots():
        with engine._provider_lock:
            return dict(engine.state_slots)

    def resolve(target):
        target = text(target)
        mounted = slots()
        handle = engine.get_target(target)
        sid = target if target in mounted else handle.slot_id if handle else target
        if sid not in mounted:
            raise HttpJsonError(404, "slot_not_found")
        return sid, mounted[sid]

    def execute(sid, operation, params):
        slot = engine.state_slots.get(sid)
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
        if operation == "state_freeze":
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
        if getattr(slot, "inspect_only", False):
            raise HttpJsonError(403, "readonly_slot")
        return sid, slot

    def rules(sid):
        result = execute(sid, "state_rules", {})
        return result.get("freezes", []) if isinstance(result, dict) else result

    def stop_writer(slot, *, only_if_empty=False):
        freezer = slot._freezer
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
        for sid, slot in slots().items():
            for rule in rules(sid):
                execute(sid, "state_unfreeze", {"rule_id": rule["rule_id"]})
                frozen += 1
            # Closing a writer releases its worker; no memory assignment occurs here.
            stop_writer(slot)
        count = len(arms)
        arms.clear()
        buckets.clear()
        owned_freezes.clear()
        result = dict(unfrozen_count=frozen, disarmed_count=count)
        workbench.publish_event("trainer", dict(kind="panic", **result))
        return result

    def stop():
        nonlocal closed
        with lock:
            if closed:
                return
            closed = True
            arms.clear()
            buckets.clear()
            errors = []
            for sid, (slot, ids) in owned_freezes.items():
                try:
                    if slots().get(sid) is not slot:
                        continue
                    for rid in ids:
                        execute(sid, "state_unfreeze", {"rule_id": rid})
                    stop_writer(slot, only_if_empty=True)
                except Exception as exc:
                    errors.append(exc)
            owned_freezes.clear()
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
                result = engine.export_jct_file(text(body.get("app_name")), path)
            else:
                result = engine.import_jct_file(path, app_name=text(body["app_name"]) if "app_name" in body else None)
            return _redact({k: v for k, v in result.items() if k != "output_path"})
        if action == "rules":
            target = query.get("target", [None])[0]
            ids = [resolve(target)[0]] if target is not None else list(slots())
            return dict(rules=[dict(rule, target=sid) for sid in ids for rule in rules(sid)])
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
        if action == "mutate":
            path = text(body.get("path"))
            kind = params.pop("value_type", None)
            if kind is not None:
                if not isinstance(kind, str) or not re.fullmatch(r"[iu](8|16|32|64)|f32|f64|bytes:[1-9][0-9]*", kind):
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
            if "expected_rev" in params and type(params["expected_rev"]) is not int:
                raise HttpJsonError(400, "invalid_expected_rev")
            if "value" not in params:
                raise HttpJsonError(400, "value_required")
        if action == "freeze":
            interval = params.get("interval_ms", 500)
            if type(interval) is not int or not 1 <= interval <= 60000:
                raise HttpJsonError(400, "invalid_interval_ms")
            text(params.get("path"))
            if "value" not in params:
                raise HttpJsonError(400, "value_required")
            existing = {key: rules(key) for key in slots()}
            if len(existing[sid]) >= 32 or sum(map(len, existing.values())) >= 128:
                raise HttpJsonError(429, "freeze_limit")
        if action == "unfreeze":
            text(params.get("rule_id"))
        # Rule declarations have separate 32/128 bounds; value/history writes use the bucket.
        if action in ("mutate", "undo", "redo", "commit"):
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
        if action == "mutate":
            result = {**result, **(result.get("diff") or {})}
        return result

    allowed = {"arm": {"target"}, "disarm": {"target"}, "toggle-writable": {"target", "writable", "confirm"},
               "mutate": {"target", "path", "value", "value_type", "expected_rev", "dry_run"},
               "undo": {"target"}, "redo": {"target"}, "commit": {"target"},
               "freeze": {"target", "path", "value", "interval_ms"}, "unfreeze": {"target", "rule_id"},
               "panic": set(), "rules": set(), "history": set(), "jct/files": set(),
               "jct/export": {"app_name", "filename"}, "jct/import": {"filename", "app_name"}}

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
