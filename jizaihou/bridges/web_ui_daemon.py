"""Engine mode summary and bounded external-change notifications."""
from collections import deque
from contextlib import nullcontext
import json
import threading

from jizaihou.bridges.web_ui import _redact


def register_daemon_plugin(workbench):
    engine = workbench.engine
    stopped = threading.Event()
    recent = deque(maxlen=32)
    revision_lock = getattr(workbench, "_trainer_write_lock", threading.RLock())
    local_revisions = getattr(workbench, "_trainer_local_revisions", deque(maxlen=128))
    local_freeze_rules = getattr(workbench, "_trainer_local_freeze_rules", ())

    def snapshot():
        if workbench.engine_mode == "attached_daemon":
            return engine.state_slots
        # Poll cached revision counters without waiting for a potentially slow slot probe.
        current = {}
        for sid, slot in tuple(engine.state_slots.items()):
            rules = {rid for key, owner, rid in local_freeze_rules if key == sid and owner is slot}
            freezer = vars(slot).get("_freezer") if rules else None
            # A freezer holds this lock through both mutation and its audit event.
            with freezer._lock if freezer is not None else nullcontext():
                own = set()
                if rules:
                    hub = engine.kernel.storage
                    with hub._lock:
                        rows = hub._conn.execute("SELECT payload_json FROM audit_events WHERE "
                            "event_type='state_freezer_mutate' ORDER BY seq DESC LIMIT 128").fetchall()
                    for row in rows:
                        event = json.loads(row[0])
                        if event.get("slot_id") == sid and event.get("rule_instance_id") in rules and event.get("ok"):
                            own.add(event.get("rev"))
                current[sid] = dict(rev=vars(slot).get("_rev"), local_revs=own)
        return current

    previous = snapshot()

    def status(request):
        return _redact(dict(mode=workbench.engine_mode, mcp_attached=workbench.engine_mode == "with_mcp",
                            slot_count=len(snapshot()), recent_changes=list(recent)))

    def poll():
        nonlocal previous
        while not stopped.wait(0.25):
            try:
                if workbench.engine_mode == "attached_daemon":
                    # The owner's per-client workbench knows which writes originated here.
                    for frame in engine.poll_web_events():
                        if frame["topic"] == "daemon":
                            recent.append(frame["payload"])
                        workbench.publish_event(frame["topic"], frame["payload"])
                    continue
                with revision_lock:
                    current = snapshot()
                    changes = [dict(kind="slot_attached", slot_id=sid) for sid in current.keys() - previous.keys()]
                    changes += [dict(kind="slot_detached", slot_id=sid) for sid in previous.keys() - current.keys()]
                    for sid in current.keys() & previous.keys():
                        before, after = previous[sid]["rev"], current[sid]["rev"]
                        if after == before:
                            continue
                        source = "external"
                        if type(before) is int and type(after) is int:
                            own = {rev for key, slot, rev in local_revisions
                                   if key == sid and slot is engine.state_slots.get(sid) and before < rev <= after}
                            own.update(rev for rev in current[sid]["local_revs"] if type(rev) is int and before < rev <= after)
                            if len(own) == after - before:
                                source = "workbench"
                        changes.append(dict(kind="rev_bumped", slot_id=sid, conflict_source=source, current_rev=after))
                    local_revisions.clear()
                    previous = current
                for change in changes:
                    recent.append(change)
                    workbench.publish_event("daemon", change)
                    workbench.publish_event("trainer", change)
            except (OSError, RuntimeError, ValueError) as exc:
                workbench.publish_event("daemon", dict(kind="connection_error", error=type(exc).__name__))

    def stop():
        stopped.set()
        worker.join()

    workbench.register_ui_plugin("daemon", title="共享引擎", module_url="/plugins/daemon.js",
                                 order=5, icon="引", plugin_name="daemon")
    workbench.register_api_route("GET", "/api/daemon/status", status, plugin_name="daemon")
    worker = threading.Thread(target=poll, name="jizai-ui-daemon-events", daemon=True)
    workbench._daemon_worker = worker
    if workbench.engine_mode != "standalone":
        workbench.register_stop_hook(stop, plugin_name="daemon")
        worker.start()
