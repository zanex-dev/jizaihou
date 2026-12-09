"""Engine mode summary and bounded external-change notifications."""
from collections import deque
import threading

from jizaihou.bridges.web_ui import _redact


def register_daemon_plugin(workbench):
    engine = workbench.engine
    stopped = threading.Event()
    recent = deque(maxlen=32)

    def snapshot():
        if workbench.engine_mode == "attached_daemon":
            return engine.state_slots
        # Poll cached revision counters without waiting for a potentially slow slot probe.
        return {sid: dict(rev=vars(slot).get("_rev")) for sid, slot in tuple(engine.state_slots.items())}

    previous = snapshot()

    def status(request):
        return _redact(dict(mode=workbench.engine_mode, mcp_attached=workbench.engine_mode == "with_mcp",
                            slot_count=len(snapshot()), recent_changes=list(recent)))

    def poll():
        nonlocal previous
        while not stopped.wait(0.25):
            try:
                current = snapshot()
                changes = [dict(kind="slot_attached", slot_id=sid) for sid in current.keys() - previous.keys()]
                changes += [dict(kind="slot_detached", slot_id=sid) for sid in previous.keys() - current.keys()]
                changes += [dict(kind="rev_bumped", slot_id=sid, conflict_source="external", current_rev=current[sid]["rev"])
                            for sid in current.keys() & previous.keys() if current[sid]["rev"] != previous[sid]["rev"]]
                previous = current
                if workbench.engine_mode == "attached_daemon":
                    for frame in engine.poll_web_events():
                        workbench.publish_event(frame["topic"], frame["payload"])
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
