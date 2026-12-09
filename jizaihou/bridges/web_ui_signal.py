"""Optional read-only signal diagnostics and bounded log streaming."""

from collections import deque
import logging
from pathlib import Path
import re
import threading
import time
from urllib.parse import parse_qs, urlsplit

from jizaihou.bridges.web_ui import HttpJsonError, read_json_body, send_json
from jizaihou.signal.sanitizer import SignalSanitizer
from jizaihou.signal.sources import FileTailSource


def register_signal_plugin(workbench):
    engine = workbench.engine
    sessions = {}
    lock = threading.RLock()
    wake, closed = threading.Event(), threading.Event()
    worker = None
    sanitizer = SignalSanitizer(strip_ansi=True)

    def options(body, snapshot=False):
        allowed = {"pid", "log_paths", "target_id", "roi_hwnd", "roi", "roi_lang",
                   "from_end", "enable_recommended", "top_k"}
        allowed |= {"duration_ms", "duration_sec", "interval_ms"} if snapshot else {"poll_interval_ms"}
        if body.keys() - allowed:
            raise HttpJsonError(400, "unknown_field")
        result = {k: v for k, v in body.items() if k in allowed - {"target_id", "poll_interval_ms", "duration_ms"}}
        for name in ("from_end", "enable_recommended"):
            if name in result and type(result[name]) is not bool:
                raise HttpJsonError(400, "invalid_" + name)
        if "top_k" in result and (type(result["top_k"]) is not int or not 0 <= result["top_k"] <= 20):
            raise HttpJsonError(400, "invalid_top_k")
        roi = result.get("roi")
        if roi is not None:
            if (not isinstance(roi, list) or len(roi) != 4 or any(type(v) is not int for v in roi)
                    or roi[2] <= 0 or roi[3] <= 0):
                raise HttpJsonError(400, "invalid_roi")
            result["roi"] = tuple(roi)
        if "roi_lang" in result and not isinstance(result["roi_lang"], str):
            raise HttpJsonError(400, "invalid_roi_lang")
        paths = body.get("log_paths", [])
        if not isinstance(paths, list) or len(paths) > 4 or any(not isinstance(p, str) or not p for p in paths):
            raise HttpJsonError(400, "invalid_log_paths")
        try:
            for path in paths:
                if not Path(path).is_file():
                    raise ValueError("regular log required")
                with FileTailSource(path) as probe:
                    probe.poll(0)
                    if probe.capability_status()["status"] != "active":
                        raise ValueError("unreadable log")
        except (OSError, ValueError):
            raise HttpJsonError(400, "invalid_log_paths") from None
        result["log_paths"] = paths
        target_id = body.get("target_id")
        if target_id is not None:
            if not isinstance(target_id, str) or not target_id.strip():
                raise HttpJsonError(400, "invalid_target_id")
            target = engine.get_target(target_id)
            if target is None:
                raise HttpJsonError(400, "invalid_target_id")
            if result.get("pid") is None:
                result["pid"] = target.pid
            if result.get("roi_hwnd") is None:
                result["roi_hwnd"] = target.hwnd
        for name in ("pid", "roi_hwnd"):
            value = result.get(name)
            if value is not None and (type(value) is not int or value <= 0):
                raise HttpJsonError(400, "invalid_" + name)
        if result.get("pid") is None and not paths and result.get("roi_hwnd") is None:
            raise HttpJsonError(400, "missing_source")
        if snapshot:
            if "duration_ms" in body:
                value = body["duration_ms"]
                if "duration_sec" in body or (value is not None and (type(value) is not int or not 0 <= value <= 10000)):
                    raise HttpJsonError(400, "invalid_duration_ms")
                result["duration_sec"] = (value or 0) / 1000
            duration = result.get("duration_sec", 0)
            interval = result.get("interval_ms", 100)
            if type(duration) not in (int, float) or not 0 <= duration <= 10:
                raise HttpJsonError(400, "invalid_duration_sec")
            if type(interval) is not int or not 50 <= interval <= 5000:
                raise HttpJsonError(400, "invalid_interval_ms")
        return result

    def summary(record, include_logs=False):
        data = {**record["meta"], "recent_logs_count": len(record["logs"])}
        if include_logs:
            data.update(recent_logs=list(record["logs"]), recent_facts=list(record["facts"]))
        return data

    def close_session(sid):
        record = sessions.pop(sid, None)
        if record is None:
            raise HttpJsonError(404, "session_not_found")
        try:
            engine.close_signal_session(sid)
        finally:
            for tail in record["tails"]:
                tail.close()
            wake.set()
            workbench.publish_event("signal", {"kind": "session_closed", "session_id": sid, "ts": int(time.time() * 1000)})

    def poll(sid):
        with lock:
            record = sessions.get(sid)
            if record is None or closed.is_set():
                raise HttpJsonError(404, "session_not_found")
            fact = engine.poll_signal_session(sid)
            ts = int(time.time() * 1000)
            frame = {"kind": "fact", "session_id": sid, "ts": ts, "fact": fact}
            logs = []
            for tail in record["tails"]:
                record["pending"].extend(tail.poll(ts))
            for _ in range(min(50, len(record["pending"]))):
                event = record["pending"].popleft()
                text = sanitizer.sanitize_text(event.raw_line)[:512]
                level = re.search(r"\b(ERROR|WARN(?:ING)?|FATAL|CRITICAL|DEBUG|INFO)\b", text, re.I)
                logs.append({"source": sanitizer.sanitize_text(event.stream), "text": text,
                             "level": level[0].upper() if level else "INFO"})
            record["meta"].update(last_fact=fact, poll_count=record["meta"]["poll_count"] + 1)
            record["facts"].append(frame)
            record["logs"].extend({**line, "ts": ts} for line in logs)
            record["due"] = time.monotonic() + record["meta"]["poll_interval_ms"] / 1000
            workbench.publish_event("signal", frame)
            for line in logs:
                workbench.publish_event("signal", {"kind": "log", "session_id": sid, "ts": ts, "line": line})
            return {"session_id": sid, "fact": fact, "logs": logs}

    def run():
        nonlocal worker
        while True:
            with lock:
                if closed.is_set() or not sessions:
                    worker = None
                    return
                wake.clear()
                now = time.monotonic()
                due = [sid for sid, r in sessions.items() if r["due"] <= now]
            subscribed = workbench.has_subscribers("signal")
            for sid in due:
                with lock:
                    if sid not in sessions or closed.is_set():
                        continue
                    if not subscribed:
                        sessions[sid]["due"] = now + sessions[sid]["meta"]["poll_interval_ms"] / 1000
                        continue
                    try:
                        poll(sid)
                    except Exception:
                        logging.getLogger(__name__).error("Signal polling failed; closing session")
                        try:
                            close_session(sid)
                        except Exception:
                            logging.getLogger(__name__).error("Signal session cleanup failed")
            with lock:
                timeout = max(0, min((r["due"] for r in sessions.values()), default=now) - time.monotonic())
            wake.wait(timeout)

    def stop():
        closed.set()
        wake.set()
        with lock:
            thread = worker
            for sid in list(sessions):
                try:
                    close_session(sid)
                except Exception:
                    logging.getLogger(__name__).error("Signal session cleanup failed")
        if thread is not None:
            thread.join(timeout=2.0)

    def handle(request):
        nonlocal worker
        parsed = urlsplit(request.path)
        query = parse_qs(parsed.query)
        body = {} if request.command == "GET" else read_json_body(request)
        with lock:
            if closed.is_set():
                raise HttpJsonError(503, "signal_stopped")
            if parsed.path == "/api/signal/snapshot":
                kwargs = options(body, snapshot=True)
            elif request.command == "GET":
                sid = query.get("id", [None])[0]
                if sid is None:
                    return {"sessions": [summary(r) for r in sessions.values()]}
                if sid not in sessions:
                    raise HttpJsonError(404, "session_not_found")
                return summary(sessions[sid], query.get("include_logs") == ["1"])
            elif parsed.path.endswith("/poll") or parsed.path.endswith("/close") or request.command == "DELETE":
                sid = body.get("session_id", query.get("id", [None])[0])
                if not isinstance(sid, str) or not sid:
                    raise HttpJsonError(400, "invalid_session_id")
                if parsed.path.endswith("/poll"):
                    return poll(sid)
                close_session(sid)
                return {"session_id": sid, "closed": True}
            else:
                interval = body.get("poll_interval_ms", 500)
                if type(interval) is not int or not 250 <= interval <= 5000:
                    raise HttpJsonError(400, "invalid_poll_interval_ms")
                if len(sessions) >= 8:
                    raise HttpJsonError(429, "session_limit")
                kwargs = options(body)
                tails = []
                sid = None
                try:
                    for path in kwargs["log_paths"]:
                        tail = FileTailSource(path, stream=path, from_end=True, max_read_bytes=32768, sanitizer=sanitizer)
                        tails.append(tail)
                        tail.poll(0)
                    sid = engine.open_signal_session(**kwargs)
                    sessions[sid] = {"meta": {"session_id": sid, "pid": kwargs.get("pid"), "log_paths": kwargs["log_paths"],
                                             "target_id": body.get("target_id"), "poll_interval_ms": interval,
                                             "created_at": int(time.time() * 1000), "poll_count": 0, "last_fact": None},
                                     "tails": tails, "facts": deque(maxlen=64), "logs": deque(maxlen=200), "pending": deque(maxlen=200),
                                     "due": time.monotonic() + interval / 1000}
                    if worker is None:
                        worker = threading.Thread(target=run, daemon=True, name="jizai-signal-poll")
                        worker.start()
                    wake.set()
                except BaseException:
                    try:
                        if sid is not None:
                            sessions.pop(sid, None)
                            engine.close_signal_session(sid)
                    finally:
                        for tail in tails:
                            tail.close()
                    raise
                send_json(request, 201, summary(sessions[sid]))
                return
        return engine.signal_snapshot(**kwargs)

    workbench.register_ui_plugin("signal", title="Signal", module_url="/plugins/signal.js", order=20,
                                 icon="signal", popouts=[{"id": "signal-stream", "title": "Signal Log Stream"}], plugin_name="signal")
    for method, path in (("POST", "/api/signal/snapshot"), ("GET", "/api/signal/sessions"),
                         ("POST", "/api/signal/sessions"), ("POST", "/api/signal/sessions/poll"),
                         ("POST", "/api/signal/sessions/close"), ("DELETE", "/api/signal/sessions")):
        workbench.register_api_route(method, path, handle, plugin_name="signal")
    workbench.register_stop_hook(stop, plugin_name="signal")
