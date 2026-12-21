"""Read-only JRP subscriptions. A single reader demultiplexes events and replies."""
from collections import deque
from contextlib import suppress
import json
import math
import socket
import threading
import time

from jizaihou.protocol.jrp import (
    JrpProtocolError, _MAX_LINE_BYTES, _redact_run, parse_json_bounded, parse_loopback_endpoint,
)
from jizaihou.protocol.run_events import EVENT_KINDS, TERMINAL_STATES


def _cursor(value):
    if (not isinstance(value, dict) or set(value) != {"epoch", "seq"}
            or not isinstance(value["epoch"], str) or not 0 < len(value["epoch"]) <= 128
            or type(value["seq"]) is not int or value["seq"] < 0):
        raise ValueError("Invalid run cursor")
    return value


class JrpRunSubscription:
    """Own exactly one loopback socket. Never reconnect, mutate, or respond to decisions."""

    def __init__(self, endpoint, run_id, *, after=None, auth_token=None, timeout=2):
        if (not isinstance(endpoint, str) or "/" in endpoint.split("://", 1)[-1]
                or any(c.isspace() or c in "?#@" for c in endpoint)):
            raise ValueError("Invalid loopback endpoint")
        address = parse_loopback_endpoint(endpoint)
        if not isinstance(run_id, str) or not run_id.strip() or len(run_id) > 128:
            raise ValueError("Invalid run ID")
        if auth_token is not None and (not isinstance(auth_token, str) or not 0 < len(auth_token) <= 4096):
            raise ValueError("Invalid authentication parameter")
        if after is not None:
            _cursor(after)
        if type(timeout) not in (int, float) or not math.isfinite(timeout) or timeout <= 0:
            raise ValueError("Invalid request timeout")
        self.run_id, self._token, self._timeout = run_id, auth_token, timeout
        self._condition = threading.Condition()
        self._rpc_lock = threading.RLock()
        self._counter = 0
        self._pending = self._reply = self._cursor = None
        self._covered = None
        self._closed = self._listening = False
        self._events = deque()
        self.terminal_event = {}
        self.last_response = None
        self._sock = socket.create_connection(address, timeout=timeout)
        self._reader = threading.Thread(target=self._receive, name="jrp-events", daemon=True)
        try:
            # One blocking reader survives individual request timeouts. Shutdown interrupts it.
            self._sock.settimeout(None)
            self._reader.start()
            self.initial = self.snapshot()
            cursor = self.initial["cursor"]
            # The cursor spans all jobs. A different job can advance it after this
            # job has finished, with no more notifications for this subscription.
            self.show_initial = (after is None or after == cursor or
                                 (self.initial["state"] in TERMINAL_STATES
                                  and after["epoch"] == cursor["epoch"] and after["seq"] < cursor["seq"]))
            self.complete_on_open = self.show_initial and self.initial["state"] in TERMINAL_STATES
            if self.complete_on_open:
                self.close()
                return
            self._cursor = dict(cursor if self.show_initial else after)
            self._request("jrp.listen", dict(run_id=run_id, after=self._cursor), timeout)
        except BaseException:
            self.close()
            raise

    def _request(self, method, params, timeout):
        with self._rpc_lock:
            deadline = time.monotonic() + timeout
            with self._condition:
                if self._closed:
                    raise ConnectionError("Subscription closed")
                self._counter += 1
                self._pending, self._reply = (self._counter, method), None
                request = dict(jsonrpc="2.0", id=self._counter, method=method, params=params)
                if self._token is not None:
                    request["auth_token"] = self._token
            try:
                self._sock.sendall((json.dumps(request) + "\n").encode("utf-8"))
                with self._condition:
                    if not self._condition.wait_for(lambda: self._reply is not None or self._closed,
                                                    max(0, deadline - time.monotonic())):
                        raise TimeoutError("JRP reply timed out")
                    if self._reply is None:
                        raise ConnectionError("Subscription closed")
                    if "error" in self._reply:
                        raise JrpProtocolError(-32603, "JRP request rejected")
                    return self._reply["result"]
            finally:
                with self._condition:
                    self._pending = self._reply = None

    def _receive(self):
        try:
            with self._sock.makefile("rb") as stream:
                while raw := stream.readline(_MAX_LINE_BYTES + 1):
                    if len(raw) > _MAX_LINE_BYTES or not raw.endswith(b"\n"):
                        break
                    frame = parse_json_bounded(raw)
                    if not isinstance(frame, dict) or frame.get("jsonrpc") != "2.0":
                        break
                    with self._condition:
                        if self._closed:
                            break
                        if frame.get("method") == "jrp.event" and "id" not in frame:
                            if not self._listening or len(raw) > 65536:
                                break
                            self._enqueue(_redact_run(frame.get("params"), self._token))
                        elif (self._pending and "method" not in frame and type(frame.get("id")) is int
                              and frame["id"] == self._pending[0] and self._reply is None):
                            if "error" in frame:
                                self._reply = {"error": True}
                            else:
                                result = frame.get("result")
                                if not isinstance(result, dict):
                                    break
                                if self._pending[1] == "jrp.listen":
                                    if _cursor(result.get("cursor")) != self._cursor:
                                        break
                                    self._listening = True
                                self._reply = {"result": _redact_run(result, self._token)}
                        self._condition.notify_all()
        except (OSError, ValueError, RecursionError, TypeError):
            # No peer-controlled data or credentials in the terminal status.
            return
        finally:
            self._shutdown()

    def _enqueue(self, event):
        if (not isinstance(event, dict) or event.get("run_id") != self.run_id
                or event.get("kind") not in EVENT_KINDS):
            raise ValueError("Invalid run event")
        cursor = _cursor(event.get("cursor"))
        if event["kind"] != "resync_required" and (
                cursor["epoch"] != self._cursor["epoch"] or cursor["seq"] <= self._cursor["seq"]):
            raise ValueError("Invalid event order")
        # The subscription supplies notifications. Only a correlated snapshot RPC
        # can supply a card or decision details.
        event = {key: event[key] for key in ("kind", "run_id", "stage", "state", "attempt", "revision", "cursor")
                 if key in event}
        self._cursor = dict(cursor)
        self.last_response = time.monotonic()
        if (self._covered and cursor["epoch"] == self._covered["epoch"]
                and cursor["seq"] <= self._covered["seq"]):
            return
        if event.get("state") in TERMINAL_STATES and not self.terminal_event:
            self.terminal_event.update(event)
        if len(self._events) >= 128:
            # Slow consumers get an explicit resync, never a silently truncated history.
            self._events.clear()
            self._events.append(dict(kind="resync_required", run_id=self.run_id, cursor=cursor))
            if not self.terminal_event:
                return
        self._events.append(event)

    def snapshot(self):
        snap = self._request("jrp.snapshot", {"run_id": self.run_id}, self._timeout)
        if snap.get("run_id") != self.run_id or not isinstance(snap.get("state"), str):
            raise JrpProtocolError(-32603, "Invalid run snapshot")
        _cursor(snap.get("cursor"))
        self.last_response = time.monotonic()
        return snap

    @property
    def has_events(self):
        with self._condition:
            return bool(self._events)

    def next_event(self, *, timeout=None):
        with self._condition:
            self._condition.wait_for(lambda: self._events or self._closed, timeout)
            if not self._events:
                return None
            event = self._events[0]
            if event["kind"] != "resync_required" or self._closed:
                return self._events.popleft()
        # Leave the marker queued until a snapshot actually arrives. The pusher
        # can still be sending older notifications after the RPC completes.
        try:
            snap = self.snapshot()
        except OSError:
            with self._condition:
                if not self.terminal_event:
                    raise
                # Final push arrived before the source shut down. Return the
                # gap marker, then let the consumer read the confirmed tail.
                return self._events.popleft()
        with self._condition:
            self._covered = dict(snap["cursor"])
            if self._events and self._events[0] is event:
                self._events.popleft()
            while self._events:
                head = self._events[0]["cursor"]
                if head["epoch"] != self._covered["epoch"] or head["seq"] > self._covered["seq"]:
                    break
                self._events.popleft()
        return dict(event, snapshot=snap, cursor=snap["cursor"])

    def drain(self, limit=100):
        result = []
        for _ in range(limit):
            event = self.next_event(timeout=0)
            if event is None:
                break
            result.append(event)
            if event["kind"] == "resync_required":
                break
        return result

    def poll_open(self):
        return not self._closed and not self.terminal_event

    def probe(self, timeout_s):
        if not self._rpc_lock.acquire(blocking=False):
            return "busy"
        try:
            result = self._request("jrp.handshake", {}, timeout_s)
            if (result.get("protocol") != "JRP" or not isinstance(result.get("methods"), list)
                    or "jrp.listen" not in result["methods"]):
                return "closed"
            return "ok"
        except TimeoutError:
            return "timeout"
        except (OSError, JrpProtocolError):
            return "closed"
        finally:
            self._rpc_lock.release()

    def _shutdown(self):
        with self._condition:
            if self._closed:
                return
            self._closed = True
            self._token = None
            self._condition.notify_all()
        with suppress(OSError):  # Shutdown races peer EOF.
            self._sock.shutdown(socket.SHUT_RDWR)
        self._sock.close()

    def close(self):
        self._shutdown()
        if self._reader.ident is not None and self._reader is not threading.current_thread():
            self._reader.join(timeout=2)
