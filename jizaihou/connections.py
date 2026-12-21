"""Owner-scoped monitoring of explicitly supplied transports. No dial or retry logic."""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass, field
import logging
import math
import secrets
import threading
import time
from typing import Protocol, runtime_checkable

_POLICY = "connection.keepalive.plan"
_log = logging.getLogger(__name__)


class ConnectionOwner:
    """Identity minted by the host, never by a tool argument."""
    reason = None


@runtime_checkable
class ConnectionTransport(Protocol):
    """One already-open transport. Only the adapter owns its wire format and reader."""

    def poll_open(self) -> bool:
        """Nonblocking check of existing state. Never connect or initiate a probe."""
        ...

    def probe(self, timeout_s: float) -> str:
        """Return ok, busy, timeout or closed for this connection only."""
        ...

    def close(self) -> None:
        """Interrupt outstanding I/O and release the transport. Safe to repeat."""
        ...


@dataclass(eq=False)
class Connection:
    owner: ConnectionOwner
    root: ConnectionTransport
    activity: float
    response: float
    cid: str = field(default_factory=lambda: secrets.token_hex(16))
    pending_until: float | None = None
    observed: float | None = None
    hold: float | None = None
    limit: float | None = None
    next_check: float = 0
    rtt: float | None = None
    missed_at: float | None = None
    hold_version: int = 0
    active: int = 0
    probing: bool = False

    @property
    def state(self):
        if self.pending_until is not None:
            return "pending"
        return "suspect" if self.missed_at is not None else "connected"

    def deadline(self):
        if self.pending_until is not None:
            return self.pending_until
        if self.hold is not None:
            return self.hold
        return min(self.activity + 300, self.limit or math.inf)

    def close(self):
        self.root.close()


class ConnectionManager:
    """Track one live connection per host-issued owner. The policy receives timing data only."""

    def __init__(self, kernel, *, clock=time.monotonic, background=True):
        self.kernel, self.clock = kernel, clock
        self._lock = threading.RLock()
        self._tasks: dict[ConnectionOwner, Connection] = {}
        self._workers = set()
        self._closed = threading.Event()
        self._timer = None
        self._background = background

    @property
    def available(self):
        return self.kernel.commands.get(_POLICY) is not None

    @staticmethod
    def _check(owner):
        if type(owner) is not ConnectionOwner:
            raise PermissionError("Missing connection owner")

    def _find(self, owner, cid):
        self._check(owner)
        task = self._tasks.get(owner)
        if task is None or not isinstance(cid, str) or task.cid != cid:
            raise PermissionError("Connection not owned or expired")
        return task

    def _snapshot(self, owner):
        c = self._tasks.get(owner)
        now = self.clock()
        return dict(state=c.state if c else "closed", connection_id=c.cid if c else None,
                    keepalive_available=self.available,
                    remaining_s=max(0, math.ceil(c.hold-now)) if c and c.hold else None,
                    last_response_age_s=max(0, int(now-c.response)) if c and c.pending_until is None else None,
                    rtt_ms=c.rtt if c else None, reason=owner.reason)

    def status(self, owner):
        self._check(owner)
        with self._lock:
            return self._snapshot(owner)

    def _register(self, c):
        # Called under the registry lock, after validation and before any worker starts.
        if self._closed.is_set():
            raise RuntimeError("Host stopped")
        if c.owner in self._tasks or any(t.root is c.root for t in self._tasks.values()):
            raise ValueError("Connection already registered")
        if len(self._tasks) >= 8:
            raise RuntimeError("Too many active connections")
        c.owner.reason = None
        self._tasks[c.owner] = c
        if self._background and self._timer is None:
            self._timer = threading.Thread(target=self._schedule, name="connection-monitor", daemon=True)
            self._timer.start()

    def attach(self, owner, transport: ConnectionTransport, *, hold_s=0):
        """Transfer an open transport to the manager. On failure ownership stays with the caller."""
        self._check(owner)
        if not isinstance(transport, ConnectionTransport):
            raise TypeError("Missing connection transport methods")
        with self._lock:
            now = self.clock()
            c = Connection(owner, transport, now, now, observed=getattr(transport, "last_response", None))
            self._set_hold(c, hold_s)
            self._register(c)
            result = self._snapshot(owner)
        self.kernel.hooks.emit("connection.ready", {"state": "connected"})
        return result

    def _current(self, owner, cid):
        with self._lock:
            return self._find(owner, cid)

    @contextmanager
    def use(self, owner, cid):
        """Borrow a live transport for one operation. Reading status never renews it."""
        with self._lock:
            c = self._find(owner, cid)
            if c.state != "connected" or self.clock() >= c.deadline():
                raise ValueError("Connection not ready")
            c.active += 1
        try:
            yield c.root
        finally:
            with self._lock:
                c.active -= 1
                self._observe(c, self.clock())

    @staticmethod
    def _observe(c, now):
        # A push or a validated business reply may arrive even while a probe is pending.
        stamp = getattr(c.root, "last_response", None)
        if stamp is None or stamp == c.observed or now >= c.deadline():
            return False
        c.observed = stamp
        c.response = c.activity = now
        c.missed_at = None
        return True

    def _set_hold(self, c, hold_s):
        if type(hold_s) is not int or not 0 <= hold_s <= 2**31 - 1:
            raise ValueError("Invalid hold duration")
        now = self.clock()
        if c.state != "connected" or now >= c.deadline():
            raise ValueError("Connection not ready")
        if hold_s and not self.available:
            raise LookupError("Keepalive unavailable")
        c.hold_version += 1
        c.hold = c.limit = now + hold_s if hold_s else None
        c.activity, c.next_check = now, now

    def set_hold(self, owner, cid, hold_s):
        with self._lock:
            self._set_hold(self._find(owner, cid), hold_s)
            return self._snapshot(owner)

    def _finish(self, c, reason, *, version=None):
        with self._lock:
            if self._tasks.get(c.owner) is not c or (version is not None and c.hold_version != version):
                return
            del self._tasks[c.owner]
            c.owner.reason = reason
        try:
            c.close()
        except Exception as exc:  # One broken adapter must not prevent other clients from closing.
            _log.warning("Transport cleanup failed (%s)", type(exc).__name__)
        self.kernel.hooks.emit("connection.closed", {"state":"closed", "reason":reason})

    def disconnect(self, owner, cid):
        self._finish(self._current(owner, cid), "disconnected")
        return self.status(owner)

    def release(self, owner):
        with self._lock:
            c = self._tasks.get(owner)
        if c:
            self._finish(c, "released")

    def _tick_one(self, c):
        now = self.clock()
        if now >= c.deadline():
            return self._finish(c, "expired" if c.pending_until is None else "consent_timeout")
        if c.pending_until is not None:
            return
        if not c.active and not c.probing and not c.root.poll_open():
            return self._finish(c, "disconnected")
        with self._lock:
            if self._tasks.get(c.owner) is not c or c.probing:
                return
            self._observe(c, now)
            if c.hold is None:
                return
            policy = self.kernel.commands.get(_POLICY)
            if policy and now < c.next_check:
                return
            sample = c.response if c.missed_at is None else c.missed_at
            version = c.hold_version
            busy = c.active > 0
            misses = int(c.missed_at is not None)
        try:
            if not policy:
                raise LookupError("unloaded")
            decision = policy.handler(quiet_s=max(0, now-sample), busy=busy, misses=misses)
            action, after, timeout = (decision[k] for k in ("action","after_s","timeout_s"))
            if (action not in ("probe", "wait", "stop") or type(after) not in (int,float)
                    or not 0 <= after < math.inf or type(timeout) not in (int,float)
                    or (action == "probe" and not 0 < timeout <= 60)):
                raise ValueError("Invalid keepalive decision")
        except Exception as exc:  # Optional policy failures must not stop idle expiration.
            with self._lock:
                if c.hold_version != version or self._tasks.get(c.owner) is not c:
                    return
                c.hold = None
                c.activity = now
                c.missed_at = None
            if policy:
                _log.warning("Keepalive disabled (%s)", type(exc).__name__)
            return
        if action == "stop":
            return self._finish(c, "probe_timeout", version=version)
        with self._lock:
            if c.hold is None or c.hold_version != version or c.probing or self._tasks.get(c.owner) is not c:
                return
            if action == "wait" or c.active or (not misses and c.response != sample):
                c.next_check = now + after
                return
            c.probing = True
            if self._background:
                worker = threading.Thread(target=self._probe, args=(c, timeout, version), name="connection-probe", daemon=True)
                self._workers.add(worker)
                worker.start()
                return
        self._probe(c, timeout, version)

    def _probe(self, c, timeout, version):
        try:
            with self._lock:
                if c.hold is None or c.hold_version != version or self._tasks.get(c.owner) is not c or c.active:
                    return
                now = self.clock()
                deadline = c.deadline()
                if deadline <= now:
                    return
            try:
                result = c.root.probe(min(timeout, deadline - now))
            except TimeoutError:
                result = "timeout"
            except Exception as exc:  # Never let one adapter stop the scheduler.
                _log.warning("Probe failed (%s)", type(exc).__name__)
                result = "closed"
            end = self.clock()
            with self._lock:
                if c.hold_version != version or self._tasks.get(c.owner) is not c:
                    return
                if end >= c.deadline():
                    reason = "expired"
                elif result not in ("ok", "busy", "timeout"):
                    reason = "disconnected"
                elif result == "timeout" and c.response <= now and not self._observe(c, end):
                    if c.missed_at is None:
                        c.missed_at = end
                        return
                    reason = "probe_timeout"
                else:
                    if result == "ok":
                        c.missed_at = None
                        c.observed = getattr(c.root, "last_response", None)
                        c.response, c.rtt = end, round((end-now)*1000, 1)
                    return
            self._finish(c, reason, version=version)
        finally:
            with self._lock:
                c.probing = False
                self._workers.discard(threading.current_thread())

    def tick(self):
        with self._lock:
            tasks = tuple(self._tasks.values())
        for c in tasks:
            try:
                self._tick_one(c)
            except Exception as exc:  # Isolate a failing transport from unrelated deadlines.
                _log.warning("Connection check failed (%s)", type(exc).__name__)
                self._finish(c, "disconnected")

    def _schedule(self):
        while not self._closed.wait(.5):
            with self._lock:
                if not self._tasks:
                    self._timer = None
                    return
            self.tick()

    def close(self):
        with self._lock:
            self._closed.set()
            tasks = tuple(self._tasks.values())
            workers = tuple(self._workers)
        for c in tasks:
            self._finish(c, "host_closed")
        for worker in (*workers, self._timer):
            if worker and worker is not threading.current_thread():
                worker.join(timeout=2)
