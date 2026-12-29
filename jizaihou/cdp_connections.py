"""Browser authorization and page bindings for the shared connection manager."""
from __future__ import annotations

from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
import re
import secrets
import threading
import time
from weakref import WeakKeyDictionary

from jizaihou.channels.tier1_cdp import DevToolsApproval
from jizaihou.connections import Connection, ConnectionManager, ConnectionOwner
from jizaihou.protocol.browser_cdp import BrowserCdp
from jizaihou.protocol.cdp_bridge import PersistentCdpSession, resolve_browser_endpoint


def _browser_instance(port):
    match = resolve_browser_endpoint(port, with_marker=True)
    if match:
        url, path = match
        stat = path.stat()
        return url, (url, str(path.resolve()), stat.st_ino, stat.st_mtime_ns)


@dataclass(eq=False, kw_only=True)
class _BrowserConnection(Connection):
    port: int
    retire: object
    browser: BrowserCdp | None = None
    refs: dict = field(default_factory=dict)

    def close(self):
        if self.browser is None:
            self.root.close()
        else:
            self.browser.close()
            if self.retire:
                self.retire(self.browser)


class CdpConnections(ConnectionManager):
    def __init__(self, kernel, *, clock=time.monotonic, background=True,
                 resolver=_browser_instance, factory=PersistentCdpSession, retire=None):
        super().__init__(kernel, clock=clock, background=background)
        self._resolve, self._factory = resolver, factory
        self._retire = retire
        self._owner = ContextVar("cdp_owner", default=None)
        self._grants = WeakKeyDictionary()
        self._sharing = WeakKeyDictionary()

    def enable_sharing(self, owner, key):
        """Only the local host may opt in. Tool requests cannot nominate a group."""
        self._check(owner)
        if not re.fullmatch(r"[0-9a-fA-F]{64}", key):
            raise ValueError("JIZAIHOU_CDP_SHARE_KEY requires 32 random bytes in hex")
        self._sharing[owner] = bytes.fromhex(key)

    def release(self, owner):
        super().release(owner)
        with self._lock:
            self._grants.pop(owner, None)
            self._sharing.pop(owner, None)

    def close(self):
        super().close()
        with self._lock:
            self._grants.clear()
            self._sharing.clear()

    @property
    def owner(self):
        return self._owner.get()

    @contextmanager
    def scope(self, owner):
        self._check(owner)
        token = self._owner.set(owner)
        try:
            yield
        finally:
            self._owner.reset(token)

    def connect(self, owner, port):
        self._check(owner)
        if type(port) is not int or not 1 <= port <= 65535:
            raise ValueError("Invalid browser port")
        with self._lock:
            if self._closed.is_set():
                raise RuntimeError("Host stopped")
            existing = self._tasks.get(owner)
            if existing:
                if not isinstance(existing, _BrowserConnection) or existing.port != port:
                    raise ValueError("Disconnect first")
                return self._snapshot(owner)
            try:
                match = self._resolve(port)
            except (ValueError, OSError):
                match = None
            if not match:
                raise ValueError("No matching local browser endpoint")
            url, identity = (match, match) if isinstance(match, str) else match
            now = self.clock()
            if owner in self._sharing:
                from jizaihou.protocol.cdp_pool import SharedBrowserSession
                root = SharedBrowserSession(url, (str(self.kernel.home), identity), self._sharing[owner])
            else:
                root = self._factory(url, managed=True)
            c = _BrowserConnection(owner, root, now, now,
                                   pending_until=now + 60, port=port, retire=self._retire)
            self._register(c)
            prior, approval = self._grants.pop(owner, (None, None))
            if prior != identity:
                approval = DevToolsApproval()
            worker = threading.Thread(target=self._open, args=(c, identity, approval), name="cdp-consent", daemon=True)
            self._workers.add(worker)
            worker.start()
            return self._snapshot(owner)

    def _open(self, c, identity, approval):
        try:
            c.root.connect(handshake_timeout=60, approval=approval)
            with self._lock:
                if self._tasks.get(c.owner) is not c:
                    return
                if self.clock() >= c.deadline():
                    raise TimeoutError("Confirmation arrived after expiry")
                c.browser = BrowserCdp(c.root, access=lambda: self.use(self.owner, c.cid))
                if approval.token:
                    self._grants[c.owner] = identity, approval
                c.pending_until = None
                c.response = c.activity = self.clock()
            self.kernel.hooks.emit("connection.ready", {"state": "connected"})
        except TimeoutError:
            self._finish(c, "consent_timeout")
        except (OSError, RuntimeError, ValueError):
            self._finish(c, "connection_refused")
        finally:
            with self._lock:
                expired = self._tasks.get(c.owner) is not c
                self._workers.discard(threading.current_thread())
            if expired:
                c.root.close()

    def _browser_current(self, owner, cid):
        c = super()._current(owner, cid)
        if not isinstance(c, _BrowserConnection):
            raise PermissionError("Wrong connection type")
        return c

    def pages(self, owner, cid):
        c = self._browser_current(owner, cid)
        with self.use(owner, cid), c.browser.lock:
            pages = c.browser.list_pages()
            with self._lock:
                self._find(owner, cid)
                previous = {v:k for k,v in c.refs.items()}
                c.refs = {previous.get(p["targetId"]) or secrets.token_hex(12): p["targetId"] for p in pages}
                return [dict(target_ref=ref, title=self._title(p.get("title")))
                        for ref, p in zip(c.refs, pages)]

    @staticmethod
    def _title(value):
        if not isinstance(value, str):
            return ""
        text = " ".join(value.split())
        if re.search(r"(?i)\b(?:wss?://|bearer\s|(?:\w*token|password|secret|api[_-]?key|cookie|authorization)\s*[:=])", text):
            return "[redacted]"
        return text[:160]

    @staticmethod
    def _target(c, ref):
        if not isinstance(ref, str) or ref not in c.refs:
            raise ValueError("Stale page selection")
        return c.refs[ref]

    def manage_page(self, owner, cid, action, options):
        c = self._browser_current(owner, cid)
        with self.use(owner, cid), c.browser.lock:
            try:
                if action == "cdp_open":
                    if options.keys() - {"url", "new_window", "background"}:
                        raise ValueError("Invalid open parameters")
                    target = c.browser.create_page(**options)
                    ref = secrets.token_hex(12)
                    c.refs[ref] = target
                elif action in ("cdp_activate", "cdp_close") and options.keys() == {"target_ref"}:
                    ref = options["target_ref"]
                    target = self._target(c, ref)
                    c.browser.control_page(target, close=action == "cdp_close")
                    if action == "cdp_close":
                        del c.refs[ref]
                else:
                    raise ValueError("Invalid page action or fields")
            except (OSError, RuntimeError):
                if c.root.connected:
                    raise
                return dict(ok=False, execution_state="outcome_unknown",
                            retryable=False, fallback_allowed=False)
            return dict(ok=True, target_ref=ref)

    def bind(self, owner, cid, ref):
        c = self._browser_current(owner, cid)
        with self.use(owner, cid), c.browser.lock:
            return c.browser.attach(self._target(c, ref))
