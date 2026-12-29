"""Flattened page sessions over a single explicitly approved browser socket."""
from collections import deque
from contextlib import nullcontext
import re
import threading
from urllib.parse import urlsplit

from jizaihou.protocol.cdp_bridge import CdpEvaluation, CdpProtocolError


class BrowserCdp:
    def __init__(self, session, *, access=nullcontext):
        self.session = session
        self.access = access
        self.lock = threading.RLock()
        self._available = set()
        self._pages = {}

    def _forget(self, key):
        page = self._pages.pop(key, None)
        if page is not None:
            page.events.clear()

    def _dispatch(self):
        for event in self.session.drain_events():
            method = event.get("method")
            params = event.get("params") or {}
            if method == "Target.targetDestroyed":
                self._available.discard(params.get("targetId"))
                self._forget(params.get("targetId"))
            elif method == "Target.detachedFromTarget":
                for key, page in tuple(self._pages.items()):
                    if page.session_id == params.get("sessionId"):
                        self._forget(key)
            else:
                for page in self._pages.values():
                    if page.session_id == event.get("sessionId"):
                        page.events.append(event)
                        break

    def list_pages(self):
        with self.lock:
            infos = self.session.call("Target.getTargets").get("targetInfos")
            if not isinstance(infos, list):
                raise CdpProtocolError("Invalid browser target list")
            pages = [p for p in infos if isinstance(p, dict) and p.get("type") == "page"
                     and isinstance(p.get("targetId"), str) and re.fullmatch("[A-Za-z0-9_-]+", p["targetId"])
                     and isinstance(p.get("url", ""), str)
                     and not p.get("url", "").lower().startswith(("devtools:", "chrome-devtools:"))]
            self._available = {p["targetId"] for p in pages}
            for key in self._pages.keys() - self._available:
                self._forget(key)
            self._dispatch()
            return [p for p in pages if p["targetId"] in self._available]

    def create_page(self, url="about:blank", *, new_window=False, background=True):
        if type(new_window) is not bool or type(background) is not bool:
            raise ValueError("Expected boolean new_window and background")
        if not isinstance(url, str) or any(ch.isspace() or ord(ch) < 32 for ch in url):
            raise ValueError("Invalid page URL")
        if url != "about:blank":
            parsed = urlsplit(url)
            if (parsed.scheme not in ("https", "http") or not parsed.hostname or
                    parsed.username is not None or "\\" in url or parsed.port == 0):
                raise ValueError("Expected HTTP(S) URL without credentials or about:blank")
        with self.lock:
            params = {"url": url, "newWindow": new_window, "background": background}
            key = self.session.call("Target.createTarget", params).get("targetId")
            if not isinstance(key, str) or not re.fullmatch("[A-Za-z0-9_-]+", key):
                raise CdpProtocolError("Invalid target ID after page creation")
            self._available.add(key)
            self._dispatch()
            return key

    def control_page(self, target_id, *, close):
        with self.lock:
            self._dispatch()
            if target_id not in self._available:
                raise ValueError("Unknown browser page")
            params = {"targetId": target_id}
            if close:
                if self.session.call("Target.closeTarget", params).get("success") is not True:
                    raise CdpProtocolError("Browser refused to close page")
                self._available.discard(target_id)
                self._forget(target_id)
            else:
                self.session.call("Target.activateTarget", params)
            self._dispatch()

    def attach(self, target_id):
        with self.lock:
            self._dispatch()
            if target_id not in self._available:
                raise ValueError("Unknown browser page")
            if target_id not in self._pages:
                result = self.session.call("Target.attachToTarget", {"targetId": target_id, "flatten": True})
                sid = result.get("sessionId")
                if not isinstance(sid, str) or not sid or any(p.session_id == sid for p in self._pages.values()):
                    raise CdpProtocolError("Invalid page session")
                self._pages[target_id] = BrowserPage(self, target_id, sid)
                self._dispatch()
            page = self._pages.get(target_id)
            if page is None:
                raise CdpProtocolError("Page detached while attaching")
            return page

    def close(self):
        self.session.close()
        with self.lock:
            for key in tuple(self._pages):
                self._forget(key)
            self._available.clear()


class BrowserPage(CdpEvaluation):
    """A local page handle. The page address is metadata, never a dial target."""

    def __init__(self, browser, key, sid):
        self.browser, self.key, self.session_id = browser, key, sid
        self.events = deque(maxlen=50)
        self.ws_url = f"ws://{urlsplit(browser.session.ws_url).netloc}/devtools/page/{key}"

    @property
    def connected(self):
        return self.browser._pages.get(self.key) is self and self.browser.session.connected

    def call(self, method, params=None):
        b = self.browser
        with b.lock, b.access():
            b._dispatch()
            if not self.connected:
                raise CdpProtocolError("Page detached")
            result = b.session.call(method, params, session_id=self.session_id)
            b._dispatch()
            return result

    def drain_events(self):
        with self.browser.lock, self.browser.access():
            self.browser._dispatch()
            events = list(self.events)
            self.events.clear()
            return events

    def close(self):
        b = self.browser
        with b.lock:
            if not self.connected:
                return
            with b.access():
                b._forget(self.key)
                b.session.call("Target.detachFromTarget", {"sessionId": self.session_id})
