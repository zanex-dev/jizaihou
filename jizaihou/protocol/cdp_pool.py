"""Opt-in Windows MCP transport. One private pipe group per browser instance.

The helper owns the sole browser WebSocket and any browser-issued grant. Each
client retains its own manager, deadlines, page bindings and flattened sessions.
Only authenticated JSON frames cross the local pipes, never Python objects.
"""
from collections import deque
import hashlib
import hmac
import json
from multiprocessing import AuthenticationError
from multiprocessing.connection import Client, Listener
import os
from pathlib import Path
import subprocess
import sys
import threading
import time

from jizaihou.channels.tier1_cdp import CdpProtocolError, DevToolsApproval
from jizaihou.protocol.cdp_bridge import PersistentCdpSession

_MAX_FRAME = 32 * 1024 * 1024
_ROOT_METHODS = {"Target.getTargets", "Target.createTarget", "Target.activateTarget",
                 "Target.closeTarget", "Target.attachToTarget", "Target.detachFromTarget"}


def _address(key):
    return r"\\.\pipe\jizaihou-cdp-" + hashlib.sha256(key).hexdigest()


def _send(pipe, msg):
    pipe.send_bytes(json.dumps(msg, allow_nan=False).encode())


def _receive(pipe):
    return json.loads(pipe.recv_bytes(_MAX_FRAME))


def _join(key, url):
    address = _address(key)
    try:
        return Client(address, authkey=key)
    except FileNotFoundError:
        pass
    # Windows enforces FILE_FLAG_FIRST_PIPE_INSTANCE. Racing starters can only
    # create one listener. Never dial Chrome just because a helper was started.
    worker = subprocess.Popen(
        [sys.executable, "-B", "-E", "-m", __name__],
        cwd=Path(__file__).resolve().parents[2], creationflags=subprocess.CREATE_NO_WINDOW,
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
    )
    threading.Thread(target=worker.wait, daemon=True).start()
    with worker.stdin, worker.stdout:
        worker.stdin.write(json.dumps([key.hex(), url]).encode() + b"\n")
        worker.stdin.flush()
        if worker.stdout.readline() != b"ready\n":
            raise OSError("Browser pipe unavailable")
    return Client(address, authkey=key)


class SharedBrowserSession:
    """One logical client. There is no reconnect or request replay on pipe loss."""

    def __init__(self, url, identity, group_key):
        self.ws_url = url
        scope = json.dumps([os.getppid(), identity]).encode()
        self._key = hmac.digest(group_key, scope, "sha256")
        self._lock = threading.RLock()
        self._closed = threading.Event()
        self._pipe = None
        self._events = deque(maxlen=50)
        self.last_response = None

    @property
    def connected(self):
        return self._pipe is not None and not self._closed.is_set()

    def connect(self, *, handshake_timeout, approval=None):
        with self._lock:
            if self._closed.is_set():
                raise CdpProtocolError("Cancelled")
            try:
                self._pipe = _join(self._key, self.ws_url)
                self._request({"op": "connect"}, handshake_timeout)
            except TimeoutError:
                raise
            except (AuthenticationError, EOFError, OSError) as exc:
                self.close()
                raise CdpProtocolError("Private browser pipe unavailable") from exc

    def _request(self, message, timeout):
        with self._lock:
            if not self.connected:
                raise CdpProtocolError("Browser pipe closed")
            deadline = time.monotonic() + timeout
            try:
                _send(self._pipe, message)
                while not self._pipe.poll(.05):
                    if self._closed.is_set():
                        raise EOFError
                    if time.monotonic() >= deadline:
                        raise TimeoutError("Browser pipe timeout")
                response = _receive(self._pipe)
            except TimeoutError:
                self.close()
                raise
            except (EOFError, OSError, ValueError) as exc:
                self.close()
                raise CdpProtocolError("Browser pipe disconnected") from exc
            if "error" in response:
                raise CdpProtocolError(response["error"])
            self._events.extend(response.get("events", ()))
            return response["result"]

    def call(self, method, params=None, *, session_id=None):
        result = self._request(dict(op="call", method=method, params=params, session_id=session_id), 15)
        self.last_response = time.monotonic()
        return result

    def drain_events(self):
        with self._lock:
            events = list(self._events)
            self._events.clear()
            return events

    def poll_open(self):
        if not self._lock.acquire(False):
            return True
        try:
            # A reply can only be pending while _request holds this lock.
            return self.connected and not self._pipe.poll(0)
        except OSError:
            return False
        finally:
            self._lock.release()

    def probe(self, timeout_s):
        if not self._lock.acquire(False):
            return "busy"
        try:
            return self._request(dict(op="probe", timeout=timeout_s), timeout_s + 1)
        finally:
            self._lock.release()

    def close(self):
        self._closed.set()
        with self._lock:
            if self._pipe is not None:
                self._pipe.close()
                self._pipe = None
            self._events.clear()


class _Browser:
    """One approval attempt and socket shared by the current set of clients."""

    def __init__(self, url, approval):
        self.root = PersistentCdpSession(url, managed=True)
        self.approval = approval
        self.ready = threading.Event()
        self.lock = threading.Lock()
        self.clients = {}
        self.sessions = {}
        self.accepted = False
        threading.Thread(target=self._open, daemon=True).start()

    def _open(self):
        try:
            self.root.connect(handshake_timeout=60, approval=self.approval)
        except (OSError, CdpProtocolError):
            self.root.close()
        finally:
            self.ready.set()

    def _dispatch(self):
        for event in self.root.drain_events():
            method = event.get("method")
            if method == "Target.targetDestroyed":
                for queue in self.clients.values():
                    queue.append(event)
                continue
            sid = event.get("sessionId")
            if method == "Target.detachedFromTarget":
                sid = event["params"].get("sessionId")
                peer = self.sessions.pop(sid, None)
            else:
                peer = self.sessions.get(sid)
            if peer in self.clients:
                self.clients[peer].append(event)

    def execute(self, peer, msg):
        if msg["op"] == "probe":
            return dict(result=self.root.probe(msg["timeout"]))
        method, params, sid = msg["method"], msg["params"], msg["session_id"]
        with self.lock:
            if sid is None:
                if method not in _ROOT_METHODS:
                    raise ValueError("Unknown browser operation")
                if method == "Target.detachFromTarget" and self.sessions.get(params["sessionId"]) is not peer:
                    raise ValueError("Unknown page session")
            elif self.sessions.get(sid) is not peer or method.startswith(("Target.", "Browser.")):
                raise ValueError("Unknown page session")
            result = self.root.call(method, params, session_id=sid)
            if method == "Target.attachToTarget":
                attached = result.get("sessionId")
                if not isinstance(attached, str) or not attached or attached in self.sessions:
                    raise CdpProtocolError("Invalid page session")
                self.sessions[attached] = peer
            self._dispatch()
            if method == "Target.detachFromTarget":
                self.sessions.pop(params["sessionId"], None)
            events = list(self.clients[peer])
            self.clients[peer].clear()
            return dict(result=result, events=events)

    def remove(self, peer):
        with self.lock:
            del self.clients[peer]
            for sid, owner in tuple(self.sessions.items()):
                if owner is not peer:
                    continue
                self.sessions.pop(sid, None)
                if self.clients and self.root.connected:
                    try:
                        self.root.call("Target.detachFromTarget", {"sessionId": sid})
                    except CdpProtocolError:
                        # Chrome may have already detached the closed tab.
                        self._dispatch()
            if not self.clients:
                self.root.close()


class _Group:
    def __init__(self, url):
        self.url = url
        self.lock = threading.Lock()
        self.browser = None
        self.approval = DevToolsApproval()
        self.expires = time.monotonic() + 5

    def handle(self, pipe):
        with pipe:
            try:
                if not pipe.poll(5) or _receive(pipe) != {"op": "connect"}:
                    return
                with self.lock:
                    if self.browser is None:
                        self.browser = _Browser(self.url, self.approval)
                    browser = self.browser
                    with browser.lock:
                        browser.clients[pipe] = deque(maxlen=50)
                try:
                    while not browser.ready.wait(.05):
                        if pipe.poll(0):  # Cancelled while the browser dialog was open.
                            return
                    if not browser.root.connected:
                        return
                    _send(pipe, {"result": True})
                    browser.accepted = True
                    while True:
                        msg = _receive(pipe)
                        try:
                            response = browser.execute(pipe, msg)
                        except CdpProtocolError as exc:
                            if not browser.root.connected:
                                return
                            response = {"error": str(exc)}
                        _send(pipe, response)
                finally:
                    with self.lock:
                        browser.remove(pipe)
                        if not browser.clients:
                            self.browser = None
                            if not browser.accepted:
                                self.approval = DevToolsApproval()
                            # No live socket survives the final disconnect. A native
                            # grant may outlive the socket, in memory only.
                            self.expires = time.monotonic() + (1800 if self.approval.token else 1)
            except (EOFError, OSError, KeyError, ValueError):
                return  # Closed pipe or invalid message terminates this peer only.

    def accept(self, listener):
        while True:
            try:
                pipe = listener.accept()
            except (AuthenticationError, EOFError, OSError):
                continue
            threading.Thread(target=self.handle, args=(pipe,), daemon=True).start()

    def run(self, listener):
        threading.Thread(target=self.accept, args=(listener,), daemon=True).start()
        while True:
            time.sleep(.2)
            with self.lock:
                if self.browser is None:
                    if time.monotonic() >= self.expires:
                        return
                elif self.browser.ready.is_set() and not self.browser.root.poll_open():
                    return  # Revocation or loss closes every client. No redial.


def _main():
    secret, url = json.loads(sys.stdin.buffer.readline())
    key = bytes.fromhex(secret)
    try:
        listener = Listener(_address(key), family="AF_PIPE", authkey=key)
    except PermissionError:  # Another process won the race to host the pipe.
        sys.stdout.buffer.write(b"ready\n")
        sys.stdout.buffer.flush()
        return
    with listener:
        sys.stdout.buffer.write(b"ready\n")
        sys.stdout.buffer.flush()
        _Group(url).run(listener)


if __name__ == "__main__":
    _main()
