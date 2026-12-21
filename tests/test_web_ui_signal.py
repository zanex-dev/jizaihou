"""Read-only signal UI contracts using temporary logs and loopback HTTP."""

import http.client
from contextlib import closing
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

from jizaihou.bridges.web_ui import JizaiWebWorkbench
from jizaihou.engine import JizaiEngine


class SignalUiTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        env = patch.dict(os.environ, {"JIZAIHOU_DISABLE_PLUGINS": "0", "JIZAIHOU_DISABLED_PLUGINS": ""})
        env.start()
        self.addCleanup(env.stop)
        self.engine = JizaiEngine(home=self.root / "home", load_plugins=False, drivers=[])
        self.addCleanup(self.engine.close)
        windows = patch.object(self.engine, "list_windows", return_value=[])
        windows.start()
        self.addCleanup(windows.stop)
        self.ui = JizaiWebWorkbench(self.engine, token="signal-test").start()
        self.addCleanup(self.ui.stop)
        self.log = self.root / "live.LOG"
        self.log.write_text("ready\n", encoding="utf-8")

    def request(self, path="/api/signal/sessions", method="GET", body=None, headers=None, auth=True):
        fields = {"Authorization": "Bearer signal-test"} if auth else {}
        fields.update(headers or {})
        with closing(http.client.HTTPConnection(self.ui.host, self.ui.port, timeout=3)) as conn:
            conn.request(method, path, body=None if body is None else json.dumps(body), headers=fields)
            with conn.getresponse() as response:
                data = response.read()
                return response.status, json.loads(data) if path.startswith("/api/") else data.decode()

    def create(self, **options):
        status, data = self.request(method="POST", body={"log_paths": [str(self.log)], **options})
        self.assertEqual(status, 201, data)
        return data["session_id"]

    def append(self, text):
        with self.log.open("a", encoding="utf-8") as handle:
            handle.write(text)

    def test_api_gates_types_sources_and_limit(self):
        self.assertEqual(self.request(auth=False)[0], 401)
        self.assertEqual(self.request(method="POST", body={"pid": 1}, auth=False)[0], 401)
        for headers in ({"Host": "example.invalid"}, {"Origin": "http://example.invalid"}):
            self.assertEqual(self.request(headers=headers)[0], 403)
            self.assertEqual(self.request(method="POST", body={"pid": 1}, headers=headers)[0], 403)
        bad = self.root / "binary.png"
        bad.write_bytes(b"binary")
        binary = self.root / "binary.log"
        binary.write_bytes(b"hello\x00world\n")
        for body in ({}, {"pid": True}, {"pid": -1}, {"pid": "1"}, {"log_paths": "a.log"},
                     {"log_paths": [True]}, {"log_paths": [str(bad)]}, {"log_paths": [str(binary)]},
                     {"log_paths": [str(self.root / 'missing.log')]}, {"log_paths": [str(self.log)] * 5},
                     {"target_id": []}, {"target_id": "missing"},
                     {"log_paths": [str(self.log)], "poll_interval_ms": True},
                     {"log_paths": [str(self.log)], "poll_interval_ms": 249},
                     {"log_paths": [str(self.log)], "pid": True},
                     {"log_paths": [str(self.log)], "session_id": "injected"}):
            with self.subTest(body=body):
                self.assertEqual(self.request(method="POST", body=body)[0], 400)
        sessions = [self.create() for _ in range(8)]
        self.assertEqual(len(set(sessions)), 8)
        self.assertEqual(self.request(method="POST", body={"log_paths": [str(self.log)]})[0], 429)
        self.assertEqual(len(self.engine.signal_sessions), 8)

    def test_snapshot_session_tail_redaction_buffers_and_close(self):
        status, fact = self.request("/api/signal/snapshot", "POST", {"log_paths": [str(self.log)], "duration_ms": 0})
        self.assertEqual(status, 200)
        self.assertTrue({"phase", "sketch", "capabilities", "spike"} <= fact.keys())
        sid = self.create()
        self.append("ERROR Bearer sensitive-credential sk-fakecredential123\n" + "x" * 700 + "\n")
        status, sampled = self.request("/api/signal/sessions/poll", "POST", {"session_id": sid})
        self.assertEqual(status, 200)
        self.assertEqual(sampled["session_id"], sid)
        text = json.dumps(sampled)
        self.assertNotIn("sensitive-credential", text)
        self.assertNotIn("sk-fakecredential123", text)
        self.assertIn("[REDACTED]", text)
        self.assertTrue(all(len(line["text"]) <= 512 for line in sampled["logs"]))
        self.append(''.join(f"burst {i}\n" for i in range(55)))
        batch = []
        for _ in range(2):
            status, result = self.request("/api/signal/sessions/poll", "POST", {"session_id": sid})
            self.assertEqual(status, 200)
            self.assertLessEqual(len(result["logs"]), 50)
            batch.extend(line["text"] for line in result["logs"])
        self.assertEqual(batch, [f"burst {i}" for i in range(55)])
        for _ in range(5):
            self.append("info item\n" * 60)
            code, result = self.request("/api/signal/sessions/poll", "POST", {"session_id": sid})
            self.assertEqual(code, 200)
            self.assertLessEqual(len(result["logs"]), 50)
        for _ in range(60):
            self.assertEqual(self.request("/api/signal/sessions/poll", "POST", {"session_id": sid})[0], 200)
        status, detail = self.request(f"/api/signal/sessions?id={sid}&include_logs=1")
        self.assertEqual(status, 200)
        self.assertEqual(detail["poll_count"], 68)
        self.assertEqual(len(detail["recent_logs"]), 200)
        self.assertEqual(len(detail["recent_facts"]), 64)
        self.assertEqual(detail["recent_logs_count"], len(detail["recent_logs"]))
        self.assertIn("last_fact", self.request()[1]["sessions"][0])
        self.assertEqual(self.request(f"/api/signal/sessions?id={sid}", "DELETE")[0], 200)
        self.assertNotIn(sid, self.engine.signal_sessions)
        self.assertEqual(self.request(f"/api/signal/sessions?id={sid}")[0], 404)
        self.assertEqual(self.request("/api/signal/sessions/poll", "POST", {"session_id": sid})[0], 404)
        self.assertEqual(self.request("/api/signal/sessions/close", "POST", {"session_id": sid})[0], 404)
        for _ in range(100):
            if not any(t.name == "jizai-signal-poll" for t in threading.enumerate()):
                break
            time.sleep(0.01)
        self.assertFalse(any(t.name == "jizai-signal-poll" for t in threading.enumerate()))
        replacement = self.create()
        self.assertEqual(len(self.request()[1]["sessions"]), 1)
        self.assertEqual(self.request("/api/signal/sessions/poll", "POST", {"session_id": replacement})[0], 200)

    def test_sse_auto_poll_sanitized_events_and_stop(self):
        sid = self.create(poll_interval_ms=250)
        with closing(http.client.HTTPConnection(self.ui.host, self.ui.port, timeout=3)) as conn:
            conn.request("GET", "/api/events?topic=signal", headers={"Authorization": "Bearer signal-test"})
            with conn.getresponse() as response:
                self.assertEqual(response.status, 200)
                self.assertEqual(response.readline(), b"event: hello\n")
                response.readline()
                response.readline()
                self.append("WARN Bearer secret-value ghp_fakecredential123\n")
                events = []
                while not any(e.get("kind") == "log" and "WARN" in e["line"]["text"] for e in events):
                    self.assertEqual(response.readline(), b"event: signal\n")
                    events.append(json.loads(response.readline()[6:]))
                    response.readline()
                self.assertTrue(any(e["kind"] == "fact" for e in events))
                self.assertTrue(all(e["session_id"] == sid and "ts" in e for e in events))
                self.assertNotIn("secret-value", json.dumps(events))
                self.assertNotIn("ghp_fakecredential123", json.dumps(events))
                self.ui.stop()
        self.assertFalse(self.engine.signal_sessions)

    def test_no_subscriber_throttle_single_thread_and_terminal_stop(self):
        original = set(threading.enumerate())
        first, second = self.create(poll_interval_ms=250), self.create(poll_interval_ms=500)
        workers = [t for t in threading.enumerate() if t not in original and t.daemon and 'signal' in t.name]
        self.assertEqual(len(workers), 1)
        time.sleep(0.55)
        self.assertEqual([s["poll_count"] for s in self.request()[1]["sessions"]], [0, 0])
        self.assertEqual(self.request("/api/signal/sessions/poll", "POST", {"session_id": first})[0], 200)
        self.assertEqual(self.request("/api/signal/sessions/close", "POST", {"session_id": first})[0], 200)
        self.assertIn(second, self.engine.signal_sessions)
        started = time.monotonic()
        self.ui.stop()
        self.assertLess(time.monotonic() - started, 2.2)
        self.assertFalse(workers[0].is_alive())
        self.assertFalse(self.engine.signal_sessions)
        with self.assertRaises(RuntimeError):
            self.ui.start()

    def test_target_resolution_validation_and_shared_resource_ownership(self):
        self.engine.register_target(target_id="observed", pid=123)
        self.engine.register_target(target_id="bad-binding", pid=True)
        with patch.object(self.engine, "signal_snapshot", return_value={"phase": "STREAMING"}) as snapshot:
            self.assertEqual(self.request("/api/signal/snapshot", "POST", {"target_id": "observed", "duration_ms": 10})[0], 200)
            self.assertEqual(snapshot.call_args.kwargs["pid"], 123)
            self.assertEqual(snapshot.call_args.kwargs["duration_sec"], 0.01)
            for body in ({"pid": True, "target_id": "observed"}, {"target_id": "observed", "duration_ms": True},
                         {"target_id": "observed", "duration_sec": float('nan')},
                         {"target_id": "observed", "duration_sec": 10 ** 1000},
                         {"target_id": "bad-binding"},
                         {"target_id": "observed", "extra_sources": []}):
                self.assertEqual(self.request("/api/signal/snapshot", "POST", body)[0], 400)
            self.assertEqual(snapshot.call_count, 1)
        external = self.engine.open_signal_session(log_paths=[self.log])
        owned = self.create()
        self.assertEqual(self.request("/api/signal/sessions/close", "POST", {"session_id": external})[0], 404)
        self.assertIn(external, self.engine.signal_sessions)
        self.ui.stop()
        self.assertNotIn(owned, self.engine.signal_sessions)
        self.assertIn(external, self.engine.signal_sessions)

    def test_tail_cleanup_on_failed_open_and_stop_with_active_handles(self):
        from jizaihou.signal.sources import FileTailSource
        tails = []
        def tail(*args, **kwargs):
            source = FileTailSource(*args, **kwargs)
            tails.append(source)
            return source
        with patch("jizaihou.bridges.web_ui_signal.FileTailSource", side_effect=tail):
            with patch.object(self.engine, "open_signal_session", side_effect=RuntimeError("unavailable")):
                with self.assertLogs("jizaihou.bridges.web_ui", level="ERROR"):
                    self.assertEqual(self.request(method="POST", body={"log_paths": [str(self.log)]})[0], 500)
            self.assertTrue(tails and all(t._closed for t in tails))
            self.assertFalse(self.engine.signal_sessions)
            self.create()
            self.ui.stop()
            self.assertTrue(all(t._closed for t in tails))

    def test_frontend_static_contract_and_shell_regressions(self):
        code, source = self.request("/plugins/signal.js")
        self.assertEqual(code, 200)
        for term in ("registerPanel", "registerPopout", "signal-stream", "textContent", "400", "include_logs=1"):
            self.assertIn(term, source)
        self.assertNotIn("innerHTML", source)
        shell = self.request("/shell.js")[1]
        self.assertIn("topic ?", shell)
        self.assertNotIn("showView(panels.keys().next().value)", shell)
        self.assertIn("const initialPanel = (hash.get('panel') || '').trim()", shell)
        self.assertIn("const sortedPanels = [...panels].sort((a, b) => (a[1].order ?? 100) - (b[1].order ?? 100))", shell)
        self.assertIn("const defaultPanel = (initialPanel && panels.has(initialPanel)) ? initialPanel : (sortedPanels[0]?.[0] || '')", shell)
        self.assertIn("else if (defaultPanel) await showView(defaultPanel)", shell)

    @unittest.skipUnless(shutil.which("node"), "Node required for DOM runtime probe")
    def test_frontend_dom_stream_bound_filter_xss_and_cleanup(self):
        module = (Path(__file__).resolve().parents[1] / "jizaihou/bridges/ui_assets/plugins/signal.js").read_text(encoding="utf-8")
        script = r'''
import assert from 'node:assert/strict';
class Element {
  constructor(tag) { this.tagName = tag; this.children = []; this.dataset = {}; this.value = ''; this.checked = false; this._text = ''; }
  set textContent(value) { this._text = String(value); this.children = []; }
  get textContent() { return this._text + this.children.map(n => n.textContent).join(''); }
  append(...nodes) { for (const n of nodes) { n.parent = this; this.children.push(n); } }
  replaceChildren(...nodes) { this.children = []; this._text = ''; this.append(...nodes); }
  setAttribute(key, value) { this[key] = value; }
  get firstElementChild() { return this.children[0]; }
  remove() { this.parent.children.splice(this.parent.children.indexOf(this), 1); }
}
globalThis.document = {createElement: tag => new Element(tag)};
globalThis.location = {search: '?popout=signal-stream&session=s1'};
const {activate} = await import('data:text/javascript;base64,' + Buffer.from(MODULE).toString('base64'));
const panels = new Map(), popouts = new Map(), offs = [], listeners = [];
let targetOff = 0, targetListener, reads = 0;
const malicious = '<img src=x onerror=alert(1)>';
const fact = {phase: malicious, quiet_ms: 1, spike: 1, prompt_detected: false, capabilities: {}, top_templates: []};
const ctx = {
  registerPanel: (id, spec) => panels.set(id, spec), registerPopout: (id, spec) => popouts.set(id, spec),
  api: async path => {
    reads++;
    if (path === '/api/targets') return {targets: []};
    if (!path.includes('?')) return {sessions: [{session_id: 's1', poll_count: 1, last_fact: fact}]};
    return {session_id: 's1', recent_facts: [{kind: 'fact', session_id: 's1', ts: 1, fact}], recent_logs: []};
  },
  target: {get: () => 'initial', onChange: fn => { targetListener = fn; return () => targetOff++; }},
  subscribeSSE: (topic, fn) => { assert.equal(topic, 'signal'); listeners.push(fn); const off = {called: 0}; offs.push(off); return () => off.called++; }
};
activate(ctx);
const flush = () => new Promise(resolve => setImmediate(resolve));
const main = new Element('main'), disposePanel = panels.get('signal').mount(ctx, main);
await flush();
targetListener('changed');
assert(main.textContent.includes('信号诊断舱'));
disposePanel();
assert.equal(targetOff, 1); assert.equal(offs[0].called, 1);
const host = new Element('main'), dispose = popouts.get('signal-stream').mount(ctx, host);
await flush();
const controls = host.children[0], stream = host.children[2];
assert.equal(controls.children[0].disabled, true);
assert.equal(controls.children[0].value, 's1');
assert(stream.textContent.includes(malicious));
const receive = listeners.at(-1);
receive({kind: 'log', session_id: 'other', ts: 2, line: {text: 'wrong'}});
for (let i = 0; i < 405; i++) receive({kind: 'log', session_id: 's1', ts: i, line: {source: malicious, text: 'line' + i, level: 'INFO'}});
assert.equal(stream.children.length, 400);
assert(stream.firstElementChild.textContent.includes('line5'));
const inputs = controls.children.filter(n => n.tagName === 'label').map(n => n.children[0]);
inputs[0].value = 'line404'; inputs[0].oninput();
assert.equal(stream.children.filter(n => !n.hidden).length, 1);
inputs[0].value = ''; inputs[1].checked = true; inputs[1].onchange();
assert(stream.children.every(n => n.hidden));
receive({kind: 'fact', session_id: 's1', ts: 500, fact});
assert.equal(stream.children.filter(n => !n.hidden).length, 1);
const pause = controls.children.find(n => n.textContent === '暂停');
pause.onclick({currentTarget: pause});
const previous = stream.textContent;
receive({kind: 'fact', session_id: 's1', ts: 501, fact: {...fact, phase: 'PAUSED'}});
assert.equal(stream.textContent, previous);
pause.onclick({currentTarget: pause});
receive({kind: 'session_closed', session_id: 's1', ts: 502});
assert(stream.textContent.includes('CLOSED'));
dispose(); assert.equal(offs[1].called, 1);
const before = listeners.length;
const early = popouts.get('signal-stream').mount(ctx, new Element('main'));
early(); await flush(); assert.equal(listeners.length, before);
assert(reads > 0);
const roiHost = new Element('main'), posts = [], api = ctx.api;
ctx.api = async (path, options) => {
  if (!options) return api(path);
  posts.push(JSON.parse(options.body));
  return {session_id:'s1'};
};
const region = {roi_hwnd:77, roi:[3,4,70,20], roi_lang:'en-US'};
const closeRegion = panels.get('signal').mount(ctx,roiHost,region);
await flush();
const all = el => [el,...el.children.flatMap(all)];
const start = all(roiHost).find(el=>el.textContent==='启动会话');
await start.onclick();
assert.equal(posts.length,0); assert(roiHost.textContent.includes('请先确认'));
all(roiHost).find(el=>el.type==='checkbox').checked=true;
await start.onclick();
assert.deepEqual(posts[0],{...region,pid:null,target_id:null,log_paths:[],poll_interval_ms:500});
targetListener('other'); await start.onclick();
assert.equal(posts[1].target_id,'other');
for (const key of Object.keys(region)) assert(!Object.hasOwn(posts[1],key));
closeRegion();
'''.replace('MODULE', json.dumps(module))
        result = subprocess.run([shutil.which("node"), "--input-type=module", "-"], input=script,
                                text=True, encoding="utf-8", capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)


if __name__ == "__main__":
    unittest.main()
