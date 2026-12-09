"""Offline audit panel contracts; all persistent data lives in temporary homes."""

from contextlib import closing, ExitStack
from dataclasses import replace
import hashlib
import http.client
import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from jizaihou.bridges.web_ui import JizaiWebWorkbench
from jizaihou.core.contracts import ActionIntent, ActionReceipt, ChannelTier
from jizaihou.engine import JizaiEngine
from jizaihou.bridges.web_ui_audit import register_audit_plugin


class AuditUiTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        env = patch.dict(os.environ, {"JIZAIHOU_DISABLE_PLUGINS": "0", "JIZAIHOU_DISABLED_PLUGINS": ""})
        env.start()
        self.addCleanup(env.stop)
        self.engine = JizaiEngine(home=self.root / "home", load_plugins=False, drivers=[])
        self.addCleanup(self.engine.close)
        self.hub = self.engine.kernel.storage
        self.ui = JizaiWebWorkbench(self.engine, token="audit-test")
        self.ui.unregister_plugin("audit")
        register_audit_plugin(self.ui)
        self.ui.start()
        self.addCleanup(self.ui.stop)

    def request(self, path, *, auth=True, headers=None, method="GET"):
        fields = {"Authorization": "Bearer audit-test"} if auth else {}
        fields.update(headers or {})
        with closing(http.client.HTTPConnection(self.ui.host, self.ui.port, timeout=3)) as conn:
            conn.request(method, path, headers=fields)
            with conn.getresponse() as response:
                raw = response.read().decode("utf-8")
                return response.status, json.loads(raw) if path.startswith("/api/") else raw

    def seed(self, count=5):
        for i in range(count):
            intent = ActionIntent(f"read-{i}", "demo" if i % 2 else "state", "inspect", target="slot")
            receipt = ActionReceipt(intent.intent_id, i % 2 == 0, channel_used=ChannelTier.TIER_0_PROGRAMMATIC,
                                    elapsed_ms=1.25, error=None if i % 2 == 0 else "failed")
            self.hub.record_receipt(intent, receipt)
            # Router events omit domain/target: the plugin must join bounded receipts by intent_id.
            self.engine.audit_ledger.append("action_executed", {"intent_id": intent.intent_id,
                "operation": "inspect", "ok": receipt.ok}, intent_id=intent.intent_id)

    def test_auth_validation_and_read_only_methods(self):
        self.assertEqual(self.request("/api/audit/verify", auth=False)[0], 401)
        for headers in ({"Host": "evil.invalid"}, {"Origin": "http://evil.invalid"}):
            self.assertEqual(self.request("/api/audit/records", headers=headers)[0], 403)
        for query in ("limit=0", "limit=201", "limit=true", "limit=1.5", "limit=", "limit=1&limit=2",
                      "before=-1", "after=[]", "after=0&before=2", "ok=True", "ok=2", "ok=",
                      "LIMIT=2", "domain=x&domain=y", "limit=" + "9" * 5000):
            with self.subTest(query=query):
                self.assertEqual(self.request("/api/audit/records?" + query)[0], 400)
        self.assertEqual(self.request("/api/audit/receipts?after=1")[0], 400)
        self.assertEqual(self.request("/api/skills/list?toggle=1")[0], 400)
        for method in ("POST", "PUT", "DELETE"):
            self.assertEqual(self.request("/api/audit/verify", method=method)[0], 404)

    def test_chain_cursor_filters_receipts_and_tail_batches(self):
        self.seed()
        code, verified = self.request("/api/audit/verify")
        self.assertEqual(code, 200)
        self.assertTrue(verified["ok"])
        self.assertIsNone(verified["broken_at"])
        self.assertIn("checked_at", verified)
        page = self.request("/api/audit/records?limit=2")[1]
        self.assertEqual([r["seq"] for r in page["records"]], [5, 4])
        self.assertEqual([r["seq"] for r in self.request(
            f'/api/audit/records?limit=2&before={page["next_before"]}')[1]["records"]], [3, 2])
        selected = self.request("/api/audit/records?domain=demo&operation=inspect&ok=0")[1]["records"]
        self.assertEqual([r["seq"] for r in selected], [4, 2])
        self.assertTrue(all(r["target"] == "slot" for r in selected))
        self.assertEqual(self.request("/api/audit/records?domain=DEMO")[1]["records"], [])
        tail = self.request("/api/audit/records?after=1&limit=2")[1]
        self.assertEqual([r["seq"] for r in tail["records"]], [3, 2])
        self.assertTrue(tail["has_more"])
        self.assertEqual([r["seq"] for r in self.request(
            f'/api/audit/records?after={tail["next_after"]}&limit=2')[1]["records"]], [5, 4])
        receipts = self.request("/api/audit/receipts?limit=2")[1]
        self.assertTrue(receipts["supported"])
        self.assertEqual(receipts["receipts"][0]["duration_ms"], 1.25)
        self.assertTrue({"intent_id", "domain", "operation", "tier", "ok", "error"} <= receipts["receipts"][0].keys())
        older = self.request(f'/api/audit/receipts?before={receipts["next_before"]}')[1]["receipts"]
        self.assertEqual([r["id"] for r in older], [3, 2, 1])
        with patch.object(self.hub, "list_receipts", None):
            self.assertFalse(self.request("/api/audit/receipts")[1]["supported"])
            self.assertEqual(self.request("/api/audit/records")[0], 200)
        for event in ("policy_blocked", "route_exhausted"):
            intent = ActionIntent(event, "state", "inspect", target="slot")
            self.hub.record_receipt(intent, ActionReceipt(event, False))
            self.engine.audit_ledger.append(event, {"intent_id": event, "operation": "inspect"})
        failures = self.request("/api/audit/records?domain=state&ok=0")[1]["records"]
        self.assertEqual([r["seq"] for r in failures], [7, 6])

    def test_tampered_payload_link_and_truncated_tail(self):
        self.seed()
        with closing(sqlite3.connect(self.hub.db_path)) as conn:
            original = conn.execute("SELECT payload_json, prev_hash FROM audit_events WHERE seq=3").fetchone()
            conn.execute("UPDATE audit_events SET payload_json='{}' WHERE seq=3")
            conn.commit()
            broken = self.request("/api/audit/verify")[1]
            self.assertFalse(broken["ok"])
            self.assertEqual(broken["broken_at"], 3)
            self.assertEqual(len(broken["broken_hashes"]["hash"]), 12)
            self.assertEqual(broken["broken_hashes"]["prev_hash"], broken["broken_hashes"]["previous_hash"])
            conn.execute("UPDATE audit_events SET payload_json=?, prev_hash=? WHERE seq=3", (original[0], "f" * 64))
            conn.commit()
            self.assertEqual(self.request("/api/audit/verify")[1]["broken_at"], 3)
            conn.execute("UPDATE audit_events SET prev_hash=? WHERE seq=3", (original[1],))
            conn.execute("DELETE FROM audit_events WHERE seq=5")
            conn.commit()
            truncated = self.request("/api/audit/verify")[1]
            self.assertFalse(truncated["ok"])
            self.assertEqual(truncated["broken_at"], 5)
            conn.execute("UPDATE audit_events SET payload_json='not json' WHERE seq=3")
            conn.commit()
            code, malformed = self.request("/api/audit/verify")
            self.assertEqual(code, 200)
            self.assertEqual(malformed["broken_at"], 3)
            self.assertEqual(self.request("/api/audit/records")[0], 409)
            conn.execute("UPDATE audit_events SET payload_json='[]' WHERE seq=3")
            conn.commit()
            self.assertEqual(self.request("/api/audit/records")[0], 200)

    def test_skill_metadata_overview_and_zero_database_writes(self):
        self.seed()
        skill = self.engine.compiler.compile_action_macro("Read", "state", "inspect", [
            ActionIntent("macro", "state", "inspect", target="slot")])
        self.hub.save_skill(replace(skill, skill_id="invalid", seal_hmac="f" * 64))
        self.hub.set_skill_enabled(skill.skill_id, enabled=False)
        self.engine.staging.stage_skill(skill)
        self.hub.save_signal_rule({"rule_id": "global", "domain": "state", "operation": "inspect", "target": "slot"})
        with closing(sqlite3.connect(self.hub.db_path)) as conn, ExitStack() as stack:
            conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            counts = {row[0]: conn.execute('SELECT COUNT(*) FROM "' + row[0] + '"').fetchone()[0]
                      for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
            version = conn.execute("PRAGMA data_version").fetchone()[0]
            files = [self.hub.db_path, Path(str(self.hub.db_path) + "-wal")]
            hashes = [hashlib.sha256(p.read_bytes()).hexdigest() for p in files]
            forbidden = [stack.enter_context(patch.object(obj, name, side_effect=AssertionError(name), create=True))
                         for obj, names in ((self.engine, ("execute", "promote_candidate", "reject_candidate",
                             "validate_candidate", "toggle_skill", "save_signal_rule", "delete_signal_rule")),
                             (self.engine.compiler, ("enable_skill", "disable_skill"))) for name in names]
            skills = self.request("/api/skills/list")[1]["skills"]
            valid = next(s for s in skills if s["skill_id"] == skill.skill_id)
            self.assertTrue(valid["signature_valid"])
            self.assertFalse(valid["enabled"])
            self.assertIsNone(valid["compiled_at"])
            self.assertEqual(valid["source"], "unknown")
            self.assertFalse(next(s for s in skills if s["skill_id"] == "invalid")["signature_valid"])
            overview = self.request("/api/audit/overview")[1]
            self.assertEqual(overview["skill_count"], 2)
            self.assertEqual(overview["candidate_counts"], dict(staged=1, quarantined=0, promoted=0, rejected=0))
            self.assertEqual(overview["candidates"][0]["status"], "pending_review")
            self.assertEqual(overview["signal_rule_count"], 1)
            self.assertEqual(overview["ooda_loop_count"], 0)
            self.assertTrue(overview["audit"]["ok"])
            for endpoint in ("verify", "records", "receipts"):
                self.assertEqual(self.request("/api/audit/" + endpoint)[0], 200)
            self.assertEqual(version, conn.execute("PRAGMA data_version").fetchone()[0])
            self.assertEqual(hashes, [hashlib.sha256(p.read_bytes()).hexdigest() for p in files])
            for table, count in counts.items():
                self.assertEqual(count, conn.execute('SELECT COUNT(*) FROM "' + table + '"').fetchone()[0])
            for mock in forbidden:
                mock.assert_not_called()

    def test_non_ascii_signature_is_reported_invalid(self):
        skill = self.engine.compiler.compile_action_macro("Read", "state", "inspect", [
            ActionIntent("macro", "state", "inspect", target="slot")])
        self.hub.save_skill(replace(skill, seal_hmac="无效签名"))
        code, data = self.request("/api/skills/list")
        self.assertEqual(code, 200)
        self.assertFalse(data["skills"][0]["signature_valid"])

    def test_redaction_parameters_case_nested_and_cross_field_echo(self):
        secret = "credential-must-disappear"
        digest = self.engine.audit_ledger.append("example", {"params": {"value": "parameter-value", "short": "a"},
            "nested": [{"AUTH-TOKEN": secret, "AUTH_TO\x1b[31mKEN": "ansi-secret"}], "echo": secret + " ansi-secret query-secret bearer-secret",
            "url": "http://localhost/?password=url-secret&auth_token=query-secret",
            "error": "Bearer bearer-secret Basic basic-secret", "operation": "inspect"})
        code, records = self.request("/api/audit/records")
        self.assertEqual(code, 200)
        self.assertEqual(records["records"][0]["hash"], digest)
        text = json.dumps(records)
        for private in (secret, "parameter-value", "url-secret", "bearer-secret", "ansi-secret", "query-secret", "basic-secret"):
            self.assertNotIn(private, text)
        self.assertIn("[REDACTED]", text)

    def test_bounded_window_disable_unregister_and_empty_fallback(self):
        events = [{"seq": n, "created_at": "now", "event_type": "event", "actor": "test", "intent_id": None,
                   "payload": {}, "event_hash": "a" * 64, "prev_hash": "b" * 64} for n in range(600, 100, -1)]
        with patch.object(self.hub, "list_audit_events", return_value=events) as read:
            data = self.request("/api/audit/records?after=1")[1]
            self.assertTrue(data["gap"])
            self.assertEqual(data["window_limit"], 500)
            self.assertEqual(read.call_args.kwargs["limit"], 500)
        self.ui.unregister_plugin("AUDIT")
        self.assertEqual(self.request("/api/audit/verify")[0], 404)
        self.assertEqual(self.request("/api/skills/list")[0], 404)
        self.assertFalse(self.hub.closed)
        for env in ({"JIZAIHOU_DISABLED_PLUGINS": "AuDiT"}, {"JIZAIHOU_DISABLE_PLUGINS": "1"}):
            with patch.dict(os.environ, env):
                ui = JizaiWebWorkbench(self.engine)
                self.addCleanup(ui.stop)
                ui.unregister_plugin("audit")
                register_audit_plugin(ui)
                self.assertEqual(next(p for p in ui.manifest()["plugins"] if p["id"] == "audit")["status"], "skipped")
                self.assertFalse(any(r["path"].startswith("/api/audit/") for r in ui.manifest()["api_routes"]))
        bare = JizaiWebWorkbench(SimpleNamespace(kernel=self.engine.kernel, compiler=None))
        self.addCleanup(bare.stop)
        bare.unregister_plugin("audit")
        register_audit_plugin(bare)
        bare.start()
        self.ui = bare
        self.ui.token = "audit-test"
        self.assertEqual(self.request("/api/skills/list")[1], {"skills": [], "supported": False})

    def test_frontend_static_contract(self):
        code, source = self.request("/plugins/audit.js", auth=False)
        self.assertEqual(code, 200)
        for term in ("registerPanel", "registerPopout", "audit-tail", "textContent", "broken_at", "2000", "document.hidden"):
            self.assertIn(term, source)
        css = self.request("/plugins/audit.css", auth=False)[1]
        for term in ("innerHTML", "style=", "eval(", "data:"):
            self.assertNotIn(term, source + css)
        self.assertNotRegex(source + css, r"#[0-9a-fA-F]{3,8}\b|rgba?\(|hsla?\(")

    @unittest.skipUnless(shutil.which("node"), "Node required for DOM runtime probe")
    def test_frontend_dom_highlight_paging_tail_and_terminal_cleanup(self):
        module = (Path(__file__).resolve().parents[1] / "jizaihou/bridges/ui_assets/plugins/audit.js").read_text(encoding="utf-8")
        script = r'''
import assert from 'node:assert/strict';
class Element {
  constructor(tag) {
    this.tagName = tag; this.children = []; this.dataset = {}; this.value = ''; this.checked = false; this._text = '';
    this.classList = {toggle: (cls, on) => {
      const names = new Set((this.className || '').split(' ').filter(Boolean));
      if (on) names.add(cls); else names.delete(cls); this.className = [...names].join(' ');
    }};
  }
  set textContent(value) { this._text = String(value); this.children = []; }
  get textContent() { return this._text + this.children.map(n => n.textContent).join(''); }
  append(...nodes) { for (const n of nodes) { n.parent = this; this.children.push(n); } }
  replaceChildren(...nodes) { this.children = []; this._text = ''; this.append(...nodes); }
  setAttribute(key, value) { this[key] = value; }
  get firstElementChild() { return this.children[0]; }
  remove() { this.parent.children.splice(this.parent.children.indexOf(this), 1); }
}
const head = new Element('head');
globalThis.document = {head, hidden: false, createElement: tag => new Element(tag),
  getElementById: id => head.children.find(el => el.id === id)};
const timers = new Map(); let timerId = 0;
globalThis.setInterval = (fn, ms) => { assert.equal(ms, 2000); timers.set(++timerId, fn); return timerId; };
globalThis.clearInterval = id => timers.delete(id);
const {activate} = await import('data:text/javascript;base64,' + Buffer.from(MODULE).toString('base64'));
const panels = new Map(), popouts = new Map(), requests = [];
let copied;
Object.defineProperty(globalThis, 'navigator', {value: {clipboard: {writeText: async value => { copied = value; }}}});
const malicious = '<img src=x onerror=alert(1)>', digest = 'a'.repeat(64);
const record = seq => ({seq, ts: 'now', domain: malicious, operation: 'inspect', target: 'slot', ok: seq % 2 === 0,
  hash: digest, prev_hash: 'b'.repeat(64), raw: {payload: malicious, event_hash: digest}});
const verified = {ok: false, broken_at: 3, reason: 'Tampered at seq=3', checked_at: 'now', count: 4, tail_hash: digest,
  expected_tail_hash: 'invalid-but-long-seal-for-display'};
let batch = [record(4), record(3)], pending = null;
const ctx = {
  registerPanel: (id, spec) => panels.set(id, spec), registerPopout: (id, spec) => popouts.set(id, spec),
  api: async (path, options) => {
    requests.push({path, signal: options.signal});
    if (path.includes('/verify')) return verified;
    if (path.includes('/skills/')) return {supported: true, skills: [{name: malicious, domain: 'state',
      trigger_pattern: 'inspect', enabled: false, signature_valid: false, seal_hmac: digest, source: 'unknown', compiled_at: null}]};
    if (path.includes('/overview')) return {skill_count: 1, candidate_counts: {staged: 0}, candidates: [],
      candidate_window_limit: 500, signal_rule_count: 0, signal_rules: [], ooda_loop_count: 0, ooda_loops: [], audit: verified};
    if (path.includes('/receipts')) return {supported: true, receipts: [], has_more: false};
    if (pending) { const resolve = pending; pending = null; return new Promise(resolve); }
    return {records: batch, next_after: batch[0]?.seq, next_before: batch.at(-1)?.seq, has_more: true, window_limit: 500};
  }
};
activate(ctx); activate(ctx); assert.equal(head.children.length, 1);
const flush = () => new Promise(resolve => setImmediate(resolve));
const all = el => [el, ...el.children.flatMap(all)];
const find = (host, text) => all(host).find(el => el.tagName === 'button' && el.textContent === text);
const host = new Element('main'), dispose = panels.get('audit').mount(ctx, host);
await flush();
assert(host.textContent.includes('断于 #3')); assert(host.textContent.includes(malicious));
assert(!host.textContent.includes(digest));
assert(!host.textContent.includes(verified.expected_tail_hash));
find(host, '复制').onclick(); await flush(); assert.equal(copied, digest);
assert(all(host).some(el => el.dataset.seq === '3' && el.className.includes('jz-audit-broken')));
assert(all(host).some(el => el.tagName === 'input' && el.disabled && el.title.includes('Wave 3E')));
find(host, '较旧').onclick(); await flush(); assert(requests.at(-1).path.includes('before=3'));
find(host, '较新').onclick(); await flush(); assert(!requests.at(-1).path.includes('before='));
find(host, '技能').onclick(); assert.equal(host.children[3].hidden, false);
const select = all(host.children[3]).find(el => el.tagName === 'select'); select.value = 'table'; select.onchange();
assert(all(host.children[3]).some(el => el.tagName === 'table'));
dispose(); assert.equal(host.children.length, 0); assert(requests.every(r => r.signal.aborted));

const tail = new Element('main'), stop = popouts.get('audit-tail').mount(ctx, tail);
await flush(); const stream = tail.children[2];
assert.equal(stream.children.length, 2); assert(stream.textContent.includes(malicious));
const tick = [...timers.values()][0];
batch = Array.from({length: 200}, (_, i) => record(204 - i)); await tick(); await flush();
assert.equal(stream.children.length, 200); assert(stream.firstElementChild.textContent.includes('#5 /'));
const failed = all(tail).find(el => el.tagName === 'input'); failed.checked = true; failed.onchange();
assert.equal(stream.children.filter(el => !el.hidden).length, 100);
let reads = requests.length;
document.hidden = true; await tick(); assert.equal(requests.length, reads); document.hidden = false;
const pause = find(tail, '暂停'); pause.onclick({currentTarget: pause}); await tick(); assert.equal(requests.length, reads);
pause.onclick({currentTarget: pause});
let release; pending = resolve => { release = resolve; };
tick(); pause.onclick({currentTarget: pause});
release({records: [record(205)], next_after: 205}); await flush();
pause.onclick({currentTarget: pause}); batch = [record(205)]; await tick(); await flush();
assert(requests.at(-1).path.includes('after=204')); assert(stream.textContent.includes('#205 /'));
find(tail, '清屏').onclick(); assert.equal(stream.children.length, 0);
pending = resolve => { release = resolve; }; tick(); stop();
release({records: [record(206)], next_after: 206}); await flush();
assert.equal(tail.children.length, 0); assert.equal(timers.size, 0);
const after = requests.length; await tick(); assert.equal(requests.length, after);
const early = new Element('main'), cancel = panels.get('audit').mount(ctx, early); cancel(); await flush();
assert.equal(early.children.length, 0);
'''.replace('MODULE', json.dumps(module))
        result = subprocess.run([shutil.which("node"), "--input-type=module", "-"], input=script,
                                text=True, encoding="utf-8", capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)


if __name__ == "__main__":
    unittest.main()
