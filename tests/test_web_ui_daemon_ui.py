"""Shared-engine workbench tests use one in-process owner and loopback HTTP."""
from contextlib import closing
import http.client
import json
import os
from pathlib import Path
import queue
import tempfile
import time
import unittest
from unittest.mock import patch

from jizaihou.bridges.engine_daemon import DaemonEngineClient, JizaiEngineDaemon
from jizaihou.bridges.web_ui import JizaiWebWorkbench
from jizaihou.engine import JizaiEngine
from jizaihou.protocol.jrp import Tier0RealityProtocolDriver


class DaemonUiTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True); self.addCleanup(temp.cleanup)
        env = patch.dict(os.environ, {"JIZAIHOU_DISABLE_PLUGINS": "0"}); env.start(); self.addCleanup(env.stop)
        self.owner = JizaiEngine(home=temp.name, drivers=[], load_plugins=False); self.addCleanup(self.owner.close)
        self.owner.router.set_drivers([Tier0RealityProtocolDriver(self.owner.state_slots)])
        self.daemon = JizaiEngineDaemon(self.owner, token="owner-secret").start(); self.addCleanup(self.daemon.stop)
        self.client = DaemonEngineClient(self.daemon.url, token="owner-secret"); self.addCleanup(self.client.close)
        self.ui = JizaiWebWorkbench(self.client, token="admin", read_only_token="reader").start(); self.addCleanup(self.ui.stop)

    def call(self, path, body=None, token="admin", arm=None):
        headers = {"Authorization": "Bearer " + token, "Content-Type": "application/json"}
        if arm: headers["X-Jizai-Arm"] = arm
        with closing(http.client.HTTPConnection(self.ui.host, self.ui.port, timeout=3)) as conn:
            conn.request("POST" if body is not None else "GET", path, json.dumps(body) if body is not None else None, headers)
            with conn.getresponse() as response:
                return response.status, json.loads(response.read())

    def test_attached_manifest_status_targets_and_remote_trainer_lifecycle(self):
        self.owner.register_state_slot("demo", {"x": 1})
        for path in ("/api/ui/manifest", "/api/status", "/api/targets"):
            code, body = self.call(path); self.assertEqual(code, 200, body)
        self.assertEqual(self.call("/api/ui/manifest")[1]["engine_mode"], "attached_daemon")
        self.assertEqual(self.call("/api/trainer/inspect", {"target": "demo", "path": "x"})[0], 200)
        arm = self.call("/api/trainer/write/arm", {"target": "demo"})[1]["arm_token"]
        self.assertEqual(self.call("/api/trainer/write/mutate", {"target": "demo", "path": "x", "value": 2}, arm=arm)[0], 200)
        self.assertEqual(self.owner.state_slots["demo"].inspect("x")["value"], 2)
        self.assertEqual(self.call("/api/trainer/write/panic", {}, token="reader"), (403, {"error": "readonly_token"}))
        self.ui.stop()
        self.assertEqual(self.owner.state_slots["demo"].inspect("x")["value"], 2)
        self.assertFalse(self.client._web_open)

    def test_mode_summary_has_no_owner_credentials_or_paths(self):
        code, body = self.call("/api/daemon/status")
        self.assertEqual(code, 200); self.assertEqual(body["mode"], "attached_daemon")
        self.assertNotIn("owner-secret", json.dumps(body)); self.assertNotIn(str(self.owner.kernel.home), json.dumps(body))
        for mode in ("standalone", "with_mcp", "daemon_host"):
            self.owner.engine_mode = mode
            with JizaiWebWorkbench(self.owner, token="local") as ui:
                route = ui._routes[("GET", "/api/daemon/status")][1]
                self.assertEqual(route(None)["mode"], mode)

    def test_external_changes_publish_and_stop_reaps_worker(self):
        frames = queue.Queue(maxsize=256)
        subscriber = (frames, "daemon")
        with self.ui._condition: self.ui._subscribers.add(subscriber)
        try:
            self.owner.register_state_slot("external", {"x": 1})
            deadline = time.monotonic() + 3
            seen = []
            while time.monotonic() < deadline and "slot_attached" not in seen:
                try: raw = frames.get(timeout=0.2)
                except queue.Empty: continue
                seen.append(json.loads(raw.decode().split("data: ", 1)[1])["kind"])
            self.assertIn("slot_attached", seen)
        finally:
            with self.ui._condition:
                self.ui._subscribers.discard(subscriber); self.ui._condition.notify_all()
        self.ui.stop()
        self.assertFalse(self.ui._daemon_worker.is_alive())

    def test_local_revision_and_other_client_revision_have_distinct_sources(self):
        self.owner.register_state_slot("demo", {"x": 1})
        def revisions():
            return [row for row in self.call("/api/daemon/status")[1]["recent_changes"]
                    if row["kind"] == "rev_bumped" and row["slot_id"] == "demo"]
        def wait_revision(rev):
            deadline = time.monotonic() + 3
            while time.monotonic() < deadline:
                rows = revisions()
                if any(row["current_rev"] == rev for row in rows): return rows
                time.sleep(0.02)
            self.fail(f"revision {rev} was not published: {revisions()}")
        # Establish the slot baseline before the workbench writes.
        time.sleep(0.6)
        arm = self.call("/api/trainer/write/arm", {"target": "demo"})[1]["arm_token"]
        code, body = self.call("/api/trainer/write/mutate", {"target": "demo", "path": "x", "value": 2}, arm=arm)
        self.assertEqual(code, 200, body)
        rows = wait_revision(2)
        self.assertEqual(rows[-1]["conflict_source"], "workbench")
        with DaemonEngineClient(self.daemon.url, token="owner-secret") as other:
            from jizaihou.core.contracts import ActionIntent
            self.assertTrue(other.execute(ActionIntent("external", "reality", "state_mutate", "demo",
                                                      {"path": "x", "value": 3})).ok)
        rows = wait_revision(3)
        self.assertEqual(rows[-1]["conflict_source"], "external")
        code, body = self.call("/api/trainer/write/freeze",
                               {"target": "demo", "path": "x", "value": 4, "interval_ms": 100}, arm=arm)
        self.assertEqual(code, 200, body)
        self.assertEqual(wait_revision(4)[-1]["conflict_source"], "workbench")
        self.owner.state_slots["demo"].root["x"] = 5
        self.assertEqual(wait_revision(5)[-1]["conflict_source"], "workbench")
        with DaemonEngineClient(self.daemon.url, token="owner-secret") as other:
            self.assertTrue(other.execute(ActionIntent("external-frozen", "reality", "state_mutate", "demo",
                                                      {"path": "x", "value": 6})).ok)
        rows = wait_revision(7)
        self.assertTrue(any(row["current_rev"] >= 6 and row["conflict_source"] == "external" for row in rows))
        with DaemonEngineClient(self.daemon.url, token="owner-secret") as other:
            self.assertTrue(other.execute(ActionIntent("takeover", "reality", "state_freeze", "demo",
                {"path": "x", "value": 8, "interval_ms": 100, "rule_id": body["rule"]["rule_id"]})).ok)
        self.assertEqual(wait_revision(8)[-1]["conflict_source"], "external")

    def test_attached_approval_reasons_redact_all_transport_credentials_before_audit(self):
        from jizaihou.compiler.signal_trigger import SignalTriggerRule
        from jizaihou.core.contracts import PolicyPatch
        self.owner.register_state_slot("demo", {"x": 1})
        rule = SignalTriggerRule("r", "reality", "state_inspect", "demo", target_id="demo")
        reason = "approved using admin reader owner-secret /private/example/file"
        for operation in ("promote", "reject"):
            candidate = self.owner.stage_candidate("policy_patch", PolicyPatch("patch", "r", "upsert",
                rule_payload=rule.to_dict()), target_id="demo")
            cid = candidate["candidate_id"]
            if operation == "promote":
                self.assertEqual(self.call("/api/approval/candidates/validate", {"candidate_id": cid})[0], 200)
            arm = self.call("/api/trainer/write/arm", {"target": "demo"})[1]["arm_token"]
            code, result = self.call("/api/approval/candidates/" + operation,
                                     {"candidate_id": cid, "reason": reason}, arm=arm)
            self.assertEqual(code, 200, result)
            hub = self.owner.kernel.storage
            with hub._lock:
                raw = hub._conn.execute("SELECT payload_json FROM audit_events WHERE event_type=?",
                    ("candidate_promoted" if operation == "promote" else "candidate_rejected",)).fetchone()[0]
            payload = json.loads(raw)
            self.assertEqual(payload["reason"], result["reason"])
            for secret in ("admin", "reader", "owner-secret", "/private/example/file"):
                self.assertNotIn(secret, payload["reason"])
        self.assertTrue(self.owner.verify_audit()["ok"])

    def test_remote_close_failure_still_releases_local_server(self):
        thread = self.ui._thread
        with patch.object(self.client, "close_web_client", side_effect=OSError("owner unavailable")):
            with self.assertRaisesRegex(OSError, "owner unavailable"):
                self.ui.stop()
        self.assertFalse(thread.is_alive())

    def test_node_badge_refresh_and_cleanup(self):
        import shutil
        import subprocess
        node = shutil.which("node")
        if not node: self.skipTest("Node unavailable")
        source = Path(__file__).parents[1] / "jizaihou/bridges/ui_assets/plugins/daemon.js"
        script = r'''
import assert from 'node:assert/strict';
import {pathToFileURL} from 'node:url';
class E {
  constructor(){this.children=[];this.textContent='';}
  append(...v){this.children.push(...v);}
  replaceChildren(...v){this.children=v;}
  setAttribute(){}
}
const select=new E();globalThis.document={createElement:()=>new E(),getElementById:()=>select};
const widgets=new Map();let stream,closed=false,current='old';
const ctx={registerTopbarWidget:(id,spec)=>widgets.set(id,spec),
  api:async path=>path==='/api/targets'?{targets:[{target_id:'new',app_name:'New'}]}:{mode:'attached_daemon',slot_count:1,mcp_attached:false},
  subscribeSSE:(topic,fn)=>{stream=fn;return()=>{closed=true;};},target:{get:()=>current,set:v=>{current=v;}}};
(await import(pathToFileURL(process.argv[2]).href)).activate(ctx);
const host=new E(),stop=widgets.get('engine-mode').mount(ctx,host);
await new Promise(resolve=>setImmediate(resolve));
assert.equal(host.children[0].textContent,'远端附着');
await stream({kind:'slot_attached'});
assert.equal(select.children.length,2);assert.equal(current,'');
await stream({kind:'rev_bumped',conflict_source:'workbench'});
assert(!host.children[1].textContent.includes('版本冲突'));
await stream({kind:'rev_conflict'});
assert(host.children[1].textContent.includes('外部进程/MCP'));
stop();assert(closed);assert.equal(host.children.length,0);
'''
        result = subprocess.run([node, "--input-type=module", "-", str(source)], input=script,
                                text=True, encoding="utf-8", capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_frontend_badge_events_and_conflict_hint_are_csp_safe(self):
        source = (Path(__file__).parents[1] / "jizaihou/bridges/ui_assets/plugins/daemon.js").read_text(encoding="utf-8")
        for word in ("registerTopbarWidget", "subscribeSSE", "slot_attached", "slot_detached", "rev_conflict", "/api/targets"):
            self.assertIn(word, source)
        self.assertNotRegex(source, r"innerHTML|\bstyle\s*=|\beval\s*\(|data:")
