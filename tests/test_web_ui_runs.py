"""Run cards use temporary SQLite and a mock runner, with no child processes."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import http.client
import json
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import Mock, patch

from jizaihou.bridges.web_ui import JizaiWebWorkbench
from jizaihou.bridges.web_ui_runs import register_runs_plugin
from jizaihou.engine import JizaiEngine
from jizaihou.protocol.run_events import RunEventBridge


class RunsTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True); self.addCleanup(temp.cleanup)
        self.home = Path(temp.name)
        self.engine = JizaiEngine(home=self.home, load_plugins=False, drivers=[]); self.addCleanup(self.engine.close)
        self.bridge = RunEventBridge(self.engine.kernel.storage, recover_on_init=False)
        self.runner = Mock(); self.runner._jobs = {}; self.runner.bridge = self.bridge; self.runner._lock = threading.RLock()
        self.runner.start_demo.side_effect = lambda cwd, run_id: self.create(run_id)["run_id"]
        self.runner.cancel.side_effect = lambda rid: self.bridge.update(rid, state="cancelled")["state"]
        with patch("jizaihou.bridges.web_ui._BUILTIN_UI_PLUGINS", ()):
            self.ui = JizaiWebWorkbench(self.engine, token="admin", read_only_token="reader")
        with patch.object(self.ui, "plugins_disabled", False):
            register_runs_plugin(self.ui, runner_factory=lambda bridge: self.runner)
        self.ui.start(); self.addCleanup(self.ui.stop)

    def create(self, rid="fixture"):
        with patch("jizaihou.protocol.run_events._OWNER_CREATED", None):
            return self.bridge.create(rid, target_id=rid, cwd=str(self.home / "private"))

    def call(self, action, body=None, *, reader=False):
        with closing(http.client.HTTPConnection(self.ui.host, self.ui.port, timeout=3)) as conn:
            conn.request("POST" if body is not None else "GET", "/api/runs/" + action, json.dumps(body) if body is not None else None,
                         {"Authorization": "Bearer " + ("reader" if reader else "admin"), "Content-Type": "application/json"})
            with conn.getresponse() as response: return response.status, json.loads(response.read())

    def decision(self):
        self.create()
        return self.bridge.require_decision("fixture", choices=["accept", "reject"], prompt="choose")

    def test_reader_matrix_and_list_limit(self):
        self.create()
        for action in ("respond", "start-demo", "cancel"):
            self.assertEqual(self.call(action, {}, reader=True), (403, {"error": "readonly_token"}))
        code, result = self.call("list?limit=1", reader=True)
        self.assertEqual(code, 200); self.assertEqual(result["limit"], 1)
        self.assertEqual(len(result["runs"]), 1); self.assertIs(result["runs"][0]["needs_user"], False)
        for value in ("0", "201", "true", "1.5"):
            self.assertEqual(self.call("list?limit=" + value)[0], 400)
        self.assertEqual(self.call("detail?run_id=fixture", reader=True)[0], 200)

    def test_detail_not_found_redaction_bounds_and_handoffs(self):
        self.assertEqual(self.call("detail?run_id=missing"), (404, {"error": "run_not_found"}))
        snap = self.create()
        snap.update(revision=2, log_tail="中" * 9000, signal_sketch="中" * 1000,
                    log_path=str(self.home / "logs/out.log"), result={"password": "privatevalue", "echo": "privatevalue"},
                    pending={"decision_id": "id", "prompt": "hello", "choices": ["yes"]})
        self.assertTrue(self.engine.kernel.storage.save_run(snap, expected_revision=1, handoff_revision=1))
        code, result = self.call("detail?run_id=fixture", reader=True)
        self.assertEqual(code, 200); run = result["run"]
        self.assertLessEqual(len(run["log_tail"].encode()), 8192); self.assertLessEqual(len(run["signal_sketch"].encode()), 512)
        self.assertNotIn(str(self.home), json.dumps(result)); self.assertNotIn("privatevalue", json.dumps(result))
        self.assertEqual(result["handoffs"], [dict(stage="review", result_revision=1)])

    def test_respond_cas_validation_audit_and_event(self):
        snap = self.decision()
        body = dict(run_id="fixture", decision_id=snap["pending"]["decision_id"], expected_revision=snap["revision"], answer="accept")
        for fields in ({"expected_revision": True}, {"answer": "x" * 2001}, {"decision_id": []}, {"extra": True}):
            self.assertEqual(self.call("respond", body | fields)[0], 400, fields)
        self.assertEqual(self.call("respond", body | dict(expected_revision=1)), (409, {"error": "revision_conflict"}))
        self.assertEqual(self.call("respond", body | dict(answer="other"))[0], 400)
        with patch.object(self.ui, "publish_event") as event:
            self.assertEqual(self.call("respond", body)[1]["status"], "applied")
            self.assertEqual(event.call_args.args[0], "runs")
        self.assertTrue(self.engine.kernel.storage.list_audit_events())
        self.assertEqual(self.call("respond", body)[0], 409)

    def test_competing_responders_apply_exactly_once(self):
        snap = self.decision()
        body = dict(run_id="fixture", decision_id=snap["pending"]["decision_id"], expected_revision=snap["revision"], answer="accept")
        with ThreadPoolExecutor(max_workers=2) as pool:
            responses = list(pool.map(lambda _: self.call("respond", body)[0], range(2)))
        self.assertEqual(sorted(responses), [200, 409])

    def test_demo_confirmation_limit_paths_cancel_and_owned_cleanup(self):
        self.assertEqual(self.call("start-demo", {})[0], 400)
        for fields in ({"cwd": ".."}, {"cwd": "x\x00"}, {"cwd": str(Path.home())}, {"run_id": "../bad"}, {"argv": ["shell"]}):
            self.assertEqual(self.call("start-demo", dict(confirm="start_demo") | fields)[0], 400, fields)
        for rid in ("one", "two"):
            self.assertEqual(self.call("start-demo", dict(confirm="start_demo", run_id=rid))[0], 201)
        self.assertEqual(self.call("start-demo", dict(confirm="start_demo", run_id="three"))[0], 429)
        self.create("foreign")
        self.assertEqual(self.call("cancel", dict(run_id="foreign"))[0], 409)
        self.assertEqual(self.call("cancel", dict(run_id="one"))[0], 200)
        self.assertEqual(self.call("start-demo", dict(confirm="start_demo", run_id="three"))[0], 201)
        thread = Mock(); self.runner._jobs["two"] = {"thread": thread}
        self.ui.stop(); self.runner.close.assert_called_once(); thread.join.assert_called_once()

    def test_path_link_and_existing_run_are_rejected_before_start(self):
        self.create("existing")
        self.assertEqual(self.call("start-demo", dict(confirm="start_demo", run_id="existing"))[0], 409)
        with patch.object(Path, "is_symlink", lambda p: p == self.home / "escape"):
            self.assertEqual(self.call("start-demo", dict(confirm="start_demo", cwd="escape"))[0], 400)
        self.runner.start_demo.assert_not_called()

    def test_frontend_contract(self):
        root = Path(__file__).parents[1] / "jizaihou/bridges/ui_assets/plugins"
        js = (root / "runs.js").read_text(encoding="utf-8"); css = (root / "runs.css").read_text(encoding="utf-8")
        self.assertNotRegex(js + css, r"innerHTML|\beval\s*\(|\bstyle\s*=|#[0-9a-fA-F]{3,8}\b|(?:rgb|hsl)a?\s*\(|data:|blob:")
        self.assertIn("var(--", css)
        for word in ("read_only", "expected_revision", "runs/respond", "runs/detail", "runs/start-demo", "needs_user", "AbortController"):
            self.assertIn(word, js)
