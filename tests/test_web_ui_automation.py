"""Automation boundary tests; all capture, execution and OODA calls are mocked."""
from contextlib import closing
import http.client
import json
from pathlib import Path
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from jizaihou.bridges.web_ui import JizaiWebWorkbench
from jizaihou.bridges.web_ui_automation import register_automation_plugin
from jizaihou.core.contracts import ActionIntent, ActionReceipt, ChannelTier
from jizaihou.engine import JizaiEngine


class AutomationTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True); self.addCleanup(temp.cleanup)
        self.engine = JizaiEngine(home=temp.name, load_plugins=False, drivers=[]); self.addCleanup(self.engine.close)
        self.engine.register_target(target_id="window", hwnd=100, signal_session_id="signal")
        self.ooda = Mock(); self.ooda._lock = threading.RLock(); self.ooda._triggers = {}; self.ooda._loops = {}; self.ooda._flights = {}
        self.ooda.list_loops.return_value = []
        self.ooda.start_loop.return_value = dict(loop_id="ui-loop", status="running")
        self.ooda.step.return_value = dict(phase="streaming")
        with patch("jizaihou.bridges.web_ui._BUILTIN_UI_PLUGINS", ()):
            self.ui = JizaiWebWorkbench(self.engine, token="admin", read_only_token="reader")
        with patch.object(self.ui, "plugins_disabled", False):
            register_automation_plugin(self.ui, ooda_factory=lambda engine: self.ooda)
        self.ui.start(); self.addCleanup(self.ui.stop)
        self.act = dict(domain="uia", operation="invoke", target="window", params={"node_id": "button"}, reason="test", confirm="uia:invoke:window")

    def call(self, action, body=None, *, reader=False, arm=None):
        headers = {"Authorization": "Bearer " + ("reader" if reader else "admin"), "Content-Type": "application/json"}
        if arm: headers["X-Jizai-Arm"] = arm
        with closing(http.client.HTTPConnection(self.ui.host, self.ui.port, timeout=3)) as conn:
            conn.request("POST" if body is not None else "GET", "/api/automation/" + action, json.dumps(body) if body is not None else None, headers)
            with conn.getresponse() as response: return response.status, json.loads(response.read())

    def arm(self, scope):
        code, result = self.call("arm", dict(scope_key=scope)); self.assertEqual(code, 200, result)
        return result["arm_token"]

    def armed(self, action, body, scope):
        return self.call(action, body, arm=self.arm(scope))

    def skill(self):
        return self.engine.compiler.compile_action_macro("fixture", "uia", "fixture-only", [dict(operation="invoke", params={"hwnd": 100})])

    def test_reader_matrix(self):
        for action in ("arm", "demo/record-click", "demo/compile", "skills/toggle", "ooda/start", "ooda/step", "act"):
            self.assertEqual(self.call(action, {}, reader=True), (403, {"error": "readonly_token"}))
        self.assertEqual(self.call("skills/status", reader=True)[0], 200)

    def test_arm_scope_expiration_once_disarm_and_no_sse_secret(self):
        self.assertEqual(self.call("act", self.act), (409, {"error": "not_armed"}))
        token = self.arm("demo")
        self.assertEqual(self.call("act", self.act, arm=token), (403, {"error": "arm_scope_mismatch"}))
        with patch("jizaihou.bridges.web_ui_automation.time.monotonic", return_value=100): token = self.arm("act:window")
        with patch("jizaihou.bridges.web_ui_automation.time.monotonic", return_value=160):
            self.assertEqual(self.call("act", self.act, arm=token), (409, {"error": "arm_expired"}))
        with patch.object(self.ui, "publish_event") as publish:
            token = self.arm("act:window"); publish.assert_not_called()
            self.call("arm", dict(scope_key="disarm"))
            self.assertEqual(self.call("act", self.act, arm=token)[0], 409)
        with patch.object(self.engine, "execute", return_value=ActionReceipt("mock", True)) as execute:
            token = self.arm("act:window")
            self.assertEqual(self.call("act", self.act, arm=token)[0], 200)
            self.assertEqual(self.call("act", self.act, arm=token)[0], 409)
            execute.assert_called_once()

    def test_demo_record_validation_and_forced_candidate_quarantine(self):
        with patch.object(self.engine, "record_demo_click", return_value=dict(session_id="demo", step_index=0)) as record:
            for fields in ({"hwnd": True}, {"button": "double"}, {"x": False}, {"label": "x" * 121}):
                self.assertEqual(self.armed("demo/record-click", dict(session_id="demo", hwnd=100, x=1, y=2) | fields, "demo")[0], 400)
            self.assertEqual(self.armed("demo/record-click", dict(session_id="demo", hwnd=100, x=1, y=2), "demo")[0], 200)
            record.assert_called_once()
        def compile(session, **options):
            return self.engine.compiler.compile_action_macro(options["name"], options["domain"], options["trigger_pattern"],
                    [dict(operation="invoke", params={"hwnd": 100})], stage_candidate=options["stage_candidate"])
        with patch.object(self.engine, "compile_demo_session", side_effect=compile) as method:
            code, result = self.armed("demo/compile", dict(session_id="demo", name="candidate", trigger_pattern="candidate-only", stage_candidate=False), "demo")
            self.assertEqual(code, 200, result); self.assertIs(method.call_args.kwargs["stage_candidate"], True)
            candidate = self.engine.kernel.storage.get_candidate(result["candidate_id"])
            self.assertEqual(candidate["status"], "pending_review")
            self.assertIsNone(self.engine.kernel.storage.get_skill(candidate["payload"]["skill_id"]))

    def test_toggle_reason_runtime_and_permanent_receipt_breaker(self):
        skill = self.skill(); base = dict(skill_id=skill.skill_id, enabled=True)
        for reason in (None, "", " " * 3, "x" * 501):
            self.assertEqual(self.armed("skills/toggle", base | dict(reason=reason), "skills")[0], 400)
        self.assertEqual(self.armed("skills/toggle", base | dict(reason="password=privatevalue"), "skills")[0], 200)
        self.assertNotIn("privatevalue", json.dumps(self.engine.kernel.storage.list_audit_events()))
        receipt = ActionReceipt("unknown", False, post_diff={"skill_id": skill.skill_id, "execution_state": "outcome_unknown"})
        self.engine.kernel.storage.record_receipt(ActionIntent("unknown", "uia", "invoke", "window"), receipt)
        with patch.object(self.engine.compiler, "enable_skill") as enable:
            self.assertEqual(self.armed("skills/toggle", base | dict(reason="retry"), "skills"), (409, {"error": "outcome_unknown_blocked"}))
            enable.assert_not_called()
        self.assertEqual(self.armed("skills/toggle", base | dict(enabled=False, reason="stop"), "skills")[0], 200)
        status = self.call("skills/status", reader=True)[1]["skills"][0]
        self.assertTrue(status["blocked_unknown"])

    def test_live_rule_breaker_cannot_be_cleared_by_toggle(self):
        skill = self.skill()
        trigger = SimpleNamespace(_lock=threading.RLock(), _states={("window", skill.skill_id): {"breaker_state": "blocked_unknown"}}, rules=())
        self.engine.ooda._triggers["foreign"] = trigger
        self.assertEqual(self.armed("skills/toggle", dict(skill_id=skill.skill_id, enabled=True, reason="test"), "skills")[0], 409)

    def test_ooda_persist_rejected_budget_scope_and_owned_cleanup(self):
        for action, body in (("ooda/start", dict(loop_id="ui-loop", session_id="signal")), ("ooda/step", dict(session_id="signal"))):
            self.assertEqual(self.armed(action, body | dict(allow_patch_persist=True), "ooda")[0], 400)
            self.assertEqual(self.armed(action, body | dict(scope={"read_only": False}), "ooda")[0], 400)
        self.assertEqual(self.armed("ooda/start", dict(loop_id="ui-loop", session_id="signal", interval_sec=1, max_steps=3), "ooda")[0], 200)
        budgets = self.ooda.configure_budgets.call_args.kwargs
        self.assertEqual(budgets["max_iterations_per_loop"], 3); self.assertLessEqual(budgets["max_calls_per_loop"], 2)
        options = self.ooda.start_loop.call_args.kwargs
        self.assertIs(options["allow_patch_persist"], False); self.assertTrue(options["scope"].read_only)
        self.assertTrue(options["advisor_scope"].read_only); self.assertLessEqual(options["token_budget"], 500)
        self.assertEqual(self.armed("ooda/step", dict(session_id="signal"), "ooda")[0], 200)
        with patch.object(self.engine, "stop_ooda_loop") as foreign:
            thread = Mock(); self.ooda._loops["ui-loop"] = ({}, threading.Event(), thread)
            self.ui.stop(); self.ooda.close.assert_called_once(); foreign.assert_not_called()
            thread.join.assert_called_once()

    def test_act_confirmation_single_intent_binding_receipt_audit_and_policy(self):
        with patch.object(self.engine, "execute", return_value=ActionReceipt("mock", True, output={"password": "privatevalue", "echo": "privatevalue"})) as execute:
            self.assertEqual(self.armed("act", self.act | dict(confirm="wrong"), "act:window")[0], 400)
            for fields in ({"max_tier": True}, {"max_tier": 4}, {"params": []}, {"intents": []}, {"reason": ""}):
                self.assertEqual(self.armed("act", self.act | fields, "act:window")[0], 400)
            self.assertEqual(self.armed("act", self.act | dict(params={"hwnd": 999}), "act:window")[0], 403)
            execute.assert_not_called()
            code, result = self.armed("act", self.act | dict(max_tier=2), "act:window")
            self.assertEqual(code, 200, result); execute.assert_called_once()
            intent = execute.call_args.args[0]; scope = execute.call_args.kwargs["scope"]
            self.assertIsInstance(intent, ActionIntent); self.assertEqual(intent.params["hwnd"], 100)
            self.assertEqual(intent.max_tier, ChannelTier.TIER_2_SEMANTIC_AX); self.assertEqual(scope.allowed_operations, ("invoke",))
            self.assertNotIn("privatevalue", json.dumps(result))
        self.assertTrue(self.engine.verify_audit()["ok"])
        receipt = ActionReceipt("denied", False, pre_guard_passed=False, error="denied")
        with patch.object(self.engine, "execute", return_value=receipt):
            self.assertEqual(self.armed("act", self.act, "act:window")[0], 403)

    def test_act_changed_target_and_macro_cannot_expand_single_step(self):
        token = self.arm("act:window")
        self.engine.register_target(target_id="window", hwnd=101)
        with patch.object(self.engine, "execute") as execute:
            self.assertEqual(self.call("act", self.act, arm=token)[0], 409)
            with patch.object(self.engine.compiler, "match_skill", return_value=self.skill()):
                self.assertEqual(self.armed("act", self.act, "act:window")[0], 409)
            execute.assert_not_called()

    def test_persistent_batch_capture_and_missing_compiler_boundaries(self):
        with patch.object(self.engine, "execute") as execute:
            for operation in ("capture", "anchor_watch", "speculative_batch", "visual_rule"):
                body = self.act | dict(operation=operation, confirm="uia:" + operation + ":window")
                self.assertEqual(self.armed("act", body, "act:window")[0], 400)
            execute.assert_not_called()
        with patch.object(self.engine, "compiler", None):
            self.assertEqual(self.call("skills/status")[1], dict(skills=[], supported=False))
            self.assertEqual(self.armed("skills/toggle", dict(skill_id="missing", enabled=True, reason="test"), "skills")[0], 503)

    def test_actual_router_policy_denies_remote_without_actuation(self):
        self.engine.register_target(target_id="remote", ws_url="ws://example.invalid:9222/page")
        body = dict(domain="cdp", operation="evaluate_js", target="remote", params={"expression": "1"}, reason="policy test", confirm="cdp:evaluate_js:remote")
        code, result = self.armed("act", body, "act:remote")
        self.assertEqual(code, 403, result)
        rows = self.engine.kernel.storage.list_receipts()
        self.assertEqual(len(rows), 1); self.assertFalse(rows[0]["receipt"].pre_guard_passed)

    def test_native_ooda_controller_respects_step_budget_and_reaps(self):
        from jizaihou.compiler.ooda_loop import OodaController
        isolated = OodaController(self.engine)
        with patch("jizaihou.bridges.web_ui._BUILTIN_UI_PLUGINS", ()):
            ui = JizaiWebWorkbench(self.engine, token="admin")
        with patch.object(ui, "plugins_disabled", False): register_automation_plugin(ui, ooda_factory=lambda engine: isolated)
        self.addCleanup(ui.stop)
        release = threading.Event()
        def packet(session):
            self.assertTrue(release.wait(2))
            return {"phase": "streaming"}
        with patch.object(self.engine, "poll_signal_session", side_effect=packet) as poll, \
             patch.object(self.engine, "list_signal_rules", return_value=[]):
            isolated.configure_budgets(max_iterations_per_loop=1, max_calls_per_loop=1, max_runtime_sec_per_loop=2)
            isolated.start_loop("budget-test", "signal", target_id="window", interval_sec=1)
            with isolated._lock: thread = isolated._loops["budget-test"][2]
            release.set()
            thread.join(timeout=2)
            self.assertFalse(thread.is_alive()); self.assertEqual(poll.call_count, 1)
        self.assertFalse(isolated.list_loops())

    def test_frontend_contract(self):
        root = Path(__file__).parents[1] / "jizaihou/bridges/ui_assets/plugins"
        js = (root / "automation.js").read_text(encoding="utf-8"); css = (root / "automation.css").read_text(encoding="utf-8")
        self.assertNotRegex(js + css, r"innerHTML|\beval\s*\(|\bstyle\s*=|#[0-9a-fA-F]{3,8}\b|(?:rgb|hsl)a?\s*\(|data:|blob:")
        self.assertIn("var(--danger)", css)
        for word in ("read_only", "X-Jizai-Arm", "ctx.kit.confirm", "expected", "blocked_unknown", "AbortController", "clearInterval"):
            self.assertIn(word, js)
