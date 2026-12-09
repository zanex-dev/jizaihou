"""Approval mutations reuse target-bound arms and staging CAS."""
from contextlib import closing
import http.client
import json
import os
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import MagicMock, patch

from jizaihou.bridges.web_ui import JizaiWebWorkbench
from jizaihou.compiler.signal_trigger import SignalRuleTrigger, SignalTriggerRule
from jizaihou.core.contracts import PolicyPatch
from jizaihou.engine import JizaiEngine
from jizaihou.protocol.jrp import Tier0RealityProtocolDriver


class ApprovalTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True); self.addCleanup(temp.cleanup)
        env = patch.dict(os.environ, {"JIZAIHOU_DISABLE_PLUGINS": "0"}); env.start(); self.addCleanup(env.stop)
        self.engine = JizaiEngine(home=temp.name, load_plugins=False, drivers=[]); self.addCleanup(self.engine.close)
        self.engine.register_state_slot("slot", {"x": 1})
        self.engine.router.set_drivers([Tier0RealityProtocolDriver(self.engine.state_slots)])
        self.ui = JizaiWebWorkbench(self.engine, token="admin", read_only_token="reader").start(); self.addCleanup(self.ui.stop)
        self.rule = SignalTriggerRule("r", "reality", "state_inspect", "slot", target_id="slot")

    def call(self, path, body=None, method=None, arm=None, reader=False):
        headers = {"Authorization": "Bearer " + ("reader" if reader else "admin"), "Content-Type": "application/json"}
        if arm: headers["X-Jizai-Arm"] = arm
        with closing(http.client.HTTPConnection(self.ui.host, self.ui.port, timeout=3)) as conn:
            conn.request(method or ("POST" if body is not None else "GET"), path,
                         json.dumps(body) if body is not None else None, headers)
            with conn.getresponse() as response: return response.status, json.loads(response.read())

    def arm(self):
        return self.call("/api/trainer/write/arm", {"target": "slot"})[1]["arm_token"]

    def stage(self):
        return self.engine.stage_candidate("policy_patch", PolicyPatch("patch", "r", "upsert",
            rule_payload=self.rule.to_dict()), target_id="slot")["candidate_id"]

    def test_candidate_validate_arm_promote_and_reason_audit(self):
        cid = self.stage()
        route = "/api/approval/candidates/"
        self.assertEqual(self.call(route + "promote", {"candidate_id": cid, "reason": "approved"})[0], 409)
        code, result = self.call(route + "validate", {"candidate_id": cid})
        self.assertEqual(code, 200); self.assertEqual(result["candidate"]["status"], "validated")
        count = self.engine.verify_audit()["count"]
        code, result = self.call(route + "promote", {"candidate_id": cid, "reason": "approved"}, arm=self.arm())
        self.assertEqual(code, 200); self.assertEqual(result["candidate"]["status"], "promoted")
        self.assertEqual(self.engine.verify_audit()["count"], count + 1)
        self.assertIsNotNone(self.engine.get_signal_rule("r"))
        self.assertEqual(self.call(route + "reject", {"candidate_id": cid, "reason": ""}, arm=self.arm())[0], 400)

    def test_promoted_reason_is_sanitized_in_the_original_audit_event(self):
        cid = self.stage()
        route = "/api/approval/candidates/"
        self.assertEqual(self.call(route + "validate", {"candidate_id": cid})[0], 200)
        reason = "approved admin reader /private/example/file " + "x" * 400
        code, result = self.call(route + "promote", {"candidate_id": cid, "reason": reason}, arm=self.arm())
        self.assertEqual(code, 200, result)
        hub = self.engine.kernel.storage
        with hub._lock:
            rows = hub._conn.execute("SELECT payload_json FROM audit_events WHERE event_type='candidate_promoted'").fetchall()
        self.assertEqual(len(rows), 1)
        payload = json.loads(rows[0][0])
        self.assertEqual(payload["reason"], result["reason"])
        self.assertLessEqual(len(payload["reason"]), 500)
        for secret in ("admin", "reader", "/private/example/file"):
            self.assertNotIn(secret, payload["reason"])
        self.assertTrue(self.engine.verify_audit()["ok"])

    def test_rules_readonly_binding_and_unknown_breaker(self):
        rule = self.rule.to_dict()
        self.assertEqual(self.call("/api/approval/rules", {"rule": rule}, reader=True), (403, {"error": "readonly_token"}))
        self.assertEqual(self.call("/api/approval/rules", {"rule": rule})[0], 409)
        arm = self.arm()
        self.assertEqual(self.call("/api/approval/rules", {"rule": rule}, arm=arm)[0], 200)
        trigger = SignalRuleTrigger([self.rule], engine=self.engine)
        trigger._states[("slot", "r")] = {"breaker_state": "blocked_unknown"}
        self.engine.ooda._triggers["mock"] = trigger
        self.assertTrue(self.call("/api/approval/rules")[1]["rules"][0]["breaker_blocked"])
        for body, method in (({"rule": {**rule, "operation": "state_mutate"}}, "POST"), ({"rule_id": "r"}, "DELETE")):
            self.assertEqual(self.call("/api/approval/rules", body, method=method, arm=arm),
                             (409, {"error": "outcome_unknown_blocked"}))
        self.engine.register_state_slot("other", {"x": 1})
        self.assertEqual(self.call("/api/approval/rules", {"rule": {**rule, "target": "other"}}, arm=arm)[0], 403)

    def test_reject_validation_and_unarmed_stop(self):
        cid = self.stage(); arm = self.arm()
        result = self.call("/api/approval/candidates/reject", {"candidate_id": cid, "reason": "not needed"}, arm=arm)
        self.assertEqual(result[0], 200); self.assertEqual(result[1]["candidate"]["diagnostics"]["reason"], "not needed")
        with patch.object(self.engine, "stop_ooda_loop", return_value=True) as stop:
            self.assertEqual(self.call("/api/approval/ooda/stop", {"loop_id": "loop"})[0], 200)
            stop.assert_called_once_with("loop")
        for path, body in (("candidates/validate", {"candidate_id": False}), ("rules", {"rule": {"unknown": True}}),
                           ("ooda/stop", {"loop_id": "loop", "start": True})):
            self.assertEqual(self.call("/api/approval/" + path, body)[0], 400)
        self.assertEqual(self.call("/api/approval/candidates?status=quarantined", reader=True)[0], 200)

    def test_stopping_loop_preserves_unknown_breaker_across_workbenches(self):
        self.engine.save_signal_rule(self.rule)
        trigger = SignalRuleTrigger([self.rule], engine=self.engine)
        trigger._states[("slot", "r")] = {"breaker_state": "blocked_unknown"}
        self.engine.ooda._triggers["mock"] = trigger
        with patch.object(self.engine, "stop_ooda_loop", side_effect=lambda _: self.engine.ooda._triggers.clear() or True):
            self.assertEqual(self.call("/api/approval/ooda/stop", {"loop_id": "mock"})[0], 200)
        previous = self.ui
        with JizaiWebWorkbench(self.engine, token="admin", read_only_token="reader") as ui:
            try:
                self.ui = ui
                self.assertEqual(self.call("/api/approval/rules", {"rule_id": "r", "enabled": True}, arm=self.arm()),
                                 (409, {"error": "outcome_unknown_blocked"}))
            finally: self.ui = previous

    def test_listing_retired_ooda_preserves_permanent_breaker(self):
        self.engine.save_signal_rule(self.rule)
        trigger = SignalRuleTrigger([self.rule], engine=self.engine)
        trigger._states[("slot", "r")] = {"breaker_state": "blocked_unknown"}
        done = threading.Event(); done.set()
        thread = MagicMock(); thread.is_alive.return_value = False
        self.engine.ooda._triggers["loop"] = trigger
        self.engine.ooda._loops["loop"] = ({"loop_id": "loop"}, done, thread)
        self.assertEqual(self.call("/api/approval/ooda"), (200, {"loops": []}))
        self.assertEqual(self.call("/api/approval/rules", {"rule_id": "r", "enabled": True}, arm=self.arm()),
                         (409, {"error": "outcome_unknown_blocked"}))

    def test_audited_unknown_survives_trigger_retirement_outside_approval(self):
        self.engine.save_signal_rule(self.rule)
        self.engine.audit_ledger.append("ooda_rule_fire", {"rule_id": "r",
            "execution_result": {"post_diff": {"execution_state": "outcome_unknown"}}})
        self.assertEqual(self.call("/api/approval/rules", {"rule_id": "r", "enabled": True}, arm=self.arm()),
                         (409, {"error": "outcome_unknown_blocked"}))

    def test_rule_toggle_preserves_redacted_parameters_and_trust(self):
        rule = SignalTriggerRule("r", "reality", "state_inspect", "slot", target_id="slot",
                                 param_template={"path": "x"}, source_trust="untrusted_external")
        self.engine.save_signal_rule(rule)
        listed = self.call("/api/approval/rules")[1]["rules"][0]
        self.assertEqual(listed["param_template"], "[REDACTED]")
        code, _ = self.call("/api/approval/rules", {"rule_id": "r", "enabled": False}, arm=self.arm())
        self.assertEqual(code, 200)
        saved = self.engine.get_signal_rule("r")
        self.assertFalse(saved.enabled)
        self.assertEqual(saved.param_template, {"path": "x"})
        self.assertEqual(saved.source_trust, "untrusted_external")

    def test_frontend_csp_admin_and_details(self):
        source = (Path(__file__).parents[1] / "jizaihou/bridges/ui_assets/plugins/approval.js").read_text(encoding="utf-8")
        for word in ("read_only", "X-Jizai-Arm", "details", "outcome_unknown", "candidates", "rules", "ooda"):
            self.assertIn(word, source)
        self.assertNotRegex(source, r"innerHTML|\bstyle\s*=|\beval\s*\(|data:")
