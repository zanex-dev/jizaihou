"""Offline least-privilege scopes and request-local Bearer roles."""

from contextlib import closing
import http.client
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from jizaihou.bridges.web_ui import JizaiWebWorkbench
from jizaihou.core.contracts import ActionIntent
from jizaihou.engine import JizaiEngine
from jizaihou.security.taint_gate import CapabilityScope, TaintPolicyGate


class TokenScopeTests(unittest.TestCase):
    def test_scope_rejects_writes_unknowns_and_malformed_operations(self):
        gate = TaintPolicyGate()
        scope = CapabilityScope(read_only=True, allowed_operations=(" STATE_MUTATE ", "snapshot"))
        for operation in ("state_mutate", "STATE_MUTATE", " state_freeze ", "state_undo",
                          "jct_import", "toggle_writable", "unknown_future_write", ""):
            if not operation:
                with self.assertRaises(ValueError):
                    ActionIntent("scope", "reality", operation)
                continue
            self.assertFalse(gate.evaluate(ActionIntent("scope", "reality", operation), scope).allowed, operation)
        self.assertTrue(gate.evaluate(ActionIntent("scope", "desktop", "snapshot"), scope).allowed)
        limited = CapabilityScope(allowed_operations=[" SNAPSHOT "])
        self.assertFalse(gate.evaluate(ActionIntent("scope", "reality", "state_mutate"), limited).allowed)
        self.assertTrue(gate.evaluate(ActionIntent("scope", "reality", "state_mutate")).allowed)
        for kwargs in ({"read_only": "false"}, {"allowed_operations": "snapshot"},
                       {"allowed_operations": [False]}, {"allowed_operations": [""]}):
            with self.assertRaises((ValueError, TypeError)):
                CapabilityScope(**kwargs)
        readonly = CapabilityScope(read_only=True)
        for params in ({"method": "Runtime.evaluate"}, {"method": 1}, {"method": []},
                       {"method": {}}, {"method": None}, {"method": "DOM.getDocument", "script": "x"}):
            self.assertFalse(gate.evaluate(ActionIntent("scope", "cdp", "cdp_call", params=params), readonly).allowed)
        self.assertTrue(gate.evaluate(ActionIntent("scope", "cdp", "cdp_call", params={"method": "DOM.getDocument"}), readonly).allowed)

    def test_scopes_keep_path_host_tier_and_taint_restrictions_and_audit_denials(self):
        from jizaihou.core.contracts import ChannelTier, OriginTrust

        gate = TaintPolicyGate()
        readonly = CapabilityScope(read_only=True)
        for operation in ("state_redo", "state_commit", "state_unfreeze", "state_watch", "state_trace_start"):
            verdict = gate.evaluate(ActionIntent("scope", "reality", operation), readonly)
            self.assertEqual(verdict.reason, "read_only_scope_denied")
        valid = ActionIntent("scope", "desktop", "snapshot")
        object.__setattr__(valid, "operation", [])
        self.assertEqual(gate.evaluate(valid, readonly).reason, "invalid_operation")
        for operation in ("snapshot", " SNAPSHOT "):
            intent = ActionIntent("scope", "desktop", operation, preferred_tier=ChannelTier.TIER_2_SEMANTIC_AX)
            self.assertFalse(gate.evaluate(intent, CapabilityScope(read_only=True, max_tier=ChannelTier.TIER_0_PROGRAMMATIC)).allowed)
        outside = ActionIntent("scope", "cdp", " CDP_CALL ", params={"method": "DOM.getDocument", "ws_url": "ws://example.invalid/devtools/page/1"})
        self.assertFalse(gate.evaluate(outside, readonly).allowed)
        file_read = ActionIntent("scope", "file", " READ ", target="outside/data.txt")
        self.assertFalse(gate.evaluate(file_read, CapabilityScope(read_only=True, allowed_paths=("allowed",))).allowed)
        tainted = ActionIntent("scope", "reality", " STATE_SCAN_FIRST ", params={"native": True}, origin_trust=OriginTrust.UNTRUSTED_EXTERNAL)
        self.assertFalse(gate.evaluate(tainted).allowed)
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as home, JizaiEngine(home=home, load_plugins=False, drivers=[]) as engine:
            receipt = engine.execute(ActionIntent("scope", "reality", "state_mutate"), scope=readonly)
            self.assertFalse(receipt.ok)
            self.assertTrue(any(event["event_type"] == "policy_blocked" for event in engine.kernel.storage.list_audit_events()))
            self.assertTrue(engine.verify_audit()["ok"])

    def test_roles_read_queries_and_write_priority(self):
        with tempfile.TemporaryDirectory() as temp, patch.dict(os.environ, {
                "JIZAIHOU_DISABLE_PLUGINS": "0", "JIZAIHOU_DISABLED_PLUGINS": ""}):
            with JizaiEngine(home=Path(temp), load_plugins=False, drivers=[]) as engine:
                engine.list_windows = lambda: []
                with JizaiWebWorkbench(engine, token="admin-test", read_only_token="reader-test") as ui:
                    ui.register_api_route("POST", "/api/custom-write", lambda request: {"role": request.token_role})
                    ui.register_api_route("POST", "/api/custom-read", lambda request: {
                        "read_only": request.capability_scope.read_only}, read_only=True)
                    def call(path, token="reader-test", method="GET", body=None):
                        with closing(http.client.HTTPConnection(ui.host, ui.port, timeout=3)) as conn:
                            conn.request(method, path, body=json.dumps(body) if body is not None else None,
                                         headers={"Authorization": "Bearer " + token})
                            with conn.getresponse() as response:
                                return response.status, json.loads(response.read())
                    for token, role in (("admin-test", "admin"), ("reader-test", "read_only")):
                        status, manifest = call("/api/ui/manifest", token)
                        self.assertEqual(status, 200)
                        self.assertEqual(manifest["auth_role"], role)
                        self.assertEqual(manifest["read_only"], role == "read_only")
                        self.assertNotIn(token, json.dumps(manifest))
                    for path in ("/api/status", "/api/targets", "/api/trainer/slots", "/api/audit/verify"):
                        self.assertEqual(call(path)[0], 200, path)
                    self.assertEqual(call("/api/custom-write", method="POST"), (403, {"error": "readonly_token"}))
                    self.assertEqual(call("/api/custom-write", "admin-test", "POST"), (200, {"role": "admin"}))
                    self.assertEqual(call("/api/custom-read", method="POST"), (200, {"read_only": True}))
                    self.assertEqual(call("/api/custom-read", "wrong", "POST")[0], 401)
                    self.assertEqual(call("/api/trainer/inspect", method="POST", body={"target": "missing"})[0], 404)
                    self.assertEqual(call("/api/observe/snapshot", method="POST", body={"hwnd": True})[0], 400)
                    engine.register_state_slot("demo", {"hp": 10})
                    with patch.object(engine, "execute", wraps=engine.execute) as execute:
                        self.assertEqual(call("/api/trainer/inspect", method="POST", body={"target": "demo", "path": "hp"})[0], 200)
                        self.assertTrue(execute.call_args.kwargs["scope"].read_only)
                for reader in ("admin-test", "", False, "bad token"):
                    with self.assertRaises(ValueError):
                        JizaiWebWorkbench(engine, token="admin-test", read_only_token=reader)


if __name__ == "__main__":
    unittest.main()
