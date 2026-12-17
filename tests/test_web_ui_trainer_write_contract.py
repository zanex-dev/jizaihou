"""Wave 2D blackbox contract tests for the trainer_write web plugin.

Locked into W2D before implementation; all tests must fail red while
jizaihou.bridges.web_ui_trainer_write is absent and pass green once W2D lands.
"""

from contextlib import closing, ExitStack
import http.client
import json
import os
from pathlib import Path
import struct
import tempfile
import time
import unittest
from unittest.mock import patch

from jizaihou.backends.win32_memory import (
    AntiCheatBlockedError,
    MockProcessMemoryBackend,
    ProcessInfo,
)
from jizaihou.bridges.web_ui import JizaiWebWorkbench
from jizaihou.engine import JizaiEngine
from jizaihou.protocol.jrp import Tier0RealityProtocolDriver


class TrainerWriteContractTests(unittest.TestCase):
    """Blackbox HTTP contract tests for /api/trainer/write/*."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.home = Path(self.tmp.name)
        env = patch.dict(
            os.environ,
            {
                "JIZAIHOU_DISABLE_PLUGINS": "0",
                "JIZAIHOU_DISABLED_PLUGINS": "trainer,trainer_write",
            },
        )
        env.start()
        self.addCleanup(env.stop)

        self.engine = JizaiEngine(home=self.home, load_plugins=False, drivers=[])
        self.engine.router.set_drivers([Tier0RealityProtocolDriver(self.engine.state_slots)])
        self.addCleanup(self.engine.close)

        windows = patch.object(
            self.engine,
            "list_windows",
            return_value=[{"pid": 123, "title": "Demo window"}],
        )
        windows.start()
        self.addCleanup(windows.stop)

        processes = [
            ProcessInfo(123, "demo.exe"),
            ProcessInfo(456, "other.exe"),
            ProcessInfo(457, "slot3.exe"),
            ProcessInfo(458, "slot4.exe"),
            ProcessInfo(459, "slot5.exe"),
        ]
        self.backend = MockProcessMemoryBackend(processes)
        self.memory = self.backend.add_region(123, 0x1000, struct.pack("<ii", 10, 20))
        self.freeze_region_1 = self.backend.add_region(123, 0x3000, b"\x00" * 256)
        self.memory_other = self.backend.add_region(456, 0x2000, struct.pack("<ii", 30, 40))
        self.freeze_region_2 = self.backend.add_region(456, 0x4000, b"\x00" * 256)
        self.freeze_region_3 = self.backend.add_region(457, 0x5000, b"\x00" * 256)
        self.freeze_region_4 = self.backend.add_region(458, 0x6000, b"\x00" * 256)
        self.freeze_region_5 = self.backend.add_region(459, 0x7000, b"\x00" * 256)

        self.ui = JizaiWebWorkbench(self.engine, token="trainer-write-test")
        self.addCleanup(self.ui.stop)
        self.ui.unregister_plugin("trainer_write")
        self.ui.unregister_plugin("trainer")
        self.ui._disabled -= {"trainer", "trainer_write"}

        from jizaihou.bridges.web_ui_trainer import register_trainer_plugin
        from jizaihou.bridges.web_ui_trainer_write import register_trainer_write_plugin

        register_trainer_plugin(self.ui, process_backend_factory=lambda: self.backend)
        register_trainer_write_plugin(self.ui)
        self.ui.start()

    def _raw_request(self, ui, full_path, method="GET", body=None, headers=None, auth=True):
        fields = {"Authorization": "Bearer trainer-write-test"} if auth else {}
        if body is not None:
            fields["Content-Type"] = "application/json"
        fields.update(headers or {})
        with closing(http.client.HTTPConnection(ui.host, ui.port, timeout=3)) as conn:
            conn.request(
                method,
                full_path,
                body=None if body is None else json.dumps(body),
                headers=fields,
            )
            with conn.getresponse() as response:
                raw = response.read()
                payload = json.loads(raw) if raw else {}
                return response.status, payload

    def trainer_request(self, path, method="GET", body=None, headers=None):
        return self._raw_request(self.ui, "/api/trainer/" + path, method=method, body=body, headers=headers)

    def write_request(self, path, method="POST", body=None, arm_token=None, headers=None):
        req_headers = dict(headers or {})
        if arm_token is not None:
            req_headers["X-Jizai-Arm"] = arm_token
        return self._raw_request(
            self.ui,
            "/api/trainer/write/" + path,
            method=method,
            body=body,
            headers=req_headers,
        )

    def attach(self, pid=123):
        code, data = self.trainer_request("attach", "POST", {"pid": pid})
        self.assertEqual(code, 201, data)
        self.assertTrue(data["inspect_only"])
        return data["slot_id"]

    def make_writable(self, target):
        code, data = self.write_request(
            "toggle-writable",
            "POST",
            {"target": target, "writable": True, "confirm": target},
        )
        self.assertEqual(code, 200, data)
        return data

    def arm(self, target):
        code, data = self.write_request("arm", "POST", {"target": target})
        self.assertIn(code, (200, 201), data)
        return data["arm_token"], data

    def _advance_clock(self, stack, delta_seconds):
        import sys

        orig_monotonic = time.monotonic
        orig_time = time.time
        stack.enter_context(patch("time.monotonic", lambda: orig_monotonic() + delta_seconds))
        stack.enter_context(patch("time.time", lambda: orig_time() + delta_seconds))
        mod = sys.modules.get("jizaihou.bridges.web_ui_trainer_write")
        if mod is not None:
            if callable(getattr(mod, "monotonic", None)):
                stack.enter_context(patch.object(mod, "monotonic", lambda: orig_monotonic() + delta_seconds))
            if getattr(mod, "time", None) is orig_time:
                stack.enter_context(patch.object(mod, "time", lambda: orig_time() + delta_seconds))

    def test_01_mutate_without_arm_returns_409_not_armed(self):
        target = self.attach(123)
        self.make_writable(target)
        code, data = self.write_request(
            "mutate",
            "POST",
            {"target": target, "path": "0x1000:i32", "value": 99, "value_type": "i32"},
        )
        self.assertEqual(code, 409, data)
        self.assertEqual(data.get("error"), "not_armed")

        code2, data2 = self.write_request(
            "mutate",
            "POST",
            {"target": target, "path": "0x1000:i32", "value": 99, "value_type": "i32"},
            arm_token="bogus-invalid-token",
        )
        self.assertEqual(code2, 409, data2)
        self.assertEqual(data2.get("error"), "not_armed")

    def test_02_arm_binding_ttl_expiry_and_disarm(self):
        slot_a = self.attach(123)
        slot_b = self.attach(456)
        self.make_writable(slot_a)
        self.make_writable(slot_b)

        token_a, arm_data = self.arm(slot_a)
        self.assertIsInstance(token_a, str)
        is_hex = all(ch in "0123456789abcdefABCDEF" for ch in token_a)
        self.assertGreaterEqual(len(token_a), 32 if is_hex else 22)
        self.assertGreater(arm_data["expires_in"], 0)
        self.assertLessEqual(arm_data["expires_in"], 120)

        code_mismatch, data_mismatch = self.write_request(
            "mutate",
            "POST",
            {"target": slot_b, "path": "0x2000:i32", "value": 77, "value_type": "i32"},
            arm_token=token_a,
        )
        self.assertEqual(code_mismatch, 403, data_mismatch)
        self.assertEqual(data_mismatch.get("error"), "arm_target_mismatch")

        with ExitStack() as stack:
            self._advance_clock(stack, 130.0)
            code_exp, data_exp = self.write_request(
                "mutate",
                "POST",
                {"target": slot_a, "path": "0x1000:i32", "value": 55, "value_type": "i32"},
                arm_token=token_a,
            )
        self.assertEqual(code_exp, 409, data_exp)
        self.assertEqual(data_exp.get("error"), "arm_expired")

        token_a2, _ = self.arm(slot_a)
        code_disarm, data_disarm = self.write_request("disarm", "POST", {"target": slot_a})
        self.assertEqual(code_disarm, 200, data_disarm)

        code_after, data_after = self.write_request(
            "mutate",
            "POST",
            {"target": slot_a, "path": "0x1000:i32", "value": 55, "value_type": "i32"},
            arm_token=token_a2,
        )
        self.assertEqual(code_after, 409, data_after)
        self.assertEqual(data_after.get("error"), "not_armed")

    def test_03_readonly_slot_and_toggle_writable_confirm(self):
        target = self.attach(123)
        token, _ = self.arm(target)

        code_ro, data_ro = self.write_request(
            "mutate",
            "POST",
            {"target": target, "path": "0x1000:i32", "value": 88, "value_type": "i32"},
            arm_token=token,
        )
        self.assertEqual(code_ro, 403, data_ro)
        self.assertEqual(data_ro.get("error"), "readonly_slot")

        code_bad_confirm, data_bad_confirm = self.write_request(
            "toggle-writable",
            "POST",
            {"target": target, "writable": True, "confirm": "wrong-slot-id"},
        )
        self.assertIn(code_bad_confirm, (400, 403), data_bad_confirm)
        self.assertIn("error", data_bad_confirm)

        code_still_ro, data_still_ro = self.write_request(
            "mutate",
            "POST",
            {"target": target, "path": "0x1000:i32", "value": 88, "value_type": "i32"},
            arm_token=token,
        )
        self.assertEqual(code_still_ro, 403, data_still_ro)
        self.assertEqual(data_still_ro.get("error"), "readonly_slot")

        self.make_writable(target)
        code_ok, data_ok = self.write_request(
            "mutate",
            "POST",
            {"target": target, "path": "0x1000:i32", "value": 88, "value_type": "i32"},
            arm_token=token,
        )
        self.assertEqual(code_ok, 200, data_ok)
        self.assertEqual(struct.unpack("<i", self.memory[:4])[0], 88)

    def test_04_dry_run_mutate_expected_rev_undo_redo(self):
        target = self.attach(123)
        self.make_writable(target)
        token, _ = self.arm(target)

        code_dry, data_dry = self.write_request(
            "mutate",
            "POST",
            {
                "target": target,
                "path": "0x1000:i32",
                "value": 99,
                "value_type": "i32",
                "dry_run": True,
            },
            arm_token=token,
        )
        self.assertEqual(code_dry, 200, data_dry)
        self.assertEqual(data_dry.get("before"), 10)
        self.assertEqual(data_dry.get("after"), 99)
        self.assertEqual(struct.unpack("<i", self.memory[:4])[0], 10)

        code_mut, data_mut = self.write_request(
            "mutate",
            "POST",
            {"target": target, "path": "0x1000:i32", "value": 99, "value_type": "i32"},
            arm_token=token,
        )
        self.assertEqual(code_mut, 200, data_mut)
        self.assertEqual(struct.unpack("<i", self.memory[:4])[0], 99)
        rev = data_mut.get("rev")
        stale_rev = (rev + 9999) if isinstance(rev, int) else "stale-rev-000"

        code_rev, data_rev = self.write_request(
            "mutate",
            "POST",
            {
                "target": target,
                "path": "0x1000:i32",
                "value": 123,
                "value_type": "i32",
                "expected_rev": stale_rev,
            },
            arm_token=token,
        )
        self.assertEqual(code_rev, 409, data_rev)
        self.assertEqual(data_rev.get("error"), "rev_conflict")
        self.assertEqual(struct.unpack("<i", self.memory[:4])[0], 99)

        code_undo, data_undo = self.write_request("undo", "POST", {"target": target}, arm_token=token)
        self.assertEqual(code_undo, 200, data_undo)
        self.assertEqual(struct.unpack("<i", self.memory[:4])[0], 10)

        code_redo, data_redo = self.write_request("redo", "POST", {"target": target}, arm_token=token)
        self.assertEqual(code_redo, 200, data_redo)
        self.assertEqual(struct.unpack("<i", self.memory[:4])[0], 99)

    def test_05_freeze_limits_and_panic_clears_all(self):
        slot_1 = self.attach(123)
        self.make_writable(slot_1)
        tok_1, _ = self.arm(slot_1)

        for idx in range(32):
            code, data = self.write_request(
                "freeze",
                "POST",
                {
                    "target": slot_1,
                    "path": f"0x{0x3000 + idx * 4:x}:i32",
                    "value": idx + 1,
                    "interval_ms": 500,
                },
                arm_token=tok_1,
            )
            self.assertIn(code, (200, 201), data)

        code_over_slot, data_over_slot = self.write_request(
            "freeze",
            "POST",
            {
                "target": slot_1,
                "path": f"0x{0x3000 + 32 * 4:x}:i32",
                "value": 33,
                "interval_ms": 500,
            },
            arm_token=tok_1,
        )
        self.assertEqual(code_over_slot, 429, data_over_slot)

        code_rules, data_rules = self.write_request(
            f"rules?target={slot_1}",
            "GET",
        )
        self.assertEqual(code_rules, 200, data_rules)
        rules = data_rules.get("rules") if isinstance(data_rules, dict) else data_rules
        self.assertEqual(len(rules), 32)

        slot_tokens = [(slot_1, tok_1)]
        for pid, base in ((456, 0x4000), (457, 0x5000), (458, 0x6000)):
            sid = self.attach(pid)
            self.make_writable(sid)
            tok, _ = self.arm(sid)
            slot_tokens.append((sid, tok))
            for idx in range(32):
                code, data = self.write_request(
                    "freeze",
                    "POST",
                    {
                        "target": sid,
                        "path": f"0x{base + idx * 4:x}:i32",
                        "value": idx + 1,
                        "interval_ms": 500,
                    },
                    arm_token=tok,
                )
                self.assertIn(code, (200, 201), data)

        slot_5 = self.attach(459)
        self.make_writable(slot_5)
        tok_5, _ = self.arm(slot_5)
        slot_tokens.append((slot_5, tok_5))
        code_over_global, data_over_global = self.write_request(
            "freeze",
            "POST",
            {
                "target": slot_5,
                "path": "0x7000:i32",
                "value": 1,
                "interval_ms": 500,
            },
            arm_token=tok_5,
        )
        self.assertEqual(code_over_global, 429, data_over_global)

        code_panic, data_panic = self.write_request("panic", "POST", {})
        self.assertEqual(code_panic, 200, data_panic)
        int_values = [v for v in data_panic.values() if isinstance(v, int) and not isinstance(v, bool)]
        self.assertTrue(any(v >= 128 for v in int_values), data_panic)
        self.assertTrue(any(v >= 5 for v in int_values), data_panic)

        code_rules_after, data_rules_after = self.write_request("rules", "GET")
        self.assertEqual(code_rules_after, 200, data_rules_after)
        rules_after = data_rules_after.get("rules") if isinstance(data_rules_after, dict) else data_rules_after
        self.assertEqual(len(rules_after), 0)

        for sid, tok in slot_tokens:
            code_mut, data_mut = self.write_request(
                "mutate",
                "POST",
                {"target": sid, "path": "0x1000:i32", "value": 1, "value_type": "i32"},
                arm_token=tok,
            )
            self.assertEqual(code_mut, 409, data_mut)
            self.assertEqual(data_mut.get("error"), "not_armed")

    def test_06_jct_export_import_and_path_forbidden(self):
        self.engine.kernel.storage.save_trainer_table(
            {"app_name": "demo_app", "repo_fingerprint": "fp-demo"}
        )

        code_exp, data_exp = self.write_request(
            "jct/export",
            "POST",
            {"app_name": "demo_app", "filename": "demo_pack.jct.json"},
        )
        self.assertIn(code_exp, (200, 201), data_exp)
        exported = self.home / "exports" / "demo_pack.jct.json"
        self.assertTrue(exported.is_file())

        code_imp, data_imp = self.write_request(
            "jct/import",
            "POST",
            {"filename": "demo_pack.jct.json", "app_name": "demo_app"},
        )
        self.assertIn(code_imp, (200, 201), data_imp)

        outside = self.home / "outside_secret.jct.json"
        outside.write_text(exported.read_text(encoding="utf-8"), encoding="utf-8")

        for bad_name in ("../outside_secret.jct.json", "..\\outside_secret.jct.json", str(outside)):
            for route in ("jct/export", "jct/import"):
                body = (
                    {"app_name": "demo_app", "filename": bad_name}
                    if route == "jct/export"
                    else {"filename": bad_name}
                )
                code_bad, data_bad = self.write_request(route, "POST", body)
                self.assertEqual(code_bad, 403, (route, bad_name, data_bad))
                self.assertEqual(data_bad.get("error"), "path_forbidden")

        link_path = self.home / "exports" / "escape.jct.json"
        try:
            os.symlink(outside, link_path)
            symlink_patches = ExitStack()
        except OSError:
            link_path.write_text(outside.read_text(encoding="utf-8"), encoding="utf-8")
            orig_resolve = Path.resolve
            symlink_patches = ExitStack()
            symlink_patches.enter_context(
                patch.object(Path, "is_symlink", autospec=True, side_effect=lambda p: p.name == "escape.jct.json")
            )
            symlink_patches.enter_context(
                patch.object(
                    Path,
                    "resolve",
                    autospec=True,
                    side_effect=lambda p, strict=False: outside if p.name == "escape.jct.json" else orig_resolve(p, strict=strict),
                )
            )
        with symlink_patches:
            code_sym, data_sym = self.write_request(
                "jct/import",
                "POST",
                {"filename": "escape.jct.json"},
            )
        self.assertEqual(code_sym, 403, data_sym)
        self.assertEqual(data_sym.get("error"), "path_forbidden")

    def test_07_write_rate_limit_per_target(self):
        slot_a = self.attach(123)
        slot_b = self.attach(456)
        self.make_writable(slot_a)
        self.make_writable(slot_b)
        with patch("jizaihou.bridges.web_ui_trainer_write.time.monotonic", return_value=1000.0):
            tok_a, _ = self.arm(slot_a)
            tok_b, _ = self.arm(slot_b)

            statuses = []
            errors = []
            for idx in range(25):
                code, data = self.write_request(
                    "mutate",
                    "POST",
                    {"target": slot_a, "path": "0x1000:i32", "value": idx + 1, "value_type": "i32"},
                    arm_token=tok_a,
                )
                statuses.append(code)
                if code == 429:
                    errors.append(data.get("error"))

            self.assertIn(200, statuses)
            self.assertIn(429, statuses)
            self.assertTrue(all(err == "rate_limited" for err in errors), errors)

            code_b, data_b = self.write_request(
                "mutate",
                "POST",
                {"target": slot_b, "path": "0x2000:i32", "value": 777, "value_type": "i32"},
                arm_token=tok_b,
            )
            self.assertEqual(code_b, 200, data_b)

    def test_08_audit_chain_records_successful_write(self):
        target = self.attach(123)
        self.make_writable(target)
        token, _ = self.arm(target)

        before_all = self.engine.kernel.storage.list_audit_events(limit=200)
        before_exec = [e for e in before_all if e.get("event_type") == "action_executed"]

        code, data = self.write_request(
            "mutate",
            "POST",
            {"target": target, "path": "0x1000:i32", "value": 321, "value_type": "i32"},
            arm_token=token,
        )
        self.assertEqual(code, 200, data)

        after_all = self.engine.kernel.storage.list_audit_events(limit=200)
        after_exec = [e for e in after_all if e.get("event_type") == "action_executed"]
        self.assertGreater(len(after_all), len(before_all))
        self.assertEqual(len(after_exec), len(before_exec) + 1)
        self.assertEqual(after_exec[0].get("payload", {}).get("operation"), "state_mutate")

    def test_09_disabled_trainer_write_returns_404_keeps_readonly(self):
        import jizaihou.bridges.web_ui_trainer_write  # noqa: F401

        with patch.dict(
            os.environ,
            {"JIZAIHOU_DISABLE_PLUGINS": "0", "JIZAIHOU_DISABLED_PLUGINS": "trainer_write"},
        ):
            disabled_ui = JizaiWebWorkbench(self.engine, token="trainer-write-test")
            self.addCleanup(disabled_ui.stop)
            disabled_ui.start()

            code_ro, data_ro = self._raw_request(disabled_ui, "/api/trainer/slots", "GET")
            self.assertEqual(code_ro, 200, data_ro)

            for route, body in (
                ("/api/trainer/write/arm", {"target": "native:123"}),
                ("/api/trainer/write/mutate", {"target": "native:123", "path": "0x1000:i32", "value": 1}),
                ("/api/trainer/write/panic", {}),
            ):
                code_w, _ = self._raw_request(disabled_ui, route, "POST", body)
                self.assertEqual(code_w, 404, route)

        with patch.dict(
            os.environ,
            {"JIZAIHOU_DISABLE_PLUGINS": "0", "JIZAIHOU_DISABLED_PLUGINS": ""},
        ):
            enabled_ui = JizaiWebWorkbench(self.engine, token="trainer-write-test")
            self.addCleanup(enabled_ui.stop)
            enabled_ui.start()
            code_enabled, data_enabled = self._raw_request(enabled_ui, "/api/trainer/write/panic", "POST", {})
            self.assertEqual(code_enabled, 200, data_enabled)

    def test_10_anticheat_blocked_returns_403_without_consuming_arm(self):
        target = self.attach(123)
        self.make_writable(target)
        token, _ = self.arm(target)

        with patch.object(
            self.engine,
            "execute",
            side_effect=AntiCheatBlockedError("eac", "simulated anti-cheat"),
        ):
            code_ac, data_ac = self.write_request(
                "mutate",
                "POST",
                {"target": target, "path": "0x1000:i32", "value": 66, "value_type": "i32"},
                arm_token=token,
            )
        self.assertEqual(code_ac, 403, data_ac)
        self.assertEqual(data_ac.get("error"), "anticheat_blocked")

        code_after, data_after = self.write_request(
            "mutate",
            "POST",
            {"target": target, "path": "0x1000:i32", "value": 66, "value_type": "i32"},
            arm_token=token,
        )
        self.assertEqual(code_after, 200, data_after)
        self.assertEqual(struct.unpack("<i", self.memory[:4])[0], 66)

    def test_11_readonly_token_blocks_arm_and_mutate_before_not_armed(self):
        scoped_ui = JizaiWebWorkbench(
            self.engine,
            token="trainer-admin-secret",
            read_only_token="trainer-ro-secret",
        )
        self.addCleanup(scoped_ui.stop)
        scoped_ui.unregister_plugin("trainer_write")
        scoped_ui.unregister_plugin("trainer")
        scoped_ui._disabled -= {"trainer", "trainer_write"}

        from jizaihou.bridges.web_ui_trainer import register_trainer_plugin
        from jizaihou.bridges.web_ui_trainer_write import register_trainer_write_plugin

        register_trainer_plugin(scoped_ui, process_backend_factory=lambda: self.backend)
        register_trainer_write_plugin(scoped_ui)
        scoped_ui.start()

        ro_headers = {"Authorization": "Bearer trainer-ro-secret"}
        admin_headers = {"Authorization": "Bearer trainer-admin-secret"}

        code_ro_manifest, ro_manifest = self._raw_request(
            scoped_ui, "/api/ui/manifest", "GET", headers=ro_headers
        )
        self.assertEqual(code_ro_manifest, 200, ro_manifest)
        self.assertEqual(ro_manifest.get("auth_role"), "read_only")
        self.assertIs(ro_manifest.get("read_only"), True)

        code_admin_manifest, admin_manifest = self._raw_request(
            scoped_ui, "/api/ui/manifest", "GET", headers=admin_headers
        )
        self.assertEqual(code_admin_manifest, 200, admin_manifest)
        self.assertEqual(admin_manifest.get("auth_role"), "admin")
        self.assertIs(admin_manifest.get("read_only"), False)

        code_attach, attach_data = self._raw_request(
            scoped_ui, "/api/trainer/attach", "POST", {"pid": 123}, headers=ro_headers
        )
        self.assertEqual(code_attach, 201, attach_data)
        target = attach_data["slot_id"]

        for path, body in (
            ("/api/trainer/write/arm", {"target": target}),
            (
                "/api/trainer/write/mutate",
                {"target": target, "path": "0x1000:i32", "value": 99, "value_type": "i32"},
            ),
            ("/api/trainer/write/panic", {}),
            (
                "/api/trainer/write/toggle-writable",
                {"target": target, "writable": True, "confirm": target},
            ),
        ):
            code, data = self._raw_request(scoped_ui, path, "POST", body, headers=ro_headers)
            self.assertEqual(code, 403, (path, data))
            self.assertEqual(data.get("error"), "readonly_token", (path, data))

        code_rules, rules_data = self._raw_request(
            scoped_ui, f"/api/trainer/write/rules?target={target}", "GET", headers=ro_headers
        )
        self.assertEqual(code_rules, 200, rules_data)


if __name__ == "__main__":
    unittest.main()
