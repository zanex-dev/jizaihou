"""Executable regressions for Wave 7J (audit #1f P2 & runtime stdlib-gate cleanups)."""

from __future__ import annotations

import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest.mock import patch

from jizaihou.engine import JizaiEngine
from jizaihou.launcher.bootstrap_python import _detect_qt_context
from jizaihou.state.live_slot import LiveStateSlot, ObjectAddressError


class Wave7JAuditCleanTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.home = Path(self.tmp.name)

    def test_delete_path_post_inspect_failure_marks_uncertain_unless_provably_unchanged(self) -> None:
        class SneakyPopDict(dict):
            mode = "normal"

            def pop(self, key, *default):
                if self.mode == "noop_keep":
                    return None
                if self.mode == "sibling_keep":
                    self["sib_list"].append(999)
                    return None
                if self.mode == "mutate_target_keep":
                    self[key] = 777
                    return None
                if self.mode == "inspect_boom":
                    return None
                return super().pop(key, *default)

            def __getitem__(self, key):
                if self.mode == "inspect_boom" and key == "dyn_boom":
                    raise RuntimeError("inspect failed after delete")
                return super().__getitem__(key)

        events: list[tuple[str, dict]] = []
        root = SneakyPopDict(sib_list=[1, 2])
        slot = LiveStateSlot(
            "p2_1_dict",
            root,
            audit_callback=lambda act, payload: events.append((act, dict(payload))),
        )
        self.addCleanup(slot.close)

        # 1) Pure no-op pop leaving target & siblings provably intact -> clean ObjectAddressError, no uncertain
        slot.mutate(path="dyn_noop", value=10)
        rev_clean = slot.rev
        root.mode = "noop_keep"
        with self.assertRaises(ObjectAddressError):
            slot.undo()
        root.mode = "normal"
        self.assertEqual(slot.rev, rev_clean)
        self.assertTrue(slot.can_undo)
        self.assertEqual(events, [])
        self.assertTrue(slot.undo()["ok"])

        # 2) pop mutates sibling list and returns normally leaving key in place -> uncertain
        events.clear()
        slot.mutate(path="dyn_sib", value=20)
        rev_before = slot.rev
        root.mode = "sibling_keep"
        with self.assertRaises(ObjectAddressError):
            slot.undo()
        root.mode = "normal"
        self.assertGreater(slot.rev, rev_before)
        self.assertFalse(slot.can_redo)
        self.assertEqual(root["sib_list"], [1, 2, 999])
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0][0], "state_assignment_failed")
        self.assertEqual(events[0][1]["status"], "uncertain")

        # 3) pop mutates target value itself and returns normally leaving key in place -> uncertain
        events.clear()
        slot.mutate(path="dyn_val", value=30)
        rev_before = slot.rev
        root.mode = "mutate_target_keep"
        with self.assertRaises(ObjectAddressError):
            slot.undo()
        root.mode = "normal"
        self.assertGreater(slot.rev, rev_before)
        self.assertFalse(slot.can_redo)
        self.assertEqual(root["dyn_val"], 777)
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0][1]["status"], "uncertain")

        # 4) post-delete inspect raises non-ObjectAddressError exception -> uncertain
        events.clear()
        slot.mutate(path="dyn_boom", value=40)
        rev_before = slot.rev
        root.mode = "inspect_boom"
        with self.assertRaises(RuntimeError):
            slot.undo()
        root.mode = "normal"
        self.assertGreater(slot.rev, rev_before)
        self.assertFalse(slot.can_redo)
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0][1]["status"], "uncertain")

        # 5) Attribute object: __delattr__ mutates sibling and keeps attribute vs pure no-op
        class SneakyAttrObj:
            def __init__(self) -> None:
                self.mode = "normal"
                self.sib = [1]

            def __delattr__(self, name: str) -> None:
                if self.mode == "noop_keep":
                    return
                if self.mode == "sibling_keep":
                    self.sib.append(88)
                    return
                super().__delattr__(name)

        attr_events: list[tuple[str, dict]] = []
        attr_obj = SneakyAttrObj()
        attr_slot = LiveStateSlot(
            "p2_1_attr",
            attr_obj,
            audit_callback=lambda act, payload: attr_events.append((act, dict(payload))),
        )
        self.addCleanup(attr_slot.close)

        attr_slot.mutate(path="dyn_attr", value={"k": 1})
        rev_attr_clean = attr_slot.rev
        attr_obj.mode = "noop_keep"
        with self.assertRaises(ObjectAddressError):
            attr_slot.undo()
        attr_obj.mode = "normal"
        self.assertEqual(attr_slot.rev, rev_attr_clean)
        self.assertEqual(attr_events, [])

        attr_obj.mode = "sibling_keep"
        with self.assertRaises(ObjectAddressError):
            attr_slot.undo()
        attr_obj.mode = "normal"
        self.assertGreater(attr_slot.rev, rev_attr_clean)
        self.assertFalse(attr_slot.can_redo)
        self.assertEqual(len(attr_events), 1)
        self.assertEqual(attr_events[0][1]["status"], "uncertain")

    def test_provider_unregister_and_replacement_clear_stale_engine_audit_callback(self) -> None:
        class FailingDict(dict):
            fail_pop = False

            def pop(self, key, *default):
                if self.fail_pop:
                    self["hp"] = 999
                    raise RuntimeError("boom after transfer")
                return super().pop(key, *default)

        root = FailingDict(hp=100)
        slot = LiveStateSlot("prov_shared", root)
        self.addCleanup(slot.close)
        slot.set_audit_callback(None)

        engine_a = JizaiEngine(home=self.home / "eng_a", load_plugins=False, drivers=[])
        engine_b = JizaiEngine(home=self.home / "eng_b", load_plugins=False, drivers=[])
        self.addCleanup(engine_b.close)

        # Mount via provider on A -> unregister -> close A -> audit callback must be cleared
        engine_a.kernel.providers.register("state_adapter", "prov_shared", slot)
        self.assertIs(slot.audit_callback, engine_a._slot_audit_callback)
        self.assertTrue(engine_a.kernel.providers.unregister("state_adapter", "prov_shared"))
        self.assertIsNone(slot.audit_callback)
        engine_a.close()
        self.assertIsNone(slot.audit_callback)

        # Engine B mounts the same slot and records failure into B's audit ledger (never closed A)
        engine_b.kernel.providers.register("state_adapter", "prov_shared", slot)
        self.assertIs(slot.audit_callback, engine_b._slot_audit_callback)
        slot.mutate(path="tmp_key", value=1)
        root.fail_pop = True
        with self.assertRaises(RuntimeError):
            slot.undo()
        root.fail_pop = False

        verify_b = engine_b.audit_ledger.verify_chain()
        self.assertTrue(verify_b["ok"])
        self.assertEqual(verify_b["count"], 1)

        # Provider replacement also clears replaced adapter's callback while preserving custom host callback
        replacement = LiveStateSlot("prov_shared", {"hp": 200})
        self.addCleanup(replacement.close)
        replacement.set_audit_callback(None)
        engine_b.kernel.providers.register("state_adapter", "prov_shared", replacement)
        self.assertIsNone(slot.audit_callback)
        self.assertIs(replacement.audit_callback, engine_b._slot_audit_callback)

        custom_calls: list[tuple[str, dict]] = []
        custom_cb = lambda act, payload: custom_calls.append((act, dict(payload)))
        custom_slot = LiveStateSlot("prov_custom", {"mp": 50}, audit_callback=custom_cb)
        self.addCleanup(custom_slot.close)
        engine_b.kernel.providers.register("state_adapter", "prov_custom", custom_slot)
        self.assertIs(custom_slot.audit_callback, custom_cb)
        self.assertTrue(engine_b.kernel.providers.unregister("state_adapter", "prov_custom"))
        self.assertIs(custom_slot.audit_callback, custom_cb)

        # Keep audit callback intact if the same slot instance remains mounted under another key
        dual_slot = LiveStateSlot("dual_a", {"sp": 10})
        self.addCleanup(dual_slot.close)
        dual_slot.set_audit_callback(None)
        engine_b.kernel.providers.register("state_adapter", "dual_prov", dual_slot)
        engine_b.state_slots["dual_manual_alias"] = dual_slot
        self.assertTrue(engine_b.kernel.providers.unregister("state_adapter", "dual_prov"))
        self.assertIs(dual_slot.audit_callback, engine_b._slot_audit_callback)
        engine_b.state_slots.pop("dual_manual_alias", None)

    def test_detect_qt_context_uses_sys_modules_only_without_dynamic_import(self) -> None:
        app_instance = object()

        class FakeQApplication:
            @staticmethod
            def instance():
                return app_instance

        qt_widgets = types.ModuleType("PySide6.QtWidgets")
        qt_widgets.QApplication = FakeQApplication  # type: ignore[attr-defined]
        qt_core = types.ModuleType("PySide6.QtCore")

        with patch("jizaihou.launcher.bootstrap_python.importlib.import_module", side_effect=AssertionError("unexpected import_module")) as mock_imp:
            with patch.dict(sys.modules, {"PySide6.QtWidgets": qt_widgets}, clear=False):
                sys.modules.pop("PySide6.QtCore", None)
                ctx_without_core = _detect_qt_context()
                self.assertEqual(ctx_without_core, (app_instance, None))
                mock_imp.assert_not_called()

            with patch.dict(
                sys.modules,
                {"PySide6.QtWidgets": qt_widgets, "PySide6.QtCore": qt_core},
                clear=False,
            ):
                ctx_with_core = _detect_qt_context()
                self.assertEqual(ctx_with_core, (app_instance, qt_core))
                mock_imp.assert_not_called()


if __name__ == "__main__":
    unittest.main()
