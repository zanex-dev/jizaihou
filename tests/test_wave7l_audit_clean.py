"""Executable regressions for Wave 7L (audit #1h P2 cleanups)."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import patch

from jizaihou.engine import JizaiEngine
from jizaihou.state.live_slot import LiveStateSlot, ObjectAddressError


class Wave7LAuditCleanTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.home = Path(self.tmp.name)

    def test_delete_path_detects_attrs_dict_identity_rebind_for_object_and_dict_subclass(self) -> None:
        class RebindDict(dict):
            mode = "normal"

            def pop(self, key, *default):
                if self.mode == "noop":
                    return None
                if self.mode == "rebind_keep":
                    self.__dict__ = dict(self.__dict__)
                    return None
                if self.mode == "rebind_raise":
                    self.__dict__ = dict(self.__dict__)
                    raise RuntimeError("boom after __dict__ rebind")
                return super().pop(key, *default)

        class RebindAttrObj:
            def __init__(self) -> None:
                self.mode = "normal"
                self.sib = [1, 2]

            def __delattr__(self, name: str) -> None:
                if self.mode == "noop":
                    return
                if self.mode == "rebind_keep":
                    self.__dict__ = dict(self.__dict__)
                    return
                if self.mode == "rebind_raise":
                    self.__dict__ = dict(self.__dict__)
                    raise RuntimeError("boom after attr __dict__ rebind")
                super().__delattr__(name)

        # 1) Dict subclass __dict__ equal replacement (return normally & raise)
        dict_events: list[tuple[str, dict]] = []
        d_root = RebindDict(sib=[1, 2])
        d_slot = LiveStateSlot(
            "rebind_dict",
            d_root,
            audit_callback=lambda act, payload: dict_events.append((act, dict(payload))),
        )
        self.addCleanup(d_slot.close)

        d_slot.mutate(path="dyn_noop", value=1)
        rev_clean = d_slot.rev
        d_root.mode = "noop"
        with self.assertRaises(ObjectAddressError):
            d_slot.undo()
        d_root.mode = "normal"
        self.assertEqual(d_slot.rev, rev_clean)
        self.assertEqual(dict_events, [])
        self.assertTrue(d_slot.undo()["ok"])

        for bad_mode, exc_cls in (("rebind_keep", ObjectAddressError), ("rebind_raise", RuntimeError)):
            dict_events.clear()
            d_slot.mutate(path=f"dyn_{bad_mode}", value=2)
            alias_before = vars(d_root)
            rev_before = d_slot.rev
            d_root.mode = bad_mode
            with self.assertRaises(exc_cls):
                d_slot.undo()
            d_root.mode = "normal"
            self.assertIsNot(vars(d_root), alias_before)
            self.assertGreater(d_slot.rev, rev_before)
            self.assertFalse(d_slot.can_redo)
            self.assertEqual(len(dict_events), 1)
            self.assertEqual(dict_events[0][0], "state_assignment_failed")
            self.assertEqual(dict_events[0][1]["status"], "uncertain")

        # 2) Plain object __dict__ equal replacement (return normally & raise)
        attr_events: list[tuple[str, dict]] = []
        a_root = RebindAttrObj()
        a_slot = LiveStateSlot(
            "rebind_attr",
            a_root,
            audit_callback=lambda act, payload: attr_events.append((act, dict(payload))),
        )
        self.addCleanup(a_slot.close)

        a_slot.mutate(path="dyn_noop", value=1)
        rev_attr_clean = a_slot.rev
        a_root.mode = "noop"
        with self.assertRaises(ObjectAddressError):
            a_slot.undo()
        a_root.mode = "normal"
        self.assertEqual(a_slot.rev, rev_attr_clean)
        self.assertEqual(attr_events, [])
        self.assertTrue(a_slot.undo()["ok"])

        for bad_mode, exc_cls in (("rebind_keep", ObjectAddressError), ("rebind_raise", RuntimeError)):
            attr_events.clear()
            a_slot.mutate(path=f"dyn_{bad_mode}", value=3)
            alias_before = vars(a_root)
            rev_before = a_slot.rev
            a_root.mode = bad_mode
            with self.assertRaises(exc_cls):
                a_slot.undo()
            a_root.mode = "normal"
            self.assertIsNot(vars(a_root), alias_before)
            self.assertGreater(a_slot.rev, rev_before)
            self.assertFalse(a_slot.can_redo)
            self.assertEqual(len(attr_events), 1)
            self.assertEqual(attr_events[0][0], "state_assignment_failed")
            self.assertEqual(attr_events[0][1]["status"], "uncertain")

    def test_engine_close_clears_pending_slot_audit_before_reuse_on_another_engine(self) -> None:
        class FailingDict(dict):
            fail_pop = False

            def pop(self, key, *default):
                if self.fail_pop:
                    self["hp"] = 999
                    raise RuntimeError("boom on B")
                return super().pop(key, *default)

        for mount_b_via_provider in (False, True):
            root = FailingDict(hp=100)
            slot = LiveStateSlot(f"reuse_pending_{int(mount_b_via_provider)}", root)
            self.addCleanup(slot.close)
            slot.set_audit_callback(None)

            engine_a = JizaiEngine(home=self.home / f"eng_a_{int(mount_b_via_provider)}", load_plugins=False, drivers=[])
            engine_b = JizaiEngine(home=self.home / f"eng_b_{int(mount_b_via_provider)}", load_plugins=False, drivers=[])
            self.addCleanup(engine_a.close)
            self.addCleanup(engine_b.close)

            entered = threading.Event()
            release = threading.Event()
            orig_inject = engine_a._inject_slot_audit

            def inject_then_pause(target_slot) -> None:
                orig_inject(target_slot)
                if target_slot is slot:
                    entered.set()
                    self.assertTrue(release.wait(timeout=3.0))

            with ThreadPoolExecutor(max_workers=1) as pool:
                with patch.object(engine_a, "_inject_slot_audit", side_effect=inject_then_pause):
                    reg_a = pool.submit(engine_a.register_state_slot, slot)
                    self.assertTrue(entered.wait(timeout=3.0))
                    # Engine A closes while slot is still pending (after inject, before state_slots write)
                    engine_a.close()
                    self.assertIsNone(slot.audit_callback)

                    # Engine B mounts the same slot while A's thread is still paused
                    if mount_b_via_provider:
                        engine_b.kernel.providers.register("state_adapter", "prov_b", slot)
                    else:
                        engine_b.register_state_slot(slot)
                    self.assertIs(slot.audit_callback, engine_b._slot_audit_callback)

                    # Engine A resumes -> must fail cleanly without clobbering Engine B's callback
                    release.set()
                    with self.assertRaises(RuntimeError):
                        reg_a.result(timeout=3.0)

            self.assertEqual(engine_a._pending_slot_registrations, {})
            self.assertEqual(engine_a.state_slots, {})
            self.assertIs(engine_b.state_slots[slot.slot_id], slot)
            self.assertIs(slot.audit_callback, engine_b._slot_audit_callback)

            slot.mutate(path="tmp_key", value=1)
            root.fail_pop = True
            with self.assertRaises(RuntimeError):
                slot.undo()
            root.fail_pop = False
            verify_b = engine_b.audit_ledger.verify_chain()
            self.assertTrue(verify_b["ok"])
            self.assertEqual(verify_b["count"], 1)


if __name__ == "__main__":
    unittest.main()
