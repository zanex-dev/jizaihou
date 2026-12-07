"""Executable regressions for Wave 7K (audit #1g P2 cleanups)."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import patch

from jizaihou.engine import JizaiEngine
from jizaihou.state.live_slot import LiveStateSlot, ObjectAddressError


class Wave7KAuditCleanTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.home = Path(self.tmp.name)

    def test_delete_path_detects_shared_ref_topology_and_ancestor_rebind(self) -> None:
        class TopologyDict(dict):
            mode = "normal"
            root_ref: dict | None = None

            def pop(self, key, *default):
                if self.mode == "noop":
                    return None
                if self.mode == "split_shared":
                    self["left"] = list(self["left"])
                    return None
                if self.mode == "merge_distinct":
                    self["left"] = self["right"]
                    return None
                if self.mode == "swap_containers":
                    self["left"], self["right"] = self["right"], self["left"]
                    return None
                if self.mode == "rebind_box" and self.root_ref is not None:
                    clone = TopologyDict(self)
                    clone.mode = "normal"
                    clone.root_ref = self.root_ref
                    self.root_ref["box"] = clone
                    return None
                return super().pop(key, *default)

        # 1) Dict with shared list reference: noop stays clean; split/merge/swap mark uncertain
        shared = [1, 2]
        dict_events: list[tuple[str, dict]] = []
        root = TopologyDict(left=shared, right=shared, nested={"a": shared, "b": (shared, 3)})
        slot = LiveStateSlot(
            "topo_dict",
            root,
            audit_callback=lambda act, payload: dict_events.append((act, dict(payload))),
        )
        self.addCleanup(slot.close)

        # 1a) Pure noop on graph containing shared references -> clean ObjectAddressError, no uncertain
        slot.mutate(path="dyn_noop", value=10)
        rev_clean = slot.rev
        root.mode = "noop"
        with self.assertRaises(ObjectAddressError):
            slot.undo()
        root.mode = "normal"
        self.assertEqual(slot.rev, rev_clean)
        self.assertTrue(slot.can_undo)
        self.assertEqual(dict_events, [])
        self.assertTrue(slot.undo()["ok"])

        # 1b) shared_reference True -> False via left = list(left) -> uncertain
        dict_events.clear()
        slot.mutate(path="dyn_split", value=20)
        rev_before = slot.rev
        root.mode = "split_shared"
        with self.assertRaises(ObjectAddressError):
            slot.undo()
        root.mode = "normal"
        self.assertIsNot(root["left"], root["right"])
        self.assertEqual(root["left"], [1, 2])
        self.assertEqual(root["right"], [1, 2])
        self.assertGreater(slot.rev, rev_before)
        self.assertFalse(slot.can_redo)
        self.assertEqual(len(dict_events), 1)
        self.assertEqual(dict_events[0][0], "state_assignment_failed")
        self.assertEqual(dict_events[0][1]["status"], "uncertain")

        # 1c) Distinct equal lists merged via left = right -> uncertain
        dict_events.clear()
        root["left"] = [1, 2]
        root["right"] = [1, 2]
        slot.mutate(path="dyn_merge", value=30)
        rev_before = slot.rev
        root.mode = "merge_distinct"
        with self.assertRaises(ObjectAddressError):
            slot.undo()
        root.mode = "normal"
        self.assertIs(root["left"], root["right"])
        self.assertGreater(slot.rev, rev_before)
        self.assertFalse(slot.can_redo)
        self.assertEqual(len(dict_events), 1)
        self.assertEqual(dict_events[0][1]["status"], "uncertain")

        # 1d) Distinct equal containers swapped via left, right = right, left -> uncertain
        dict_events.clear()
        orig_left = [5, 6]
        orig_right = [5, 6]
        root["left"] = orig_left
        root["right"] = orig_right
        slot.mutate(path="dyn_swap", value=40)
        rev_before = slot.rev
        root.mode = "swap_containers"
        with self.assertRaises(ObjectAddressError):
            slot.undo()
        root.mode = "normal"
        self.assertIs(root["left"], orig_right)
        self.assertIs(root["right"], orig_left)
        self.assertGreater(slot.rev, rev_before)
        self.assertFalse(slot.can_redo)
        self.assertEqual(len(dict_events), 1)
        self.assertEqual(dict_events[0][1]["status"], "uncertain")

        # 1e) Shared bytearray split via bytearray(self["ba_left"]) -> uncertain
        dict_events.clear()
        shared_ba = bytearray(b"abc")
        root["ba_left"] = shared_ba
        root["ba_right"] = shared_ba
        slot.mutate(path="dyn_ba", value=45)
        rev_before = slot.rev
        orig_pop = TopologyDict.pop

        class BaSplitDict(TopologyDict):
            def pop(self, key, *default):
                if self.mode == "split_ba":
                    self["ba_left"] = bytearray(self["ba_left"])
                    return None
                return orig_pop(self, key, *default)

        root.__class__ = BaSplitDict
        root.mode = "split_ba"
        with self.assertRaises(ObjectAddressError):
            slot.undo()
        root.mode = "normal"
        root.__class__ = TopologyDict
        self.assertIsNot(root["ba_left"], root["ba_right"])
        self.assertGreater(slot.rev, rev_before)
        self.assertFalse(slot.can_redo)
        self.assertEqual(len(dict_events), 1)
        self.assertEqual(dict_events[0][1]["status"], "uncertain")

        # 2) Multi-segment path box.dyn rebinding root["box"] to an equal-content copy -> uncertain
        box_events: list[tuple[str, dict]] = []
        nested_root: dict[str, object] = {}
        box = TopologyDict(sib=[1, 2])
        box.root_ref = nested_root
        nested_root["box"] = box
        box_slot = LiveStateSlot(
            "topo_box",
            nested_root,
            audit_callback=lambda act, payload: box_events.append((act, dict(payload))),
        )
        self.addCleanup(box_slot.close)
        box_slot.mutate(path="box.dyn", value=55)
        rev_before = box_slot.rev
        box.mode = "rebind_box"
        with self.assertRaises(ObjectAddressError):
            box_slot.undo()
        box.mode = "normal"
        self.assertIsNot(nested_root["box"], box)
        self.assertGreater(box_slot.rev, rev_before)
        self.assertFalse(box_slot.can_redo)
        self.assertEqual(len(box_events), 1)
        self.assertEqual(box_events[0][1]["status"], "uncertain")

        # 3) Plain attribute object with shared list: noop vs split_shared in __delattr__
        class TopologyAttrObj:
            def __init__(self) -> None:
                self.mode = "normal"
                shared_attr = [1, 2]
                self.left = shared_attr
                self.right = shared_attr

            def __delattr__(self, name: str) -> None:
                if self.mode == "noop":
                    return
                if self.mode == "split_shared":
                    self.left = list(self.left)
                    return
                super().__delattr__(name)

        attr_events: list[tuple[str, dict]] = []
        attr_obj = TopologyAttrObj()
        attr_slot = LiveStateSlot(
            "topo_attr",
            attr_obj,
            audit_callback=lambda act, payload: attr_events.append((act, dict(payload))),
        )
        self.addCleanup(attr_slot.close)

        attr_slot.mutate(path="dyn_noop", value=1)
        rev_clean_attr = attr_slot.rev
        attr_obj.mode = "noop"
        with self.assertRaises(ObjectAddressError):
            attr_slot.undo()
        attr_obj.mode = "normal"
        self.assertEqual(attr_slot.rev, rev_clean_attr)
        self.assertEqual(attr_events, [])

        attr_obj.mode = "split_shared"
        with self.assertRaises(ObjectAddressError):
            attr_slot.undo()
        attr_obj.mode = "normal"
        self.assertIsNot(attr_obj.left, attr_obj.right)
        self.assertGreater(attr_slot.rev, rev_clean_attr)
        self.assertFalse(attr_slot.can_redo)
        self.assertEqual(len(attr_events), 1)
        self.assertEqual(attr_events[0][1]["status"], "uncertain")

    def test_interleaving_a_stale_provider_inject_skips_and_rolls_back_on_unregister(self) -> None:
        class FailingDict(dict):
            fail_pop = False

            def pop(self, key, *default):
                if self.fail_pop:
                    self["hp"] = 999
                    raise RuntimeError("boom after transfer")
                return super().pop(key, *default)

        # Case 1: pause refresh_providers right before _inject_slot_audit; unregister completes; resume skips
        root = FailingDict(hp=100)
        slot = LiveStateSlot("prov_interleave_a", root)
        self.addCleanup(slot.close)
        slot.set_audit_callback(None)

        engine_a = JizaiEngine(home=self.home / "eng_a", load_plugins=False, drivers=[])
        engine_b = JizaiEngine(home=self.home / "eng_b", load_plugins=False, drivers=[])
        self.addCleanup(engine_a.close)
        self.addCleanup(engine_b.close)

        entered_inject = threading.Event()
        release_inject = threading.Event()
        orig_inject_a = engine_a._inject_slot_audit

        def pause_before_inject(target_slot) -> None:
            if target_slot is slot:
                entered_inject.set()
                self.assertTrue(release_inject.wait(timeout=3.0))
            return orig_inject_a(target_slot)

        with ThreadPoolExecutor(max_workers=1) as pool:
            with patch.object(engine_a, "_inject_slot_audit", side_effect=pause_before_inject):
                reg_fut = pool.submit(engine_a.kernel.providers.register, "state_adapter", "prov_a", slot)
                self.assertTrue(entered_inject.wait(timeout=3.0))
                self.assertTrue(engine_a.kernel.providers.unregister("state_adapter", "prov_a"))
                self.assertIsNone(slot.audit_callback)
                release_inject.set()
                reg_fut.result(timeout=3.0)

        self.assertIsNone(slot.audit_callback)
        engine_a.close()
        self.assertIsNone(slot.audit_callback)

        # Mount on engine_b and verify failures go to engine_b's ledger
        engine_b.kernel.providers.register("state_adapter", "prov_b", slot)
        self.assertIs(slot.audit_callback, engine_b._slot_audit_callback)
        slot.mutate(path="tmp_key", value=1)
        root.fail_pop = True
        with self.assertRaises(RuntimeError):
            slot.undo()
        root.fail_pop = False
        verify_b = engine_b.audit_ledger.verify_chain()
        self.assertTrue(verify_b["ok"])
        self.assertEqual(verify_b["count"], 1)

        # Case 2: unregistered concurrently while _inject_slot_audit is inside setter -> still_owned rollback clears
        engine_c = JizaiEngine(home=self.home / "eng_c", load_plugins=False, drivers=[])
        self.addCleanup(engine_c.close)
        slot_c = LiveStateSlot("prov_interleave_a2", {"hp": 50})
        self.addCleanup(slot_c.close)
        slot_c.set_audit_callback(None)

        setter_entered = threading.Event()
        unreg_started_clear = threading.Event()
        setter_calls: list[object] = []
        orig_setter = slot_c.set_audit_callback
        orig_clear = engine_c._clear_injected_audit_on_retired

        def slow_setter(cb) -> None:
            setter_calls.append(cb)
            if cb is engine_c._slot_audit_callback and not setter_entered.is_set():
                setter_entered.set()
                self.assertTrue(unreg_started_clear.wait(timeout=3.0))
            return orig_setter(cb)

        def notify_before_clear(slots) -> None:
            if slot_c in slots:
                unreg_started_clear.set()
            return orig_clear(slots)

        with ThreadPoolExecutor(max_workers=2) as pool:
            with patch.object(slot_c, "set_audit_callback", side_effect=slow_setter), \
                    patch.object(engine_c, "_clear_injected_audit_on_retired", side_effect=notify_before_clear):
                reg_fut = pool.submit(engine_c.kernel.providers.register, "state_adapter", "prov_c", slot_c)
                self.assertTrue(setter_entered.wait(timeout=3.0))
                unreg_fut = pool.submit(engine_c.kernel.providers.unregister, "state_adapter", "prov_c")
                unreg_fut.result(timeout=3.0)
                reg_fut.result(timeout=3.0)

        self.assertIsNone(slot_c.audit_callback)
        self.assertEqual(setter_calls, [engine_c._slot_audit_callback, None])
        self.assertNotIn("prov_interleave_a2", engine_c.state_slots)

    def test_interleaving_b_register_state_slot_protected_from_concurrent_provider_unregister(self) -> None:
        engine = JizaiEngine(home=self.home / "eng_reg_b", load_plugins=False, drivers=[])
        self.addCleanup(engine.close)
        slot = LiveStateSlot("shared_b", {"hp": 100})
        self.addCleanup(slot.close)
        slot.set_audit_callback(None)

        engine.kernel.providers.register("state_adapter", "prov_b", slot)
        self.assertIs(slot.audit_callback, engine._slot_audit_callback)

        injected_paused = threading.Event()
        release_mount = threading.Event()
        orig_inject = engine._inject_slot_audit

        def inject_then_pause(target_slot) -> None:
            orig_inject(target_slot)
            if target_slot is slot:
                injected_paused.set()
                self.assertTrue(release_mount.wait(timeout=3.0))

        with ThreadPoolExecutor(max_workers=1) as pool:
            with patch.object(engine, "_inject_slot_audit", side_effect=inject_then_pause):
                reg_fut = pool.submit(engine.register_state_slot, slot)
                self.assertTrue(injected_paused.wait(timeout=3.0))
                self.assertTrue(engine.kernel.providers.unregister("state_adapter", "prov_b"))
                self.assertIs(slot.audit_callback, engine._slot_audit_callback)
                release_mount.set()
                mounted = reg_fut.result(timeout=3.0)

        self.assertIs(mounted, slot)
        self.assertIs(engine.state_slots["shared_b"], slot)
        self.assertIs(slot.audit_callback, engine._slot_audit_callback)
        self.assertEqual(engine._pending_slot_registrations, {})


if __name__ == "__main__":
    unittest.main()
