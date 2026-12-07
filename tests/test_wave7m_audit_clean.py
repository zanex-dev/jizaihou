"""Executable regressions for Wave 7M (audit #1i P2 cleanup)."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import patch

from jizaihou.engine import JizaiEngine
from jizaihou.state.live_slot import LiveStateSlot


class Wave7MAuditCleanTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.home = Path(self.tmp.name)

    def test_clear_injected_audit_isolates_per_slot_exceptions_and_aggregates(self) -> None:
        engine = JizaiEngine(home=self.home / "eng_multi_err", load_plugins=False, drivers=[])
        self.addCleanup(engine.close)

        class RaisingClearSlot:
            def __init__(self, exc: Exception) -> None:
                self.audit_callback = engine._slot_audit_callback
                self._exc = exc

            def set_audit_callback(self, cb) -> None:
                if cb is None:
                    raise self._exc
                self.audit_callback = cb

        class HealthySlot:
            def __init__(self) -> None:
                self.audit_callback = engine._slot_audit_callback

            def set_audit_callback(self, cb) -> None:
                self.audit_callback = cb

        bad_1 = RaisingClearSlot(RuntimeError("clear fail 1"))
        bad_2 = RaisingClearSlot(ValueError("clear fail 2"))
        good = HealthySlot()

        with self.assertRaises(ExceptionGroup) as ctx:
            engine._clear_injected_audit_on_retired([bad_1, bad_2, good])
        self.assertEqual(len(ctx.exception.exceptions), 2)
        self.assertIsInstance(ctx.exception.exceptions[0], RuntimeError)
        self.assertIsInstance(ctx.exception.exceptions[1], ValueError)
        self.assertIsNone(good.audit_callback)
        self.assertIs(bad_1.audit_callback, engine._slot_audit_callback)
        self.assertIs(bad_2.audit_callback, engine._slot_audit_callback)

    def test_engine_close_clears_remaining_pending_slots_when_one_clear_fails(self) -> None:
        class FailingDict(dict):
            fail_pop = False

            def pop(self, key, *default):
                if self.fail_pop:
                    self["hp"] = int(self.get("hp", 0)) + 1
                    raise RuntimeError("boom on B")
                return super().pop(key, *default)

        for mount_b_via_provider in (False, True):
            root_bad = FailingDict(hp=100)
            root_good = FailingDict(hp=200)
            slot_bad = LiveStateSlot(f"pending_bad_{int(mount_b_via_provider)}", root_bad)
            slot_good = LiveStateSlot(f"pending_good_{int(mount_b_via_provider)}", root_good)
            self.addCleanup(slot_bad.close)
            self.addCleanup(slot_good.close)
            slot_bad.set_audit_callback(None)
            slot_good.set_audit_callback(None)

            orig_bad_setter = slot_bad.set_audit_callback

            def bad_setter(cb) -> None:
                if cb is None:
                    raise RuntimeError("cannot clear slot_bad")
                orig_bad_setter(cb)

            slot_bad.set_audit_callback = bad_setter  # type: ignore[method-assign]

            engine_a = JizaiEngine(home=self.home / f"eng_a_{int(mount_b_via_provider)}", load_plugins=False, drivers=[])
            engine_b = JizaiEngine(home=self.home / f"eng_b_{int(mount_b_via_provider)}", load_plugins=False, drivers=[])
            self.addCleanup(engine_a.close)
            self.addCleanup(engine_b.close)

            entered_bad = threading.Event()
            entered_good = threading.Event()
            release = threading.Event()
            orig_inject = engine_a._inject_slot_audit

            def inject_then_pause(target_slot) -> None:
                orig_inject(target_slot)
                if target_slot is slot_bad:
                    entered_bad.set()
                    self.assertTrue(release.wait(timeout=3.0))
                elif target_slot is slot_good:
                    entered_good.set()
                    self.assertTrue(release.wait(timeout=3.0))

            with ThreadPoolExecutor(max_workers=2) as pool:
                with patch.object(engine_a, "_inject_slot_audit", side_effect=inject_then_pause):
                    reg_bad = pool.submit(engine_a.register_state_slot, slot_bad)
                    self.assertTrue(entered_bad.wait(timeout=3.0))
                    reg_good = pool.submit(engine_a.register_state_slot, slot_good)
                    self.assertTrue(entered_good.wait(timeout=3.0))

                    with self.assertRaises(ExceptionGroup) as close_ctx:
                        engine_a.close()
                    self.assertTrue(
                        any(isinstance(e, RuntimeError) and "cannot clear slot_bad" in str(e) for e in close_ctx.exception.exceptions)
                    )
                    # Healthy pending slot must still have had A's callback cleared before B mounts it
                    self.assertIsNone(slot_good.audit_callback)
                    self.assertIs(slot_bad.audit_callback, engine_a._slot_audit_callback)

                    if mount_b_via_provider:
                        engine_b.kernel.providers.register("state_adapter", "prov_good", slot_good)
                    else:
                        engine_b.register_state_slot(slot_good)
                    self.assertIs(slot_good.audit_callback, engine_b._slot_audit_callback)

                    # Trigger a failure before A resumes, then after A resumes
                    slot_good.mutate(path="tmp_key", value=1)
                    root_good.fail_pop = True
                    with self.assertRaises(RuntimeError):
                        slot_good.undo()
                    root_good.fail_pop = False

                    release.set()
                    with self.assertRaises(RuntimeError):
                        reg_bad.result(timeout=3.0)
                    with self.assertRaises(RuntimeError):
                        reg_good.result(timeout=3.0)

            self.assertEqual(engine_a._pending_slot_registrations, {})
            self.assertEqual(engine_a.state_slots, {})
            self.assertIs(engine_b.state_slots[slot_good.slot_id], slot_good)
            self.assertIs(slot_good.audit_callback, engine_b._slot_audit_callback)

            slot_good.mutate(path="tmp_key_2", value=2)
            root_good.fail_pop = True
            with self.assertRaises(RuntimeError):
                slot_good.undo()
            root_good.fail_pop = False

            verify_b = engine_b.audit_ledger.verify_chain()
            self.assertTrue(verify_b["ok"])
            self.assertEqual(verify_b["count"], 2)


if __name__ == "__main__":
    unittest.main()
