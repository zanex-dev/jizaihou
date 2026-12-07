"""Executable regressions for the six Wave 7G clean-base fixes."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import socket
import tempfile
import threading
import unittest
from unittest.mock import Mock, patch

from jizaihou.engine import JizaiEngine
from jizaihou.protocol.jrp import JrpSlotServer
from jizaihou.state.live_slot import LiveStateSlot, ObjectAddressError


class Wave7GCleanBaseTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.home = Path(self.tmp.name)

    def test_refresh_providers_does_not_deadlock_with_slot_setter_target_lookup(self) -> None:
        with JizaiEngine(home=self.home, load_plugins=False, drivers=[]) as engine, \
                ThreadPoolExecutor(max_workers=1) as pool:
            inject_entered = threading.Event()
            original_inject = engine._inject_slot_audit
            refresh_fut = None

            def spy_inject(slot_arg):
                inject_entered.set()
                return original_inject(slot_arg)

            test_case = self

            class Root:
                def __init__(self) -> None:
                    self._value = 0

                @property
                def value(self) -> int:
                    return self._value

                @value.setter
                def value(self, val: int) -> None:
                    nonlocal refresh_fut
                    refresh_fut = pool.submit(engine.refresh_providers)
                    test_case.assertTrue(inject_entered.wait(2))
                    acquired = engine._target_lock.acquire(timeout=1)
                    try:
                        test_case.assertTrue(acquired, "refresh_providers held registry lock while waiting on slot lock")
                        test_case.assertIsNotNone(engine.get_target("prov"))
                    finally:
                        if acquired:
                            engine._target_lock.release()
                    self._value = val

            slot = LiveStateSlot("prov", Root())
            self.addCleanup(slot.close)
            engine.kernel.providers.register("state_adapter", "fixture", slot)
            slot.set_audit_callback(None)

            with patch.object(engine, "_inject_slot_audit", side_effect=spy_inject):
                slot.mutate(path="value", value=7)
                refresh_fut.result(timeout=2)

            self.assertEqual(slot.inspect("value")["value"], 7)
            self.assertIsNotNone(slot.audit_callback)

    def test_refresh_providers_skips_audit_when_adapter_unregistered_mid_refresh(self) -> None:
        with JizaiEngine(home=self.home, load_plugins=False, drivers=[]) as engine:
            slot = LiveStateSlot("transient", {"x": 1})
            self.addCleanup(slot.close)
            engine.kernel.providers.register("state_adapter", "fixture", slot)
            slot.set_audit_callback(None)

            orig_sync = engine._sync_target
            inject_calls = 0

            def spy_inject(s):
                nonlocal inject_calls
                inject_calls += 1
                engine._inject_slot_audit.__wrapped__(s) if hasattr(engine._inject_slot_audit, "__wrapped__") else None

            def sync_and_unregister(default_id, **fields):
                res = orig_sync(default_id, **fields)
                if default_id == "transient":
                    engine.state_slots.pop("transient", None)
                    engine._provider_state_slots.pop("transient", None)
                return res

            with patch.object(engine, "_sync_target", side_effect=sync_and_unregister), \
                    patch.object(engine, "_inject_slot_audit", side_effect=spy_inject):
                engine.refresh_providers()

            self.assertEqual(inject_calls, 0)
            self.assertIsNone(slot.audit_callback)

    def test_undo_new_key_partial_delete_failure_invalidates_rev_and_redo(self) -> None:
        failure = RuntimeError("partial delete failure")

        class PartialPopDict(dict):
            fail = False

            def pop(self, key, *default):
                val = super().pop(key, *default)
                if self.fail:
                    raise failure
                return val

        class PartialDelItemDict(dict):
            fail = False

            def __delitem__(self, key):
                super().__delitem__(key)
                if self.fail:
                    raise failure

        class PartialDelAttrObj:
            def __init__(self) -> None:
                self.base = 0
                self.other = 0
                self.fail = False

            def __delattr__(self, name: str) -> None:
                super().__delattr__(name)
                if self.fail:
                    raise failure

        # 1) _KeySegment pop failure
        root1 = PartialPopDict(base=0, other=0)
        audit1 = Mock()
        slot1 = LiveStateSlot("key_del", root1, audit_callback=audit1)
        self.addCleanup(slot1.close)
        slot1.mutate(path="added", value=10)
        slot1.mutate(path="other", value=2)
        slot1.undo()
        self.assertTrue(slot1.can_redo)
        rev_before = slot1.rev
        root1.fail = True
        with self.assertLogs("jizaihou.state.live_slot", level="ERROR"):
            with self.assertRaises(RuntimeError) as caught:
                slot1.undo()
        self.assertIs(caught.exception, failure)
        self.assertNotIn("added", root1)
        self.assertEqual((slot1.rev, slot1.can_redo), (rev_before + 1, False))
        self.assertEqual(audit1.call_args.args[0], "state_assignment_failed")
        self.assertEqual(audit1.call_args.args[1]["status"], "uncertain")
        self.assertEqual(audit1.call_args.args[1]["rev"], slot1.rev)

        # 2) _IndexSegment mapping __delitem__ failure
        root2 = PartialDelItemDict({0: "keep", "other": 0})
        audit2 = Mock()
        slot2 = LiveStateSlot("idx_del", root2, audit_callback=audit2)
        self.addCleanup(slot2.close)
        slot2.mutate(path="[7]", value="new")
        slot2.mutate(path="other", value=1)
        slot2.undo()
        rev_before2 = slot2.rev
        root2.fail = True
        with self.assertLogs("jizaihou.state.live_slot", level="ERROR"):
            with self.assertRaises(RuntimeError) as caught2:
                slot2.undo()
        self.assertIs(caught2.exception, failure)
        self.assertNotIn(7, root2)
        self.assertEqual((slot2.rev, slot2.can_redo), (rev_before2 + 1, False))
        self.assertEqual(audit2.call_args.args[1]["status"], "uncertain")

        # 3) _AttrSegment object delattr failure
        root3 = PartialDelAttrObj()
        audit3 = Mock()
        slot3 = LiveStateSlot("attr_del", root3, audit_callback=audit3)
        self.addCleanup(slot3.close)
        slot3.mutate(path="dyn", value=99)
        slot3.mutate(path="other", value=5)
        slot3.undo()
        rev_before3 = slot3.rev
        root3.fail = True
        with self.assertLogs("jizaihou.state.live_slot", level="ERROR"):
            with self.assertRaises(RuntimeError) as caught3:
                slot3.undo()
        self.assertIs(caught3.exception, failure)
        self.assertFalse(hasattr(root3, "dyn"))
        self.assertEqual((slot3.rev, slot3.can_redo), (rev_before3 + 1, False))
        self.assertEqual(audit3.call_args.args[1]["status"], "uncertain")

        # 4) Pre-delete traversal / unsupported-target failure must NOT trigger uncertain assignment failure
        from types import MappingProxyType
        audit4 = Mock()
        slot4 = LiveStateSlot("preflight", {"nested": {}, "other": 0}, audit_callback=audit4)
        self.addCleanup(slot4.close)
        slot4.mutate(path="nested.k", value=1)
        slot4.mutate(path="other", value=2)
        slot4.undo()
        slot4.root["nested"] = MappingProxyType({"k": 1})
        rev_before4 = slot4.rev
        with self.assertRaises(ObjectAddressError):
            slot4.undo()
        self.assertEqual((slot4.rev, slot4.can_redo), (rev_before4, True))
        audit4.assert_not_called()

        # 5) Clean pre-delete refusal (target value remains completely untouched) preserves rev & history
        class RefusesPopDict(dict):
            def pop(self, key, *default):
                raise PermissionError("pop blocked before delete")

        class RefusesDelAttrObj:
            def __init__(self) -> None:
                self.other = 0

            def __delattr__(self, name: str) -> None:
                raise PermissionError("delattr blocked before delete")

        audit5 = Mock()
        slot5 = LiveStateSlot("refuse_pop", RefusesPopDict(other=0), audit_callback=audit5)
        self.addCleanup(slot5.close)
        slot5.mutate(path="added", value="keep")
        rev_before5 = slot5.rev
        with self.assertRaises(PermissionError):
            slot5.undo()
        self.assertEqual((slot5.rev, slot5.can_undo, slot5.can_redo), (rev_before5, True, False))
        self.assertEqual(slot5.root["added"], "keep")
        audit5.assert_not_called()

        audit6 = Mock()
        slot6 = LiveStateSlot("refuse_attr", RefusesDelAttrObj(), audit_callback=audit6)
        self.addCleanup(slot6.close)
        slot6.mutate(path="dyn", value=42)
        rev_before6 = slot6.rev
        with self.assertRaises(PermissionError):
            slot6.undo()
        self.assertEqual((slot6.rev, slot6.can_undo, slot6.can_redo), (rev_before6, True, False))
        self.assertEqual(slot6.root.dyn, 42)
        audit6.assert_not_called()

    def test_concurrent_reregister_cannot_revive_retiring_or_retired_slot(self) -> None:
        with JizaiEngine(home=self.home, load_plugins=False, drivers=[]) as engine, \
                ThreadPoolExecutor(max_workers=2) as pool:
            old = engine.register_state_slot("s", {"v": 1})
            closing_entered = threading.Event()
            release_close = threading.Event()
            orig_close = old.close

            def slow_close() -> None:
                closing_entered.set()
                self.assertTrue(release_close.wait(3))
                orig_close()

            with patch.object(old, "close", side_effect=slow_close):
                replace_fut = pool.submit(engine.register_state_slot, "s", {"v": 2})
                self.assertTrue(closing_entered.wait(2))
                with self.assertRaises(RuntimeError):
                    engine.register_state_slot(old)
                release_close.set()
                replacement = replace_fut.result(timeout=3)

            self.assertIs(engine.state_slots["s"], replacement)
            with self.assertRaises(RuntimeError):
                engine.register_state_slot(old)

            # Second race: retired between first lock check and post-audit re-check
            target_slot = engine.register_state_slot("race", {"v": 10})
            audit_entered = threading.Event()
            audit_release = threading.Event()
            orig_inject = engine._inject_slot_audit

            def blocking_inject(arg):
                if arg is target_slot:
                    audit_entered.set()
                    self.assertTrue(audit_release.wait(3))
                return orig_inject(arg)

            with patch.object(engine, "_inject_slot_audit", side_effect=blocking_inject):
                rereg_fut = pool.submit(engine.register_state_slot, target_slot)
                self.assertTrue(audit_entered.wait(2))
                self.assertTrue(engine.close_target("race")["ok"])
                audit_release.set()
                with self.assertRaises(RuntimeError):
                    rereg_fut.result(timeout=3)

            self.assertNotIn("race", engine.state_slots)

            # Provider refresh skips retired instances and tolerates non-weakref dict adapters
            engine.kernel.providers.register("state_adapter", "retired", old)
            engine.state_slots.pop("s", None)
            engine.refresh_providers()
            self.assertNotIn("s", engine.state_slots)

            dict_adapter = {"slot_id": "dict_slot"}
            engine.kernel.providers.register("state_adapter", "dict_adapter", dict_adapter)
            engine.register_state_slot("dict_slot", {"v": 3})
            self.assertIsNot(engine.state_slots["dict_slot"], dict_adapter)

    def test_shared_cdp_slot_replacement_uninstalls_js_trace_only(self) -> None:
        ws_url = "ws://127.0.0.1:9222/shared-trace"
        with JizaiEngine(home=self.home, load_plugins=False, drivers=[]) as engine:
            cdp_slot = engine.mount_cdp_slot("s", ws_url)
            shared_sess = cdp_slot._session

            def fake_eval(expr: str):
                if "globalThis.__JIZAI_TRACE__ =" in expr:
                    return {"ok": True, "wrapped_methods": ["hit"]}
                if "delete globalThis.__JIZAI_TRACE__" in expr:
                    return {"ok": True, "restored_count": 1, "events": []}
                return {"ok": True}

            with patch.object(shared_sess, "evaluate_json", side_effect=fake_eval) as eval_spy, \
                    patch.object(shared_sess, "close", wraps=shared_sess.close) as close_spy:
                cdp_slot.trace_start(target_path=".")
                self.assertTrue(cdp_slot._trace_active)

                engine.register_target(target_id="other", ws_url=ws_url)
                replacement = engine.register_state_slot("s", {"hp": 100})

                self.assertIs(engine.state_slots["s"], replacement)
                self.assertFalse(cdp_slot._trace_active)
                self.assertTrue(any("delete globalThis.__JIZAI_TRACE__" in c.args[0] for c in eval_spy.call_args_list))
                close_spy.assert_not_called()
                self.assertIs(engine.cdp_sessions.get("s"), shared_sess)

                self.assertTrue(engine.close_target("s")["ok"])
                close_spy.assert_not_called()
                self.assertTrue(engine.close_target("other")["ok"])
                close_spy.assert_called_once()
            self.assertEqual(engine.cdp_sessions, {})

    def test_mount_cdp_slot_cleans_python_and_preserves_shared_cdp(self) -> None:
        with JizaiEngine(home=self.home, load_plugins=False, drivers=[]) as engine:
            # 1) Python LiveStateSlot -> CDP replacement stops freezer & retires old slot
            py_slot = engine.register_state_slot("s", {"hp": 10})
            py_slot.freeze("hp", value=99)
            freezer_thread = py_slot.freezer._thread
            self.assertTrue(freezer_thread.is_alive())

            cdp1 = engine.mount_cdp_slot("s", "ws://127.0.0.1:9222/page1")
            self.assertFalse(freezer_thread.is_alive())
            with self.assertRaises(RuntimeError):
                engine.register_state_slot(py_slot)

            # 2) Unshared CDP -> CDP replacement on SAME ws_url uninstalls trace & closes old session
            sess1 = cdp1._session

            def eval_ok(expr: str):
                if "globalThis.__JIZAI_TRACE__ =" in expr:
                    return {"ok": True, "wrapped_methods": ["act"]}
                if "delete globalThis.__JIZAI_TRACE__" in expr:
                    return {"ok": True, "restored_count": 1, "events": []}
                return {"ok": True}

            with patch.object(sess1, "evaluate_json", side_effect=eval_ok), \
                    patch.object(sess1, "close", wraps=sess1.close) as sess1_close:
                cdp1.trace_start()
                self.assertTrue(cdp1._trace_active)
                cdp2 = engine.mount_cdp_slot("s", "ws://127.0.0.1:9222/page1")
                self.assertFalse(cdp1._trace_active)
                sess1_close.assert_called_once()
            self.assertIs(engine.cdp_sessions["s"], cdp2._session)

            # 3) Shared CDP -> CDP replacement on different ws_url uninstalls trace & preserves shared session
            sess2 = cdp2._session
            engine.register_target(target_id="other", ws_url="ws://127.0.0.1:9222/page1")
            with patch.object(sess2, "evaluate_json", side_effect=eval_ok), \
                    patch.object(sess2, "close", wraps=sess2.close) as sess2_close:
                cdp2.trace_start()
                cdp3 = engine.mount_cdp_slot("s", "ws://127.0.0.1:9222/page2")
                self.assertFalse(cdp2._trace_active)
                sess2_close.assert_not_called()
                self.assertIs(engine.cdp_sessions["s"], cdp3._session)
                self.assertIn(sess2, engine.cdp_sessions.values())

                self.assertTrue(engine.close_target("s")["ok"])
                sess2_close.assert_not_called()
                self.assertTrue(engine.close_target("other")["ok"])
                sess2_close.assert_called_once()
            self.assertEqual(engine.cdp_sessions, {})

    def test_jrp_lone_surrogates_rejected_and_connection_stays_alive(self) -> None:
        slot = LiveStateSlot("slot", {"good": "ok", "surr": "\ud800"})
        self.addCleanup(slot.close)
        server = JrpSlotServer(slot, auth_token="secret-tok", auto_announce=False).start()
        self.addCleanup(server.stop)

        with socket.create_connection((server.host, server.port), timeout=2.0) as conn:
            rfile = conn.makefile("rb")
            self.addCleanup(rfile.close)

            # 1) Lone surrogate in id
            conn.sendall(b'{"jsonrpc":"2.0","id":"\\ud800","method":"jrp.handshake","auth_token":"secret-tok"}\n')
            resp1 = json.loads(rfile.readline().decode("utf-8"))
            self.assertIsNone(resp1["id"])
            self.assertEqual(resp1["error"]["code"], -32700)

            # 2) Lone surrogate in nested params
            conn.sendall(b'{"jsonrpc":"2.0","id":2,"method":"jrp.inspect","auth_token":"secret-tok","params":{"path":"\\udfff"}}\n')
            resp2 = json.loads(rfile.readline().decode("utf-8"))
            self.assertIsNone(resp2["id"])
            self.assertEqual(resp2["error"]["code"], -32700)

            # 3) Response containing lone surrogate from slot value must not crash connection
            conn.sendall(b'{"jsonrpc":"2.0","id":3,"method":"jrp.inspect","auth_token":"secret-tok","params":{"path":"surr"}}\n')
            raw3 = rfile.readline()
            resp3 = json.loads(raw3.decode("utf-8"))
            self.assertEqual(resp3["id"], 3)
            self.assertEqual(resp3["result"]["value"], "\ud800")

            # 4) Subsequent request on the SAME connection succeeds normally
            conn.sendall(b'{"jsonrpc":"2.0","id":4,"method":"jrp.inspect","auth_token":"secret-tok","params":{"path":"good"}}\n')
            resp4 = json.loads(rfile.readline().decode("utf-8"))
            self.assertEqual(resp4["id"], 4)
            self.assertEqual(resp4["result"]["value"], "ok")


if __name__ == "__main__":
    unittest.main()
