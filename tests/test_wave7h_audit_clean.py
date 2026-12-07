"""Executable regressions for Wave 7H (audit #1d P2 fixes F1-F7)."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import socket
import tempfile
import threading
import unittest
from unittest.mock import patch

from jizaihou.engine import JizaiEngine
from jizaihou.protocol.cdp_bridge import CdpProtocolError, CdpVirtualStateSlot, PersistentCdpSession
from jizaihou.protocol.jrp import JrpSlotServer
from jizaihou.state.live_slot import LiveStateSlot, ObjectAddressError


class _ControllableCdpSession(PersistentCdpSession):
    def __init__(self, ws_url: str, *, fail_uninstall: bool = False) -> None:
        super().__init__(ws_url)
        self.fail_uninstall = fail_uninstall
        self.uninstall_calls = 0
        self.closed = False

    def evaluate_json(self, expression: str, *, await_promise: bool = False):
        if "globalThis.__JIZAI_TRACE__ =" in expression:
            return {"ok": True, "wrapped_methods": ["act"]}
        if "delete globalThis.__JIZAI_TRACE__" in expression:
            self.uninstall_calls += 1
            if self.fail_uninstall:
                return {"ok": False, "error": "uninstall blocked"}
            return {"ok": True, "restored_count": 1, "events": []}
        return {"ok": True}

    def close(self) -> None:
        self.closed = True


class Wave7HAuditCleanTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.home = Path(self.tmp.name)

    def test_f1_refresh_providers_audit_inject_race_with_close_target(self) -> None:
        with JizaiEngine(home=self.home, load_plugins=False, drivers=[]) as engine, \
                ThreadPoolExecutor(max_workers=1) as pool:
            slot = LiveStateSlot("prov_race", {"hp": 10})
            self.addCleanup(slot.close)
            engine.kernel.providers.register("state_adapter", "prov_race", slot)
            slot.set_audit_callback(None)

            entered_inject = threading.Event()
            allow_inject_resume = threading.Event()
            orig_inject = engine._inject_slot_audit

            def spy_inject(target_slot):
                if target_slot is slot:
                    entered_inject.set()
                    self.assertTrue(allow_inject_resume.wait(timeout=3.0))
                return orig_inject(target_slot)

            with patch.object(engine, "_inject_slot_audit", side_effect=spy_inject):
                refresh_fut = pool.submit(engine.refresh_providers)
                self.assertTrue(entered_inject.wait(timeout=3.0))

                # Must not deadlock while spy_inject is paused before orig_inject.
                closed = engine.close_target("prov_race")
                self.assertTrue(closed["ok"])

                allow_inject_resume.set()
                refresh_fut.result(timeout=3.0)

            self.assertIsNone(slot.audit_callback)

    def test_f2_undo_delete_in_place_mutation_before_error_marks_uncertain(self) -> None:
        class MutatingPopDict(dict):
            fail_in_place = False
            fail_clean = False
            fail_sibling = False

            def pop(self, key, *default):
                if self.fail_clean:
                    raise RuntimeError("clean pop rejection")
                if self.fail_sibling:
                    self["extra_sibling"] = 123
                    raise RuntimeError("sibling mutated before error")
                if self.fail_in_place:
                    val = self[key]
                    if isinstance(val, list):
                        val.append(99)
                    raise RuntimeError("in-place mutation before error")
                return super().pop(key, *default)

        events: list[tuple[str, dict]] = []
        root = MutatingPopDict()
        slot = LiveStateSlot(
            "f2_slot",
            root,
            audit_callback=lambda action, payload: events.append((action, dict(payload))),
        )
        self.addCleanup(slot.close)

        # 1) Mutate deleted list in place before raising -> uncertain
        slot.mutate(path="items", value=[1, 2])
        rev_before = slot.rev
        root.fail_in_place = True
        with self.assertRaises(RuntimeError):
            slot.undo()
        root.fail_in_place = False
        self.assertGreater(slot.rev, rev_before)
        self.assertFalse(slot.can_redo)
        self.assertEqual(root["items"], [1, 2, 99])
        self.assertTrue(any(act == "state_assignment_failed" and payload.get("status") == "uncertain" for act, payload in events))

        # 2) Clean rejection (no mutation) -> rev unchanged, redo stays available
        events.clear()
        slot.mutate(path="clean_list", value=[7, 8])
        rev_before_clean = slot.rev
        root.fail_clean = True
        with self.assertRaises(RuntimeError):
            slot.undo()
        root.fail_clean = False
        self.assertEqual(slot.rev, rev_before_clean)
        self.assertTrue(slot.can_undo)
        self.assertFalse(any("uncertain" in act for act, _ in events))

        # 3) Sibling key added before raising -> uncertain
        events.clear()
        rev_before_sib = slot.rev
        root.fail_sibling = True
        with self.assertRaises(RuntimeError):
            slot.undo()
        root.fail_sibling = False
        self.assertGreater(slot.rev, rev_before_sib)
        self.assertFalse(slot.can_redo)
        self.assertTrue(any(act == "state_assignment_failed" and payload.get("status") == "uncertain" for act, payload in events))

        # 4) Tuple containing mutable list mutated in place before raising -> uncertain
        events.clear()
        slot.mutate(path="tup_mut", value=([1],))
        rev_before_tup = slot.rev
        orig_pop = root.pop

        def pop_mutating_tuple_elem(key, *default):
            val = root[key]
            val[0].append(42)
            raise RuntimeError("mutated list inside tuple")

        with patch.object(root, "pop", side_effect=pop_mutating_tuple_elem):
            with self.assertRaises(RuntimeError):
                slot.undo()
        self.assertGreater(slot.rev, rev_before_tup)
        self.assertFalse(slot.can_redo)
        self.assertTrue(any(act == "state_assignment_failed" and payload.get("status") == "uncertain" for act, payload in events))

        # 5) Pure immutable tuple rejected cleanly -> rev unchanged
        events.clear()
        slot.mutate(path="tup_pure", value=(1, "ok"))
        rev_before_pure = slot.rev
        root.fail_clean = True
        with self.assertRaises(RuntimeError):
            slot.undo()
        root.fail_clean = False
        self.assertEqual(slot.rev, rev_before_pure)
        self.assertTrue(slot.can_undo)
        self.assertFalse(any("uncertain" in act for act, _ in events))

        # 6) Custom object returning self from __deepcopy__ -> snapshot_ok=False -> uncertain
        class SelfDeepcopyObj:
            def __deepcopy__(self, memo):
                return self

        events.clear()
        slot.mutate(path="opaque", value=SelfDeepcopyObj())
        rev_before_opaque = slot.rev
        root.fail_clean = True
        with self.assertRaises(RuntimeError):
            slot.undo()
        root.fail_clean = False
        self.assertGreater(slot.rev, rev_before_opaque)
        self.assertFalse(slot.can_redo)
        self.assertTrue(any(act == "state_assignment_failed" and payload.get("status") == "uncertain" for act, payload in events))

    def test_f3_non_weakref_and_unhashable_adapters_stay_retired(self) -> None:
        class SlotsOnlyAdapter:
            __slots__ = ("slot_id", "audit_callback", "closed")

            def __init__(self, slot_id: str) -> None:
                self.slot_id = slot_id
                self.audit_callback = None
                self.closed = False

            def set_audit_callback(self, cb) -> None:
                self.audit_callback = cb

            def close(self) -> None:
                self.closed = True

        class UnhashableAdapter:
            __hash__ = None  # type: ignore[assignment]

            def __init__(self, slot_id: str) -> None:
                self.slot_id = slot_id
                self.audit_callback = None
                self.closed = False

            def __eq__(self, other: object) -> bool:
                return self is other

            def set_audit_callback(self, cb) -> None:
                self.audit_callback = cb

            def close(self) -> None:
                self.closed = True

        with JizaiEngine(home=self.home, load_plugins=False, drivers=[]) as engine:
            a1 = SlotsOnlyAdapter("no_weakref")
            a2 = UnhashableAdapter("no_hash")
            engine.kernel.providers.register("state_adapter", "p1", a1)
            engine.kernel.providers.register("state_adapter", "p2", a2)

            self.assertIs(engine.state_slots.get("no_weakref"), a1)
            self.assertIs(engine.state_slots.get("no_hash"), a2)

            self.assertTrue(engine.close_target("no_weakref")["ok"])
            self.assertTrue(engine.close_target("no_hash")["ok"])
            self.assertTrue(a1.closed)
            self.assertTrue(a2.closed)
            self.assertIsNone(a1.audit_callback)
            self.assertIsNone(a2.audit_callback)

            # Re-running refresh_providers must NOT remount either retired adapter.
            engine.refresh_providers()
            self.assertNotIn("no_weakref", engine.state_slots)
            self.assertNotIn("no_hash", engine.state_slots)
            self.assertIsNone(a1.audit_callback)
            self.assertIsNone(a2.audit_callback)

    def test_f4_detach_python_pid_does_not_unbind_concurrently_replaced_slot(self) -> None:
        with JizaiEngine(home=self.home, load_plugins=False, drivers=[]) as engine, \
                ThreadPoolExecutor(max_workers=1) as pool:
            old_slot = engine.register_state_slot("py_slot", {"hp": 100})
            engine.register_target(
                target_id="py_slot",
                kind="python",
                slot_id="py_slot",
                pid=424242,
                endpoint="127.0.0.1:59999",
            )

            orig_close = old_slot.close
            replace_fut = None

            def close_while_replacing() -> None:
                nonlocal replace_fut
                replace_fut = pool.submit(engine.register_state_slot, "py_slot", {"hp": 999})
                replace_fut.result(timeout=3.0)
                orig_close()

            with patch.object(old_slot, "close", side_effect=close_while_replacing), \
                    patch.object(engine.pid_attacher, "detach", return_value={"detached": True, "pid": 424242}):
                res = engine.detach_python_pid(424242)

            self.assertTrue(res["detached"])
            self.assertIn("py_slot", engine.state_slots)
            self.assertIsNot(engine.state_slots["py_slot"], old_slot)
            self.assertEqual(engine.state_slots["py_slot"].inspect("hp")["value"], 999)
            target = engine.get_target("py_slot")
            self.assertIsNotNone(target)
            self.assertEqual(target.slot_id, "py_slot")

    def test_f5_cdp_trace_uninstall_failure_propagates_and_stays_retryable(self) -> None:
        # 1) trace_stop and stop_active_trace preserve _trace_active=True on failure and allow retry
        sess = _ControllableCdpSession("ws://127.0.0.1:9222/f5", fail_uninstall=True)
        slot = CdpVirtualStateSlot("cdp_f5", session=sess)
        slot.trace_start()
        self.assertTrue(slot._trace_active)

        with self.assertRaises(ObjectAddressError):
            slot.trace_stop()
        self.assertTrue(slot._trace_active)

        with self.assertRaises(ObjectAddressError):
            slot.close(close_session=False)
        self.assertTrue(slot._trace_active)
        self.assertFalse(sess.closed)

        sess.fail_uninstall = False
        stopped = slot.trace_stop()
        self.assertFalse(stopped["active"])
        self.assertFalse(slot._trace_active)

        # 2) close(close_session=True) still closes underlying session when trace uninstall fails
        sess2 = _ControllableCdpSession("ws://127.0.0.1:9222/f5b", fail_uninstall=True)
        slot2 = CdpVirtualStateSlot("cdp_f5b", session=sess2)
        slot2.trace_start()
        with self.assertRaises(ObjectAddressError):
            slot2.close(close_session=True)
        self.assertTrue(slot2._trace_active)
        self.assertTrue(sess2.closed)

        # 3) CdpProtocolError during stop_active_trace also stays retryable
        sess3 = _ControllableCdpSession("ws://127.0.0.1:9222/f5c")
        slot3 = CdpVirtualStateSlot("cdp_f5c", session=sess3)
        slot3.trace_start()
        with patch.object(sess3, "evaluate_json", side_effect=CdpProtocolError("ws timeout")):
            with self.assertRaises(CdpProtocolError):
                slot3.stop_active_trace()
        self.assertTrue(slot3._trace_active)
        slot3.stop_active_trace()
        self.assertFalse(slot3._trace_active)
        slot3.close()
        self.assertTrue(sess3.closed)

        # 4) Engine mount_cdp_slot replacement propagates uninstall error without leaking old session
        with JizaiEngine(home=self.home, load_plugins=False, drivers=[]) as engine:
            sessions: list[_ControllableCdpSession] = []

            def make_session(url: str):
                s = _ControllableCdpSession(url, fail_uninstall=(len(sessions) == 0))
                sessions.append(s)
                return s

            with patch("jizaihou.engine.PersistentCdpSession", side_effect=make_session):
                old_cdp = engine.mount_cdp_slot("s", "ws://127.0.0.1:9222/page1")
                old_cdp.trace_start()
                with self.assertRaises(ObjectAddressError):
                    engine.mount_cdp_slot("s", "ws://127.0.0.1:9222/page2")

            self.assertTrue(sessions[0].closed)
            self.assertTrue(old_cdp._trace_active)
            self.assertIs(engine.cdp_sessions["s"], sessions[1])
            with engine._provider_lock, engine._target_lock:
                self.assertTrue(engine._is_slot_retired_locked(old_cdp))

    def test_f6_cdp_retained_aliases_do_not_pin_each_other_alive(self) -> None:
        with JizaiEngine(home=self.home, load_plugins=False, drivers=[]) as engine:
            created: list[_ControllableCdpSession] = []

            def make_session(url: str):
                s = _ControllableCdpSession(url)
                created.append(s)
                return s

            with patch("jizaihou.engine.PersistentCdpSession", side_effect=make_session):
                engine.mount_cdp_slot("a", "ws://127.0.0.1:9222/shared")
                engine.mount_cdp_slot("b", "ws://127.0.0.1:9222/shared")
                sess_a, sess_b = created[0], created[1]

                # Replace "a" -> sess_a is retained as alias while "b" is still on /shared
                engine.mount_cdp_slot("a", "ws://127.0.0.1:9222/other1")
                self.assertFalse(sess_a.closed)
                self.assertEqual(len(engine._retained_cdp_aliases), 1)

                # Replace "b" -> retained alias for sess_a must NOT keep sess_b alive,
                # and sess_a must also be reclaimed now that no active consumer remains.
                engine.mount_cdp_slot("b", "ws://127.0.0.1:9222/other2")
                self.assertTrue(sess_b.closed)
                self.assertTrue(sess_a.closed)
                self.assertEqual(engine._retained_cdp_aliases, set())
                self.assertEqual(set(engine.cdp_sessions), {"a", "b"})

                # Second scenario: third target "t" keeps two distinct retained aliases alive,
                # then closing "t" reclaims both aliases.
                engine.mount_cdp_slot("c", "ws://127.0.0.1:9222/shared2")
                engine.mount_cdp_slot("d", "ws://127.0.0.1:9222/shared2")
                sess_c, sess_d = created[4], created[5]
                engine.register_target(target_id="holder", ws_url="ws://127.0.0.1:9222/shared2")
                engine.mount_cdp_slot("c", "ws://127.0.0.1:9222/other3")
                engine.mount_cdp_slot("d", "ws://127.0.0.1:9222/other4")
                self.assertFalse(sess_c.closed)
                self.assertFalse(sess_d.closed)
                self.assertEqual(len(engine._retained_cdp_aliases), 2)
                self.assertTrue(engine.close_target("holder")["ok"])
                self.assertTrue(sess_c.closed)
                self.assertTrue(sess_d.closed)
                self.assertEqual(engine._retained_cdp_aliases, set())

    def test_f7_jrp_huge_json_integer_keeps_connection_alive(self) -> None:
        huge_int_str = "9" * 5000
        slot = LiveStateSlot("jrp_f7", {"ok_val": 42, "huge": 10**5000})
        self.addCleanup(slot.close)
        server = JrpSlotServer(slot, auth_token="secret-f7", auto_announce=False).start()
        self.addCleanup(server.stop)

        with socket.create_connection((server.host, server.port), timeout=3.0) as conn:
            rfile = conn.makefile("rb")
            self.addCleanup(rfile.close)

            # 1) Huge integer in incoming request JSON triggers -32700 without crashing handler
            bad_req = (
                f'{{"jsonrpc":"2.0","id":1,"method":"jrp.inspect",'
                f'"params":{{"path":"ok_val","pad":{huge_int_str}}},"auth_token":"secret-f7"}}\n'
            ).encode("ascii")
            conn.sendall(bad_req)
            resp1 = json.loads(rfile.readline().decode("utf-8"))
            self.assertEqual(resp1["error"]["code"], -32700)

            # 2) Connection stays alive and serves subsequent requests
            good_req = b'{"jsonrpc":"2.0","id":2,"method":"jrp.inspect","params":{"path":"ok_val"},"auth_token":"secret-f7"}\n'
            conn.sendall(good_req)
            resp2 = json.loads(rfile.readline().decode("utf-8"))
            self.assertEqual(resp2["id"], 2)
            self.assertEqual(resp2["result"]["value"], 42)

            # 3) Huge integer in outgoing response payload falls back safely to -32603 without dropping socket
            huge_resp_req = b'{"jsonrpc":"2.0","id":"req-huge","method":"jrp.inspect","params":{"path":"huge"},"auth_token":"secret-f7"}\n'
            conn.sendall(huge_resp_req)
            resp3 = json.loads(rfile.readline().decode("utf-8"))
            self.assertEqual(resp3["id"], "req-huge")
            self.assertEqual(resp3["error"]["code"], -32603)

            # 4) Connection STILL works after response serialization fallback
            conn.sendall(b'{"jsonrpc":"2.0","id":3,"method":"jrp.handshake","auth_token":"secret-f7"}\n')
            resp4 = json.loads(rfile.readline().decode("utf-8"))
            self.assertEqual(resp4["id"], 3)
            self.assertEqual(resp4["result"]["slot_id"], "jrp_f7")


if __name__ == "__main__":
    unittest.main()
