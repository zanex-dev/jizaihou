"""Offline native-memory contracts: no host process or input APIs are used."""
import struct
import threading
import time
import unittest
from unittest.mock import Mock, patch

from jizaihou.backends.win32_memory import (
    AntiCheatBlockedError, MemoryAccessError, MemoryBackendError, MockProcessMemoryBackend,
    ModuleInfo, ProcessHandle, ProcessInfo, Win32ProcessMemoryBackend,
)
from jizaihou.state.native_slot import NativeProcessSlot
from jizaihou.state.live_slot import RevisionConflictError


class NativeMemoryTests(unittest.TestCase):
    def make_slot(self, *, inspect_only=False):
        backend = MockProcessMemoryBackend(
            [ProcessInfo(42, "demo.exe")], {42: [ModuleInfo("demo.exe", 0x1000, 256)]})
        memory = backend.add_region(42, 0x1000, bytes(256))
        slot = NativeProcessSlot("native", 42, backend=backend, inspect_only=inspect_only)
        self.addCleanup(slot.close)
        return slot, backend, memory

    def test_guard_blocks_all_sources_before_open(self):
        for info, modules, extra in (
            (ProcessInfo(42, "EasyAntiCheat_EAC.exe"), [], []),
            (ProcessInfo(42, "demo.exe"), [ModuleInfo("BattlEye.dll", 1, 8)], []),
            (ProcessInfo(42, "demo.exe"), [], [ProcessInfo(43, "VANGUARD.exe")]),
            (ProcessInfo(42, "demo.exe", "bin/ACE_Guard.exe"), [], []),
        ):
            backend = MockProcessMemoryBackend([info, *extra], {42: modules})
            with self.subTest(info=info, modules=modules, extra=extra):
                with self.assertRaises(AntiCheatBlockedError) as caught:
                    NativeProcessSlot("blocked", 42, backend=backend)
                self.assertTrue(caught.exception.rule)
                self.assertTrue(caught.exception.reason)
                self.assertEqual(backend.open_calls, [])
                self.assertEqual(backend.handles, {})

    def test_paths_aliases_relocation_and_static_description(self):
        slot, backend, data = self.make_slot()
        struct.pack_into("<Q", data, 0, 0x1040)
        struct.pack_into("<Q", data, 0x58, 0x1080)
        struct.pack_into("<i", data, 0xC0, 123)
        path = "[DEMO.EXE+0x0]+0x18+0x40:i32"
        self.assertEqual(slot.inspect(path)["value"], 123)
        self.assertEqual(slot.inspect("demo.exe+0xc0")["value"], 123)
        slot.register_table_entry({"name": "hp", "path": path})
        self.assertEqual(slot.inspect("hp")["value"], 123)
        from jizaihou.analyzer.trainer_table import StateAddressEntry
        entry = StateAddressEntry("health", "i32", "<runtime_scan>", 1, runtime_hint=path)
        slot.register_table_entry(entry)
        self.assertEqual(slot.inspect("health")["value"], 123)
        desc = slot.describe_path()
        self.assertEqual({c["name"] for c in desc["children"]}, {"hp", "health"})
        self.assertTrue(all(not c["callable"] and c["kind"] == "field" for c in desc["children"]))
        self.assertEqual(slot.describe_path("hp")["resolved_path"], path)
        slot.mutate(path="hp", value=124)
        struct.pack_into("<Q", data, 0, 0x10E0)
        slot.undo()
        self.assertEqual(slot.inspect("0x10c0")["value"], 123)
        backend.modules[42] = [ModuleInfo("demo.exe", 0x2000, 256)]
        relocated = backend.add_region(42, 0x2000, bytes(256))
        struct.pack_into("<i", relocated, 0xC0, 456)
        self.assertEqual(slot.inspect("demo.exe+0xc0")["value"], 456)
        struct.pack_into("<Q", data, 0, 0)
        for bad in ("[0x1000]+0x18:i32", "[0x10ff]+0x1:i32", "0xffffffffffffffff:i64"):
            with self.subTest(path=bad), self.assertRaises(MemoryAccessError):
                slot.inspect(bad)
        many = slot.inspect_many(["0x10c0", None, "missing"])
        self.assertEqual(many["values"]["0x10c0"], 123)
        self.assertEqual(set(many["errors"]), {"None", "missing"})

    def test_readonly_and_callback_gates_cover_history_and_background(self):
        slot, backend, data = self.make_slot(inspect_only=True)
        for operation in (lambda: slot.mutate(path="0x1000", value=5), slot.undo, slot.redo,
                          lambda: slot.freeze_add("0x1000", value=5)):
            with self.assertRaises(PermissionError):
                operation()
        from jizaihou.state.freezer import StateFreezerEngine
        freezer = StateFreezerEngine(slot)
        self.addCleanup(freezer.close)
        rule = freezer.add_freeze("0x1000", value=99)
        self.assertTrue(rule.last_error)
        self.assertEqual(data[:4], bytes(4))
        freezer.close()
        slot.inspect_only = False
        slot.mutate(path="0x1000", value=10)
        for cb_kind in ("policy", "audit"):
            def reject(action, payload):
                if cb_kind == "audit":
                    raise RuntimeError("audit unavailable")
                return False
            getattr(slot, f"set_{cb_kind}_callback")(reject)
            for operation in (slot.undo, lambda: slot.mutate(path="0x1000", value=1, record_undo=False)):
                with self.assertRaises((PermissionError, RuntimeError)):
                    operation()
            self.assertEqual(slot.inspect("0x1000")["value"], 10)
            result = slot.freeze_add("0x1000", value=99, interval_ms=10000)
            self.assertFalse(result["ok"])
            self.assertTrue(result["rule"]["last_error"])
            self.assertEqual(slot.inspect("0x1000")["value"], 10)
            slot.freeze_stop_all()
            getattr(slot, f"set_{cb_kind}_callback")(None)
        slot.undo()
        slot.set_policy_callback(lambda *_: False)
        with self.assertRaises(PermissionError):
            slot.redo()
        self.assertEqual(slot.inspect("0x1000")["value"], 0)
        slot.set_policy_callback(None)
        slot.redo()

    def test_mutation_history_revision_dry_run_and_audit_failure_after_write(self):
        slot, backend, data = self.make_slot()
        events = []
        slot.set_audit_callback(lambda action, payload: events.append((action, payload)))
        rev = slot.rev
        preview = slot.mutate(path="0x1000", value=9, expected_rev=rev, dry_run=True)
        self.assertEqual(preview["diff"], {"before": 0, "after": 9})
        self.assertEqual(slot.rev, rev)
        self.assertEqual(backend.open_calls, [(42, False)])
        slot.mutate(path="0x1000", value=9, expected_rev=rev)
        with self.assertRaises(RevisionConflictError):
            slot.mutate(path="0x1000", value=20, expected_rev=rev)
        self.assertTrue(slot.undo()["undone"])
        self.assertTrue(slot.redo()["redone"])
        self.assertEqual(slot.inspect("0x1000")["value"], 9)
        self.assertEqual(events[-1][1]["stage"], "after")
        self.assertEqual(events[-1][1]["pid"], 42)
        def post_failure(action, payload):
            if payload["stage"] == "after":
                raise RuntimeError("post audit failed")
        slot.set_audit_callback(post_failure)
        with self.assertRaisesRegex(RuntimeError, "post audit"):
            slot.mutate(path="0x1000", value=11)
        slot.set_audit_callback(None)
        self.assertEqual(slot.inspect("0x1000")["value"], 11)
        slot.undo()
        self.assertEqual(slot.inspect("0x1000")["value"], 9)
        self.assertTrue(slot.commit()["committed"])

    def test_history_keeps_recorded_address_and_type_when_alias_shadows_path(self):
        slot, backend, data = self.make_slot()
        struct.pack_into("<ii", data, 0, 10, 20)
        slot.mutate(path="0x1000:i32", value=11)
        slot.register_table_entry({"name": "0x1000:i32", "path": "0x1004:i32"})
        events = []
        slot.set_audit_callback(lambda action, payload: events.append((action, payload)))
        self.assertTrue(slot.undo()["undone"])
        self.assertEqual(struct.unpack_from("<ii", data), (10, 20))
        slot.register_table_entry({"name": "0x1000:i32", "path": "0x1004:u64"})
        slot.set_policy_callback(lambda action, payload: payload["address"] == 0x1000
                                 and payload["value_type"] == "i32")
        self.assertTrue(slot.redo()["redone"])
        self.assertEqual(struct.unpack_from("<ii", data), (11, 20))
        self.assertEqual([(action, p["stage"], p["address"], p["value_type"]) for action, p in events],
                         [(a, stage, 0x1000, "i32") for a in ("undo", "redo") for stage in ("before", "after")])
        slot.register_table_entry({"name": "protected", "path": "0x1000:i32", "writable": False})
        with self.assertRaises(PermissionError):
            slot.undo()
        self.assertEqual(struct.unpack_from("<ii", data), (11, 20))

    def test_scan_next_reads_recorded_address_instead_of_shadowing_alias(self):
        slot, backend, data = self.make_slot()
        struct.pack_into("<ii", data, 0, 10, 20)
        self.assertEqual(slot.scan_first(value=10)["total_matches"], 1)
        slot.register_table_entry({"name": "0x1000:i32", "path": "0x1004:u64"})
        self.assertEqual(slot.inspect("0x1000:i32")["value"], 20)
        self.assertEqual(slot.scan_next("unchanged")["total_matches"], 1)
        struct.pack_into("<i", data, 0, 11)
        candidate = slot.scan_next("increased")["candidates"][0]
        self.assertEqual(candidate, {"path": "0x1000:i32", "address": 0x1000,
                                    "value_type": "i32", "value": 11, "previous": 10})

    def test_readonly_entries_cannot_be_bypassed_by_cast_or_alias(self):
        slot, backend, data = self.make_slot()
        slot.register_table_entry({"name": "protected", "path": "demo.exe+0x4:i32", "writable": False})
        slot.register_table_entry({"name": "other", "path": "0x1004:u32", "writable": True})
        for path in ("protected", "other", "0x1004", "0x1002:i64", "DEMO.EXE+0x4:bytes:1"):
            with self.subTest(path=path), self.assertRaises(PermissionError):
                slot.mutate(path=path, value=[1] if "bytes" in path else 1)
        self.assertEqual(backend.open_calls, [(42, False)])
        for kwargs in ({"expected_rev": True}, {"dry_run": 1}, {"record_undo": 0}):
            with self.assertRaises((TypeError, ValueError)):
                slot.mutate(path="0x1010", value=1, **kwargs)
        for bad in (None, True, "0x1000:i24", "[0x1000]", "0x1000:bytes:0"):
            with self.subTest(path=bad), self.assertRaises((TypeError, ValueError)):
                slot.inspect(bad)

    def test_numeric_scans_use_previous_round_and_preserve_i64_precision(self):
        for kind, fmt, initial in (("i32", "i", 30), ("i64", "q", 2**60 + 1),
                                   ("u32", "I", 2**32 - 1), ("u64", "Q", 2**64 - 1),
                                   ("f32", "f", 30.25), ("f64", "d", 30.25)):
            slot, backend, data = self.make_slot()
            struct.pack_into("<" + fmt, data, 0x20, initial)
            first = slot.scan_first(value=initial, value_type=kind)
            self.assertEqual(first["total_matches"], 1)
            struct.pack_into("<" + fmt, data, 0x20, initial - 1)
            second = slot.scan_next("decreased")
            self.assertEqual(second["candidates"][0]["previous"], initial)
            self.assertEqual(second["scan_round"], 2)
            self.assertEqual(slot.scan_next("unchanged")["total_matches"], 1)
            struct.pack_into("<" + fmt, data, 0x20, initial)
            self.assertEqual(slot.scan_next("increased")["total_matches"], 1)
            self.assertEqual(slot.scan_next("range", min_value=initial, max_value=initial)["total_matches"], 1)
            self.assertEqual(slot.scan_next("changed")["total_matches"], 0)
            self.assertEqual(slot.scan_reset()["scan_round"], 0)

    def test_scan_block_boundaries_aob_truncation_and_readonly_regions(self):
        slot, backend, data = self.make_slot()
        data[7:11] = b"\x48\x8b\xff\x05"
        backend.add_region(42, 0x2000, b"\x48\x8b\x00\x05", writable=False)
        with patch.object(NativeProcessSlot, "SCAN_CHUNK_SIZE", 8):
            first = slot.scan_first(mode="aob", pattern="48 8B ?? 05")
            self.assertEqual([c["address"] for c in first["candidates"]], [0x1007])
            self.assertEqual(slot.scan_first(mode="aob", pattern="48 8B ?? 05", writable_only=False)["total_matches"], 2)
            struct.pack_into("<q", data, 5, 2**60 + 3)
            found = slot.scan_first(value=2**60 + 3, value_type="i64", alignment=1)
            self.assertEqual(found["candidates"][0]["address"], 0x1005)
        many = slot.scan_first(mode="range", min_value=0, max_results=2)
        self.assertEqual(len(many["candidates"]), 2)
        self.assertTrue(many["truncated"])
        self.assertGreater(many["total_matches"], 2)
        for kwargs in ({"mode": "EXACT", "value": 0}, {"value": 0, "alignment": True},
                       {"mode": "range"}, {"mode": "aob", "pattern": "48 ? GG"},
                       {"value": 0, "max_results": True}):
            with self.assertRaises((TypeError, ValueError)):
                slot.scan_first(**kwargs)

    def test_backend_ownership_permissions_and_handle_upgrade_guard(self):
        slot, backend, data = self.make_slot()
        handle = next(iter(backend.handles.values()))
        with self.assertRaises(MemoryAccessError):
            backend.write_bytes(handle, 0x1000, b"x")
        with self.assertRaises(MemoryAccessError):
            backend.read_bytes(ProcessHandle(42, handle.raw_handle, False), 0x1000, 1)
        backend.processes.append(ProcessInfo(43, "vgc.exe"))
        with self.assertRaises(AntiCheatBlockedError):
            slot.mutate(path="0x1000", value=2)
        self.assertEqual(slot.inspect("0x1000")["value"], 0)
        self.assertEqual(backend.open_calls, [(42, False)])
        backend.processes.pop()
        other = NativeProcessSlot("other", 42, backend=backend, inspect_only=False)
        self.addCleanup(other.close)
        with NativeProcessSlot("context", 42, backend=backend) as reader:
            context_handle = reader._handle
            self.assertEqual(reader.inspect("0x1000")["value"], 0)
        self.assertTrue(context_handle.closed)
        slot.close()
        self.assertEqual(other.inspect("0x1000")["value"], 0)
        for operation in (lambda: slot.inspect("0x1000"), slot.undo, slot.scan_reset,
                          lambda: slot.freeze_add("0x1000", value=1)):
            with self.assertRaises(MemoryAccessError):
                operation()

    def test_freezer_restores_external_changes_and_close_releases_resources(self):
        slot, backend, data = self.make_slot()
        rule = slot.freeze_add("0x1000", value=77, interval_ms=5)["rule"]
        self.assertEqual(slot.inspect("0x1000")["value"], 77)
        struct.pack_into("<i", data, 0, 3)
        deadline = time.monotonic() + 1
        while struct.unpack_from("<i", data)[0] != 77 and time.monotonic() < deadline:
            time.sleep(0.005)
        self.assertEqual(slot.inspect("0x1000")["value"], 77)
        self.assertTrue(slot.freeze_list()["running"])
        self.assertEqual(slot.freeze_remove(rule["rule_id"])["count"], 1)
        slot.freeze_add("0x1000", value=77)
        freezer = slot.freezer
        worker = freezer._thread
        slot.close()
        slot.close()
        self.assertFalse(worker.is_alive())
        self.assertEqual(backend.handles, {})
        with self.assertRaises(MemoryAccessError):
            freezer.add_freeze("0x1000", value=77)
        self.assertFalse(any(t.name == "jizaihou-freezer-native" for t in threading.enumerate()))

    def test_callback_revocation_and_failed_scan_do_not_revive_or_corrupt_state(self):
        slot, backend, data = self.make_slot()
        slot.scan_first(value=0)
        with patch.object(backend, "query_regions", side_effect=MemoryAccessError("query failed")):
            with self.assertRaises(MemoryAccessError):
                slot.scan_first(value=1.0, value_type="f64")
        self.assertEqual(slot.scan_next("unchanged")["value_type"], "i32")
        slot.set_policy_callback(lambda *_: (_ for _ in ()).throw(RuntimeError("policy failed")))
        with self.assertRaisesRegex(RuntimeError, "policy failed"):
            slot.mutate(path="0x1000", value=1)
        slot.set_policy_callback(None)
        def revoke(action, payload):
            if payload["stage"] == "before":
                slot.inspect_only = True
        slot.set_audit_callback(revoke)
        with self.assertRaises(PermissionError):
            slot.mutate(path="0x1000", value=1)
        self.assertEqual(data[:4], bytes(4))
        self.assertEqual(backend.open_calls, [(42, False)])
        slot.inspect_only = False
        slot.set_audit_callback(None)
        slot.mutate(path="0x1000:bytes:4", value=[1, 2, 3, 4])
        self.assertEqual(slot.inspect("0x1000:bytes:4")["value"], [1, 2, 3, 4])
        slot.undo()
        self.assertEqual(data[:4], bytes(4))
        backend.add_region(42, 0x2000, bytes(65537))
        self.assertEqual(len(slot.inspect("0x2000:bytes:65537")["value"]), 65537)
        slot.freeze_add("0x1000", value=1)
        slot.freeze_stop_all()
        self.assertEqual(slot.freeze_list()["freezes"], [])
        slot.freeze_add("0x1000", value=2)
        self.assertEqual(slot.inspect("0x1000")["value"], 2)

    def test_freeze_callback_close_cannot_restart_or_join_under_slot_lock(self):
        for callback_kind in ("policy", "audit"):
            with self.subTest(callback=callback_kind):
                slot, backend, _ = self.make_slot()
                freezer = slot.freezer
                if callback_kind == "audit":
                    slot.freeze_add("0x1000", value=0, interval_ms=10000)
                worker = freezer._thread
                def close_slot(action, payload):
                    slot.close()
                    return True
                getattr(slot, f"set_{callback_kind}_callback")(close_slot)
                join = threading.Thread.join
                join_locks = []
                def join_unlocked(thread, *args, **kwargs):
                    join_locks.append(slot._lock._is_owned())
                    self.assertFalse(join_locks[-1], "join held the slot lock")
                    return join(thread, *args, **kwargs)
                try:
                    with patch.object(threading.Thread, "join", join_unlocked):
                        with self.assertRaises(MemoryAccessError):
                            slot.freeze_add("0x1000", value=99)
                    self.assertFalse(any(join_locks), "join held the slot lock")
                    self.assertEqual(backend.handles, {})
                    self.assertFalse(worker is not None and worker.is_alive())
                    self.assertFalse(any(t.name == "jizaihou-freezer-native" for t in threading.enumerate()))
                finally:
                    freezer.close()
                    slot.close()
                    if worker is not None:
                        worker.join(timeout=2)

    def test_closed_and_detached_freezers_cannot_register_rules(self):
        from jizaihou.state.freezer import StateFreezerEngine
        for close_slot in (False, True):
            slot, backend, data = self.make_slot()
            freezer = slot.freezer
            self.assertIsInstance(freezer, StateFreezerEngine)
            (slot.close if close_slot else slot.freeze_stop_all)()
            for kind in ("freeze", "watch"):
                with self.subTest(closed=close_slot, kind=kind):
                    try:
                        with self.assertRaises(MemoryAccessError):
                            if kind == "freeze":
                                freezer.add_freeze("0x1000", value=99)
                            else:
                                freezer.add_watch("0x1000", "eq", 0, action_value=99)
                        self.assertEqual(data[:4], bytes(4))
                        self.assertFalse(any(t.name == "jizaihou-freezer-native" for t in threading.enumerate()))
                    finally:
                        freezer.close()
            if not close_slot:
                self.assertTrue(slot.freeze_add("0x1000", value=7)["ok"])
                self.assertIsNot(slot.freezer, freezer)
            slot.close()
            self.assertEqual(backend.handles, {})

    def test_freezer_start_racing_close_or_detach_leaves_no_worker(self):
        for shutdown in ("close", "freeze_stop_all"):
            for kind in ("freeze", "watch"):
                with self.subTest(shutdown=shutdown, kind=kind):
                    slot, backend, _ = self.make_slot()
                    freezer = slot.freezer
                    entered, release, closing = threading.Event(), threading.Event(), threading.Event()
                    errors = []
                    start = freezer._ensure_started_locked
                    def paused_start():
                        entered.set()
                        self.assertTrue(release.wait(2), "startup gate timed out")
                        start()
                    def add():
                        try:
                            if kind == "freeze":
                                freezer.add_freeze("0x1000", value=0)
                            else:
                                freezer.add_watch("0x1000", "eq", 1, action_value=2)
                        except MemoryAccessError:
                            return
                        except BaseException as exc:
                            errors.append(exc)
                    def stop():
                        closing.set()
                        try:
                            getattr(slot, shutdown)()
                        except BaseException as exc:
                            errors.append(exc)
                    adder = threading.Thread(target=add, daemon=True)
                    closer = threading.Thread(target=stop, daemon=True)
                    try:
                        with patch.object(freezer, "_ensure_started_locked", paused_start):
                            adder.start()
                            self.assertTrue(entered.wait(2), "registration did not reach startup")
                            closer.start()
                            self.assertTrue(closing.wait(2), "shutdown did not start")
                            release.set()
                            adder.join(timeout=2)
                            closer.join(timeout=2)
                        self.assertFalse(adder.is_alive() or closer.is_alive(), "shutdown deadlocked")
                        self.assertEqual(errors, [])
                        self.assertFalse(any(t.name == "jizaihou-freezer-native" for t in threading.enumerate()))
                    finally:
                        release.set()
                        freezer.close()
                        slot.close()
                    self.assertEqual(backend.handles, {})

    def test_freezer_audit_callback_is_forwarded_before_and_after_creation(self):
        for before_creation in (True, False):
            with self.subTest(before_creation=before_creation):
                slot, _, _ = self.make_slot()
                events = []
                callback = lambda action, payload: events.append((action, payload))
                if before_creation:
                    slot.set_audit_callback(callback)
                freezer = slot.freezer
                if not before_creation:
                    slot.set_audit_callback(callback)
                rule = freezer.add_freeze("0x1000", value=7, interval_ms=10000)
                records = [p for action, p in events if action == "state_freezer_mutate"]
                self.assertEqual(records, [{"slot_id": slot.slot_id, "rule_id": rule.rule_id,
                                            "rule_type": "freeze", "path": "0x1000", "ok": True, "error": None}])
                events.clear()
                slot.set_audit_callback(None)
                freezer.add_freeze("0x1000", value=8, interval_ms=10000, rule_id=rule.rule_id)
                self.assertEqual(events, [])

    def test_win32_bindings_permissions_regions_and_short_transfers_without_syscalls(self):
        import ctypes as c
        from types import SimpleNamespace
        api = Mock()
        with patch("jizaihou.backends.win32_memory.os", SimpleNamespace(name="nt")), \
                patch.object(c, "WinDLL", return_value=api, create=True), \
                patch.object(c, "get_last_error", return_value=18, create=True) as last_error:
            backend = Win32ProcessMemoryBackend()
            api.CreateToolhelp32Snapshot.return_value = 9
            api.CloseHandle.return_value = 1
            def process_first(snapshot, pointer):
                pointer._obj.pid, pointer._obj.name = 42, "demo.exe"
                return 1
            def module_first(snapshot, pointer):
                pointer._obj.name, pointer._obj.base, pointer._obj.size = "demo.exe", 0x1000, 256
                return 1
            api.Process32FirstW.side_effect, api.Process32NextW.return_value = process_first, 0
            api.Module32FirstW.side_effect, api.Module32NextW.return_value = module_first, 0
            open_handles = iter([101, 102])
            def open_proc(access, inherit, pid):
                if access == 0x1000:
                    return 99
                return next(open_handles)
            def query_image(handle, flags, buf, size_ptr):
                self.assertEqual((handle, flags), (99, 0))
                buf.value = r"C:\Apps\demo.exe"
                return 1
            api.OpenProcess.side_effect = open_proc
            api.QueryFullProcessImageNameW.side_effect = query_image
            ro = backend.open_process(42)
            rw = backend.open_process(42, writable=True)
            self.assertEqual(
                [call.args[0] for call in api.OpenProcess.call_args_list if call.args[0] != 0x1000],
                [0x410, 0x438],
            )
            self.assertGreaterEqual(
                sum(1 for call in api.OpenProcess.call_args_list if call.args == (0x1000, False, 42)),
                2,
            )
            self.assertGreaterEqual(
                sum(1 for call in api.CloseHandle.call_args_list if call.args == (99,)),
                2,
            )
            self.assertEqual(backend.list_processes(), [ProcessInfo(42, "demo.exe", r"C:\Apps\demo.exe")])
            self.assertEqual(backend.list_modules(42), [ModuleInfo("demo.exe", 0x1000, 256)])
            last_error.return_value = 87
            def query(handle, address, pointer, size):
                if address >= 0x5000:
                    return 0
                info = pointer._obj
                info.base, info.size, info.state = address, 0x1000, 0x1000
                info.protect = {0: 1, 0x1000: 4, 0x2000: 0x104, 0x3000: 0x10, 0x4000: 2}[address]
                return size
            api.VirtualQueryEx.side_effect = query
            self.assertEqual([(r.base_address, r.writable) for r in backend.query_regions(ro)],
                             [(0x1000, True), (0x4000, False)])
            def transfer(handle, address, buffer, size, count):
                count._obj.value = size - 1
                return 1
            api.ReadProcessMemory.side_effect = api.WriteProcessMemory.side_effect = transfer
            with self.assertRaises(MemoryAccessError):
                backend.read_bytes(ro, 0x1000, 4)
            with self.assertRaises(MemoryAccessError):
                backend.write_bytes(rw, 0x1000, b"abcd")
            with self.assertRaises(MemoryAccessError):
                backend.write_bytes(rw, 0x4000, b"abcd")
            self.assertEqual(api.WriteProcessMemory.call_count, 1)
            backend.close_process(ro)
            backend.close_process(rw)
            self.assertEqual(backend.handles, {})
            last_error.return_value = 5
            with self.assertRaisesRegex(MemoryBackendError, "enumeration failed"):
                backend.list_processes()
            self.assertEqual(api.CloseHandle.call_args.args, (9,))

    def test_win32_list_processes_exe_path_retry_fallback_and_handle_cleanup(self):
        import ctypes as c
        from types import SimpleNamespace
        api = Mock()
        entries = [
            (0, "[System Process]"),
            (10, "ok.exe"),
            (20, "long.exe"),
            (30, "denied.exe"),
            (40, "oserr_open.exe"),
            (50, "query_fail.exe"),
            (60, "query_oserr.exe"),
        ]
        state = {"idx": 0, "last_err": 18, "closed": []}
        with patch("jizaihou.backends.win32_memory.os", SimpleNamespace(name="nt")), \
                patch.object(c, "WinDLL", return_value=api, create=True), \
                patch.object(c, "get_last_error", side_effect=lambda: state["last_err"], create=True):
            backend = Win32ProcessMemoryBackend()
            api.CreateToolhelp32Snapshot.return_value = 7
            def fill_next(snapshot, pointer):
                if state["idx"] >= len(entries):
                    state["last_err"] = 18
                    return 0
                pid, name = entries[state["idx"]]
                state["idx"] += 1
                pointer._obj.pid, pointer._obj.name = pid, name
                return 1
            api.Process32FirstW.side_effect = fill_next
            api.Process32NextW.side_effect = fill_next
            def close_handle(h):
                state["closed"].append(h)
                return 1
            api.CloseHandle.side_effect = close_handle
            def open_proc(access, inherit, pid):
                self.assertEqual((access, inherit), (0x1000, False))
                if pid == 30:
                    return 0
                if pid == 40:
                    raise OSError("access denied")
                return 1000 + pid
            api.OpenProcess.side_effect = open_proc
            long_path = "C:\\" + ("d" * 1200) + "\\long.exe"
            def query_image(handle, flags, buf, size_ptr):
                self.assertEqual(flags, 0)
                if handle == 1010:
                    buf.value = r"C:\Games\ok.exe"
                    return 1
                if handle == 1020:
                    if size_ptr._obj.value < len(long_path) + 1:
                        state["last_err"] = 122
                        return 0
                    buf.value = long_path
                    return 1
                if handle == 1050:
                    state["last_err"] = 5
                    return 0
                if handle == 1060:
                    raise OSError("query exploded")
                return 0
            api.QueryFullProcessImageNameW.side_effect = query_image

            procs = backend.list_processes()
            self.assertEqual(
                procs,
                [
                    ProcessInfo(0, "[System Process]", ""),
                    ProcessInfo(10, "ok.exe", r"C:\Games\ok.exe"),
                    ProcessInfo(20, "long.exe", long_path),
                    ProcessInfo(30, "denied.exe", ""),
                    ProcessInfo(40, "oserr_open.exe", ""),
                    ProcessInfo(50, "query_fail.exe", ""),
                    ProcessInfo(60, "query_oserr.exe", ""),
                ],
            )
            # Snapshot handle 7 and every opened temporary query handle (1010, 1020, 1050, 1060) must be closed.
            self.assertEqual(state["closed"], [7, 1010, 1020, 1050, 1060])


if __name__ == "__main__":
    unittest.main()
