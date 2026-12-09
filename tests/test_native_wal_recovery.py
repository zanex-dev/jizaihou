"""Native write-ahead persistence and recovery, using only in-memory process mocks."""
import contextlib
import io
import json
from pathlib import Path
import sqlite3
import struct
import tempfile
import unittest
from unittest.mock import patch

from jizaihou.backends.win32_memory import (
    AntiCheatBlockedError, MemoryAccessError, MockProcessMemoryBackend, ModuleInfo, ProcessInfo,
)
from jizaihou.bridges.mcp_stdio import JizaiMcpServer
from jizaihou.cli import main
from jizaihou.engine import JizaiEngine
from jizaihou.state.freezer import StateFreezerEngine
from jizaihou.state.native_slot import NativeProcessSlot


class NativeWalRecoveryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(self.temp.cleanup)
        self.engine = JizaiEngine(home=self.temp.name, load_plugins=False)
        self.addCleanup(lambda: self.engine.close())
        self.backend = MockProcessMemoryBackend(
            [ProcessInfo(42, "demo.exe"), ProcessInfo(43, "other.exe")],
            {42: [ModuleInfo("demo.exe", 0x1000, 256)]})
        self.memory = self.backend.add_region(42, 0x1000, bytes(256))
        struct.pack_into("<i", self.memory, 0, 10)
        self.slot = self.engine.attach_native_pid(42, backend=self.backend, inspect_only=False)

    def records(self):
        return self.engine.list_native_wal(slot_id=self.slot.slot_id, limit=200)

    def test_pending_is_committed_on_separate_connection_before_memory_write(self):
        self.slot.mutate(path="0x1000:i32", value=20, dry_run=True)
        self.assertEqual(self.records(), [])
        write = self.backend.write_bytes
        def inspect_pending(handle, address, data):
            with contextlib.closing(sqlite3.connect(Path(self.temp.name) / "jizaihou.db")) as conn:
                row = conn.execute("SELECT status, before_bytes, after_bytes FROM write_wal").fetchone()
            self.assertEqual(row, ("pending", struct.pack("<i", 10).hex(), struct.pack("<i", 20).hex()))
            return write(handle, address, data)
        with patch.object(self.backend, "write_bytes", side_effect=inspect_pending):
            self.slot.mutate(path="demo.exe+0x0:i32", value=20)
        row = self.records()[0]
        self.assertEqual((row["status"], row["source"], row["before"], row["after"]),
                         ("committed", "mutate", 10, 20))
        self.assertEqual(row["module_name"], "demo.exe")
        self.assertEqual(int(row["module_base"], 0), 0x1000)

    def test_memory_failure_is_logged_and_wal_failure_blocks_memory_write(self):
        with patch.object(self.backend, "write_bytes", side_effect=RuntimeError("write stopped")):
            with self.assertRaisesRegex(RuntimeError, "write stopped"):
                self.slot.mutate(path="0x1000:i32", value=20)
        self.assertEqual(self.records()[0]["status"], "failed")
        self.assertIn("write stopped", self.records()[0]["error"])
        with patch.object(self.engine.kernel.storage, "insert_write_wal", side_effect=OSError("disk full")), \
                patch.object(self.backend, "write_bytes") as write:
            with self.assertRaisesRegex(OSError, "disk full"):
                self.slot.mutate(path="0x1000:i32", value=20)
            write.assert_not_called()
        self.assertEqual(self.slot.inspect("0x1000:i32")["value"], 10)
        self.assertEqual(len(self.slot._undo), 0)

    def test_short_writes_fail_and_post_write_status_failure_retains_undo(self):
        with patch.object(self.backend, "write_bytes", return_value=1):
            with self.assertRaises(MemoryAccessError):
                self.slot.mutate(path="0x1000:i32", value=20)
        self.assertEqual(self.records()[0]["status"], "failed")
        with patch.object(self.engine.kernel.storage, "update_write_wal_status", side_effect=OSError("status disk full")):
            with self.assertRaisesRegex(OSError, "status disk full"):
                self.slot.mutate(path="0x1000:i32", value=20)
        self.assertEqual(self.slot.inspect("0x1000:i32")["value"], 20)
        self.assertEqual(len(self.slot._undo), 1)
        self.assertEqual(self.records()[0]["status"], "pending")
        self.slot.undo()
        self.assertEqual(self.slot.inspect("0x1000:i32")["value"], 10)

    def test_existing_native_slot_registration_injects_wal(self):
        slot = NativeProcessSlot("manual", 42, backend=self.backend, inspect_only=False)
        self.addCleanup(slot.close)
        self.engine.register_state_slot(slot)
        slot.mutate(path="0x1000:i32", value=20)
        self.assertEqual(self.engine.list_native_wal(slot_id="manual")[0]["status"], "committed")

    def test_nested_transaction_cannot_delay_write_ahead_commit_and_freeze_noop_is_empty(self):
        with self.engine.kernel.storage.transaction(), patch.object(self.backend, "write_bytes") as write:
            with self.assertRaisesRegex(RuntimeError, "independent committed transaction"):
                self.slot.mutate(path="0x1000", value=20)
            write.assert_not_called()
        self.slot.mutate(path="0x1000", value=10, source="freeze")
        self.assertEqual(self.records(), [])
        self.assertEqual(len(self.slot._undo), 0)

    def test_freezer_records_real_changes_once_and_undo_redo_keep_sources(self):
        with patch.object(StateFreezerEngine, "_ensure_started_locked"):
            self.slot.freeze_add("0x1000:i32", value=30, interval_ms=1)
        freezer = self.slot.freezer
        rule = next(iter(freezer._freezes.values()))
        for _ in range(2):
            rule._next_run_mono = 0
            freezer.tick_once()
        self.assertEqual(len(self.records()), 1)
        struct.pack_into("<i", self.memory, 0, 12)
        rule._next_run_mono = 0
        freezer.tick_once()
        self.assertEqual([r["source"] for r in self.records()], ["freeze", "freeze"])
        self.assertEqual(len(self.slot._undo), 2)
        self.slot.freeze_stop_all()
        result = self.slot.undo()
        self.assertEqual((result["source"], self.slot.inspect("0x1000")["value"]), ("freeze", 12))
        self.assertEqual(self.records()[1]["status"], "rolled_back")
        self.slot.redo()
        self.assertEqual(self.slot.inspect("0x1000")["value"], 30)
        self.assertEqual((self.records()[0]["source"], self.records()[0]["status"]), ("redo", "committed"))
        self.slot.undo()
        self.assertEqual(self.records()[1]["status"], "rolled_back")

    def test_reopen_preview_and_recover_restore_in_reverse_write_order(self):
        self.slot.mutate(path="demo.exe+0x0:i32", value=20)
        self.slot.mutate(path="demo.exe+0x0:i32", value=30)
        self.engine.close()
        self.engine = JizaiEngine(home=self.temp.name, load_plugins=False)
        self.slot = self.engine.attach_native_pid(42, backend=self.backend, inspect_only=False)
        preview = self.engine.recover_native_wal(slot_id=self.slot.slot_id, dry_run=True)
        self.assertTrue(all(row["eligible"] for row in preview["results"]))
        self.assertEqual(self.slot.inspect("0x1000")["value"], 30)
        result = self.engine.recover_native_wal(slot_id=self.slot.slot_id)
        self.assertEqual(result["recovered_count"], 2)
        self.assertEqual(self.slot.inspect("0x1000")["value"], 10)
        self.assertEqual([r["status"] for r in self.records() if r["source"] == "mutate"],
                         ["rolled_back", "rolled_back"])

    def test_recovery_rejects_missing_dead_mismatched_readonly_and_changed_targets(self):
        self.slot.mutate(path="demo.exe+0x0:i32", value=20)
        wal_id = self.records()[0]["wal_id"]
        changes = (
            ("process_not_alive", patch.object(self.backend, "processes", [])),
            ("module_base_mismatch", patch.dict(self.backend.modules,
                                              {42: [ModuleInfo("demo.exe", 0x2000, 256)]})),
            ("readonly_slot", patch.object(self.slot, "_inspect_only", True)),
            ("pid_mismatch", patch.object(self.slot, "_pid", 43)),
        )
        for reason, change in changes:
            with self.subTest(reason=reason), change:
                result = self.engine.recover_native_wal(wal_id=wal_id)
                self.assertEqual(result["results"][0]["reason"], reason)
                self.assertEqual(struct.unpack_from("<i", self.memory)[0], 20)
        struct.pack_into("<i", self.memory, 0, 99)
        result = self.engine.recover_native_wal(wal_id=wal_id)
        self.assertEqual(result["results"][0]["reason"], "current_value_mismatch")
        self.engine.detach_native_pid(42)
        result = self.engine.recover_native_wal(wal_id=wal_id)
        self.assertEqual(result["results"][0]["reason"], "slot_not_attached")

    def test_pending_recovery_and_anticheat_are_not_bypassed(self):
        self.slot.mutate(path="0x1000:i32", value=20)
        row = self.records()[0]
        self.engine.kernel.storage.update_write_wal_status(row["wal_id"], "pending")
        struct.pack_into("<i", self.memory, 0, 25)
        self.assertTrue(self.engine.recover_native_wal(wal_id=row["wal_id"], dry_run=True)["results"][0]["eligible"])
        with patch.object(self.slot._guard, "check", side_effect=AntiCheatBlockedError("eac", "blocked")):
            with self.assertRaises(AntiCheatBlockedError):
                self.engine.recover_native_wal(wal_id=row["wal_id"])
        self.engine.recover_native_wal(wal_id=row["wal_id"])
        self.assertEqual(self.slot.inspect("0x1000")["value"], 10)

    def test_cli_and_mcp_reuse_existing_tool_with_readonly_recovery_blocked(self):
        self.slot.mutate(path="0x1000:i32", value=20)
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            code = main(["trainer", "recover", "--slot-id", self.slot.slot_id, "--dry-run", "--json"],
                        engine=self.engine)
        self.assertEqual(code, 0)
        self.assertTrue(json.loads(output.getvalue())["dry_run"])
        server = JizaiMcpServer(self.engine)
        self.assertEqual(len(server.tool_names), 26)
        response = server.handle_request({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "jizai_trainer_slots", "arguments": {"action": "wal_list"}}})
        self.assertEqual(len(json.loads(response["result"]["content"][0]["text"])["records"]), 1)
        response = JizaiMcpServer(self.engine, read_only=True).handle_request(
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {
                "name": "jizai_trainer_ct", "arguments": {"action": "wal_recover"}}})
        self.assertTrue(response.get("error") or response.get("result", {}).get("isError"))
        response = server.handle_request({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {
            "name": "jizai_trainer_ct", "arguments": {"action": "wal_recover", "dry_run": True}}})
        self.assertTrue(json.loads(response["result"]["content"][0]["text"])["dry_run"])
        self.assertEqual(self.slot.inspect("0x1000")["value"], 20)


if __name__ == "__main__":
    unittest.main()
