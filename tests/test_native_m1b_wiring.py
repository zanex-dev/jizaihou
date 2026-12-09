"""Offline unit tests for M1B NativeProcessSlot thin wiring across engine, gate, jct, CLI, and MCP."""
from __future__ import annotations

import struct
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from jizaihou.analyzer import (
    JizaiTrainerTable,
    StateAddressEntry,
    export_jct_bundle,
    load_jct_bundle,
    rebind_bundle_to_slot,
)
from jizaihou.backends.win32_memory import (
    AntiCheatBlockedError,
    MemoryRegion,
    ModuleInfo,
    ProcessHandle,
    ProcessInfo,
)
from jizaihou.bridges.mcp_stdio import build_jizai_tool_specs
from jizaihou.cli import build_parser
from jizaihou.core.contracts import ActionIntent, OriginTrust
from jizaihou.engine import JizaiEngine
from jizaihou.security.taint_gate import TaintPolicyGate


class _FakeMemoryBackend:
    """In-memory Win32 backend mock for deterministic M1B wiring tests."""

    def __init__(self, *, modules: list[ModuleInfo] | None = None) -> None:
        self.base = 0x100000
        self.mem = bytearray(4096)
        self.modules = modules or [ModuleInfo(name="game.exe", base_address=self.base, size=4096)]
        self.opened: list[ProcessHandle] = []
        self.closed: list[int] = []
        self._next_handle = 100

    def open_process(self, pid: int, *, writable: bool = False) -> ProcessHandle:
        h = ProcessHandle(pid=pid, raw_handle=self._next_handle, writable=writable)
        self._next_handle += 1
        self.opened.append(h)
        return h

    def close_process(self, handle: ProcessHandle) -> None:
        self.closed.append(handle.raw_handle)

    def list_modules(self, pid: int) -> list[ModuleInfo]:
        return list(self.modules)

    def list_processes(self) -> list[ProcessInfo]:
        return [
            ProcessInfo(pid=4321, name="game.exe"),
            ProcessInfo(pid=5555, name="game.exe"),
            ProcessInfo(pid=7777, name="game.exe"),
            ProcessInfo(pid=9999, name="game.exe"),
        ]

    def query_regions(self, handle: ProcessHandle, *, writable_only: bool = True) -> list[MemoryRegion]:
        return [
            MemoryRegion(
                base_address=self.base,
                size=len(self.mem),
                protect=0x04,
                writable=True,
            )
        ]

    def read_bytes(self, handle: ProcessHandle, address: int, size: int) -> bytes:
        off = address - self.base
        if off < 0 or off + size > len(self.mem):
            return b""
        return bytes(self.mem[off : off + size])

    def write_bytes(self, handle: ProcessHandle, address: int, data: bytes) -> int:
        if not handle.writable:
            raise PermissionError("Read-only handle")
        off = address - self.base
        if off < 0 or off + len(data) > len(self.mem):
            raise ValueError("Out of bounds")
        self.mem[off : off + len(data)] = data
        return len(data)


class TestNativeM1BWiring(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.engine = JizaiEngine(home=self._tmp.name, load_plugins=False)

    def tearDown(self) -> None:
        self.engine.close()
        self._tmp.cleanup()

    def test_engine_attach_scan_mutate_undo_freeze_and_detach(self) -> None:
        backend = _FakeMemoryBackend()
        # Write i32(100) at base+0x20 and i32(250) at base+0x40
        struct.pack_into("<i", backend.mem, 0x20, 100)
        struct.pack_into("<i", backend.mem, 0x40, 250)

        # Default attach is inspect_only=True
        slot = self.engine.attach_native_pid(4321, app_name="demo_game", backend=backend)
        self.assertEqual(slot.slot_id, "native:4321")
        self.assertTrue(slot.inspect_only)
        self.assertIsNotNone(slot.audit_callback)

        # state_table works via engine.execute
        r_tbl = self.engine.execute(
            ActionIntent(intent_id="t1", domain="reality", operation="state_table", target=slot.slot_id)
        )
        self.assertTrue(r_tbl.ok)
        self.assertEqual(r_tbl.output["table"]["slot_type"], "native")

        # state_scan_first with range shortcut + value_type
        r_sf = self.engine.execute(
            ActionIntent(
                intent_id="t2",
                domain="reality",
                operation="state_scan_first",
                target=slot.slot_id,
                params={"native": True, "value_type": "i32", "range": [90, 110]},
            )
        )
        self.assertTrue(r_sf.ok)
        self.assertEqual(r_sf.output["total_matches"], 1)
        addr_path = r_sf.output["candidates"][0]["path"]
        self.assertEqual(addr_path, f"{backend.base + 0x20:#x}:i32")

        # Mutate blocked while inspect_only=True
        r_block = self.engine.execute(
            ActionIntent(
                intent_id="t3",
                domain="reality",
                operation="state_mutate",
                target=slot.slot_id,
                params={"path": addr_path, "value": 999},
            )
        )
        self.assertFalse(r_block.ok)

        # Enable writes and mutate + undo + redo
        slot.inspect_only = False
        r_mut = self.engine.execute(
            ActionIntent(
                intent_id="t4",
                domain="reality",
                operation="state_mutate",
                target=slot.slot_id,
                params={"path": addr_path, "value": 999},
            )
        )
        self.assertTrue(r_mut.ok)
        self.assertEqual(struct.unpack_from("<i", backend.mem, 0x20)[0], 999)

        r_undo = self.engine.execute(
            ActionIntent(intent_id="t5", domain="reality", operation="state_undo", target=slot.slot_id)
        )
        self.assertTrue(r_undo.ok)
        self.assertEqual(struct.unpack_from("<i", backend.mem, 0x20)[0], 100)

        # Freeze + list_rules + unfreeze via Tier0RealityProtocolDriver
        r_frz = self.engine.execute(
            ActionIntent(
                intent_id="t6",
                domain="reality",
                operation="state_freeze",
                target=slot.slot_id,
                params={"path": addr_path, "value": 777, "interval_ms": 20, "rule_id": "hp_lock"},
            )
        )
        self.assertTrue(r_frz.ok)
        r_rules = self.engine.execute(
            ActionIntent(intent_id="t7", domain="reality", operation="state_rules", target=slot.slot_id)
        )
        self.assertTrue(r_rules.ok)
        self.assertEqual(len(r_rules.output["freezes"]), 1)

        r_unfrz = self.engine.execute(
            ActionIntent(
                intent_id="t8",
                domain="reality",
                operation="state_unfreeze",
                target=slot.slot_id,
                params={"rule_id": "hp_lock"},
            )
        )
        self.assertTrue(r_unfrz.ok)

        # Detach closes slot and removes from state_slots
        det = self.engine.detach_native_pid(4321)
        self.assertTrue(det["detached"])
        self.assertEqual(det["slot_ids"], ["native:4321"])
        self.assertNotIn("native:4321", self.engine.state_slots)

    def test_engine_attach_native_anticheat_circuit_breaker(self) -> None:
        backend = _FakeMemoryBackend(
            modules=[ModuleInfo(name="EasyAntiCheat_EOS.dll", base_address=0x200000, size=4096)]
        )
        with self.assertRaises(AntiCheatBlockedError):
            self.engine.attach_native_pid(9999, backend=backend)

    def test_taint_gate_blocks_tainted_native_attach_and_scan(self) -> None:
        gate = TaintPolicyGate()
        v1 = gate.evaluate(
            ActionIntent(
                intent_id="g1",
                domain="reality",
                operation="state_attach_native",
                target="native:1234",
                origin_trust=OriginTrust.UNTRUSTED_EXTERNAL,
            )
        )
        self.assertFalse(v1.allowed)

        v2 = gate.evaluate(
            ActionIntent(
                intent_id="g2",
                domain="reality",
                operation="state_scan_first",
                target="native:1234",
                params={"native": True, "value": 100},
                taint_tags=("untrusted_web",),
            )
        )
        self.assertFalse(v2.allowed)

        v3 = gate.evaluate(
            ActionIntent(
                intent_id="g3",
                domain="reality",
                operation="state_scan_first",
                target="native:1234",
                params={"pattern": "AA BB ?? CC"},
                origin_trust=OriginTrust.UNTRUSTED_EXTERNAL,
            )
        )
        self.assertFalse(v3.allowed)

    def test_jct_bundle_native_pointer_chain_roundtrip_and_rebind(self) -> None:
        backend = _FakeMemoryBackend()
        # Pointer at base+0x10 -> base+0x100; value at base+0x100+0x10 = i32(555)
        struct.pack_into("<Q", backend.mem, 0x10, backend.base + 0x100)
        struct.pack_into("<i", backend.mem, 0x110, 555)
        slot = self.engine.attach_native_pid(5555, backend=backend)

        entry_ok = StateAddressEntry(
            address="player.hp",
            kind="native_memory",
            source_file="<native_scan>",
            lineno=1,
            writable=True,
            slot_type="native",
            value_type="i32",
            pointer_chain=("game.exe+0x10", "+0x10"),
        )
        entry_bad = StateAddressEntry(
            address="player.missing",
            kind="native_memory",
            source_file="<native_scan>",
            lineno=1,
            writable=True,
            slot_type="native",
            value_type="i32",
            pointer_chain=("missing.dll+0x10", "+0x10"),
        )
        # Ensure non-native entry omits optional keys for backward compatibility
        plain = StateAddressEntry(address="a.b", kind="field", source_file="a.py", lineno=1)
        self.assertNotIn("slot_type", plain.to_dict())
        self.assertNotIn("pointer_chain", plain.to_dict())

        table = JizaiTrainerTable(app_name="native_demo", root_hint="native", addresses=(entry_ok, entry_bad))
        jct_path = Path(self._tmp.name) / "native_demo.jct.json"
        export_jct_bundle(table, jct_path, author="tester")
        loaded = load_jct_bundle(jct_path, verify_checksum=True)
        self.assertEqual(loaded.table.addresses[0].slot_type, "native")
        self.assertEqual(loaded.table.addresses[0].value_type, "i32")
        self.assertEqual(loaded.table.addresses[0].pointer_chain, ("game.exe+0x10", "+0x10"))

        rebound, report = rebind_bundle_to_slot(loaded, slot)
        self.assertEqual(report.exact_count, 1)
        self.assertEqual(report.unresolved_count, 1)
        self.assertEqual(len(rebound.addresses), 1)
        self.assertEqual(rebound.addresses[0].runtime_hint, "[game.exe+0x10]+0x10:i32")

    def test_mcp_keeps_26_tools_and_passes_native_params(self) -> None:
        specs = build_jizai_tool_specs(self.engine)
        self.assertEqual(len(specs), 26)
        by_name = {s.name: s for s in specs}

        backend = _FakeMemoryBackend()
        struct.pack_into("<f", backend.mem, 0x80, 42.5)

        attach_spec = by_name["jizai_trainer_attach"]
        radar_spec = by_name["jizai_trainer_radar"]
        self.assertIn("native", attach_spec.input_schema["properties"])
        self.assertIn("value_type", radar_spec.input_schema["properties"])
        self.assertIn("range", radar_spec.input_schema["properties"])

        real_attach = self.engine.attach_native_pid
        with patch.object(
            self.engine,
            "attach_native_pid",
            side_effect=lambda pid, **kw: real_attach(pid, backend=backend, **kw),
        ):
            res_att = attach_spec.handler({"action": "attach_pid", "pid": 7777, "native": True})
        self.assertEqual(res_att["slot_id"], "native:7777")
        self.assertTrue(res_att["inspect_only"])

        res_scan = radar_spec.handler(
            {
                "action": "scan_first",
                "target": "native:7777",
                "native": True,
                "value_type": "f32",
                "range": [40.0, 45.0],
            }
        )
        self.assertTrue(res_scan["ok"])
        self.assertEqual(res_scan["output"]["total_matches"], 1)

        res_det = attach_spec.handler({"action": "detach_pid", "pid": 7777, "native": True})
        self.assertTrue(res_det["detached"])

    def test_cli_parser_accepts_native_flags(self) -> None:
        parser = build_parser()
        ns_att = parser.parse_args(["trainer", "attach", "--pid", "1234", "--native", "--slot-id", "n1"])
        self.assertTrue(ns_att.native)
        self.assertEqual(ns_att.slot_id, "n1")
        self.assertIsNone(ns_att.access_mode)

        ns_sf = parser.parse_args(
            [
                "trainer",
                "scan-first",
                "--target",
                "n1",
                "--native",
                "--value-type",
                "f32",
                "--range-json",
                "[10.0, 20.0]",
            ]
        )
        self.assertTrue(ns_sf.native)
        self.assertEqual(ns_sf.value_type, "f32")
        self.assertEqual(ns_sf.range_json, "[10.0, 20.0]")


if __name__ == "__main__":
    unittest.main()
