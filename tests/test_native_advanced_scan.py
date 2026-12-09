"""Advanced native scans use offline buffers exclusively."""
import hashlib
import json
import math
import struct
import tempfile
import unittest
from unittest.mock import patch

from jizaihou.analyzer.jct_bundle import export_jct_bundle, load_jct_bundle, rebind_bundle_to_slot
from jizaihou.analyzer.trainer_table import JizaiTrainerTable, StateAddressEntry
from jizaihou.backends.win32_memory import (
    AntiCheatBlockedError, MemoryAccessError, MockProcessMemoryBackend, ModuleInfo, ProcessInfo,
)
from jizaihou.bridges.mcp_stdio import build_jizai_tool_specs
from jizaihou.engine import JizaiEngine
from jizaihou.state.native_slot import NativeProcessSlot


class NativeAdvancedScanTests(unittest.TestCase):
    def make_slot(self, data=bytes(128), **kwargs):
        backend = MockProcessMemoryBackend(
            [ProcessInfo(42, "demo.exe")], {42: [ModuleInfo("demo.exe", 0x1000, len(data))]})
        memory = backend.add_region(42, 0x1000, data)
        slot = NativeProcessSlot("native", 42, backend=backend, **kwargs)
        self.addCleanup(slot.close)
        return slot, backend, memory

    def bundle(self, *, signature="DE AD ?? EF", sig_offset=4, value_type="i32", **metadata):
        entry = StateAddressEntry("hp", "native_memory", "<native_scan>", 1,
                                  value_type=value_type, slot_type="native",
                                  pointer_chain=("missing.dll+0x0", "+0x10"))
        payload = export_jct_bundle(JizaiTrainerTable("native", "native", (entry,)))
        payload["table"]["addresses"][0]["metadata"] = {
            "signature": signature, "sig_offset": sig_offset, **metadata}
        body = {k: v for k, v in payload.items() if k != "checksum"}
        payload["checksum"] = hashlib.sha256(json.dumps(
            body, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode()).hexdigest()
        return load_jct_bundle(payload)

    def test_text_scans_cross_chunks_preview_case_and_invalid_inputs(self):
        slot, backend, data = self.make_slot()
        for kind, text, offset in (("utf8", "Hello", 7), ("utf16le", "World", 30),
                                   ("utf8", "\u732b", 62), ("utf16le", "\u732b", 70)):
            encoded = text.encode("utf-8" if kind == "utf8" else "utf-16le")
            data[offset:offset + len(encoded)] = encoded
            with patch.object(slot, "SCAN_CHUNK_SIZE", 8):
                result = slot.scan_first(value=text, value_type=kind)
            self.assertEqual([c["address"] for c in result["candidates"]], [0x1000 + offset])
            self.assertEqual(result["candidates"][0]["preview"], text)
        result = slot.scan_first(mode="text", value="hello", value_type="utf8", ignore_case=True)
        self.assertEqual(result["candidates"][0]["value"], "Hello")
        backend.add_region(42, 0x2000, b"HELLO", writable=False)
        self.assertEqual(slot.scan_first(value="hello", value_type="utf8", ignore_case=True,
                                         writable_only=False)["total_matches"], 2)
        for kwargs in ({"value": ""}, {"value": None}, {"value": b"Hello"},
                       {"value": True}, {"value": "hello", "ignore_case": 1},
                       {"value": "\u732b", "ignore_case": True}):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                slot.scan_first(value_type="utf8", **kwargs)
        with self.assertRaises(ValueError):
            slot.scan_next("increased")

    def test_large_text_candidates_have_a_total_snapshot_byte_ceiling(self):
        slot, backend, data = self.make_slot(b"x" * 8192)
        result = slot.scan_first(value="x" * 4096, value_type="utf8", max_results=100000)
        self.assertTrue(result["truncated"])
        self.assertLessEqual(sum(len(c["value"].encode()) for c in result["candidates"]), 8 * 1024 * 1024)

    def test_unknown_rounds_all_numeric_types_and_snapshot_limits(self):
        for kind, fmt in (("i8", "b"), ("u8", "B"), ("i16", "h"), ("u16", "H"),
                          ("i32", "i"), ("u32", "I"), ("i64", "q"), ("u64", "Q"),
                          ("f32", "f"), ("f64", "d")):
            slot, backend, data = self.make_slot(struct.pack("<" + fmt * 3, 30, 40, 50))
            size = struct.calcsize(fmt)
            first = slot.scan_first(mode="unknown", value_type=kind)
            self.assertEqual(first["total_matches"], 3)
            struct.pack_into("<" + fmt, data, size, 39)
            self.assertEqual(slot.scan_next("decreased")["candidates"][0]["previous"], 40)
            self.assertEqual(slot.scan_next("unchanged")["total_matches"], 1)
            struct.pack_into("<" + fmt, data, size, 41)
            self.assertEqual(slot.scan_next("increased")["candidates"][0]["previous"], 39)
            struct.pack_into("<" + fmt, data, size, 42)
            self.assertEqual(slot.scan_next("changed")["candidates"][0]["value"], 42)
        slot, backend, data = self.make_slot()
        first = slot.scan_first(mode="unknown", max_results=2)
        self.assertTrue(first["truncated"])
        self.assertEqual(len(first["candidates"]), 2)
        with patch.object(backend, "read_bytes", wraps=backend.read_bytes) as reads:
            first = slot.scan_first(mode="unknown", max_scan_bytes=16)
            self.assertTrue(first["truncated"])
            self.assertLessEqual(sum(c.args[2] for c in reads.call_args_list), 16)
        for kwargs in ({"value_type": "utf8"}, {"value_type": "bytes:4"},
                       {"max_results": True}, {"max_scan_bytes": 0},
                       {"max_scan_bytes": 2**40}, {"max_results": 2**40}):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                slot.scan_first(mode="unknown", **kwargs)
        slot.scan_reset()
        with self.assertRaises(ValueError):
            slot.scan_next("changed")

    def test_float_nan_tolerance_and_byte_ordering(self):
        for kind, fmt in (("f32", "f"), ("f64", "d")):
            slot, backend, data = self.make_slot(struct.pack("<" + fmt * 2, math.nan, 1.0))
            self.assertEqual(slot.scan_first(value=math.nan, value_type=kind)["total_matches"], 0)
            slot.scan_first(mode="unknown", value_type=kind)
            struct.pack_into("<" + fmt, data, struct.calcsize(fmt), 1.0001)
            self.assertEqual(slot.scan_next("unchanged", tolerance=0.001)["total_matches"], 2)
            struct.pack_into("<" + fmt, data, 0, 0.0)
            self.assertEqual(slot.scan_next("increased", tolerance=0.001)["total_matches"], 0)
            slot.scan_first(mode="unknown", value_type=kind)
            struct.pack_into("<" + fmt, data, 0, math.nan)
            self.assertEqual(slot.scan_next("changed")["total_matches"], 1)
            self.assertEqual(slot.scan_next("decreased")["total_matches"], 0)
        slot.scan_first(mode="aob", pattern="00")
        with self.assertRaises(ValueError):
            slot.scan_next("increased")

    def test_small_integer_candidates_replay_as_numbers(self):
        for kind, fmt, value in (("i8", "b", -2), ("u8", "B", 254),
                                 ("i16", "h", -2), ("u16", "H", 65534)):
            with self.subTest(kind=kind):
                slot, backend, data = self.make_slot()
                struct.pack_into("<" + fmt, data, 4, value)
                candidate = slot.scan_first(value=value, value_type=kind)["candidates"][0]
                self.assertEqual(candidate["path"], f"0x1004:{kind}")
                replay = slot.inspect(candidate["path"])
                self.assertEqual((replay["value_type"], replay["value"]), (kind, value))

    def test_pointer_collection_exhaustion_still_searches_collected_pointers(self):
        slot, backend, data = self.make_slot(bytes(1024 * 1024))
        backend.add_region(42, 0x200000, bytes(1024 * 1024))
        struct.pack_into("<Q", data, 0, 0x1080)
        for limits in ({}, {"max_iterations": 3}):
            with self.subTest(limits=limits):
                result = slot.scan_pointer_chains(0x1080, max_offset=0, **limits)
                self.assertTrue(result["truncated"])
                self.assertEqual(len(result["chains"]), 1)
                self.assertEqual(slot.inspect(result["chains"][0]["path"])["address"], 0x1080)

    def test_signature_relocation_preserves_small_integer_types(self):
        for kind, fmt, value in (("i8", "b", -2), ("u8", "B", 254),
                                 ("i16", "h", -2), ("u16", "H", 65534)):
            with self.subTest(kind=kind):
                slot, backend, data = self.make_slot()
                data[16:20] = b"\xde\xad\xbe\xef"
                struct.pack_into("<" + fmt, data, 20, value)
                table, report = rebind_bundle_to_slot(self.bundle(value_type=kind), slot)
                self.assertEqual(report.fuzzy_count, 1, report.unresolved_reasons)
                replay = slot.inspect(table.addresses[0].runtime_hint)
                self.assertEqual((replay["address"], replay["value_type"], replay["value"]),
                                 (0x1014, kind, value))

    def test_pointer_chains_multiple_modules_widths_replay_and_bounds(self):
        from jizaihou.state.native_pointer_scan import scan_pointer_chains
        for width, fmt in ((4, "I"), (8, "Q")):
            slot, backend, data = self.make_slot(pointer_size=width)
            heap = backend.add_region(42, 0x3000, bytes(128))
            other = backend.add_region(42, 0x2000, bytes(64), writable=False)
            backend.modules[42].append(ModuleInfo("other.dll", 0x2000, 64))
            struct.pack_into("<" + fmt, data, 16, 0x3000)
            struct.pack_into("<" + fmt, other, 16, 0x3000)
            struct.pack_into("<" + fmt, heap, 16, 0x3050)
            struct.pack_into("<i", heap, 0x70, 123)
            result = scan_pointer_chains(slot, 0x3070, max_offset=0x20)
            self.assertEqual({c["module"] for c in result["chains"]}, {"demo.exe", "other.dll"})
            for chain in result["chains"]:
                self.assertEqual(chain["offsets"], [0x10, 0x20])
                self.assertEqual(chain["verified_address"], 0x3070)
                self.assertEqual(slot.inspect(chain["path"])["value"], 123)
            self.assertEqual(slot.scan_pointer_chains(0x3070, max_depth=1, max_offset=0x20)["chains"], [])
            self.assertEqual(slot.scan_pointer_chains(0x3070, max_offset=0x1F)["chains"], [])
            self.assertTrue(slot.scan_pointer_chains(0x3070, max_chains=1)["truncated"])
            self.assertTrue(slot.scan_pointer_chains(0x3070, max_region_bytes=8)["truncated"])
            self.assertTrue(slot.scan_pointer_chains(0x3070, max_iterations=1)["truncated"])
            for kwargs in ({"max_depth": 6}, {"max_offset": -1}, {"pointer_size": True},
                           {"max_chains": 0}, {"max_scan_bytes": 2**40}):
                with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                    scan_pointer_chains(slot, 0x3070, **kwargs)

    def test_signature_unique_typed_read_and_roundtrip_clears_stale_chain(self):
        slot, backend, data = self.make_slot()
        data[16:24] = b"\xde\xad\xbe\xef" + struct.pack("<i", 321)
        bundle = self.bundle(module="DEMO.EXE")
        bundle = load_jct_bundle(bundle.to_dict())
        rebound, report = rebind_bundle_to_slot(bundle, slot)
        self.assertEqual((report.exact_count, report.fuzzy_count), (0, 1))
        entry = rebound.addresses[0]
        self.assertEqual(slot.inspect(entry.runtime_hint)["value"], 321)
        self.assertEqual(entry.pointer_chain, ())
        self.assertEqual(report.matches[0].strategy, "signature")
        self.assertGreaterEqual(report.matches[0].confidence, 0.65)
        # Re-export/rebind must use the relocated path instead of the obsolete chain.
        _, again = rebind_bundle_to_slot(load_jct_bundle(export_jct_bundle(rebound)), slot)
        self.assertEqual(again.exact_count, 1)
        data[32:36] = b"\xde\xad\x00\xef"
        rebound, report = rebind_bundle_to_slot(bundle, slot)
        self.assertEqual(rebound.addresses, ())
        self.assertIn("ambiguous", report.unresolved_reasons["hp"])

    def test_signature_missing_truncated_unreadable_and_exact_priority(self):
        slot, backend, data = self.make_slot()
        bundle = self.bundle()
        rebound, report = rebind_bundle_to_slot(bundle, slot)
        self.assertEqual(rebound.addresses, ())
        self.assertIn("no match", report.unresolved_reasons["hp"])
        data[-4:] = b"\xde\xad\x00\xef"
        self.assertEqual(rebind_bundle_to_slot(bundle, slot)[0].addresses, ())
        self.assertEqual(rebind_bundle_to_slot(self.bundle(sig_offset=True), slot)[0].addresses, ())
        self.assertEqual(rebind_bundle_to_slot(self.bundle(module="wrong.dll"), slot)[0].addresses, ())
        fake = {"candidates": [{"address": 0x1000}], "total_matches": 1, "truncated": True}
        with patch.object(slot, "scan_first", return_value=fake):
            self.assertEqual(rebind_bundle_to_slot(bundle, slot)[0].addresses, ())
        entry = StateAddressEntry("hp", "native_memory", "<native_scan>", 1,
                                  runtime_hint="0x1000:i32", value_type="i32")
        exact = load_jct_bundle(export_jct_bundle(JizaiTrainerTable("native", "native", (entry,))))
        with patch.object(slot, "scan_first", side_effect=AssertionError("must not scan")):
            self.assertEqual(rebind_bundle_to_slot(exact, slot)[1].exact_count, 1)

    def test_signature_rejects_alias_shadowing_and_obeys_confidence(self):
        slot, backend, data = self.make_slot()
        data[16:24] = b"\xde\xad\xbe\xef" + struct.pack("<i", 321)
        bundle = self.bundle()
        self.assertEqual(rebind_bundle_to_slot(bundle, slot, min_confidence=0.95)[0].addresses, ())
        slot.register_table_entry({"name": "0x1014:i32", "path": "0x1000:u64"})
        rebound, report = rebind_bundle_to_slot(bundle, slot)
        self.assertEqual(rebound.addresses, ())
        self.assertIn("typed address", report.unresolved_reasons["hp"])
        for invalid in (math.nan, True, -0.1):
            with self.assertRaises(ValueError):
                rebind_bundle_to_slot(bundle, slot, min_confidence=invalid)

    def test_pointer_alignment_crosses_chunk_boundary_and_does_not_close_shared_handles(self):
        slot, backend, data = self.make_slot()
        memory = backend.add_region(42, 0x2001, bytes(65552))
        backend.modules[42].append(ModuleInfo("unaligned.dll", 0x2001, len(memory)))
        struct.pack_into("<Q", memory, 65535, 0x1000)
        other = NativeProcessSlot("other", 42, backend=backend)
        self.addCleanup(other.close)
        chains = other.scan_pointer_chains(0x1000, max_offset=0)["chains"]
        self.assertEqual([c["base_offset"] for c in chains], [65535])
        other.close()
        self.assertEqual(slot.inspect(chains[0]["path"])["address"], 0x1000)
        self.assertEqual(backend.open_calls, [(42, False), (42, False)])

    def test_pointer_size_override_is_replayable_without_changing_other_paths(self):
        slot, backend, data = self.make_slot()
        heap = backend.add_region(42, 0x3000, bytes(128))
        struct.pack_into("<II", data, 16, 0x3000, 0xFEED)
        struct.pack_into("<II", heap, 16, 0x3050, 0xFEED)
        struct.pack_into("<i", heap, 0x70, 123)
        result = slot.scan_pointer_chains(0x3070, pointer_size=4, max_offset=0x20)
        self.assertEqual(slot.pointer_size, 8)
        self.assertEqual(len(result["chains"]), 1)
        self.assertEqual(slot.inspect(result["chains"][0]["path"])["value"], 123)
        with self.assertRaises(MemoryAccessError):
            slot.inspect("[demo.exe+0x10]+0x10+0x20")

    def test_guard_errors_propagate_and_close_does_not_revive_scan(self):
        slot, backend, data = self.make_slot()
        blocked = AntiCheatBlockedError("mock", "protected process")
        with patch.object(backend, "read_bytes", side_effect=blocked):
            for operation in (lambda: slot.scan_first(mode="unknown"),
                              lambda: slot.scan_pointer_chains(0x1000),
                              lambda: rebind_bundle_to_slot(self.bundle(), slot)):
                with self.assertRaises(AntiCheatBlockedError) as caught:
                    operation()
                self.assertIs(caught.exception, blocked)
        slot.close()
        for operation in (lambda: slot.scan_first(mode="unknown"), lambda: slot.scan_next("unchanged"),
                          lambda: slot.scan_pointer_chains(0x1000)):
            with self.assertRaises(MemoryAccessError):
                operation()
        self.assertEqual(backend.open_calls, [(42, False)])

    def test_mcp_native_advanced_dispatch_keeps_26_tools_and_policy_gate(self):
        slot, backend, data = self.make_slot()
        with tempfile.TemporaryDirectory() as folder, JizaiEngine(home=folder, load_plugins=False) as engine:
            engine.register_state_slot(slot)
            specs = build_jizai_tool_specs(engine)
            self.assertEqual(len(specs), 26)
            radar = next(s for s in specs if s.name == "jizai_trainer_radar")
            self.assertIn("pointer_scan", radar.input_schema["properties"]["action"]["enum"])
            first = radar.handler({"action": "scan_first", "target": "native", "mode": "unknown",
                                   "max_scan_bytes": 16})
            self.assertEqual(first["output"]["total_matches"], 4)
            self.assertTrue(radar.handler({"action": "scan_next", "target": "native",
                                          "mode": "unchanged"})["ok"])
            data[7:12] = b"Hello"
            result = radar.handler({"action": "scan_first", "target": "native", "value": "hello",
                                    "value_type": "utf8", "ignore_case": True})
            self.assertEqual(result["output"]["candidates"][0]["preview"], "Hello")
            self.assertTrue(radar.handler({"action": "pointer_scan", "target": "native",
                                          "target_address": 0x1000})["ok"])
            with self.assertRaises(ValueError):
                radar.handler({"action": "pointer_scan", "target": "missing", "target_address": 0x1000})
            with patch.object(engine.policy_gate, "evaluate") as policy:
                policy.return_value.allowed = False
                policy.return_value.reason = "denied"
                with self.assertRaises(PermissionError):
                    radar.handler({"action": "pointer_scan", "target": "native", "target_address": 0x1000})
            self.assertEqual(backend.open_calls, [(42, False)])


if __name__ == "__main__":
    unittest.main()
