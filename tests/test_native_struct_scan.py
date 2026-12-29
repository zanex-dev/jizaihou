"""Offline unit tests for bounded cross-pointer compound structure scanning."""
from __future__ import annotations

import io
import json
import math
import struct
import tempfile
import unittest
from unittest.mock import patch

from jizaihou.backends.win32_memory import (
    AntiCheatBlockedError,
    MemoryAccessError,
    MockProcessMemoryBackend,
    ModuleInfo,
    ProcessInfo,
)
from jizaihou.bridges.mcp_stdio import JizaiMcpServer, build_jizai_tool_specs
from jizaihou.engine import JizaiEngine
from jizaihou.state.native_slot import NativeProcessSlot


def _fixnum(value: int) -> int:
    return (value << 1) | 1


def _smi(value: int) -> int:
    return value << 1


class NativeStructScanTests(unittest.TestCase):
    def make_slot(self, data: bytes = bytes(256), *, base: int = 0x1000, pointer_size: int = 8, **kwargs):
        backend = MockProcessMemoryBackend(
            [ProcessInfo(42, "demo.exe")],
            {42: [ModuleInfo("demo.exe", base, len(data))]},
        )
        memory = backend.add_region(42, base, data)
        slot = NativeProcessSlot("native", 42, backend=backend, pointer_size=pointer_size, **kwargs)
        self.addCleanup(slot.close)
        return slot, backend, memory

    def test_vxace_style_32bit_multihop_struct_scan_extract_sync_and_promote(self):
        slot, backend, _ = self.make_slot(bytes(64), base=0x1000, pointer_size=4)
        # Read-only class table region at 0x2000.
        rdata = backend.add_region(42, 0x2000, bytes(128), writable=False)
        klass_actor = 0x2010
        struct.pack_into("<I", rdata, 0x10, 0x00000002)  # T_CLASS header

        # Writable object heap at 0x3000.
        objs = backend.add_region(42, 0x3000, bytes(512), writable=True)
        # Writable ivar & string heap at 0x4000.
        heap = backend.add_region(42, 0x4000, bytes(512), writable=True)

        # Valid actor RObject at 0x3020: flags=T_OBJECT(0x01), klass=0x2010, numiv=24, ivptr=0x4000
        struct.pack_into("<IIII", objs, 0x20, 0x00000001, klass_actor, 24, 0x4000)
        # ivptr[0..4] at 0x4000:
        # +0x00: hp = ruby_fixnum(520)
        # +0x04: mp = ruby_fixnum(85)
        # +0x08: name_rstr_ptr = 0x4100
        # +0x0c: null_ptr = 0
        # +0x10: bad_fixnum = 42 (even, invalid fixnum tag)
        struct.pack_into("<iiIII", heap, 0x00, _fixnum(520), _fixnum(85), 0x4100, 0, 42)
        # RString at 0x4100: flags=T_STRING(0x05), klass=0x2040, len=4, ptr=0x4180
        struct.pack_into("<IIII", heap, 0x100, 0x00000005, 0x2040, 4, 0x4180)
        # C-string bytes at 0x4180 with trailing invalid UTF-8 after NUL (must stop at NUL)
        heap[0x180:0x188] = b"Alex\x00\xff\xfe\xfd"

        # Decoy 1 at 0x3060: wrong flags (T_ARRAY = 0x07)
        struct.pack_into("<IIII", objs, 0x60, 0x00000007, klass_actor, 24, 0x4000)
        # Decoy 2 at 0x30A0: null ivptr
        struct.pack_into("<IIII", objs, 0xA0, 0x00000001, klass_actor, 24, 0)
        # Decoy 3 at 0x30E0: unmapped ivptr
        struct.pack_into("<IIII", objs, 0xE0, 0x00000001, klass_actor, 24, 0x99990000)
        # Decoy 4 at 0x3120: ivptr points to read-only region (fails writable_ptr=True)
        struct.pack_into("<IIII", objs, 0x120, 0x00000001, klass_actor, 24, 0x2000)
        # Decoy 5 at 0x3160: ivptr points to valid writable slot 0x4040, but hp slot is invalid fixnum tag (even)
        struct.pack_into("<IIII", objs, 0x160, 0x00000001, klass_actor, 24, 0x4040)
        struct.pack_into("<i", heap, 0x40, 100)  # even => invalid ruby_fixnum

        result = slot.scan_struct(
            anchor={"mode": "exact", "value": klass_actor, "value_type": "ptr"},
            base_offset=-4,
            fields=[
                {"name": "flags", "offset": 0x00, "value_type": "u32", "mask": 0x1F, "masked_eq": 0x01},
                {"offset": 0x04, "value_type": "ptr", "readable_ptr": True, "writable_ptr": False, "non_null_ptr": True},
                {"offset": 0x08, "value_type": "u32", "min": 10, "max": 64},
                {"offset": 0x0C, "writable_ptr": True, "non_null_ptr": True},
                {"offsets": [0x0C, 0x00], "value_type": "ruby_fixnum", "min": 1, "max": 9999},
                {"offsets": [0x0C, 0x08, 0x00], "value_type": "u32", "mask": 0x1F, "masked_eq": 0x05},
                {"offsets": [0x0C, 0x08, 0x0C, 0x00], "value_type": "cstr_utf8:32", "eq": "Alex"},
            ],
            extract=[
                {"name": "hp", "offsets": [0x0C, 0x00], "value_type": "ruby_fixnum"},
                {"name": "mp", "offsets": [0x0C, 0x04], "value_type": "ruby_fixnum"},
                {"name": "actor_name", "offsets": [0x0C, 0x08, 0x0C, 0x00], "value_type": "cstr_utf8:32"},
                {"name": "raw_hdr", "offset": 0x00, "value_type": "bytes:4"},
                {"name": "null_fail", "offsets": [0x0C, 0x0C, 0x00], "value_type": "i32"},
                {"name": "bad_tag_fail", "offsets": [0x0C, 0x10], "value_type": "ruby_fixnum"},
            ],
        )

        self.assertEqual(result["slot_id"], "native")
        self.assertEqual(result["scan_round"], 1)
        self.assertEqual(result["value_type"], "struct")
        self.assertEqual(result["mode"], "struct_scan")
        self.assertEqual(result["total_matches"], 1)
        self.assertEqual(result["inspected_anchors"], 6)
        self.assertFalse(result["truncated"])
        self.assertIsNone(result["next_address"])
        self.assertEqual(result["scanned_bytes"], 64 + 512 + 512)

        cand = result["candidates"][0]
        self.assertEqual(cand["path"], "0x3020:u32")
        self.assertEqual(cand["address"], 0x3020)
        self.assertEqual(cand["anchor_address"], 0x3024)
        self.assertEqual(cand["value_type"], "struct")
        self.assertEqual(cand["fields"]["hp"], 520)
        self.assertEqual(cand["fields"]["mp"], 85)
        self.assertEqual(cand["fields"]["actor_name"], "Alex")
        self.assertEqual(cand["fields"]["raw_hdr"], [1, 0, 0, 0])
        self.assertIsNone(cand["fields"]["null_fail"])
        self.assertIsNone(cand["fields"]["bad_tag_fail"])
        self.assertIn("null_fail", cand["extract_errors"])
        self.assertIn("bad_tag_fail", cand["extract_errors"])
        self.assertNotIn("hp", cand["extract_errors"])

        # State sync and mutation isolation.
        self.assertEqual(slot._scan_round, 1)
        self.assertEqual(slot._scan_type, "u32")
        self.assertEqual(slot._scan_size, 4)
        self.assertFalse(slot._truncated)
        cand["fields"]["hp"] = -1
        cand["fields"]["raw_hdr"][0] = 0xFF
        self.assertEqual(slot._candidates[0]["fields"]["hp"], 520)
        self.assertEqual(slot._candidates[0]["fields"]["raw_hdr"], [1, 0, 0, 0])

        # Promotable & inspectable via NativeProcessSlot.
        slot.register_table_entry({"name": "actor_obj", "path": cand["path"]})
        self.assertEqual(slot.inspect("actor_obj")["value"], 0x00000001)
        # Strictly read-only handle.
        self.assertEqual(backend.open_calls, [(42, False)])

    def test_all_anchor_modes_and_cross_chunk_boundaries(self):
        # 1. Exact numeric, encoded ints, bytes:N, f32 signed zero, f32 NaN, and cross-chunk seam.
        slot, backend, mem = self.make_slot(bytes(128), base=0x1002, pointer_size=8)
        # Place i32 at 0x1008 (aligned to 4, straddling chunk boundary 0x1002 + 8 = 0x100A).
        struct.pack_into("<ii", mem, 6, 0x11223344, 777)
        # Place ruby_fixnum(-12) at 0x1018 (offset 22) and v8_smi(-5) at 0x101C (offset 26).
        struct.pack_into("<ii", mem, 22, _fixnum(-12), _smi(-5))
        # Place f32 -0.0 at 0x1028 (offset 38) and +0.0 at 0x1030 (offset 46), with tag i32=99 at +4.
        mem[:] = bytearray(b"\x55" * len(mem))
        struct.pack_into("<ii", mem, 6, 0x11223344, 777)
        struct.pack_into("<ii", mem, 22, _fixnum(-12), _smi(-5))
        struct.pack_into("<fi", mem, 38, -0.0, 99)
        struct.pack_into("<fi", mem, 46, 0.0, 99)
        # Place AOB crossing chunk boundary at offset 61 (0x103F): DE AD 55 EF + u16(4321)
        mem[61:67] = b"\xde\xad\x55\xef" + struct.pack("<H", 4321)
        # Place UTF-8 and UTF-16LE text crossing chunk boundaries.
        mem[77:82] = b"HeLLo"
        mem[93:103] = "猫Ab".encode("utf-16le") + b"\x00\x00\x00\x00"
        # Read-only region with uppercase HELLO for writable_only=False test.
        backend.add_region(42, 0x2000, b"xxHELLOyy", writable=False)

        with patch.object(slot, "SCAN_CHUNK_SIZE", 8):
            res_i32 = slot.scan_struct(
                anchor={"mode": "exact", "value": 0x11223344, "value_type": "i32"},
                fields=[{"offset": 4, "value_type": "i32", "eq": 777}],
                extract=[{"name": "tag", "offset": 4, "value_type": "i32"}],
            )
            self.assertEqual([c["address"] for c in res_i32["candidates"]], [0x1008])
            self.assertEqual(res_i32["candidates"][0]["path"], "0x1008:u64")
            self.assertEqual(res_i32["candidates"][0]["fields"], {"tag": 777})
            self.assertEqual(slot._scan_type, "u64")
            self.assertEqual(slot._scan_size, 8)

            res_fix = slot.scan_struct(
                anchor={"mode": "exact", "value": -12, "value_type": "ruby_fixnum"},
                fields=[{"offset": 4, "value_type": "v8_smi", "eq": -5}],
                extract=[{"name": "smi", "offset": 4, "value_type": "v8_smi"}],
            )
            self.assertEqual([c["address"] for c in res_fix["candidates"]], [0x1018])
            self.assertEqual(res_fix["candidates"][0]["fields"]["smi"], -5)

            res_fzero = slot.scan_struct(
                anchor={"mode": "exact", "value": 0.0, "value_type": "f32"},
                fields=[{"offset": 4, "value_type": "i32", "eq": 99}],
            )
            self.assertEqual([c["address"] for c in res_fzero["candidates"]], [0x1028, 0x1030])

            res_fnan = slot.scan_struct(
                anchor={"mode": "exact", "value": math.nan, "value_type": "f32"},
            )
            self.assertEqual(res_fnan["total_matches"], 0)

            res_aob = slot.scan_struct(
                anchor={"mode": "aob", "pattern": "DE AD ?? EF"},
                fields=[{"offset": 4, "value_type": "u16", "eq": 4321}],
                extract=[{"name": "sig", "offset": 0, "value_type": "bytes:4"}],
            )
            self.assertEqual([c["address"] for c in res_aob["candidates"]], [0x1002 + 61])
            self.assertEqual(res_aob["candidates"][0]["fields"]["sig"], [0xDE, 0xAD, 0x55, 0xEF])

            res_text = slot.scan_struct(
                anchor={"mode": "text", "value": "hello", "value_type": "utf8", "ignore_case": True},
                writable_only=False,
                extract=[{"name": "txt", "offset": 0, "value_type": "utf8:5"}],
            )
            self.assertEqual([c["address"] for c in res_text["candidates"]], [0x1002 + 77, 0x2002])
            self.assertEqual([c["fields"]["txt"] for c in res_text["candidates"]], ["HeLLo", "HELLO"])

            res_u16 = slot.scan_struct(
                anchor={"mode": "exact", "value": "猫Ab", "value_type": "utf16le"},
                extract=[{"name": "txt", "offset": 0, "value_type": "utf16le:6"}],
            )
            self.assertEqual([c["address"] for c in res_u16["candidates"]], [0x1002 + 93])
            self.assertEqual(res_u16["candidates"][0]["fields"]["txt"], "猫Ab")

        # 2. Range anchor: aligned fast paths (scalar, float w/ NaN, ruby_fixnum, v8_smi) + unaligned path + seam.
        slot2, _, mem2 = self.make_slot(bytes(64), base=0x1000, pointer_size=8)
        struct.pack_into("<iiii", mem2, 0, 5, 15, 25, 35)  # range [10, 30] => 0x1004, 0x1008
        with patch.object(slot2, "SCAN_CHUNK_SIZE", 6):
            res_range_i32 = slot2.scan_struct(
                anchor={"mode": "range", "value_type": "i32", "min_value": 10, "max_value": 30},
                extract=[{"name": "v", "offset": 0, "value_type": "i32"}],
            )
            self.assertEqual([c["address"] for c in res_range_i32["candidates"]], [0x1004, 0x1008])
            self.assertEqual([c["fields"]["v"] for c in res_range_i32["candidates"]], [15, 25])

        # Unaligned range anchor straddling chunk boundary.
        mem2[:] = bytes(64)
        struct.pack_into("<i", mem2, 7, 500)  # address 0x1007, straddles chunk size 8
        with patch.object(slot2, "SCAN_CHUNK_SIZE", 8):
            res_unaligned = slot2.scan_struct(
                anchor={"mode": "range", "value_type": "i32", "min_value": 450, "max_value": 550},
                alignment=1,
            )
            self.assertEqual([c["address"] for c in res_unaligned["candidates"]], [0x1007])

        # Range anchor on ruby_fixnum must ignore invalid even-tagged values and decode signed values.
        mem2[:] = bytes(64)
        struct.pack_into("<iiii", mem2, 0, 200, _fixnum(100), _fixnum(50), _fixnum(250))
        res_fix_range = slot2.scan_struct(
            anchor={"mode": "range", "value_type": "ruby_fixnum", "min_value": 80, "max_value": 150},
            extract=[{"name": "v", "offset": 0, "value_type": "ruby_fixnum"}],
        )
        self.assertEqual([c["address"] for c in res_fix_range["candidates"]], [0x1004])
        self.assertEqual(res_fix_range["candidates"][0]["fields"]["v"], 100)

        # Range anchor on f64 must reject NaN.
        mem2[:] = bytes(64)
        struct.pack_into("<ddd", mem2, 0, math.nan, 2.5, 9.5)
        res_f64_range = slot2.scan_struct(
            anchor={"mode": "range", "value_type": "f64", "min_value": 1.0, "max_value": 5.0},
            extract=[{"name": "v", "offset": 0, "value_type": "f64"}],
        )
        self.assertEqual([c["address"] for c in res_f64_range["candidates"]], [0x1008])
        self.assertEqual(res_f64_range["candidates"][0]["fields"]["v"], 2.5)

        # Long anchor larger than SCAN_CHUNK_SIZE must still match across 3 chunks.
        mem2[:] = bytes(64)
        mem2[5:17] = b"ABCDEFGHIJKL"
        with patch.object(slot2, "SCAN_CHUNK_SIZE", 6):
            res_long = slot2.scan_struct(
                anchor={"mode": "text", "value": "ABCDEFGHIJKL", "value_type": "utf8"},
            )
            self.assertEqual([c["address"] for c in res_long["candidates"]], [0x1005])

    def test_from_candidates_chaining_dedup_and_filters(self):
        slot, _, mem = self.make_slot(bytes(256), base=0x1000, pointer_size=8)
        # Two candidate structs at 0x1010 and 0x1040, both having anchor i32=77 at +8.
        struct.pack_into("<iii", mem, 0x10, 1, 10, 77)
        struct.pack_into("<iii", mem, 0x40, 2, 20, 77)
        # Fresh slot without active scan must reject from_candidates=True.
        with self.assertRaises(ValueError):
            slot.scan_struct(from_candidates=True)

        first = slot.scan_first(value=77, value_type="i32")
        self.assertEqual([c["address"] for c in first["candidates"]], [0x1018, 0x1048])
        # Inject a duplicate candidate address to verify dedup.
        slot._candidates.append(dict(slot._candidates[0]))

        round2 = slot.scan_struct(
            from_candidates=True,
            base_offset=-8,
            fields=[{"offset": 0, "value_type": "i32", "in": [1, 2]}],
            extract=[{"name": "id", "offset": 0, "value_type": "i32"}, {"name": "hp", "offset": 4, "value_type": "i32"}],
        )
        self.assertEqual(round2["scan_round"], 2)
        self.assertEqual(round2["scanned_bytes"], 0)
        self.assertIsNone(round2["next_address"])
        self.assertEqual([c["address"] for c in round2["candidates"]], [0x1010, 0x1040])
        self.assertEqual(round2["inspected_anchors"], 3)

        # Chain a third round directly from scan_struct candidates!
        round3 = slot.scan_struct(
            from_candidates=True,
            fields=[{"offset": 4, "value_type": "i32", "eq": 20}],
            extract=[{"name": "id", "offset": 0, "value_type": "i32"}],
        )
        self.assertEqual(round3["scan_round"], 3)
        self.assertEqual([c["address"] for c in round3["candidates"]], [0x1040])
        self.assertEqual(round3["candidates"][0]["fields"], {"id": 2})

        # After scan_reset, from_candidates must raise ValueError again.
        slot.scan_reset()
        with self.assertRaises(ValueError):
            slot.scan_struct(from_candidates=True)

    def test_field_types_predicates_4hop_override_cstr_edge_cases_and_underflow(self):
        slot, backend, mem = self.make_slot(bytes(256), base=0x1000, pointer_size=8)
        # Add contiguous region right after [0x1000, 0x1100) at [0x1100, 0x1120) for cross-region cstr_utf8.
        cont = backend.add_region(42, 0x1100, b"World\x00xxxx", writable=True)
        self.assertEqual(len(cont), 10)
        # Pointer chain region at 0x3000 (32-bit embedded pointer chain inside 64-bit process!).
        chain_mem = backend.add_region(42, 0x3000, bytes(256), writable=True)
        # 4-hop chain (5 offsets): struct(0x1020) + 0x08 -> 0x3000; +0x04 -> 0x3020; +0x08 -> 0x3040; +0x0c -> 0x3060; +0x10 -> i16(-1234)
        struct.pack_into("<I", mem, 0x20, 0xCAFEBABE)  # anchor
        struct.pack_into("<I", mem, 0x28, 0x3000)      # hop 1 (32-bit override)
        struct.pack_into("<I", chain_mem, 0x04, 0x3020)  # hop 2
        struct.pack_into("<I", chain_mem, 0x28, 0x3040)  # hop 3
        struct.pack_into("<I", chain_mem, 0x4C, 0x3060)  # hop 4
        struct.pack_into("<h", chain_mem, 0x70, -1234)   # final i16 at 0x3070
        # Scalar & f32 precision + bytes:3 + empty cstr + region-boundary cstr.
        struct.pack_into("<bBHqf", mem, 0x30, -7, 250, 60000, -10**12, 0.1)
        mem[0x50:0x53] = b"\x01\x02\x03"
        mem[0x54:0x58] = b"\x00abc"
        # Place "Hello" at end of [0x1000, 0x1100): offset 0xFB..0x100 (5 bytes), continuing into 0x1100 "World\x00"
        mem[0xFB:0x100] = b"Hello"
        # Pointer at 0x1060 -> 0x10FB (cross-region C-string), pointer at 0x1068 -> 0x1106 (near end of region, no NUL in remaining 4 bytes)
        struct.pack_into("<QQ", mem, 0x60, 0x10FB, 0x1106)
        # Null pointer at 0x1070 for non_null_ptr=False test.
        struct.pack_into("<Q", mem, 0x70, 0)
        # Invalid UTF-8 bytes at 0x1078 for extract_errors test.
        mem[0x78:0x7C] = b"\xff\xfe\xfd\xfc"

        res = slot.scan_struct(
            anchor={"mode": "exact", "value": 0xCAFEBABE, "value_type": "u32"},
            fields=[
                {"offsets": [0x08, 0x04, 0x08, 0x0C, 0x10], "pointer_size": 4, "value_type": "i16", "eq": -1234},
                {"offset": 0x10, "value_type": "i8", "eq": -7, "ne": 0},
                {"offset": 0x11, "value_type": "u8", "in": [249, 250, 251]},
                {"offset": 0x12, "value_type": "u16", "min": 50000, "max": 65535},
                {"offset": 0x14, "value_type": "i64", "eq": -10**12},
                {"offset": 0x1C, "value_type": "f32", "eq": 0.1, "min": 0.05, "max": 0.2},
                {"offset": 0x30, "value_type": "bytes:3", "eq": b"\x01\x02\x03", "in": [[1, 2, 3], [4, 5, 6]]},
                {"offset": 0x34, "value_type": "cstr_utf8:16", "eq": ""},
                {"offsets": [0x40, 0x00], "value_type": "cstr_utf8:32", "eq": "HelloWorld"},
                {"offsets": [0x48, 0x00], "value_type": "cstr_utf8:32", "eq": "xxxx"},
                {"offset": 0x50, "value_type": "ptr", "non_null_ptr": False, "readable_ptr": False},
                # Pure readability/decode field rule with no predicates.
                {"offset": 0x10, "value_type": "i8"},
            ],
            extract=[
                {"name": "deep", "offsets": [0x08, 0x04, 0x08, 0x0C, 0x10], "pointer_size": 4, "value_type": "i16"},
                {"name": "cross_cstr", "offsets": [0x40, 0x00], "value_type": "cstr_utf8:32"},
                {"name": "clamped_cstr", "offsets": [0x48, 0x00], "value_type": "cstr_utf8:32"},
                {"name": "bad_utf8", "offset": 0x58, "value_type": "utf8:4"},
            ],
        )
        self.assertEqual(res["total_matches"], 1)
        cand = res["candidates"][0]
        self.assertEqual(cand["fields"]["deep"], -1234)
        self.assertEqual(cand["fields"]["cross_cstr"], "HelloWorld")
        self.assertEqual(cand["fields"]["clamped_cstr"], "xxxx")
        self.assertIsNone(cand["fields"]["bad_utf8"])
        self.assertIn("bad_utf8", cand["extract_errors"])

        # Negative base_offset underflowing <= 0 must be quietly skipped without error.
        underflow = slot.scan_struct(
            anchor={"mode": "exact", "value": 0xCAFEBABE, "value_type": "u32"},
            base_offset=-0x2000,
        )
        self.assertEqual(underflow["total_matches"], 0)
        self.assertEqual(underflow["inspected_anchors"], 1)

    def test_pagination_bounds_max_results_max_anchor_hits_and_max_scan_bytes(self):
        slot, backend, mem1 = self.make_slot(bytes(128), base=0x1000, pointer_size=8)
        mem2 = backend.add_region(42, 0x2000, bytes(128), writable=True)
        # 5 matching structs (anchor i32=777 at struct+8, id i32=1..5 at struct+0):
        # 3 in mem1 (structs 0x1000, 0x1020, 0x1040 -> anchors 0x1008, 0x1028, 0x1048)
        # 2 in mem2 (structs 0x2000, 0x2020 -> anchors 0x2008, 0x2028)
        # Plus 1 decoy at 0x1060 (anchor 0x1068, id=999 rejected by max=10).
        for idx, off in enumerate((0x00, 0x20, 0x40), start=1):
            struct.pack_into("<iii", mem1, off, idx, 0, 777)
        struct.pack_into("<iii", mem1, 0x60, 999, 0, 777)
        for idx, off in enumerate((0x00, 0x20), start=4):
            struct.pack_into("<iii", mem2, off, idx, 0, 777)

        def collect_paged(**kwargs):
            found, cursor, pages = [], None, 0
            while True:
                pages += 1
                self.assertLess(pages, 32, "pagination stalled")
                call = dict(kwargs)
                if cursor is not None:
                    call["start_address"] = cursor
                res = slot.scan_struct(**call)
                found.extend(c["address"] for c in res["candidates"])
                if not res["truncated"]:
                    self.assertIsNone(res["next_address"])
                    return found, pages
                nxt = res["next_address"]
                self.assertIsNotNone(nxt)
                if cursor is not None:
                    self.assertGreater(nxt, cursor)
                cursor = nxt

        common = dict(
            anchor={"mode": "exact", "value": 777, "value_type": "i32"},
            base_offset=-8,
            fields=[{"offset": 0, "value_type": "i32", "min": 1, "max": 10}],
        )
        expected = [0x1000, 0x1020, 0x1040, 0x2000, 0x2020]

        # Exact max_results == actual count must NOT report truncated.
        exact_cap = slot.scan_struct(**common, max_results=5)
        self.assertFalse(exact_cap["truncated"])
        self.assertEqual([c["address"] for c in exact_cap["candidates"]], expected)

        # Paged by max_results=2.
        got_res, pages_res = collect_paged(**common, max_results=2)
        self.assertEqual(got_res, expected)
        self.assertEqual(pages_res, 3)

        # Paged by max_anchor_hits=2.
        got_ah, pages_ah = collect_paged(**common, max_anchor_hits=2)
        self.assertEqual(got_ah, expected)
        self.assertEqual(pages_ah, 3)

        # Paged by max_scan_bytes=64 (mid-region + cross-region).
        got_sb, pages_sb = collect_paged(**common, max_scan_bytes=64)
        self.assertEqual(got_sb, expected)
        self.assertGreaterEqual(pages_sb, 4)

        # Address range clipping with start_address & end_address.
        clipped = slot.scan_struct(**common, start_address=0x1020, end_address=0x2010)
        self.assertEqual([c["address"] for c in clipped["candidates"]], [0x1020, 0x1040, 0x2000])
        self.assertFalse(clipped["truncated"])

        # Read failure mid-scan at budget limit advances cleanly.
        with patch.object(backend, "read_bytes", side_effect=MemoryAccessError("boom")):
            failed = slot.scan_struct(**common, max_scan_bytes=32)
            self.assertTrue(failed["truncated"])
            self.assertEqual(failed["next_address"], 0x1020)

    def test_anticheat_propagation_and_closed_slot(self):
        slot, backend, mem = self.make_slot(bytes(64))
        struct.pack_into("<i", mem, 0, 123)
        slot.scan_first(value=123, value_type="i32")
        blocked = AntiCheatBlockedError("mock", "protected")

        with patch.object(backend, "read_bytes", side_effect=blocked):
            with self.assertRaises(AntiCheatBlockedError) as c1:
                slot.scan_struct(anchor={"mode": "exact", "value": 123, "value_type": "i32"})
            self.assertIs(c1.exception, blocked)

            with self.assertRaises(AntiCheatBlockedError) as c2:
                slot.scan_struct(from_candidates=True, fields=[{"offset": 0, "value_type": "i32", "eq": 123}])
            self.assertIs(c2.exception, blocked)

        slot.close()
        with self.assertRaises(MemoryAccessError):
            slot.scan_struct(anchor={"mode": "exact", "value": 123, "value_type": "i32"})

    def test_additional_edges_nan_negative_hops_from_candidates_limits_and_extract_types(self):
        slot, backend, mem = self.make_slot(bytes(256), base=0x1000, pointer_size=8)
        target = backend.add_region(42, 0x3000, bytes(128), writable=True)
        # Struct at 0x1020 with anchor bytes:4 = AA BB CC DD.
        mem[0x20:0x24] = b"\xaa\xbb\xcc\xdd"
        # Pointer at +0x08 -> 0x3020; negative hop -0x04 -> 0x301C has i32(31415).
        struct.pack_into("<Q", mem, 0x28, 0x3020)
        struct.pack_into("<i", target, 0x1C, 31415)
        # Float NaN at +0x10 (0x30), f64(3.25) at +0x18 (0x38), utf16le "Hi" at +0x20 (0x40).
        struct.pack_into("<f", mem, 0x30, math.nan)
        struct.pack_into("<d", mem, 0x38, 3.25)
        mem[0x40:0x44] = "Hi".encode("utf-16le")

        # Anchor bytes:4 exact + negative hop + NaN ne passes + extract ptr/f64/utf16le + unmapped extract error.
        res = slot.scan_struct(
            anchor={"mode": "exact", "value": b"\xaa\xbb\xcc\xdd", "value_type": "bytes:4"},
            fields=[
                {"offsets": [0x08, -0x04], "value_type": "i32", "eq": 31415},
                {"offset": 0x10, "value_type": "f32", "ne": 0.0},
                {"offset": 0x08, "value_type": "ptr", "mask": 0x7, "masked_eq": 0, "readable_ptr": True},
            ],
            extract=[
                {"name": "p", "offset": 0x08, "value_type": "ptr"},
                {"name": "d", "offset": 0x18, "value_type": "f64"},
                {"name": "u16", "offset": 0x20, "value_type": "utf16le:4"},
                {"name": "oob", "offsets": [0x08, -0x5000], "value_type": "i32"},
            ],
            max_anchor_hits=1,
        )
        # Exactly 1 anchor exists and max_anchor_hits=1 => not truncated.
        self.assertFalse(res["truncated"])
        self.assertEqual(res["total_matches"], 1)
        cand = res["candidates"][0]
        self.assertEqual(cand["fields"]["p"], 0x3020)
        self.assertEqual(cand["fields"]["d"], 3.25)
        self.assertEqual(cand["fields"]["u16"], "Hi")
        self.assertIsNone(cand["fields"]["oob"])
        self.assertIn("oob", cand["extract_errors"])

        # NaN must fail eq, min, max, and in predicates.
        for bad_pred in ({"eq": 0.0}, {"min": -1e9}, {"max": 1e9}, {"in": [0.0, 1.0]}):
            with self.subTest(bad_pred=bad_pred):
                r = slot.scan_struct(
                    anchor={"mode": "exact", "value": b"\xaa\xbb\xcc\xdd", "value_type": "bytes:4"},
                    fields=[{"offset": 0x10, "value_type": "f32", **bad_pred}],
                )
                self.assertEqual(r["total_matches"], 0)

        # v8_smi range anchor skips odd-tagged values and decodes negative SMIs.
        mem2 = backend.add_region(42, 0x4000, b"\xff" * 32, writable=True)
        struct.pack_into("<iiii", mem2, 0, _fixnum(-2), _smi(-3), _smi(5), _smi(50))
        res_smi = slot.scan_struct(
            anchor={"mode": "range", "value_type": "v8_smi", "min_value": -10, "max_value": 10},
            start_address=0x4000,
            end_address=0x4020,
            extract=[{"name": "v", "offset": 0, "value_type": "v8_smi"}],
        )
        self.assertEqual([c["address"] for c in res_smi["candidates"]], [0x4004, 0x4008])
        self.assertEqual([c["fields"]["v"] for c in res_smi["candidates"]], [-3, 5])

        # from_candidates=True respects max_results, max_anchor_hits, alignment, and address clipping.
        slot._candidates = [
            {"address": 0x4000}, {"address": 0x4004}, {"address": 0x4008}, {"address": 0x400C},
        ]
        slot._scan_round = 1
        fc_lim = slot.scan_struct(from_candidates=True, max_results=1)
        self.assertTrue(fc_lim["truncated"])
        self.assertEqual([c["address"] for c in fc_lim["candidates"]], [0x4000])

        slot._candidates = [
            {"address": 0x4000}, {"address": 0x4004}, {"address": 0x4008}, {"address": 0x400C},
        ]
        fc_ah = slot.scan_struct(from_candidates=True, max_anchor_hits=2)
        self.assertTrue(fc_ah["truncated"])
        self.assertEqual(fc_ah["inspected_anchors"], 2)
        self.assertEqual([c["address"] for c in fc_ah["candidates"]], [0x4000, 0x4004])

        slot._candidates = [
            {"address": 0x4000}, {"address": 0x4004}, {"address": 0x4008}, {"address": 0x400C},
        ]
        fc_clip = slot.scan_struct(from_candidates=True, start_address=0x4004, end_address=0x400C, alignment=8)
        self.assertFalse(fc_clip["truncated"])
        self.assertEqual([c["address"] for c in fc_clip["candidates"]], [0x4008])

    def test_strict_validation_rejects_bool_spoofing_limits_and_bad_rules(self):
        slot, _, _ = self.make_slot(bytes(64))
        valid_anchor = {"mode": "exact", "value": 1, "value_type": "i32"}

        bad_calls = [
            # Top-level type spoofing & bounds.
            {"anchor": valid_anchor, "from_candidates": 1},
            {"anchor": valid_anchor, "from_candidates": True},
            {"from_candidates": False},
            {"anchor": "bad"},
            {"anchor": valid_anchor, "base_offset": True},
            {"anchor": valid_anchor, "pointer_size": True},
            {"anchor": valid_anchor, "pointer_size": 2},
            {"anchor": valid_anchor, "alignment": True},
            {"anchor": valid_anchor, "alignment": 0},
            {"anchor": valid_anchor, "writable_only": 1},
            {"anchor": valid_anchor, "max_results": True},
            {"anchor": valid_anchor, "max_results": 0},
            {"anchor": valid_anchor, "max_results": 50001},
            {"anchor": valid_anchor, "max_scan_bytes": True},
            {"anchor": valid_anchor, "max_scan_bytes": 0},
            {"anchor": valid_anchor, "max_scan_bytes": 2**40},
            {"anchor": valid_anchor, "max_anchor_hits": True},
            {"anchor": valid_anchor, "max_anchor_hits": 0},
            {"anchor": valid_anchor, "max_anchor_hits": 500001},
            {"anchor": valid_anchor, "start_address": True},
            {"anchor": valid_anchor, "start_address": -1},
            {"anchor": valid_anchor, "end_address": True},
            {"anchor": valid_anchor, "end_address": 0},
            {"anchor": valid_anchor, "start_address": 0x2000, "end_address": 0x2000},
            # Anchor validation.
            {"anchor": {"mode": "unknown", "value_type": "i32"}},
            {"anchor": {"mode": "exact", "value": True, "value_type": "i32"}},
            {"anchor": {"mode": "exact", "value": 1.5, "value_type": "ruby_fixnum"}},
            {"anchor": {"mode": "exact", "value": 1, "value_type": "i32", "unknown_key": 1}},
            {"anchor": {"mode": "exact", "value": 1, "value_type": "i32", "ignore_case": True}},
            {"anchor": {"mode": "text", "value": "", "value_type": "utf8"}},
            {"anchor": {"mode": "text", "value": "猫", "value_type": "utf8", "ignore_case": True}},
            {"anchor": {"mode": "text", "value": "a", "value_type": "i32"}},
            {"anchor": {"mode": "text", "value": "a", "value_type": "utf8", "ignore_case": 1}},
            {"anchor": {"mode": "aob", "pattern": ""}},
            {"anchor": {"mode": "aob", "pattern": "GG 00"}},
            {"anchor": {"mode": "range", "value_type": "i32"}},
            {"anchor": {"mode": "range", "value_type": "i32", "min_value": True}},
            {"anchor": {"mode": "range", "value_type": "i32", "min_value": 10, "max_value": 5}},
            {"anchor": {"mode": "range", "value_type": "f32", "min_value": math.nan}},
            {"anchor": {"mode": "range", "value_type": "bytes:4", "min_value": 1}},
            # Field rule validation.
            {"anchor": valid_anchor, "fields": "not-a-seq"},
            {"anchor": valid_anchor, "fields": [{"offset": 0, "value_type": "i32"}] * 33},
            {"anchor": valid_anchor, "fields": [{"value_type": "i32", "eq": 1}]},
            {"anchor": valid_anchor, "fields": [{"offset": 0, "offsets": [0], "value_type": "i32"}]},
            {"anchor": valid_anchor, "fields": [{"offset": True, "value_type": "i32"}]},
            {"anchor": valid_anchor, "fields": [{"offsets": [], "value_type": "i32"}]},
            {"anchor": valid_anchor, "fields": [{"offsets": [0, 0, 0, 0, 0, 0], "value_type": "i32"}]},
            {"anchor": valid_anchor, "fields": [{"offsets": [0, False], "value_type": "i32"}]},
            {"anchor": valid_anchor, "fields": [{"offset": 0, "pointer_size": True, "value_type": "ptr"}]},
            {"anchor": valid_anchor, "fields": [{"offset": 0, "value_type": "utf8"}]},
            {"anchor": valid_anchor, "fields": [{"offset": 0, "value_type": "utf8:0"}]},
            {"anchor": valid_anchor, "fields": [{"offset": 0, "value_type": "utf8:4097"}]},
            {"anchor": valid_anchor, "fields": [{"offset": 0, "value_type": "utf16le:3"}]},
            {"anchor": valid_anchor, "fields": [{"offset": 0, "value_type": "cstr_utf8:4097"}]},
            {"anchor": valid_anchor, "fields": [{"offset": 0, "value_type": "bytes:0"}]},
            {"anchor": valid_anchor, "fields": [{"offset": 0, "value_type": "i32", "eq": True}]},
            {"anchor": valid_anchor, "fields": [{"offset": 0, "value_type": "i32", "ne": False}]},
            {"anchor": valid_anchor, "fields": [{"offset": 0, "value_type": "i32", "min": True}]},
            {"anchor": valid_anchor, "fields": [{"offset": 0, "value_type": "i32", "min": 5, "max": 2}]},
            {"anchor": valid_anchor, "fields": [{"offset": 0, "value_type": "bytes:2", "min": 1}]},
            {"anchor": valid_anchor, "fields": [{"offset": 0, "value_type": "bytes:2", "eq": [True, 0]}]},
            {"anchor": valid_anchor, "fields": [{"offset": 0, "value_type": "utf8:1", "in": "abc"}]},
            {"anchor": valid_anchor, "fields": [{"offset": 0, "value_type": "i32", "in": []}]},
            {"anchor": valid_anchor, "fields": [{"offset": 0, "value_type": "i32", "in": list(range(65))}]},
            {"anchor": valid_anchor, "fields": [{"offset": 0, "value_type": "i32", "in": [1, True]}]},
            {"anchor": valid_anchor, "fields": [{"offset": 0, "value_type": "u32", "mask": 0xF}]},
            {"anchor": valid_anchor, "fields": [{"offset": 0, "value_type": "u32", "masked_eq": 1}]},
            {"anchor": valid_anchor, "fields": [{"offset": 0, "value_type": "u32", "mask": True, "masked_eq": 1}]},
            {"anchor": valid_anchor, "fields": [{"offset": 0, "value_type": "u32", "mask": 0xF, "masked_eq": False}]},
            {"anchor": valid_anchor, "fields": [{"offset": 0, "value_type": "f32", "mask": 0xF, "masked_eq": 1}]},
            {"anchor": valid_anchor, "fields": [{"offset": 0, "value_type": "f32", "readable_ptr": True}]},
            {"anchor": valid_anchor, "fields": [{"offset": 0, "value_type": "ptr", "readable_ptr": 1}]},
            {"anchor": valid_anchor, "fields": [{"offset": 0, "value_type": "ptr", "writable_ptr": 0}]},
            {"anchor": valid_anchor, "fields": [{"offset": 0, "value_type": "ptr", "non_null_ptr": "yes"}]},
            {"anchor": valid_anchor, "fields": [{"offset": 0, "value_type": "i32", "bogus": 1}]},
            # Extract rule validation.
            {"anchor": valid_anchor, "extract": "not-a-seq"},
            {"anchor": valid_anchor, "extract": [{"name": f"f{i}", "offset": 0, "value_type": "i32"} for i in range(33)]},
            {"anchor": valid_anchor, "extract": [{"offset": 0, "value_type": "i32"}]},
            {"anchor": valid_anchor, "extract": [{"name": "   ", "offset": 0, "value_type": "i32"}]},
            {"anchor": valid_anchor, "extract": [
                {"name": "dup", "offset": 0, "value_type": "i32"},
                {"name": "dup", "offset": 4, "value_type": "i32"},
            ]},
            {"anchor": valid_anchor, "extract": [{"name": "a", "offset": 0, "value_type": "i32", "eq": 1}]},
        ]
        for kwargs in bad_calls:
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                slot.scan_struct(**kwargs)


class NativeStructScanMcpTests(unittest.TestCase):
    def make_slot(self, data: bytes = bytes(256), *, base: int = 0x1000, pointer_size: int = 8, **kwargs):
        backend = MockProcessMemoryBackend(
            [ProcessInfo(42, "demo.exe")],
            {42: [ModuleInfo("demo.exe", base, len(data))]},
        )
        memory = backend.add_region(42, base, data)
        slot = NativeProcessSlot("native", 42, backend=backend, pointer_size=pointer_size, **kwargs)
        self.addCleanup(slot.close)
        return slot, backend, memory

    def test_mcp_tool_counts_schemas_and_attach_description(self):
        with tempfile.TemporaryDirectory() as folder, JizaiEngine(home=folder, load_plugins=False) as engine:
            full_specs = build_jizai_tool_specs(engine, read_only=False)
            ro_specs = build_jizai_tool_specs(engine, read_only=True)
            desktop_specs = build_jizai_tool_specs(engine, desktop_only=True)
            self.assertEqual(len(full_specs), 26)
            self.assertEqual(len(ro_specs), 13)
            self.assertEqual(len(desktop_specs), 16)

            by_name = {s.name: s for s in full_specs}
            attach = by_name["jizai_trainer_attach"]
            self.assertIn("native=true", attach.description)
            self.assertIn("NativeProcessSlot", attach.description)
            self.assertIn("inspect_only", attach.description)
            self.assertIn("mutable", attach.description)
            self.assertIn("sys.remote_exec", attach.description)
            self.assertIn("CDP WebSocket", attach.description)

            radar = by_name["jizai_trainer_radar"]
            props = radar.input_schema["properties"]
            self.assertIn("struct_scan", props["action"]["enum"])
            self.assertEqual(props["anchor"]["type"], "object")
            self.assertEqual(props["from_candidates"]["type"], "boolean")
            self.assertEqual(props["base_offset"]["type"], "integer")
            self.assertEqual(props["fields"]["type"], "array")
            self.assertEqual(props["fields"]["items"]["type"], "object")
            self.assertEqual(props["extract"]["type"], "array")
            self.assertEqual(props["extract"]["items"]["type"], "object")
            self.assertEqual(props["max_anchor_hits"]["type"], "integer")

    def test_mcp_struct_scan_e2e_chaining_max_candidates_and_audit_chain(self):
        slot, backend, _ = self.make_slot(bytes(64), base=0x1000, pointer_size=4)
        backend.add_region(42, 0x2000, bytes(64), writable=False)
        objs = backend.add_region(42, 0x3000, bytes(512), writable=True)
        heap = backend.add_region(42, 0x4000, bytes(512), writable=True)
        klass = 0x2010
        # 5 actor structs at 0x3000, 0x3020, 0x3040, 0x3060, 0x3080 with hp = 100..500.
        for idx in range(5):
            obj_off = idx * 0x20
            iv_addr = 0x4000 + idx * 0x20
            struct.pack_into("<IIII", objs, obj_off, 0x00000001, klass, 16, iv_addr)
            struct.pack_into("<ii", heap, idx * 0x20, _fixnum((idx + 1) * 100), _fixnum(50 + idx))

        with tempfile.TemporaryDirectory() as folder, JizaiEngine(home=folder, load_plugins=False) as engine:
            engine.register_state_slot(slot)
            server = JizaiMcpServer(engine, read_only=False)

            def _call(arguments):
                resp = server.handle_request({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {"name": "jizai_trainer_radar", "arguments": arguments},
                })
                assert resp is not None
                self.assertNotIn("error", resp, msg=str(resp))
                return json.loads(resp["result"]["content"][0]["text"])

            # Round 1: struct_scan via MCP with preview_limit=2 (all 5 retained in slot).
            r1 = _call({
                "action": "struct_scan",
                "target": "native",
                "anchor": {"mode": "exact", "value": klass, "value_type": "ptr"},
                "base_offset": -4,
                "fields": [
                    {"offset": 0x00, "value_type": "u32", "mask": 0x1F, "masked_eq": 0x01},
                    {"offset": 0x0C, "writable_ptr": True, "non_null_ptr": True},
                    {"offsets": [0x0C, 0x00], "value_type": "ruby_fixnum", "min": 1, "max": 9999},
                ],
                "extract": [
                    {"name": "hp", "offsets": [0x0C, 0x00], "value_type": "ruby_fixnum"},
                    {"name": "mp", "offsets": [0x0C, 0x04], "value_type": "ruby_fixnum"},
                ],
                "pointer_size": 4,
                "alignment": 4,
                "writable_only": True,
                "max_anchor_hits": 100,
                "max_scan_bytes": 1024 * 1024,
                "start_address": 0x3000,
                "end_address": 0x3200,
                "preview_limit": 2,
            })
            self.assertTrue(r1["ok"])
            self.assertEqual(r1["channel_used"], "tier0")
            out1 = r1["output"]
            self.assertEqual(out1["mode"], "struct_scan")
            self.assertEqual(out1["value_type"], "struct")
            self.assertEqual(out1["total_matches"], 5)
            self.assertEqual(out1["stored_candidates"], 5)
            self.assertEqual(out1["returned_candidates"], 2)
            self.assertTrue(out1["candidates_truncated_in_response"])
            self.assertEqual([c["fields"]["hp"] for c in out1["candidates"]], [100, 200])

            # Round 2: chain from_candidates=True to locate the 5th actor (outside Round 1 preview!).
            r2 = _call({
                "action": "struct_scan",
                "target": "native",
                "from_candidates": True,
                "fields": [{"offsets": [0x0C, 0x00], "value_type": "ruby_fixnum", "eq": 500}],
                "extract": [{"name": "hp", "offsets": [0x0C, 0x00], "value_type": "ruby_fixnum"}],
            })
            self.assertTrue(r2["ok"])
            out2 = r2["output"]
            self.assertEqual(out2["scan_round"], 2)
            self.assertEqual(out2["stored_candidates"], 1)
            self.assertEqual(out2["returned_candidates"], 1)
            self.assertFalse(out2["candidates_truncated_in_response"])
            self.assertEqual(out2["candidates"][0]["address"], 0x3080)
            self.assertEqual(out2["candidates"][0]["fields"]["hp"], 500)

            # max_candidates acts as alias when max_results omitted; max_results wins when both supplied.
            r_alias = _call({
                "action": "struct_scan",
                "target": "native",
                "anchor": {"mode": "exact", "value": klass, "value_type": "ptr"},
                "base_offset": -4,
                "max_candidates": 2,
            })
            self.assertEqual(r_alias["output"]["total_matches"], 2)
            self.assertTrue(r_alias["output"]["truncated"])

            r_both = _call({
                "action": "struct_scan",
                "target": "native",
                "anchor": {"mode": "exact", "value": klass, "value_type": "ptr"},
                "base_offset": -4,
                "max_results": 3,
                "max_candidates": 1,
            })
            self.assertEqual(r_both["output"]["total_matches"], 3)
            self.assertTrue(r_both["output"]["truncated"])

            # Verify SHA-256 audit chain integrity, operation mapping, and read-only native handle.
            audit_status = engine.verify_audit()
            self.assertTrue(audit_status["ok"], msg=str(audit_status))
            events = engine.kernel.storage.list_audit_events(limit=20)
            struct_events = [
                e for e in events
                if e.get("event_type") == "action_executed"
                and isinstance(e.get("payload"), dict)
                and e["payload"].get("action") == "struct_scan"
            ]
            self.assertEqual(len(struct_events), 4)
            self.assertTrue(all(e["payload"]["operation"] == "state_scan_first" for e in struct_events))
            receipts = engine.kernel.storage.list_receipts(limit=20)
            self.assertEqual(len(receipts), 4)
            self.assertEqual(backend.open_calls, [(42, False)])

    def test_mcp_struct_scan_policy_gate_non_native_and_param_validation(self):
        slot, backend, mem = self.make_slot(bytes(128), base=0x1000, pointer_size=8)
        struct.pack_into("<i", mem, 0, 77)
        valid_anchor = {"mode": "exact", "value": 77, "value_type": "i32"}

        with tempfile.TemporaryDirectory() as folder, JizaiEngine(home=folder, load_plugins=False) as engine:
            engine.register_state_slot(slot)
            engine.register_state_slot("py_slot", {"hp": 77})
            radar = next(s for s in build_jizai_tool_specs(engine) if s.name == "jizai_trainer_radar")

            # 1) Non-native or missing slot rejects struct_scan and all struct_scan-only parameters.
            with patch.object(engine.policy_gate, "evaluate") as policy:
                for target in ("py_slot", "missing"):
                    for bad_args in (
                        {"action": "struct_scan", "target": target},
                        {"action": "struct_scan", "target": target, "anchor": valid_anchor},
                        {"action": "scan_first", "target": target, "value": 77, "anchor": valid_anchor},
                        {"action": "scan_first", "target": target, "value": 77, "from_candidates": True},
                        {"action": "scan_first", "target": target, "value": 77, "base_offset": -4},
                        {"action": "scan_first", "target": target, "value": 77, "fields": []},
                        {"action": "scan_first", "target": target, "value": 77, "extract": []},
                        {"action": "scan_first", "target": target, "value": 77, "max_anchor_hits": 10},
                        {"action": "promote", "target": target, "path": "hp", "name": "hp", "anchor": valid_anchor},
                    ):
                        with self.subTest(bad_args=bad_args):
                            with self.assertRaisesRegex(
                                ValueError, "Advanced memory scans require a mounted native slot"
                            ):
                                radar.handler(bad_args)
                policy.assert_not_called()

            # 2) Native slot rejects struct_scan-only params on non-struct_scan actions (incl. promote & explicit None).
            with patch.object(engine.policy_gate, "evaluate") as policy:
                for action in ("scan_first", "scan_next", "scan_reset", "pointer_scan", "promote"):
                    for key, val in (
                        ("anchor", valid_anchor),
                        ("anchor", None),
                        ("from_candidates", False),
                        ("base_offset", 0),
                        ("fields", []),
                        ("extract", []),
                        ("max_anchor_hits", 10),
                    ):
                        args = {"action": action, "target": "native", key: val}
                        if action == "promote":
                            args.update(path="0x1000:i32", name="x")
                        elif action == "pointer_scan":
                            args["target_address"] = 0x1000
                        elif action == "scan_first":
                            args["value"] = 77
                        with self.subTest(args=args), self.assertRaises(ValueError):
                            radar.handler(args)
                # Invalid start_address / end_address / preview_limit on struct_scan also reject pre-policy.
                for bad_bound in (
                    {"start_address": None},
                    {"start_address": True},
                    {"end_address": None},
                    {"end_address": "0x2000"},
                    {"preview_limit": None},
                    {"preview_limit": -1},
                    {"preview_limit": 1001},
                    {"preview_limit": True},
                ):
                    with self.subTest(bad_bound=bad_bound), self.assertRaises(ValueError):
                        radar.handler({"action": "struct_scan", "target": "native", "anchor": valid_anchor, **bad_bound})
                policy.assert_not_called()
            self.assertEqual(slot.table["entries"], {})

            # 3) Policy gate denial blocks struct_scan before scanning memory.
            with (
                patch.object(engine.policy_gate, "evaluate") as policy,
                patch.object(slot, "scan_struct", side_effect=AssertionError("must not run")) as scan_mock,
            ):
                policy.return_value.allowed = False
                policy.return_value.reason = "denied"
                with self.assertRaises(PermissionError):
                    radar.handler({"action": "struct_scan", "target": "native", "anchor": valid_anchor})
                scan_mock.assert_not_called()

            # 4) Invalid struct_scan arguments (incl. explicit None for strict params) raise ValueError without audit entry.
            before_count = engine.verify_audit()["count"]
            for invalid_call in (
                {"action": "struct_scan", "target": "native"},
                {"action": "struct_scan", "target": "native", "anchor": valid_anchor, "base_offset": None},
                {"action": "struct_scan", "target": "native", "anchor": valid_anchor, "from_candidates": None},
                {"action": "struct_scan", "target": "native", "anchor": valid_anchor, "fields": None},
                {"action": "struct_scan", "target": "native", "anchor": valid_anchor, "extract": None},
                {"action": "struct_scan", "target": "native", "anchor": valid_anchor, "max_anchor_hits": None},
                {"action": "struct_scan", "target": "native", "anchor": valid_anchor, "max_results": None},
            ):
                with self.subTest(invalid_call=invalid_call), self.assertRaises(ValueError):
                    radar.handler(invalid_call)
            self.assertEqual(engine.verify_audit()["count"], before_count)
            self.assertEqual(backend.open_calls, [(42, False)])

    def test_mcp_struct_scan_preview_limit_and_2mib_wire_ceiling(self):
        # 20 structs each referencing a 65536-byte payload => serialized candidate list far exceeds 2 MiB.
        slot, backend, objs = self.make_slot(bytes(20 * 16), base=0x1000, pointer_size=8)
        payload = backend.add_region(42, 0x10000, b"\xab" * 65536, writable=True)
        self.assertEqual(len(payload), 65536)
        for idx in range(20):
            struct.pack_into("<QQ", objs, idx * 16, 0xDEADBEEF00000000 | idx, 0x10000)

        with tempfile.TemporaryDirectory() as folder, JizaiEngine(home=folder, load_plugins=False) as engine:
            engine.register_state_slot(slot)
            server = JizaiMcpServer(engine, read_only=False)

            req1 = json.dumps({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "jizai_trainer_radar",
                    "arguments": {
                        "action": "struct_scan",
                        "target": "native",
                        "anchor": {"mode": "exact", "value": 0x10000, "value_type": "u64"},
                        "base_offset": -8,
                        "extract": [
                            {"name": "tag", "offset": 0, "value_type": "u64"},
                            {"name": "blob", "offsets": [8, 0], "value_type": "bytes:65536"},
                        ],
                    },
                },
            }) + "\n"
            # Follow-up from_candidates=True finds the 20th candidate (idx=19) even though it was truncated from MCP response.
            req2 = json.dumps({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "jizai_trainer_radar",
                    "arguments": {
                        "action": "struct_scan",
                        "target": "native",
                        "from_candidates": True,
                        "fields": [{"offset": 0, "value_type": "u64", "eq": 0xDEADBEEF00000013}],
                        "extract": [{"name": "tag", "offset": 0, "value_type": "u64"}],
                        "preview_limit": 0,
                    },
                },
            }) + "\n"
            out_buf = io.BytesIO()
            server.serve_stdio(io.BytesIO((req1 + req2).encode("utf-8")), out_buf)
            frames = [line for line in out_buf.getvalue().splitlines() if line]
            self.assertEqual(len(frames), 2)
            for frame in frames:
                self.assertLess(len(frame), 8 * 1024 * 1024)

            r1 = json.loads(json.loads(frames[0])["result"]["content"][0]["text"])
            out1 = r1["output"]
            self.assertTrue(r1["ok"])
            self.assertEqual(out1["total_matches"], 20)
            self.assertEqual(out1["stored_candidates"], 20)
            self.assertGreater(out1["returned_candidates"], 0)
            self.assertLess(out1["returned_candidates"], 20)
            self.assertTrue(out1["candidates_truncated_in_response"])
            cand_inner = json.dumps(out1["candidates"], ensure_ascii=False)
            cand_wire_bytes = len(json.dumps(cand_inner, ensure_ascii=True).encode("utf-8")) - 2
            self.assertLessEqual(cand_wire_bytes, 2 * 1024 * 1024)

            r2 = json.loads(json.loads(frames[1])["result"]["content"][0]["text"])
            out2 = r2["output"]
            self.assertTrue(r2["ok"])
            self.assertEqual(out2["total_matches"], 1)
            self.assertEqual(out2["stored_candidates"], 1)
            self.assertEqual(out2["returned_candidates"], 0)
            self.assertTrue(out2["candidates_truncated_in_response"])
            self.assertEqual(out2["candidates"], [])
            self.assertEqual(slot._candidates[0]["address"], 0x1000 + 19 * 16)
            self.assertTrue(engine.verify_audit()["ok"])

    def test_mcp_initialize_instructions_and_updated_tool_descriptions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, JizaiEngine(home=tmp, load_plugins=False) as engine:
            full_srv = JizaiMcpServer(engine)
            desk_srv = JizaiMcpServer(engine, desktop_only=True)

            init_full = full_srv.handle_request({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
            init_desk = desk_srv.handle_request({"jsonrpc": "2.0", "id": 2, "method": "initialize", "params": {}})
            assert init_full is not None and init_desk is not None
            full_inst = init_full["result"]["instructions"]
            desk_inst = init_desk["result"]["instructions"]
            self.assertIn("NativeProcessSlot", full_inst)
            self.assertIn("struct_scan", full_inst)
            self.assertIn("ruby_fixnum", full_inst)
            self.assertIn("wal_recover", full_inst)
            self.assertIn("desktop-only", desk_inst)
            self.assertNotIn("struct_scan", desk_inst)

            specs = {spec.name: spec for spec in build_jizai_tool_specs(engine)}
            self.assertIn("NativeProcessSlot", specs["jizai_state_inspect"].description)
            self.assertIn("ruby_fixnum", specs["jizai_state_inspect"].description)
            self.assertIn("NativeProcessSlot", specs["jizai_state_mutate"].description)
            self.assertIn("NativeProcessSlot", specs["jizai_state_freeze"].description)
            self.assertIn("wal_list", specs["jizai_trainer_slots"].description)
            self.assertIn("wal_recover", specs["jizai_trainer_ct"].description)
            self.assertIn("polyglot", specs["jizai_trainer_scan"].description.lower())


if __name__ == "__main__":
    unittest.main()
