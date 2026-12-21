"""Tests for ruby_fixnum and v8_smi encoded 32-bit integer support (mock memory only)."""
from __future__ import annotations

from contextlib import closing
import hashlib
import http.client
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from jizaihou.analyzer.jct_bundle import export_jct_bundle, load_jct_bundle, rebind_bundle_to_slot
from jizaihou.analyzer.trainer_table import JizaiTrainerTable, StateAddressEntry
from jizaihou.backends.win32_memory import MockProcessMemoryBackend, ModuleInfo, ProcessInfo
from jizaihou.bridges.web_ui import JizaiWebWorkbench, _BUILTIN_UI_PLUGINS
from jizaihou.engine import JizaiEngine
from jizaihou.protocol.jrp import Tier0RealityProtocolDriver
from jizaihou.state.freezer import StateFreezerEngine
from jizaihou.state.native_slot import NativeProcessSlot, _codec, _decode, _encode

_MIN_31 = -(1 << 30)
_MAX_31 = (1 << 30) - 1


def _pack_fixnum(val: int) -> bytes:
    return struct.pack("<i", (val << 1) | 1)


def _pack_smi(val: int) -> bytes:
    return struct.pack("<i", val << 1)


class NativeEncodedIntCodecTests(unittest.TestCase):
    """Direct codec, encoding, decoding, range, and tag-bit verification."""

    def test_ruby_fixnum_encode_decode_boundaries_and_rejections(self):
        self.assertEqual(_codec("ruby_fixnum").size, 4)
        for val in (0, 1, -1, 100, -100, 999999, _MIN_31, _MAX_31):
            with self.subTest(val=val):
                raw_bytes = _encode("ruby_fixnum", val)
                self.assertEqual(len(raw_bytes), 4)
                raw_int = struct.unpack("<i", raw_bytes)[0]
                self.assertEqual(raw_int & 1, 1, "ruby_fixnum must always encode to an odd raw i32")
                self.assertEqual(raw_int, (val << 1) | 1)
                self.assertEqual(_decode("ruby_fixnum", raw_bytes), val)

        for overflow in (_MIN_31 - 1, _MAX_31 + 1, -(1 << 31), (1 << 31) - 1, 1 << 40):
            with self.subTest(overflow=overflow), self.assertRaises(ValueError):
                _encode("ruby_fixnum", overflow)

        for bad_type in (True, False, 1.0, 1.5, "10", None, [1]):
            with self.subTest(bad_type=bad_type), self.assertRaises(TypeError):
                _encode("ruby_fixnum", bad_type)

        # Even raw i32 values (e.g. Qfalse=0, Qnil=4, object pointers, INT32_MIN) must fail decoding.
        for even_raw in (0, 2, 4, 8, 200, -2, -4, -(1 << 31), 0x12340000):
            with self.subTest(even_raw=even_raw), self.assertRaises(ValueError):
                _decode("ruby_fixnum", struct.pack("<i", even_raw))

    def test_v8_smi_encode_decode_boundaries_and_rejections(self):
        self.assertEqual(_codec("v8_smi").size, 4)
        for val in (0, 1, -1, 100, -100, 999999, _MIN_31, _MAX_31):
            with self.subTest(val=val):
                raw_bytes = _encode("v8_smi", val)
                self.assertEqual(len(raw_bytes), 4)
                raw_int = struct.unpack("<i", raw_bytes)[0]
                self.assertEqual(raw_int & 1, 0, "v8_smi must always encode to an even raw i32")
                self.assertEqual(raw_int, val << 1)
                self.assertEqual(_decode("v8_smi", raw_bytes), val)

        for overflow in (_MIN_31 - 1, _MAX_31 + 1, -(1 << 31), (1 << 31) - 1, 1 << 40):
            with self.subTest(overflow=overflow), self.assertRaises(ValueError):
                _encode("v8_smi", overflow)

        for bad_type in (True, False, 0.0, -2.5, "0", None, [0]):
            with self.subTest(bad_type=bad_type), self.assertRaises(TypeError):
                _encode("v8_smi", bad_type)

        # Odd raw i32 values (V8 HeapObject tagged pointers) must fail decoding.
        for odd_raw in (1, 3, -1, -3, 201, (1 << 31) - 1, 0x12340001):
            with self.subTest(odd_raw=odd_raw), self.assertRaises(ValueError):
                _decode("v8_smi", struct.pack("<i", odd_raw))


class NativeEncodedIntSlotTests(unittest.TestCase):
    """End-to-end NativeProcessSlot scan, inspect, mutate, undo, freeze, WAL, and JCT rebind."""

    def make_slot(self, data=bytes(128), **kwargs):
        backend = MockProcessMemoryBackend(
            [ProcessInfo(42, "rpg.exe")],
            {42: [ModuleInfo("rpg.exe", 0x1000, len(data))]},
        )
        memory = backend.add_region(42, 0x1000, data)
        slot = NativeProcessSlot("native", 42, backend=backend, **kwargs)
        self.addCleanup(slot.close)
        return slot, backend, memory

    def test_paths_inspect_pointer_chain_alias_and_illegal_tag_rejection(self):
        slot, backend, mem = self.make_slot(bytes(128), pointer_size=4)
        heap = backend.add_region(42, 0x3000, bytes(64))
        # Direct values at 0x1000..0x100F
        mem[0:4] = _pack_fixnum(500)
        mem[4:8] = struct.pack("<i", 0x00000004)  # Even (Qnil / Ruby object pointer)
        mem[8:12] = _pack_smi(-250)
        mem[12:16] = struct.pack("<i", 0x12340001)  # Odd (V8 HeapObject pointer)
        # Pointer chain: [rpg.exe+0x20]@4+0x8 -> 0x3008 (ruby_fixnum), +0xC -> 0x300C (v8_smi)
        struct.pack_into("<I", mem, 0x20, 0x3000)
        heap[0x8:0xC] = _pack_fixnum(_MAX_31)
        heap[0xC:0x10] = _pack_smi(_MIN_31)

        self.assertEqual(slot.inspect("0x1000:ruby_fixnum")["value"], 500)
        self.assertEqual(slot.inspect("rpg.exe+0x0:ruby_fixnum")["value"], 500)
        self.assertEqual(slot.inspect("0x1008:v8_smi")["value"], -250)
        self.assertEqual(slot.inspect("[rpg.exe+0x20]@4+0x8:ruby_fixnum")["value"], _MAX_31)
        self.assertEqual(slot.inspect("[rpg.exe+0x20]@4+0xc:v8_smi")["value"], _MIN_31)

        self.assertEqual(slot.describe_path("0x1000:ruby_fixnum")["value_type"], "ruby_fixnum")
        self.assertEqual(slot.describe_path("0x1008:v8_smi")["value_type"], "v8_smi")

        # Direct inspect on mismatched tag bits must raise ValueError.
        with self.assertRaises(ValueError):
            slot.inspect("0x1004:ruby_fixnum")
        with self.assertRaises(ValueError):
            slot.inspect("0x100c:v8_smi")

        # inspect_many collects valid values and isolates bad tags into errors.
        batch = slot.inspect_many(["0x1000:ruby_fixnum", "0x1004:ruby_fixnum", "0x1008:v8_smi", "0x100c:v8_smi"])
        self.assertEqual(batch["values"], {"0x1000:ruby_fixnum": 500, "0x1008:v8_smi": -250})
        self.assertIn("0x1004:ruby_fixnum", batch["errors"])
        self.assertIn("0x100c:v8_smi", batch["errors"])

        # Aliases and read-only table entries work with encoded types.
        slot.register_table_entry({"name": "gold", "path": "0x1000:ruby_fixnum", "writable": False})
        self.assertEqual(slot.inspect("gold")["value"], 500)
        slot.inspect_only = False
        with self.assertRaises(PermissionError):
            slot.mutate(path="0x1000:ruby_fixnum", value=999)

    def test_scan_exact_range_unknown_unaligned_cross_chunk_and_scan_next(self):
        # Raw i32 sequence:
        # 0x1000: raw=201 (fixnum 100; invalid smi)
        # 0x1004: raw=100 (invalid fixnum; smi 50)
        # 0x1008: raw=200 (invalid fixnum; smi 100)
        # 0x100C: raw=1   (fixnum 0; invalid smi)
        # 0x1010: raw=0   (invalid fixnum; smi 0)
        # 0x1014: raw=-1  (fixnum -1; invalid smi)
        # 0x1018: raw=-2  (invalid fixnum; smi -1)
        # 0x101C: raw=401 (fixnum 200; invalid smi)
        raw_values = [201, 100, 200, 1, 0, -1, -2, 401]
        slot, _, mem = self.make_slot(struct.pack("<" + "i" * len(raw_values), *raw_values))

        # Exact scan for ruby_fixnum 100 finds ONLY 0x1000 (not raw 100 at 0x1004).
        res_fx = slot.scan_first(mode="exact", value=100, value_type="ruby_fixnum")
        self.assertEqual([(c["path"], c["value"]) for c in res_fx["candidates"]], [("0x1000:ruby_fixnum", 100)])

        # Exact scan for v8_smi 100 finds ONLY 0x1008 (not raw 100 at 0x1004 or odd 201 at 0x1000).
        res_smi = slot.scan_first(mode="exact", value=100, value_type="v8_smi")
        self.assertEqual([(c["path"], c["value"]) for c in res_smi["candidates"]], [("0x1008:v8_smi", 100)])

        # Range scan (default aligned fast path) must decode and skip invalid tags.
        rng_fx = slot.scan_first(mode="range", min_value=-1, max_value=100, value_type="ruby_fixnum")
        self.assertEqual(
            [(c["address"], c["value"]) for c in rng_fx["candidates"]],
            [(0x1000, 100), (0x100C, 0), (0x1014, -1)],
        )
        rng_smi = slot.scan_first(mode="range", min_value=-1, max_value=100, value_type="v8_smi")
        self.assertEqual(
            [(c["address"], c["value"]) for c in rng_smi["candidates"]],
            [(0x1004, 50), (0x1008, 100), (0x1010, 0), (0x1018, -1)],
        )

        # Unaligned slow path (alignment=2) must also skip invalid tags without raising.
        unaligned = slot.scan_first(mode="range", min_value=100, max_value=100, value_type="ruby_fixnum", alignment=2)
        self.assertIn((0x1000, 100), [(c["address"], c["value"]) for c in unaligned["candidates"]])
        for cand in unaligned["candidates"]:
            self.assertEqual(cand["value"], 100)

        # Cross-chunk scan (small SCAN_CHUNK_SIZE) must match identically.
        with patch.object(slot, "SCAN_CHUNK_SIZE", 8):
            chunked = slot.scan_first(mode="range", min_value=-1, max_value=200, value_type="ruby_fixnum")
            self.assertEqual(
                [(c["address"], c["value"]) for c in chunked["candidates"]],
                [(0x1000, 100), (0x100C, 0), (0x1014, -1), (0x101C, 200)],
            )

        # Unknown scan collects only valid tagged slots, and scan_next skips slots whose tag later flips.
        unk_fx = slot.scan_first(mode="unknown", value_type="ruby_fixnum")
        self.assertEqual(
            [(c["address"], c["value"]) for c in unk_fx["candidates"]],
            [(0x1000, 100), (0x100C, 0), (0x1014, -1), (0x101C, 200)],
        )
        # Mutate 0x1000: 100 -> 120 (increased); overwrite 0x100C with an even object pointer (0x4);
        # mutate 0x101C: 200 -> 150 (decreased); keep 0x1014 at -1 (unchanged).
        mem[0x00:0x04] = _pack_fixnum(120)
        mem[0x0C:0x10] = struct.pack("<i", 0x00000004)
        mem[0x1C:0x20] = _pack_fixnum(150)

        inc = slot.scan_next("increased")
        self.assertEqual([(c["address"], c["previous"], c["value"]) for c in inc["candidates"]], [(0x1000, 100, 120)])
        # Reset and verify decreased / unchanged / range / exact on v8_smi when a slot becomes an odd pointer.
        unk_smi = slot.scan_first(mode="unknown", value_type="v8_smi")
        self.assertEqual(
            [(c["address"], c["value"]) for c in unk_smi["candidates"]],
            [(0x1004, 50), (0x1008, 100), (0x100C, 2), (0x1010, 0), (0x1018, -1)],
        )
        mem[0x04:0x08] = _pack_smi(40)  # decreased 50 -> 40
        mem[0x08:0x0C] = struct.pack("<i", 0x55550001)  # flipped to odd HeapObject pointer -> skipped!
        dec = slot.scan_next("decreased")
        self.assertEqual([(c["address"], c["previous"], c["value"]) for c in dec["candidates"]], [(0x1004, 50, 40)])
        self.assertEqual(slot.scan_next("exact", value=40)["total_matches"], 1)
        self.assertEqual(slot.scan_next("range", min_value=35, max_value=45)["total_matches"], 1)

        # Truncation in unknown fast path reports next_address cleanly.
        trunc = slot.scan_first(mode="unknown", value_type="ruby_fixnum", max_results=2)
        self.assertTrue(trunc["truncated"])
        self.assertEqual(len(trunc["candidates"]), 2)
        self.assertIsNotNone(trunc.get("next_address"))

    def test_mutate_never_corrupts_invalid_tag_and_supports_undo_redo_freeze_wal(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as folder, \
                JizaiEngine(home=folder, load_plugins=False) as engine:
            backend = MockProcessMemoryBackend(
                [ProcessInfo(42, "rpg.exe")],
                {42: [ModuleInfo("rpg.exe", 0x1000, 64)]},
            )
            mem = backend.add_region(42, 0x1000, bytes(64))
            mem[0:4] = _pack_fixnum(100)           # valid ruby_fixnum
            mem[4:8] = struct.pack("<i", 0x00040004)  # even Ruby object pointer
            mem[8:12] = _pack_smi(200)             # valid v8_smi
            mem[12:16] = struct.pack("<i", 0x00040001)  # odd V8 HeapObject pointer

            slot = engine.attach_native_pid(42, backend=backend, inspect_only=False)

            # Attempting to mutate an address holding a non-Fixnum (even) or non-Smi (odd) MUST fail
            # before opening a writable handle, touching memory, or writing WAL/undo!
            for path, val, offset, orig in (
                ("0x1004:ruby_fixnum", 999, 4, struct.pack("<i", 0x00040004)),
                ("0x100c:v8_smi", 999, 12, struct.pack("<i", 0x00040001)),
            ):
                for dry in (True, False):
                    with self.subTest(path=path, dry_run=dry), self.assertRaises(ValueError):
                        slot.mutate(path=path, value=val, dry_run=dry)
                    self.assertEqual(bytes(mem[offset:offset + 4]), orig)
            self.assertEqual(backend.open_calls, [(42, False)])
            self.assertEqual(engine.list_native_wal(slot_id=slot.slot_id), [])
            self.assertEqual(len(slot._undo), 0)

            # Out-of-range and wrong-type mutations fail cleanly.
            with self.assertRaises(ValueError):
                slot.mutate(path="0x1000:ruby_fixnum", value=_MAX_31 + 1)
            with self.assertRaises(ValueError):
                slot.mutate(path="0x1008:v8_smi", value=_MIN_31 - 1)
            with self.assertRaises(TypeError):
                slot.mutate(path="0x1000:ruby_fixnum", value=12.5)
            with self.assertRaises(TypeError):
                slot.mutate(path="0x1008:v8_smi", value=True)
            self.assertEqual(backend.open_calls, [(42, False)])

            # Valid mutate on ruby_fixnum and v8_smi writes exact tagged little-endian bytes.
            dry = slot.mutate(path="0x1000:ruby_fixnum", value=777, dry_run=True)
            self.assertEqual(dry["diff"], {"before": 100, "after": 777})
            self.assertEqual(bytes(mem[0:4]), _pack_fixnum(100))

            res_fx = slot.mutate(path="rpg.exe+0x0:ruby_fixnum", value=-50)
            self.assertEqual(res_fx["diff"], {"before": 100, "after": -50})
            self.assertEqual(struct.unpack("<i", mem[0:4])[0], (-50 << 1) | 1)
            self.assertEqual(struct.unpack("<i", mem[0:4])[0] & 1, 1)

            res_smi = slot.mutate(path="rpg.exe+0x8:v8_smi", value=-75)
            self.assertEqual(res_smi["diff"], {"before": 200, "after": -75})
            self.assertEqual(struct.unpack("<i", mem[8:12])[0], -75 << 1)
            self.assertEqual(struct.unpack("<i", mem[8:12])[0] & 1, 0)

            # Undo and redo preserve encoding and logical values.
            self.assertEqual(slot.undo()["diff"], {"before": -75, "after": 200})
            self.assertEqual(bytes(mem[8:12]), _pack_smi(200))
            self.assertEqual(slot.redo()["diff"], {"before": 200, "after": -75})
            self.assertEqual(bytes(mem[8:12]), _pack_smi(-75))

            # WAL records decode before/after properly and recover restores original encoded bytes.
            wal_rows = engine.list_native_wal(slot_id=slot.slot_id)
            self.assertTrue(any(r["value_type"] == "ruby_fixnum" and r["before"] == 100 and r["after"] == -50 for r in wal_rows))
            self.assertTrue(any(r["value_type"] == "v8_smi" and r["before"] == 200 and r["after"] == -75 for r in wal_rows))

            preview = engine.recover_native_wal(slot_id=slot.slot_id, dry_run=True)
            self.assertGreaterEqual(len(preview["results"]), 2)
            self.assertTrue(all(r["eligible"] for r in preview["results"]))
            recovered = engine.recover_native_wal(slot_id=slot.slot_id, dry_run=False)
            self.assertEqual(recovered["rejected_count"], 0)
            self.assertEqual(slot.inspect("0x1000:ruby_fixnum")["value"], 100)
            self.assertEqual(slot.inspect("0x1008:v8_smi")["value"], 200)

            # Freeze maintains encoded value and refuses to overwrite if memory flips to an object pointer.
            with patch.object(StateFreezerEngine, "_ensure_started_locked"):
                frz = slot.freeze_add("0x1000:ruby_fixnum", value=9999, interval_ms=1)
            self.assertTrue(frz["ok"])
            self.assertEqual(bytes(mem[0:4]), _pack_fixnum(9999))
            mem[0:4] = _pack_fixnum(123)
            rule = next(iter(slot.freezer._freezes.values()))
            rule._next_run_mono = 0
            slot.freezer.tick_once()
            self.assertEqual(bytes(mem[0:4]), _pack_fixnum(9999))
            self.assertIsNone(rule.last_error)

            # Simulate Ruby replacing the Fixnum slot with an object pointer (even): freezer must NOT overwrite it!
            ptr_bytes = struct.pack("<i", 0x00880000)
            mem[0:4] = ptr_bytes
            rule._next_run_mono = 0
            slot.freezer.tick_once()
            self.assertEqual(bytes(mem[0:4]), ptr_bytes)
            self.assertIsNotNone(rule.last_error)
            slot.freeze_stop_all()

    def test_jct_bundle_rebind_supports_encoded_types_and_rejects_bad_tag(self):
        slot, _, mem = self.make_slot(bytes(64))
        mem[16:20] = b"\xde\xad\xbe\xef"
        mem[20:24] = _pack_fixnum(321)
        mem[24:28] = _pack_smi(-654)

        def _make_bundle(value_type: str, sig_offset: int):
            entry = StateAddressEntry(
                "val", "native_memory", "<native_scan>", 1,
                value_type=value_type, slot_type="native",
                pointer_chain=("missing.dll+0x0", "+0x10"),
            )
            payload = export_jct_bundle(JizaiTrainerTable("rpg", "native", (entry,)))
            payload["table"]["addresses"][0]["metadata"] = {
                "signature": "DE AD ?? EF", "sig_offset": sig_offset,
            }
            body = {k: v for k, v in payload.items() if k != "checksum"}
            payload["checksum"] = hashlib.sha256(
                json.dumps(body, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode()
            ).hexdigest()
            return load_jct_bundle(payload)

        table_fx, rep_fx = rebind_bundle_to_slot(_make_bundle("ruby_fixnum", 4), slot)
        self.assertEqual(rep_fx.fuzzy_count, 1)
        self.assertEqual(slot.inspect(table_fx.addresses[0].runtime_hint)["value"], 321)

        table_smi, rep_smi = rebind_bundle_to_slot(_make_bundle("v8_smi", 8), slot)
        self.assertEqual(rep_smi.fuzzy_count, 1)
        self.assertEqual(slot.inspect(table_smi.addresses[0].runtime_hint)["value"], -654)

        # Signature pointing to mismatched tag bit (v8_smi bytes at +8 probed as ruby_fixnum) must fail safely.
        table_bad, rep_bad = rebind_bundle_to_slot(_make_bundle("ruby_fixnum", 8), slot)
        self.assertEqual(table_bad.addresses, ())
        self.assertIn("val", rep_bad.unresolved_reasons)


class WebUiEncodedIntContractTests(unittest.TestCase):
    """HTTP contract tests across trainer, trainer_write, scan_lab, ct_table, and frontend gates."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(self.tmp.cleanup)
        env = patch.dict(os.environ, {"JIZAIHOU_DISABLE_PLUGINS": "0"})
        env.start()
        self.addCleanup(env.stop)

        self.engine = JizaiEngine(home=Path(self.tmp.name), load_plugins=False, drivers=[])
        self.engine.router.set_drivers([Tier0RealityProtocolDriver(self.engine.state_slots)])
        self.addCleanup(self.engine.close)

        self.backend = MockProcessMemoryBackend(
            [ProcessInfo(123, "rpg.exe")],
            {123: [ModuleInfo("rpg.exe", 0x1000, 64)]},
        )
        self.memory = self.backend.add_region(123, 0x1000, bytes(64))
        self.memory[0:4] = _pack_fixnum(100)           # 0x1000: ruby_fixnum 100
        self.memory[4:8] = struct.pack("<i", 0x00000004)  # 0x1004: even (not ruby_fixnum)
        self.memory[8:12] = _pack_smi(250)             # 0x1008: v8_smi 250
        self.memory[12:16] = struct.pack("<i", 0x00000001)  # 0x100C: odd (not v8_smi)

        self.native = self.engine.attach_native_pid(123, slot_id="native:123", backend=self.backend, inspect_only=False)
        self.live = self.engine.register_state_slot("live", {"hp": 100})

        self.ui = JizaiWebWorkbench(self.engine, token="admin-tok", read_only_token="reader-tok")
        self.ui.start()
        self.addCleanup(self.ui.stop)

    def call(self, path, body=None, *, method=None, reader=False, arm=None):
        headers = {"Authorization": "Bearer " + ("reader-tok" if reader else "admin-tok")}
        if body is not None:
            headers["Content-Type"] = "application/json"
        if arm is not None:
            headers["X-Jizai-Arm"] = arm
        with closing(http.client.HTTPConnection(self.ui.host, self.ui.port, timeout=3)) as conn:
            conn.request(
                method or ("POST" if body is not None else "GET"),
                "/api/" + path,
                None if body is None else json.dumps(body),
                headers,
            )
            with conn.getresponse() as resp:
                raw = resp.read()
                return resp.status, json.loads(raw) if raw else {}

    def arm(self, target="native:123"):
        code, data = self.call("trainer/write/arm", {"target": target})
        self.assertEqual(code, 200, data)
        return data["arm_token"]

    def test_trainer_scan_route_supports_encoded_ints_and_blocks_non_native_and_overflow(self):
        # Exact + range + unknown + next on native slot
        code, fx = self.call("trainer/scan", {"target": "native:123", "action": "first", "mode": "exact",
                                              "value_type": "ruby_fixnum", "value": 100})
        self.assertEqual(code, 200, fx)
        self.assertEqual([(c["path"], c["value"]) for c in fx["candidates"]], [("0x1000:ruby_fixnum", 100)])

        self.memory[0:4] = _pack_fixnum(140)
        code, nxt = self.call("trainer/scan", {"target": "native:123", "action": "next", "mode": "increased",
                                               "value_type": "ruby_fixnum"})
        self.assertEqual(code, 200, nxt)
        self.assertEqual(nxt["candidates"][0]["value"], 140)

        code, smi = self.call("trainer/scan", {"target": "native:123", "action": "first", "mode": "range",
                                               "value_type": "v8_smi", "min_value": 200, "max_value": 300})
        self.assertEqual(code, 200, smi)
        self.assertEqual([(c["path"], c["value"]) for c in smi["candidates"]], [("0x1008:v8_smi", 250)])

        code, unk = self.call("trainer/scan", {"target": "native:123", "action": "first", "mode": "unknown",
                                               "value_type": "ruby_fixnum"})
        self.assertEqual(code, 200, unk)
        self.assertIn("0x1000:ruby_fixnum", [c["path"] for c in unk["candidates"]])
        self.assertNotIn("0x1004:ruby_fixnum", [c["path"] for c in unk["candidates"]])

        # Overflow, float, bool rejected before engine.execute
        with patch.object(self.engine, "execute", wraps=self.engine.execute) as execute:
            for kind in ("ruby_fixnum", "v8_smi"):
                for bad in (
                    {"mode": "exact", "value": _MAX_31 + 1},
                    {"mode": "exact", "value": _MIN_31 - 1},
                    {"mode": "exact", "value": 1.5},
                    {"mode": "exact", "value": True},
                    {"mode": "range", "min_value": _MIN_31 - 1, "max_value": 0},
                    {"mode": "range", "min_value": 0, "max_value": _MAX_31 + 1},
                ):
                    code, err = self.call("trainer/scan", {"target": "native:123", "action": "first",
                                                           "value_type": kind, **bad})
                    self.assertEqual(code, 400, (kind, bad, err))
            execute.assert_not_called()

        # Non-native slot must reject ruby_fixnum and v8_smi.
        for kind in ("ruby_fixnum", "v8_smi"):
            code, err = self.call("trainer/scan", {"target": "live", "action": "first", "mode": "exact",
                                                   "value_type": kind, "value": 100})
            self.assertEqual(code, 400, err)
            self.assertEqual(err.get("error"), "unsupported_scan_mode")

    def test_scan_lab_routes_support_encoded_ints(self):
        code, res = self.call("scan/session", {"target": "native:123", "mode": "exact",
                                               "value_type": "ruby_fixnum", "value": 100}, reader=True)
        self.assertEqual(code, 200, res)
        self.assertEqual([(c["path"], c["value"]) for c in res["candidates"]], [("0x1000:ruby_fixnum", 100)])

        self.memory[0:4] = _pack_fixnum(125)
        code, nxt = self.call("scan/filter", {"target": "native:123", "action": "next", "mode": "increased"}, reader=True)
        self.assertEqual(code, 200, nxt)
        self.assertEqual(nxt["candidates"][0]["value"], 125)

        code, unk = self.call("scan/session", {"target": "native:123", "mode": "unknown", "value_type": "v8_smi"}, reader=True)
        self.assertEqual(code, 200, unk)
        paths = [c["path"] for c in unk["candidates"]]
        self.assertIn("0x1008:v8_smi", paths)
        self.assertNotIn("0x100c:v8_smi", paths)

        code, err = self.call("scan/session", {"target": "native:123", "mode": "exact",
                                               "value_type": "ruby_fixnum", "value": _MAX_31 + 1}, reader=True)
        self.assertEqual(code, 400, err)

    def test_trainer_write_and_ct_routes_support_encoded_ints(self):
        arm = self.arm("native:123")

        # trainer/write/mutate auto-appends :ruby_fixnum / :v8_smi and rejects mismatches & bad tags
        code, res = self.call("trainer/write/mutate", {
            "target": "native:123", "path": "0x1000", "value": 333, "value_type": "ruby_fixnum",
        }, arm=arm)
        self.assertEqual(code, 200, res)
        self.assertEqual(res["before"], 100)
        self.assertEqual(res["after"], 333)
        self.assertEqual(bytes(self.memory[0:4]), _pack_fixnum(333))

        code, res2 = self.call("trainer/write/mutate", {
            "target": "native:123", "path": "0x1008:v8_smi", "value": -444, "value_type": "v8_smi",
        }, arm=arm)
        self.assertEqual(code, 200, res2)
        self.assertEqual(bytes(self.memory[8:12]), _pack_smi(-444))

        # Mismatched suffix rejected
        code, err = self.call("trainer/write/mutate", {
            "target": "native:123", "path": "0x1000:i32", "value": 1, "value_type": "ruby_fixnum",
        }, arm=arm)
        self.assertEqual((code, err.get("error")), (400, "value_type_mismatch"))

        # Mutate against non-Fixnum (even) address rejected and bytes untouched
        code, err = self.call("trainer/write/mutate", {
            "target": "native:123", "path": "0x1004", "value": 1, "value_type": "ruby_fixnum",
        }, arm=arm)
        self.assertEqual(code, 400, err)
        self.assertEqual(struct.unpack("<i", self.memory[4:8])[0], 0x00000004)

        # CT table CRUD + bind + apply-entry with ruby_fixnum and v8_smi
        table_body = {
            "app_name": "rpg_test",
            "groups": ["Stats"],
            "entries": [
                {"entry_id": "gold", "path": "0x1000", "alias": "Gold", "group": "Stats", "value_type": "ruby_fixnum"},
                {"entry_id": "bad_ptr", "path": "0x1004:ruby_fixnum", "alias": "Ptr", "group": "Stats", "value_type": "ruby_fixnum"},
                {"entry_id": "mp", "path": "rpg.exe+0x8", "alias": "MP", "group": "Stats", "value_type": "v8_smi"},
            ],
        }
        code, saved = self.call("ct/tables", table_body)
        self.assertEqual(code, 200, saved)

        # Suffix conflict rejected in CT save
        bad_ct = {**table_body, "entries": [{"entry_id": "x", "path": "0x1000:i32", "value_type": "ruby_fixnum"}]}
        self.assertEqual(self.call("ct/tables", bad_ct)[0], 400)

        code, bound = self.call("ct/bind", {"app_name": "rpg_test", "target": "native:123"}, reader=True)
        self.assertEqual(code, 200, bound)
        by_id = {e["entry_id"]: e for e in bound["entries"]}
        self.assertEqual((by_id["gold"]["resolved"], by_id["gold"]["value"], by_id["gold"]["path"]),
                         (True, 333, "0x1000:ruby_fixnum"))
        self.assertEqual((by_id["bad_ptr"]["resolved"], by_id["bad_ptr"]["status"]), (False, "unresolved"))
        self.assertEqual((by_id["mp"]["resolved"], by_id["mp"]["value"], by_id["mp"]["path"]),
                         (True, -444, "rpg.exe+0x8:v8_smi"))

        # apply-entry dry_run + commit
        code, dry = self.call("ct/apply-entry", {
            "target": "native:123", "action": "mutate", "path": "0x1000:ruby_fixnum",
            "value": 888, "value_type": "ruby_fixnum", "dry_run": True,
        }, arm=arm)
        self.assertEqual(code, 200, dry)
        self.assertEqual((dry["before"], dry["after"]), (333, 888))
        self.assertEqual(bytes(self.memory[0:4]), _pack_fixnum(333))

        code, applied = self.call("ct/apply-entry", {
            "target": "native:123", "action": "mutate", "path": "0x1000:ruby_fixnum",
            "value": 888, "value_type": "ruby_fixnum",
        }, arm=arm)
        self.assertEqual(code, 200, applied)
        self.assertEqual(bytes(self.memory[0:4]), _pack_fixnum(888))

    def test_frontend_assets_csp_plugin_count_and_dom_dropdowns(self):
        # Gate: 18 optional plugins and 15 nav panels unchanged.
        self.assertEqual(len(_BUILTIN_UI_PLUGINS), 18)
        panels = {p["id"] for p in self.ui.manifest()["plugins"] if p.get("kind") == "panel"} - {"daemon", "evidence"}
        self.assertEqual(len(panels), 15)

        root = Path(__file__).resolve().parents[1] / "jizaihou/bridges/ui_assets/plugins"
        for filename in ("scan_lab.js", "trainer.js", "ct_table.js"):
            src = (root / filename).read_text(encoding="utf-8")
            self.assertIn("ruby_fixnum", src, filename)
            self.assertIn("v8_smi", src, filename)
            self.assertNotRegex(
                src,
                r"innerHTML|\bstyle\s*=|setAttribute\(['\"]style|\beval\s*\(|new Function|data:|blob:|#[0-9a-fA-F]{3,8}\b",
                filename,
            )

        node = shutil.which("node")
        if node is None:
            return
        script = r'''
import assert from 'node:assert/strict';
import {pathToFileURL} from 'node:url';
class Element {
  constructor(tag) { this.tagName=tag; this.children=[]; this.value=''; this.checked=false; this.disabled=false; this.dataset={}; this._text=''; this.classList={add(){},remove(){}}; }
  set textContent(v) { this._text=String(v); this.children=[]; }
  get textContent() { return this._text+this.children.map(n=>n.textContent).join(''); }
  append(...nodes) { for(const n of nodes) { this.children.push(n); if(this.tagName==='select'&&this.children.length===1) this.value=n.value; } }
  prepend(...nodes) { this.children.unshift(...nodes); }
  replaceChildren(...nodes) { this.children=[]; this._text=''; this.append(...nodes); }
  setAttribute(k,v) { assert.notEqual(k,'style'); this[k]=v; }
}
globalThis.document={createElement:tag=>new Element(tag),getElementById:()=>true};
globalThis.Option=class extends Element { constructor(text,value) { super('option'); this.textContent=text; this.value=value; } };
const all=root=>[root,...root.children.flatMap(all)];
const flush=async()=>{ for(let i=0;i<6;i++) await new Promise(r=>setImmediate(r)); };

// 1. scan_lab.js dropdown contains ruby_fixnum and v8_smi
{
  const {activate}=await import(pathToFileURL(process.argv[2]+'/scan_lab.js').href);
  const panels=new Map();
  const ctx={manifest:{auth_role:'admin',read_only:false,plugins:[]},registerPanel:(id,p)=>panels.set(id,p),
    target:{get:()=>'native:123',onChange:()=>()=>{}},api:async()=>({})};
  activate(ctx); const host=new Element('main'), dispose=panels.get('scan_lab').mount(ctx,host);
  const vt=all(host).find(n=>n['aria-label']==='value_type');
  const vals=vt.children.map(o=>o.value);
  assert(vals.includes('ruby_fixnum') && vals.includes('v8_smi'));
  dispose();
}

// 2. ct_table.js row value_type dropdown contains ruby_fixnum and v8_smi
{
  const {activate}=await import(pathToFileURL(process.argv[2]+'/ct_table.js').href);
  const panels=new Map();
  const ctx={manifest:{auth_role:'admin',read_only:false,plugins:[]},registerPanel:(id,p)=>panels.set(id,p),
    registerCommand:()=>()=>{},target:{get:()=>'native:123',onChange:()=>()=>{}},
    api:async path=>{
      if(path.endsWith('/ct/tables?limit=200')) return {tables:[{app_name:'rpg'}]};
      if(path.includes('/ct/table?')) return {table:{entries:[{entry_id:'gold',path:'0x1000:ruby_fixnum',value_type:'ruby_fixnum'}],groups:[]}};
      return {};
    }};
  activate(ctx); const host=new Element('main'), dispose=panels.get('ct_table').mount(ctx,host);
  await flush();
  const vt=all(host).find(n=>n['aria-label']==='value_type');
  const vals=vt.children.map(o=>o.value);
  assert(vals.includes('ruby_fixnum') && vals.includes('v8_smi'));
  assert.equal(vt.value,'ruby_fixnum');
  dispose();
}

// 3. trainer.js enables ruby_fixnum/v8_smi on native slot and disables + resets on non-native slot
{
  const {activate}=await import(pathToFileURL(process.argv[2]+'/trainer.js').href);
  const panels=new Map(), targetListeners=new Set(); let current='native:123';
  const ctx={manifest:{auth_role:'read_only',read_only:true,plugins:[]},
    registerPanel:(id,p)=>panels.set(id,p), registerPopout:()=>{},
    target:{get:()=>current,set:v=>{current=v;targetListeners.forEach(fn=>fn(v));},onChange:fn=>{targetListeners.add(fn);return()=>{targetListeners.delete(fn);};}},
    subscribeSSE:()=>()=>{},
    api:async path=>{
      if(path.includes('/slots')) return {slots:[
        {slot_id:'native:123',slot_type:'native',inspect_only:true},
        {slot_id:'live',slot_type:'live',inspect_only:true},
      ]};
      if(path.includes('/watches')) return {watches:[]};
      if(path.includes('/processes')) return {processes:[]};
      return {};
    }};
  activate(ctx); const host=new Element('main'), dispose=panels.get('trainer').mount(ctx,host);
  await flush();
  const vt=all(host).find(n=>n['aria-label']==='值类型');
  const opt=v=>vt.children.find(o=>o.value===v);
  assert(opt('ruby_fixnum') && opt('v8_smi'));
  assert.equal(opt('ruby_fixnum').disabled, false);
  assert.equal(opt('v8_smi').disabled, false);
  vt.value='ruby_fixnum';
  ctx.target.set('live');
  await flush();
  assert.equal(opt('ruby_fixnum').disabled, true);
  assert.equal(opt('v8_smi').disabled, true);
  assert.equal(vt.value, 'i32');
  dispose();
}
'''
        proc = subprocess.run(
            [node, "--input-type=module", "-", str(root)],
            input=script,
            text=True,
            encoding="utf-8",
            capture_output=True,
            timeout=10,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)


if __name__ == "__main__":
    unittest.main()
