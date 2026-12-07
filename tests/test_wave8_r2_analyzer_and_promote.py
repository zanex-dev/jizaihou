from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import tempfile
import unittest

from jizaihou.analyzer import (
    AsyncDeepMiner,
    BaseCommandEntry,
    JizaiTrainerTable,
    PolyglotScanner,
    QuickTableBuilder,
    StateAddressEntry,
    export_jct_bundle,
    load_jct_bundle,
    rebind_bundle_to_slot,
    rebind_bundle_to_table,
    strip_comments_and_strings,
)
from jizaihou.backends import MockWindowCanvasBackend
from jizaihou.engine import JizaiEngine
from jizaihou.protocol.jrp import JrpSlotServer
from jizaihou.state.live_slot import LiveStateSlot


class TestWave8R2AnalyzerAndPromote(unittest.TestCase):
    def test_live_slot_describe_path_never_triggers_property_or_leaks_callable(self) -> None:
        trap_calls: list[int] = []

        class Player:
            def __init__(self) -> None:
                self.hp = 100

            @property
            def trap(self) -> int:
                trap_calls.append(1)
                raise AssertionError("property getter must not be evaluated")

            def heal(self, amount: int, source: str = "potion") -> int:
                return amount

        slot = LiveStateSlot("r2-slot", {"player": Player()})
        self.addCleanup(slot.close)

        desc = slot.describe_path("player")
        self.assertEqual(trap_calls, [])
        self.assertEqual(desc["slot_id"], "r2-slot")
        json.dumps(desc)  # must be purely JSON-safe without raw callables

        by_name = {c["name"]: c for c in desc["children"]}
        self.assertIn("hp", by_name)
        self.assertFalse(by_name["hp"]["callable"])
        self.assertFalse(by_name["hp"]["is_property"])
        self.assertIn("trap", by_name)
        self.assertTrue(by_name["trap"]["is_property"])
        self.assertFalse(by_name["trap"]["callable"])
        self.assertIn("heal", by_name)
        self.assertTrue(by_name["heal"]["callable"])
        self.assertEqual(by_name["heal"]["param_names"], ["amount", "source"])

        trap_desc = slot.describe_path("player.trap")
        self.assertEqual(trap_calls, [])
        self.assertTrue(trap_desc["is_property"])
        self.assertFalse(trap_desc["callable"])

        heal_desc = slot.describe_path("player.heal")
        self.assertTrue(heal_desc["callable"])
        self.assertEqual(heal_desc["signature"]["param_names"], ["amount", "source"])
        json.dumps(heal_desc)

    def test_polyglot_lexer_allman_multiline_and_reports(self) -> None:
        rust_src = (
            'let raw = r#"pub struct Fake { pub fake_hp: i32 } /* not end */ "#;\n'
            '/* outer /* nested */ still comment pub struct Fake2 {} */\n'
            'pub struct RealState {\n'
            '    pub hp: i32,\n'
            '}\n'
        )
        cleaned_rust = strip_comments_and_strings(rust_src, language="rust")
        self.assertNotIn("Fake", cleaned_rust)
        self.assertIn("RealState", cleaned_rust)

        cpp_src = (
            'const char* s = R"RAW(class FakeCpp { public: int fake; };)RAW";\n'
            "class Player\n"
            "{\n"
            "public:\n"
            "    int hp;\n"
            "    void Heal(\n"
            "        int amount,\n"
            "        bool critical\n"
            "    )\n"
            "    {\n"
            "    }\n"
            "};\n"
        )
        cs_src = (
            'var s = @"fake ""quote"" public class FakeCs { public int bad; }";\n'
            'var s2 = $@"fake {1} public class FakeCs2 {{}}";\n'
            "public class Actor\n"
            "{\n"
            "    public int Mp { get; set; }\n"
            "    public void SetMp(\n"
            "        int value\n"
            "    )\n"
            "    {\n"
            "    }\n"
            "}\n"
        )
        ts_src = (
            'const re = /foo"bar\\/baz/gi;\n'
            "const stray = 'unclosed\n"
            "const ratio = a / b;\n"
            "class HudState {\n"
            "    hp: number;\n"
            "}\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "state.rs").write_text(rust_src, encoding="utf-8")
            (root / "player.cpp").write_text(cpp_src, encoding="utf-8")
            (root / "actor.cs").write_text(cs_src, encoding="utf-8")
            (root / "hud.ts").write_text(ts_src, encoding="utf-8")
            (root / "bad.ts").write_bytes(b"\xff\xfe\xfd")
            (root / "big.ts").write_text("class Big { hp: number; }\n" * 20, encoding="utf-8")

            scanner = PolyglotScanner()
            rust_addrs, _ = scanner.scan_file(root / "state.rs", rel_posix="state.rs")
            self.assertEqual([a[1].address for a in rust_addrs], ["state.RealState.hp"])

            cpp_addrs, cpp_cmds = scanner.scan_file(root / "player.cpp", rel_posix="player.cpp")
            self.assertEqual([a[1].address for a in cpp_addrs], ["player.Player.hp"])
            self.assertEqual([c[1].call_path for c in cpp_cmds], ["player.Player.Heal"])
            self.assertEqual(
                list(cpp_cmds[0][1].params_schema["properties"].keys()),
                ["amount", "critical"],
            )

            cs_addrs, cs_cmds = scanner.scan_file(root / "actor.cs", rel_posix="actor.cs")
            self.assertEqual([a[1].address for a in cs_addrs], ["actor.Actor.Mp"])
            self.assertEqual([c[1].call_path for c in cs_cmds], ["actor.Actor.SetMp"])
            self.assertEqual(list(cs_cmds[0][1].params_schema["properties"].keys()), ["value"])

            ts_addrs, _ = scanner.scan_file(root / "hud.ts", rel_posix="hud.ts")
            self.assertEqual([a[1].address for a in ts_addrs], ["hud.HudState.hp"])

            bad_report = scanner.scan_file_report(root / "bad.ts", rel_posix="bad.ts")
            self.assertTrue(bad_report["warnings"])

            big_report = scanner.scan_file_report(
                root / "big.ts", rel_posix="big.ts", max_file_bytes=64
            )
            self.assertTrue(big_report["warnings"])
            self.assertTrue(big_report["truncated"])

            repo_report = scanner.scan_repo_report(
                root, max_files=3, max_file_bytes=4096, max_entries=2
            )
            self.assertTrue(repo_report["truncated"])
            self.assertLessEqual(
                len(repo_report["addresses"]) + len(repo_report["commands"]), 2
            )

    def test_trainer_init_shallow_report_and_miner_bounded_callback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "unit.py").write_text(
                "class Unit:\n"
                "    def __init__(self, flag: bool = True) -> None:\n"
                "        self.hp = 10\n"
                "        if flag:\n"
                "            self.mp = 20\n"
                "        def _helper(other):\n"
                "            self.inner_hp = 99\n"
                "        class Nested:\n"
                "            def __init__(self) -> None:\n"
                "                self.nested_hp = 88\n",
                encoding="utf-8",
            )
            (root / "broken.py").write_text("def broken(:\n    pass\n", encoding="utf-8")

            report = QuickTableBuilder().build_base_table_report(root)
            addrs = {a.address for a in report["table"].addresses}
            self.assertIn("unit.Unit.hp", addrs)
            self.assertIn("unit.Unit.mp", addrs)
            self.assertNotIn("unit.Unit.inner_hp", addrs)
            self.assertNotIn("unit.Unit.nested_hp", addrs)
            self.assertTrue(
                any("broken.py" in str(w.get("file", "")) for w in report["warnings"])
            )

            miner = AsyncDeepMiner(max_completed_jobs=3)
            job_ids = []
            for _ in range(5):
                jid = miner.submit_dig_job(root, "hp")
                miner.wait_job(jid, timeout=5.0)
                job_ids.append(jid)
            with self.assertRaises(KeyError):
                miner.get_job(job_ids[0])
            self.assertEqual(miner.get_job(job_ids[-1]).status, "completed")

            def _boom(_job) -> None:
                raise RuntimeError("cb boom")

            cb_jid = miner.submit_dig_job(root, "hp", callback=_boom)
            cb_job = miner.wait_job(cb_jid, timeout=5.0)
            self.assertEqual(cb_job.status, "completed")
            self.assertIn("cb boom", str(cb_job.callback_error or ""))
            cb_report = miner.get_job_report(cb_jid)
            self.assertIn("cb boom", str(cb_report.get("callback_error") or ""))

    def test_jct_bundle_uses_describe_path_handles_splits_and_param_checks(self) -> None:
        jct_path = (
            Path(__file__).resolve().parents[1] / "jizaihou" / "analyzer" / "jct_bundle.py"
        )
        jct_source = jct_path.read_text(encoding="utf-8")
        for forbidden in ("_run_in_dispatch", "_resolver", "_resolve_target_root"):
            self.assertNotIn(forbidden, jct_source)

        trap_calls: list[int] = []

        class PlayerStats:
            def __init__(self) -> None:
                self.hp = 100
                self.mp = 50

            @property
            def trap(self) -> int:
                trap_calls.append(1)
                raise AssertionError("getter must not run")

        class PlayerCombat:
            def __init__(self) -> None:
                self.gold = 250

            def heal(self, amount: int, source: str = "potion") -> int:
                return amount

            def bad_cmd(self, unrelated: int) -> int:
                return unrelated

        src_table = JizaiTrainerTable(
            app_name="demo",
            root_hint="demo",
            addresses=(
                StateAddressEntry("old.Player.hp", "field", "p.py", 1, writable=False),
                StateAddressEntry("old.Player.mp", "field", "p.py", 2, writable=True),
                StateAddressEntry("old.Player.gold", "field", "p.py", 3, writable=True),
            ),
            commands=(
                BaseCommandEntry(
                    "heal",
                    "old.Player.heal",
                    "mutate",
                    {"properties": {"amount": {"type": "int"}, "source": {"type": "str"}}},
                    "p.py",
                    10,
                    effect="memory_only",
                ),
                BaseCommandEntry(
                    "bad_cmd",
                    "old.Player.bad_cmd",
                    "mutate",
                    {"properties": {"expected_param": {"type": "int"}}},
                    "p.py",
                    15,
                    effect="pure",
                ),
            ),
        )
        bundle = load_jct_bundle(export_jct_bundle(src_table))

        slot = LiveStateSlot(
            "split",
            {"world": {"PlayerStats": PlayerStats(), "PlayerCombat": PlayerCombat()}},
        )
        self.addCleanup(slot.close)

        rebound_slot_tbl, slot_report = rebind_bundle_to_slot(
            bundle, slot, min_confidence=0.55
        )
        self.assertEqual(trap_calls, [])
        self.assertIn("world.PlayerCombat.heal", [c.call_path for c in rebound_slot_tbl.commands])
        self.assertIn("old.Player.bad_cmd", slot_report.unresolved)

        target_tbl = JizaiTrainerTable(
            app_name="demo",
            root_hint="demo_v2",
            addresses=(
                StateAddressEntry("v2.Player.hp", "field", "p.py", 1, writable=True),
                StateAddressEntry("v2.Player.mp", "field", "p.py", 2, writable=True),
                StateAddressEntry("v2.Player.gold", "field", "p.py", 3, writable=True),
                StateAddressEntry("v2.Enemy.armor", "field", "e.py", 4, writable=True),
            ),
            commands=(
                BaseCommandEntry(
                    "heal",
                    "v2.Player.heal",
                    "mutate",
                    {"properties": {"amount": {"type": "int"}, "source": {"type": "str"}}},
                    "p.py",
                    10,
                    effect="pure",
                ),
                BaseCommandEntry(
                    "bad_cmd",
                    "v2.Player.bad_cmd",
                    "mutate",
                    {"properties": {"unrelated": {"type": "int"}}},
                    "p.py",
                    15,
                    effect="pure",
                ),
                BaseCommandEntry(
                    "rage",
                    "v2.Enemy.rage",
                    "mutate",
                    {"properties": {}},
                    "e.py",
                    20,
                    effect="external_io",
                ),
            ),
        )
        rebound_tbl, tbl_report = rebind_bundle_to_table(
            bundle, target_tbl, min_confidence=0.55, preserve_unmatched_target=True
        )
        self.assertIn("v2.Enemy.armor", tbl_report.unmatched_target_addresses)
        self.assertIn("v2.Enemy.rage", tbl_report.unmatched_target_commands)
        self.assertIn("v2.Enemy.armor", [a.address for a in rebound_tbl.addresses])
        self.assertIn("v2.Enemy.rage", [c.call_path for c in rebound_tbl.commands])
        self.assertIn("old.Player.bad_cmd", tbl_report.unresolved)
        self.assertTrue(any("writable=" in m.reason for m in tbl_report.matches if m.entry_type == "address"))
        self.assertTrue(any("effect=" in m.reason for m in tbl_report.matches if m.entry_type == "command"))

    def test_promote_scanned_address_preserves_aliases_diag_concurrency_and_remote(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            backend = MockWindowCanvasBackend()
            with JizaiEngine(
                home=tmp, load_plugins=False, capture_backend=backend, input_backend=backend
            ) as engine:
                engine.register_state_slot("world", {"player": {"hp": 42, "mp": 99}})

                res1 = engine.promote_scanned_address("world", "player.hp", name="hp_alias_1")
                res2 = engine.promote_scanned_address("world", "player.hp", name="hp_alias_2")
                self.assertTrue(res1["probe_diagnostic"]["ok"])
                self.assertEqual(res2["total_addresses"], 2)

                cached = engine.kernel.storage.get_trainer_table("world")
                saved_names = {a["address"] for a in cached["table"]["addresses"]}
                self.assertEqual(saved_names, {"hp_alias_1", "hp_alias_2"})

                miss = engine.promote_scanned_address(
                    "missing_target", "player.hp", name="miss_alias"
                )
                self.assertFalse(miss["probe_diagnostic"]["ok"])
                self.assertTrue(miss["probe_diagnostic"]["error"])

                def _worker(idx: int) -> dict:
                    return engine.promote_scanned_address(
                        "world", "player.mp", name=f"mp_alias_{idx}"
                    )

                with ThreadPoolExecutor(max_workers=4) as pool:
                    list(pool.map(_worker, range(8)))
                cached_after = engine.kernel.storage.get_trainer_table("world")
                after_names = {a["address"] for a in cached_after["table"]["addresses"]}
                for idx in range(8):
                    self.assertIn(f"mp_alias_{idx}", after_names)

                ro_slot = LiveStateSlot("ro-remote", {"player": {"hp": 55}})
                ro_srv = JrpSlotServer(ro_slot, access_mode="inspect_only", auth_token="tok")
                ro_srv.start()
                self.addCleanup(ro_srv.stop)
                self.addCleanup(ro_slot.close)
                ro_promo = engine.promote_scanned_address(
                    "ro_remote",
                    "player.hp",
                    name="ro_hp",
                    endpoint=ro_srv.endpoint,
                    auth_token="tok",
                )
                self.assertFalse(ro_promo["registered_remote"])
                self.assertTrue(ro_promo["remote_error"])

                rw_slot = LiveStateSlot("rw-remote", {"player": {"hp": 77}})
                rw_srv = JrpSlotServer(rw_slot, access_mode="mutable", auth_token="tok")
                rw_srv.start()
                self.addCleanup(rw_srv.stop)
                self.addCleanup(rw_slot.close)
                rw_promo = engine.promote_scanned_address(
                    "rw_remote",
                    "player.hp",
                    name="rw_hp",
                    endpoint=rw_srv.endpoint,
                    auth_token="tok",
                )
                self.assertTrue(rw_promo["registered_remote"])
                self.assertIsNone(rw_promo["remote_error"])
                self.assertEqual(rw_slot.inspect("@rw_hp")["value"], 77)
