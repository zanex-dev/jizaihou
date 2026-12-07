from __future__ import annotations

import copy
import json
import tempfile
import unittest
from pathlib import Path
from typing import Any, Sequence

from jizaihou.analyzer import (
    BaseCommandEntry,
    EntryStructuralFingerprint,
    JCT_FORMAT_VERSION,
    JctBundle,
    JizaiTrainerTable,
    RebindMatch,
    RebindReport,
    StateAddressEntry,
    export_jct_bundle,
    load_jct_bundle,
    rebind_bundle_to_slot,
    rebind_bundle_to_table,
)


def _sample_v1_table() -> JizaiTrainerTable:
    return JizaiTrainerTable(
        app_name="demo_rpg",
        root_hint=r"C:\DemoApp\secret_workspace\demo_rpg",
        version=2,
        languages=("python",),
        repo_fingerprint="fp-v1-abc",
        addresses=(
            StateAddressEntry(
                address="app.Player.hp",
                kind="field",
                source_file=r"C:\DemoApp\secret_workspace\demo_rpg\app\player.py",
                lineno=18,
                writable=False,
                summary="Player health points",
                language="python",
                runtime_hint=r"loaded from C:\DemoApp\secret_workspace\demo_rpg\app\player.py",
                on_mutated="emit_hp_changed",
            ),
            StateAddressEntry(
                address="app.Player.mp",
                kind="field",
                source_file=r"C:\DemoApp\secret_workspace\demo_rpg\app\player.py",
                lineno=19,
                writable=True,
                summary="Player mana points",
                language="python",
                on_mutated="emit_mp_changed",
            ),
            StateAddressEntry(
                address="app.Player.gold",
                kind="field",
                source_file=r"C:\DemoApp\secret_workspace\demo_rpg\app\player.py",
                lineno=20,
                writable=True,
                summary="Player gold",
                language="python",
            ),
            StateAddressEntry(
                address="app.LegacyVault.obsolete_flag",
                kind="field",
                source_file="/opt/demo_workspace/demo_rpg/legacy/vault.py",
                lineno=42,
                writable=True,
                summary="Removed in v2",
                language="python",
            ),
        ),
        commands=(
            BaseCommandEntry(
                name="heal",
                call_path="app.Player.heal",
                category="mutate",
                params_schema={
                    "type": "object",
                    "properties": {"amount": {"type": "integer"}, "source": {"type": "string"}},
                },
                source_file=r"C:\DemoApp\secret_workspace\demo_rpg\app\player.py",
                lineno=55,
                summary="Restore player HP",
                language="python",
                effect="memory_only",
            ),
            BaseCommandEntry(
                name="legacy_reset",
                call_path="app.LegacyVault.reset",
                category="mutate",
                params_schema={"type": "object", "properties": {"force": {"type": "boolean"}}},
                source_file="/opt/demo_workspace/demo_rpg/legacy/vault.py",
                lineno=77,
                summary="Legacy reset",
                language="python",
                effect="external_io",
            ),
        ),
    )


def _sample_v2_refactored_table() -> JizaiTrainerTable:
    """Simulates a minor version refactor: directory moved + extra nesting added."""
    return JizaiTrainerTable(
        app_name="demo_rpg",
        root_hint="demo_rpg_v2",
        version=3,
        languages=("python",),
        repo_fingerprint="fp-v2-def",
        addresses=(
            StateAddressEntry(
                address="core.world.entities.Player.hp",
                kind="field",
                source_file="core/world/entities/player.py",
                lineno=101,
                writable=True,  # should be overridden by bundle's writable=False
                summary="",
                language="python",
                on_mutated="",
            ),
            StateAddressEntry(
                address="core.world.entities.Player.mp",
                kind="field",
                source_file="core/world/entities/player.py",
                lineno=102,
                writable=True,
                summary="",
                language="python",
            ),
            StateAddressEntry(
                address="core.world.entities.Player.gold",
                kind="field",
                source_file="core/world/entities/player.py",
                lineno=103,
                writable=True,
                summary="",
                language="python",
            ),
            StateAddressEntry(
                address="core.world.Enemy.armor",
                kind="field",
                source_file="core/world/enemy.py",
                lineno=12,
                writable=True,
                summary="Enemy armor",
                language="python",
            ),
        ),
        commands=(
            BaseCommandEntry(
                name="heal",
                call_path="core.world.entities.Player.heal",
                category="mutate",
                params_schema={
                    "type": "object",
                    "properties": {"amount": {"type": "integer"}, "source": {"type": "string"}},
                },
                source_file="core/world/entities/player.py",
                lineno=145,
                summary="",
                language="python",
                effect="external_io",  # L10: stricter target effect must never be downgraded by bundle's memory_only
            ),
        ),
    )


class _MockLiveSlot:
    def __init__(self, tree: dict[str, Any]) -> None:
        self._tree = tree

    def _resolve(self, path: str) -> Any:
        if path in {"", "."}:
            return self._tree
        cur: Any = self._tree
        for part in path.split("."):
            if isinstance(cur, dict) and part in cur:
                cur = cur[part]
            else:
                raise KeyError(f"path not found: {path}")
        return cur

    def inspect(self, path: str = ".") -> dict[str, Any]:
        return {"slot_id": "mock", "rev": 1, "path": path, "value": self._resolve(path)}

    def inspect_many(self, paths: Sequence[str]) -> dict[str, Any]:
        values: dict[str, Any] = {}
        errors: dict[str, str] = {}
        for p in paths:
            try:
                values[p] = self._resolve(p)
            except Exception as exc:
                errors[p] = str(exc)
        return {"slot_id": "mock", "rev": 1, "values": values, "errors": errors}


class TestJctBundleAndRebind(unittest.TestCase):
    def test_export_sanitizes_paths_and_roundtrips_file(self) -> None:
        table = _sample_v1_table()
        with tempfile.TemporaryDirectory() as tmpdir:
            out_file = Path(tmpdir) / "demo_rpg.jct.json"
            exported = export_jct_bundle(
                table,
                out_file,
                author="tester",
                notes="v1 snapshot",
            )
            self.assertEqual(exported["format_version"], JCT_FORMAT_VERSION)
            self.assertTrue(out_file.is_file())

            raw_text = out_file.read_text(encoding="utf-8")
            self.assertNotIn("repo_root", raw_text)
            self.assertNotIn(r"C:\DemoApp\secret_workspace", raw_text)
            self.assertNotIn("C:/DemoApp/secret_workspace", raw_text)
            self.assertNotIn("/opt/demo_workspace", raw_text)

            loaded = load_jct_bundle(out_file, verify_checksum=True)
            self.assertIsInstance(loaded, JctBundle)
            self.assertEqual(loaded.format_version, JCT_FORMAT_VERSION)
            self.assertEqual(loaded.author, "tester")
            self.assertEqual(loaded.notes, "v1 snapshot")
            self.assertEqual(loaded.table.root_hint, "demo_rpg")
            self.assertEqual(loaded.table.addresses[0].source_file, "app/player.py")

            hp_fp = loaded.address_fingerprints["app.Player.hp"]
            self.assertIsInstance(hp_fp, EntryStructuralFingerprint)
            self.assertEqual(hp_fp.owner_class, "Player")
            self.assertEqual(hp_fp.leaf_name, "hp")
            self.assertEqual(hp_fp.sibling_fields, ("gold", "mp"))
            self.assertEqual(hp_fp.sibling_methods, ("heal",))

            heal_fp = loaded.command_fingerprints["app.Player.heal"]
            self.assertEqual(heal_fp.param_names, ("amount", "source"))
            self.assertEqual(heal_fp.owner_class, "Player")
            self.assertEqual(heal_fp.leaf_name, "heal")

    def test_tampered_bundle_is_rejected_by_checksum(self) -> None:
        table = _sample_v1_table()
        exported = export_jct_bundle(table, author="tester")
        tampered = copy.deepcopy(exported)
        tampered["table"]["addresses"][0]["writable"] = True

        with self.assertRaises(ValueError):
            load_jct_bundle(tampered, verify_checksum=True)

        # Explicitly disabling checksum verification allows inspection
        loaded_unchecked = load_jct_bundle(tampered, verify_checksum=False)
        self.assertTrue(loaded_unchecked.table.addresses[0].writable)

    def test_fuzzy_rebind_to_refactored_table_preserves_metadata_and_reports_unresolved(self) -> None:
        bundle = load_jct_bundle(export_jct_bundle(_sample_v1_table()))
        v2_table = _sample_v2_refactored_table()

        rebound_table, report = rebind_bundle_to_table(bundle, v2_table, min_confidence=0.65)
        self.assertIsInstance(report, RebindReport)
        self.assertEqual(report.exact_count, 0)
        self.assertEqual(report.fuzzy_count, 4)  # hp, mp, gold + heal
        self.assertEqual(report.unresolved_count, 2)  # obsolete_flag + legacy_reset
        self.assertIn("app.LegacyVault.obsolete_flag", report.unresolved)
        self.assertIn("app.LegacyVault.reset", report.unresolved)

        addr_by_path = {a.address: a for a in rebound_table.addresses}
        self.assertIn("core.world.entities.Player.hp", addr_by_path)
        hp_entry = addr_by_path["core.world.entities.Player.hp"]
        self.assertFalse(hp_entry.writable)
        self.assertEqual(hp_entry.on_mutated, "emit_hp_changed")
        self.assertEqual(hp_entry.summary, "Player health points")
        self.assertEqual(hp_entry.source_file, "core/world/entities/player.py")
        self.assertEqual(hp_entry.lineno, 101)

        cmd_by_path = {c.call_path: c for c in rebound_table.commands}
        self.assertIn("core.world.entities.Player.heal", cmd_by_path)
        heal_entry = cmd_by_path["core.world.entities.Player.heal"]
        self.assertEqual(heal_entry.effect, "external_io")
        self.assertEqual(heal_entry.summary, "Restore player HP")

        for m in report.matches:
            self.assertIsInstance(m, RebindMatch)
            self.assertEqual(m.strategy, "fuzzy_structural")
            self.assertGreaterEqual(m.confidence, 0.65)

    def test_exact_rebind_has_confidence_one(self) -> None:
        v1 = _sample_v1_table()
        bundle = load_jct_bundle(export_jct_bundle(v1))
        rebound_table, report = rebind_bundle_to_table(bundle, v1)
        self.assertEqual(report.exact_count, len(v1.addresses) + len(v1.commands))
        self.assertEqual(report.fuzzy_count, 0)
        self.assertEqual(report.unresolved_count, 0)
        self.assertEqual(len(rebound_table.addresses), len(v1.addresses))
        for m in report.matches:
            self.assertEqual(m.confidence, 1.0)
            self.assertEqual(m.strategy, "exact")

    def test_rebind_bundle_to_live_slot(self) -> None:
        bundle = load_jct_bundle(export_jct_bundle(_sample_v1_table()))
        slot = _MockLiveSlot(
            {
                "world": {
                    "entities": {
                        "Player": {
                            "hp": 100,
                            "mp": 50,
                            "gold": 250,
                            "heal": lambda amount=0, source="": None,
                        }
                    }
                }
            }
        )
        rebound_table, report = rebind_bundle_to_slot(bundle, slot, min_confidence=0.65)
        addr_map = {a.address: a for a in rebound_table.addresses}
        self.assertIn("world.entities.Player.hp", addr_map)
        self.assertFalse(addr_map["world.entities.Player.hp"].writable)
        self.assertEqual(addr_map["world.entities.Player.hp"].on_mutated, "emit_hp_changed")
        self.assertIn("app.LegacyVault.obsolete_flag", report.unresolved)

        cmd_map = {c.call_path: c for c in rebound_table.commands}
        self.assertIn("world.entities.Player.heal", cmd_map)
        self.assertEqual(cmd_map["world.entities.Player.heal"].effect, "memory_only")


if __name__ == "__main__":
    unittest.main()
