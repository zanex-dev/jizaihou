"""Tests for GC heap radar, CE-style differential scanner, safe command dry-run, and on_mutated hooks."""

from __future__ import annotations

import json
import threading
import unittest
from dataclasses import dataclass

from jizaihou.state import (
    HeapInstanceMatch,
    HeapScannerEngine,
    LiveStateSlot,
    ObjectAddressError,
    ReadOnlyAddressError,
    ScanCandidate,
    VALID_COMMAND_EFFECTS,
)


class _HiddenBossEntity:
    """An object intentionally NOT attached to slot.root, reachable only via GC heap."""

    def __init__(self, hp: int, shield: float, tag: str = "boss") -> None:
        self.hp = hp
        self.shield = shield
        self.tag = tag
        self._secret = 9999


@dataclass
class _PanelWidget:
    opacity: float = 1.0
    refresh_count: int = 0

    def repaint(self) -> str:
        self.refresh_count += 1
        return f"repainted:{self.refresh_count}"


class _LockedService:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.calls: list[str] = []
        self.counter = 0

    def dangerous_io(self, path: str, retries: int = 1) -> str:
        self.calls.append(f"io:{path}:{retries}")
        self.counter += 1
        return "written"

    def pure_step(self, delta: int) -> int:
        self.calls.append(f"pure:{delta}")
        self.counter += delta
        return self.counter


class _PureCalc:
    def __init__(self, value: int = 10) -> None:
        self.value = value

    def add(self, delta: int) -> int:
        self.value += delta
        return self.value


class TestHeapScannerAndPreflight(unittest.TestCase):
    def test_find_hidden_heap_instances_and_mount_access(self) -> None:
        hidden = _HiddenBossEntity(hp=500, shield=120.5, tag="omega")
        slot = LiveStateSlot("slot-heap", {"hero": {"hp": 100}})

        res = slot.find_heap_instances(
            "_HiddenBossEntity",
            mount_prefix="boss_",
            max_results=10,
        )
        self.assertGreaterEqual(res["count"], 1)
        matched = [m for m in res["matches"] if m["obj_id"] == id(hidden)]
        self.assertEqual(len(matched), 1)
        alias = matched[0]["mount_alias"]
        self.assertTrue(alias.startswith("boss_"))
        self.assertEqual(matched[0]["mount_path"], f"heap.{alias}")

        # Inspect via heap.<alias> and @<alias>
        self.assertEqual(slot.inspect(f"heap.{alias}.hp")["value"], 500)
        self.assertEqual(slot.inspect(f"@{alias}.tag")["value"], "omega")

        # Mutate + undo/redo on mounted heap instance
        mut = slot.mutate(path=f"@{alias}.hp", value=1)
        self.assertEqual(hidden.hp, 1)
        self.assertEqual(mut["diff"], {"before": 500, "after": 1})
        slot.undo()
        self.assertEqual(hidden.hp, 500)
        slot.redo()
        self.assertEqual(hidden.hp, 1)
        json.dumps(res)

    def test_ce_style_differential_scanner_locks_hidden_and_root_values(self) -> None:
        hidden = _HiddenBossEntity(hp=100, shield=50.0)
        # Create a cyclic container and private fields to ensure scanner skips them safely
        cyclic: dict[str, object] = {"gold": 100, "hp_dummy": 100, "_hidden": 100}
        cyclic["self_ref"] = cyclic
        root = {"player": cyclic}
        slot = LiveStateSlot("slot-scan", root)

        # First scan: value=100 across root + hidden heap class
        first = slot.scan_first(
            value=100,
            value_type="int",
            include_heap_class="_HiddenBossEntity",
            mount_prefix="radar_",
        )
        paths = {c["path"] for c in first["candidates"]}
        self.assertIn("player.gold", paths)
        self.assertIn("player.hp_dummy", paths)
        self.assertNotIn("player._hidden", paths)
        heap_hp_paths = [p for p in paths if p.startswith("heap.radar_") and p.endswith(".hp")]
        self.assertTrue(heap_hp_paths)

        # Mutate only hidden.hp (decreased) and player.gold (increased)
        hidden.hp = 85
        cyclic["gold"] = 150

        dec = slot.scan_next("decreased")
        dec_paths = {c["path"] for c in dec["candidates"]}
        self.assertTrue(any(p.endswith(".hp") for p in dec_paths))
        self.assertNotIn("player.gold", dec_paths)
        self.assertNotIn("player.hp_dummy", dec_paths)

        # Unchanged check
        unch = slot.scan_next("unchanged")
        self.assertEqual(unch["count"], dec["count"])

        # Exact check
        hidden.hp = 42
        exact = slot.scan_next("exact", value=42)
        self.assertGreaterEqual(exact["count"], 1)
        self.assertTrue(all(c["value"] == 42 for c in exact["candidates"]))

        # Reset
        reset_res = slot.scan_reset()
        self.assertEqual(reset_res["remaining"], 0)
        self.assertGreaterEqual(reset_res["cleared"], 1)

    def test_inspect_many_batches_values_and_errors(self) -> None:
        hidden = _HiddenBossEntity(hp=77, shield=10.0)
        slot = LiveStateSlot("slot-many", {"a": 1, "b": {"c": "ok"}})
        slot.mount_heap_object("target", hidden)

        res = slot.inspect_many(["a", "b.c", "@target.hp", "missing.path"])
        self.assertEqual(res["values"]["a"], 1)
        self.assertEqual(res["values"]["b.c"], "ok")
        self.assertEqual(res["values"]["@target.hp"], 77)
        self.assertIn("missing.path", res["errors"])
        json.dumps(res)

    def test_command_dry_run_preflight_behavior(self) -> None:
        self.assertIn("pure", VALID_COMMAND_EFFECTS)
        self.assertIn("io", VALID_COMMAND_EFFECTS)
        svc = _LockedService()
        ro_slot = LiveStateSlot(
            "slot-ro-cmd",
            {"svc": svc},
            table={"addresses": [{"name": "ro_svc", "address": "svc", "writable": False}]},
        )
        with self.assertRaises(ReadOnlyAddressError):
            ro_slot.mutate(path="svc", command="dangerous_io", args={"path": "x"}, dry_run=True)
        self.assertEqual(svc.calls, [])

        slot = LiveStateSlot("slot-preflight", {"svc": svc, "calc": _PureCalc(10)})

        # 1. Default effect (undeclared -> unsafe): zero invocation
        res = slot.mutate(
            path="svc",
            command="dangerous_io",
            args={"path": "/tmp/a.txt", "retries": 2},
            dry_run=True,
        )
        self.assertTrue(res["dry_run"])
        self.assertTrue(res["preflight_only"])
        self.assertEqual(res["effect"], "unsafe")
        self.assertIsNone(res["result"])
        self.assertEqual(res["diff"]["before"], res["diff"]["after"])
        self.assertEqual(svc.calls, [])

        # 2. Invalid signature raises TypeError without invoking
        with self.assertRaises(TypeError):
            slot.mutate(
                path="svc",
                command="dangerous_io",
                args={"bad_kwarg": 123},
                dry_run=True,
            )
        self.assertEqual(svc.calls, [])

        # 3. Non-callable target raises ObjectAddressError
        with self.assertRaises(ObjectAddressError):
            slot.mutate(path="svc", command="counter", dry_run=True)

        # 4. effect="pure" on un-deepcopyable object (contains threading.Lock):
        #    MUST NOT fallback to in-place execution!
        res_locked_pure = slot.mutate(
            path="svc",
            command="pure_step",
            args={"delta": 5},
            dry_run=True,
            effect="pure",
        )
        self.assertTrue(res_locked_pure["dry_run"])
        self.assertTrue(res_locked_pure["preflight_only"])
        self.assertEqual(res_locked_pure["effect"], "pure")
        self.assertIsNone(res_locked_pure["result"])
        self.assertEqual(svc.calls, [])
        self.assertEqual(svc.counter, 0)

        # 5. effect="pure" on deepcopyable root: runs on clone, zero pollution
        pure_slot = LiveStateSlot("slot-pure", {"calc": _PureCalc(10)})
        res_pure = pure_slot.mutate(
            path="calc",
            command="add",
            args={"delta": 7},
            dry_run=True,
            effect="pure",
        )
        self.assertTrue(res_pure["dry_run"])
        self.assertFalse(res_pure["preflight_only"])
        self.assertEqual(res_pure["result"], 17)
        self.assertEqual(res_pure["diff"]["before"]["value"], 10)
        self.assertEqual(res_pure["diff"]["after"]["value"], 17)
        self.assertEqual(pure_slot.inspect("calc.value")["value"], 10)

    def test_on_mutated_triggers_parent_or_root_refresh_hooks(self) -> None:
        global_refreshes: list[str] = []

        class _App:
            def __init__(self) -> None:
                self.panel = _PanelWidget(opacity=1.0)
                self.theme = "dark"

            def sync_all(self) -> str:
                global_refreshes.append(self.theme)
                return "synced"

        app = _App()
        table = {
            "addresses": [
                {
                    "name": "panel_opacity",
                    "address": "panel.opacity",
                    "on_mutated": "repaint",
                },
                {
                    "name": "app_theme",
                    "address": "theme",
                    "on_mutated": "sync_all",
                },
            ]
        }
        slot = LiveStateSlot("slot-hook", app, table=table)

        # dry_run must NOT trigger on_mutated
        slot.mutate(path="@panel_opacity", value=0.5, dry_run=True)
        self.assertEqual(app.panel.refresh_count, 0)

        # Real mutate triggers parent's repaint()
        res1 = slot.mutate(path="@panel_opacity", value=0.5)
        self.assertEqual(app.panel.refresh_count, 1)
        self.assertEqual(res1["on_mutated"][0]["hook"], "repaint")
        self.assertEqual(res1["on_mutated"][0]["target"], "parent")
        self.assertEqual(res1["on_mutated"][0]["result"], "repainted:1")

        # Real mutate triggers root's sync_all()
        res2 = slot.mutate(path="theme", value="light")
        self.assertEqual(global_refreshes, ["light"])
        self.assertEqual(res2["on_mutated"][0]["hook"], "sync_all")
        self.assertEqual(res2["on_mutated"][0]["result"], "synced")

    def test_dispatch_hook_wraps_new_scanner_and_inspect_many_methods(self) -> None:
        calls: list[str] = []

        def _hook(fn):
            calls.append("hit")
            return fn()

        slot = LiveStateSlot("slot-disp", {"x": 10}, dispatch_hook=_hook)
        slot.inspect_many(["x"])
        slot.find_heap_instances("_HiddenBossEntity")
        slot.scan_first(value=10)
        slot.scan_next("unchanged")
        slot.scan_reset()
        self.assertEqual(len(calls), 5)


if __name__ == "__main__":
    unittest.main()
