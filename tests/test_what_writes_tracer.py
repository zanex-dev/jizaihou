"""Unit tests for PEP 669 sys.monitoring WhatWritesTracer and LiveStateSlot integration."""

from __future__ import annotations

import sys
import time
import unittest

from jizaihou.analyzer.trainer_table import BaseCommandEntry
from jizaihou.state import (
    DistilledCommandCandidate,
    LiveStateSlot,
    TracedCallEvent,
    VALID_COMMAND_EFFECTS,
    WhatWritesTracer,
)


class _Player:
    def __init__(self, hp: int = 100, gold: int = 50) -> None:
        self.hp = hp
        self.gold = gold

    def take_damage(self, amount: int) -> int:
        self.hp -= amount
        return self.hp

    def add_gold(self, delta: int) -> int:
        self.gold += delta
        return self.gold

    def read_only_check(self) -> int:
        return self.hp + self.gold


class _GameWorld:
    def __init__(self) -> None:
        self.player = _Player()
        self.score = 0

    def add_score(self, points: int) -> int:
        self.score += points
        return self.score


class _MountedBank:
    def __init__(self, balance: int = 1000) -> None:
        self.balance = balance

    def deposit(self, amount: int) -> int:
        self.balance += amount
        return self.balance


class TestWhatWritesTracer(unittest.TestCase):
    def test_valid_command_effects_contains_memory_only_and_external_io(self) -> None:
        self.assertIn("memory_only", VALID_COMMAND_EFFECTS)
        self.assertIn("external_io", VALID_COMMAND_EFFECTS)
        self.assertIn("pure", VALID_COMMAND_EFFECTS)

    def test_live_slot_trace_captures_writes_and_distills_commands(self) -> None:
        world = _GameWorld()
        bank = _MountedBank()
        slot = LiveStateSlot("game", world, app_name="demo")
        slot._heap_mounts["bank"] = bank

        try:
            started = slot.trace_start(
                watch_paths=["root.player.hp", "root.score", "heap.bank.balance"],
                duration_sec=5.0,
            )
            self.assertTrue(started["active"])
            self.assertEqual(started["backend"], "sys.monitoring")
            tool_id = started["tool_id"]
            self.assertIsNotNone(tool_id)

            # Trigger business mutations and a read-only call
            world.player.take_damage(15)
            world.add_score(250)
            bank.deposit(500)
            world.player.read_only_check()

            report = slot.trace_stop()
            self.assertFalse(report["active"])
            self.assertEqual(report["backend"], "sys.monitoring")

            # Verify Tool ID was freed cleanly
            self.assertIsNone(sys.monitoring.get_tool(tool_id))

            # Verify mutated paths and what_wrote attribution
            self.assertIn("root.player.hp", report["mutated_paths"])
            self.assertIn("root.score", report["mutated_paths"])
            self.assertIn("heap.bank.balance", report["mutated_paths"])

            hp_writers = report["what_wrote"]["root.player.hp"]
            self.assertTrue(
                any(w["call_path"] == "root.player.take_damage" for w in hp_writers),
                f"Expected root.player.take_damage in {hp_writers}",
            )
            bank_writers = report["what_wrote"]["heap.bank.balance"]
            self.assertTrue(
                any(w["call_path"] == "heap.bank.deposit" for w in bank_writers),
                f"Expected heap.bank.deposit in {bank_writers}",
            )

            # Verify distilled commands match BaseCommandEntry contract with effect='memory_only'
            distilled = report["distilled_commands"]
            call_paths = {c["call_path"] for c in distilled}
            self.assertIn("root.player.take_damage", call_paths)
            self.assertIn("root.add_score", call_paths)
            self.assertIn("heap.bank.deposit", call_paths)
            self.assertNotIn("root.player.read_only_check", call_paths)

            for cmd_dict in distilled:
                self.assertEqual(cmd_dict["effect"], "memory_only")
                entry = BaseCommandEntry.from_dict(cmd_dict)
                self.assertEqual(entry.effect, "memory_only")
        finally:
            slot.close()

    def test_auto_shallow_scalar_watch_paths_and_module_filter(self) -> None:
        world = _GameWorld()
        tracer = WhatWritesTracer()
        try:
            started = tracer.start(world, module_filter="nonexistent_module_xyz")
            self.assertTrue(len(started["watch_paths"]) > 0)
            self.assertIn("root.score", started["watch_paths"])
            world.add_score(10)
            report = tracer.stop()
            self.assertEqual(report["events"], [])
            self.assertEqual(report["mutated_paths"], [])
        finally:
            tracer.close()

    def test_max_events_auto_stop_releases_tool_id(self) -> None:
        world = _GameWorld()
        tracer = WhatWritesTracer()
        try:
            started = tracer.start(world, watch_paths=["root.score"], max_events=2)
            tool_id = started["tool_id"]
            for _ in range(5):
                world.add_score(1)
            self.assertFalse(tracer.is_active)
            if tool_id is not None:
                self.assertIsNone(sys.monitoring.get_tool(tool_id))
            report = tracer.stop()
            self.assertLessEqual(len(report["events"]), 2)
        finally:
            tracer.close()

    def test_duration_timeout_auto_stop_releases_tool_id(self) -> None:
        world = _GameWorld()
        tracer = WhatWritesTracer()
        try:
            started = tracer.start(world, watch_paths=["root.score"], duration_sec=0.15)
            tool_id = started["tool_id"]
            time.sleep(0.35)
            self.assertFalse(tracer.is_active)
            if tool_id is not None:
                self.assertIsNone(sys.monitoring.get_tool(tool_id))
        finally:
            tracer.close()

    def test_fallback_to_setprofile_when_all_tool_ids_busy(self) -> None:
        monitoring = sys.monitoring
        acquired: list[int] = []
        for tid in range(6):
            try:
                monitoring.use_tool_id(tid, f"test_occupy_{tid}")
                acquired.append(tid)
            except ValueError:
                pass

        world = _GameWorld()
        tracer = WhatWritesTracer()
        try:
            started = tracer.start(world, watch_paths=["root.score"])
            self.assertEqual(started["backend"], "sys.setprofile")
            self.assertIsNone(started["tool_id"])
            world.add_score(42)
            report = tracer.stop()
            self.assertEqual(report["backend"], "sys.setprofile")
            self.assertIn("root.score", report["mutated_paths"])
            self.assertIsNone(sys.getprofile())
        finally:
            tracer.close()
            for tid in acquired:
                try:
                    monitoring.free_tool_id(tid)
                except ValueError:
                    pass

    def test_slot_close_stops_active_tracer(self) -> None:
        world = _GameWorld()
        slot = LiveStateSlot("close_test", world)
        started = slot.trace_start(watch_paths=["root.score"], duration_sec=10.0)
        tool_id = started["tool_id"]
        self.assertTrue(slot._tracer.is_active)
        slot.close()
        self.assertFalse(slot._tracer.is_active)
        if tool_id is not None:
            self.assertIsNone(sys.monitoring.get_tool(tool_id))

    def test_dataclass_exports(self) -> None:
        ev = TracedCallEvent(
            call_path="root.add_score",
            func_name="add_score",
            qualname="_GameWorld.add_score",
            module=__name__,
            source_file=__file__,
            lineno=1,
            args={"points": 10},
            mutated_paths=("root.score",),
            mutations={"root.score": {"before": 0, "after": 10}},
        )
        self.assertEqual(ev.to_dict()["call_path"], "root.add_score")
        cand = DistilledCommandCandidate(
            name="add_score",
            call_path="root.add_score",
            category="mutate",
            params_schema={"type": "object", "properties": {"points": {"type": "integer"}}},
            source_file=__file__,
            lineno=1,
        )
        self.assertEqual(cand.to_dict()["effect"], "memory_only")


if __name__ == "__main__":
    unittest.main()
