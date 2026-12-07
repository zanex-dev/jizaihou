"""Unit tests for StateFreezerEngine, LiveStateSlot freeze/watch, JRP rules, discovery.resolve, and TaintGate."""

from __future__ import annotations

import tempfile
import time
import unittest
from pathlib import Path

from jizaihou.core.contracts import ActionIntent, OriginTrust
from jizaihou.protocol.discovery import SlotAnnouncement, SlotDiscoveryRegistry
from jizaihou.protocol.jrp import (
    JrpLoopbackClient,
    JrpSlotServer,
    Tier0RealityProtocolDriver,
)
from jizaihou.security.taint_gate import TaintPolicyGate
from jizaihou.state import (
    FreezeRule,
    LiveStateSlot,
    ObjectAddressError,
    ReadOnlyAddressError,
    StateFreezerEngine,
    WatchTriggerRule,
)


class _DummyPlayer:
    def __init__(self, hp: int = 100, mp: int = 50) -> None:
        self.hp = hp
        self.mp = mp
        self.heals = 0

    def heal(self, amount: int = 25) -> int:
        self.hp += amount
        self.heals += 1
        return self.hp


class TestStateFreezer(unittest.TestCase):
    def test_fixed_freeze_and_unfreeze_and_undo_preservation(self) -> None:
        state = {"player": {"hp": 100, "gold": 50}}
        slot = LiveStateSlot("game-1", state, app_name="demo")
        try:
            # User performs a normal mutation first
            slot.mutate(path="player.gold", value=200)
            self.assertEqual(slot.inspect("player.gold")["value"], 200)

            # Freeze hp at 999
            res = slot.freeze("player.hp", value=999, interval_ms=10, rule_id="lock_hp")
            self.assertTrue(res["ok"])
            self.assertEqual(res["rule"]["rule_id"], "lock_hp")
            self.assertEqual(state["player"]["hp"], 999)

            # Simulate game engine reducing hp externally
            state["player"]["hp"] = 10
            deadline = time.monotonic() + 1.0
            while state["player"]["hp"] != 999 and time.monotonic() < deadline:
                time.sleep(0.01)
            self.assertEqual(state["player"]["hp"], 999)

            # Undo must revert user's gold mutation, NOT the freezer's hp restoration
            undo_res = slot.undo()
            self.assertTrue(undo_res["ok"])
            self.assertEqual(state["player"]["gold"], 50)

            # Unfreeze stops locking
            unfrz = slot.unfreeze("lock_hp")
            self.assertEqual(unfrz["count"], 1)
            state["player"]["hp"] = 42
            time.sleep(0.05)
            self.assertEqual(state["player"]["hp"], 42)
        finally:
            slot.close()

    def test_clamp_freeze_min_and_max(self) -> None:
        state = {"speed": 50}
        slot = LiveStateSlot("clamp-1", state)
        try:
            res = slot.freeze("speed", min_value=10, max_value=100, interval_ms=10)
            self.assertEqual(res["rule"]["mode"], "clamp")

            state["speed"] = 5
            deadline = time.monotonic() + 1.0
            while state["speed"] != 10 and time.monotonic() < deadline:
                time.sleep(0.01)
            self.assertEqual(state["speed"], 10)

            state["speed"] = 250
            deadline = time.monotonic() + 1.0
            while state["speed"] != 100 and time.monotonic() < deadline:
                time.sleep(0.01)
            self.assertEqual(state["speed"], 100)

            # Value within range stays untouched
            state["speed"] = 66
            time.sleep(0.05)
            self.assertEqual(state["speed"], 66)
        finally:
            slot.close()

    def test_freeze_rejects_readonly_and_private_segments(self) -> None:
        state = {"score": 10, "_secret": 1}
        slot = LiveStateSlot(
            "sec-1",
            state,
            table={"score": {"path": "score", "readonly": True}},
        )
        try:
            with self.assertRaises(ReadOnlyAddressError):
                slot.freeze("score", value=999)
            with self.assertRaises(ObjectAddressError):
                slot.freeze("_secret", value=0)
        finally:
            slot.close()

    def test_watch_lt_cooldown_and_max_triggers(self) -> None:
        state = {"hp": 100}
        slot = LiveStateSlot("watch-1", state)
        try:
            res = slot.watch(
                "hp",
                "lt",
                30,
                action_path="hp",
                action_value=100,
                interval_ms=10,
                cooldown_sec=0.08,
                max_triggers=2,
                rule_id="auto_heal",
            )
            self.assertTrue(res["ok"])

            # First drop -> should heal to 100
            state["hp"] = 20
            deadline = time.monotonic() + 1.0
            while state["hp"] != 100 and time.monotonic() < deadline:
                time.sleep(0.01)
            self.assertEqual(state["hp"], 100)

            # Drop immediately during cooldown -> should not trigger immediately
            state["hp"] = 15
            time.sleep(0.02)
            self.assertEqual(state["hp"], 15)

            # Wait for cooldown to expire -> second trigger fires
            deadline = time.monotonic() + 1.0
            while state["hp"] != 100 and time.monotonic() < deadline:
                time.sleep(0.01)
            self.assertEqual(state["hp"], 100)

            # Third drop -> max_triggers=2 exhausted, should NOT heal
            time.sleep(0.1)
            state["hp"] = 10
            time.sleep(0.06)
            self.assertEqual(state["hp"], 10)

            rules = slot.list_rules()
            self.assertEqual(rules["watches"][0]["trigger_count"], 2)
            self.assertFalse(rules["watches"][0]["active"])
        finally:
            slot.close()

    def test_watch_eq_command_and_unwatch(self) -> None:
        player = _DummyPlayer(hp=50)
        slot = LiveStateSlot("watch-cmd", {"player": player})
        try:
            res = slot.watch(
                "player.hp",
                "eq",
                50,
                action_path="player",
                action_command="heal",
                action_args={"amount": 30},
                interval_ms=10,
                max_triggers=1,
                rule_id="cmd_heal",
            )
            self.assertTrue(res["ok"])
            deadline = time.monotonic() + 1.0
            while player.hp != 80 and time.monotonic() < deadline:
                time.sleep(0.01)
            self.assertEqual(player.hp, 80)
            self.assertEqual(player.heals, 1)

            unw = slot.unwatch("cmd_heal")
            self.assertIsNotNone(unw["removed"])
            self.assertEqual(len(slot.list_rules()["watches"]), 0)
        finally:
            slot.close()

    def test_jrp_freeze_watch_rules_and_server_stop(self) -> None:
        state = {"hp": 100, "mp": 50}
        slot = LiveStateSlot("jrp-frz", state, app_name="jrp_demo")
        server = JrpSlotServer(slot, auth_token="tok-123")
        client = JrpLoopbackClient()
        try:
            server.start()
            endpoint = server.endpoint
            frz = client.freeze(endpoint, "hp", value=500, interval_ms=10, rule_id="r1", auth_token="tok-123")
            self.assertTrue(frz["ok"])
            self.assertEqual(state["hp"], 500)

            wch = client.watch(
                endpoint,
                "mp",
                "lt",
                10,
                action_path="mp",
                action_value=50,
                interval_ms=10,
                rule_id="w1",
                auth_token="tok-123",
            )
            self.assertTrue(wch["ok"])

            rules = client.rules(endpoint, auth_token="tok-123")
            self.assertEqual(len(rules["freezes"]), 1)
            self.assertEqual(len(rules["watches"]), 1)

            state["mp"] = 5
            deadline = time.monotonic() + 1.0
            while state["mp"] != 50 and time.monotonic() < deadline:
                time.sleep(0.01)
            self.assertEqual(state["mp"], 50)

            client.unwatch(endpoint, "w1", auth_token="tok-123")
            client.unfreeze(endpoint, "r1", auth_token="tok-123")
            rules_after = client.rules(endpoint, auth_token="tok-123")
            self.assertEqual(len(rules_after["freezes"]), 0)
            self.assertEqual(len(rules_after["watches"]), 0)
        finally:
            server.stop()
        # Server.stop() must have closed the slot's freezer thread
        self.assertFalse(slot.freezer.is_running)

    def test_tier0_driver_local_rules(self) -> None:
        state = {"val": 1}
        slot = LiveStateSlot("drv-1", state)
        driver = Tier0RealityProtocolDriver(slots={"drv-1": slot})
        try:
            r1 = driver.execute(
                ActionIntent(
                    intent_id="i1",
                    domain="state",
                    operation="state_freeze",
                    target="drv-1",
                    params={"path": "val", "value": 77, "interval_ms": 10, "rule_id": "f1"},
                )
            )
            self.assertTrue(r1.ok)
            self.assertEqual(state["val"], 77)

            r2 = driver.execute(
                ActionIntent(intent_id="i2", domain="state", operation="state_rules", target="drv-1", params={})
            )
            self.assertTrue(r2.ok)
            self.assertEqual(len(r2.output["freezes"]), 1)

            r3 = driver.execute(
                ActionIntent(
                    intent_id="i3",
                    domain="state",
                    operation="state_unfreeze",
                    target="drv-1",
                    params={"rule_id": "f1"},
                )
            )
            self.assertTrue(r3.ok)
        finally:
            slot.close()

    def test_discovery_resolve_returns_announcement(self) -> None:
        import os

        with tempfile.TemporaryDirectory() as tmp:
            reg = SlotDiscoveryRegistry(Path(tmp))
            reg.announce(
                slot_id="slot-abc",
                app_name="my-game",
                endpoint="127.0.0.1:45678",
                pid=os.getpid(),
            )
            found_by_id = reg.resolve("slot-abc")
            self.assertIsNotNone(found_by_id)
            assert found_by_id is not None
            self.assertEqual(found_by_id.endpoint, "127.0.0.1:45678")

            found_by_app = reg.resolve("my-game")
            self.assertIsNotNone(found_by_app)
            assert found_by_app is not None
            self.assertEqual(found_by_app.slot_id, "slot-abc")

            self.assertIsNone(reg.resolve("nonexistent"))

    def test_taint_gate_blocks_tainted_freezer_operations(self) -> None:
        gate = TaintPolicyGate()
        for op in ("state_freeze", "state_unfreeze", "state_watch", "state_unwatch"):
            intent = ActionIntent(
                intent_id=f"t-{op}",
                domain="state",
                operation=op,
                target="game-1",
                params={"path": "player.hp", "value": 999},
                origin_trust=OriginTrust.UNTRUSTED_EXTERNAL,
            )
            decision = gate.evaluate(intent)
            self.assertFalse(decision.allowed, f"Expected TaintPolicyGate to block tainted {op}")


if __name__ == "__main__":
    unittest.main()
