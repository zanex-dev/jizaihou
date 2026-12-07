"""Synergy unit tests for Rasen 0-token jrp_state probe and Shinobu copilot bridge."""

from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock
from typing import Any, Callable

from jizaihou.bridges import JizaiRasenPlugin, JizaiShinobuPlugin, make_jrp_state_probe
from jizaihou.bridges.rasen import create_plugin as create_rasen_plugin
from jizaihou.bridges.shinobu import create_plugin as create_shinobu_plugin
from jizaihou.protocol import mount_reality_slot


@dataclass
class _DuckPin:
    predicate: dict[str, Any]


@dataclass
class _DuckIntent:
    intent_id: str
    pin: _DuckPin


class _DuckSandbox:
    def __init__(self) -> None:
        self.probes: dict[str, tuple[Callable[[Any], dict[str, Any]], bool]] = {}

    def register_probe(
        self,
        name: str,
        fn: Callable[[Any], dict[str, Any]],
        *,
        read_only: bool = False,
    ) -> None:
        self.probes[name] = (fn, bool(read_only))


class _DuckHookBus:
    def __init__(self) -> None:
        self.handlers: dict[str, list[Callable[..., Any]]] = {}

    def register(self, event: str, fn: Callable[..., Any]) -> None:
        self.handlers.setdefault(event, []).append(fn)

    def emit(self, event: str, payload: Any = None) -> list[Any]:
        return [fn(payload) for fn in self.handlers.get(event, ())]


class _DuckRasenKernel:
    def __init__(self) -> None:
        self.hooks = _DuckHookBus()


class _DuckSensorRegistry:
    def __init__(self) -> None:
        self.sensors: list[dict[str, Any]] = []

    def register_sensor(self, sensor: dict[str, Any]) -> None:
        self.sensors.append(sensor)


class TestRasenAndShinobuSynergy(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name) / "jizai_home"

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_rasen_plugin_hook_attach_and_jrp_state_probe_dedup(self) -> None:
        state = {"hero": {"hp": 100, "mana": 50}, "phase": "idle"}

        plugin = create_rasen_plugin(timeout=2.0)
        self.assertIsInstance(plugin, JizaiRasenPlugin)
        self.assertEqual(plugin.name, "jizaihou")

        kernel = _DuckRasenKernel()
        plugin.register_hooks(kernel)
        sandbox = _DuckSandbox()
        kernel.hooks.emit("rasen.sandbox.attach", sandbox)

        self.assertIn("jrp_state", sandbox.probes)
        probe_fn, is_read_only = sandbox.probes["jrp_state"]
        self.assertTrue(is_read_only)

        with mount_reality_slot(state, app_name="arena_demo", port=0, access_mode="inspect_only") as srv:
            ep = srv.endpoint
            low_hp_intent = _DuckIntent(
                intent_id="intent_low_hp",
                pin=_DuckPin(
                    predicate={
                        "endpoint": ep,
                        "path": "hero.hp",
                        "op": "lt",
                        "threshold": 30,
                    }
                ),
            )

            # 1) Condition not met (hp=100 >= 30)
            r1 = probe_fn(low_hp_intent)
            self.assertFalse(r1["has_delta"])
            self.assertEqual(r1["voi"], 0.0)
            self.assertEqual(r1["facts"]["value"], 100)
            self.assertTrue(r1["facts"]["read_only"])

            # 2) Condition met (hp=20 < 30) -> triggers once
            state["hero"]["hp"] = 20
            r2 = probe_fn(low_hp_intent)
            self.assertTrue(r2["has_delta"])
            self.assertGreater(r2["voi"], 0.0)
            self.assertEqual(r2["facts"]["value"], 20)
            self.assertIn("hero.hp", r2["summary"])

            # 3) Duplicate suppression when state unchanged
            r3 = probe_fn(low_hp_intent)
            self.assertFalse(r3["has_delta"])
            self.assertEqual(r3["voi"], 0.0)

            # 4) Further drop while still < 30 -> new state triggers again
            state["hero"]["hp"] = 10
            r4 = probe_fn(low_hp_intent)
            self.assertTrue(r4["has_delta"])
            self.assertEqual(r4["facts"]["value"], 10)

            # 5) Multi-path changed op
            watch_intent = _DuckIntent(
                intent_id="intent_watch_multi",
                pin=_DuckPin(
                    predicate={
                        "target": ep,
                        "paths": ["hero.mana", "phase"],
                        "op": "changed",
                    }
                ),
            )
            w1 = probe_fn(watch_intent)
            self.assertFalse(w1["has_delta"])  # baseline capture

            state["phase"] = "combat"
            w2 = probe_fn(watch_intent)
            self.assertTrue(w2["has_delta"])
            self.assertEqual(w2["facts"]["values"]["phase"], "combat")

            w3 = probe_fn(watch_intent)
            self.assertFalse(w3["has_delta"])  # deduped

    def test_rasen_probe_blocks_non_loopback_endpoint(self) -> None:
        probe_fn = make_jrp_state_probe(timeout=1.0)
        bad_intent = _DuckIntent(
            intent_id="intent_ssrf",
            pin=_DuckPin(
                predicate={
                    "endpoint": "192.168.1.99:42000",
                    "path": "secret",
                    "op": "changed",
                }
            ),
        )
        res = probe_fn(bad_intent)
        self.assertFalse(res["has_delta"])
        self.assertEqual(res["voi"], 0.0)
        self.assertIn("error", res["facts"])

    def test_shinobu_copilot_snapshot_trailing_injection_zero_l0_pollution(self) -> None:
        plugin = create_shinobu_plugin(home=self.home)
        self.assertIsInstance(plugin, JizaiShinobuPlugin)
        try:
            app_state = {"canvas": {"opacity": 0.75, "layer": "ink"}, "dirty": True}
            plugin.engine.register_state_slot("paint_slot", app_state, app_name="paint_studio")

            snap = plugin.build_copilot_snapshot(
                app_name="paint_studio",
                paths=("canvas.opacity", "dirty"),
                max_slots=3,
            )
            self.assertTrue(snap["read_only"])
            self.assertEqual(snap["slot_count"], 1)
            self.assertEqual(snap["slots"][0]["state"]["canvas.opacity"], 0.75)
            self.assertIn("paint_studio", snap["text"])

            l0_system = {"role": "system", "content": "L0_IMMUTABLE_SYSTEM_PROMPT"}
            user_msg = {"role": "user", "content": "Check current opacity"}
            original_messages = [l0_system, user_msg]

            injected = plugin.inject_trailing_copilot_context(
                original_messages,
                app_name="paint_studio",
                paths=("canvas.opacity",),
                max_slots=2,
            )
            # Original list untouched
            self.assertEqual(len(original_messages), 2)
            # Trailing append only
            self.assertEqual(len(injected), 3)
            # L0 system message untouched (zero L0 pollution)
            self.assertEqual(injected[0], {"role": "system", "content": "L0_IMMUTABLE_SYSTEM_PROMPT"})
            self.assertEqual(injected[1], {"role": "user", "content": "Check current opacity"})
            self.assertEqual(injected[2]["role"], "user")
            self.assertIn("canvas.opacity", injected[2]["content"])
            self.assertTrue(injected[2]["metadata"]["read_only"])

            # Non-matching app_name does not append empty noise
            no_match = plugin.inject_trailing_copilot_context(
                original_messages,
                app_name="nonexistent_app",
            )
            self.assertEqual(len(no_match), 2)
            self.assertEqual(no_match[0], l0_system)

            # Sensor registration
            sensor_reg = _DuckSensorRegistry()
            sensors = plugin.register_sensors(sensor_reg)
            self.assertEqual(len(sensors), 1)
            self.assertEqual(len(sensor_reg.sensors), 1)
            self.assertTrue(sensor_reg.sensors[0]["read_only"])
            collected = sensor_reg.sensors[0]["collect"](app_name="paint_studio", paths=("dirty",))
            self.assertEqual(collected["slots"][0]["state"]["dirty"], True)
        finally:
            plugin.close()

    def test_shinobu_plugin_named_sensor_and_lazy_kernel_home_isolation(self) -> None:
        class _HostKernelLike:
            def __init__(self, home: Path) -> None:
                self.home = home
                self.tools: dict[str, Any] = {}
                self.sensors: dict[str, Any] = {}

            def register_tool(self, tool: Any, *, replace: bool = True) -> None:
                self.tools[tool.name] = tool

            def register_sensor(self, name: str, sensor: Any, *, replace: bool = True) -> None:
                self.sensors[name] = sensor

            def register_sensors(self, sensors: dict[str, Any], *, replace: bool = True) -> None:
                for key, sensor in sensors.items():
                    self.register_sensor(str(key), sensor, replace=replace)

        kernel_home = Path(self.tmp.name) / "shinobu_host"
        host = _HostKernelLike(kernel_home)
        with mock.patch.dict(os.environ, {"JIZAIHOU_HOME": ""}, clear=False):
            plugin = create_shinobu_plugin()
            try:
                self.assertEqual(plugin.register_tools(host), [])
                self.assertGreaterEqual(len(host.tools), 25)
                self.assertFalse((kernel_home / "jizaihou" / "jizaihou.db").exists())

                returned = plugin.register_sensors(host)
                self.assertIsInstance(returned, dict)
                self.assertIn("jizai_copilot_snapshot", returned)
                host.register_sensors(returned)
                self.assertIn("jizai_copilot_snapshot", host.sensors)
                self.assertTrue(host.sensors["jizai_copilot_snapshot"]["read_only"])

                snapshot = host.sensors["jizai_copilot_snapshot"]["collect"]()
                self.assertTrue(snapshot["read_only"])
                self.assertEqual(
                    plugin.engine.kernel.storage.db_path,
                    (kernel_home / "jizaihou" / "jizaihou.db").resolve(),
                )
            finally:
                plugin.close()


if __name__ == "__main__":
    unittest.main()
