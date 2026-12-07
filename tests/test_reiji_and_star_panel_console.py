"""Unit tests for JizaiReijiPlugin and JizaiStarPanelPlugin console upgrades."""

from __future__ import annotations

import ast
import tempfile
import unittest
from pathlib import Path
from typing import Any

from jizaihou.bridges.reiji import JizaiReijiPlugin, create_plugin as create_reiji_plugin
from jizaihou.bridges.star_panel import (
    JizaiStarPanelPlugin,
    create_plugin as create_star_panel_plugin,
)


class _FakeReijiKernel:
    def __init__(self) -> None:
        self.cli: dict[str, tuple[Any, str]] = {}
        self.hooks: dict[str, Any] = {}

    def register_cli(self, name: str, handler: Any, *, help_text: str = "") -> None:
        self.cli[name] = (handler, help_text)

    def register_hook(self, event_name: str, handler: Any) -> None:
        self.hooks[event_name] = handler


class _FakeMemoryEngine:
    def __init__(self, *, mode: str = "hybrid") -> None:
        self.mode = mode
        self.turns: list[dict[str, Any]] = []

    def append_turn(
        self,
        *,
        role: str,
        content: str,
        domain: str = "proj",
        tags: tuple[str, ...] = (),
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        entry = {
            "role": role,
            "content": content,
            "domain": domain,
            "tags": list(tags),
            "metadata": metadata or {},
        }
        self.turns.append(entry)
        return entry

    def hybrid_recall(
        self,
        *,
        query: str,
        domain: str = "proj",
        tags: tuple[str, ...] = (),
        top_k: int = 3,
    ) -> list[dict[str, Any]]:
        if self.mode != "hybrid":
            raise AttributeError("hybrid_recall disabled")
        return [
            t
            for t in self.turns
            if t["domain"] == domain and all(tag in t["tags"] for tag in tags)
        ][:top_k]


class _FakeRecallCardsEngine:
    def __init__(self) -> None:
        self.cards: list[dict[str, Any]] = []

    def recall_cards(self, query: str, *, domain: str = "proj", top_k: int = 3) -> list[dict[str, Any]]:
        return [c for c in self.cards if c.get("domain") == domain][:top_k]


class _FakeStarPanel:
    def __init__(self) -> None:
        self.tabs: list[tuple[str, str, Any]] = []
        self.badges: dict[str, str] = {}

    def add_tab(self, tab_id: str, title: str, builder: Any) -> None:
        self.tabs.append((tab_id, title, builder))

    def set_badge(self, tab_id: str, text: str) -> None:
        self.badges[tab_id] = text


class TestReijiBridge(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.home = Path(self._tmp.name)
        self.plugin = create_reiji_plugin(home=self.home)

    def tearDown(self) -> None:
        self.plugin.close()
        self._tmp.cleanup()

    def test_plugin_metadata_and_kernel_slots(self) -> None:
        self.assertIsInstance(self.plugin, JizaiReijiPlugin)
        self.assertEqual(self.plugin.name, "jizaihou")

        kernel = _FakeReijiKernel()
        self.assertTrue(self.plugin.register_cli(kernel))
        self.assertIn("jizai", kernel.cli)
        handler, help_text = kernel.cli["jizai"]
        self.assertTrue(help_text)

        status_res = handler(["status"])
        self.assertTrue(status_res["ok"])
        self.assertEqual(status_res["command"], "status")

        hooks = self.plugin.register_hooks(kernel)
        self.assertEqual(hooks, ["jizai.playbook.updated", "jizai.skill.suspended"])
        self.assertIn("jizai.playbook.updated", kernel.hooks)
        self.assertIn("jizai.skill.suspended", kernel.hooks)

        # Hook handlers must never raise even on invalid payloads.
        res1 = kernel.hooks["jizai.playbook.updated"]({"app_name": "demo_app", "commands": ["heal"]})
        self.assertTrue(res1["ok"])
        res2 = kernel.hooks["jizai.skill.suspended"]({"skill_id": "sk_1", "skill_name": "auto", "error": "timeout"})
        self.assertTrue(res2["ok"])
        res3 = kernel.hooks["jizai.playbook.updated"]("not-a-dict")
        self.assertTrue(res3["ok"])

    def test_record_and_recall_with_duck_memory_engine(self) -> None:
        mem = _FakeMemoryEngine()
        rec = self.plugin.record_app_playbook(
            mem,
            app_name="sample_game",
            addresses=("0x1004", "0x2008"),
            commands=("freeze_hp",),
            jct_sha256="abc123",
            supersede_card_id="card_old_1",
        )
        self.assertTrue(rec["ok"])
        self.assertEqual(rec["backend"], "append_turn")
        self.assertEqual(rec["domain"], "proj")
        self.assertEqual(rec["tags"], ["jizaihou", "app:sample_game"])
        self.assertEqual(rec["jct_sha256"], "abc123")
        self.assertEqual(rec["supersede_card_id"], "card_old_1")

        recalled = self.plugin.recall_app_playbook(mem, app_name="sample_game", top_k=2)
        self.assertEqual(len(recalled), 1)
        self.assertEqual(recalled[0]["domain"], "proj")
        self.assertIn("app:sample_game", recalled[0]["tags"])

        cb = self.plugin.record_skill_circuit_break(
            mem,
            skill_id="sk_99",
            skill_name="fast_combo",
            error="assertion failed",
        )
        self.assertTrue(cb["ok"])
        self.assertEqual(cb["domain"], "proj")
        self.assertEqual(cb["backend"], "append_turn")

    def test_recall_cards_and_fallback_list(self) -> None:
        cards_engine = _FakeRecallCardsEngine()
        cards_engine.cards.append({"domain": "proj", "app_name": "editor", "summary": "v1"})
        recalled = self.plugin.recall_app_playbook(cards_engine, app_name="editor", top_k=3)
        self.assertEqual(len(recalled), 1)
        self.assertEqual(recalled[0]["app_name"], "editor")

        # In-memory fallback when target is None.
        self.plugin.record_app_playbook(None, app_name="alpha", commands=("cmd1",))
        self.plugin.record_app_playbook(None, app_name="alpha", commands=("cmd2",))
        self.plugin.record_app_playbook(None, app_name="beta", commands=("cmd3",))

        alpha_items = self.plugin.recall_app_playbook(None, app_name="alpha", top_k=1)
        self.assertEqual(len(alpha_items), 1)
        self.assertEqual(alpha_items[0]["commands"], ["cmd2"])

    def test_reiji_bridge_clean_room_imports(self) -> None:
        src = Path(__file__).resolve().parents[1] / "jizaihou" / "bridges" / "reiji.py"
        text = src.read_text(encoding="utf-8")
        self.assertNotIn("reiji_maigo", text)
        self.assertNotIn("shinobu_core", text)


class TestStarPanelConsole(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.home = Path(self._tmp.name)
        self.plugin = create_star_panel_plugin(home=self.home)

    def tearDown(self) -> None:
        self.plugin.close()
        self._tmp.cleanup()

    def test_lazy_tkinter_import(self) -> None:
        src = Path(__file__).resolve().parents[1] / "jizaihou" / "bridges" / "star_panel.py"
        tree = ast.parse(src.read_text(encoding="utf-8"))
        top_level_imports: list[str] = []
        for node in tree.body:
            if isinstance(node, ast.Import):
                top_level_imports.extend(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                top_level_imports.append(node.module)
        self.assertFalse(any(name.startswith("tkinter") for name in top_level_imports))

    def test_mount_and_viewmodel_and_toggle_skill(self) -> None:
        self.assertIsInstance(self.plugin, JizaiStarPanelPlugin)
        panel = _FakeStarPanel()
        mounted = self.plugin.mount(panel)
        self.assertEqual(mounted["tab_id"], "jizai")
        self.assertEqual(len(panel.tabs), 1)

        skill = self.plugin.engine.compiler.compile_action_macro(
            name="quick_heal",
            domain="game",
            trigger_pattern="heal",
            intents=[{"operation": "noop", "target": "self"}],
        )

        vm = self.plugin.build_console_viewmodel()
        self.assertIn("banner", vm)
        self.assertIn("slots", vm)
        self.assertIn("skills", vm)
        self.assertEqual(vm["summary"]["skills_total"], 1)
        self.assertEqual(vm["summary"]["skills_active"], 1)
        self.assertEqual(vm["skills"][0]["skill_id"], skill.skill_id)
        self.assertTrue(vm["skills"][0]["enabled"])

        # Suspend skill
        res_off = self.plugin.toggle_skill(skill.skill_id, enable=False)
        self.assertTrue(res_off["ok"])
        self.assertFalse(res_off["enabled"])
        self.assertTrue(res_off["suspended"])

        vm_off = self.plugin.build_console_viewmodel()
        self.assertEqual(vm_off["summary"]["skills_active"], 0)
        self.assertEqual(vm_off["skills"][0]["status"], "suspended")

        # Re-enable skill
        res_on = self.plugin.toggle_skill(skill.skill_id, enable=True)
        self.assertTrue(res_on["ok"])
        self.assertTrue(res_on["enabled"])
        self.assertFalse(res_on["suspended"])

        # Unknown skill
        res_missing = self.plugin.toggle_skill("nonexistent_skill", enable=False)
        self.assertFalse(res_missing["ok"])
        self.assertEqual(res_missing["error"], "skill_not_found")


if __name__ == "__main__":
    unittest.main()
