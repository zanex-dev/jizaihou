"""Unit tests for jizaihou.state (ObjectGraphResolver & LiveStateSlot)."""

from __future__ import annotations

import dataclasses
import json
import unittest
from typing import Any

from jizaihou.state import (
    LiveStateSlot,
    ObjectAddressError,
    ObjectGraphResolver,
    RevisionConflictError,
)


@dataclasses.dataclass
class _DemoLayer:
    name: str
    opacity: float = 1.0
    visible: bool = True
    _secret_token: str = "hidden"

    def set_opacity(self, value: float) -> float:
        self.opacity = max(0.0, min(1.0, float(value)))
        return self.opacity


@dataclasses.dataclass
class _DemoProject:
    title: str
    layers: list[_DemoLayer]
    items: dict[str, dict[str, Any]]

    def add_layer(self, name: str, opacity: float = 1.0) -> int:
        self.layers.append(_DemoLayer(name=name, opacity=opacity))
        return len(self.layers)


class _FakeTableObj:
    def to_dict(self) -> dict[str, Any]:
        return {"project.title": {"path": "project.title", "type": "str"}}


def _make_demo_root() -> dict[str, Any]:
    return {
        "project": _DemoProject(
            title="Canvas A",
            layers=[
                _DemoLayer(name="Background", opacity=1.0),
                _DemoLayer(name="Foreground", opacity=0.5),
            ],
            items={
                "main": {"title": "Hero", "count": 3},
                "sub-1": {"title": "Sidebar", "count": 1},
            },
        ),
        "flags": ["alpha", "beta"],
    }


class TestObjectGraphResolver(unittest.TestCase):
    def setUp(self) -> None:
        self.resolver = ObjectGraphResolver()
        self.root = _make_demo_root()

    def test_inspect_nested_object_list_and_dict(self) -> None:
        self.assertIs(self.resolver.inspect(self.root, ""), self.root)
        self.assertIs(self.resolver.inspect(self.root, "."), self.root)
        self.assertEqual(self.resolver.inspect(self.root, "project.layers[0].opacity"), 1.0)
        self.assertEqual(self.resolver.inspect(self.root, "project.layers[-1].name"), "Foreground")
        self.assertEqual(self.resolver.inspect(self.root, "project.items['main'].title"), "Hero")
        self.assertEqual(self.resolver.inspect(self.root, 'project.items["sub-1"].count'), 1)
        self.assertEqual(self.resolver.inspect(self.root, "flags[1]"), "beta")

    def test_assign_nested_object_list_and_dict(self) -> None:
        self.resolver.assign(self.root, "project.layers[0].opacity", 0.25)
        self.assertEqual(self.root["project"].layers[0].opacity, 0.25)

        self.resolver.assign(self.root, "project.items['main'].title", "Updated Hero")
        self.assertEqual(self.root["project"].items["main"]["title"], "Updated Hero")

        self.resolver.assign(self.root, "flags[0]", "gamma")
        self.assertEqual(self.root["flags"][0], "gamma")

    def test_invoke_nested_method(self) -> None:
        new_count = self.resolver.invoke(
            self.root,
            "project.add_layer",
            {"name": "Overlay", "opacity": 0.75},
        )
        self.assertEqual(new_count, 3)
        self.assertEqual(self.root["project"].layers[2].name, "Overlay")

        clamped = self.resolver.invoke(
            self.root,
            "project.layers[0].set_opacity",
            {"value": 1.8},
        )
        self.assertEqual(clamped, 1.0)

    def test_dunder_and_private_attribute_hard_blocked(self) -> None:
        forbidden_paths = [
            "__class__",
            "project.__class__",
            "project.__dict__",
            "project.add_layer.__globals__",
            "project.add_layer.__globals__['__builtins__']",
            "project.layers[0]._secret_token",
            "project.layers[0].__init__",
            "_private",
        ]
        for path in forbidden_paths:
            with self.subTest(path=path):
                with self.assertRaises(ObjectAddressError):
                    self.resolver.inspect(self.root, path)
                with self.assertRaises(ObjectAddressError):
                    self.resolver.assign(self.root, path, "pwned")
                with self.assertRaises(ObjectAddressError):
                    self.resolver.invoke(self.root, path)

    def test_malformed_paths_raise_error(self) -> None:
        for bad in ("project..title", "project.layers[]", "project.layers[abc]", "project.items['unclosed]"):
            with self.subTest(path=bad):
                with self.assertRaises(ObjectAddressError):
                    self.resolver.parse(bad)


class TestLiveStateSlot(unittest.TestCase):
    def setUp(self) -> None:
        self.slot = LiveStateSlot(
            "slot-main",
            _make_demo_root(),
            app_name="demo-editor",
            table=_FakeTableObj(),
        )

    def test_inspect_returns_json_serializable_snapshot_without_private_fields(self) -> None:
        snap = self.slot.inspect("project.layers[0]")
        self.assertEqual(snap["slot_id"], "slot-main")
        self.assertEqual(snap["rev"], 1)
        self.assertEqual(snap["path"], "project.layers[0]")
        self.assertEqual(snap["value"]["name"], "Background")
        self.assertNotIn("_secret_token", snap["value"])
        # Must be strictly JSON-serializable for ActionReceipt.post_diff alignment.
        json.dumps(snap)

    def test_mutate_assign_and_command_with_optimistic_lock(self) -> None:
        res1 = self.slot.mutate(
            path="project.layers[0].opacity",
            value=0.4,
            expected_rev=1,
        )
        self.assertEqual(res1["rev"], 2)
        self.assertFalse(res1["dry_run"])
        self.assertEqual(res1["diff"], {"before": 1.0, "after": 0.4})
        self.assertEqual(self.slot.inspect("project.layers[0].opacity")["value"], 0.4)
        json.dumps(res1)

        # Stale expected_rev must raise RevisionConflictError and leave state intact.
        with self.assertRaises(RevisionConflictError) as ctx:
            self.slot.mutate(
                path="project.layers[0].opacity",
                value=0.9,
                expected_rev=1,
            )
        self.assertEqual(ctx.exception.expected_rev, 1)
        self.assertEqual(ctx.exception.actual_rev, 2)
        self.assertEqual(self.slot.rev, 2)
        self.assertEqual(self.slot.inspect("project.layers[0].opacity")["value"], 0.4)

        # Command invocation on nested object
        res2 = self.slot.mutate(
            path="project",
            command="add_layer",
            args={"name": "FX", "opacity": 0.8},
            expected_rev=2,
        )
        self.assertEqual(res2["rev"], 3)
        self.assertEqual(res2["result"], 3)
        self.assertEqual(len(res2["diff"]["before"]["layers"]), 2)
        self.assertEqual(len(res2["diff"]["after"]["layers"]), 3)
        json.dumps(res2)

    def test_dry_run_has_zero_pollution(self) -> None:
        res = self.slot.mutate(
            path="project.items['main'].title",
            value="Preview Only",
            expected_rev=1,
            dry_run=True,
        )
        self.assertTrue(res["dry_run"])
        self.assertEqual(res["rev"], 1)
        self.assertEqual(res["diff"], {"before": "Hero", "after": "Preview Only"})
        self.assertEqual(self.slot.rev, 1)
        self.assertFalse(self.slot.can_undo)
        self.assertEqual(self.slot.inspect("project.items['main'].title")["value"], "Hero")

    def test_undo_redo_and_50_step_history_cap(self) -> None:
        self.assertFalse(self.slot.undo()["ok"])
        self.assertFalse(self.slot.redo()["ok"])

        # Perform 55 mutations to verify default 50-step cap.
        for i in range(1, 56):
            self.slot.mutate(path="project.items['main'].count", value=i)

        self.assertEqual(self.slot.rev, 56)
        self.assertEqual(self.slot.history_depth, 50)
        self.assertEqual(self.slot.inspect("project.items['main'].count")["value"], 55)

        # Undo 2 steps
        u1 = self.slot.undo()
        self.assertTrue(u1["ok"])
        self.assertEqual(self.slot.inspect("project.items['main'].count")["value"], 54)
        u2 = self.slot.undo()
        self.assertTrue(u2["ok"])
        self.assertEqual(self.slot.inspect("project.items['main'].count")["value"], 53)

        # Redo 1 step
        r1 = self.slot.redo()
        self.assertTrue(r1["ok"])
        self.assertEqual(self.slot.inspect("project.items['main'].count")["value"], 54)

        # New mutation clears redo stack
        self.slot.mutate(path="project.items['main'].count", value=999)
        self.assertFalse(self.slot.can_redo)
        self.assertFalse(self.slot.redo()["ok"])

    def test_commit_hook_and_register_table_entry(self) -> None:
        saved: list[str] = []
        slot = LiveStateSlot(
            "slot-commit",
            _make_demo_root(),
            commit_hook=lambda root: (saved.append(root["project"].title), {"saved": True})[1],
        )
        slot.mutate(path="project.title", value="Canvas B")
        commit_res = slot.commit()
        self.assertTrue(commit_res["committed"])
        self.assertEqual(commit_res["result"], {"saved": True})
        self.assertEqual(saved, ["Canvas B"])

        reg = slot.register_table_entry({"name": "layer0_opacity", "path": "project.layers[0].opacity"})
        self.assertEqual(reg["key"], "layer0_opacity")
        self.assertIn("layer0_opacity", slot.table)

    def test_slot_blocks_dunder_mutation(self) -> None:
        with self.assertRaises(ObjectAddressError):
            self.slot.mutate(path="project.__class__", value=object)
        with self.assertRaises(ObjectAddressError):
            self.slot.mutate(command="project.add_layer.__globals__")
        self.assertEqual(self.slot.rev, 1)

    def test_inplace_mutation_preserves_host_identity_and_handles_locks(self) -> None:
        import threading

        class _LockedHostApp:
            def __init__(self) -> None:
                self._lock = threading.Lock()
                self.title = "LockedApp"
                self.layers = ["bg"]

            def add_layer(self, name: str) -> int:
                self.layers.append(name)
                return len(self.layers)

        host = _LockedHostApp()
        slot = LiveStateSlot("slot-locked", host, app_name="locked")

        # Direct assignment mutates host in-place without breaking identity
        res = slot.mutate(path="title", value="UpdatedApp")
        self.assertIs(slot.root, host)
        self.assertEqual(host.title, "UpdatedApp")
        self.assertEqual(res["diff"], {"before": "LockedApp", "after": "UpdatedApp"})

        # Dry-run on locked host does not touch host
        dry = slot.mutate(path="title", value="DryOnly", dry_run=True)
        self.assertTrue(dry["dry_run"])
        self.assertEqual(host.title, "UpdatedApp")
        self.assertIs(slot.root, host)

        # Command invocation on locked host + undo/redo without TypeError
        cmd_res = slot.mutate(command="add_layer", args={"name": "fg"})
        self.assertIs(slot.root, host)
        self.assertEqual(cmd_res["result"], 2)
        self.assertEqual(host.layers, ["bg", "fg"])

        u1 = slot.undo()
        self.assertTrue(u1["ok"])
        self.assertIs(slot.root, host)
        self.assertEqual(host.layers, ["bg"])

        r1 = slot.redo()
        self.assertTrue(r1["ok"])
        self.assertIs(slot.root, host)
        self.assertEqual(host.layers, ["bg", "fg"])

        # Undo back to original title
        slot.undo()
        slot.undo()
        self.assertIs(slot.root, host)
        self.assertEqual(host.title, "LockedApp")

    def test_readonly_hard_lock_and_alias_dereference(self) -> None:
        from jizaihou.state import ReadOnlyAddressError

        table_with_addresses = {
            "app_name": "game",
            "addresses": [
                {"name": "hero_hp", "address": "player.stats.hp", "writable": True},
                {"name": "build_ver", "address": "meta.version", "writable": False},
                {"name": "seed", "path": "meta.seed", "readonly": True},
            ],
        }
        root = {
            "player": {"stats": {"hp": 100}},
            "meta": {"version": "1.0", "seed": 42},
        }
        slot = LiveStateSlot("slot-ro", root, table=table_with_addresses)

        # @alias inspect & mutate
        self.assertEqual(slot.inspect("@hero_hp")["value"], 100)
        mut = slot.mutate(path="@hero_hp", value=250)
        self.assertEqual(mut["path"], "player.stats.hp")
        self.assertEqual(root["player"]["stats"]["hp"], 250)

        # writable=False and readonly=True raise ReadOnlyAddressError
        with self.assertRaises(ReadOnlyAddressError):
            slot.mutate(path="@build_ver", value="2.0")
        with self.assertRaises(ReadOnlyAddressError):
            slot.mutate(path="meta.version", value="2.0")
        with self.assertRaises(ReadOnlyAddressError):
            slot.mutate(path="meta.seed", value=99)
        self.assertEqual(root["meta"]["version"], "1.0")
        self.assertEqual(root["meta"]["seed"], 42)

    def test_dispatch_hook_wraps_slot_operations(self) -> None:
        calls: list[str] = []

        def _hook(fn):
            calls.append("dispatched")
            return fn()

        slot = LiveStateSlot("slot-hook", {"x": 1}, dispatch_hook=_hook)
        slot.inspect("x")
        slot.mutate(path="x", value=2)
        slot.undo()
        slot.redo()
        slot.commit()
        self.assertEqual(len(calls), 5)


if __name__ == "__main__":
    unittest.main()
