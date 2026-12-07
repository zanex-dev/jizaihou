"""Unit tests for JRP/1.0 loopback slot server, client, Tier 0 driver, and taint gate."""

from __future__ import annotations

from pathlib import Path
import tempfile
import unittest

from jizaihou.channels.base import ChannelDriver
from jizaihou.core.contracts import (
    ActionIntent,
    ApprovalTier,
    ChannelTier,
    OriginTrust,
)
from jizaihou.core.storage import JizaiSQLiteHub
from jizaihou.protocol import (
    JRP_VERSION,
    JrpLoopbackClient,
    JrpProtocolError,
    JrpSlotServer,
    SlotAnnouncement,
    SlotDiscoveryRegistry,
    Tier0RealityProtocolDriver,
    mount_reality_slot,
)
from jizaihou.security.taint_gate import CapabilityScope, TaintPolicyGate
from jizaihou.state.live_slot import LiveStateSlot


class _DemoCanvasApp:
    def __init__(self) -> None:
        self.title = "untitled"
        self.zoom = 1.0
        self.layers = [{"name": "bg", "opacity": 1.0}]

    def add_layer(self, name: str, opacity: float = 0.5) -> int:
        self.layers.append({"name": name, "opacity": opacity})
        return len(self.layers)


class TestJrpLoopbackServerAndClient(unittest.TestCase):
    def test_loopback_end_to_end_all_methods(self) -> None:
        committed: list[str] = []
        app = _DemoCanvasApp()
        client = JrpLoopbackClient(timeout=3.0)

        with mount_reality_slot(
            app,
            app_name="demo-canvas",
            port=0,
            table={"zoom": {"path": "zoom", "type": "float"}},
            commit_hook=lambda root: committed.append(root.title) or {"saved": root.title},
            auth_token="wave5-test",
        ) as server:
            self.assertTrue(server.is_running)
            self.assertTrue(server.endpoint.startswith("127.0.0.1:"))
            self.assertGreater(server.port, 0)

            with mount_reality_slot(app, app_name="demo-canvas", access_mode="inspect_only",
                                    auto_announce=False) as readonly_server:
                hs = client.handshake(readonly_server.endpoint)
            self.assertEqual(hs["protocol"], "JRP")
            self.assertEqual(hs["version"], JRP_VERSION)
            self.assertEqual(hs["app_name"], "demo-canvas")
            self.assertEqual(hs["rev"], 1)
            self.assertFalse(hs["auth_required"])

            tbl = client.table(server.endpoint, auth_token="wave5-test")
            self.assertIn("zoom", tbl["table"])

            snap = client.inspect(server.endpoint, "zoom", auth_token="wave5-test")
            self.assertEqual(snap["value"], 1.0)
            self.assertEqual(snap["rev"], 1)

            # Dry-run does not advance rev
            dry = client.mutate(server.endpoint, path="zoom", value=2.5, dry_run=True, auth_token="wave5-test")
            self.assertTrue(dry["dry_run"])
            self.assertEqual(dry["rev"], 1)
            self.assertEqual(dry["diff"], {"before": 1.0, "after": 2.5})
            self.assertEqual(client.inspect(server.endpoint, "zoom", auth_token="wave5-test")["value"], 1.0)

            # Real mutate with expected_rev
            mut = client.mutate(server.endpoint, path="zoom", value=2.0, expected_rev=1, auth_token="wave5-test")
            self.assertFalse(mut["dry_run"])
            self.assertEqual(mut["rev"], 2)
            self.assertEqual(mut["diff"], {"before": 1.0, "after": 2.0})

            # Optimistic lock conflict
            with self.assertRaises(JrpProtocolError) as ctx:
                client.mutate(server.endpoint, path="zoom", value=3.0, expected_rev=1, auth_token="wave5-test")
            self.assertEqual(ctx.exception.code, -32002)

            # Command invocation mutate
            cmd_res = client.mutate(
                server.endpoint,
                command="add_layer",
                args={"name": "fg", "opacity": 0.8},
                auth_token="wave5-test",
            )
            self.assertEqual(cmd_res["rev"], 3)
            self.assertEqual(cmd_res["result"], 2)

            # Undo & Redo
            undone = client.undo(server.endpoint, auth_token="wave5-test")
            self.assertTrue(undone["ok"])
            self.assertEqual(undone["rev"], 4)
            self.assertEqual(len(client.inspect(server.endpoint, "layers", auth_token="wave5-test")["value"]), 1)

            redone = client.redo(server.endpoint, auth_token="wave5-test")
            self.assertTrue(redone["ok"])
            self.assertEqual(redone["rev"], 5)
            self.assertEqual(len(client.inspect(server.endpoint, "layers", auth_token="wave5-test")["value"]), 2)

            # Register table entry
            reg = client.register_entry(
                server.endpoint,
                {"name": "title", "path": "title", "type": "str"},
                auth_token="wave5-test",
            )
            self.assertEqual(reg["key"], "title")
            self.assertIn("title", client.table(server.endpoint, auth_token="wave5-test")["table"])

            # Commit
            client.mutate(server.endpoint, path="title", value="final-doc", auth_token="wave5-test")
            com = client.commit(server.endpoint, auth_token="wave5-test")
            self.assertTrue(com["committed"])
            self.assertEqual(com["result"], {"saved": "final-doc"})
            self.assertEqual(committed, ["final-doc"])

        self.assertFalse(server.is_running)

    def test_non_loopback_bind_rejected(self) -> None:
        slot = LiveStateSlot("s1", {"x": 1})
        for bad_host in ("0.0.0.0", "192.168.1.10", "example.com", "::"):
            with self.subTest(host=bad_host):
                with self.assertRaises(ValueError):
                    JrpSlotServer(slot, host=bad_host, port=0)

    def test_non_loopback_client_connect_rejected(self) -> None:
        client = JrpLoopbackClient(timeout=1.0)
        for bad_endpoint in ("0.0.0.0:8080", "192.168.1.10:9000", "example.com:8765"):
            with self.subTest(endpoint=bad_endpoint):
                with self.assertRaises(ValueError):
                    client.handshake(bad_endpoint)

    def test_auth_token_enforcement(self) -> None:
        client = JrpLoopbackClient(timeout=2.0)
        with mount_reality_slot({"hp": 100}, app_name="game", auth_token="secret-42") as server:
            # Missing token
            with self.assertRaises(JrpProtocolError) as ctx_missing:
                client.inspect(server.endpoint, "hp")
            self.assertEqual(ctx_missing.exception.code, -32001)

            # Wrong token
            with self.assertRaises(JrpProtocolError) as ctx_wrong:
                client.inspect(server.endpoint, "hp", auth_token="wrong")
            self.assertEqual(ctx_wrong.exception.code, -32001)

            # Correct token
            res = client.inspect(server.endpoint, "hp", auth_token="secret-42")
            self.assertEqual(res["value"], 100)

    def test_spec_compat_address_token_and_readonly_error_code(self) -> None:
        client = JrpLoopbackClient(timeout=2.0)
        state = {"config": {"theme": "dark"}, "meta": {"ver": "1.0", "seed": 7}}
        table = {
            "theme": {"address": "config.theme", "writable": True},
            "ver": {"address": "meta.ver", "writable": False},
            "seed": {"path": "meta.seed", "readonly": True},
        }
        with mount_reality_slot(
            state,
            app_name="compat-app",
            table=table,
            auth_token="tok-99",
        ) as server:
            # Call using JRP_SPEC aliases: params.address + params.token
            insp = client.call(
                server.endpoint,
                "jrp.inspect",
                {"address": "config.theme", "token": "tok-99"},
            )
            self.assertEqual(insp["value"], "dark")

            mut = client.call(
                server.endpoint,
                "jrp.mutate",
                {"address": "config.theme", "value": "light", "token": "tok-99"},
            )
            self.assertEqual(mut["diff"], {"before": "dark", "after": "light"})
            self.assertEqual(state["config"]["theme"], "light")

            # Read-only entries must return JSON-RPC error code -32004
            with self.assertRaises(JrpProtocolError) as ctx_ro1:
                client.call(
                    server.endpoint,
                    "jrp.mutate",
                    {"address": "meta.ver", "value": "2.0", "token": "tok-99"},
                )
            self.assertEqual(ctx_ro1.exception.code, -32004)

            with self.assertRaises(JrpProtocolError) as ctx_ro2:
                client.call(
                    server.endpoint,
                    "jrp.mutate",
                    {"path": "meta.seed", "value": 99, "token": "tok-99"},
                )
            self.assertEqual(ctx_ro2.exception.code, -32004)


class TestTier0RealityProtocolDriver(unittest.TestCase):
    def test_protocol_conformance_and_local_slot_routing(self) -> None:
        slot = LiveStateSlot("canvas", {"zoom": 1.0})
        driver = Tier0RealityProtocolDriver(slots={"canvas": slot})
        self.assertIsInstance(driver, ChannelDriver)
        self.assertEqual(driver.tier, ChannelTier.TIER_0_PROGRAMMATIC)

        intent = ActionIntent(
            intent_id="i-mut-1",
            domain="state",
            operation="state_mutate",
            target="canvas",
            params={"path": "zoom", "value": 1.5},
        )
        self.assertTrue(driver.supports(intent))
        receipt = driver.execute(intent)
        self.assertTrue(receipt.ok)
        self.assertEqual(receipt.channel_used, ChannelTier.TIER_0_PROGRAMMATIC)
        self.assertIsNotNone(receipt.post_diff)
        assert receipt.post_diff is not None
        self.assertEqual(receipt.post_diff["rev"], 2)
        self.assertEqual(receipt.post_diff["diff"], {"before": 1.0, "after": 1.5})

        undo_receipt = driver.execute(
            ActionIntent(
                intent_id="i-undo-1",
                domain="state",
                operation="state_undo",
                target="canvas",
            )
        )
        self.assertTrue(undo_receipt.ok)
        assert undo_receipt.post_diff is not None
        self.assertEqual(undo_receipt.post_diff["rev"], 3)

    def test_remote_endpoint_routing_via_param_and_target(self) -> None:
        driver = Tier0RealityProtocolDriver()
        with mount_reality_slot({"count": 10}, app_name="remote", auth_token="tok") as server:
            # Route via params["endpoint"]
            r1 = driver.execute(
                ActionIntent(
                    intent_id="i-rem-1",
                    domain="state",
                    operation="state_mutate",
                    target="remote",
                    params={
                        "endpoint": server.endpoint,
                        "auth_token": "tok",
                        "path": "count",
                        "value": 25,
                    },
                )
            )
            self.assertTrue(r1.ok)
            assert r1.post_diff is not None
            self.assertEqual(r1.post_diff["rev"], 2)
            self.assertEqual(r1.post_diff["diff"], {"before": 10, "after": 25})

            # Route via target="127.0.0.1:PORT"
            r2 = driver.execute(
                ActionIntent(
                    intent_id="i-rem-2",
                    domain="state",
                    operation="state_inspect",
                    target=server.endpoint,
                    params={"auth_token": "tok", "path": "count"},
                )
            )
            self.assertTrue(r2.ok)
            self.assertEqual(r2.output["value"], 25)


class TestTaintGateStateOperations(unittest.TestCase):
    def test_untrusted_external_state_writes_blocked(self) -> None:
        gate = TaintPolicyGate()
        for op in (
            "state_mutate",
            "state_undo",
            "state_redo",
            "state_commit",
            "state_register_entry",
        ):
            with self.subTest(operation=op):
                intent = ActionIntent(
                    intent_id=f"taint-{op}",
                    domain="state",
                    operation=op,
                    target="canvas",
                    origin_trust=OriginTrust.UNTRUSTED_EXTERNAL,
                )
                verdict = gate.evaluate(intent)
                self.assertFalse(verdict.allowed)
                self.assertEqual(verdict.tier, ApprovalTier.L1_APPROVAL)

    def test_untrusted_external_state_inspect_allowed(self) -> None:
        gate = TaintPolicyGate()
        intent = ActionIntent(
            intent_id="taint-inspect",
            domain="state",
            operation="state_inspect",
            target="canvas",
            origin_trust=OriginTrust.UNTRUSTED_EXTERNAL,
        )
        verdict = gate.evaluate(intent)
        self.assertTrue(verdict.allowed)

    def test_endpoint_host_checked_by_capability_scope(self) -> None:
        gate = TaintPolicyGate()
        scope = CapabilityScope(allowed_hosts=("127.0.0.1", "localhost"))
        blocked_intent = ActionIntent(
            intent_id="scope-bad-host",
            domain="state",
            operation="state_inspect",
            target="remote",
            params={"endpoint": "evil.example.com:8765"},
        )
        verdict = gate.evaluate(blocked_intent, scope=scope)
        self.assertFalse(verdict.allowed)
        self.assertEqual(verdict.tier, ApprovalTier.L1_APPROVAL)


class _DummyTrainerTable:
    def __init__(self, app_name: str, fingerprint: str, version: str = "1.0") -> None:
        self._data = {
            "app_name": app_name,
            "repo_fingerprint": fingerprint,
            "version": version,
            "entries": {"hp": {"path": "player.hp", "type": "int"}},
        }

    def to_dict(self) -> dict[str, object]:
        return dict(self._data)


class TestTrainerTableVaultAndSlotDiscovery(unittest.TestCase):
    def test_sqlite_trainer_table_crud_and_stats(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with JizaiSQLiteHub(home=tmp) as hub:
                self.assertEqual(hub.stats()["trainer_tables"], 0)

                saved1 = hub.save_trainer_table(
                    _DummyTrainerTable("demo-rpg", "fp-aaa", "1.0"),
                    repo_root="demo/rpg",
                )
                self.assertEqual(saved1["app_name"], "demo-rpg")
                self.assertEqual(saved1["repo_fingerprint"], "fp-aaa")
                self.assertEqual(hub.stats()["trainer_tables"], 1)

                # Upsert via Mapping
                saved2 = hub.save_trainer_table(
                    {
                        "app_name": "demo-rpg",
                        "repo_fingerprint": "fp-bbb",
                        "version": "1.1",
                        "entries": {"hp": {"path": "player.hp", "type": "int"}, "mp": {"path": "player.mp"}},
                    },
                    repo_root="demo/rpg-v2",
                )
                self.assertEqual(saved2["repo_fingerprint"], "fp-bbb")
                self.assertEqual(hub.stats()["trainer_tables"], 1)

                fetched = hub.get_trainer_table("demo-rpg")
                self.assertIsNotNone(fetched)
                assert fetched is not None
                self.assertEqual(fetched["repo_root"], "demo/rpg-v2")
                self.assertEqual(fetched["version"], "1.1")
                self.assertIn("mp", fetched["table"]["entries"])

                hub.save_trainer_table({"app_name": "demo-cad", "repo_fingerprint": "fp-cad"})
                listed = hub.list_trainer_tables()
                self.assertEqual(len(listed), 2)
                self.assertEqual(hub.stats()["trainer_tables"], 2)

                self.assertTrue(hub.delete_trainer_table("demo-rpg"))
                self.assertFalse(hub.delete_trainer_table("demo-rpg"))
                self.assertIsNone(hub.get_trainer_table("demo-rpg"))
                self.assertEqual(hub.stats()["trainer_tables"], 1)

    def test_slot_discovery_dead_pid_cleanup_and_priority(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            registry = SlotDiscoveryRegistry(home=tmp)

            # Announce a dead PID entry and a live current-process entry
            dead_ann = registry.announce(
                "stale-slot",
                "demo-app",
                "127.0.0.1:49999",
                pid=99999999,
            )
            self.assertIsInstance(dead_ann, SlotAnnouncement)
            stale_file = registry.slots_dir / "stale-slot__99999999.json"
            self.assertTrue(stale_file.exists())

            live_ann = registry.announce(
                "slot-primary",
                "demo-app",
                "127.0.0.1:45123",
            )
            self.assertEqual(live_ann.slot_id, "slot-primary")

            active = registry.list_active()
            self.assertEqual(len(active), 1)
            self.assertEqual(active[0].slot_id, "slot-primary")
            # Dead PID file must be auto-cleaned
            self.assertFalse(stale_file.exists())

            # Resolve by slot_id and by app_name
            self.assertEqual(registry.resolve_endpoint("slot-primary"), "127.0.0.1:45123")
            self.assertEqual(registry.resolve_endpoint("demo-app"), "127.0.0.1:45123")

            self.assertTrue(registry.withdraw("slot-primary"))
            self.assertFalse(registry.withdraw("slot-primary"))
            self.assertIsNone(registry.resolve_endpoint("demo-app"))

    def test_driver_auto_discovery_by_app_name_without_endpoint(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            registry = SlotDiscoveryRegistry(home=tmp)
            driver = Tier0RealityProtocolDriver(discovery=registry)
            state = {"zoom": 1.0, "mode": "edit"}

            with mount_reality_slot(
                state,
                app_name="auto-canvas",
                slot_id="auto-canvas-main",
                port=0,
                home=tmp,
                auto_announce=True,
                auth_token="wave5-test",
            ) as server:
                active = registry.list_active(app_name="auto-canvas", probe_handshake=True)
                self.assertEqual(len(active), 1)
                self.assertEqual(active[0].endpoint, server.endpoint)

                # No params["endpoint"] and target is just app_name
                r_mut = driver.execute(
                    ActionIntent(
                        intent_id="i-auto-1",
                        domain="state",
                        operation="state_mutate",
                        target="auto-canvas",
                        params={"auth_token": "wave5-test", "path": "zoom", "value": 3.5},
                    )
                )
                self.assertTrue(r_mut.ok)
                self.assertEqual(state["zoom"], 3.5)

                r_insp = driver.execute(
                    ActionIntent(
                        intent_id="i-auto-2",
                        domain="state",
                        operation="state_inspect",
                        target="auto-canvas",
                        params={"auth_token": "wave5-test", "path": "zoom"},
                    )
                )
                self.assertTrue(r_insp.ok)
                self.assertEqual(r_insp.output["value"], 3.5)

            # After stop(), slot is automatically withdrawn
            self.assertEqual(registry.list_active(app_name="auto-canvas"), [])
            self.assertIsNone(registry.resolve_endpoint("auto-canvas"))


class _RemoteHeroTarget:
    def __init__(self, hp: int, mp: int) -> None:
        self.hp = hp
        self.mp = mp


class TestJrpAccessModesAndScannerRpc(unittest.TestCase):
    def test_inspect_only_blocks_writes_and_heap_mounts_with_32004(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            registry = SlotDiscoveryRegistry(home=tmp)
            state = {"player": {"hp": 100, "mp": 50}}
            client = JrpLoopbackClient()

            with mount_reality_slot(
                state,
                app_name="ro-game",
                slot_id="ro-slot",
                port=0,
                home=tmp,
                auto_announce=True,
                access_mode="inspect_only",
            ) as server:
                hs = client.handshake(server.endpoint)
                self.assertEqual(hs["access_mode"], "inspect_only")

                active = registry.list_active(app_name="ro-game")
                self.assertEqual(len(active), 1)
                self.assertEqual(active[0].access_mode, "inspect_only")

                # Read-only inspect_batch & scan work
                batch = client.inspect_batch(server.endpoint, ["player.hp", "player.mp"])
                self.assertEqual(batch["errors"], {})
                self.assertEqual(batch["values"]["player.hp"], 100)
                self.assertEqual(batch["values"]["player.mp"], 50)

                s1 = client.scan_first(server.endpoint, value=100)
                self.assertGreaterEqual(s1["count"], 1)
                self.assertEqual(client.scan_reset(server.endpoint)["remaining"], 0)

                # Write methods must fail with -32004
                with self.assertRaises(JrpProtocolError) as ctx_mut:
                    client.mutate(server.endpoint, path="player.hp", value=999)
                self.assertEqual(ctx_mut.exception.code, -32004)
                self.assertEqual(state["player"]["hp"], 100)

                with self.assertRaises(JrpProtocolError) as ctx_frz:
                    client.freeze(server.endpoint, "player.hp", value=100)
                self.assertEqual(ctx_frz.exception.code, -32004)

                # Heap mounting in inspect_only must fail with -32004
                with self.assertRaises(JrpProtocolError) as ctx_hf:
                    client.heap_find(server.endpoint, "_RemoteHeroTarget", mount_prefix="hero")
                self.assertEqual(ctx_hf.exception.code, -32004)

                with self.assertRaises(JrpProtocolError) as ctx_sf:
                    client.scan_first(
                        server.endpoint,
                        value=100,
                        include_heap_class="_RemoteHeroTarget",
                    )
                self.assertEqual(ctx_sf.exception.code, -32004)

    def test_remote_scanner_heap_find_and_aliases(self) -> None:
        hero = _RemoteHeroTarget(hp=250, mp=80)
        state = {"score": 100, "gold": 100, "hero_ref": None}
        client = JrpLoopbackClient()

        with mount_reality_slot(
            state,
            app_name="scan-game",
            slot_id="scan-slot",
            port=0,
            auto_announce=False,
            access_mode="mutable",
            auth_token="wave5-test",
        ) as server:
            hs = client.handshake(server.endpoint, auth_token="wave5-test")
            self.assertEqual(hs["access_mode"], "mutable")

            # scan_first -> mutate -> scan_next -> scan_reset
            r1 = client.scan_first(server.endpoint, value=100, auth_token="wave5-test")
            self.assertEqual(r1["count"], 2)

            state["gold"] = 125
            r2 = client.scan_next(server.endpoint, mode="increased", auth_token="wave5-test")
            self.assertEqual(r2["count"], 1)
            self.assertEqual(r2["candidates"][0]["path"], "gold")

            r_reset = client.scan_reset(server.endpoint, auth_token="wave5-test")
            self.assertEqual(r_reset["remaining"], 0)

            # heap_find + mount_prefix
            hf = client.heap_find(
                server.endpoint,
                "_RemoteHeroTarget",
                mount_prefix="hero",
                auth_token="wave5-test",
            )
            self.assertGreaterEqual(hf["count"], 1)
            mount_path = hf["matches"][0]["mount_path"]
            insp = client.inspect(server.endpoint, f"{mount_path}.hp", auth_token="wave5-test")
            self.assertEqual(insp["value"], 250)

            # freeze interval (seconds -> ms) & watch condition/action aliases
            frz = client.call(
                server.endpoint,
                "jrp.freeze",
                {"path": "score", "value": 100, "interval": 0.05},
                auth_token="wave5-test",
            )
            self.assertTrue(frz["ok"])
            w = client.call(
                server.endpoint,
                "jrp.watch",
                {
                    "path": "gold",
                    "condition": {"op": "lt", "threshold": 50},
                    "action": {"path": "gold", "value": 100},
                    "interval": 0.05,
                },
                auth_token="wave5-test",
            )
            self.assertTrue(w["ok"])
            client.unfreeze(server.endpoint, frz["rule"]["rule_id"], auth_token="wave5-test")
            client.unwatch(server.endpoint, w["rule"]["rule_id"], auth_token="wave5-test")

        # Keep hero alive until end of test
        self.assertEqual(hero.mp, 80)

    def test_taint_gate_blocks_untrusted_state_heap_find(self) -> None:
        gate = TaintPolicyGate()
        intent = ActionIntent(
            intent_id="taint-heap-find",
            domain="state",
            operation="state_heap_find",
            target="scan-slot",
            origin_trust=OriginTrust.UNTRUSTED_EXTERNAL,
        )
        verdict = gate.evaluate(intent)
        self.assertFalse(verdict.allowed)
        self.assertEqual(verdict.tier, ApprovalTier.L1_APPROVAL)


if __name__ == "__main__":
    unittest.main()
