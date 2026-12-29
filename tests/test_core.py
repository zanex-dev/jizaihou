"""Unit tests for jizaihou core contracts, WAL storage, channel base, and microkernel."""

from __future__ import annotations

from dataclasses import FrozenInstanceError
import io
import json
from pathlib import Path
import tempfile
import tomllib
import unittest
from contextlib import redirect_stdout

from jizaihou import (
    ActionIntent,
    ActionReceipt,
    ApprovalTier,
    ChannelDriver,
    ChannelTier,
    CompiledJizaishiki,
    JizaiKernel,
    JizaiSQLiteHub,
    OriginTrust,
    PROVIDER_KINDS,
    SemanticNode,
    UnsupportedChannelError,
    WindowGeometry,
    __version__,
    get_disabled_plugin_names,
    is_plugins_disabled,
    resolve_jizai_home,
    tier_rank,
)
from jizaihou.cli import main as cli_main
from jizaihou.core.kernel import (
    ENV_DISABLED_PLUGINS,
    ENV_DISABLE_PLUGINS,
    ENV_HOME,
    HookBus,
)


class _DummyDriver:
    name = "dummy_tier0"
    tier = ChannelTier.TIER_0_PROGRAMMATIC

    def supports(self, intent: ActionIntent) -> bool:
        return intent.domain == "fs"

    def execute(self, intent: ActionIntent) -> ActionReceipt:
        return ActionReceipt(
            intent_id=intent.intent_id,
            ok=True,
            channel_used=self.tier,
            output={"echo": intent.target},
            elapsed_ms=1.25,
        )


class _FakeEntryPoint:
    def __init__(self, name: str, value: str, loader):
        self.name = name
        self.value = value
        self._loader = loader

    def load(self):
        return self._loader()


class TestProjectMetadata(unittest.TestCase):
    def test_pyproject_entry_points_and_cli(self) -> None:
        pyproject_path = Path(__file__).resolve().parent.parent / "pyproject.toml"
        data = tomllib.loads(pyproject_path.read_text(encoding="utf-8"))
        project = data["project"]
        self.assertEqual(project["name"], "jizaihou")
        self.assertEqual(project["version"], __version__)
        self.assertEqual(project["requires-python"], ">=3.15")
        self.assertEqual(project["dependencies"], [])
        self.assertEqual(project["scripts"]["jizai"], "jizaihou.cli:main")
        entry_points = project["entry-points"]
        self.assertIn("jizaihou.plugins", entry_points)
        self.assertEqual(
            entry_points["shinobu.plugins"]["jizaihou"],
            "jizaihou.bridges.shinobu:create_plugin",
        )
        self.assertEqual(
            entry_points["acerola_orion.plugins"]["jizaihou"],
            "jizaihou.bridges.star_panel:create_plugin",
        )


class TestContracts(unittest.TestCase):
    def test_enums_and_provider_kinds(self) -> None:
        self.assertEqual(ChannelTier.TIER_0_PROGRAMMATIC, "tier0")
        self.assertEqual(ChannelTier.TIER_1_PROTOCOL, "tier1")
        self.assertEqual(ChannelTier.TIER_2_SEMANTIC_AX, "tier2")
        self.assertEqual(ChannelTier.TIER_3_VISUAL_GUI, "tier3")
        self.assertEqual(
            [tier_rank(t) for t in ChannelTier],
            [0, 1, 2, 3],
        )
        self.assertEqual(OriginTrust.USER_VERIFIED, "user_verified")
        self.assertEqual(OriginTrust.ASSISTANT, "assistant")
        self.assertEqual(OriginTrust.UNTRUSTED_EXTERNAL, "untrusted_external")
        self.assertEqual(ApprovalTier.L0_SAFE, "L0")
        self.assertEqual(ApprovalTier.L1_APPROVAL, "L1")
        self.assertEqual(ApprovalTier.L2_FORBIDDEN, "L2")
        self.assertEqual(
            PROVIDER_KINDS,
            ("channel_driver", "grounder", "policy_guard", "skill_compiler", "state_adapter", "escalation_advisor"),
        )

    def test_escalation_type_boundaries_and_copy_isolation(self):
        from jizaihou.core import EscalationPacket, PolicyPatch, EscalationDecision
        for changes in ({'quiet_ms': True}, {'spike': -1}, {'token_budget': 1.5},
                        {'prompt_detected': 1}, {'target_id': None}, {'slots': []},
                        {'top_templates': [1]}, {'sample_lines': 'text'}):
            with self.subTest(changes=changes), self.assertRaises((TypeError, ValueError)):
                EscalationPacket('p', 's', **changes)
        for action in ('UPSERT', '', None, []):
            with self.subTest(action=action), self.assertRaises((TypeError, ValueError)):
                PolicyPatch('p', 'r', action=action)
        with self.assertRaises(TypeError):
            EscalationDecision('p', 'advisor', intents=({},))
        with self.assertRaises(TypeError):
            EscalationDecision('p', 'advisor', patches=(None,))
        source = {'nested': [1]}
        packet = EscalationPacket('p', 's', slots=source, top_templates=(source,))
        source['nested'].append(2)
        serialized = packet.to_dict()
        serialized['slots']['nested'].append(3)
        self.assertEqual(packet.slots, {'nested': [1]})
        self.assertEqual(packet.top_templates, ({'nested': [1]},))
        self.assertEqual(EscalationPacket.from_dict(json.loads(json.dumps(packet.to_dict()))), packet)

    def test_signal_disabled_state_expect_precedence_and_vault_metadata(self):
        from dataclasses import replace
        from unittest.mock import Mock
        from jizaihou.compiler.signal_trigger import SignalTriggerRule, SignalRuleTrigger
        rule = SignalTriggerRule('r', 'demo', 'run', 't', phases=('settled',),
                                 param_template={'expect': {'kind': 'output_equals', 'value': 'explicit'}},
                                 post_condition={'kind': 'output_equals', 'value': '${phase}'})
        for changes in ({'target_id': 0}, {'enabled': 1}, {'post_condition': []}, {'phases': 'settled'}):
            with self.subTest(changes=changes), self.assertRaises(TypeError):
                SignalTriggerRule.from_dict({**rule.to_dict(), **changes})
        engine = Mock()
        engine.execute.return_value = ActionReceipt('receipt', True)
        trigger = SignalRuleTrigger([rule], engine=engine)
        outcome, = trigger.evaluate({'phase': 'settled'}, now_ms=0)
        self.assertEqual(engine.execute.call_args.args[0].params['expect']['value'], 'explicit')
        json.dumps(outcome.to_dict())
        before = (trigger._matched.copy(), trigger._fired_at.copy())
        trigger.rules = (replace(rule, enabled=False),)
        self.assertEqual(trigger.evaluate({'phase': 'active'}, now_ms=9999)[0].skipped_reason, 'disabled')
        self.assertEqual((trigger._matched, trigger._fired_at), before)
        engine.execute.assert_called_once()
        trigger.rules = (rule,)
        self.assertEqual(trigger.evaluate({'phase': 'settled'}, now_ms=9999)[0].skipped_reason, 'no_edge')
        with JizaiSQLiteHub(':memory:') as hub:
            saved = hub.save_signal_rule(rule.to_dict())
            changed = hub.save_signal_rule({**saved, 'target_id': 'app', 'created_at': 'forged', 'enabled': False})
            self.assertEqual(changed['created_at'], saved['created_at'])
            self.assertEqual(hub.list_signal_rules(target_id='app', enabled_only=True, include_global=True), [])
            changed['post_condition']['value'] = 'mutated'
            self.assertEqual(SignalTriggerRule.from_dict(hub.get_signal_rule('r')), replace(rule, target_id='app', enabled=False))
            for field, value in (('rule_id', ' '), ('domain', None), ('target_id', 3), ('enabled', 'false')):
                with self.subTest(field=field), self.assertRaises((TypeError, ValueError)):
                    hub.save_signal_rule({**saved, field: value})
        with self.assertRaises(RuntimeError):
            hub.get_signal_rule('r')

    def test_window_geometry_roundtrip_and_validation(self) -> None:
        geom = WindowGeometry(
            hwnd=1024,
            pid=4321,
            process_name="notepad.exe",
            title="Untitled",
            left=10,
            top=20,
            width=800,
            height=600,
            dpi_scale=1.5,
            is_foreground=True,
        )
        self.assertEqual(geom.rect, (10, 20, 800, 600))
        payload = json.loads(json.dumps(geom.to_dict()))
        self.assertEqual(WindowGeometry.from_dict(payload), geom)
        with self.assertRaises(FrozenInstanceError):
            geom.title = "Mutated"  # type: ignore[misc]
        with self.assertRaises(ValueError):
            WindowGeometry(1, 1, "a", "b", 0, 0, -1, 10)
        with self.assertRaises(ValueError):
            WindowGeometry(1, 1, "a", "b", 0, 0, 10, 10, dpi_scale=0.0)

    def test_semantic_node_roundtrip(self) -> None:
        node = SemanticNode(
            node_id="btn_ok",
            role="Button",
            name="OK",
            value=None,
            rect=[1, 2, 100, 40],  # type: ignore[arg-type]
            actionable=True,
            patterns=["Invoke", "Focus"],  # type: ignore[arg-type]
        )
        self.assertEqual(node.rect, (1, 2, 100, 40))
        self.assertEqual(node.patterns, ("Invoke", "Focus"))
        self.assertEqual(SemanticNode.from_dict(node.to_dict()), node)
        with self.assertRaises(ValueError):
            SemanticNode(node_id="x", role="Button", rect=(1, 2, 3))  # type: ignore[arg-type]

    def test_action_intent_roundtrip_and_tier_bounds(self) -> None:
        raw_params = {"nested": {"flag": True}}
        intent = ActionIntent(
            intent_id="int_001",
            domain="fs",
            operation="read_text",
            target="notes.md",
            params=raw_params,
            preferred_tier="tier0",  # type: ignore[arg-type]
            max_tier="tier2",  # type: ignore[arg-type]
            origin_trust="user_verified",  # type: ignore[arg-type]
            taint_tags=["clean_input"],  # type: ignore[arg-type]
        )
        raw_params["nested"]["flag"] = False
        self.assertTrue(intent.params["nested"]["flag"])
        self.assertEqual(intent.preferred_tier, ChannelTier.TIER_0_PROGRAMMATIC)
        self.assertEqual(intent.max_tier, ChannelTier.TIER_2_SEMANTIC_AX)
        self.assertEqual(intent.origin_trust, OriginTrust.USER_VERIFIED)
        self.assertEqual(ActionIntent.from_dict(intent.to_dict()), intent)

        with self.assertRaises(ValueError):
            ActionIntent(
                intent_id="bad_tier",
                domain="ui",
                operation="click",
                preferred_tier=ChannelTier.TIER_3_VISUAL_GUI,
                max_tier=ChannelTier.TIER_1_PROTOCOL,
            )

    def test_action_receipt_and_compiled_skill_roundtrip(self) -> None:
        receipt = ActionReceipt(
            intent_id="int_001",
            ok=True,
            channel_used=ChannelTier.TIER_1_PROTOCOL,
            approval_tier=ApprovalTier.L1_APPROVAL,
            pre_guard_passed=True,
            output={"status": 200},
            post_diff={"changed": ["a.txt"]},
            error=None,
            elapsed_ms=12.5,
        )
        self.assertEqual(ActionReceipt.from_dict(receipt.to_dict()), receipt)

        blocked = ActionReceipt(
            intent_id="int_002",
            ok=False,
            channel_used=None,
            approval_tier=ApprovalTier.L2_FORBIDDEN,
            pre_guard_passed=False,
            error="Blocked by policy guard",
        )
        self.assertEqual(ActionReceipt.from_dict(blocked.to_dict()), blocked)

        skill = CompiledJizaishiki(
            skill_id="sk_001",
            name="Export Notes",
            domain="docs",
            trigger_pattern="^export notes$",
            tier=ChannelTier.TIER_0_PROGRAMMATIC,
            steps=[{"op": "read", "target": "a.md"}],  # type: ignore[arg-type]
            input_schema={"type": "object", "required": ["path"]},
            seal_hmac="abc123",
        )
        self.assertEqual(CompiledJizaishiki.from_dict(skill.to_dict()), skill)

    def test_channel_driver_protocol_and_error(self) -> None:
        driver = _DummyDriver()
        self.assertIsInstance(driver, ChannelDriver)
        intent = ActionIntent(intent_id="i1", domain="fs", operation="echo", target="hello")
        self.assertTrue(driver.supports(intent))
        receipt = driver.execute(intent)
        self.assertTrue(receipt.ok)
        self.assertEqual(receipt.output, {"echo": "hello"})

        err = UnsupportedChannelError(
            "UIA unavailable",
            tier=ChannelTier.TIER_2_SEMANTIC_AX,
            operation="click",
        )
        self.assertIsInstance(err, RuntimeError)
        self.assertEqual(err.tier, ChannelTier.TIER_2_SEMANTIC_AX)
        self.assertEqual(err.operation, "click")


class TestSQLiteHub(unittest.TestCase):
    def test_wal_setup_survives_a_competing_first_client(self):
        from contextlib import closing
        import sqlite3
        from unittest.mock import patch

        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "cold.db"
            with closing(sqlite3.connect(db)) as first:
                first.execute("CREATE TABLE demo(n)")
                first.execute("BEGIN")
                first.execute("SELECT * FROM demo").fetchall()
                busy = []

                class SecondClient(sqlite3.Connection):
                    def execute(self, *args, **kwargs):
                        try:
                            return super().execute(*args, **kwargs)
                        except sqlite3.OperationalError as exc:
                            busy.append(exc.sqlite_errorcode)
                            first.rollback()
                            raise

                with closing(sqlite3.connect(db, timeout=0, factory=SecondClient)) as second:
                    with patch("sqlite3.connect", return_value=second), JizaiSQLiteHub(db) as hub:
                        self.assertEqual(hub.journal_mode, "wal")
                        self.assertEqual(busy, [sqlite3.SQLITE_BUSY])

    def test_signal_rule_concurrent_updates_keep_creation_and_order(self):
        from concurrent.futures import ThreadPoolExecutor
        rule = {'rule_id': 'r', 'domain': 'demo', 'operation': 'run', 'target': 't'}
        with JizaiSQLiteHub(':memory:') as hub:
            created = hub.save_signal_rule(rule)['created_at']
            with ThreadPoolExecutor(max_workers=4) as pool:
                saved = list(pool.map(hub.save_signal_rule, ({**rule, 'revision': i} for i in range(20))))
            self.assertTrue(all(row['created_at'] == created for row in saved))
            hub.save_signal_rule({**rule, 'rule_id': 'a', 'target_id': 'app'})
            self.assertEqual([r['rule_id'] for r in hub.list_signal_rules()], ['a', 'r'])
            self.assertEqual(hub.list_signal_rules(target_id="app' OR 1=1 --"), [])
            self.assertEqual(hub.stats()['signal_rules'], 2)

    def test_wal_mode_receipts_skills_and_audit_chain(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_file = Path(tmp) / "hub.db"
            with JizaiSQLiteHub(db_path=db_file) as hub:
                self.assertEqual(hub.journal_mode, "wal")
                self.assertEqual(hub.get_meta("schema_version"), "1")
                hub.set_meta("custom", "ok")
                self.assertEqual(hub.get_meta("custom"), "ok")

                intent = ActionIntent(
                    intent_id="int_wal_1",
                    domain="fs",
                    operation="write",
                    target="demo.txt",
                )
                receipt = ActionReceipt(
                    intent_id="int_wal_1",
                    ok=True,
                    channel_used=ChannelTier.TIER_0_PROGRAMMATIC,
                    elapsed_ms=3.5,
                )
                row_id = hub.record_receipt(intent, receipt)
                self.assertGreater(row_id, 0)
                loaded_receipts = hub.list_receipts(intent_id="int_wal_1")
                self.assertEqual(len(loaded_receipts), 1)
                self.assertEqual(loaded_receipts[0]["intent"], intent)
                self.assertEqual(loaded_receipts[0]["receipt"], receipt)

                skill = CompiledJizaishiki(
                    skill_id="sk_wal_1",
                    name="Demo Skill",
                    domain="fs",
                    trigger_pattern="demo",
                    steps=({"op": "noop"},),
                    seal_hmac="deadbeef",
                )
                hub.save_skill(skill)
                self.assertEqual(hub.get_skill("sk_wal_1"), skill)
                self.assertEqual(len(hub.list_skills(domain="fs")), 1)
                self.assertTrue(hub.delete_skill("sk_wal_1"))
                self.assertIsNone(hub.get_skill("sk_wal_1"))

                ev1 = hub.append_audit_event("intent.queued", {"step": 1}, intent_id="int_wal_1")
                ev2 = hub.append_audit_event("intent.done", {"step": 2}, intent_id="int_wal_1")
                self.assertEqual(ev2["prev_hash"], ev1["event_hash"])
                ok, msg = hub.verify_audit_chain()
                self.assertTrue(ok, msg)

                # Simulate tampering and confirm chain verification detects it.
                with hub.transaction() as conn:
                    conn.execute(
                        "UPDATE audit_events SET payload_json = ? WHERE seq = ?",
                        ('{"step":999}', ev1["seq"]),
                    )
                ok_after, reason = hub.verify_audit_chain()
                self.assertFalse(ok_after)
                self.assertIn("Tampered", reason)

                stats = hub.stats()
                self.assertEqual(stats["receipts"], 1)
                self.assertEqual(stats["audit_events"], 2)

            self.assertTrue(hub.closed)
            with self.assertRaises(RuntimeError):
                hub.get_meta("schema_version")


class TestJizaiKernel(unittest.TestCase):
    def test_escalation_provider_unload_fallback_and_exact_kind(self):
        with JizaiKernel(db_path=':memory:', auto_load_plugins=False) as kernel:
            first, second = object(), object()
            kernel.providers.register('escalation_advisor', 'base', first)
            kernel.register_plugin(
                lambda ctx: ctx.register_provider('escalation_advisor', 'preferred', second, priority=0),
                name='advisor_plugin')
            self.assertIs(kernel.providers.get('escalation_advisor'), second)
            self.assertTrue(kernel.unload_plugin('advisor_plugin'))
            self.assertIs(kernel.providers.get('escalation_advisor'), first)
            self.assertTrue(kernel.providers.unregister('escalation_advisor', 'base'))
            self.assertIsNone(kernel.providers.get('escalation_advisor'))
            for kind in ('Escalation_Advisor', None):
                with self.subTest(kind=kind), self.assertRaises(ValueError):
                    kernel.providers.get(kind)

    def test_env_helpers(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            resolved = resolve_jizai_home(env={ENV_HOME: tmp})
            self.assertEqual(resolved, Path(tmp).resolve())
        self.assertTrue(is_plugins_disabled({ENV_DISABLE_PLUGINS: "1"}))
        self.assertTrue(is_plugins_disabled({ENV_DISABLE_PLUGINS: "true"}))
        self.assertFalse(is_plugins_disabled({ENV_DISABLE_PLUGINS: "0"}))
        self.assertEqual(
            get_disabled_plugin_names({ENV_DISABLED_PLUGINS: "Alpha, beta;GAMMA"}),
            frozenset({"alpha", "beta", "gamma"}),
        )

    def test_hook_bus_priority_and_fault_isolation(self) -> None:
        bus = HookBus()
        order: list[str] = []

        def first(x: int) -> int:
            order.append("first")
            return x + 1

        def broken(x: int) -> int:
            order.append("broken")
            raise RuntimeError("boom")

        def last(x: int) -> int:
            order.append("last")
            return x * 2

        bus.register("act", last, priority=200)
        bus.register("act", broken, plugin_name="bad_plug", priority=100)
        bus.register("act", first, priority=10)

        res = bus.emit("act", 5)
        self.assertEqual(order, ["first", "broken", "last"])
        self.assertFalse(res.ok)
        self.assertEqual(res.results, (6, 10))
        self.assertEqual(len(res.errors), 1)
        self.assertEqual(res.errors[0].plugin_name, "bad_plug")

    def test_three_slots_plugin_isolation_and_entry_points(self) -> None:
        class GoodPlugin:
            name = "good_plug"
            version = "0.1.0"

            def __init__(self) -> None:
                self.torn_down = False

            def setup(self, ctx) -> None:
                ctx.register_hook("on_ping", lambda msg: f"pong:{msg}", priority=50)
                ctx.register_provider("channel_driver", "dummy", _DummyDriver(), priority=10)
                ctx.register_command("hello", lambda args: f"hi:{len(args)}", summary="Greet")

            def teardown(self, kernel) -> None:
                self.torn_down = True

        class BadPlugin:
            name = "bad_plug"

            def setup(self, ctx) -> None:
                ctx.register_hook("on_ping", lambda msg: "should_rollback")
                ctx.register_provider("policy_guard", "broken_guard", object())
                raise ValueError("broken setup")

        with tempfile.TemporaryDirectory() as tmp:
            env = {
                ENV_HOME: tmp,
                ENV_DISABLED_PLUGINS: "skipped_plug",
            }
            good = GoodPlugin()
            eps = [
                _FakeEntryPoint("good_plug", "pkg:good", lambda: good),
                _FakeEntryPoint("bad_plug", "pkg:bad", lambda: BadPlugin()),
                _FakeEntryPoint("skipped_plug", "pkg:skip", lambda: GoodPlugin()),
            ]
            with JizaiKernel(home=tmp, env=env, auto_load_plugins=False) as kernel:
                records = kernel.load_entry_point_plugins(entry_points=eps)
                by_name = {rec.name: rec for rec in records}
                self.assertEqual(by_name["good_plug"].status, "loaded")
                self.assertEqual(by_name["bad_plug"].status, "failed")
                self.assertEqual(by_name["skipped_plug"].status, "skipped")

                # Failed plugin slots must have been rolled back.
                self.assertIsNone(kernel.providers.get("policy_guard", "broken_guard"))
                emit_res = kernel.hooks.emit("on_ping", "ok")
                self.assertTrue(emit_res.ok)
                self.assertEqual(emit_res.results, ("pong:ok",))

                # Valid provider and command work; invalid provider kind is rejected.
                self.assertIsInstance(kernel.providers.get("channel_driver"), _DummyDriver)
                self.assertEqual(kernel.commands.dispatch("hello", ["a", "b"]), "hi:2")
                with self.assertRaises(ValueError):
                    kernel.providers.register("invalid_kind", "x", object())

                status = kernel.status()
                self.assertEqual(status["loaded_plugins"], ["good_plug"])
                self.assertEqual(status["providers"]["channel_driver"], ["dummy"])
                self.assertEqual(status["commands"], ["hello"])

                self.assertTrue(kernel.unload_plugin("good_plug"))
                self.assertTrue(good.torn_down)
                self.assertEqual(kernel.hooks.handler_count(), 0)
                self.assertIsNone(kernel.providers.get("channel_driver"))
                self.assertIsNone(kernel.commands.get("hello"))

    def test_cli_status_smoke(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = cli_main(["--home", tmp, "status"])
            self.assertEqual(rc, 0)
            payload = json.loads(buf.getvalue())
            self.assertEqual(payload["version"], __version__)
            self.assertEqual(payload["storage"]["journal_mode"], "wal")


if __name__ == "__main__":
    unittest.main()
