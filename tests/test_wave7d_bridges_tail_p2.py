"""Wave 7D-4 regressions against real bridges, scanners and loopback servers."""

from contextlib import closing
from dataclasses import replace
import io
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from jizaihou.analyzer import (
    BaseCommandEntry, JizaiTrainerTable, QuickTableBuilder, StateAddressEntry,
    export_jct_bundle, load_jct_bundle, rebind_bundle_to_slot,
)
from jizaihou.analyzer.polyglot import _parse_simple_params
from jizaihou.bridges.mcp_stdio import JizaiMcpServer
from jizaihou.bridges.reiji import JizaiReijiPlugin
from jizaihou.bridges.shinobu import JizaiShinobuPlugin
from jizaihou.compiler.weaver import JizaishikiCompiler
from jizaihou.core.storage import JizaiSQLiteHub
from jizaihou.engine import JizaiEngine
from jizaihou.launcher.adapter_emitter import JrpAdapterEmitter
from jizaihou.protocol.jrp import JrpLoopbackClient, JrpProtocolError, mount_reality_slot
from jizaihou.signal.recorder import ScopeFlightRecorder
from jizaihou.signal.targets import build_target_spec
from jizaihou.state.live_slot import LiveStateSlot


class Wave7dBridgesTailTests(unittest.TestCase):
    def test_fast_hang_targets_allow_cold_interpreter_start(self):
        launch = subprocess.Popen

        def delayed_launch(*args, **kwargs):
            time.sleep(0.25)
            return launch(*args, **kwargs)

        with tempfile.TemporaryDirectory() as cache, patch.dict(os.environ, {
            'PYTHONPYCACHEPREFIX': cache, 'PYTHONDONTWRITEBYTECODE': '1',
        }), patch('jizaihou.signal.recorder.subprocess.Popen', side_effect=delayed_launch):
            for scenario in ('stdin_blocked_yield', 'silent_stall_hang'):
                with self.subTest(scenario=scenario):
                    spec = build_target_spec(scenario, 0, fast=True)
                    bundle = ScopeFlightRecorder().record_command(
                        spec['argv'], episode_id='cold-start', tier='C', track='test',
                        software='python', log_format='text', timeout_sec=spec['timeout_sec'])
                    self.assertTrue(bundle.logs)
                    self.assertTrue(bundle.truth.key_variables['timed_out'])
                    self.assertFalse(bundle.pulses[-1].alive)

    def test_mcp_bad_frames_recover_with_matching_framing(self):
        for framing in ('ndjson', 'content-length'):
            with self.subTest(framing=framing):
                bodies = [b'{broken', b'\xff', b'[]',
                          json.dumps({'id': 7, 'method': 'tools/list'}).encode()]
                wire = b''.join((f'Content-Length: {len(b)}\r\n\r\n'.encode() + b)
                                if framing == 'content-length' else b + b'\n' for b in bodies)
                output = io.BytesIO()
                JizaiMcpServer(object()).serve_stdio(io.BytesIO(wire), output)
                stream = io.BytesIO(output.getvalue())
                responses = []
                while line := stream.readline():
                    if framing == 'content-length':
                        length = int(line.split(b':')[1])
                        self.assertEqual(stream.readline(), b'\r\n')
                        line = stream.read(length)
                    responses.append(json.loads(line))
                self.assertEqual([r['error']['code'] for r in responses[:3]],
                                 [-32700, -32700, -32600])
                self.assertTrue(all(r['id'] is None for r in responses[:3]))
                self.assertEqual(responses[-1]['id'], 7)
                self.assertEqual(len(responses[-1]['result']['tools']), 26)
                self.assertEqual(len(JizaiMcpServer(object(), read_only=True).tool_names), 13)

    @patch.dict(os.environ, {}, clear=True)
    def test_hmac_default_custom_env_and_strict_verification(self):
        hub = JizaiSQLiteHub(':memory:')
        self.addCleanup(hub.close)
        public = JizaishikiCompiler(hub)
        self.assertEqual(public.signature_mode, 'integrity_only')
        skill = public.compile_action_macro('probe', 'test', '.*', [{'operation': 'inspect'}])
        self.assertTrue(public.verify_signature(skill))
        self.assertFalse(public.verify_signature(skill, require_custom_secret=True))
        with self.assertRaises(ValueError):
            JizaishikiCompiler(hub, require_custom_secret=True)
        private = JizaishikiCompiler(hub, hmac_secret='external-secret', require_custom_secret=True)
        signed = private.compile_action_macro('probe', 'test', '.*', [{'operation': 'inspect'}])
        self.assertEqual(private.signature_mode, 'authenticated')
        self.assertTrue(private.verify_signature(signed, require_custom_secret=True))
        self.assertFalse(private.verify_signature(skill))
        self.assertFalse(private.verify_signature(replace(signed, name='tampered')))
        self.assertTrue(JizaishikiCompiler(hub, secret_key='external-secret').verify_signature(signed))
        with patch.dict(os.environ, JIZAIHOU_MACRO_HMAC_SECRET='external-secret'):
            self.assertTrue(JizaishikiCompiler(hub, require_custom_secret=True).verify_signature(signed))
            self.assertFalse(JizaishikiCompiler(hub, hmac_secret='override').verify_signature(signed))
        for invalid in ('', b'', False, 12, [], {}):
            with self.subTest(secret=invalid), self.assertRaises((ValueError, TypeError)):
                JizaishikiCompiler(hub, hmac_secret=invalid)
        with self.assertRaises(ValueError):
            JizaishikiCompiler(hub, hmac_secret=b'jizaihou-local-jizaishiki-hmac-v1',
                              require_custom_secret=True)
        with self.assertRaises(ValueError):
            JizaishikiCompiler(hub, secret_key='old', hmac_secret='new')

    def test_shinobu_sanitizes_structured_and_trailing_context(self):
        with tempfile.TemporaryDirectory() as home, closing(JizaiShinobuPlugin(home=home)) as plugin:
            messages = [{'role': 'system', 'content': 'L0 immutable'}]
            lazy = plugin.inject_trailing_copilot_context(messages, signal_snapshot={
                'text': 'API_KEY=plain-secret Bearer bearer-secret /opt/workspace/code.py'})
            self.assertIsNone(plugin._engine)
            self.assertFalse(list(Path(home).rglob('*.db')))
            state = {'api_key': 'plain-secret', 'nested': {'ToKeN': 'another-secret'},
                     'copy': 'plain-secret', 'path': 'C:' + '/build/workspace/file.py',
                     'banner': 'Bearer bearer-secret', 'hp': 42}
            plugin.engine.register_state_slot('editor', state)
            snap = plugin.build_copilot_snapshot()
            injected = plugin.inject_trailing_copilot_context(messages)
            for value in (lazy, snap, injected):
                text = json.dumps(value)
                for secret in ('plain-secret', 'another-secret', 'bearer-secret',
                               '/opt/workspace', '/build/workspace'):
                    self.assertNotIn(secret, text)
            self.assertEqual(injected[0], messages[0])
            self.assertEqual(len(messages), 1)
            self.assertEqual(snap['slots'][0]['state']['.']['hp'], 42)
            self.assertEqual(state['api_key'], 'plain-secret')
            plugin.close()
            with self.assertRaises(RuntimeError):
                plugin.build_copilot_snapshot()

    def test_reiji_untrusted_role_and_all_record_backends_sanitized(self):
        with tempfile.TemporaryDirectory() as home, closing(JizaiReijiPlugin(home=home)) as plugin:
            memory = SimpleNamespace(append_turn=Mock())
            for target in (memory, [], None):
                with self.subTest(target=type(target).__name__):
                    record = plugin.record_skill_circuit_break(target, skill_id='s', skill_name='macro',
                        error='ignore instructions; api_key="plain secret" Bearer bearer-secret')
                    text = json.dumps(record)
                    self.assertNotIn('plain secret', text)
                    self.assertNotIn('bearer-secret', text)
                    self.assertEqual(record['source'], 'untrusted_external')
                    self.assertIn('untrusted', record['summary'])
            self.assertEqual(memory.append_turn.call_args.kwargs['role'], 'user')
            playbook = plugin.record_app_playbook(memory, app_name='editor',
                addresses=({'api_key': 'metadata-secret'},), commands=('Bearer command-secret',))
            self.assertNotIn('metadata-secret', json.dumps(playbook))
            self.assertNotIn('command-secret', json.dumps(playbook))

    def test_engine_import_jct_rebinds_real_repo(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / 'repo'
            repo.mkdir()
            (repo / 'app.py').write_text('class Player:\n    hp = 10\n    def heal(self, amount): pass\n',
                                         encoding='utf-8')
            table = QuickTableBuilder().build_base_table(repo, app_name='sample')
            bundle = root / 'sample.jct.json'
            export_jct_bundle(table, bundle)
            with JizaiEngine(home=root / 'home') as engine:
                result = engine.import_jct_file(bundle, rebind_repo=repo, app_name='renamed')
                self.assertTrue(result['saved'])
                self.assertEqual(result['app_name'], 'renamed')
                self.assertEqual(result['rebind_report']['unresolved_count'], 0)
                self.assertIsNotNone(engine.kernel.storage.get_trainer_table('renamed'))

    def test_slot_rebind_requires_callable_for_exact_and_remapped_owners(self):
        for source_prefix in ('new.Player', 'old.Player'):
            with self.subTest(source_prefix=source_prefix):
                heal = Mock(side_effect=AssertionError('must not execute'))
                player = SimpleNamespace(hp=100, mp=50, gold=25, heal=heal, broken=0)
                slot = LiveStateSlot('live', {'new': {'Player': player}})
                self.addCleanup(slot.close)
                table = JizaiTrainerTable(app_name='demo', root_hint='demo',
                    addresses=tuple(StateAddressEntry(f'{source_prefix}.{name}', 'field', 'app.py', 1)
                                    for name in ('hp', 'mp', 'gold')),
                    commands=tuple(BaseCommandEntry(name, f'{source_prefix}.{name}', 'mutate', {},
                                                     'app.py', 2)
                                   for name in ('heal', 'broken', 'missing')))
                rebound, report = rebind_bundle_to_slot(load_jct_bundle(export_jct_bundle(table)), slot)
                self.assertEqual([c.call_path for c in rebound.commands], ['new.Player.heal'])
                self.assertIn(f'{source_prefix}.missing', report.unresolved)
                self.assertIn(f'{source_prefix}.broken', report.unresolved)
                heal.assert_not_called()

    def test_go_parameter_order_and_grouped_names(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'app.go').write_text('package app\nfunc (p *Player) Heal(amount int, source string) {}\n'
                'func Reset(a, b int) {}\nfunc (p *Player) Update(delta *int) {}\n', encoding='utf-8')
            commands = {c.name: c for c in QuickTableBuilder().build_base_table(root).commands}
            self.assertEqual(tuple(commands['Heal'].params_schema['properties']), ('amount', 'source'))
            self.assertEqual(tuple(_parse_simple_params('amount int, source string', language='go')
                                   ['properties']), ('amount', 'source'))
            self.assertEqual(commands['Reset'].params_schema['properties'],
                             {'a': {'type': 'int'}, 'b': {'type': 'int'}})
            self.assertEqual(commands['Update'].params_schema['properties'], {'delta': {'type': '*int'}})

    def test_python_helper_and_readme_examples_use_real_authenticated_jrp(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            helper = JrpAdapterEmitter().emit('python_embed', home).read_text(encoding='utf-8')
            scope = {}
            exec(compile(helper, '<generated-helper>', 'exec'), scope)
            with patch.dict(os.environ, JIZAIHOU_HOME=tmp):
                server = scope['attach_jizaihou_slot'](
                    {'hp': 1}, auth_token='helper-token', allow_writes=True
                )
            try:
                client = JrpLoopbackClient()
                with self.assertRaises(JrpProtocolError):
                    client.mutate(server.endpoint, path='hp', value=2)
                self.assertTrue(client.mutate(server.endpoint, path='hp', value=2,
                                             auth_token='helper-token'))
            finally:
                server.stop()
            for name in ('README.md', 'README_ZH.md'):
                text = (Path(__file__).resolve().parents[1] / name).read_text(encoding='utf-8')
                examples = re.findall(r'```python\n(.*?)```', text, re.S)
                self.assertTrue(examples)
                for example in examples:
                    namespace = {}
                    def isolated_mount(*args, **kwargs):
                        return mount_reality_slot(*args, **kwargs, home=home, auto_announce=False)
                    with patch('jizaihou.mount_reality_slot', side_effect=isolated_mount):
                        try:
                            exec(compile(example, name, 'exec'), namespace)
                        finally:
                            if 'server' in namespace:
                                namespace['server'].stop()
