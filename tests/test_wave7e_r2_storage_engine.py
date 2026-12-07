"""Atomic storage, credential persistence, and provider close regressions."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import json
from pathlib import Path
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

from jizaihou.compiler.weaver import JizaishikiCompiler
from jizaihou.core.contracts import ActionIntent, ActionReceipt
from jizaihou.core.storage import JizaiSQLiteHub
from jizaihou.engine import JizaiEngine
from jizaihou.protocol.jrp import JrpSlotServer
from jizaihou.state import LiveStateSlot


class StorageEngineRegressionTests(unittest.TestCase):
    def setUp(self):
        self.home = Path(self.enterContext(tempfile.TemporaryDirectory()))

    def test_concurrent_failure_counts_shared_and_independent_connections(self):
        for connections in (1, 3):
            with self.subTest(connections=connections), ExitStack() as stack:
                hubs = [stack.enter_context(JizaiSQLiteHub(self.home / f'{connections}.db'))
                        for _ in range(connections)]
                compilers = [JizaishikiCompiler(hub) for hub in hubs]
                compiler = compilers[0]
                skill = compiler.compile_action_macro('counter', 'demo', 'never',
                    [ActionIntent('step', 'demo', 'query')])
                # Widen the real read/write gap without replacing either operation.
                for hub in hubs:
                    read = hub.get_skill_runtime_state
                    def slow_read(skill_id, read=read):
                        state = read(skill_id)
                        time.sleep(.02)
                        return state
                    stack.enter_context(patch.object(hub, 'get_skill_runtime_state', slow_read))
                start = threading.Barrier(6)
                def fail(index):
                    start.wait(5)
                    return compilers[index % connections].record_outcome(
                        skill.skill_id, False, error='failure')
                with ThreadPoolExecutor(max_workers=6) as pool:
                    outcomes = list(pool.map(fail, range(6)))
                state = hubs[0].get_skill_runtime_state(skill.skill_id)
                self.assertEqual((state['consecutive_failures'], state['total_runs']), (6, 6))
                self.assertTrue(state['suspended'])
                self.assertEqual(sorted(x['total_runs'] for x in outcomes), list(range(1, 7)))
                self.assertEqual(sum(x['status'] == 'active' for x in outcomes), 2)
                compiler.record_outcome(skill.skill_id, True)
                state = hubs[-1].get_skill_runtime_state(skill.skill_id)
                self.assertEqual((state['consecutive_failures'], state['last_error']), (0, ''))
                self.assertTrue(state['suspended'])
                compiler.enable_skill(skill.skill_id)
                self.assertEqual(compiler.record_outcome(skill.skill_id, False)['total_runs'], 8)
                self.assertFalse(compiler.is_suspended(skill.skill_id))
                self.assertIsNone(compiler.record_outcome('missing', False))

    def test_outer_transaction_owns_nested_helpers_and_rollback(self):
        with JizaiSQLiteHub(home=self.home) as hub, JizaiSQLiteHub(home=self.home) as observer:
            for invalid, error in ((True, TypeError), ('INVALID', ValueError)):
                with self.assertRaises(error), hub.transaction(mode=invalid):
                    self.fail('invalid transaction mode accepted')
            intent = ActionIntent('transaction', 'demo', 'query')
            receipt = ActionReceipt(intent.intent_id, True)
            hub.set_meta('existing', 'original')
            with self.assertRaisesRegex(RuntimeError, 'rollback'):
                with hub.transaction():
                    hub.set_meta('existing', 'changed')
                    with hub.transaction(mode='IMMEDIATE'):
                        hub.set_meta('new', 'value')
                        hub.record_receipt(intent, receipt)
                        self.assertTrue(hub.save_run({'run_id': 'nested', 'revision': 1}, expected_revision=None))
                    raise RuntimeError('rollback')
            self.assertEqual(observer.get_meta('existing'), 'original')
            self.assertIsNone(observer.get_meta('new'))
            self.assertEqual(observer.list_receipts(), [])
            self.assertIsNone(observer.get_run('nested'))
            self.assertFalse(hub._conn.in_transaction)
            with hub.transaction(mode=' immediate '):
                hub.set_meta('existing', 'committed')
                hub.record_receipt(intent, receipt)
                self.assertTrue(hub.save_run({'run_id': 'nested', 'revision': 1}, expected_revision=None))
                self.assertEqual(observer.get_meta('existing'), 'original')
                self.assertEqual(observer.list_receipts(), [])
            self.assertEqual(observer.get_meta('existing'), 'committed')
            self.assertEqual(len(observer.list_receipts()), 1)
            self.assertEqual(observer.get_run('nested')['revision'], 1)

    def test_execute_persists_redacted_credentials_without_changing_transport(self):
        token, api_key = 'transport-fixture-credential', 'api-fixture-credential'
        slot = LiveStateSlot('remote', {'value': 17})
        self.addCleanup(slot.close)
        with JrpSlotServer(slot, auth_token=token, access_mode='inspect_only') as server, \
                JizaiEngine(home=self.home, load_plugins=False) as engine:
            intent = ActionIntent('inspect', 'demo', 'state_inspect', server.endpoint,
                {'path': 'value', 'auth_token': token, 'nested': [{'API-Key': api_key}],
                 'echo': f'{token} / {api_key}', 'keep': False})
            before = intent.to_dict()
            receipt = engine.execute(intent)
            self.assertTrue(receipt.ok, receipt.error)
            self.assertEqual(receipt.output['value'], 17)
            self.assertEqual(intent.to_dict(), before)
            hub = engine.kernel.storage
            stored = hub.list_receipts()[0]
            self.assertEqual(stored['intent'].params['keep'], False)
            self.assertEqual(stored['receipt'].output['value'], 17)
            text = json.dumps([stored['intent'].to_dict(), stored['receipt'].to_dict()])
            with hub.transaction() as conn:
                raw = str(conn.execute('SELECT * FROM action_receipts').fetchall()[0][:])
            for secret in (token, api_key):
                self.assertNotIn(secret, text)
                self.assertNotIn(secret, raw)
            db_path = Path(hub.db_path)
        self.assertNotIn(token.encode(), db_path.read_bytes())
        self.assertNotIn(api_key.encode(), db_path.read_bytes())

    def test_cookie_header_values_are_redacted_through_execute_and_raw_sql(self):
        headers = ('Cookie: first=FIRST_PRIVATE; session=SESSION_PRIVATE',
                   'cOoKiE:\tfirst=FIRST_PRIVATE;session=SESSION_PRIVATE\r\nX-Trace: keep',
                   '{"Cookie": "first=FIRST_PRIVATE; session=SESSION_PRIVATE", "trace": "keep"}')
        root = {'text': ''}
        with JizaiEngine(home=self.home, load_plugins=False) as engine:
            engine.register_state_slot('cookie', root)
            hub = engine.kernel.storage
            for index, header in enumerate(headers):
                with self.subTest(header=header):
                    root['text'] = header
                    intent = ActionIntent(f'cookie-{index}', 'demo', 'state_inspect', 'cookie',
                                          {'path': 'text'})
                    receipt = engine.execute(intent)
                    self.assertTrue(receipt.ok, receipt.error)
                    self.assertEqual(receipt.output['value'], header)
                    self.assertEqual(intent.params, {'path': 'text'})
                    stored = hub.list_receipts(intent_id=intent.intent_id)[0]['receipt']
                    with hub.transaction() as conn:
                        raw = ' '.join(conn.execute(
                            'SELECT intent_json, receipt_json FROM action_receipts WHERE intent_id=?',
                            (intent.intent_id,)).fetchone())
                    for secret in ('FIRST_PRIVATE', 'SESSION_PRIVATE'):
                        self.assertNotIn(secret, json.dumps(stored.to_dict()))
                        self.assertNotIn(secret, raw)
                    self.assertIn('[REDACTED]', stored.output['value'])
                    if index == 1:
                        self.assertIn('\r\nX-Trace: keep', stored.output['value'])
                    if index == 2:
                        self.assertIn('"trace": "keep"', stored.output['value'])

    def test_ansi_and_bare_header_credentials_never_reach_receipts_or_sql(self):
        cases = [({}, 'Authorization: Bearer\x1b[0m ANSI_PRIVATE', ('ANSI_PRIVATE',)),
                 ({'Cookie': 'first=FIRST_PRIVATE; session="SESSION_PRIVATE"; empty='},
                  'FIRST_PRIVATE / SESSION_PRIVATE', ('FIRST_PRIVATE', 'SESSION_PRIVATE')),
                 ({'authori\x1b[0mzation': 'Be\x1b[0marer HEADER_\x1b[0mPRIVATE'},
                  '\x1b[31mHEADER_PRIVATE\x1b[0m', ('HEADER_PRIVATE',))]
        cases += [({'authorization': f'{scheme} HEADER_PRIVATE'}, 'HEADER_PRIVATE', ('HEADER_PRIVATE',))
                  for scheme in ('Bearer', 'Basic', 'Token', 'ApiKey')]
        root = {'text': ''}
        with JizaiEngine(home=self.home, load_plugins=False) as engine:
            engine.register_state_slot('headers', root)
            hub = engine.kernel.storage
            for index, (params, text, secrets) in enumerate(cases):
                with self.subTest(index=index):
                    root['text'] = text
                    intent = ActionIntent(f'headers-{index}', 'demo', 'state_inspect', 'headers',
                                          {'path': 'text', **params})
                    original = intent.to_dict()
                    receipt = engine.execute(intent)
                    self.assertTrue(receipt.ok, receipt.error)
                    self.assertEqual(receipt.output['value'], text)
                    self.assertEqual(intent.to_dict(), original)
                    stored = hub.list_receipts(intent_id=intent.intent_id)[0]
                    with hub.transaction() as conn:
                        raw = ' '.join(conn.execute(
                            'SELECT intent_json, receipt_json FROM action_receipts WHERE intent_id=?',
                            (intent.intent_id,)).fetchone())
                    saved = json.dumps([stored['intent'].to_dict(), stored['receipt'].to_dict()])
                    for secret in secrets:
                        self.assertNotIn(secret, saved)
                        self.assertNotIn(secret, raw)
                    self.assertNotIn('\x1b', stored['receipt'].output['value'])

    def test_receipt_nested_keys_text_and_cross_field_reflections(self):
        secrets = ['auth-fixture', 'token-fixture', 'key-fixture', 'secret-fixture',
                   'password-fixture', 'Bearer header-fixture', 'sid=cookie-fixture']
        values = dict(zip(('Auth_Token', 'TOKEN', 'api_key', 'client-secret',
                           'Password', 'AUTHORIZATION', 'Cookie'), secrets))
        intent = ActionIntent('nested', 'demo', 'query', params={'nested': (values,), 'keep': None})
        receipt = ActionReceipt('nested', False,
            output={'reflected': secrets, secrets[0]: 'echo', 'count': 3},
            post_diff={'token': {'nested': ['opaque-fixture']}, 'echo': 'opaque-fixture'},
            error=' '.join(secrets) + ' api_key="text-fixture" Bearer standalone-fixture sk-example')
        original = (intent.to_dict(), receipt.to_dict())
        with JizaiSQLiteHub(home=self.home) as hub:
            hub.record_receipt(intent, receipt)
            stored = hub.list_receipts()[0]
            text = json.dumps([stored['intent'].to_dict(), stored['receipt'].to_dict()])
            for secret in (*secrets, 'opaque-fixture', 'text-fixture', 'standalone-fixture', 'sk-example'):
                self.assertNotIn(secret, text)
            self.assertEqual(stored['receipt'].output['count'], 3)
            self.assertIsNone(stored['intent'].params['keep'])
            self.assertEqual((intent.to_dict(), receipt.to_dict()), original)
            with self.assertRaises(TypeError):
                hub.record_receipt(ActionIntent('bad', 'demo', 'query', params={'x': object()}), receipt)
            self.assertEqual(len(hub.list_receipts()), 1)

    def test_overlapping_credentials_and_short_tokens_keep_receipt_contract(self):
        with JizaiSQLiteHub(home=self.home) as hub:
            for token, text in (('sk-', 'sk-overlap'),
                                ('prefix Bearer ', 'prefix Bearer overlap'), ('1', '1')):
                with self.subTest(token=token):
                    intent = ActionIntent('overlap', 'demo', 'query', params={'auth_token': token})
                    receipt = ActionReceipt('overlap', False, output={'value': 1}, error=text)
                    hub.record_receipt(intent, receipt)
                    stored = hub.list_receipts(limit=1)[0]
                    self.assertEqual(stored['receipt'].error, '[REDACTED]')
                    self.assertEqual(stored['receipt'].output, {'value': 1})
                    self.assertEqual(stored['intent'].preferred_tier, intent.preferred_tier)
                    self.assertEqual(intent.params['auth_token'], token)

    def test_refresh_during_blocked_close_cannot_revive_provider(self):
        with JizaiEngine(home=self.home, load_plugins=False) as engine:
            slot = LiveStateSlot('provider', {'value': 1})
            self.addCleanup(slot.close)
            engine.kernel.providers.register('state_adapter', 'fixture', slot)
            engine.register_target(target_id='shared', slot_id='provider')
            self.assertTrue(engine.close_target('shared')['ok'])
            self.assertIs(engine.state_slots['provider'], slot)
            log = self.home / 'source.log'
            log.write_text('ready\n', encoding='utf-8')
            engine.open_signal_session(session_id='signal', log_paths=(log,))
            engine.register_target(target_id='provider', signal_session_id='signal')
            entered, release = threading.Event(), threading.Event()
            close_signal = engine.close_signal_session
            def blocked_close(*args, **kwargs):
                entered.set()
                if not release.wait(5):
                    raise TimeoutError('close release')
                return close_signal(*args, **kwargs)
            def refresh():
                for _ in range(30):
                    engine.refresh_providers()
                    self.assertNotIn('provider', engine.state_slots)
                    self.assertIsNone(engine.get_target('provider'))
            with patch.object(engine, 'close_signal_session', side_effect=blocked_close), \
                    ThreadPoolExecutor(max_workers=2) as pool:
                closing = pool.submit(engine.close_target, 'provider')
                try:
                    self.assertTrue(entered.wait(3))
                    pool.submit(refresh).result(3)
                finally:
                    release.set()
                self.assertTrue(closing.result(3)['ok'])
            refresh()
            self.assertFalse(engine.close_target('provider')['ok'])
            engine.kernel.providers.unregister('state_adapter', 'fixture')
            replacement = LiveStateSlot('provider', {'value': 2})
            engine.kernel.providers.register('state_adapter', 'new', replacement)
            self.assertIs(engine.state_slots['provider'], replacement)


if __name__ == '__main__':
    unittest.main()
