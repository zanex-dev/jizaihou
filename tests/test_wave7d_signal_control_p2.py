"""Wave 7D: credential, byte-budget, phase and observer regressions."""
from dataclasses import replace
from io import BytesIO
import json
from pathlib import Path
import socket
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
import threading

# Match unittest discovery's sibling-fixture imports for the named suite.
if __package__ == 'tests':
    sys.path.insert(0, str(Path(__file__).resolve().parent))

from jizaihou.compiler.ooda_loop import build_escalation_packet
from jizaihou.core.storage import JizaiSQLiteHub
from jizaihou.launcher.cli_runner import ControlledCliRunner
from jizaihou.protocol.jrp import JrpLoopbackClient, JrpProtocolError, JrpSlotServer, _redact_auth
from jizaihou.protocol.run_events import RunEventBridge
from jizaihou.signal.adapters import MultilineStackAdapter
from jizaihou.signal.detector import JointSignalDetector
from jizaihou.signal.schema import LogLineEvent, ProcessPulseSample, SignalPhase
from jizaihou.state.live_slot import LiveStateSlot


def pulse(ts, **values):
    return replace(ProcessPulseSample(ts, 42, True, 0, 0, 0, 0), **values)


def wire_reply(connect, body):
    request = json.loads(connect.return_value.__enter__.return_value.sendall.call_args.args[0])
    return (json.dumps(dict(jsonrpc="2.0", id=request["id"], **body)) + "\n").encode()


class Wave7dSignalControlTests(unittest.TestCase):
    def test_bridge_strips_ansi_before_builtin_and_literal_redaction(self):
        with JizaiSQLiteHub(':memory:') as hub:
            bridge = RunEventBridge(hub)
            bridge.protect_secret('literal.[credential]+')
            bridge.protect_secret('literal.[credential]+-long')
            raw = ('literal.\x1b[31m[credential]+-long\x1b[0m '
                   'Bea\x1b[32mrer bearer-value sk-\x1b[0mapi-value ghp_\x1b[1mtokenvalue')
            clean = bridge.clean_text(raw)
            self.assertNotIn('\x1b', clean)
            for secret in ('credential', '-long', 'bearer-value', 'api-value', 'token'):
                self.assertNotIn(secret, clean)
            bridge.create('r', target_id='t', cwd='.')
            snap = bridge.require_decision('r', choices=('yes',), prompt=raw)
            self.assertEqual(snap['pending']['prompt'], clean)
            self.assertEqual(bridge.update('r', log_tail=raw)['log_tail'], clean)
            with self.assertRaises(TypeError):
                bridge.clean_text(None)

    def test_jrp_server_sanitizes_wire_values_and_client_reflected_keys(self):
        token = 'wire-credential'
        split = 'wire-\x1b[31mcredential\x1b[0m'
        with JizaiSQLiteHub(':memory:') as hub:
            bridge = RunEventBridge(hub)
            bridge.create('r', target_id='t', cwd='.')
            bridge.update('r', result={'message': [split, 'Bearer auth-value', 'sk-api-value']})
            with JrpSlotServer(LiveStateSlot('events', {}), auth_token=token,
                               auto_announce=False, event_bridge=bridge) as server:
                client = JrpLoopbackClient()
                with socket.create_connection((server.host, server.port), timeout=2) as sock:
                    sock.sendall((json.dumps(dict(jsonrpc='2.0', id=1, method='jrp.snapshot',
                        params={'run_id': 'r'}, auth_token=token)) + '\n').encode())
                    with sock.makefile('rb') as wire:
                        result = json.loads(wire.readline())
                self.assertNotIn('credential', repr(result))
                self.assertNotIn('auth-value', repr(result))
                self.assertNotIn('\x1b', str(result))
                result = client.run_snapshot(server.endpoint, 'r', auth_token=token)
                self.assertNotIn('credential', repr(result))
                self.assertNotIn('\x1b', str(result))
                self.assertNotIn('auth-value', repr(result))
        with patch('jizaihou.protocol.jrp.socket.create_connection') as connect:
            stream = connect.return_value.__enter__.return_value.makefile.return_value.__enter__.return_value
            for error in (False, True):
                body = {'error': {'code': -32001, 'message': split, 'data': {split: [split]}}} if error else {'result': {split: [split]}}
                stream.readline.side_effect = lambda size: wire_reply(connect, body)
                if error:
                    with self.assertRaises(JrpProtocolError) as caught:
                        client.run_snapshot('127.0.0.1:1234', 'r', auth_token=token)
                    result = vars(caught.exception)
                else:
                    result = client.run_snapshot('127.0.0.1:1234', 'r', auth_token=token)
                self.assertNotIn('credential', repr(result))
                self.assertNotIn('\x1b', str(result))

    def test_escalation_budget_counts_utf8_in_all_fields(self):
        for text in ('中文进展🙂' * 100, 'ascii' * 100):
            with self.subTest(multibyte=not text.isascii()):
                pkt = build_escalation_packet(
                    {'phase': 'STREAMING', 'sketch': text, 'sample_lines': [text],
                     'top_templates': [{'template': text}], 'slots': {'value': text}},
                    session_id='s', reason=text, available_actions=(text,), token_budget=180)
                wire = json.dumps(pkt.to_dict(), ensure_ascii=False, separators=(',', ':')).encode('utf-8')
                self.assertLessEqual(len(wire), 720)
                self.assertNotIn('\ufffd', wire.decode('utf-8', errors='strict'))
        with self.assertRaisesRegex(ValueError, 'metadata'):
            build_escalation_packet({}, session_id='s', token_budget=1)

    def test_normal_jrp_state_preserves_keys_paths_and_ansi(self):
        for token in (None, 'transport-token'):
            root = {'private-alpha': 1, 'private-beta': 2,
                    'nested': {'private-first': '/home/' + 'fixture/work',
                               'private-second': 'Bearer ordinary-state'},
                    'display': '\x1b[31mcolored state\x1b[0m',
                    'auth_echo': token or 'no-auth'}
            expected = {**root, 'auth_echo': '[redacted]' if token else 'no-auth'}
            with self.subTest(token=token), JrpSlotServer(LiveStateSlot('data', root),
                    auth_token=token, access_mode='inspect_only', auto_announce=False) as server:
                client = JrpLoopbackClient()
                self.assertEqual(client.inspect(server.endpoint, auth_token=token)['value'], expected)

    def test_overlapping_credentials_are_redacted_in_one_match(self):
        for raw in ('Bea\x1b[31mrer secretTAIL', 'sk-secretTAIL', 'ghp_secretTAIL'):
            with self.subTest(raw=raw):
                self.assertEqual(_redact_auth(raw, 'secret'), '[redacted]')
                self.assertEqual(_redact_auth({raw: [raw]}, 'secret'), {'[redacted]': ['[redacted]']})
        client = JrpLoopbackClient()
        with patch('jizaihou.protocol.jrp.socket.create_connection') as connect:
            stream = connect.return_value.__enter__.return_value.makefile.return_value.__enter__.return_value
            for method in ('jrp.snapshot', 'jrp.inspect'):
                body = {'error': {'code': -32602, 'message': 'Bea\x1b[31mrer secretTAIL',
                                  'data': {'sk-secretTAIL': 'sk-secretTAIL'}}}
                stream.readline.side_effect = lambda size: wire_reply(connect, body)
                with self.assertRaises(JrpProtocolError) as caught:
                    client.call('127.0.0.1:1234', method, auth_token='secret')
                self.assertNotIn('TAIL', repr(vars(caught.exception)))

    def test_run_and_error_wire_redact_overlapping_credentials(self):
        with JizaiSQLiteHub(':memory:') as hub:
            bridge = RunEventBridge(hub)
            bridge.create('r', target_id='t', cwd='.')
            bridge.update('r', result={'text': ['Bea\x1b[31mrer secretTAIL', 'sk-secretTAIL']})
            with JrpSlotServer(LiveStateSlot('events', {}), auth_token='secret',
                               auto_announce=False, event_bridge=bridge) as server:
                for run_id in ('r', 'sk-secretTAIL'):
                    with socket.create_connection((server.host, server.port), timeout=2) as sock:
                        sock.sendall((json.dumps(dict(jsonrpc='2.0', id=1, method='jrp.snapshot',
                            params={'run_id': run_id}, auth_token='secret')) + '\n').encode())
                        with sock.makefile('rb') as wire:
                            result = json.loads(wire.readline())
                    self.assertNotIn('TAIL', repr(result))
                    self.assertNotIn('\x1b', str(result))
                    if run_id != 'r':
                        self.assertEqual(result['error']['code'], -32602)

    def test_delayed_error_tails_never_supply_exit_recovery(self):
        for tail in ('RuntimeError: late failure', 'ERROR retry pending',
                     '    at com.example.Work.run(Work.java:19)',
                     '{"level":"ERROR","message":"retry pending"}'):
            with self.subTest(tail=tail):
                stream = JointSignalDetector().open(SimpleNamespace(log_format='plain', long_lived=False))
                stream.feed(pulse(0))
                stream.feed(LogLineEvent(10, 'stderr', 'Traceback (most recent call last):'))
                for ts in (4000, 4100, 4200):
                    stream.feed(LogLineEvent(ts, 'stderr', tail))
                stream.feed(pulse(8000, alive=False, exit_code=0))
                pred = stream.finish(8000)
                self.assertEqual(pred.final_phase, SignalPhase.STALLED_DRIFT)
                self.assertFalse(pred.settled_events_ms)

    def test_approval_controls_roundtrip_while_free_text_is_redacted(self):
        choices = ['private-accept', 'private-reject']
        fields = ('summary', 'message', 'text', 'detail', 'line', 'error')
        with JizaiSQLiteHub(':memory:') as hub:
            bridge = RunEventBridge(hub)
            bridge.create('private-run', target_id='private-target', cwd='.')
            bridge.update('private-run', result={**dict.fromkeys(fields, 'Bea\x1b[31mrer secretTAIL'),
                                                'identifier': 'private-result', 'auth_echo': 'secret'})
            with patch('jizaihou.protocol.run_events.uuid.uuid4', return_value=SimpleNamespace(hex='private-decision')):
                bridge.require_decision('private-run', choices=choices, prompt='sk-secretTAIL')
            with JrpSlotServer(LiveStateSlot('events', {}), auth_token='secret',
                               auto_announce=False, event_bridge=bridge) as server:
                client = JrpLoopbackClient()
                snap = client.run_snapshot(server.endpoint, 'private-run', auth_token='secret')
                self.assertEqual((snap['run_id'], snap['target_id']), ('private-run', 'private-target'))
                self.assertEqual(snap['pending']['choices'], choices)
                self.assertEqual(snap['pending']['decision_id'], 'private-decision')
                self.assertEqual(snap['result']['identifier'], 'private-result')
                self.assertEqual(snap['result']['auth_echo'], '[redacted]')
                self.assertNotIn('TAIL', repr(snap))
                events = list(client.iter_run_events(server.endpoint, 'private-run',
                    after={'epoch': 'old', 'seq': 0}, auth_token='secret', max_events=1))
                self.assertEqual(events[0]['run_id'], 'private-run')
                self.assertEqual(events[0]['snapshot']['pending']['choices'], choices)
                result = client.run_respond(server.endpoint, snap['run_id'], snap['pending']['decision_id'],
                    snap['revision'], snap['pending']['choices'][0], auth_token='secret')
                self.assertEqual(result['status'], 'applied')
                final = client.run_snapshot(server.endpoint, 'private-run', auth_token='secret')
                self.assertEqual(final['last_response']['answer'], choices[0])

    def test_info_error_words_and_json_metadata_do_not_imply_crash(self):
        for line in ('INFO error count: 0', 'INFO fatal error count: 0',
                     '\x1b[32mINFO\x1b[0m error count: 0',
                     '[INFO] RuntimeError counter: 0',
                     '{"level":"INFO","message":"completed successfully","error":null}',
                     '{"level":"INFO","message":"error count: 0","meta":{"severity":"ERROR"}}'):
            with self.subTest(line=line):
                stream = JointSignalDetector().open(SimpleNamespace(log_format='plain', long_lived=False))
                stream.feed(pulse(0))
                stream.feed(LogLineEvent(10, 'stdout', line))
                stream.feed(pulse(100, alive=False, exit_code=0))
                self.assertEqual(stream.finish(100).final_phase, SignalPhase.SETTLED_DONE)

    def test_real_error_levels_exception_heads_and_frames_remain_faults(self):
        for line in ('eRrOr failed', '\x1b[31mERROR\x1b[0m failed', '2026-12-06T12:00:00Z ERROR failed',
                     '[Sun Dec 06 12:00:00 2026] [ERROR] failed', 'Dec 06 12:00:00 host ERROR failed',
                     '061206 120000 123 ERROR failed', '20261206-12:00:00|host|123|ERROR| failed',
                     '{"level":"ERROR","message":"failed","error":null}',
                     '{"severity":"CRITICAL","message":"failed"}', 'Exception: failed',
                     'RuntimeError: failed', 'Traceback (most recent call last):',
                     '  File "worker.py", line 2', '    at app.Work.run(Work.java:2)'):
            with self.subTest(line=line):
                stream = JointSignalDetector().open(SimpleNamespace(log_format='plain', long_lived=False))
                stream.feed(pulse(0))
                stream.feed(LogLineEvent(10, 'stderr', line))
                stream.feed(pulse(100, alive=False, exit_code=0))
                self.assertEqual(stream.finish(100).final_phase, SignalPhase.STALLED_DRIFT)
                self.assertFalse(stream.finish(100).settled_events_ms)

    def test_eof_without_pulse_preserves_errors_but_allows_healthy_recovery(self):
        for tail in ('fatal error: boom', 'ERROR', 'ERROR operation failed', 'Traceback (most recent call last):'):
            stream = JointSignalDetector().open(SimpleNamespace(log_format='plain', long_lived=False))
            stream.feed(LogLineEvent(0, 'stderr', tail))
            self.assertEqual(stream.finish(4000).final_phase, SignalPhase.STALLED_DRIFT)
            for ts in (4100, 4200, 4300):
                stream.feed(LogLineEvent(ts, 'stdout', '    next step completed; errors=0'))
            self.assertEqual(stream.finish(4300).final_phase, SignalPhase.SETTLED_DONE)

    def test_stack_state_isolated_by_stream_and_source(self):
        adapter = MultilineStackAdapter()
        adapter.adapt(LogLineEvent(0, 'stderr', 'Traceback (most recent call last):'))
        for stream, source in (('stdout', 'main'), ('stderr', 'other')):
            text = '    normal output'
            self.assertEqual(adapter.adapt(LogLineEvent(1, stream, text, source_id=source)), text.strip())
        self.assertEqual(adapter.adapt(LogLineEvent(2, 'stderr', '  File "a.py", line 1')),
                         'stack frame (folded)')

    def test_stack_prompts_end_folding_and_reach_phase_rule(self):
        for prompt in ('  [Y/N]', '    Continue?', '\tEnter command:'):
            adapter = MultilineStackAdapter()
            adapter.adapt(LogLineEvent(0, 'stderr', 'Traceback (most recent call last):'))
            adapter.adapt(LogLineEvent(1, 'stderr', '  File "a.py", line 1'))
            self.assertEqual(adapter.adapt(LogLineEvent(2, 'stderr', prompt)), prompt.strip())
            self.assertEqual(adapter.adapt(LogLineEvent(3, 'stderr', '    subsequent output')), 'subsequent output')
        from jizaihou.signal.contracts import SignalComponentRegistry
        registry = SignalComponentRegistry()
        registry.register('adapter', MultilineStackAdapter)
        stream = JointSignalDetector(registry).open(SimpleNamespace(log_format='plain', long_lived=False))
        stream.feed(pulse(0))
        stream.feed(LogLineEvent(10, 'stderr', 'Traceback (most recent call last):'))
        stream.feed(LogLineEvent(20, 'stdout', '    Continue? [y/n]'))
        stream.feed(pulse(1000))
        self.assertEqual(stream.snapshot().final_phase, SignalPhase.BLOCKED_YIELD)

    def test_unknown_vitals_do_not_stall_and_measured_idle_still_does(self):
        for fields in ({'cpu_total_ms': None}, {'io_read_bytes': None, 'io_write_bytes': None},
                       {'cpu_total_ms': None, 'io_read_bytes': None, 'io_write_bytes': None}):
            with self.subTest(fields=fields):
                stream = JointSignalDetector().open(SimpleNamespace(log_format='plain', long_lived=False))
                stream.feed(pulse(0, **fields))
                stream.feed(pulse(900, **fields))
                self.assertEqual(stream.snapshot().final_phase, SignalPhase.STREAMING)
                stream.feed(pulse(1000, **fields, window_responding=False))
                self.assertEqual(stream.snapshot().final_phase, SignalPhase.STALLED_DRIFT)
        stream = JointSignalDetector().open(SimpleNamespace(log_format='plain', long_lived=False))
        stream.feed(pulse(0))
        stream.feed(pulse(900))
        self.assertEqual(stream.snapshot().final_phase, SignalPhase.STALLED_DRIFT)

    def test_runner_samples_vitals_and_closes_probe_on_failure(self):
        from jizaihou.signal.kernel import SignalStreamKernel
        for missing in ('', 'unavailable: io', 'denied', 'feed_failure'):
            with self.subTest(missing=missing), JizaiSQLiteHub(':memory:') as hub:
                bridge = RunEventBridge(hub)
                bridge.create('r', target_id='t', cwd='.')
                proc = Mock(pid=42, stdout=BytesIO(), stderr=BytesIO())
                proc.poll.side_effect = [None, 1, 1, 1]
                probe = Mock()
                probe.capability_status.return_value = {'reason': missing}
                probe.sample.return_value = pulse(0, cpu_total_ms=90, io_read_bytes=12, io_write_bytes=34)
                if missing == 'denied':
                    probe.sample.side_effect = PermissionError('denied')
                seen = []
                original = SignalStreamKernel.feed
                def feed(kernel, event):
                    seen.append(event)
                    if missing == 'feed_failure':
                        raise RuntimeError('feed failed')
                    return original(kernel, event)
                runner = ControlledCliRunner(bridge)
                with patch('jizaihou.signal.sources._NativePidProbe', return_value=probe), \
                        patch.object(SignalStreamKernel, 'feed', feed), \
                        patch('jizaihou.launcher.cli_runner.time.sleep'):
                    runner._observe('r', 'review', dict(process=proc, profile=None,
                        cancel=threading.Event(), started=0))
                probe.close.assert_called_once()
                self.assertTrue(seen)
                sample = seen[0]
                if missing == 'denied':
                    self.assertIsNone(sample.cpu_total_ms)
                else:
                    self.assertEqual(sample.cpu_total_ms, 90)
                self.assertEqual(sample.io_read_bytes, None if missing in ('unavailable: io', 'denied') else 12)
                self.assertIsNone(sample.child_count)
                self.assertEqual(bridge.snapshot('r')['state'], 'unknown' if missing == 'feed_failure' else 'failed')


if __name__ == '__main__':
    unittest.main()
