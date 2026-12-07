"""v2.5 只读采集、事实包和本机出口回归。"""

from contextlib import redirect_stdout
from io import StringIO
import ast
import ctypes
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import MagicMock, Mock, patch

from jizaihou.cli import main
from jizaihou.signal.schema import LogLineEvent, ProcessPulseSample
from jizaihou.signal.sources import (
    FileTailSource, LiveSignalSession, PidAttachSource, SourceCapabilityTier,
    capture_signal_snapshot,
)


def probe():
    value = Mock()
    value.creation_time.return_value = 100
    value.sample.side_effect = lambda ts: ProcessPulseSample(ts, 42, True, 0, 12, 20, 30, rss_bytes=4096)
    value.descendants.return_value = {42}
    value.window.return_value = (True, 'Bearer secret /home/example/work')
    value.network.return_value = True
    value.capability_status.return_value = {'status': 'active'}
    return value


class SourceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / 'service.log'

    def test_pid_metrics_identity_and_close(self):
        backend = probe()
        source = PidAttachSource(42, probe=backend)
        sample, = source.poll(0)
        self.assertEqual((sample.rss_bytes, sample.net_active, sample.window_responding), (4096, True, True))
        self.assertNotIn('secret', sample.window_title)
        self.assertNotIn('/home/example', sample.window_title)
        backend.creation_time.return_value = 101
        self.assertFalse(source.poll(1)[0].alive)
        backend.creation_time.return_value = 100
        self.assertFalse(source.poll(2)[0].alive)
        self.assertEqual(backend.sample.call_count, 1)
        source.close()
        source.close()
        backend.close.assert_called_once()

    def test_pid_degrade_and_disabled(self):
        for pid in (True, 0, -1, 1.2):
            with self.assertRaises(ValueError):
                PidAttachSource(pid)
        backend = probe()
        backend.window.side_effect = PermissionError('denied')
        backend.network.side_effect = OSError('denied')
        with PidAttachSource(42, probe=backend) as source:
            sample, = source.poll(0)
            self.assertTrue(sample.alive)
            self.assertIsNone(sample.window_title)
            self.assertIsNone(sample.net_active)
            self.assertEqual(source.capability_status()['recommended']['network']['status'], 'degraded')
        backend = probe()
        with PidAttachSource(42, probe=backend, enable_recommended=False) as source:
            self.assertIsNone(source.poll(0)[0].net_active)
            backend.window.assert_not_called()
            backend.network.assert_not_called()
        backend = probe()
        backend.creation_time.side_effect = PermissionError('denied')
        with PidAttachSource(42, probe=backend) as source:
            self.assertFalse(source.poll(0)[0].alive)
            backend.sample.assert_not_called()
            self.assertEqual(source.capability_status()['required']['process']['status'], 'degraded')

    def test_pid_inactive_frames_clear_transient_vitals_and_refresh_last(self):
        for failure in ('identity_changed', 'identity_changed_after_sample',
                        'identity_error', 'sample_error'):
            with self.subTest(failure=failure):
                backend = probe()
                backend.descendants.return_value = {42, 43}
                backend.window.return_value = (True, 'SecretWindow')
                with PidAttachSource(42, probe=backend) as source:
                    previous, = source.poll(0)
                    self.assertEqual(previous.child_count, 1)
                    self.assertEqual((previous.net_active, previous.window_responding,
                                      previous.window_title), (True, True, 'SecretWindow'))
                    if failure == 'identity_changed':
                        backend.creation_time.return_value = 101
                    elif failure == 'identity_changed_after_sample':
                        backend.creation_time.side_effect = [100, 101]
                    elif failure == 'identity_error':
                        backend.creation_time.side_effect = OSError('unavailable')
                    else:
                        backend.sample.side_effect = IndexError('unavailable')
                    for ts in (1, 2):
                        sample, = source.poll(ts)
                        self.assertFalse(sample.alive)
                        self.assertEqual(sample.child_count, 0)
                        self.assertIsNone(sample.net_active)
                        self.assertIsNone(sample.window_responding)
                        self.assertIsNone(sample.window_title)
                        self.assertEqual(source._last, sample)

    def test_pid_normal_exit_retains_current_exit_code_and_rss(self):
        backend = probe()
        backend.descendants.return_value = {42, 43}
        with PidAttachSource(42, probe=backend) as source:
            source.poll(0)
            backend.sample.side_effect = lambda ts: ProcessPulseSample(
                ts, 42, False, 1, 20, 30, 40, exit_code=7, rss_bytes=8192,
                net_active=True, window_responding=True, window_title='old')
            for ts in (1, 2):
                sample, = source.poll(ts)
                self.assertFalse(sample.alive)
                self.assertEqual((sample.exit_code, sample.rss_bytes), (7, 8192))
                self.assertEqual(sample.child_count, 0)
                self.assertEqual((sample.net_active, sample.window_responding, sample.window_title),
                                 (None, None, None))
                self.assertEqual(source._last, sample)

    def test_tail_append_frames_utf8_and_sanitize(self):
        self.path.write_bytes(b'old\n')
        with FileTailSource(self.path, from_end=True) as source:
            self.assertEqual(source.poll(0), ())
            with self.path.open('ab') as handle:
                handle.write('进度 1\r进度 2\r\nBearer abc /home/example/work\n'.encode())
            events = source.poll(1)
            self.assertEqual(len(events), 3)
            self.assertTrue(events[0].is_carriage_update)
            self.assertFalse(events[1].is_carriage_update)
            self.assertNotIn('abc', events[-1].raw_line)
            self.assertNotIn('/home/example', events[-1].raw_line)
            self.assertEqual(source.poll(2), ())
            with self.path.open('ab') as handle:
                handle.write('中'.encode()[:1])
            self.assertEqual(source.poll(3), ())
            with self.path.open('ab') as handle:
                handle.write('中'.encode()[1:] + b'\n')
            self.assertEqual(source.poll(4)[0].raw_line.strip(), '中')

    def test_tail_wait_truncate_rotate(self):
        with FileTailSource(self.path) as source:
            self.assertEqual(source.poll(0), ())
            self.assertEqual(source.capability_status()['status'], 'waiting')
            self.path.write_text('first long line\n', encoding='utf-8')
            self.assertEqual(len(source.poll(1)), 1)
            self.path.write_text('new\n', encoding='utf-8')
            self.assertEqual(source.poll(2)[0].raw_line.strip(), 'new')
            self.path.rename(self.path.with_suffix('.old'))
            self.path.write_text('rotated\n', encoding='utf-8')
            self.assertEqual(source.poll(3)[0].raw_line.strip(), 'rotated')

    def test_tail_limits_and_rejection(self):
        with self.assertRaises(ValueError):
            FileTailSource(self.path.with_suffix('.png'))
        self.path.write_bytes(b'x' * 2000 + b'\nok\n')
        with FileTailSource(self.path, max_line_bytes=32, max_read_bytes=64) as source:
            events = []
            for ts in range(40):
                events.extend(source.poll(ts))
            self.assertEqual(len(events), 2)
            self.assertLessEqual(len(events[0].raw_line.encode()), 32)
            self.assertEqual(events[-1].raw_line.strip(), 'ok')
        self.path.write_bytes(b'valid\n\x00hidden\n')
        with FileTailSource(self.path) as source:
            with self.assertRaises(ValueError):
                source.poll(0)

    def test_external_source_packet_and_monotonic_clock(self):
        class External:
            tier = SourceCapabilityTier.OPTIONAL
            def poll(self, ts_ms):
                return (ProcessPulseSample(ts_ms, 42, True, 0, 0, 0, 0),
                        LogLineEvent(ts_ms, 'external', 'job=123 time=456'))
            def capability_status(self):
                return {'status': 'active', 'detail': 'Bearer secret'}
            def close(self):
                pass
        with LiveSignalSession(extra_sources=[External()], top_k=1, window_size=3) as session:
            for ts in range(8):
                packet = session.poll(ts)
            self.assertLessEqual(len(packet.sketch.encode()), 512)
            self.assertEqual(packet.top_templates[0]['count'], 3)
            self.assertEqual(packet.top_templates[0]['last_ts_ms'], 7)
            self.assertTrue(packet.top_templates[0]['sample_slots']['matched'])
            self.assertEqual(packet.top_templates[0]['sample_slots']['named']['job'], '123')
            self.assertIn('optional', packet.capabilities)
            self.assertNotIn('secret', json.dumps(packet.to_dict()))
            self.assertEqual(session.poll(1).ts_ms, 7)
        with self.assertRaises(ValueError):
            LiveSignalSession()

    def test_session_extracts_current_slots_after_entropy_fold(self):
        source = Mock(tier=SourceCapabilityTier.OPTIONAL)
        source.capability_status.return_value = {'status': 'active'}
        enums = ('ALPHA', 'BETA', 'GAMMA', 'DELTA', 'EPSILON', 'ZETA', 'ETA')
        source.poll.side_effect = [
            (LogLineEvent(ts, 'extra', f'job={ts} status={value}'),)
            for ts, value in enumerate(enums)
        ] + [(LogLineEvent(7, 'extra', 'job=99 status=THETA'),)]
        with LiveSignalSession(extra_sources=[source], top_k=1) as session:
            for ts in range(8):
                packet = session.poll(ts)
            template, = packet.top_templates
            self.assertEqual(template['count'], 8)
            self.assertEqual(template['last_ts_ms'], 7)
            self.assertTrue(template['sample_slots']['matched'])
            self.assertEqual(template['sample_slots']['positional'], ('99', 'THETA'))
            self.assertEqual(template['sample_slots']['named'], {'job': '99', 'status': 'THETA'})

    def test_session_non_one_to_one_templates_fall_back_to_poll_time(self):
        from jizaihou.signal import JointSignalDetector, SignalComponentRegistry

        for expanded in (False, True):
            with self.subTest(expanded=expanded):
                class Miner:
                    def feed(self, text):
                        return 'job=<*>'

                    def canonicalize(self, labels):
                        return (*labels, 'extra=<*>') if expanded else labels[:1]

                registry = SignalComponentRegistry()
                registry.register('miner', Miner)
                source = Mock(tier=SourceCapabilityTier.OPTIONAL)
                source.capability_status.return_value = {'status': 'active'}
                source.poll.return_value = [LogLineEvent(1, 'extra', 'job=123'),
                                            LogLineEvent(2, 'extra', 'job=456')]
                with LiveSignalSession(extra_sources=[source], detector=JointSignalDetector(registry)) as session:
                    packet = session.poll(10)
                self.assertTrue(packet.top_templates)
                self.assertTrue(all(item['last_ts_ms'] == 10 for item in packet.top_templates))
                self.assertTrue(packet.top_templates[0]['sample_slots']['matched'])
                self.assertEqual(packet.top_templates[0]['sample_slots']['named'], {'job': '456'})

    def test_snapshot_closes_even_on_failure(self):
        external = Mock(tier=SourceCapabilityTier.OPTIONAL)
        external.poll.side_effect = RuntimeError('failed')
        with self.assertRaises(RuntimeError):
            capture_signal_snapshot(extra_sources=[external])
        external.close.assert_called_once()

    def test_pid_identity_changes_during_poll_discards_entire_frame(self):
        backend = probe()
        backend.creation_time.side_effect = [100, 100, 101]
        with PidAttachSource(42, probe=backend) as source:
            sample, = source.poll(2)
            self.assertFalse(sample.alive)
            self.assertEqual(sample.cpu_total_ms, 0)
            self.assertIsNone(sample.window_title)
            self.assertEqual(source.capability_status()['required']['process']['reason'], 'pid_identity_changed')

    def test_session_ordering_latest_vitals_and_cleanup(self):
        from jizaihou.signal.detector import JointSignalDetector
        external = Mock(tier=SourceCapabilityTier.OPTIONAL)
        external.poll.return_value = [ProcessPulseSample(4, 42, True, 0, 0, 0, 0),
                                      LogLineEvent(4, 'extra', 'input required>'),
                                      LogLineEvent(1, 'extra', 'started')]
        external.capability_status.return_value = {'status': 'active'}
        detector = Mock(wraps=JointSignalDetector())
        with LiveSignalSession(extra_sources=[external], detector=detector) as session:
            kernel = session.kernel
            with patch.object(kernel, 'feed', wraps=kernel.feed) as feed:
                packet = session.poll(0)
            seen = [call.args[0] for call in feed.call_args_list]
            self.assertEqual([event.ts_ms for event in seen], [1, 4, 4])
            self.assertIsInstance(seen[-1], ProcessPulseSample)
            self.assertTrue(packet.prompt_detected)
            self.assertEqual(packet.vitals['pid'], 42)
            self.assertEqual(packet.ts_ms, 4)
        external.close.assert_called_once()
        detector.open.assert_called_once()
        bad = Mock(tier=SourceCapabilityTier.OPTIONAL)
        good = Mock(tier=SourceCapabilityTier.OPTIONAL)
        bad.close.side_effect = OSError('close failed')
        session = LiveSignalSession(extra_sources=[bad, good])
        with self.assertRaises(OSError):
            session.close()
        session.close()
        good.close.assert_called_once()
        with self.assertRaises(ValueError):
            session.poll()

    def test_snapshot_duration_validations_and_timing(self):
        external = Mock(tier=SourceCapabilityTier.OPTIONAL)
        external.poll.side_effect = lambda ts: [LogLineEvent(ts, 'extra', 'job=123')]
        external.capability_status.return_value = {'status': 'active'}
        for kwargs in ({'duration_sec': -1}, {'duration_sec': float('inf')},
                       {'duration_sec': True}, {'interval_ms': 0}, {'top_k': -1},
                       {'window_size': 0}, {'sample_limit': -1}):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                capture_signal_snapshot(extra_sources=[external], **kwargs)
        external.poll.assert_not_called()
        with patch('jizaihou.signal.sources.time.monotonic', side_effect=[0, 0, 0, 0.01, 0.02, 0.02]), \
                patch('jizaihou.signal.sources.time.sleep') as sleep:
            packet = capture_signal_snapshot(extra_sources=[external], duration_sec=0.02, interval_ms=50)
        self.assertEqual(external.poll.call_count, 2)
        self.assertEqual(packet.ts_ms, 20)
        sleep.assert_called_once()
        external.close.assert_called_once()

    @unittest.skipUnless(os.name == 'nt', 'Win32 ctypes 布局与 API mock')
    def test_windows_native_handle_memory_and_tcp_families(self):
        from jizaihou.signal.sources import _NativePidProbe
        kernel = Mock()
        kernel.OpenProcess.return_value = 123
        def times(handle, *values):
            for pointer, number in zip(values, (100, 0, 20000, 30000)):
                pointer._obj.dwLowDateTime = number
            return True
        kernel.GetProcessTimes.side_effect = times
        def exit_code(handle, code):
            code._obj.value = 259
            return True
        kernel.GetExitCodeProcess.side_effect = exit_code
        def memory(handle, counters, size):
            counters._obj.rss = 123456
            self.assertEqual(size, ctypes.sizeof(counters._obj))
            return True
        kernel.K32GetProcessMemoryInfo.side_effect = memory
        kernel.GetProcessIoCounters.return_value = False
        calls = []
        def table(buffer, size, order, family, table_class, reserved):
            calls.append((family, table_class))
            row_size, state_at, pid_at = (24, 0, 20) if family == 2 else (56, 48, 52)
            if buffer is None:
                size._obj.value = 4 + row_size
                return 122
            row = bytearray(4 + row_size)
            row[:4] = (1).to_bytes(4, 'little')
            row[4 + state_at:8 + state_at] = (5 if family == 23 else 2).to_bytes(4, 'little')
            row[4 + pid_at:8 + pid_at] = (42).to_bytes(4, 'little')
            ctypes.memmove(buffer, bytes(row), len(row))
            return 0
        tcp = Mock()
        tcp.GetExtendedTcpTable.side_effect = table
        with patch('jizaihou.signal.sources.ctypes.WinDLL', side_effect=[kernel, tcp, tcp]):
            native = _NativePidProbe(42)
            self.addCleanup(native.close)
            self.assertEqual(native.creation_time(), 100)
            sample = native.sample(0)
            self.assertEqual(sample.rss_bytes, 123456)
            self.assertTrue(sample.alive)
            self.assertEqual(sample.cpu_total_ms, 5)
            self.assertEqual(native.Memory._fields_[3][1], ctypes.c_size_t)
            self.assertEqual(ctypes.sizeof(native.Memory), 72 if ctypes.sizeof(ctypes.c_void_p) == 8 else 40)
            self.assertTrue(native.network({42}))
            self.assertFalse(native.network({43}))
            self.assertEqual({family for family, _ in calls}, {2, 23})
            self.assertTrue(all(table_class == 5 for _, table_class in calls))
            native.close()
            native.close()
        kernel.OpenProcess.assert_called_once_with(0x1000, False, 42)
        kernel.CloseHandle.assert_called_once_with(123)

    @unittest.skipUnless(os.name == 'nt', 'Win32 子进程句柄即时释放 mock')
    def test_windows_descendant_handles_close_in_same_call(self):
        from jizaihou.signal.sources import _NativePidProbe

        kernel = Mock()
        kernel.OpenProcess.side_effect = lambda rights, inherit, pid: pid + 1000
        kernel.CreateToolhelp32Snapshot.return_value = 999
        entries = iter(((43, 42), (44, 42), (45, 42), (46, 43)))
        def next_entry(snapshot, pointer):
            entry = next(entries, None)
            if entry is None:
                return False
            pointer._obj.pid, pointer._obj.parent = entry
            return True
        kernel.Process32FirstW.side_effect = next_entry
        kernel.Process32NextW.side_effect = next_entry
        def times(handle):
            if handle == 1045:
                raise PermissionError('denied')
            return [{1043: 101, 1044: 99, 1046: 102}[handle]]
        with patch('jizaihou.signal.sources.ctypes.WinDLL', return_value=kernel):
            native = _NativePidProbe(42)
            self.addCleanup(native.close)
            with patch.object(native, '_times', side_effect=times):
                self.assertEqual(native.descendants(100), {42, 43, 46})
            closed = [call.args[0] for call in kernel.CloseHandle.call_args_list]
            self.assertCountEqual(closed, [999, 1043, 1044, 1045, 1046])
            native.close()
            self.assertCountEqual([call.args[0] for call in kernel.CloseHandle.call_args_list],
                                  [999, 1043, 1044, 1045, 1046, 1042])
            self.assertTrue(all(call.args[0] == 0x1000 for call in kernel.OpenProcess.call_args_list))

    def test_linux_proc_metrics_and_legal_descendants_with_mock_files(self):
        from jizaihou.signal.sources import _NativePidProbe
        native = object.__new__(_NativePidProbe)
        native.pid, native.kernel, native.handle = 42, None, None
        def fields(parent, created):
            result = ['0'] * 50
            result[0], result[1], result[11], result[12], result[19] = 'S', str(parent), '2', '3', str(created)
            return result
        snapshots = {42: fields(1, 100), 43: fields(42, 99), 44: fields(42, 101),
                     45: fields(44, 102), 46: fields(43, 103)}
        root = Mock()
        entries = []
        for pid in snapshots:
            entry = Mock()
            entry.name = str(pid)
            entries.append(entry)
        root.iterdir.return_value = entries
        def path(name):
            if name == '/proc':
                return root
            value = Mock()
            value.read_text.return_value = '10 7' if name.endswith('/statm') else 'read_bytes: 12\nwrite_bytes: 34\n'
            return value
        with patch.object(native, '_stat', side_effect=lambda pid: snapshots[pid]), \
                patch('jizaihou.signal.sources.Path', side_effect=path), \
                patch('jizaihou.signal.sources.os.sysconf', side_effect=lambda key: 100 if key == 'SC_CLK_TCK' else 4096, create=True):
            self.assertEqual(native.creation_time(), 100)
            self.assertEqual(native.descendants(100), {42, 44, 45})
            sample = native.sample(0)
            self.assertEqual((sample.cpu_total_ms, sample.rss_bytes), (50, 7 * 4096))
            self.assertEqual((sample.io_read_bytes, sample.io_write_bytes), (12, 34))
            with self.assertRaises(OSError):
                native.network({42})
            with self.assertRaises(OSError):
                native.window({42})

    def test_tail_rejects_nonregular_file_without_blocking(self):
        self.path.mkdir()
        with FileTailSource(self.path) as source:
            self.assertEqual(source.poll(0), ())
            self.assertEqual(source.capability_status()['status'], 'degraded')
        self.path.rmdir()
        self.path.write_bytes(b'placeholder')
        handle = MagicMock()
        handle.__enter__.return_value = handle
        handle.read.return_value = b'bad\n'
        info = os.stat_result((stat.S_IFIFO, 1, 1, 1, 1, 1, 0, 0, 0, 0))
        with patch('jizaihou.signal.sources.os.fstat', return_value=info), \
                patch('jizaihou.signal.sources.os.open', return_value=123), \
                patch('jizaihou.signal.sources.os.fdopen', return_value=handle), FileTailSource(self.path) as source:
            self.assertEqual(source.poll(0), ())
            handle.read.assert_not_called()

    def test_tail_large_frame_buffer_is_bounded_and_reset(self):
        self.path.write_bytes(b'x' * 512)
        with FileTailSource(self.path, max_line_bytes=8, max_read_bytes=16) as source:
            for ts in range(32):
                self.assertEqual(source.poll(ts), ())
                self.assertLessEqual(len(source._pending), 8)
            self.path.write_bytes(b'ok\n')
            self.assertEqual(source.poll(33)[0].raw_line, 'ok')

    def test_cli_invalid_inputs_are_clean_json(self):
        for args in (['watch'], ['watch', '--pid', '0'],
                     ['watch', '--pid', '1', '--duration-sec', 'nan'],
                     ['watch', '--pid', '1', '--interval-ms', '0']):
            output = StringIO()
            with redirect_stdout(output):
                self.assertEqual(main(['signal', *args]), 1)
            self.assertFalse(json.loads(output.getvalue())['ok'])

    def test_cli_extract_preserves_literal_matching(self):
        output = StringIO()
        with redirect_stdout(output):
            self.assertEqual(main(['signal', 'extract', '--text', '/home/alice/job=123',
                                   '--template', '/home/bob/job=<*>']), 0)
        self.assertFalse(json.loads(output.getvalue())['matched'])

    def test_cli_live_commands_do_not_import_corpus_modules(self):
        script = '''
import os
import sys
from jizaihou.cli import main
command = sys.argv[1]
args = ['--text', 'job=123', '--template', 'job=<*>'] if command == 'extract' else ['--pid', str(os.getpid()), '--once']
assert main(['signal', command, *args]) == 0
assert 'jizaihou.signal.benchmark' not in sys.modules
assert 'jizaihou.signal.collector' not in sys.modules
assert 'jizaihou.signal.recorder' not in sys.modules
'''
        for command in ('watch', 'extract'):
            with self.subTest(command=command):
                result = subprocess.run([sys.executable, '-c', script, command],
                                        capture_output=True, text=True, encoding='utf-8', timeout=15,
                                        env=dict(os.environ, PYTHONIOENCODING='utf-8'))
                self.assertEqual(result.returncode, 0, result.stderr)
                json.loads(result.stdout)

    def test_native_current_process_and_cli(self):
        self.path.write_text('job=123 time=456\n', encoding='utf-8')
        packet = capture_signal_snapshot(pid=os.getpid(), log_paths=[self.path])
        self.assertTrue(packet.vitals['alive'])
        self.assertEqual(packet.vitals['pid'], os.getpid())
        self.assertTrue(packet.top_templates)
        for args in (["watch", "--pid", str(os.getpid()), "--log", str(self.path), '--once'],
                     ['extract', '--text', 'job=123', '--template', 'job=<*>']):
            output = StringIO()
            with patch('jizaihou.cli.JizaiEngine') as engine, redirect_stdout(output):
                self.assertEqual(main(['signal', *args]), 0)
            engine.assert_not_called()
            data = json.loads(output.getvalue())
            self.assertTrue('vitals' in data or data['matched'])

    def test_ast_read_only_stdlib(self):
        import jizaihou.signal.sources as sources
        tree = ast.parse(Path(sources.__file__).read_text(encoding='utf-8'))
        banned = {'TerminateProcess', 'TerminateJobObject', 'WriteProcessMemory', 'SendMessage',
                  'SendMessageW', 'SetForegroundWindow', 'kill', 'Popen', 'run'}
        for node in ast.walk(tree):
            if isinstance(node, ast.Attribute):
                self.assertNotIn(node.attr, banned)
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                self.assertNotIn(node.value, banned)
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == 'OpenProcess':
                self.assertEqual(ast.literal_eval(node.args[0]), 0x1000)
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertIn(alias.name.split('.')[0], sys.stdlib_module_names)
            if isinstance(node, ast.ImportFrom) and not node.level:
                self.assertIn(node.module.split('.')[0], sys.stdlib_module_names)


if __name__ == '__main__':
    unittest.main()
