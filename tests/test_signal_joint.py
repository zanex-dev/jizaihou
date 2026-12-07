"""双轨算法的公开契约、物理边界与流式回放回归。"""

from dataclasses import replace
from time import perf_counter
import unittest

from jizaihou.signal import JointSignalDetector, SignalPhase
from jizaihou.signal.schema import ProcessPulseSample, LogLineEvent
from test_signal_collector_benchmark import episode


def pulse(t, cpu=0, *, alive=True, code=None):
    return ProcessPulseSample(t, 1, alive, 0, cpu, 0, 0, code)


class JointSignalTests(unittest.TestCase):
    def test_blank_and_formats(self):
        detector = JointSignalDetector()
        for lines in (("", " \t"), ("\x1b[32mjob 1\x1b[0m\rjob 2", "job 3"),
                      ('{"time":1,"message":"job 1"}', '{"time":2,"message":"job 2"}')):
            result = detector.predict(episode(lines=lines))
            self.assertEqual(len(result.template_ids), 2)
            self.assertTrue(all(result.template_ids))
            self.assertEqual(len(set(result.template_ids)), 1)

    def test_stream_replay_and_deep_window(self):
        bundle = replace(episode(lines=("working",)),
                         pulses=(pulse(0), pulse(100, 100), pulse(600, 600),
                                 pulse(1000, 1000), pulse(1100, 1000, alive=False, code=0)))
        detector = JointSignalDetector()
        stream = detector.open(bundle.meta)
        stream.feed(bundle.pulses[0])
        stream.feed(bundle.logs[0])
        for sample in bundle.pulses[1:-1]:
            stream.feed(sample)
            self.assertEqual(stream.snapshot().final_phase, SignalPhase.DEEP_COMPUTING)
            self.assertFalse(stream.snapshot().settled_events_ms)
        stream.feed(bundle.pulses[-1])
        self.assertEqual(stream.finish(bundle.meta.duration_ms), detector.predict(bundle))

    def test_blocked_kill_stall_crash_and_archives(self):
        pulses = (pulse(0), pulse(100, 10), pulse(1500, 10),
                  pulse(2000, 10, alive=False, code=1))
        for line, phase in (("Please enter password:", SignalPhase.BLOCKED_YIELD),
                            ("waiting for resource", SignalPhase.STALLED_DRIFT)):
            result = JointSignalDetector().predict(replace(episode(lines=(line,)), pulses=pulses))
            self.assertEqual(result.final_phase, phase)
        self.assertEqual(JointSignalDetector().predict(episode(exit_code=1)).final_phase,
                         SignalPhase.STALLED_DRIFT)
        for long_lived, phase in ((False, SignalPhase.SETTLED_DONE), (True, SignalPhase.STREAMING)):
            bundle = episode(lines=())
            bundle = replace(bundle, pulses=(), meta=replace(bundle.meta, long_lived=long_lived))
            self.assertEqual(JointSignalDetector().predict(bundle).final_phase, phase)

    def test_sketch_utf8_limit_and_no_truth_dependency(self):
        bundle = episode(lines=tuple('中文事件 ' + str(i) for i in range(400)))
        detector = JointSignalDetector()
        prediction = detector.predict(bundle)
        self.assertLessEqual(len(prediction.cold_start_sketch.encode()), 512)
        changed = replace(bundle, truth=None, meta=replace(bundle.meta, episode_id='irrelevant',
                          software='irrelevant', source_kind='irrelevant', expected_phase=SignalPhase.STALLED_DRIFT))
        self.assertEqual(prediction, detector.predict(changed))

    def test_prompt_flushed_only_at_kill(self):
        bundle = episode(lines=('Enter password:',))
        bundle = replace(bundle, logs=(LogLineEvent(1999, 'stdout', 'Enter password:'),),
                         pulses=(pulse(0), pulse(100, 10), pulse(1500, 10),
                                 pulse(2000, 10, alive=False, code=1)))
        self.assertEqual(JointSignalDetector().predict(bundle).final_phase, SignalPhase.BLOCKED_YIELD)

    def test_multiline_crash_never_emits_success(self):
        bundle = episode(lines=('starting', 'Traceback (most recent call last):',
                                '  File "worker.py", line 2', 'RuntimeError: failed'), exit_code=1)
        prediction = JointSignalDetector().predict(bundle)
        self.assertEqual(prediction.final_phase, SignalPhase.STALLED_DRIFT)
        self.assertFalse(prediction.settled_events_ms)

    def test_quiet_hysteresis_and_recovery(self):
        stream = JointSignalDetector().open(episode().meta)
        stream.feed(pulse(0))
        stream.feed(pulse(100, 10))
        self.assertEqual(stream.snapshot().final_phase, SignalPhase.DEEP_COMPUTING)
        stream.feed(pulse(500, 10))
        self.assertEqual(stream.snapshot().final_phase, SignalPhase.STREAMING)
        stream.feed(pulse(1000, 10))
        self.assertEqual(stream.snapshot().final_phase, SignalPhase.STALLED_DRIFT)
        stream.feed(LogLineEvent(1100, 'stdout', 'processing next item'))
        self.assertEqual(stream.snapshot().final_phase, SignalPhase.STREAMING)
        self.assertFalse(stream.snapshot().settled_events_ms)

    def test_prompt_with_active_cpu_is_not_blocked(self):
        bundle = replace(episode(lines=('Enter password:',)),
                         pulses=(pulse(0), pulse(500, 500), pulse(1500, 1500)))
        self.assertEqual(JointSignalDetector().predict(bundle).final_phase, SignalPhase.DEEP_COMPUTING)

    def test_long_constant_tokens_do_not_backtrack(self):
        from jizaihou.signal import OnlineTemplateMiner
        miner = OnlineTemplateMiner()
        started = perf_counter()
        for suffix in ('', '1'):
            self.assertTrue(miner.feed('a' * 200_000 + suffix))
        self.assertLess(perf_counter() - started, 0.5)

    def test_caught_crash_recovers_while_terminal_crash_stays_drift(self):
        # 1) 历史已捕获异常在持续健康输出后正常退出 -> SETTLED_DONE
        stream = JointSignalDetector().open(episode().meta, quiet_ms=5000)
        stream.feed(pulse(0))
        stream.feed(LogLineEvent(100, 'stderr', 'Traceback (most recent call last):'))
        stream.feed(LogLineEvent(105, 'stderr', '  File "worker.py", line 10'))
        stream.feed(LogLineEvent(110, 'stderr', 'ValueError: handled retry'))
        stream.feed(LogLineEvent(3200, 'stdout', 'step 1 ok'))
        stream.feed(LogLineEvent(3300, 'stdout', 'step 2 ok'))
        stream.feed(LogLineEvent(3400, 'stdout', 'step 3 ok'))
        stream.feed(pulse(3500, 50, alive=False, code=0))
        pred = stream.finish(3500)
        self.assertEqual(pred.final_phase, SignalPhase.SETTLED_DONE)
        self.assertEqual(pred.settled_events_ms, (3500,))

        # 2) 仅靠持续进程活跃度恢复后干净退出 -> SETTLED_DONE
        stream2 = JointSignalDetector().open(episode().meta, quiet_ms=5000)
        stream2.feed(pulse(0))
        stream2.feed(LogLineEvent(100, 'stderr', 'Traceback (most recent call last):'))
        stream2.feed(pulse(3500, 120, alive=True))
        stream2.feed(pulse(3600, 120, alive=False, code=0))
        self.assertEqual(stream2.finish(3600).final_phase, SignalPhase.SETTLED_DONE)

        # 3) 临终多行堆栈即使包装脚本吞掉 exit_code=0 仍须判 STALLED_DRIFT
        stream3 = JointSignalDetector().open(episode().meta)
        stream3.feed(pulse(0))
        stream3.feed(LogLineEvent(100, 'stderr', 'Traceback (most recent call last):'))
        for idx in range(1, 8):
            stream3.feed(LogLineEvent(100 + idx, 'stderr', f'  File "m{idx}.py", line {idx}'))
        stream3.feed(LogLineEvent(110, 'stderr', 'RuntimeError: boom'))
        stream3.feed(pulse(200, 10, alive=False, code=0))
        pred3 = stream3.finish(200)
        self.assertEqual(pred3.final_phase, SignalPhase.STALLED_DRIFT)
        self.assertFalse(pred3.settled_events_ms)

        # 4) 即使恢复过，非零退出码仍权威判 STALLED_DRIFT
        stream4 = JointSignalDetector().open(episode().meta, quiet_ms=5000)
        stream4.feed(pulse(0))
        stream4.feed(LogLineEvent(100, 'stderr', 'fatal error: transient'))
        stream4.feed(LogLineEvent(3500, 'stdout', 'recovered 1'))
        stream4.feed(LogLineEvent(3600, 'stdout', 'recovered 2'))
        stream4.feed(LogLineEvent(3700, 'stdout', 'recovered 3'))
        stream4.feed(pulse(3800, 10, alive=False, code=2))
        self.assertEqual(stream4.finish(3800).final_phase, SignalPhase.STALLED_DRIFT)

    def test_configurable_quiet_ms_via_detector_and_live_session(self):
        from jizaihou.signal.phases import JointPhaseRule
        from jizaihou.signal.sources import LiveSignalSession

        stream = JointSignalDetector().open(episode().meta, quiet_ms=5000)
        stream.feed(pulse(0))
        stream.feed(pulse(100, 10))
        stream.feed(pulse(1500, 10))
        self.assertEqual(stream.snapshot().final_phase, SignalPhase.STREAMING)
        stream.feed(pulse(5200, 10))
        self.assertEqual(stream.snapshot().final_phase, SignalPhase.STALLED_DRIFT)

        for bad in (0, -100, True, '5000'):
            with self.assertRaises(ValueError):
                JointPhaseRule(quiet_ms=bad)
            with self.assertRaises(ValueError):
                JointSignalDetector().open(episode().meta, quiet_ms=bad)

        class _NoopSource:
            def poll(self, ts_ms):
                return ()
            def close(self):
                pass

        with LiveSignalSession(extra_sources=(_NoopSource(),), quiet_ms=5000) as session:
            self.assertEqual(session.kernel.phase.quiet_ms, 5000)
        with self.assertRaises(ValueError):
            LiveSignalSession(extra_sources=(_NoopSource(),), quiet_ms=0)

    def test_sketch_long_run_reanchor_eliminates_drift_and_preserves_cusum(self):
        from jizaihou.signal.sketch import ColdStartSketchBuilder

        builder = ColdStartSketchBuilder(window_size=64)
        for i in range(6000):
            builder.observe('heartbeat ok' if i % 7 else 'sync batch')
        expected = 0.0
        for item in builder._values:
            expected = 0.95 * expected + 0.05 * item
        self.assertGreaterEqual(builder.baseline, 0.0)
        self.assertAlmostEqual(builder.baseline, expected, places=9)
        self.assertLess(abs(builder._prefix), 1e4)

        for j in range(12):
            builder.observe(f'fatal novel crash {j}')
        self.assertTrue(builder.spike)
        self.assertLessEqual(len(builder.render(SignalPhase.STREAMING).encode('utf-8')), 512)

    def test_multiline_stack_adapter_folds_frames_and_preserves_root_cause(self):
        from jizaihou.signal import MultilineStackAdapter, SignalComponentRegistry

        registry = SignalComponentRegistry()
        registry.register('adapter', MultilineStackAdapter)
        lines = [
            'starting job 1',
            'Traceback (most recent call last):',
            *[f'  File "pkg/mod_{i}.py", line {i + 10}, in fn_{i}' for i in range(12)],
            '    raise RuntimeError("db locked")',
            'RuntimeError: db locked',
            'Caused by: java.io.IOException: disk full',
            '    at com.example.Store.write(Store.java:88)',
            '    ... 7 more',
            'cleanup finished',
        ]
        pred = JointSignalDetector(registry).predict(episode(lines=tuple(lines), exit_code=1))
        self.assertEqual(pred.final_phase, SignalPhase.STALLED_DRIFT)
        self.assertTrue(any(tid.endswith(':stack frame (folded)') for tid in pred.template_ids))
        self.assertEqual(len(set(pred.template_ids)), 6)
        self.assertIn('RuntimeError: db locked', pred.cold_start_sketch)
        self.assertLessEqual(len(pred.cold_start_sketch.encode('utf-8')), 512)

    def test_tui_and_repl_prompts_trigger_blocked_yield_without_false_positives(self):
        pulses = (pulse(0), pulse(100, 10), pulse(1500, 10))
        for line in ('Use arrow keys to select an option', 'Do you want to allow this command?',
                     '请选择要执行的操作', '>>>', '(Pdb)', 'In [1]:'):
            with self.subTest(prompt=line):
                res = JointSignalDetector().predict(replace(episode(lines=(line,)), pulses=pulses))
                self.assertEqual(res.final_phase, SignalPhase.BLOCKED_YIELD)
        for normal in ('shift a >>> b done', 'approved build 42', 'options loaded ok'):
            with self.subTest(normal=normal):
                res = JointSignalDetector().predict(replace(episode(lines=(normal,)), pulses=pulses))
                self.assertEqual(res.final_phase, SignalPhase.STALLED_DRIFT)


if __name__ == '__main__':
    unittest.main()
