"""v2.5 有界流、按需槽位与客观体征的专项回归。"""

from collections import Counter, deque
from dataclasses import asdict, replace
import json
from pathlib import Path
import tempfile
from time import perf_counter
import unittest
from unittest.mock import patch

from jizaihou import signal
from jizaihou.signal import (
    ColdStartSketchBuilder, JointPhaseRule, JointSignalDetector, LogLineEvent,
    OnlineTemplateMiner, ProcessPulseSample, SignalComponentRegistry,
    SignalPhase, SignalSanitizer, load_episode_bundle, validate_episode_bundle,
)
from test_signal_collector_benchmark import episode


def pulse(ts_ms, **kwargs):
    return replace(ProcessPulseSample(ts_ms, 1, True, 0, 0, 0, 0), **kwargs)


class IncrementalWindowTests(unittest.TestCase):
    def test_window_statistics_match_tail_and_expire(self):
        sketch = ColdStartSketchBuilder(window_size=7)
        labels = ['normal', '中文事件', 'fatal error', 'normal'] * 12
        for i, label in enumerate(labels):
            sketch.observe(label)
            tail = labels[max(0, i - 6):i + 1]
            self.assertEqual(sketch.counts, Counter(tail))
            self.assertEqual(sketch.transitions, Counter(zip(tail, tail[1:])))
            self.assertEqual(sketch.outgoing, Counter(tail[:-1]))
            rendered = sketch.render(SignalPhase.STREAMING)
            self.assertLessEqual(len(rendered.encode('utf-8')), 512)
        for _ in range(7):
            sketch.observe('only')
        self.assertEqual(sketch.counts, {'only': 7})
        self.assertEqual(set(sketch.last), {'only'})
        self.assertEqual(sketch.transitions, {('only', 'only'): 6})

    def test_epoch_fold_with_lazy_eviction_and_no_repeated_resolve(self):
        miner, sketch = OnlineTemplateMiner(), ColdStartSketchBuilder(window_size=8)
        labels = []
        for word in ('alice', 'brenda', 'charles', 'diana', 'edward', 'francis'):
            label = miner.feed('owner ' + word)
            labels.append(label)
            sketch.observe(label)
            sketch.render(SignalPhase.STREAMING, resolve=miner.resolve, epoch=miner.epoch)
        self.assertEqual(miner.epoch, 1)
        self.assertEqual(sketch.counts, Counter(miner.canonicalize(labels)))
        with patch.object(miner, 'resolve', side_effect=AssertionError('重复折叠')):
            sketch.render(SignalPhase.STREAMING, resolve=miner.resolve, epoch=miner.epoch)
        for i in range(20):
            label = miner.feed('owner grace')
            sketch.observe(label)
            labels.append(label)
            sketch.render(SignalPhase.STREAMING, resolve=miner.resolve, epoch=miner.epoch)
            tail = miner.canonicalize(labels[-8:])
            self.assertEqual(sketch.counts, Counter(tail))
            self.assertEqual(sketch.transitions, Counter(zip(tail, tail[1:])))
        self.assertEqual(miner.epoch, 1)
        self.assertEqual(miner.resolve('external:unchanged'), 'external:unchanged')
        for label in (None, 7, '0:unowned', '9' * 100 + ':unowned'):
            self.assertEqual(miner.resolve(label), label)
            self.assertFalse(miner.extract('unmatched', label).matched)

    def test_twenty_thousand_snapshots_are_bounded(self):
        stream = JointSignalDetector().open(episode().meta, window_size=64, sample_limit=2)
        started = perf_counter()
        for i in range(20_000):
            stream.feed(LogLineEvent(i, 'stdout', f'processed {i} items'))
            prediction = stream.snapshot()
            self.assertLessEqual(len(prediction.template_ids), 64)
            self.assertLessEqual(len(stream.template_ids), 64)
        self.assertLess(perf_counter() - started, 3.0)
        self.assertIn('lines=64;', prediction.cold_start_sketch)
        self.assertLessEqual(len(stream.sketch.counts), 64)
        self.assertLessEqual(len(stream.sketch.transitions), 63)
        self.assertTrue(all(len(values) <= 2 for values in stream._samples.values()))

    def test_minimal_plugins_fall_back_and_diagnostics_default(self):
        class Sketch:
            def build(self, phase, templates):
                return repr(templates)

        class Phase:
            def __init__(self, long_lived):
                pass

            def log(self, event, text):
                pass

            def pulse(self, sample):
                pass

            def state(self, ts_ms, *, finished=False):
                return SignalPhase.STREAMING, None

        registry = SignalComponentRegistry()
        registry.register('sketch', Sketch)
        registry.register('phase', Phase)
        stream = JointSignalDetector(registry).open(episode().meta, window_size=2)
        for i in range(4):
            stream.feed(LogLineEvent(i, 'stdout', f'job {i}'))
        result = stream.snapshot()
        self.assertEqual(result.cold_start_sketch, repr(result.template_ids))
        self.assertEqual((result.quiet_ms, result.net_waiting), (0, False))

    def test_legacy_build_unchanged_and_incremental_render_avoids_build(self):
        labels = ('heartbeat',) * 900 + ('rare error', 'VM Paused', 'fatal failure')
        offline = ColdStartSketchBuilder()
        legacy = offline.build(SignalPhase.STREAMING, labels)
        self.assertIn('spike=1', legacy)
        for label in labels:
            offline.observe(label)
        self.assertFalse(offline._raw_counts)
        self.assertEqual(offline.render(SignalPhase.STREAMING), legacy)
        sketch = ColdStartSketchBuilder(window_size=1024)
        with patch.object(sketch, 'build', side_effect=AssertionError('全量回算')):
            for label in labels:
                sketch.observe(label)
            rendered = sketch.render(SignalPhase.STREAMING)
        self.assertIn('spike=1', rendered)
        self.assertLessEqual(len(rendered.encode()), 512)
        class NoIteration(deque):
            def __iter__(self):
                raise AssertionError('render 回扫事件窗口')

        sketch._events = NoIteration(sketch._events, maxlen=1024)
        self.assertLessEqual(len(sketch.render(SignalPhase.STREAMING).encode()), 512)

    def test_delayed_render_after_union_and_invalid_configuration(self):
        miner, sketch = OnlineTemplateMiner(), ColdStartSketchBuilder(window_size=4)
        history = []
        for word in ('alice', 'brenda', 'charles', 'diana', 'edward', 'francis', 'grace'):
            history.append(miner.feed('owner ' + word))
            sketch.observe(history[-1])
        sketch.render(SignalPhase.STREAMING, resolve=miner.resolve, epoch=miner.epoch)
        self.assertEqual(sketch.counts, Counter(miner.canonicalize(history[-4:])))
        for value in (0, -1, 1.5, True):
            with self.assertRaises(ValueError):
                JointSignalDetector().open(episode().meta, window_size=value)
        for value in (-1, 1.5, True):
            with self.assertRaises(ValueError):
                JointSignalDetector().open(episode().meta, sample_limit=value)

    def test_epoch_fold_across_multiple_alias_generations_and_window_one(self):
        aliases = {'a': 'a', 'b': 'b', 'c': 'c'}
        sketch = ColdStartSketchBuilder(window_size=5)
        history = []
        for i in range(60):
            if i == 12:
                aliases['b'] = 'a'
            if i == 30:
                aliases['c'] = 'a'
            label = aliases['abc'[i % 3]]
            history.append(label)
            sketch.observe(label)
            sketch.render(SignalPhase.STREAMING, resolve=aliases.__getitem__,
                          epoch=int(i >= 12) + int(i >= 30))
            expected = [aliases[label] for label in history[-5:]]
            self.assertEqual(sketch.counts, Counter(expected))
            self.assertEqual(sketch.transitions, Counter(zip(expected, expected[1:])))
            self.assertEqual(sketch.outgoing, Counter(expected[:-1]))
            for state in (sketch._raw_counts, sketch._aliases, sketch.last, sketch._rarity):
                self.assertLessEqual(len(state), 5)
        single = ColdStartSketchBuilder(window_size=1)
        for i in range(100):
            single.observe(str(i))
        self.assertEqual(single.counts, {'99': 1})
        self.assertFalse(single.transitions)
        self.assertFalse(single.outgoing)

    def test_incremental_hooks_are_optional_individually(self):
        class Incremental:
            def __init__(self):
                self.observed = []

            def observe(self, label):
                self.observed.append(label)

            def render(self, phase, *, resolve=None, epoch=None):
                return f'incremental:{len(self.observed)}'

            def build(self, phase, templates):
                return 'fallback'

        registry = SignalComponentRegistry()
        registry.register('sketch', Incremental)
        detector = JointSignalDetector(registry)
        stream = detector.open(episode().meta)
        stream.feed(LogLineEvent(0, 'stdout', 'work 1'))
        self.assertEqual(stream.snapshot().cold_start_sketch, 'incremental:1')
        for hook in ('observe', 'render'):
            setattr(stream.sketch, hook, None)
            self.assertEqual(stream.snapshot().cold_start_sketch, 'fallback')
            stream.sketch = Incremental()

    def test_canonicalize_only_miner_keeps_legacy_summary(self):
        class Miner:
            def feed(self, text):
                return text

            def canonicalize(self, labels):
                return tuple('folded' for _ in labels)

        registry = SignalComponentRegistry()
        registry.register('miner', Miner)
        stream = JointSignalDetector(registry).open(episode().meta)
        stream.feed(LogLineEvent(0, 'stdout', 'work'))
        result = stream.snapshot()
        self.assertIn('focus=folded (1)', result.cold_start_sketch)


class SlotExtractionTests(unittest.TestCase):
    def test_long_literal_anchor_does_not_backtrack(self):
        anchor = 'x' * 20_000
        started = perf_counter()
        result = signal.extract_template_slots(anchor + ' 1', anchor + ' <*>')
        self.assertEqual(result.positional, ('1',))
        self.assertEqual(result.named, {})
        result = signal.extract_template_slots(anchor + '!key=2', anchor + '!key=<*>')
        self.assertEqual(result.named, {'key': '2'})
        self.assertLess(perf_counter() - started, 0.5)

    def test_exact_whole_mixed_named_and_literal_anchors(self):
        cases = (
            ('copied 123 文件', '7:copied <*> 文件', ('123',), {}),
            ('step=12 status=OK file=/tmp/a.txt', '3:step=<*> status=OK file=<*>',
             ('12', '/tmp/a.txt'), {'step': '12', 'file': '/tmp/a.txt'}),
            ('v12.34 err:E42', 'v<*>.<*> err:<*>', ('12', '34', 'E42'), {}),
            ('用户 张三 已接收 5 个', '用户 <*> 已接收 <*> 个', ('张三', '5'), {}),
            ('a[b] 12 (done)', 'a[b] <*> (done)', ('12',), {}),
            ('plain constant', 'plain constant', (), {}),
        )
        for text, template, positional, named in cases:
            with self.subTest(text=text):
                result = signal.extract_template_slots(text, template)
                self.assertIsInstance(result, signal.ExtractedSlots)
                self.assertTrue(result.matched)
                self.assertEqual(result.positional, positional)
                self.assertEqual(result.named, named)
                self.assertEqual(OnlineTemplateMiner().extract(text, template), result)

    def test_multiword_fallback_and_nonmatching_is_safe(self):
        for text, template, values in (
            ('wait 12 ms then run', 'wait <*> then run', ('12 ms',)),
            ('started at Mon Oct 30 12:00:00 2026 done', 'started at <*> done',
             ('Mon Oct 30 12:00:00 2026',)),
            ('name=张 三 status=OK', 'name=<*> status=OK', ('张 三',)),
            ('x 1 2 y 3', 'x <*> <*> y <*>', ('1', '2', '3')),
        ):
            result = signal.extract_template_slots(text, template)
            self.assertTrue(result.matched)
            self.assertEqual(result.positional, values)
        for text, template in (('wrong 1', 'expected <*>'), ('x 2 trailing', 'x <*> done'),
                               ('', 'x <*>'), (None, 'x <*>'), ('x', None)):
            self.assertFalse(signal.extract_template_slots(text, template).matched)

    def test_recent_samples_fold_and_are_detached(self):
        stream = JointSignalDetector().open(episode().meta, window_size=16, sample_limit=2)
        for i, word in enumerate(('alice', 'brenda', 'charles', 'diana', 'edward', 'francis')):
            stream.feed(LogLineEvent(i, 'stdout', 'owner ' + word))
        samples = stream.recent_samples()
        self.assertEqual(len(samples), 1)
        label, text = next(iter(samples.items()))
        self.assertEqual(text, 'owner francis')
        self.assertEqual(stream.miner.resolve(label), label)
        self.assertEqual(stream.miner.extract(text, label).positional, ('francis',))
        samples.clear()
        self.assertTrue(stream.recent_samples())
        sample = 'processed 123 items'
        stream.feed(LogLineEvent(10, 'stdout', sample))
        self.assertTrue(any(signal.extract_template_slots(text, key).matched
                            for key, text in stream.recent_samples().items()))
        disabled = JointSignalDetector().open(episode().meta)
        disabled.feed(LogLineEvent(0, 'stdout', sample))
        self.assertEqual(disabled.recent_samples(), {})

    def test_clean_samples_remain_bounded_after_miner_saturation(self):
        registry = SignalComponentRegistry()
        registry.register('miner', lambda: OnlineTemplateMiner(cache_limit=2))
        stream = JointSignalDetector(registry).open(episode().meta, window_size=8, sample_limit=2)
        sanitizer = SignalSanitizer()
        for i in range(100):
            text = sanitizer.sanitize_text('event' + chr(0x4e00 + i) + ' /home/' + 'example')
            stream.feed(LogLineEvent(i, 'stdout', text))
        self.assertLessEqual(len(stream.recent_samples()), 8)
        self.assertLessEqual(len(stream._sample_counts), 8)
        for state in (stream.sketch.counts, stream.sketch.last, stream.sketch._raw_counts,
                      stream.sketch._values, stream.sketch._events):
            self.assertLessEqual(len(state), 8)
        self.assertLessEqual(len(stream.sketch._minima), 9)
        self.assertFalse(any(sanitizer.audit_clean_room(text)
                             for text in stream.recent_samples().values()))


class OptionalPulseTests(unittest.TestCase):
    def test_types_defaults_and_old_json(self):
        bundle = episode()
        for field, good, bad_values in (
            ('rss_bytes', 0, (-1, True, 1.5, '10')),
            ('net_active', False, (0, 1, 'yes')),
            ('window_responding', True, (0, 1, 'no')),
            ('window_title', '', (0, False, [])),
        ):
            self.assertFalse(validate_episode_bundle(replace(bundle, pulses=(
                replace(bundle.pulses[0], **{field: good}),))))
            for bad in bad_values:
                errors = validate_episode_bundle(replace(bundle, pulses=(
                    replace(bundle.pulses[0], **{field: bad}),)))
                self.assertTrue(any(field in error for error in errors))
        payload = asdict(bundle)
        for sample in payload['pulses']:
            for field in ('rss_bytes', 'net_active', 'window_responding', 'window_title'):
                sample.pop(field)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'legacy.json'
            path.write_text(json.dumps(payload), encoding='utf-8')
            loaded = load_episode_bundle(path)
        self.assertEqual(loaded, bundle)
        self.assertEqual(loaded.meta.schema_version, '1')

    def test_window_title_sanitized_and_audited(self):
        bundle = episode()
        title = '/home/' + 'example/work Bearer abc123 sk-example-token'
        bundle = replace(bundle, pulses=(replace(bundle.pulses[0], window_title=title),))
        sanitizer = SignalSanitizer()
        findings = sanitizer.audit_clean_room(bundle)
        self.assertTrue(any('window_title' in finding for finding in findings))
        cleaned = sanitizer.sanitize_bundle(bundle)
        self.assertFalse(sanitizer.audit_clean_room(cleaned))
        self.assertNotIn('example/work Bearer', cleaned.pulses[0].window_title)
        self.assertEqual(cleaned.pulses[0].rss_bytes, None)


class ObjectivePhaseTests(unittest.TestCase):
    def test_active_network_preserves_deep_compute_then_quiet_wait(self):
        phase = JointPhaseRule()
        phase.pulse(pulse(0, net_active=True, window_responding=True))
        phase.pulse(pulse(100, cpu_total_ms=2, net_active=True, window_responding=True))
        self.assertEqual(phase.state(100)[0], SignalPhase.DEEP_COMPUTING)
        phase.pulse(pulse(200, cpu_total_ms=102, net_active=True, window_responding=True))
        self.assertEqual(phase.state(200)[0], SignalPhase.DEEP_COMPUTING)
        phase.pulse(pulse(1200, cpu_total_ms=102, net_active=True, window_responding=True))
        self.assertEqual(phase.state(1200)[0], SignalPhase.STREAMING)
        self.assertEqual(phase.diagnostics(1200)['quiet_ms'], 1000)
        self.assertTrue(phase.diagnostics(1200)['net_waiting'])
        phase.pulse(pulse(1300, cpu_total_ms=102, net_active=False, window_responding=True))
        self.assertEqual(phase.state(1300)[0], SignalPhase.STALLED_DRIFT)

    def test_network_wait_quiet_accumulation_and_unresponsive_window(self):
        phase = JointPhaseRule()
        phase.pulse(pulse(0, net_active=True))
        phase.pulse(pulse(900, net_active=True))
        self.assertEqual(phase.state(900)[0], SignalPhase.STREAMING)
        self.assertEqual(phase.diagnostics(1200), dict(
            quiet_ms=1200, net_waiting=True, prompt_detected=False, window_responding=None))
        phase.pulse(pulse(1300, net_active=True, window_responding=False))
        self.assertEqual(phase.state(1300)[0], SignalPhase.STALLED_DRIFT)
        self.assertFalse(phase.diagnostics(1300)['net_waiting'])
        phase.log(LogLineEvent(1400, 'stdout', 'working'), 'working')
        self.assertEqual(phase.diagnostics(1450)['quiet_ms'], 50)
        self.assertEqual(phase.state(1450)[0], SignalPhase.STREAMING)

    def test_local_activity_sources_reset_real_quiet(self):
        phase = JointPhaseRule()
        phase.pulse(pulse(0))
        for i, changes in enumerate(({'cpu_total_ms': 10}, {'io_read_bytes': 1},
                                     {'io_write_bytes': 1}, {'child_count': 1}), 1):
            phase.pulse(replace(phase.last, ts_ms=i * 100, **changes))
            self.assertEqual(phase.diagnostics(i * 100 + 20)['quiet_ms'], 20)
        phase.pulse(replace(phase.last, ts_ms=500, cpu_total_ms=10.1))
        self.assertEqual(phase.diagnostics(520)['quiet_ms'], 20)
        phase.log(LogLineEvent(600, 'stdout', ''), '')
        self.assertEqual(phase.diagnostics(620)['quiet_ms'], 20)
        stream = JointSignalDetector().open(episode().meta, window_size=4)
        stream.feed(pulse(0, net_active=True, window_responding=True))
        prediction = stream.snapshot(2000)
        self.assertEqual((prediction.quiet_ms, prediction.net_waiting), (2000, True))
        stream.feed(pulse(2100, alive=False, net_active=True))
        self.assertFalse(stream.snapshot().net_waiting)

    def test_generic_chinese_and_yes_no_prompts(self):
        for text in ('请输入用户名', '是否继续', '是否确认', '确认吗', '按回车', '按任意键',
                     '密码:', '密码：', '输入验证码', '（是/否）', '[y/n]', '(y/n)'):
            with self.subTest(text=text):
                phase = JointPhaseRule()
                phase.pulse(pulse(0))
                phase.log(LogLineEvent(10, 'stdout', text), text)
                phase.pulse(pulse(900))
                self.assertEqual(phase.state(900)[0], SignalPhase.BLOCKED_YIELD)
                self.assertTrue(phase.diagnostics(900)['prompt_detected'])
                self.assertEqual(phase.diagnostics(900)['quiet_ms'], 890)
        phase = JointPhaseRule()
        phase.log(LogLineEvent(0, 'stdout', 'a' * 200_000), 'a' * 200_000)
        self.assertFalse(phase.diagnostics(0)['prompt_detected'])


if __name__ == '__main__':
    unittest.main()
