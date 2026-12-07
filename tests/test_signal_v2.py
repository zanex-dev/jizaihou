"""v2 通用结构、枚举保护、延迟归并和惊奇度回归。"""

import json
import unittest
from unittest.mock import patch

from jizaihou.signal import (
    ColdStartSketchBuilder, JointSignalDetector, OnlineTemplateMiner,
    SignalPhase, UniversalLogAdapter,
)
from jizaihou.signal.schema import LogLineEvent
from jizaihou.signal.templates import _enum, _ENUM_ASSIGN
from test_signal_collector_benchmark import episode


class SignalV2Tests(unittest.TestCase):
    def test_enumerations_are_never_wildcard_matches(self):
        for values in (('normal', 'warning', 'critical'), ('Started', 'Paused', 'Resumed'),
                       ('Active', 'Inactive'), ('GET', 'POST', 'DELETE'),
                       ('boot', 'wait', 'halt')):
            miner = OnlineTemplateMiner()
            labels = [miner.feed('shared long constant prefix VM state ' + v + ' id=123')
                      for v in values]
            self.assertEqual(len(set(labels)), len(values))
            for render in (lambda v: v + ',', lambda v: 'state="' + v + '"'):
                miner = OnlineTemplateMiner()
                labels = [miner.feed('shared long constant prefix ' + render(v) + ' id=123')
                          for v in values]
                self.assertEqual(len(set(labels)), len(values))
            miner = OnlineTemplateMiner()
            labels = [miner.feed('shared long constant prefix state=' + v + ' id=123')
                      for v in values]
            self.assertEqual(len(set(labels)), len(values))

    def test_underscore_constants_remain_independent(self):
        self._assert_lexical_states(('STATE_OK', 'STATE_WARN', 'STATE_FAIL'),
                                    'cluster scheduler state machine moved from idle to ')
        self._assert_lexical_states(('HALF_OPEN', 'FULL_OPEN', 'FULL_CLOSED'),
                                    'cluster scheduler state machine moved from idle to ')

    def test_chinese_states_remain_independent(self):
        self._assert_lexical_states(('就绪', '降级', '熔断'),
                                    '集群 调度 节点 主控 核心 网关 状态 切换 为 ')

    def _assert_lexical_states(self, values, prefix):
        for render in (lambda v: v, lambda v: v + ',', lambda v: '"' + v + '"',
                       lambda v: 'state=' + v, lambda v: 'state="' + v + '";',
                       lambda v: "state='" + v + "',"):
            with self.subTest(values=values, rendered=render(values[0])):
                miner = OnlineTemplateMiner()
                labels = [miner.feed(prefix + render(v)) for v in values * 3]
                self.assertEqual(len(set(labels)), len(values))
                self.assertEqual(len(set(miner.canonicalize(labels))), len(values))

    def test_underscore_variables_fold_only_after_cardinality_and_entropy(self):
        prefix = 'cluster scheduler state machine moved from idle to '
        values = ['SVC_' + chr(65 + i) + '_WORKER' for i in range(20)]
        for render in (lambda v: v, lambda v: 'worker="' + v + '"'):
            with self.subTest(rendered=render(values[0])):
                miner = OnlineTemplateMiner()
                labels = [miner.feed(prefix + render(v)) for v in values[:5]]
                self.assertEqual(len(set(miner.canonicalize(labels))), 5)
                labels.append(miner.feed(prefix + render(values[5])))
                self.assertEqual(len(set(miner.canonicalize(labels))), 1)
                labels += [miner.feed(prefix + render(v)) for v in values[6:]]
                self.assertEqual(len(set(miner.canonicalize(labels))), 1)
                miner = OnlineTemplateMiner()
                labels = [miner.feed(prefix + render(values[0])) for _ in range(100)]
                labels += [miner.feed(prefix + render(v)) for v in values[1:]]
                self.assertEqual(len(set(miner.canonicalize(labels))), 20)
                for _ in range(10):
                    for value in values:
                        miner.feed(prefix + render(value))
                self.assertEqual(len(set(miner.canonicalize(labels))), 1)
                miner = OnlineTemplateMiner()
                labels = [miner.feed(prefix + render(v.lower())) for v in values * 3]
                self.assertEqual(len(set(miner.canonicalize(labels))), 1)

    def test_underscore_enum_lexical_boundaries(self):
        for value in ('A_B', 'STATE_OK', 'A_' + 'B' * 22):
            for render in (lambda v: v, lambda v: 'worker="' + v + '";',
                           lambda v: "worker='" + v + "',", lambda v: 'worker=' + v):
                with self.subTest(value=value, rendered=render(value)):
                    self.assertTrue(_enum(render(value)))
                    if '=' in render(value):
                        enum = _ENUM_ASSIGN.fullmatch(render(value))
                        self.assertEqual(enum[1], 'worker=')
                        self.assertEqual(enum[3], value)
        values = ('cluster_root_backup', 'root_domain', '____', '_A_', '_a_',
                  'A__B', 'A_B_', '_A_B', 'A_B1', 'A_' + 'B' * 23)
        for render in (lambda v: v, lambda v: 'worker="' + v + '";',
                       lambda v: 'worker=' + v):
            miner = OnlineTemplateMiner()
            labels = []
            for value in values:
                with self.subTest(value=value, rendered=render(value)):
                    self.assertFalse(_enum(render(value)))
                labels.append(miner.feed('shared long constant prefix state ' + render(value)))
            self.assertEqual(len(set(miner.canonicalize(labels))), 1)

    def test_headers_and_optional_annotations(self):
        adapter = UniversalLogAdapter()
        lines = ('1700000000 node-a facility - INFO worker[12]: copied 10 bytes (18.4 KB)',
                 'worker.log 2026/10/30 16:49:07 INFO [req-abc] copied 20 bytes',
                 '[10.30 16:49:07] INFO copied 30 bytes (1 KB)',
                 'node-b facility - 2026/10/30 16:49:07 INFO copied 40 bytes (12 ms)')
        texts = [adapter.adapt(LogLineEvent(i, 'stdout', s)) for i, s in enumerate(lines)]
        self.assertEqual(texts, ['copied 10 bytes', 'copied 20 bytes', 'copied 30 bytes',
                                 'copied 40 bytes'])
        miner = OnlineTemplateMiner()
        self.assertEqual(len({miner.feed(s) for s in texts}), 1)

    def test_technical_masks_and_variable_length(self):
        miner = OnlineTemplateMiner()
        labels = [miner.feed(s) for s in ('loaded a.b.c.d key=alpha.domain.value in 12 ms',
                                         'loaded x.y.z.q key=beta.domain.value in 25 ms')]
        self.assertEqual(labels[0], labels[1])
        miner = OnlineTemplateMiner()
        self.assertEqual(miner.feed('sent 12 34 bytes'), miner.feed('sent 56 bytes'))

    def test_entropy_union_and_stream_replay(self):
        lines = tuple('received owner ' + word + ' successfully' for word in
                      ('alice', 'brenda', 'charles', 'diana', 'edward', 'francis', 'alice'))
        miner = OnlineTemplateMiner()
        labels = [miner.feed(s) for s in lines]
        self.assertEqual(len(set(miner.canonicalize(labels))), 1)
        labels.append(miner.feed('received owner grace successfully'))
        self.assertEqual(len(set(miner.canonicalize(labels))), 1)
        bundle = episode(lines=lines)
        detector = JointSignalDetector()
        # 独立逐事件重放，包含同刻日志优先的完整脉冲序列。
        stream = detector.open(bundle.meta)
        for event in sorted((*bundle.logs, *bundle.pulses), key=lambda e: e.ts_ms):
            stream.feed(event)
            stream.snapshot()
        self.assertEqual(stream.finish(bundle.meta.duration_ms), detector.predict(bundle))

    def test_entropy_uses_repeated_observations_and_short_context(self):
        miner = OnlineTemplateMiner()
        words = ('alice', 'brenda', 'charles', 'diana', 'edward', 'francis')
        labels = [miner.feed('owner alice') for _ in range(100)]
        labels += [miner.feed('owner ' + w) for w in words[1:]]
        self.assertEqual(len(set(miner.canonicalize(labels))), 6)
        for _ in range(100):
            for word in words[1:]:
                miner.feed('owner ' + word)
        self.assertEqual(len(set(miner.canonicalize(labels))), 1)
        miner = OnlineTemplateMiner()
        labels = [miner.feed(word + ' received successfully') for word in words]
        self.assertEqual(len(set(miner.canonicalize(labels))), 1)

    def test_folded_context_is_retired_without_rewriting_template(self):
        miner = OnlineTemplateMiner()
        lines = ['owner ' + name for name in
                 ('alice', 'brenda', 'charles', 'diana', 'edward', 'francis')]
        labels = [miner.feed(line) for line in lines]
        canonical = miner.canonicalize(labels)
        root = int(canonical[0].split(':', 1)[0])
        template = miner.templates[root]
        self.assertEqual(len(set(canonical)), 1)
        with patch('jizaihou.signal.templates.log2', side_effect=AssertionError('重复熵计算')):
            for _ in range(10):
                for line in lines:
                    miner.feed(line)
        self.assertIs(miner.templates[root], template)
        self.assertEqual(miner.canonicalize(labels), canonical)

    def test_large_structured_metadata_is_bounded_but_message_is_complete(self):
        adapter = UniversalLogAdapter()
        payload = 'x' * 60_000 + ' (18.4 KB)'
        text = adapter.adapt(LogLineEvent(0, 'stdout', json.dumps(
            {'metadata': {'detail': payload}, 'ordinal': 1, 'severity': 'CRITICAL'})))
        self.assertLess(len(text), 8192)
        self.assertIn('metadata=', text)
        self.assertIn('fatal error', text)
        message = 'Please enter password: ' + payload
        text = adapter.adapt(LogLineEvent(0, 'stdout', json.dumps(
            {'message': message, 'metadata': {'detail': payload}})))
        self.assertEqual(text, message)

    def test_numeric_cache_preserves_assignment_keys_and_literal_marker(self):
        miner = OnlineTemplateMiner()
        self.assertEqual(miner.feed('processed 123 items'), miner.feed('processed 456 items'))
        self.assertNotEqual(miner.feed('item ###'), miner.feed('item 789'))
        self.assertNotEqual(miner.feed('key1=Active'), miner.feed('key2=Active'))

    def test_fatal_header_survives_and_body_status_is_preserved(self):
        for line in ('2026-10-30 16:49:07 FATAL worker: stopped',
                     '{"severity":"CRITICAL","message":"stopped"}'):
            self.assertEqual(JointSignalDetector().predict(episode(lines=(line,))).final_phase,
                             SignalPhase.STALLED_DRIFT)
        adapter = UniversalLogAdapter()
        self.assertEqual(adapter.adapt(LogLineEvent(0, 'stdout', 'normal status warning')),
                         'normal status warning')

    def test_bounded_state_and_saturation(self):
        miner = OnlineTemplateMiner(cache_limit=12, bucket_limit=3)
        labels = [miner.feed(f'event{chr(65+i)}') for i in range(26)]
        self.assertEqual(len(set(labels)), 26)
        self.assertEqual(len(miner.canonicalize(labels)), 26)
        for mapping in (miner.cache, miner.words, miner.normalized, miner.buckets,
                        miner.signatures, miner.contexts, miner.folded):
            self.assertLessEqual(len(mapping), 12)
        self.assertLessEqual(len(miner.templates), 12)

    def test_surprise_focus_and_byte_budget(self):
        sketch = ColdStartSketchBuilder().build(SignalPhase.STREAMING,
                 ['heartbeat'] * 900 + ['rare error', 'VM Paused', 'fatal failure'])
        self.assertIn('spike=1', sketch)
        self.assertLess(sketch.index('rare error'), sketch.index('heartbeat'))
        self.assertLess(sketch.index('VM Paused'), sketch.index('heartbeat'))
        self.assertLessEqual(len(sketch.encode('utf-8')), 512)


if __name__ == '__main__':
    unittest.main()
