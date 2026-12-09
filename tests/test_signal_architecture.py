"""扩展槽接管、裸核闭环与标准库 AST 单向依赖门禁。"""

import ast
import importlib.util
from pathlib import Path
import re
import sys
import unittest

from jizaihou.signal import (
    JointSignalDetector, SignalComponentRegistry, SignalPhase, SignalStreamKernel,
    UniversalLogAdapter, OnlineTemplateMiner, JointPhaseRule, ColdStartSketchBuilder,
)
from tests.test_signal_collector_benchmark import episode


class SignalPluginTests(unittest.TestCase):
    def test_all_four_slots_can_take_over_and_restore(self):
        registry = SignalComponentRegistry()
        detector = JointSignalDetector(registry)
        bundle = episode(lines=('job 1', 'job 2'))
        original = detector.predict(bundle)

        class Adapter:
            def __init__(self, log_format):
                self.log_format = log_format

            def adapt(self, event):
                return 'custom ' + event.stream

        class Miner:
            def feed(self, text):
                return 'external:' + text

        class Phase:
            def __init__(self, long_lived):
                self.long_lived = long_lived

            def log(self, event, text):
                pass

            def pulse(self, sample):
                pass

            def state(self, ts_ms, *, finished=False):
                return SignalPhase.BLOCKED_YIELD, None

        class Sketch:
            def build(self, phase, templates):
                return 'external summary'

        for slot, factory in (('adapter', Adapter), ('miner', Miner),
                              ('phase', Phase), ('sketch', Sketch)):
            registry.register(slot, factory)
        changed = detector.predict(bundle)
        self.assertEqual(changed.template_ids, ('external:custom stdout',) * 2)
        self.assertEqual(changed.final_phase, SignalPhase.BLOCKED_YIELD)
        self.assertEqual(changed.cold_start_sketch, 'external summary')
        for slot in ('adapter', 'miner', 'phase', 'sketch'):
            registry.unregister(slot)
        self.assertEqual(detector.predict(bundle), original)
        with self.assertRaises(ValueError):
            registry.register('unknown', Miner)
        with self.assertRaises(TypeError):
            registry.register('miner', None)

    def test_bare_kernel_and_stream_isolation(self):
        bundle = episode()
        kernel = SignalStreamKernel(UniversalLogAdapter(), OnlineTemplateMiner(),
                                    JointPhaseRule(), ColdStartSketchBuilder())
        self.assertEqual(kernel.replay(bundle), JointSignalDetector().predict(bundle))
        detector = JointSignalDetector()
        a, b = detector.open(bundle.meta), detector.open(bundle.meta)
        a.feed(bundle.logs[0])
        self.assertEqual(b.snapshot().template_ids, ())
        a.snapshot(100)
        with self.assertRaises(ValueError):
            a.feed(bundle.logs[0])


class SignalArchitectureTests(unittest.TestCase):
    def test_ast_boundaries_clean_room_and_stdlib_only(self):
        spec = importlib.util.find_spec('jizaihou.signal')
        root = Path(spec.origin).parent
        layers = {
            'kernel': {'schema', 'contracts'}, 'contracts': {'schema'},
            'adapters': set(), 'templates': set(), 'phases': {'schema'}, 'sketch': set(),
            'detector': {'adapters', 'contracts', 'kernel', 'phases', 'sketch', 'templates'},
        }
        for path in root.glob('*.py'):
            text = path.read_text(encoding='utf-8')
            tree = ast.parse(text)
            if path.stem in {'kernel', 'contracts'}:
                self.assertLess(len(text.splitlines()), 200)
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        module = alias.name.split('.')[0]
                        self.assertIn(module, sys.stdlib_module_names | {'jizaihou'})
                        if path.stem == 'kernel':
                            self.fail('内核应只通过相对导入依赖契约')
                if isinstance(node, ast.ImportFrom):
                    if node.level and path.stem in layers:
                        self.assertEqual(node.level, 1)
                        self.assertIn(node.module, layers[path.stem])
                    if node.level == 0:
                        self.assertIn(node.module.split('.')[0], sys.stdlib_module_names | {'jizaihou'})
                    if path.stem == 'kernel':
                        self.assertEqual(node.level, 1)
                        self.assertIn(node.module, {'schema', 'contracts'})
                    if path.stem == 'contracts' and node.level:
                        self.assertEqual(node.module, 'schema')
                if isinstance(node, ast.Constant) and isinstance(node.value, str):
                    # 只检查路径字面值，正则表达式与路径拼装不属于宿主路径。
                    self.assertIsNone(re.match(r'^[A-Za-z]:[\\/]', node.value), path.name)
                    self.assertFalse(node.value.startswith(('/home/', '/Users/')), path.name)


if __name__ == '__main__':
    unittest.main()
