"""Parameter direction regressions through the public source scanner."""

from pathlib import Path
import tempfile
import unittest

from jizaihou.analyzer.polyglot import PolyglotScanner


class PolyglotScannerTests(unittest.TestCase):
    def test_go_names_precede_types_and_cpp_names_follow_types(self):
        cases = (
            ('.go', 'package app\nfunc SetHealth(amount int, scale float64) {}\n',
             {'amount': {'type': 'int'}, 'scale': {'type': 'float64'}}),
            ('.cpp', 'class Player {\npublic:\n void setHealth(int amount, double scale);\n};\n',
             {'amount': {'type': 'int'}, 'scale': {'type': 'double'}}),
        )
        for suffix, source, expected in cases:
            with self.subTest(suffix=suffix), tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp) / ('app' + suffix)
                path.write_text(source, encoding='utf-8')
                _, commands = PolyglotScanner().scan_file(path, rel_posix=path.name)
                self.assertEqual(len(commands), 1)
                schema = commands[0][1].params_schema
                self.assertEqual(schema['properties'], expected)
                self.assertEqual(schema['required'], ['amount', 'scale'])
