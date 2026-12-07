"""Real visual grounding, binary receipt persistence, and anchor filename regressions."""

import hashlib
import json
from pathlib import Path
import re
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from jizaihou.backends.mock_actuation import MockWindowCanvasBackend
from jizaihou.bridges.rasen import make_visual_roi_probe
from jizaihou.channels.tier3_visual import RgbaFrame, Tier3VisualFallbackDriver
from jizaihou.core.contracts import ActionIntent, ActionReceipt, ChannelTier
from jizaihou.core.storage import JizaiSQLiteHub
from jizaihou.engine import JizaiEngine
from jizaihou.security.taint_gate import AuditChainLedger
from jizaihou.vision.patch_matcher import AnchorCatalog, PatchAnchorGrounder, PatchTemplateMatcher


class VisionStorageP2Tests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name)
        self.backend = MockWindowCanvasBackend()
        self.backend.register_window(7, 12, 10)
        self.icon = RgbaFrame(2, 2, bytes((255, 255, 255, 255, 0, 0, 0, 255,
                                          255, 0, 0, 255, 0, 255, 0, 255)))
        self.backend.paste_frame(7, self.icon, 4, 3)
        self.catalog = AnchorCatalog(self.home / 'anchors')
        self.catalog.register_bytes('target', self.icon.to_png(), threshold=0.99)
        self.grounder = PatchAnchorGrounder(self.catalog, PatchTemplateMatcher())

    def engine(self):
        engine = JizaiEngine(home=self.home, load_plugins=False, probe=self.backend,
                             capture_backend=self.backend, input_backend=self.backend)
        self.addCleanup(engine.close)
        return engine

    def capture_intent(self, **params):
        return ActionIntent(intent_id='capture', domain='desktop', operation='capture',
                            preferred_tier=ChannelTier.TIER_3_VISUAL_GUI,
                            params={'hwnd': 7, **params})

    def test_default_engine_anchor_verification_with_real_frame(self):
        engine = self.engine()
        for visible in (True, False):
            if not visible:
                self.backend.fill_rect(7, 0, 0, 12, 10, (20, 24, 32, 255))
            for kind in ('anchor_present', 'anchor_absent'):
                with self.subTest(visible=visible, kind=kind):
                    intent = self.capture_intent(expect={'kind': kind, 'anchor_id': 'target'})
                    diff = engine.verifier.verify(intent, ActionReceipt('capture', True))
                    self.assertEqual(diff['verified'], visible == (kind == 'anchor_present'), diff)
                    self.assertEqual(diff['expect_detail']['found'], visible)
        self.assertEqual(self.backend.events, [])

    def test_rasen_real_detail_matches_absence_roi_and_dedup(self):
        probe = make_visual_roi_probe(grounder=self.grounder, capture_backend=self.backend)
        intent = {'intent_id': 'present', 'pin': {'predicate': {
            'hwnd': 7, 'anchor_id': 'target', 'op': 'PRESENT', 'roi': [3, 2, 5, 5]}}}
        result = probe(intent)
        self.assertTrue(result['has_delta'], result)
        self.assertTrue(result['facts']['present'])
        self.assertGreaterEqual(result['facts']['score'], 0.99)
        self.assertFalse(probe(intent)['has_delta'])
        intent['pin']['predicate']['roi'] = [0, 0, 3, 3]
        self.assertFalse(probe(intent)['facts']['present'])
        intent['pin']['predicate']['op'] = 'ABSENT'
        self.assertTrue(probe(intent)['has_delta'])
        intent['pin']['predicate']['anchor_id'] = 'unregistered'
        result = probe(intent)
        self.assertFalse(result['has_delta'])
        self.assertIn('error', result['facts'])
        self.assertEqual(self.backend.events, [])

    def test_rasen_real_locate_only_and_invalid_capture(self):
        probe = make_visual_roi_probe(grounder=SimpleNamespace(locate=self.grounder.locate),
                                      capture_backend=self.backend)
        intent = {'pin': {'predicate': {'hwnd': 7, 'anchor_id': 'target', 'op': 'present'}}}
        self.assertTrue(probe(intent)['has_delta'])
        self.backend.fill_rect(7, 0, 0, 12, 10, (20, 24, 32, 255))
        self.assertFalse(probe(intent)['facts']['present'])
        with patch.object(self.backend, 'capture_window', return_value=object()):
            self.assertIn('error', probe(intent)['facts'])

    def test_capture_roundtrips_engine_sqlite_and_sealed_audit(self):
        engine = self.engine()
        png = self.backend.capture_window(7).crop_roi((2, 1, 6, 6)).to_png()
        receipt = engine.execute(self.capture_intent(roi=[2, 1, 6, 6],
                                expect={'kind': 'anchor_present', 'anchor_id': 'target'}))
        self.assertTrue(receipt.ok, receipt.error)
        self.assertEqual(receipt.channel_used, ChannelTier.TIER_3_VISUAL_GUI)
        self.assertEqual(receipt.output['png_bytes'], {
            '__bytes__': True, 'size': len(png), 'sha256': hashlib.sha256(png).hexdigest()})
        self.assertEqual((receipt.output['width'], receipt.output['height']), (6, 6))
        self.assertEqual(receipt.output['byte_length'], len(png))
        stored = engine.kernel.storage.list_receipts(intent_id='capture')[0]['receipt']
        self.assertEqual(stored.to_dict(), receipt.to_dict())
        json.dumps(receipt.to_dict())
        report = engine.audit_ledger.verify_chain()
        self.assertTrue(report['ok'], report)
        self.assertGreater(report['count'], 0)
        self.assertEqual(self.backend.events, [])

    def test_nested_binary_backend_output_is_safe_before_receipt_copy(self):
        driver = Tier3VisualFallbackDriver(input_backend=self.backend)
        raw = {'nested': [b'abc', {'view': memoryview(b'abcd')[::2], 'empty': bytearray()}],
               'coords': (4, 5)}
        with patch.object(self.backend, 'key_press', return_value=raw):
            receipt = driver.execute(ActionIntent('key', 'desktop', 'key_press',
                                                 params={'hwnd': 7, 'key': 'F1'}))
        values = receipt.output['result']['nested']
        self.assertEqual(values[0]['sha256'], hashlib.sha256(b'abc').hexdigest())
        self.assertEqual(values[1]['view'], {'__bytes__': True, 'size': 2,
                                          'sha256': hashlib.sha256(b'ac').hexdigest()})
        self.assertEqual(values[1]['empty']['size'], 0)
        self.assertEqual(receipt.output['result']['coords'], (4, 5))
        self.assertIsInstance(raw['nested'][1]['view'], memoryview)
        json.dumps(receipt.to_dict())
        with patch.object(self.backend, 'key_press', return_value=raw):
            receipt = driver.execute(ActionIntent('batch', 'desktop', 'speculative_batch',
                params={'hwnd': 7, 'steps': [{'action': 'key_press', 'key': 'F1'}]}))
        self.assertEqual(receipt.output['results'][0]['result']['nested'], values)

    def test_storage_boundary_summarizes_nested_binary_without_mutating_inputs(self):
        with JizaiSQLiteHub(home=self.home) as hub:
            ledger = AuditChainLedger(hub)
            intent = self.capture_intent()
            receipt = ActionReceipt('capture', True, output={}, post_diff={})
            raw = {'data': (b'abc', [bytearray(b'abc'), {'view': memoryview(b'abc')}]), 'keep': None}
            intent.params['extra'] = raw
            receipt.output['extra'] = raw
            receipt.post_diff['extra'] = raw
            hub.record_receipt(intent, receipt)
            ledger.append('binary', raw)
            stored = hub.list_receipts()[0]
            summary = {'__bytes__': True, 'size': 3, 'sha256': hashlib.sha256(b'abc').hexdigest()}
            expected = {'data': [summary, [summary, {'view': summary}]], 'keep': None}
            self.assertEqual(stored['intent'].params['extra'], expected)
            self.assertEqual(stored['receipt'].output['extra'], expected)
            self.assertEqual(stored['receipt'].post_diff['extra'], expected)
            self.assertEqual(hub.list_audit_events()[0]['payload'], expected)
            self.assertIsInstance(raw['data'][1][1]['view'], memoryview)
            self.assertTrue(ledger.verify_chain()['ok'])
            with self.assertRaises(TypeError):
                hub.append_audit_event('invalid', {'unsupported': object()})
            self.assertTrue(ledger.verify_chain()['ok'])

    def test_anchor_names_persist_without_escape_or_case_collisions(self):
        names = ('a_u0020_b', 'a b', '_', '_u005f_', 'A', 'a', '.', 'anchor_.',
                 'CON', 'con', 'a.', 'a_u002e_', '\u4e2d', '_u4e2d_', '~', '_u007e_')
        payloads = {}
        for i, name in enumerate(names):
            png = RgbaFrame(1, 1, bytes((i, 0, 0, 255))).to_png()
            self.catalog.register_bytes(name, png)
            payloads[name] = png
        pngs = list((self.home / 'anchors').glob('*.png'))
        self.assertEqual(len(pngs), len(names) + 1)
        self.assertEqual(len({p.name.casefold() for p in pngs}), len(pngs))
        self.assertTrue(all(re.fullmatch(r'[A-Za-z0-9._~-]+', p.name) for p in pngs))
        reloaded = AnchorCatalog(self.home / 'anchors')
        for name, png in payloads.items():
            self.assertEqual(reloaded.get(name).png_bytes, png, name)
        self.assertEqual(len(reloaded.list_anchors()), len(names) + 1)

    def test_new_anchor_namespace_preserves_legacy_files_and_updated_values(self):
        root = self.home / 'anchors'
        old_png = self.icon.to_png()
        for name in ('foo', 'anchor_foo'):
            (root / (name + '.png')).write_bytes(old_png)
            (root / (name + '.json')).write_text(json.dumps({
                'anchor_id': name, 'width': 2, 'height': 2, 'png_file': name + '.png'}),
                encoding='utf-8')
        updated_png = RgbaFrame(1, 1, bytes((1, 2, 3, 255))).to_png()
        AnchorCatalog(root).register_bytes('foo', updated_png)
        reloaded = AnchorCatalog(root)
        self.assertEqual(reloaded.get('anchor_foo').png_bytes, old_png)
        self.assertEqual(reloaded.get('foo').png_bytes, updated_png)
        self.assertEqual((root / 'foo.png').read_bytes(), old_png)
        self.assertEqual((root / 'anchor_foo.png').read_bytes(), old_png)
