"""Advanced scan HTTP contracts over offline native buffers."""
from contextlib import closing
import http.client
import json
import os
from pathlib import Path
import struct
import tempfile
import unittest
from unittest.mock import patch

from jizaihou.backends.win32_memory import MockProcessMemoryBackend, ModuleInfo, ProcessInfo
from jizaihou.bridges.web_ui import JizaiWebWorkbench
from jizaihou.engine import JizaiEngine
from tests import test_native_advanced_scan as native_tests


class ScanUiTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True); self.addCleanup(temp.cleanup)
        env = patch.dict(os.environ, {"JIZAIHOU_DISABLE_PLUGINS": "0"}); env.start(); self.addCleanup(env.stop)
        self.engine = JizaiEngine(home=temp.name, drivers=[], load_plugins=False); self.addCleanup(self.engine.close)
        backend = MockProcessMemoryBackend([ProcessInfo(42, "demo.exe")], {42: [ModuleInfo("demo.exe", 0x1000, 128)]})
        self.memory = backend.add_region(42, 0x1000, bytes(128))
        struct.pack_into("<ii", self.memory, 0, 10, 20)
        self.slot = self.engine.attach_native_pid(42, backend=backend)
        self.ui = JizaiWebWorkbench(self.engine, token="admin", read_only_token="reader").start(); self.addCleanup(self.ui.stop)

    def call(self, action, body=None, token='reader'):
        with closing(http.client.HTTPConnection(self.ui.host, self.ui.port, timeout=3)) as conn:
            conn.request("POST" if body is not None else "GET", "/api/scan/" + action,
                         json.dumps(body) if body is not None else None,
                         {"Authorization": "Bearer " + token, "Content-Type": "application/json"})
            with conn.getresponse() as response:
                return response.status, json.loads(response.read())

    def post(self, route, **body):
        return self.call(route, {"target": self.slot.slot_id, **body})

    def test_wave5_heap_probe_mount_gates_and_endpoint_validation(self):
        from jizaihou.core.contracts import ActionReceipt, ChannelTier
        body = dict(target='live', class_name='Player', module_prefix='demo', attr_names=['hp'],
                    constructor_expr='', max_results=10)
        self.engine.register_state_slot('live', {'hp': 1})
        receipt = ActionReceipt('mock', True, ChannelTier.TIER_0_PROGRAMMATIC, output={'instances': []})
        self.assertEqual(self.call('heap-find', {**body, 'target': self.slot.slot_id})[0], 400)
        with patch.object(self.engine, 'execute', return_value=receipt) as execute:
            code, data = self.call('heap-find', body)
            self.assertEqual(code, 200, data)
            self.assertEqual(execute.call_args.args[0].operation, 'state_heap_find')
            self.assertEqual(execute.call_args.kwargs['scope'].allowed_operations, ('state_heap_find',))
            self.assertEqual(execute.call_args.args[0].params['module_filter'], 'demo')
            self.assertEqual(self.call('heap-find', {**body, 'mount_prefix': 'found'})[0], 403)
            for extra in ({'endpoint': 'tcp://example.com:80'}, {'max_results': True}, {'max_results': 201}, {'attr_names': [1]}):
                self.assertIn(self.call('heap-find', {**body, **extra})[0], (400, 403))
            self.assertEqual(execute.call_count, 1)

    def test_wave5_heap_readonly_discovery_and_confirmed_mount_use_real_policy(self):
        from jizaihou.protocol.jrp import Tier0RealityProtocolDriver
        from types import SimpleNamespace
        slot = self.engine.register_state_slot('live', {'hp': 1})
        self.engine.router.set_drivers([Tier0RealityProtocolDriver(self.engine.state_slots)])
        body = dict(target='live', class_name='Player')
        instance = SimpleNamespace(hp=10)
        meta = SimpleNamespace(mount_path='')
        meta.to_dict = lambda: dict(class_name='Player', mount_path=meta.mount_path)
        with patch.object(slot._scanner, 'find_instances', return_value=[(instance, meta)]) as find:
            code, data = self.call('heap-find', body)
            self.assertEqual(code, 200, data)
            self.assertEqual(data['count'], 1)
            self.assertEqual(data['matches'][0]['mount_path'], '')
            mount = {**body, 'mount_prefix': 'found'}
            self.assertEqual(self.call('heap-find', mount)[0], 403)
            self.assertEqual(self.call('heap-find', mount, token='admin')[0], 400)
            self.assertEqual(find.call_count, 1)
            self.assertEqual(self.call('heap-find', {**mount, 'confirm': 'mount_heap'}, token='admin')[0], 200)
            self.assertIn('found0', slot._heap_mounts)
            self.assertTrue(any(event['event_type'] == 'scan_heap_mounted' for event in self.engine.kernel.storage.list_audit_events()))

    def test_unknown_filter_and_reset_are_bounded_and_readonly(self):
        code, result = self.post("session", mode="unknown", max_results=2)
        self.assertEqual(code, 200); self.assertTrue(result["truncated"])
        struct.pack_into("<i", self.memory, 0, 15)
        result = self.post("filter", action="next", mode="increased")[1]
        self.assertEqual([x["value"] for x in result["candidates"]], [15])
        struct.pack_into("<i", self.memory, 0, 12)
        self.assertEqual(self.post("filter", mode="decreased")[1]["candidate_count"], 1)
        self.assertEqual(self.post("filter", mode="unchanged")[1]["candidate_count"], 1)
        self.assertEqual(self.post("filter", mode="changed")[1]["candidate_count"], 0)
        self.assertEqual(self.post("filter", action="reset")[0], 200)
        self.assertTrue(self.slot.inspect_only)
        for body in ({"mode": "unknown", "max_results": True}, {"mode": "unknown", "unknown": 1}):
            self.assertEqual(self.post("session", **body)[0], 400)
        self.assertEqual(self.call("session", {"target": "absent", "mode": "unknown"})[0], 404)

    def test_text_types_case_and_non_native(self):
        for mode, offset, encoding in (("utf8", 20, "utf-8"), ("utf16le", 40, "utf-16le")):
            raw = "Hello".encode(encoding); self.memory[offset:offset+len(raw)] = raw
            code, result = self.post("session", mode=mode, value="hello", case_sensitive=False)
            self.assertEqual(code, 200); self.assertEqual(result["candidates"][0]["value"], "Hello")
        self.engine.register_state_slot("live", {"x": 1})
        self.assertEqual(self.call("session", {"target": "live", "mode": "unknown"})[0], 400)

    def test_pointer_bounds_and_normalized_results(self):
        struct.pack_into("<Q", self.memory, 16, 0x1060)
        code, result = self.post("pointer-chains", target_address=0x1060, max_offset=0, max_results=1)
        self.assertEqual(code, 200)
        self.assertEqual(result["chains"][0]["resolved_address"], 0x1060)
        for key, value in (("max_depth", 6), ("max_depth", True), ("max_results", 101), ("max_offset", -1)):
            self.assertEqual(self.post("pointer-chains", target_address=0x1060, **{key: value})[0], 400)

    def test_rebind_preview_unique_ambiguous_and_paths(self):
        root = Path(self.engine.kernel.home) / "exports"; root.mkdir()
        payload = native_tests.NativeAdvancedScanTests().bundle().to_dict()
        f = root / "demo.jct.json"; f.write_text(json.dumps(payload), encoding="utf-8")
        self.memory[16:24] = b"\xde\xad\xbe\xef" + struct.pack("<i", 321)
        original = f.read_bytes()
        code, result = self.post("jct/rebind-preview", filename=f.name)
        self.assertEqual(code, 200); self.assertEqual(result["entries"][0]["status"], "rebound")
        self.memory[32:36] = b"\xde\xad\x00\xef"
        result = self.post("jct/rebind-preview", filename=f.name)[1]
        self.assertEqual(result["entries"][0]["status"], "ambiguous")
        self.assertEqual(f.read_bytes(), original)
        self.assertEqual(self.call("jct/files")[1]["files"], [f.name])
        for name in ("../demo.jct.json", str(f.resolve()), "a..jct.json"):
            self.assertEqual(self.post("jct/rebind-preview", filename=name)[0], 403)
        link = root / "escape.jct.json"
        try:
            link.symlink_to(f)
        except OSError as exc:
            if getattr(exc, "winerror", None) != 1314: raise
        else:
            self.assertEqual(self.post("jct/rebind-preview", filename=link.name)[0], 403)

    def test_policy_checks_actual_parameters_before_scanning(self):
        with patch.object(self.slot, "scan_first", wraps=self.slot.scan_first) as scan:
            code, result = self.post("session", mode="utf8", value=".allow_media")
            self.assertEqual(code, 403)
            scan.assert_not_called()

    def test_frontend_csp_and_plugin_registration(self):
        active = {p["id"] for p in self.ui.manifest()["plugins"] if p["status"] == "active"}
        self.assertIn("scan_lab", active)
        source = (Path(__file__).parents[1] / "jizaihou/bridges/ui_assets/plugins/scan_lab.js").read_text(encoding="utf-8")
        for word in ("unknown", "utf8", "utf16le", "pointer-chains", "rebind-preview", "watches"):
            self.assertIn(word, source)
        self.assertNotRegex(source, r"innerHTML|\bstyle\s*=|\beval\s*\(|data:")
