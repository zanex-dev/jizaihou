"""Offline HTTP and DOM contracts for the read-only Observe plugin."""

from contextlib import closing
import http.client
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, patch

from jizaihou import JizaiEngine
from jizaihou.bridges.web_ui import JizaiWebWorkbench
from jizaihou.bridges.web_ui_observe import register_observe_plugin
from jizaihou.core.contracts import ActionReceipt, ChannelTier, OriginTrust, SemanticNode

_NODE_EXE = shutil.which("node")


class ObserveUiTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(tmp.cleanup)
        env = patch.dict(os.environ, {"JIZAIHOU_DISABLE_PLUGINS": "0", "JIZAIHOU_DISABLED_PLUGINS": ""})
        env.start()
        self.addCleanup(env.stop)
        self.engine = JizaiEngine(home=Path(tmp.name), load_plugins=False, drivers=[], probe=Mock())
        self.addCleanup(self.engine.close)
        self.windows = Mock(return_value=[
            {"hwnd": 11, "pid": 21, "title": "Editor?TOKEN=private", "process_name": "EDIT.exe",
             "visible": True, "is_foreground": True, "responsive": False, "advisory": {"hung": True}},
            {"hwnd": 12, "pid": 22, "title": "Hidden", "process_name": "other", "visible": False}])
        self.engine.list_windows = self.windows
        self.engine.execute = Mock(return_value=ActionReceipt("test", True, ChannelTier.TIER_2_SEMANTIC_AX,
            output={"nodes": [{"node_id": str(i), "role": "Button", "name": "Save"} for i in range(4)]}))
        self.engine.discover_cdp_targets = Mock(return_value=[])
        platform = patch("jizaihou.bridges.web_ui_observe.sys.platform", "win32")
        platform.start()
        self.addCleanup(platform.stop)
        with patch("jizaihou.bridges.web_ui._BUILTIN_UI_PLUGINS", ()):
            self.ui = JizaiWebWorkbench(self.engine, token="observe-test", read_only_token="reader")
        register_observe_plugin(self.ui)
        self.ui.start()
        self.addCleanup(self.ui.stop)

    def armed_action(self, action, body):
        code, arm = self.request("/api/observe/arm", "POST", {"scope_key": action})
        self.assertEqual(code, 200, arm)
        return self.request("/api/observe/" + action, "POST", body, {"X-Jizai-Arm": arm["arm_token"]})

    def test_write_gates_scopes_confirmation_and_single_use(self):
        body = dict(hwnd=11, node_id="button", operation="invoke", confirm="uia:invoke:11")
        for action in ("arm", "uia-act", "com-probe"):
            self.assertEqual(self.request("/api/observe/" + action, "POST", {}, {"Authorization": "Bearer reader"})[0], 403)
        self.assertEqual(self.request("/api/observe/uia-act", "POST", body)[0], 409)
        code, arm = self.request("/api/observe/arm", "POST", {"scope_key": "uia-act"})
        headers = {"X-Jizai-Arm": arm["arm_token"]}
        self.assertEqual(self.request("/api/observe/com-probe", "POST", {}, headers)[0], 403)
        self.assertEqual(self.request("/api/observe/uia-act", "POST", body, headers)[0], 200)
        self.assertEqual(self.request("/api/observe/uia-act", "POST", body, headers)[0], 409)
        intent = self.engine.execute.call_args.args[0]; scope = self.engine.execute.call_args.kwargs["scope"]
        self.assertEqual((intent.domain, intent.operation, intent.params), ("uia", "invoke", {"hwnd": 11, "node_id": "button"}))
        self.assertEqual(scope.max_tier, ChannelTier.TIER_2_SEMANTIC_AX)
        self.assertEqual(scope.allowed_operations, ("invoke",)); self.assertFalse(scope.read_only)
        self.assertTrue(self.engine.verify_audit()["ok"])

    def test_uia_value_validation_macro_block_and_policy_denial(self):
        base = dict(hwnd=11, node_id="field", operation="set_value", value="", confirm="uia:set_value:11")
        for fields in ({"hwnd": True}, {"node_id": []}, {"value": 1}, {"value": "x" * 4097}, {"operation": "click"},
                       {"confirm": ""}, {"node_id": ""}, {"params": {"hwnd": 12}}):
            self.assertEqual(self.armed_action("uia-act", base | fields)[0], 400, fields)
        self.engine.execute.assert_not_called()
        self.assertEqual(self.armed_action("uia-act", base)[0], 200)
        self.assertEqual(self.engine.execute.call_args.args[0].params["value"], "")
        self.assertEqual(self.armed_action("uia-act", base | dict(value=False))[0], 200)
        self.assertIs(self.engine.execute.call_args.args[0].params["value"], False)
        self.assertEqual(self.armed_action("uia-act", base | dict(node_id="", query="Save"))[0], 200)
        with patch.object(self.engine.compiler, "match_skill", return_value=Mock()):
            self.assertEqual(self.armed_action("uia-act", base)[0], 409)
        self.engine.execute.return_value = ActionReceipt("denied", False, pre_guard_passed=False)
        self.assertEqual(self.armed_action("uia-act", base)[0], 403)

    def test_com_exact_consumer_mapping_and_injection_rejection(self):
        base = dict(prog_id="Excel.Application", member="Version", action="get", confirm="com:get:Excel.Application:Version")
        for fields in ({"prog_id": "Excel.Application;whoami"}, {"member": "Version\n"}, {"member": "x.y"},
                       {"member": "$x"}, {"prog_id": []}, {"action": []}, {"args": {}}, {"confirm": ""}):
            self.assertEqual(self.armed_action("com-probe", base | fields)[0], 400, fields)
        self.engine.execute.assert_not_called()
        for action, operation in (("get", "com_get_property"), ("describe", "com_get_property"), ("inspect", "com_get_property"),
                                  ("invoke", "com_invoke"), ("set", "com_set_property")):
            body = base | dict(action=action, confirm=f"com:{action}:Excel.Application:Version", args=[], value=False)
            self.assertEqual(self.armed_action("com-probe", body)[0], 200)
            intent = self.engine.execute.call_args.args[0]; scope = self.engine.execute.call_args.kwargs["scope"]
            self.assertEqual((intent.domain, intent.operation, intent.target), ("com", operation, "Excel.Application"))
            self.assertEqual(intent.params["method" if action == "invoke" else "property"], "Version")
            self.assertEqual(scope.max_tier, ChannelTier.TIER_1_PROTOCOL)
        self.assertTrue(self.engine.verify_audit()["ok"])

    def test_real_com_and_uia_consumers_use_only_mock_backends(self):
        from jizaihou.channels.tier1_com import Tier1ComDriver
        from jizaihou.channels.tier2_uia import Tier2SemanticUiaDriver
        com = Mock(); com.invoke.return_value = "mock-version"
        uia = Mock(); uia.is_window_minimized.return_value = False; uia.get_window_area.return_value = 10000
        uia.collect_nodes.return_value = [SemanticNode("button", "Button", name="Save", rect=(0, 0, 30, 20), actionable=True)]
        uia.invoke_node.return_value = {"ok": True}; uia.set_node_value.return_value = {"ok": True}
        visual = Mock(tier=ChannelTier.TIER_3_VISUAL_GUI)
        self.engine.router.set_drivers([Tier1ComDriver(backend=com), Tier2SemanticUiaDriver(uia), visual])
        self.engine.execute = JizaiEngine.execute.__get__(self.engine)
        for operation in ("invoke", "set_value"):
            code, result = self.armed_action("uia-act", dict(hwnd=11, node_id="button", operation=operation,
                                              value="new", confirm=f"uia:{operation}:11"))
            self.assertEqual(code, 200, result); self.assertTrue(result["receipt"]["ok"], result)
        uia.invoke_node.assert_called_once(); uia.set_node_value.assert_called_once()
        code, result = self.armed_action("com-probe", dict(prog_id="Excel.Application", member="Version", action="get", confirm="com:get:Excel.Application:Version"))
        self.assertEqual(code, 200, result); self.assertTrue(result["receipt"]["ok"], result)
        com.invoke.assert_called_once_with("Excel.Application", "get_property", "Version", timeout=15.0)
        visual.supports.assert_not_called(); visual.execute.assert_not_called()

    def test_arm_expiry_disarm_and_stop_rejects_retained_handler(self):
        body = dict(hwnd=11, node_id="button", operation="invoke", confirm="uia:invoke:11")
        with patch("jizaihou.bridges.web_ui_observe.time.monotonic", return_value=100):
            code, arm = self.request("/api/observe/arm", "POST", dict(scope_key="uia-act"))
        with patch("jizaihou.bridges.web_ui_observe.time.monotonic", return_value=160):
            self.assertEqual(self.request("/api/observe/uia-act", "POST", body, {"X-Jizai-Arm": arm["arm_token"]})[0], 409)
        self.request("/api/observe/arm", "POST", dict(scope_key="disarm"))
        self.engine.execute.assert_not_called()
        retained = self.ui._routes[("POST", "/api/observe/arm")][1]
        self.ui.stop()
        with self.assertRaisesRegex(ValueError, "observe_stopped"):
            retained(Mock(token_role="admin", path="/api/observe/arm", command="POST", headers=http.client.HTTPMessage()))

    def request(self, path="/api/observe/windows", method="GET", body=None, headers=None, auth=True):
        fields = {"Authorization": "Bearer observe-test"} if auth else {}
        fields.update(headers or {})
        with closing(http.client.HTTPConnection(self.ui.host, self.ui.port, timeout=3)) as conn:
            conn.request(method, path, body=None if body is None else json.dumps(body), headers=fields)
            with conn.getresponse() as response:
                data = response.read().decode("utf-8")
                return response.status, json.loads(data) if path.startswith("/api/") else data

    def test_gates_parameters_and_no_cross_field_actuation(self):
        self.assertEqual(self.request(auth=False)[0], 401)
        for fields in ({"Host": "remote.test"}, {"Origin": "https://remote.test"}):
            self.assertEqual(self.request(headers=fields)[0], 403)
        invalid = ["windows?limit=0", "windows?limit=301", "windows?visible_only=true",
                   "windows?limit=1&limit=2", "windows?q=" + "a" * 201,
                   "cdp?ports=0", "cdp?ports=65536", "cdp?ports=9222,", "cdp?ports=1&ports=2",
                   "cdp?ports=" + ",".join(["9222"] * 17), "cdp?timeout=nan", "cdp?timeout=1.1"]
        for suffix in invalid:
            with self.subTest(suffix=suffix):
                code, data = self.request("/api/observe/" + suffix)
                self.assertEqual(code, 400, data)
                self.assertIn("error", data)
        for body in ({}, {"hwnd": True}, {"hwnd": "11"}, {"hwnd": 0}, {"hwnd": 1, "query": None},
                     {"hwnd": 1, "query": "x" * 201}, {"hwnd": 1, "max_nodes": False},
                     {"hwnd": 1, "max_nodes": 2001}, {"hwnd": 1, "operation": "click"},
                     {"hwnd": 1, "params": {"operation": "evaluate_js"}}, {"HWND": 1}):
            with self.subTest(body=body):
                self.assertEqual(self.request("/api/observe/snapshot", "POST", body)[0], 400)
        self.engine.execute.assert_not_called()
        self.engine.discover_cdp_targets.assert_not_called()

    def test_windows_filter_redaction_advisory_and_focus(self):
        code, data = self.request("/api/observe/windows?q=eDiT&limit=1&visible_only=1")
        self.assertEqual(code, 200)
        self.assertEqual(len(data["windows"]), 1)
        row = data["windows"][0]
        self.assertNotIn("private", row["title"])
        self.assertEqual(row["advisory"], {"hung": True})
        self.assertFalse(row["responsive"])
        self.assertEqual(self.request("/api/observe/windows?q=22&visible_only=0")[1]["windows"][0]["hwnd"], 12)
        self.assertEqual(self.request("/api/observe/windows?q=missing")[1]["windows"], [])
        self.assertEqual(self.request("/api/observe/focus")[1]["window"]["hwnd"], 11)
        self.windows.return_value = [{"hwnd": 12}]
        self.assertFalse(self.request("/api/observe/focus")[1]["supported"])
        self.engine.execute.assert_not_called()

    def test_snapshot_bounds_failure_redaction_and_readonly_intents(self):
        code, data = self.request("/api/observe/snapshot", "POST", {"hwnd": 11, "query": "Save", "max_nodes": 2})
        self.assertEqual(code, 200)
        self.assertEqual(len(data["nodes"]), 2)
        self.assertTrue(data["truncated"])
        self.assertEqual(data["truncation_reason"], "max_nodes")
        self.assertEqual(data["tier"], "tier2")
        self.engine.execute.return_value = ActionReceipt("test", True, output={"tree": {
            "name": "Root", "children": [{"name": "secret", "value": "secret", "is_password": True},
                                          {"name": "extra"}]}})
        data = self.request("/api/observe/snapshot", "POST", {"hwnd": 11, "max_nodes": 2})[1]
        self.assertTrue(data["truncated"])
        self.assertEqual(len(data["tree"][0]["children"]), 1)
        self.assertNotIn("secret", json.dumps(data))
        self.engine.execute.return_value = ActionReceipt("test", True, output={
            "nodes": [{"node_id": str(i)} for i in range(2001)], "returned": 2001, "total_raw": 2001})
        data = self.request("/api/observe/snapshot", "POST", {"hwnd": 11, "max_nodes": 2000})[1]
        self.assertEqual(len(data["nodes"]), 2000)
        self.assertTrue(data["truncated"])
        self.assertEqual(len(self.engine.execute.return_value.output["nodes"]), 2001)
        self.engine.execute.return_value = ActionReceipt("test", False, error="unavailable?token=hidden")
        code, data = self.request("/api/observe/snapshot", "POST", {"hwnd": 11})
        self.assertEqual(code, 200)
        self.assertFalse(data["ok"])
        self.assertNotIn("hidden", data["error"])
        for call in self.engine.execute.call_args_list:
            intent = call.args[0]
            self.assertEqual((intent.domain, intent.operation, intent.target), ("desktop", "snapshot", "11"))
            self.assertEqual(set(intent.params), {"hwnd", "query"})
            self.assertEqual(intent.max_tier, ChannelTier.TIER_2_SEMANTIC_AX)
            self.assertEqual(intent.origin_trust, OriginTrust.UNTRUSTED_EXTERNAL)

    def test_snapshot_preserves_collection_diagnostics_and_distinguishes_pruning(self):
        for reason in (None, "collection_max_depth"):
            self.engine.execute.return_value = ActionReceipt("test", True, output={
                "nodes": [{"node_id": "1"}], "total_raw": 3, "returned": 1,
                "matched_count": 0, "truncated": bool(reason), "truncation_reason": reason})
            data = self.request("/api/observe/snapshot", "POST", {"hwnd": 11, "query": "Missing"})[1]
            self.assertEqual(data["matched_count"], 0)
            self.assertEqual(data["truncated"], bool(reason))
            self.assertEqual(data["truncation_reason"], reason)

    def test_cdp_projection_loopback_and_unload_disable(self):
        self.engine.discover_cdp_targets.return_value = [
            {"id": "a", "type": "page", "title": "A", "url": "http://localhost/?api_key=private",
             "webSocketDebuggerUrl": "ws://LOCALHOST:9222/devtools/a", "extra": "private"},
            {"id": "b", "webSocketDebuggerUrl": "ws://localhost.evil:9222/b"},
            {"id": "c", "webSocketDebuggerUrl": "ws://user@127.0.0.1:9222/c"}]
        code, data = self.request("/api/observe/cdp?ports=9222,9229&timeout=0.1")
        self.assertEqual(code, 200)
        self.engine.discover_cdp_targets.assert_called_once_with(ports=[9222, 9229], timeout=0.1)
        self.assertNotIn("ws://", json.dumps(data))
        self.assertNotIn("private", json.dumps(data))
        self.assertEqual([t["has_websocket_debugger_url"] for t in data["targets"]], [True, False, False])
        self.ui.unregister_plugin(" ObSeRvE ")
        for suffix, method in (("windows", "GET"), ("focus", "GET"), ("cdp", "GET"), ("snapshot", "POST")):
            self.assertEqual(self.request("/api/observe/" + suffix, method, {"hwnd": 11} if method == "POST" else None)[0], 404)
        with patch.dict(os.environ, {"JIZAIHOU_DISABLED_PLUGINS": "ObSeRvE"}):
            other = JizaiWebWorkbench(self.engine)
            self.addCleanup(other.stop)
            other.unregister_plugin("observe")
            register_observe_plugin(other)
            self.assertEqual(next(p for p in other.manifest()["plugins"] if p["id"] == "observe")["status"], "skipped")
            self.assertFalse(any(r["path"].startswith("/api/observe/") for r in other.manifest()["api_routes"]))

    def test_non_windows_never_calls_engine(self):
        with patch("jizaihou.bridges.web_ui_observe.sys.platform", "linux"):
            for suffix in ("windows", "cdp", "focus"):
                code, data = self.request("/api/observe/" + suffix)
                self.assertEqual(code, 200)
                self.assertFalse(data["platform_supported"])
            code, data = self.request("/api/observe/snapshot", "POST", {"hwnd": 11})
            self.assertEqual(code, 200)
            self.assertEqual(data["nodes"], [])
            self.assertFalse(data["platform_supported"])
        self.windows.assert_not_called()
        self.engine.execute.assert_not_called()
        self.engine.discover_cdp_targets.assert_not_called()

    def test_snapshot_real_router_blocks_visual_and_macro_writes(self):
        from jizaihou.channels.tier2_uia import Tier2SemanticUiaDriver
        backend = Mock()
        backend.is_window_minimized.return_value = False
        backend.get_window_area.return_value = 10000
        backend.collect_nodes.return_value = [SemanticNode("root", "Window", rect=(0, 0, 100, 100))]
        visual = Mock(tier=ChannelTier.TIER_3_VISUAL_GUI)
        self.engine.router.set_drivers([Tier2SemanticUiaDriver(backend), visual])
        self.engine.execute = JizaiEngine.execute.__get__(self.engine)
        self.assertFalse(self.request("/api/observe/snapshot", "POST", {"hwnd": 11})[1]["ok"])
        visual.supports.assert_not_called()
        visual.execute.assert_not_called()
        macro = Mock(skill_id="unsafe", steps=({"operation": "invoke"},), input_schema={})
        macro.name = "unsafe"
        with patch.object(self.engine.compiler, "match_skill", return_value=macro), patch.object(self.engine.compiler, "record_outcome"):
            self.assertFalse(self.request("/api/observe/snapshot", "POST", {"hwnd": 11})[1]["ok"])
        backend.invoke_node.assert_not_called()

    def test_frontend_static_csp_contract(self):
        for suffix in ("js", "css"):
            code, source = self.request("/plugins/observe." + suffix)
            self.assertEqual(code, 200)
            self.assertNotRegex(source, r"(?i)innerHTML|style\s*=|setAttribute\(['\"]style|\beval\s*\(|new\s+Function|data:|#[0-9a-f]{3,8}\b")
            self.assertNotIn("\ufffd", source)
        for term in ("registerPanel", "registerPopout", "window-inspector", "textContent", "document.hidden", "clearInterval"):
            self.assertIn(term, self.request("/plugins/observe.js")[1])

    @unittest.skipUnless(_NODE_EXE, "Node required for DOM runtime probe")
    def test_frontend_xss_diff_filters_timers_and_late_responses(self):
        module = (Path(__file__).resolve().parents[1] / "jizaihou/bridges/ui_assets/plugins/observe.js").read_text(encoding="utf-8")
        script = r'''
import assert from 'node:assert/strict';
class Element {
  constructor(tag) { this.tagName = tag; this.children = []; this.value = ''; this.checked = false; this._text = ''; }
  set textContent(value) { this._text = String(value); this.children = []; }
  get textContent() { return this._text + this.children.map(n => n.textContent).join(''); }
  append(...nodes) { for (const n of nodes) { n.parent = this; this.children.push(n); } }
  replaceChildren(...nodes) { this.children = []; this._text = ''; this.append(...nodes); }
  setAttribute(key, value) { assert.notEqual(key, 'style'); this[key] = value; }
  get firstElementChild() { return this.children[0]; }
  remove() { this.parent.children.splice(this.parent.children.indexOf(this), 1); }
}
const head = new Element('head'), timers = new Map();
globalThis.document = {head, hidden: false, createElement: tag => new Element(tag), getElementById: id => head.children.find(n => n.id === id)};
globalThis.location = {search: '?popout=window-inspector&hwnd=11'};
let nextTimer = 0;
globalThis.setInterval = (fn, ms) => { assert(ms >= 1000); timers.set(++nextTimer, {fn, ms}); return nextTimer; };
globalThis.clearInterval = id => timers.delete(id);
const {activate} = await import('data:text/javascript;base64,' + Buffer.from(MODULE).toString('base64'));
const panels = new Map(), popouts = new Map(), calls = [], opened = [];
const malicious = '<img src=x onerror=alert(1)>';
let fact = {hwnd: 11, ok: true, tree: [{node_id: 'root', name: 'Root', role: 'Window', children: [
  {node_id: 'a', name: malicious, role: 'Button', automation_id: 'save', rect: [1,2,3,4]},
  {node_id: 'b', name: 'Other', role: 'Text'}]}], truncated: false};
let deferred = null;
const ctx = {
  registerPanel: (id, spec) => panels.set(id, spec), registerPopout: (id, spec) => popouts.set(id, spec),
  openPopout: (id, params) => opened.push({id, params}),
  api: async (path, options) => {
    calls.push(path);
    if (path.includes('/windows')) return {platform_supported: true, windows: [{hwnd: 11, pid: 7, title: malicious, is_foreground: true}, {hwnd: 12, pid: 7, title: 'Same process'}]};
    if (path.endsWith('/focus')) return {supported: true, window: {hwnd: 11, title: malicious}};
    if (path.includes('/cdp')) return {targets: [{id: 'a', title: malicious, url: malicious}]};
    assert(path.endsWith('/snapshot'));
    assert.equal(options.method, 'POST');
    const body = JSON.parse(options.body);
    assert.deepEqual(Object.keys(body).sort(), ['hwnd', 'max_nodes', 'query']);
    return deferred ? await deferred : structuredClone({...fact, hwnd: body.hwnd});
  }
};
const all = el => [el, ...el.children.flatMap(all)];
const find = (el, tag, text) => all(el).find(n => n.tagName === tag && n.textContent === text);
const flush = () => new Promise(resolve => setImmediate(resolve));
activate(ctx);
const main = new Element('main'), disposePanel = panels.get('observe').mount(ctx, main);
await flush();
assert.equal(timers.size, 1);
assert(main.textContent.includes(malicious));
all(main).find(n => n.className === 'observe-window').onclick();
await flush();
assert(main.textContent.includes('Button · ' + malicious + ' · save · [1,2,3,4]'));
assert(!all(main).some(n => n.tagName === 'img'));
const query = all(main).find(n => n.tagName === 'label' && n._text === 'UIA query').children[0];
query.value = 'SAVE'; query.oninput();
let tree = all(main).find(n => n.className === 'observe-tree');
assert(tree.textContent.includes(malicious)); assert(!tree.textContent.includes('Other'));
assert(all(tree).filter(n => n.tagName === 'details').every(n => n.open));
fact = {...fact, matched_count: 1, truncated: true, truncation_reason: 'collection_max_depth'};
find(main, 'button', '读取 UIA').onclick(); await flush();
assert(tree.textContent.includes('命中 1 个') && tree.textContent.includes('采集深度'));
query.value = 'new'; query.oninput();
assert(!tree.textContent.includes('命中 1 个'));
fact = {...fact, truncated: false, truncation_reason: null};
const original = fact;
fact = {ok: true, matched_count: 2, nodes: [
  {node_id: 'id-77', name: 'Editor', value: 'Message Body'},
  {node_id: 'id-80', name: 'Send'}]};
query.value = 'Send Message'; find(main, 'button', '读取 UIA').onclick(); await flush();
assert(tree.textContent.includes('Editor') && tree.textContent.includes('Send'));
query.value = 'id-77'; query.oninput();
assert(tree.textContent.includes('Editor') && !tree.textContent.includes('Send'));
fact = original;
find(main, 'button', '弹出 Window Inspector ↗').onclick();
assert.deepEqual(opened, [{id: 'window-inspector', params: {hwnd: 11}}]);
find(main, 'button', '发现 CDP 目标').onclick(); await flush();
assert(all(main).find(n => n.tagName === 'tbody').textContent.includes(malicious));
document.hidden = true;
let before = calls.length;
for (const timer of timers.values()) timer.fn();
await flush(); assert.equal(calls.length, before);
document.hidden = false;
let resolve, resolveOld;
deferred = new Promise(r => resolveOld = r);
query.value = ''; find(main, 'button', '读取 UIA').onclick();
deferred = new Promise(r => resolve = r);
// Switching between two HWNDs belonging to the same PID must not apply an old tree.
all(main).filter(n => n.className === 'observe-window')[1].onclick();
resolve({...fact, hwnd: 12, tree: [{name: 'CORRECT 12'}]}); await flush();
resolveOld({...fact, hwnd: 11, tree: [{name: 'STALE 11'}]}); await flush();
assert(main.textContent.includes('CORRECT 12')); assert(!main.textContent.includes('STALE 11'));
deferred = new Promise(r => resolve = r);
find(main, 'button', '读取 UIA').onclick();
const oldText = main.textContent;
disposePanel(); resolve({...fact, tree: [{name: 'AFTER CLOSE'}]}); await flush();
assert.equal(main.textContent, oldText); assert.equal(timers.size, 0);
deferred = null;
const host = new Element('main'), dispose = popouts.get('window-inspector').mount(ctx, host);
await flush();
assert.equal(head.children.length, 1);
const stream = all(host).find(n => n.className === 'observe-history');
const tick = async () => { for (const timer of [...timers.values()]) timer.fn(); await flush(); };
fact = {...fact, tree: [{node_id: 'root', name: 'Root', children: [
  {node_id: 'a', name: 'Renamed'}, {node_id: 'c', name: malicious}]}]};
await tick();
assert(stream.children.some(n => n.className === 'observe-added'));
assert(stream.children.some(n => n.className === 'observe-removed'));
assert(stream.children.some(n => n.className === 'observe-changed'));
assert(!all(host).some(n => n.tagName === 'img'));
const removedBefore = stream.children.filter(n => n.className === 'observe-removed').length;
fact.tree.push({node_id: 'group', name: 'Group', children: [fact.tree[0].children.shift()]});
await tick();
assert.equal(stream.children.filter(n => n.className === 'observe-removed').length, removedBefore + 1);
const only = all(host).find(n => n.tagName === 'input' && n.type === 'checkbox');
only.checked = true; only.onchange();
assert(host.textContent.includes('Renamed'));
await tick();
assert.equal(all(host).find(n => n.className === 'observe-tree').textContent, '');
for (let i = 0; i < 205; i++) { fact.tree[0].name = 'Root' + i; await tick(); }
assert.equal(stream.children.length, 200);
const count = stream.children.length;
fact = {...fact, tree: [], truncated: true}; await tick();
assert.equal(stream.children.length, count);
const select = all(host).find(n => n.tagName === 'select');
select.value = '1000'; select.onchange();
assert.equal(timers.size, 1); assert.equal([...timers.values()][0].ms, 1000);
find(host, 'button', '暂停').onclick(); before = calls.length;
await tick(); assert.equal(calls.length, before);
find(host, 'button', '继续').onclick(); await flush();
document.hidden = true; before = calls.length; await tick(); assert.equal(calls.length, before);
document.hidden = false;
deferred = new Promise(r => resolve = r);
find(host, 'button', '刷新').onclick(); before = calls.length;
await tick(); assert.equal(calls.length, before);
find(host, 'button', '暂停').onclick();
const pausedText = host.textContent;
resolve({...fact, ok: false, error: 'STALE ERROR'}); await flush();
assert.equal(host.textContent, pausedText);
find(host, 'button', '继续').onclick(); await flush();
deferred = new Promise(r => resolve = r);
find(host, 'button', '刷新').onclick();
const finalText = host.textContent;
dispose(); resolve({...fact, ok: false, error: 'AFTER CLOSE'}); await flush();
assert.equal(host.textContent, finalText); assert.equal(timers.size, 0);
select.value = '5000'; select.onchange(); assert.equal(timers.size, 0);
deferred = null; location.search = '?hwnd=invalid'; before = calls.length;
const invalid = new Element('main'), cleanInvalid = popouts.get('window-inspector').mount(ctx, invalid);
await flush(); assert.equal(calls.length, before); assert(invalid.textContent.includes('无效 HWND')); cleanInvalid();

ctx.manifest = {auth_role: 'admin', read_only: false};
const reads = ctx.api, actions = [];
ctx.api = async (path, options) => {
  if (path.endsWith('/arm')) { actions.push({path, body: JSON.parse(options.body)}); return {arm_token: 'secret', expires_in: 60}; }
  if (path.endsWith('/uia-act') || path.endsWith('/com-probe')) { actions.push({path, body: JSON.parse(options.body), headers: options.headers}); return {receipt: {ok: true}}; }
  return reads(path, options);
};
fact = {hwnd: 11, ok: true, nodes: [{node_id: 'field', name: malicious}, {node_id: 'password', name: 'private', is_password: true}]};
const admin = new Element('main'), cleanAdmin = panels.get('observe').mount(ctx, admin); await flush();
all(admin).find(n => n.className === 'observe-window').onclick(); await flush();
assert(!admin.textContent.includes('执行 UIA 单步'));
await find(admin, 'button', 'uia-act 布防 60 秒').onclick(); await flush();
assert.equal(all(admin).filter(n => n.className === 'observe-actions').length, 1);
const row = all(admin).find(n => n.className === 'observe-actions');
const uiaOp = all(row).find(n => n.tagName === 'select'); uiaOp.value = 'set_value'; uiaOp.onchange();
all(row).find(n => n.tagName === 'label' && n._text === 'Value（Set Value）').children[0].value = '<script>literal</script>';
find(row, 'button', '填入 UIA 确认内容').onclick(); await find(row, 'button', '执行 UIA 单步').onclick(); await flush();
assert.deepEqual(actions.at(-1).body, {hwnd: 11, node_id: 'field', operation: 'set_value', value: '<script>literal</script>', confirm: 'uia:set_value:11'});
assert.equal(actions.at(-1).headers['X-Jizai-Arm'], 'secret'); assert(!admin.textContent.includes('执行 UIA 单步'));
fact = {hwnd: 11, ok: true, nodes: [{node_id: 'switch', name: 'Alerts', patterns: ['Value', 'Toggle'], toggle_state: 'on'}]};
find(admin, 'button', '读取 UIA').onclick(); await flush();
assert(admin.textContent.includes('Alerts · 开'));
await find(admin, 'button', 'uia-act 布防 60 秒').onclick(); await flush();
const toggleRow = all(admin).find(n => n.className === 'observe-actions');
const toggle = all(toggleRow).find(n => n.tagName === 'select');
toggle.value = 'off'; toggle.onchange();
fact.nodes[0].toggle_state = 'off';
find(toggleRow, 'button', '填入 UIA 确认内容').onclick(); await find(toggleRow, 'button', '执行 UIA 单步').onclick(); await flush();
assert.deepEqual(actions.at(-1).body, {hwnd: 11, node_id: 'switch', operation: 'set_value', value: false, confirm: 'uia:set_value:11'});
assert(admin.textContent.includes('Alerts · 关'));
fact.nodes[0].toggle_state = 'indeterminate';
await find(admin, 'button', '读取 UIA').onclick(); await flush();
await find(admin, 'button', 'uia-act 布防 60 秒').onclick(); await flush();
assert(admin.textContent.includes('Alerts · 不确定'));
assert(!admin.textContent.includes('执行 UIA 单步'));
await find(admin, 'button', 'com-probe 布防 60 秒').onclick(); await flush();
find(admin, 'button', '填入 COM 确认内容').onclick(); await find(admin, 'button', '执行 COM 探测').onclick(); await flush();
assert.equal(actions.at(-1).body.confirm, 'com:get:Excel.Application:Version');
const countActions = actions.length;
await find(admin, 'button', '执行 COM 探测').onclick(); await flush(); assert.equal(actions.length, countActions);
assert(admin.textContent.includes('请先布防')); cleanAdmin(); assert.equal(timers.size, 0);
'''.replace('MODULE', json.dumps(module))
        result = subprocess.run([_NODE_EXE, "--input-type=module", "-"],
                                input=script, text=True, encoding="utf-8", capture_output=True, timeout=15)
        self.assertEqual(result.returncode, 0, result.stderr)


if __name__ == "__main__":
    unittest.main()
