"""Automation boundary tests; all capture, execution and OODA calls are mocked."""
from contextlib import closing
import http.client
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from jizaihou.bridges.web_ui import JizaiWebWorkbench
from jizaihou.bridges.web_ui_automation import register_automation_plugin
from jizaihou.core.contracts import ActionIntent, ActionReceipt, ChannelTier
from jizaihou.engine import JizaiEngine


class AutomationTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True); self.addCleanup(temp.cleanup)
        self.engine = JizaiEngine(home=temp.name, load_plugins=False, drivers=[]); self.addCleanup(self.engine.close)
        self.engine.register_target(target_id="window", hwnd=100, signal_session_id="signal")
        self.ooda = Mock(); self.ooda._lock = threading.RLock(); self.ooda._triggers = {}; self.ooda._loops = {}; self.ooda._flights = {}
        self.ooda.list_loops.return_value = []
        self.ooda.start_loop.return_value = dict(loop_id="ui-loop", status="running")
        self.ooda.step.return_value = dict(phase="streaming")
        with patch("jizaihou.bridges.web_ui._BUILTIN_UI_PLUGINS", ()):
            self.ui = JizaiWebWorkbench(self.engine, token="admin", read_only_token="reader")
        with patch.object(self.ui, "plugins_disabled", False):
            register_automation_plugin(self.ui, ooda_factory=lambda engine: self.ooda)
        self.ui.start(); self.addCleanup(self.ui.stop)
        self.act = dict(domain="uia", operation="invoke", target="window", params={"node_id": "button"}, reason="test", confirm="uia:invoke:window")

    def call(self, action, body=None, *, reader=False, arm=None):
        headers = {"Authorization": "Bearer " + ("reader" if reader else "admin"), "Content-Type": "application/json"}
        if arm: headers["X-Jizai-Arm"] = arm
        with closing(http.client.HTTPConnection(self.ui.host, self.ui.port, timeout=3)) as conn:
            conn.request("POST" if body is not None else "GET", "/api/automation/" + action, json.dumps(body) if body is not None else None, headers)
            with conn.getresponse() as response: return response.status, json.loads(response.read())

    def arm(self, scope):
        code, result = self.call("arm", dict(scope_key=scope)); self.assertEqual(code, 200, result)
        return result["arm_token"]

    def armed(self, action, body, scope):
        return self.call(action, body, arm=self.arm(scope))

    def skill(self):
        return self.engine.compiler.compile_action_macro("fixture", "uia", "fixture-only", [dict(operation="invoke", params={"hwnd": 100})])

    def test_reader_matrix(self):
        for action in ("arm", "demo/record-click", "demo/compile", "skills/toggle", "ooda/start", "ooda/step", "act"):
            self.assertEqual(self.call(action, {}, reader=True), (403, {"error": "readonly_token"}))
        self.assertEqual(self.call("skills/status", reader=True)[0], 200)

    def test_arm_scope_expiration_once_disarm_and_no_sse_secret(self):
        self.assertEqual(self.call("act", self.act), (409, {"error": "not_armed"}))
        token = self.arm("demo")
        self.assertEqual(self.call("act", self.act, arm=token), (403, {"error": "arm_scope_mismatch"}))
        with patch("jizaihou.bridges.web_ui_automation.time.monotonic", return_value=100): token = self.arm("act:window")
        with patch("jizaihou.bridges.web_ui_automation.time.monotonic", return_value=160):
            self.assertEqual(self.call("act", self.act, arm=token), (409, {"error": "arm_expired"}))
        with patch.object(self.ui, "publish_event") as publish:
            token = self.arm("act:window"); publish.assert_not_called()
            self.call("arm", dict(scope_key="disarm"))
            self.assertEqual(self.call("act", self.act, arm=token)[0], 409)
        with patch.object(self.engine, "execute", return_value=ActionReceipt("mock", True)) as execute:
            token = self.arm("act:window")
            self.assertEqual(self.call("act", self.act, arm=token)[0], 200)
            self.assertEqual(self.call("act", self.act, arm=token)[0], 409)
            execute.assert_called_once()

    def test_demo_record_validation_and_forced_candidate_quarantine(self):
        with patch.object(self.engine, "record_demo_click", return_value=dict(session_id="demo", step_index=0)) as record:
            for fields in ({"hwnd": True}, {"button": "double"}, {"x": False}, {"label": "x" * 121}):
                self.assertEqual(self.armed("demo/record-click", dict(session_id="demo", hwnd=100, x=1, y=2) | fields, "demo")[0], 400)
            self.assertEqual(self.armed("demo/record-click", dict(session_id="demo", hwnd=100, x=1, y=2), "demo")[0], 200)
            record.assert_called_once()
        def compile(session, **options):
            return self.engine.compiler.compile_action_macro(options["name"], options["domain"], options["trigger_pattern"],
                    [dict(operation="invoke", params={"hwnd": 100})], stage_candidate=options["stage_candidate"])
        with patch.object(self.engine, "compile_demo_session", side_effect=compile) as method:
            code, result = self.armed("demo/compile", dict(session_id="demo", name="candidate", trigger_pattern="candidate-only", stage_candidate=False), "demo")
            self.assertEqual(code, 200, result); self.assertIs(method.call_args.kwargs["stage_candidate"], True)
            candidate = self.engine.kernel.storage.get_candidate(result["candidate_id"])
            self.assertEqual(candidate["status"], "pending_review")
            self.assertIsNone(self.engine.kernel.storage.get_skill(candidate["payload"]["skill_id"]))

    def test_toggle_reason_runtime_and_permanent_receipt_breaker(self):
        skill = self.skill(); base = dict(skill_id=skill.skill_id, enabled=True)
        for reason in (None, "", " " * 3, "x" * 501):
            self.assertEqual(self.armed("skills/toggle", base | dict(reason=reason), "skills")[0], 400)
        self.assertEqual(self.armed("skills/toggle", base | dict(reason="password=privatevalue"), "skills")[0], 200)
        self.assertNotIn("privatevalue", json.dumps(self.engine.kernel.storage.list_audit_events()))
        receipt = ActionReceipt("unknown", False, post_diff={"skill_id": skill.skill_id, "execution_state": "outcome_unknown"})
        self.engine.kernel.storage.record_receipt(ActionIntent("unknown", "uia", "invoke", "window"), receipt)
        with patch.object(self.engine.compiler, "enable_skill") as enable:
            self.assertEqual(self.armed("skills/toggle", base | dict(reason="retry"), "skills"), (409, {"error": "outcome_unknown_blocked"}))
            enable.assert_not_called()
        self.assertEqual(self.armed("skills/toggle", base | dict(enabled=False, reason="stop"), "skills")[0], 200)
        status = self.call("skills/status", reader=True)[1]["skills"][0]
        self.assertTrue(status["blocked_unknown"])

    def test_live_rule_breaker_cannot_be_cleared_by_toggle(self):
        skill = self.skill()
        trigger = SimpleNamespace(_lock=threading.RLock(), _states={("window", skill.skill_id): {"breaker_state": "blocked_unknown"}}, rules=())
        self.engine.ooda._triggers["foreign"] = trigger
        self.assertEqual(self.armed("skills/toggle", dict(skill_id=skill.skill_id, enabled=True, reason="test"), "skills")[0], 409)

    def test_ooda_persist_rejected_budget_scope_and_owned_cleanup(self):
        for action, body in (("ooda/start", dict(loop_id="ui-loop", session_id="signal")), ("ooda/step", dict(session_id="signal"))):
            self.assertEqual(self.armed(action, body | dict(allow_patch_persist=True), "ooda")[0], 400)
            self.assertEqual(self.armed(action, body | dict(scope={"read_only": False}), "ooda")[0], 400)
        self.assertEqual(self.armed("ooda/start", dict(loop_id="ui-loop", session_id="signal", interval_sec=1, max_steps=3), "ooda")[0], 200)
        budgets = self.ooda.configure_budgets.call_args.kwargs
        self.assertEqual(budgets["max_iterations_per_loop"], 3); self.assertLessEqual(budgets["max_calls_per_loop"], 2)
        options = self.ooda.start_loop.call_args.kwargs
        self.assertIs(options["allow_patch_persist"], False); self.assertTrue(options["scope"].read_only)
        self.assertTrue(options["advisor_scope"].read_only); self.assertLessEqual(options["token_budget"], 500)
        self.assertEqual(self.armed("ooda/step", dict(session_id="signal"), "ooda")[0], 200)
        with patch.object(self.engine, "stop_ooda_loop") as foreign:
            thread = Mock(); self.ooda._loops["ui-loop"] = ({}, threading.Event(), thread)
            self.ui.stop(); self.ooda.close.assert_called_once(); foreign.assert_not_called()
            thread.join.assert_called_once()

    def test_act_confirmation_single_intent_binding_receipt_audit_and_policy(self):
        with patch.object(self.engine, "execute", return_value=ActionReceipt("mock", True, output={"password": "privatevalue", "echo": "privatevalue"})) as execute:
            self.assertEqual(self.armed("act", self.act | dict(confirm="wrong"), "act:window")[0], 400)
            for fields in ({"max_tier": True}, {"max_tier": 4}, {"params": []}, {"intents": []}, {"reason": ""}):
                self.assertEqual(self.armed("act", self.act | fields, "act:window")[0], 400)
            self.assertEqual(self.armed("act", self.act | dict(params={"hwnd": 999}), "act:window")[0], 403)
            execute.assert_not_called()
            code, result = self.armed("act", self.act | dict(max_tier=2), "act:window")
            self.assertEqual(code, 200, result); execute.assert_called_once()
            intent = execute.call_args.args[0]; scope = execute.call_args.kwargs["scope"]
            self.assertIsInstance(intent, ActionIntent); self.assertEqual(intent.params["hwnd"], 100)
            self.assertEqual(intent.max_tier, ChannelTier.TIER_2_SEMANTIC_AX); self.assertEqual(scope.allowed_operations, ("invoke",))
            self.assertNotIn("privatevalue", json.dumps(result))
        self.assertTrue(self.engine.verify_audit()["ok"])
        receipt = ActionReceipt("denied", False, pre_guard_passed=False, error="denied")
        with patch.object(self.engine, "execute", return_value=receipt):
            self.assertEqual(self.armed("act", self.act, "act:window")[0], 403)

    def test_act_changed_target_and_macro_cannot_expand_single_step(self):
        token = self.arm("act:window")
        self.engine.register_target(target_id="window", hwnd=101)
        with patch.object(self.engine, "execute") as execute:
            self.assertEqual(self.call("act", self.act, arm=token)[0], 409)
            with patch.object(self.engine.compiler, "match_skill", return_value=self.skill()):
                self.assertEqual(self.armed("act", self.act, "act:window")[0], 409)
            execute.assert_not_called()

    def test_persistent_batch_capture_and_missing_compiler_boundaries(self):
        with patch.object(self.engine, "execute") as execute:
            for operation in ("capture", "anchor_watch", "speculative_batch", "visual_rule"):
                body = self.act | dict(operation=operation, confirm="uia:" + operation + ":window")
                self.assertEqual(self.armed("act", body, "act:window")[0], 400)
            execute.assert_not_called()
        with patch.object(self.engine, "compiler", None):
            self.assertEqual(self.call("skills/status")[1], dict(skills=[], supported=False))
            self.assertEqual(self.armed("skills/toggle", dict(skill_id="missing", enabled=True, reason="test"), "skills")[0], 503)

    def test_actual_router_policy_denies_remote_without_actuation(self):
        self.engine.register_target(target_id="remote", ws_url="ws://example.invalid:9222/page")
        body = dict(domain="cdp", operation="evaluate_js", target="remote", params={"expression": "1"}, reason="policy test", confirm="cdp:evaluate_js:remote")
        code, result = self.armed("act", body, "act:remote")
        self.assertEqual(code, 403, result)
        rows = self.engine.kernel.storage.list_receipts()
        self.assertEqual(len(rows), 1); self.assertFalse(rows[0]["receipt"].pre_guard_passed)

    def test_native_ooda_controller_respects_step_budget_and_reaps(self):
        from jizaihou.compiler.ooda_loop import OodaController
        isolated = OodaController(self.engine)
        with patch("jizaihou.bridges.web_ui._BUILTIN_UI_PLUGINS", ()):
            ui = JizaiWebWorkbench(self.engine, token="admin")
        with patch.object(ui, "plugins_disabled", False): register_automation_plugin(ui, ooda_factory=lambda engine: isolated)
        self.addCleanup(ui.stop)
        release = threading.Event()
        def packet(session):
            self.assertTrue(release.wait(2))
            return {"phase": "streaming"}
        with patch.object(self.engine, "poll_signal_session", side_effect=packet) as poll, \
             patch.object(self.engine, "list_signal_rules", return_value=[]):
            isolated.configure_budgets(max_iterations_per_loop=1, max_calls_per_loop=1, max_runtime_sec_per_loop=2)
            isolated.start_loop("budget-test", "signal", target_id="window", interval_sec=1)
            with isolated._lock: thread = isolated._loops["budget-test"][2]
            release.set()
            thread.join(timeout=2)
            self.assertFalse(thread.is_alive()); self.assertEqual(poll.call_count, 1)
        self.assertFalse(isolated.list_loops())

    def test_frontend_contract(self):
        root = Path(__file__).parents[1] / "jizaihou/bridges/ui_assets/plugins"
        js = (root / "automation.js").read_text(encoding="utf-8"); css = (root / "automation.css").read_text(encoding="utf-8")
        self.assertNotRegex(js + css, r"innerHTML|\beval\s*\(|\bstyle\s*=|#[0-9a-fA-F]{3,8}\b|(?:rgb|hsl)a?\s*\(|data:|blob:")
        self.assertIn("var(--danger)", css)
        for word in ("read_only", "X-Jizai-Arm", "ctx.kit.confirm", "expected", "blocked_unknown", "AbortController", "clearInterval"):
            self.assertIn(word, js)

    def test_compile_routes_restore_receipts_and_quarantine_by_default(self):
        intent = ActionIntent("trace", "uia", "invoke", "window", {"hwnd": 100, "node_id": "button"})
        receipt = ActionReceipt("trace", True, ChannelTier.TIER_2_SEMANTIC_AX)
        self.engine.kernel.storage.record_receipt(intent, receipt)
        for action, fields in (("skill/compile", dict(receipts=[receipt.to_dict()])),
                               ("macro/compile", dict(intents=[intent.to_dict()]))):
            body = dict(name="fixture", domain="uia", trigger_pattern="fixture-only", input_schema={}, confirm=action) | fields
            self.assertEqual(self.call(action, body, reader=True)[0], 403)
            self.assertEqual(self.call(action, body)[0], 409)
            code, result = self.armed(action, body, "skills")
            self.assertEqual(code, 200, result)
            self.assertEqual((result["status"], result["next_panel"]), ("pending_review", "approval"))
            candidate = self.engine.get_candidate(result["candidate_id"])
            self.assertEqual(candidate["payload"]["steps"][0]["params"]["hwnd"], 100)
            self.assertIsNone(self.engine.kernel.storage.get_skill(result["skill_id"]))
        self.assertTrue(self.engine.verify_audit()["ok"])

    def test_compile_validation_and_explicit_live_macro(self):
        base = dict(name="fixture", domain="uia", trigger_pattern="fixture-only", confirm="skill/compile",
                    receipts=[dict(intent_id="trace", ok=True)], steps_override=[dict(operation="invoke", params={"hwnd": 100})])
        with patch.object(self.engine, "compile_skill") as compile:
            for fields in ({"receipts": [dict(intent_id="trace", ok=1)]}, {"receipts": [dict(intent_id="trace", ok=True, elapsed_ms=True)]},
                           {"receipts": [dict(intent_id="trace", ok=True, elapsed_ms=-1)]}, {"receipts": [dict(intent_id="trace", ok=True, extra=True)]},
                           {"receipts": [dict(intent_id="trace", ok=True, elapsed_ms=10**400)]},
                           {"domain": []}, {"input_schema": []}, {"stage_candidate": 1}, {"confirm": ""},
                           {"steps_override": [dict(operation=1)]}, {"receipts": [] , "steps_override": []}):
                self.assertEqual(self.armed("skill/compile", base | fields, "skills")[0], 400, fields)
            compile.assert_not_called()
        body = dict(name="live", domain="uia", trigger_pattern="live-only", confirm="macro/compile",
                    intents=[dict(operation="invoke", params={"hwnd": 100})], stage_candidate=False)
        code, result = self.armed("macro/compile", body, "skills")
        self.assertEqual(code, 200, result); self.assertIsNone(result["candidate_id"])
        self.assertIsNotNone(self.engine.kernel.storage.get_skill(result["skill_id"]))

    def test_direct_staging_contract_and_seven_domain_consumer_operations(self):
        payload = dict(patch_id="patch", rule_id="rule", action="delete")
        body = dict(kind="policy_patch", payload=payload, confirm="candidates/stage", target_id="window")
        self.assertEqual(self.call("candidates/stage", body, reader=True)[0], 403)
        for fields in ({"kind": "unknown"}, {"payload": []}, {"payload": dict(patch_id=1, rule_id="rule")}, {"confirm": ""}):
            self.assertEqual(self.armed("candidates/stage", body | fields, "skills")[0], 400)
        code, result = self.armed("candidates/stage", body, "skills")
        self.assertEqual(code, 200, result); self.assertEqual(result["next_panel"], "approval")
        self.assertEqual(self.engine.get_candidate(result["candidate_id"])["target_id"], "window")
        payload = self.skill().to_dict()
        code, staged = self.armed("candidates/stage", body | dict(kind="skill", payload=payload), "skills")
        self.assertEqual(code, 200, staged)
        self.assertEqual(self.engine.get_candidate(staged["candidate_id"])["payload"]["skill_id"], payload["skill_id"])
        with patch.object(self.engine, "execute", return_value=ActionReceipt("mock", True)) as execute:
            for domain, operation in (("desktop", "click"), ("uia", "invoke"), ("visual", "click"), ("cdp", "evaluate_js"),
                                      ("trainer", "state_inspect"), ("jrp", "state_mutate"), ("com", "com_get_property")):
                params = {"prog_id": "Excel.Application", "property": "Version"} if domain == "com" else {}
                body = self.act | dict(domain=domain, operation=operation, params=params, confirm=f"{domain}:{operation}:window")
                self.assertEqual(self.armed("act", body, "act:window")[0], 200, domain)
            self.assertEqual(execute.call_count, 7)

    def test_single_step_rejects_retries_and_com_identifier_bypass(self):
        with patch.object(self.engine, "execute", return_value=ActionReceipt("mock", True)) as execute:
            self.assertEqual(self.armed("act", self.act | dict(params={"node_id": "button", "expect": {"retries": 2}}), "act:window")[0], 400)
            com = self.act | dict(domain="com", operation="com_get_property", confirm="com:com_get_property:window")
            for params in ({"prog_id": "Excel.Application", "property": "Version\n"},
                           {"prog_id": "Excel.Application;bad", "property": "Version"},
                           {"prog_id": "Excel.Application", "property": []},
                           {"prog_id": "Excel.Application", "property": "Version", "timeout": True}):
                self.assertEqual(self.armed("act", com | dict(params=params), "act:window")[0], 400, params)
            execute.assert_not_called()

    @unittest.skipUnless(shutil.which("node"), "Node required for DOM runtime probe")
    def test_automation_and_signal_lab_forms_runtime(self):
        root = Path(__file__).parents[1] / "jizaihou/bridges/ui_assets/plugins"
        modules = {name: (root / (name + ".js")).read_text(encoding="utf-8") for name in ("automation", "signal_lab")}
        script = r'''
import assert from 'node:assert/strict';
class Element {
  constructor(tag) { this.tagName = tag; this.children = []; this._text = ''; this.value = ''; this.checked = false; this.classList = {add(){}, remove(){}}; }
  set textContent(value) { this._text = String(value); this.children = []; }
  get textContent() { return this._text + this.children.map(n => n.textContent).join(''); }
  append(...nodes) { this.children.push(...nodes); }
  replaceChildren(...nodes) { this.children = []; this._text = ''; this.append(...nodes); }
  setAttribute(key, value) { assert.notEqual(key, 'style'); this[key] = value; }
}
const head = new Element('head'), nav = new Element('button'), timers = new Map(); let timerId = 0, navigated = false;
nav.click = () => { navigated = true; };
globalThis.document = {head, hidden: false, createElement: tag => new Element(tag), getElementById: id => head.children.find(n => n.id === id), querySelector: () => nav};
globalThis.Option = function(label, value) { const el = new Element('option'); el.textContent = label; el.value = value; return el; };
globalThis.setInterval = fn => { timers.set(++timerId, fn); return timerId; }; globalThis.clearInterval = id => timers.delete(id);
const all = el => [el, ...el.children.flatMap(all)];
const input = (el, label) => all(el).find(n => n.tagName === 'label' && n._text === label).children[0];
const section = (el, title) => all(el).find(n => ['section','details'].includes(n.tagName) && n.children[0]?._text === title);
const click = async (el, title) => { const b = all(el).find(n => n.tagName === 'button' && n._text === title); assert(b && !b.disabled, title); await b.onclick(); await new Promise(r => setImmediate(r)); };
const panels = new Map(), calls = []; let targetChanged, role = 'admin';
const ctx = {manifest: {auth_role: role, read_only: false}, registerPanel: (id, spec) => panels.set(id, spec),
  target: {get: () => 'window', onChange: fn => { targetChanged = fn; return () => { targetChanged = null; }; }},
  kit: {emptyState: () => new Element('div'), confirm: (title, fn) => { const b = new Element('button'); b.textContent = title; b.onclick = fn; return b; },
    tree: (title, data) => { const el = new Element('pre'); el.textContent = title + JSON.stringify(data); return el; },
    badge: value => { const el = new Element('span'); el.textContent = value; return el; }, table: () => new Element('table')},
  api: async (path, options = {}) => {
    const body = options.body ? JSON.parse(options.body) : null; calls.push({path, body, headers: options.headers});
    if (path.endsWith('/arm')) return {arm_token: 'secret', expires_in: 60};
    if (path.endsWith('skills/list')) return {skills: []}; if (path.endsWith('skills/status')) return {skills: []};
    if (path.endsWith('/jobs')) return {jobs: [{job_id: 'job', kind: 'collect-c', episode_id: 'collect-c', completed: 2, status: 'running', elapsed_ms: 1}]};
    if (path.endsWith('/collect')) return {job_id: 'job', status: 'running'};
    return {candidate_id: 'candidate', skill_id: 'skill', receipt: {ok: true}, matched: true, positional: ['42'], named: {task: '42'}};
  }};
for (const [name, source] of Object.entries(MODULES)) {
  const {activate} = await import('data:text/javascript;base64,' + Buffer.from(source).toString('base64')); activate(ctx);
}
const host = new Element('main'), dispose = panels.get('automation').mount(ctx, host);
await new Promise(r => setImmediate(r));
const act = section(host, '单步受控试探（展开操作）'), arming = section(host, '作用域布防');
const domain = input(act, '域'), operation = input(act, '操作');
assert.deepEqual(domain.children.map(n => n.value), ['desktop','uia','visual','cdp','trainer','jrp','com']);
input(act, '执行原因（1–500 字）').value = 'test';
for (const name of domain.children.map(n => n.value)) {
  domain.value = name; domain.onchange();
  const op = operation.value;
  if (name === 'com') { input(act, 'prog_id').value = 'Excel.Application'; input(act, 'property').value = 'Version'; }
  if (name === 'trainer' || name === 'jrp') assert.equal(op, 'state_table');
  await click(act, '应用常用参数至高级 JSON'); await click(act, '填入当前确认内容'); await click(act, '选择当前目标布防作用域');
  await click(arming, '布防 60 秒（单次）'); await click(act, '确认执行一次动作试探');
  const last = calls.at(-1); assert.equal(last.path, '/api/automation/act'); assert.equal(last.body.confirm, `${name}:${op}:window`); assert.equal(last.headers['X-Jizai-Arm'], 'secret');
}
for (const [title, route, entries] of [['从 Intent 编宏','macro/compile','Intents（JSON 数组）'], ['从 Receipt 编技能','skill/compile','Receipts（JSON 数组，使用已存回执 ID）'], ['直接暂存候选项','candidates/stage', null]]) {
  const form = section(host, title);
  if (entries) { input(form, '名称').value = 'fixture'; input(form, '触发模式').value = 'fixture-only'; input(form, entries).value = '[{"operation":"invoke"}]'; }
  input(form, '手输 ' + route + ' 确认').value = route;
  input(arming, '作用域：demo / skills / ooda / act:目标').value = 'skills';
  await click(arming, '布防 60 秒（单次）'); await click(form, '确认提交（skills 布防）');
  assert.equal(calls.at(-1).path, '/api/automation/' + route); if (entries) assert.equal(calls.at(-1).body.stage_candidate, true);
  await click(form, '跳转 Approval 审批台'); assert(navigated);
}
dispose(); assert.equal(timers.size, 0); assert.equal(targetChanged, null);
const lab = new Element('main'), disposeLab = panels.get('signal_lab').mount(ctx, lab); await new Promise(r => setImmediate(r));
await click(lab, '提取槽位'); assert.equal(calls.at(-1).path, '/api/signal-lab/extract');
const collect = section(lab, '语料分级采集（collect-a/b/c）'), tier = all(collect).find(n => n.tagName === 'select');
for (const value of ['a','b','c']) {
  tier.value = value; tier.onchange(); input(collect, '手输 collect-a / collect-b / collect-c 确认').value = 'collect-' + value;
  await click(collect, '提交分级采集作业');
  const call = calls.filter(c => c.path.endsWith('/collect')).at(-1); assert.equal(call.body.tier, value); if (value === 'b') assert.equal(call.body.download, false);
}
await click(lab, '取消作业'); assert(calls.some(c => c.path.endsWith('/jobs/cancel') && c.body.job_id === 'job'));
disposeLab(); assert.equal(timers.size, 0);
ctx.manifest = {auth_role: 'read_only', read_only: true}; const before = calls.length;
const reader = new Element('main'), cleanup = panels.get('automation').mount(ctx, reader); assert(!all(reader).some(n => n.tagName === 'button')); cleanup(); assert.equal(calls.length, before);
const readLab = new Element('main'), cleanLab = panels.get('signal_lab').mount(ctx, readLab); await new Promise(r => setImmediate(r));
assert(!readLab.textContent.includes('提交分级采集作业')); await click(readLab, '提取槽位'); cleanLab(); assert.equal(timers.size, 0);
'''.replace('MODULES', json.dumps(modules))
        result = subprocess.run([shutil.which("node"), "--input-type=module", "-"], input=script,
                                text=True, encoding="utf-8", capture_output=True, timeout=15)
        self.assertEqual(result.returncode, 0, result.stderr)
