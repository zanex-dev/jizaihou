"""Run cards use temporary SQLite and a mock runner, with no child processes."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import http.client
import json
from pathlib import Path
import tempfile
import threading
import shutil
import subprocess
import unittest
from unittest.mock import Mock, patch

from jizaihou.bridges.web_ui import JizaiWebWorkbench
from jizaihou.bridges.web_ui_runs import register_runs_plugin
from jizaihou.engine import JizaiEngine
from jizaihou.protocol.run_events import RunEventBridge


class RunsTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True); self.addCleanup(temp.cleanup)
        self.home = Path(temp.name).resolve()
        self.engine = JizaiEngine(home=self.home, load_plugins=False, drivers=[]); self.addCleanup(self.engine.close)
        self.bridge = RunEventBridge(self.engine.kernel.storage, recover_on_init=False)
        self.runner = Mock(); self.runner._jobs = {}; self.runner.bridge = self.bridge; self.runner._lock = threading.RLock()
        self.runner.start_demo.side_effect = lambda cwd, run_id: self.create(run_id)["run_id"]
        self.runner.cancel.side_effect = lambda rid: self.bridge.update(rid, state="cancelled")["state"]
        with patch("jizaihou.bridges.web_ui._BUILTIN_UI_PLUGINS", ()):
            self.ui = JizaiWebWorkbench(self.engine, token="admin", read_only_token="reader")
        with patch.object(self.ui, "plugins_disabled", False):
            register_runs_plugin(self.ui, runner_factory=lambda bridge: self.runner)
        self.ui.start(); self.addCleanup(self.ui.stop)

    def create(self, rid="fixture"):
        with patch("jizaihou.protocol.run_events._OWNER_CREATED", None):
            return self.bridge.create(rid, target_id=rid, cwd=str(self.home / "private"))

    def call(self, action, body=None, *, reader=False):
        with closing(http.client.HTTPConnection(self.ui.host, self.ui.port, timeout=3)) as conn:
            conn.request("POST" if body is not None else "GET", "/api/runs/" + action, json.dumps(body) if body is not None else None,
                         {"Authorization": "Bearer " + ("reader" if reader else "admin"), "Content-Type": "application/json"})
            with conn.getresponse() as response: return response.status, json.loads(response.read())

    def decision(self):
        self.create()
        return self.bridge.require_decision("fixture", choices=["accept", "reject"], prompt="choose")

    def test_reader_matrix_and_list_limit(self):
        self.create()
        for action in ("respond", "start-demo", "cancel"):
            self.assertEqual(self.call(action, {}, reader=True), (403, {"error": "readonly_token"}))
        code, result = self.call("list?limit=1", reader=True)
        self.assertEqual(code, 200); self.assertEqual(result["limit"], 1)
        self.assertEqual(len(result["runs"]), 1); self.assertIs(result["runs"][0]["needs_user"], False)
        for value in ("0", "201", "true", "1.5"):
            self.assertEqual(self.call("list?limit=" + value)[0], 400)
        self.assertEqual(self.call("detail?run_id=fixture", reader=True)[0], 200)

    def test_detail_not_found_redaction_bounds_and_handoffs(self):
        self.assertEqual(self.call("detail?run_id=missing"), (404, {"error": "run_not_found"}))
        snap = self.create()
        snap.update(revision=2, log_tail="中" * 9000, signal_sketch="中" * 1000,
                    log_path=str(self.home / "logs/out.log"), result={"password": "privatevalue", "echo": "privatevalue"},
                    pending={"decision_id": "id", "prompt": "hello", "choices": ["yes"]})
        self.assertTrue(self.engine.kernel.storage.save_run(snap, expected_revision=1, handoff_revision=1))
        code, result = self.call("detail?run_id=fixture", reader=True)
        self.assertEqual(code, 200); run = result["run"]
        self.assertLessEqual(len(run["log_tail"].encode()), 8192); self.assertLessEqual(len(run["signal_sketch"].encode()), 512)
        self.assertNotIn(str(self.home), json.dumps(result)); self.assertNotIn("privatevalue", json.dumps(result))
        self.assertEqual(result["handoffs"], [dict(stage="review", result_revision=1)])

    def test_respond_cas_validation_audit_and_event(self):
        snap = self.decision()
        body = dict(run_id="fixture", decision_id=snap["pending"]["decision_id"], expected_revision=snap["revision"], answer="accept")
        for fields in ({"expected_revision": True}, {"answer": "x" * 2001}, {"decision_id": []}, {"extra": True}):
            self.assertEqual(self.call("respond", body | fields)[0], 400, fields)
        self.assertEqual(self.call("respond", body | dict(expected_revision=1)), (409, {"error": "revision_conflict"}))
        self.assertEqual(self.call("respond", body | dict(answer="other"))[0], 400)
        with patch.object(self.ui, "publish_event") as event:
            self.assertEqual(self.call("respond", body)[1]["status"], "applied")
            self.assertEqual(event.call_args.args[0], "runs")
        self.assertTrue(self.engine.kernel.storage.list_audit_events())
        self.assertEqual(self.call("respond", body)[0], 409)

    def test_competing_responders_apply_exactly_once(self):
        snap = self.decision()
        body = dict(run_id="fixture", decision_id=snap["pending"]["decision_id"], expected_revision=snap["revision"], answer="accept")
        with ThreadPoolExecutor(max_workers=2) as pool:
            responses = list(pool.map(lambda _: self.call("respond", body)[0], range(2)))
        self.assertEqual(sorted(responses), [200, 409])

    def test_demo_confirmation_limit_paths_cancel_and_owned_cleanup(self):
        self.assertEqual(self.call("start-demo", {})[0], 400)
        for fields in ({"cwd": ".."}, {"cwd": "x\x00"}, {"cwd": str(Path.home())}, {"run_id": "../bad"}, {"argv": ["shell"]}):
            self.assertEqual(self.call("start-demo", dict(confirm="start_demo") | fields)[0], 400, fields)
        for rid in ("one", "two"):
            self.assertEqual(self.call("start-demo", dict(confirm="start_demo", run_id=rid))[0], 201)
        self.assertEqual(self.call("start-demo", dict(confirm="start_demo", run_id="three"))[0], 429)
        self.create("foreign")
        self.assertEqual(self.call("cancel", dict(run_id="foreign"))[0], 409)
        self.assertEqual(self.call("cancel", dict(run_id="one"))[0], 200)
        self.assertEqual(self.call("start-demo", dict(confirm="start_demo", run_id="three"))[0], 201)
        thread = Mock(); self.runner._jobs["two"] = {"thread": thread}
        self.ui.stop(); self.runner.close.assert_called_once(); thread.join.assert_called_once()

    def test_path_link_and_existing_run_are_rejected_before_start(self):
        self.create("existing")
        self.assertEqual(self.call("start-demo", dict(confirm="start_demo", run_id="existing"))[0], 409)
        with patch.object(Path, "is_symlink", lambda p: p == self.home / "escape"):
            self.assertEqual(self.call("start-demo", dict(confirm="start_demo", cwd="escape"))[0], 400)
        self.runner.start_demo.assert_not_called()

    def test_frontend_contract(self):
        root = Path(__file__).parents[1] / "jizaihou/bridges/ui_assets/plugins"
        js = (root / "runs.js").read_text(encoding="utf-8"); css = (root / "runs.css").read_text(encoding="utf-8")
        self.assertNotRegex(js + css, r"innerHTML|\beval\s*\(|\bstyle\s*=|#[0-9a-fA-F]{3,8}\b|(?:rgb|hsl)a?\s*\(|data:|blob:")
        self.assertIn("var(--", css)
        for word in ("read_only", "expected_revision", "runs/respond", "runs/detail", "runs/start-demo", "needs_user", "AbortController"):
            self.assertIn(word, js)

    def test_profile_sandbox_confirmation_validation_and_ownership(self):
        profile = self.home / "profile.json"
        profile.write_text(json.dumps(dict(name="fixture", impl_argv=["approved-cli"], review_argv=["approved-review"])), encoding="utf-8")
        self.runner.start_profile.side_effect = lambda cwd, profile, **kw: self.bridge.update(self.create(kw["run_id"])["run_id"], state="running")["run_id"]
        body = dict(cwd=".", profile_file="profile.json", frozen_root="reviews", run_id="profile", confirm="start_profile")
        self.assertEqual(self.call("start-profile", body, reader=True), (403, {"error": "readonly_token"}))
        for fields in ({"confirm": True}, {"cwd": ".."}, {"profile_file": "../profile.json"},
                       {"frozen_root": "../reviews"}, {"run_id": True}, {"argv": ["shell"]}, {"frozen_root": "reviews:stream"}):
            self.assertEqual(self.call("start-profile", body | fields)[0], 400, fields)
        with patch.object(Path, "is_junction", lambda p: p == self.home / "reviews"):
            self.assertEqual(self.call("start-profile", body)[0], 400)
        profile.write_text('{"name":"invalid","impl_argv":"shell","review_argv":[]}', encoding="utf-8")
        self.assertEqual(self.call("start-profile", body)[0], 400)
        self.runner.start_profile.assert_not_called()
        profile.write_text(json.dumps(dict(name="fixture", impl_argv=["approved-cli"], review_argv=["approved-review"])), encoding="utf-8")
        self.assertEqual(self.call("start-profile", body), (201, dict(run_id="profile", state="running")))
        args, kwargs = self.runner.start_profile.call_args
        self.assertEqual(args[0], self.home.resolve()); self.assertEqual(args[1].impl_argv, ("approved-cli",))
        self.assertEqual(kwargs, dict(run_id="profile", frozen_root=self.home / "reviews"))
        self.assertEqual(self.call("start-profile", body)[0], 409)
        self.assertEqual(self.call("cancel", dict(run_id="profile"))[0], 200)

    def test_watch_validation_and_no_secret_in_errors(self):
        body = dict(endpoint="127.0.0.1:9000", run_id="fixture", auth_token="remote-secret", after_epoch="epoch", after_seq=0, max_events=2)
        with patch("jizaihou.bridges.web_ui_runs.JrpLoopbackClient") as client:
            for fields in ({"endpoint": "evil.invalid:9"}, {"endpoint": "tcp://127.0.0.1:9/?auth_token=x"},
                           {"after_seq": True}, {"after_seq": -1}, {"after_epoch": []}, {"max_events": 201},
                           {"max_events": True}, {"run_id": "../x"}, {"auth_token": []}, {"extra": True}):
                self.assertEqual(self.call("watch", body | fields, reader=True)[0], 400, fields)
            client.assert_not_called()
            client.return_value.run_snapshot.side_effect = OSError("remote-secret")
            code, result = self.call("watch", body, reader=True)
            self.assertEqual(code, 503); self.assertNotIn("remote-secret", json.dumps(result))
        self.assertNotIn("remote-secret", json.dumps(self.engine.kernel.storage.list_audit_events()))

    def test_watch_incremental_cursor_bounds_redaction_idle_and_resource_cleanup(self):
        body = dict(endpoint="tcp://[::1]:9000", run_id="fixture", auth_token="remote-secret", after_epoch="epoch", after_seq=1, max_events=1)
        event = dict(kind="state_changed", run_id="fixture", cursor=dict(epoch="epoch", seq=2),
                     log_tail="remote-secret", auth_token="remote-secret", result={"echo": "remote-secret"})
        wire = [dict(id=1, result={}), dict(method="jrp.event", params=event)]
        with patch("jizaihou.bridges.web_ui_runs.JrpLoopbackClient") as client, patch("jizaihou.bridges.web_ui_runs.create_connection") as connect:
            client.return_value.run_snapshot.return_value = dict(cursor=dict(epoch="epoch", seq=3))
            sock = connect.return_value.__enter__.return_value
            stream = sock.makefile.return_value.__enter__.return_value
            stream.readline.side_effect = [(json.dumps(frame) + "\n").encode() for frame in wire]
            code, result = self.call("watch", body, reader=True)
            self.assertEqual(code, 200); self.assertEqual((result["epoch"], result["seq"]), ("epoch", 2))
            self.assertEqual(len(result["events"]), 1); self.assertNotIn("remote-secret", json.dumps(result))
            self.assertEqual(json.loads(sock.sendall.call_args.args[0])["auth_token"], "remote-secret")
            connect.return_value.__exit__.assert_called_once(); sock.makefile.return_value.__exit__.assert_called_once()
            connect.reset_mock(); stream.readline.side_effect = TimeoutError()
            self.assertEqual(self.call("watch", body, reader=True)[1], dict(events=[], epoch="epoch", seq=1))
            client.return_value.run_snapshot.return_value = dict(cursor=dict(epoch="epoch", seq=1))
            connect.reset_mock()
            self.assertEqual(self.call("watch", body, reader=True)[1]["events"], []); connect.assert_not_called()
            code, result = self.call("watch", {k: v for k, v in body.items() if k not in ("after_epoch", "after_seq")}, reader=True)
            self.assertEqual(code, 200); self.assertEqual(result["events"][0]["kind"], "snapshot"); connect.assert_not_called()
        self.assertEqual(self.call("watch?auth_token=forbidden", body, reader=True)[0], 400)

    def test_watch_resync_and_malformed_remote_frames(self):
        body = dict(endpoint="localhost:9000", run_id="fixture", after_epoch="old", after_seq=1)
        with patch("jizaihou.bridges.web_ui_runs.JrpLoopbackClient") as client, patch("jizaihou.bridges.web_ui_runs.create_connection") as connect:
            client.return_value.run_snapshot.return_value = dict(cursor=dict(epoch="new", seq=7))
            stream = connect.return_value.__enter__.return_value.makefile.return_value.__enter__.return_value
            event = dict(run_id="fixture", kind="resync_required", cursor=dict(epoch="new", seq=7))
            stream.readline.return_value = json.dumps(dict(method="jrp.event", params=event)).encode()
            code, result = self.call("watch", body, reader=True)
            self.assertEqual(code, 200); self.assertEqual(result["epoch"], "new"); self.assertEqual(result["seq"], 7)
            self.assertIn("snapshot", result["events"][0]); self.assertEqual(client.return_value.run_snapshot.call_count, 2)
            for frame in ([], dict(method="jrp.event", params=[]), dict(method="jrp.event", params=event | dict(run_id="other")), dict(error={"message": "private"})):
                stream.readline.return_value = json.dumps(frame).encode()
                self.assertEqual(self.call("watch", body, reader=True), (502, {"error": "invalid_remote_run"}))
            for cursor in (dict(epoch="old", seq=True), dict(epoch="old", seq=1), dict(epoch="wrong", seq=2)):
                stream.readline.return_value = json.dumps(dict(method="jrp.event", params=event | dict(kind="state_changed", cursor=cursor))).encode()
                self.assertEqual(self.call("watch", body, reader=True)[0], 502)

    @unittest.skipUnless(shutil.which("node"), "Node unavailable")
    def test_frontend_profile_watch_polling_and_unmount_with_mock_dom(self):
        source = Path(__file__).parents[1] / "jizaihou/bridges/ui_assets/plugins/runs.js"
        script = r'''
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import vm from 'node:vm';
class E {
  constructor(tag){this.tagName=tag;this.children=[];this.value='';this.textContent='';this.classList={add(){},remove(){}};}
  append(...v){this.children.push(...v);}
  replaceChildren(...v){this.children=v;}
  setAttribute(k,v){this[k]=v;}
}
globalThis.document={createElement:tag=>new E(tag),getElementById:()=>true,head:new E('head')};
const timers=new Map();let timerId=0;
globalThis.setTimeout=fn=>{timers.set(++timerId,fn);return timerId;};globalThis.clearTimeout=id=>timers.delete(id);
vm.runInThisContext((await readFile(process.argv[2],'utf8')).replace('export function activate','function activate')+';globalThis.activate=activate;');
const find=(el,p)=>p(el)?el:el.children.map(c=>find(c,p)).find(Boolean);
const input=(host,title)=>find(host,e=>e.tagName==='label'&&e.textContent===title)?.children[0];
const button=(host,title)=>find(host,e=>e.tagName==='button'&&e.textContent===title);
const flush=async()=>{for(let i=0;i<20;i++)await Promise.resolve();};
for(const admin of [false,true]){
 const calls=[];let panel;
 const ctx={manifest:{auth_role:admin?'admin':'read_only',read_only:!admin},registerPanel:(id,spec)=>panel=spec,
  kit:{badge:()=>new E('span'),tree:()=>new E('pre'),table:()=>new E('table'),emptyState:()=>new E('div')},
  api:async(path,options)=>{calls.push({path,options});
   if(path.includes('start-profile'))return {run_id:'profile'};
   if(path.includes('/detail'))return {run:{run_id:'profile',state:'running',result:{},last_response:{}},handoffs:[]};
   if(path.includes('/watch'))return {events:[{kind:'state_changed'}],epoch:'epoch',seq:2};
   return {runs:[]};}};
 globalThis.activate(ctx);const host=new E('main'),cleanup=panel.mount(ctx,host);await flush();
 assert.equal(Boolean(button(host,'确认并启动 Profile')),admin);
 if(admin){input(host,'工作区内 profile_file').value='profile.json';input(host,'手输 start_profile 布防确认').value='start_profile';
  button(host,'确认并启动 Profile').onclick();await flush();
  const body=JSON.parse(calls.find(c=>c.path.endsWith('start-profile')).options.body);assert.equal(body.confirm,'start_profile');assert.equal(body.profile_file,'profile.json');}
 const auth=input(host,'auth_token');assert.equal(auth.type,'password');auth.value='secret';input(host,'远程 run_id').value='fixture';
 button(host,'手动拉取').onclick();await flush();
 const call=calls.find(c=>c.path.endsWith('/watch'));assert.equal(call.options.method,'POST');assert(!call.path.includes('secret'));
 assert.equal(JSON.parse(call.options.body).auth_token,'secret');assert.equal(input(host,'after_seq').value,'2');
 button(host,'开始轮询').onclick();await flush();assert.equal(timers.size,1);
 button(host,'手动拉取').onclick();await flush();assert.equal(timers.size,1);
 const pending=[...timers.values()][0];cleanup();assert.equal(timers.size,0);assert.equal(auth.value,'');assert(call.options.signal.aborted);
 const count=calls.length;await pending();await flush();assert.equal(calls.length,count);
}
'''
        result = subprocess.run([shutil.which("node"), "--input-type=module", "-", str(source)], input=script,
                                text=True, encoding="utf-8", capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
