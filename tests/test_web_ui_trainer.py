"""Offline memory workbench contracts; all process access uses mock memory."""

from contextlib import closing
import http.client
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
from types import SimpleNamespace

from jizaihou.backends.win32_memory import MockProcessMemoryBackend, ProcessInfo
from jizaihou.bridges.web_ui import JizaiWebWorkbench
from jizaihou.engine import JizaiEngine
from jizaihou.protocol.jrp import Tier0RealityProtocolDriver


class TrainerUiTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        env = patch.dict(os.environ, {"JIZAIHOU_DISABLE_PLUGINS": "0", "JIZAIHOU_DISABLED_PLUGINS": "trainer"})
        env.start()
        self.addCleanup(env.stop)
        self.engine = JizaiEngine(home=Path(tmp.name), load_plugins=False, drivers=[])
        self.engine.router.set_drivers([Tier0RealityProtocolDriver(self.engine.state_slots)])
        self.addCleanup(self.engine.close)
        windows = patch.object(self.engine, "list_windows", return_value=[{"pid": 123, "title": "Demo window"}])
        windows.start()
        self.addCleanup(windows.stop)
        self.backend = MockProcessMemoryBackend([ProcessInfo(123, "demo.exe"), ProcessInfo(456, "other.exe")])
        self.memory = self.backend.add_region(123, 0x1000, struct.pack("<ii", 10, 20))
        self.ui = JizaiWebWorkbench(self.engine, token="trainer-test")
        self.addCleanup(self.ui.stop)
        self.ui.unregister_plugin("trainer")
        self.ui._disabled -= {"trainer"}
        from jizaihou.bridges.web_ui_trainer import register_trainer_plugin
        register_trainer_plugin(self.ui, process_backend_factory=lambda: self.backend)
        self.ui.start()

    def request(self, path="slots", method="GET", body=None, headers=None, auth=True):
        fields = {"Authorization": "Bearer trainer-test"} if auth else {}
        fields.update(headers or {})
        with closing(http.client.HTTPConnection(self.ui.host, self.ui.port, timeout=3)) as conn:
            conn.request(method, "/api/trainer/" + path, body=None if body is None else json.dumps(body), headers=fields)
            with conn.getresponse() as response:
                return response.status, json.loads(response.read())

    def attach(self, **kwargs):
        code, data = self.request("attach", "POST", {"pid": 123, **kwargs})
        self.assertEqual(code, 201, data)
        self.assertTrue(data["inspect_only"])
        return data["slot_id"]

    def watch(self, target, **kwargs):
        code, data = self.request("watches", "POST", {"target": target, "paths": ["0x1000:i32"], **kwargs})
        self.assertEqual(code, 201, data)
        return data["watch_id"]

    def test_jrp_summary_is_allowlisted_and_reused_without_reconnecting(self):
        self.ui.read_only_token = "reader"
        body = dict(mode="jrp", endpoint="127.0.0.1:32100", auth_token="hidden-credential", target_id="peer")
        reply = dict(version="1.1", inspect_only=True, endpoint=body["endpoint"], auth_token=body["auth_token"],
                     methods=["jrp.inspect", "jrp.inspect_batch", "jrp.mutate", "jrp.inspect",
                              "jrp.unknown", body["auth_token"], {}],
                     capabilities=dict(inspect_batch=False, dry_run=True, strict_expected_rev=1, extra=body))
        with patch.object(self.engine.jrp_client, "handshake", return_value=reply) as handshake:
            code, attached = self.request("attach", "POST", body)
            self.assertEqual(code, 201, attached)
            code, data = self.request(headers={"Authorization": "Bearer reader"})
            self.assertEqual(code, 200, data)
            handshake.assert_called_once()
        for slot in (attached, data["slots"][0]):
            self.assertEqual(slot["jrp"], dict(version="1.1", access_mode="inspect_only",
                             methods=["jrp.inspect", "jrp.inspect_batch", "jrp.mutate"],
                             capabilities={"inspect_batch": False, "dry_run": True}))
            self.assertEqual(slot["capabilities"], ["inspect"])
            self.assertNotIn(body["endpoint"], json.dumps(slot))
            self.assertNotIn(body["auth_token"], json.dumps(slot))

    def test_root_snapshot_reads_and_watches_use_one_publication(self):
        from jizaihou.protocol import JrpProtocolError

        self.engine.router.set_drivers([Tier0RealityProtocolDriver(client=self.engine.jrp_client)])
        publications = []
        def rpc(endpoint, method, params=None, *, auth_token=None):
            if method == "jrp.handshake":
                return dict(protocol="JRP", version="1.1", inspect_only=True, methods=["jrp.handshake", "jrp.inspect"],
                            capabilities={"root_kind": "snapshot", "path_mode": "root"})
            if method == "jrp.inspect_batch":
                raise JrpProtocolError(-32601, "Unsupported")
            if method != "jrp.inspect" or params.get("path") != ".":
                raise JrpProtocolError(-32602, "Use path .")
            publications.append(method)
            n = len(publications)
            return dict(path=".", rev=n, value={"time": n, "stock": {} if n == 3 else {"bait": n}})

        with patch.object(self.engine.jrp_client, "call", side_effect=rpc):
            body = dict(mode="jrp", endpoint="127.0.0.1:32100", target_id="farm")
            code, peer = self.request("attach", "POST", body)
            self.assertEqual(code, 201, peer)
            self.assertEqual(peer["capabilities"], ["inspect"])
            paths = ["time", "stock.bait", "absent"]
            code, data = self.request("inspect", "POST", dict(target="farm", paths=paths))
            self.assertEqual(code, 200, data)
            self.assertEqual(len(publications), 1)
            self.assertEqual(data["results"]["stock.bait"]["value"], 1)
            self.assertEqual(list(data["errors"]), ["absent"])
            wid = self.watch("farm", paths=paths, poll_interval_ms=5000)
            ticks = [self.request("watches/poll", "POST", {"watch_id": wid})[1] for _ in range(3)]
            self.assertEqual(ticks[1]["changes"][1]["status"], "error")
            self.assertEqual(ticks[2]["changes"][1]["delta"], 2)
            self.assertEqual(len(publications), 4)

    def test_jrp_missing_methods_are_unknown(self):
        with patch.object(self.engine.jrp_client, "handshake", return_value={"inspect_only": True, "version": "1.1/secret"}):
            code, slot = self.request("attach", "POST", dict(mode="jrp", endpoint="127.0.0.1:32100", target_id="peer"))
        self.assertEqual(code, 201, slot)
        self.assertEqual(slot["jrp"], {"access_mode": "inspect_only"})
        self.assertEqual(slot["capabilities"], [])

    def test_scan_history_beyond_fifty_and_float_tolerance(self):
        state = {f"item{i:03}": 42 for i in range(140)}
        state["epsilon"] = 0.5001
        self.engine.register_state_slot("local", state)

        def scan(action="first", mode="exact", **fields):
            code, result = self.request("scan", "POST", dict(target="local", action=action, mode=mode,
                                                            max_results=200, **fields))
            self.assertEqual(code, 200, result)
            return result["candidates"]

        for key in ("item129", "item008"):
            self.assertEqual(len(scan(value=42, value_type="i32")), 140)
            state[key] = 43
            item, = scan("next", "changed", value_type="i32")
            self.assertEqual((item["path"], item["value"], item["last_value"]), (key, 43, 42))
            state[key] = 42
        self.assertEqual(scan(value=0.5, value_type="f64"), [])
        self.assertEqual(scan(value=0.5, value_type="f64", tolerance=0.001)[0]["path"], "epsilon")

    def test_wave5_jrp_attach_and_readonly_watch_diff(self):
        self.ui.read_only_token = 'reader'
        body = dict(mode='jrp', endpoint='jrp://127.0.0.1:32100', auth_token='private-jrp',
                    target_id='external', app_name='demo')
        with patch.object(self.engine.jrp_client, 'handshake', return_value={'slot_id': 'remote', 'inspect_only': True}) as handshake:
            code, data = self.request('attach', 'POST', body)
            self.assertEqual(code, 201, data)
            self.assertEqual(data['slot_id'], 'external')
            handshake.assert_called_once_with('127.0.0.1:32100', auth_token='private-jrp')
        self.assertNotIn('private-jrp', json.dumps(self.engine.list_targets()))
        diff = dict(current={'hp': 2}, changes=[dict(path='hp', status='increased', before=1, after=2, delta=1)])
        with patch.object(self.engine, 'watch_diff', return_value=diff) as sample:
            code, data = self.request('watch-diff', 'POST', dict(target='external', paths=['hp'], baseline={'hp': 1}),
                                      headers={'Authorization': 'Bearer reader'})
            self.assertEqual((code, data), (200, diff))
            self.assertEqual(sample.call_args.kwargs['auth_token'], 'private-jrp')
            for extra in ({'paths': []}, {'paths': [1]}, {'sample_delay_sec': True}, {'sample_delay_sec': 11},
                          {'endpoint': 'tcp://example.com:80'}, {'endpoint': 'tcp://localhost:80/?token=private-jrp'}):
                self.assertIn(self.request('watch-diff', 'POST', {'target': 'external', 'paths': ['hp'], **extra})[0], (400, 403))
        with patch.object(self.engine.jrp_client, 'handshake') as handshake:
            self.assertEqual(self.request('attach', 'POST', {**body, 'endpoint': 'tcp://example.com:80'})[0], 400)
            handshake.assert_not_called()
        self.assertEqual(self.request('detach', 'POST', {'slot_id': 'external'})[0], 200)
        self.assertIsNone(self.engine.get_target('external'))

    def test_wave5_jrp_watch_credential_privacy_and_detach_cleanup(self):
        self.engine.router.set_drivers([Tier0RealityProtocolDriver(self.engine.state_slots, client=self.engine.jrp_client)])
        active, calls = {}, []
        def rpc(endpoint, method, params=None, *, auth_token=None):
            self.assertEqual((endpoint, auth_token), ('127.0.0.1:32100', 'private-jrp'))
            calls.append(method)
            if method == 'jrp.handshake': return dict(slot_id='remote', inspect_only=False)
            if method == 'jrp.rules': return dict(freezes=[], watches=list(active.values()))
            if method == 'jrp.watch':
                active[params['rule_id']] = {'rule_id': params['rule_id']}
                return dict(rule=active[params['rule_id']])
            if method == 'jrp.unwatch':
                active.pop(params['rule_id'])
                return dict(removed=True)
            self.fail('unexpected RPC ' + method)
        with patch.object(self.engine.jrp_client, 'call', side_effect=rpc), patch.object(self.ui, 'publish_event') as publish:
            body = dict(mode='jrp', endpoint='127.0.0.1:32100', target_id='external', auth_token='private-jrp',
                        access_mode='mutable', allow_read_write=True, confirm='enable_read_write')
            code, data = self.request('attach', 'POST', body)
            self.assertEqual(code, 201, data)
            arm = self.request('write/arm', 'POST', {'target': 'external'})[1]['arm_token']
            code, data = self.request('write/watch', 'POST', dict(target='external', watch_path='hp', op='lt', threshold=0,
                                      action_value=1, rule_id='owned'), headers={'X-Jizai-Arm': arm})
            self.assertEqual(code, 200, data)
            self.assertTrue(active)
            self.assertNotIn('private-jrp', json.dumps(self.request('write/rules')[1]))
            self.assertEqual(self.request('detach', 'POST', {'slot_id': 'external'})[0], 200)
            self.assertEqual(active, {})
            self.assertNotIn('private-jrp', repr(publish.call_args_list))
            self.assertNotIn('private-jrp', json.dumps(self.engine.kernel.storage.list_audit_events(limit=100)))

    def test_wave5_python_mutable_attach_retains_only_private_credentials(self):
        def attach(pid, **kwargs):
            self.engine.register_target(target_id='python', kind='python', slot_id='python', pid=pid, endpoint='127.0.0.1:32100')
            return SimpleNamespace(slot_id='python', app_name='demo', endpoint='127.0.0.1:32100')
        body = dict(pid=123, mode='python', inspect_only=False, allow_read_write=True, confirm='enable_read_write')
        with patch.object(self.engine, 'attach_python_pid', side_effect=attach) as start, \
                patch.object(self.engine.jrp_client, 'handshake', return_value={'inspect_only': False}) as handshake:
            code, data = self.request('attach', 'POST', body)
            self.assertEqual(code, 201, data)
            token = start.call_args.kwargs['auth_token']
            self.assertIsInstance(token, str)
            self.assertGreaterEqual(len(token), 32)
            handshake.assert_called_once_with('127.0.0.1:32100', auth_token=token)
            self.assertNotIn(token, json.dumps(self.engine.list_targets()))
            self.assertEqual(self.request('write/arm', 'POST', {'target': 'python'})[0], 200)
            with patch.object(self.engine, 'detach_python_pid', return_value={'detached': True}):
                self.assertEqual(self.request('detach', 'POST', {'slot_id': 'python'})[0], 200)
            self.assertNotIn('python', self.ui._trainer_jrp_connections)

    def test_wave5_mutable_attach_is_explicit_and_audited(self):
        body = dict(pid=123, inspect_only=False)
        self.assertEqual(self.request('attach', 'POST', body)[0], 403)
        self.assertEqual(self.backend.open_calls, [])
        self.ui.read_only_token = 'reader'
        enabled = {**body, 'allow_read_write': True, 'confirm': 'enable_read_write'}
        self.assertEqual(self.request('attach', 'POST', enabled, headers={'Authorization': 'Bearer reader'})[0], 403)
        code, data = self.request('attach', 'POST', enabled)
        self.assertEqual(code, 201, data)
        self.assertFalse(data['inspect_only'])
        self.engine.state_slots[data['slot_id']].mutate(path='0x1000:i32', value=11)
        self.assertEqual(self.backend.open_calls, [(123, False), (123, True)])
        self.assertTrue(self.engine.verify_audit()['ok'])

    def test_wave5_native_unknown_and_text(self):
        sid = self.attach()
        self.assertEqual(self.request('scan', 'POST', dict(target=sid, mode='unknown'))[0], 200)
        self.memory[:] = b'Hello!!!'
        for mode in ('utf8', 'utf16le'):
            value = 'hello' if mode == 'utf8' else 'hi'
            raw = ('Hello' if mode == 'utf8' else 'Hi').encode('utf-8' if mode == 'utf8' else 'utf-16le')
            self.memory[:len(raw)] = raw
            code, data = self.request('scan', 'POST', dict(target=sid, mode=mode, value=value, case_sensitive=False))
            self.assertEqual(code, 200, data)
            self.assertTrue(data['candidates'])

    def test_gates_readonly_and_invalid_types(self):
        self.assertEqual(self.request(auth=False)[0], 401)
        for headers in ({"Host": "evil.invalid"}, {"Origin": "https://evil.invalid"}):
            self.assertEqual(self.request(headers=headers)[0], 403)
        with patch.object(self.engine, "attach_native_pid") as attach:
            for body in ({"inspect_only": False}, {"access_mode": "mutable"}, {"access_mode": "MuTaBlE"},
                         {"inspect_only": 0}, {"pid": True}, {"pid": 1.2}, {"mode": []}, {"slot_id": []},
                         {"backend": {}}, {"guard": None}, {"params": {"inspect_only": False}}):
                code, data = self.request("attach", "POST", {"pid": 123, **body})
                self.assertEqual(code, 403 if body.get('inspect_only') is False or body.get('access_mode') == 'mutable' else 400, body)
                if "inspect_only" in body or "access_mode" in body:
                    self.assertEqual(data["error"], "readonly_enforced")
            attach.assert_not_called()
        self.backend.processes.append(ProcessInfo(789, "EasyAntiCheat.exe"))
        self.assertEqual(self.request("attach", "POST", {"pid": 123})[0], 403)
        self.assertFalse(self.backend.open_calls)

    def test_readonly_scan_inspect_describe_watch_detach(self):
        sid = self.attach()
        self.assertEqual(self.backend.open_calls, [(123, False)])
        original = self.engine.state_slots[sid]
        self.assertEqual(self.request("attach", "POST", {"pid": 123, "slot_id": sid})[0], 400)
        self.assertIs(self.engine.state_slots[sid], original)
        self.assertEqual(self.request("processes?q=WINDOW&limit=1")[1]["processes"][0]["attached"], True)
        self.assertTrue(self.request()[1]["slots"][0]["inspect_only"])
        code, first = self.request("scan", "POST", {"target": sid, "action": "first", "value": 10})
        self.assertEqual(code, 200, first)
        self.assertEqual(first["candidates"][0]["path"], "0x1000:i32")
        struct.pack_into("<i", self.memory, 0, 15)
        code, scan = self.request("scan", "POST", {"target": sid, "action": "next", "mode": "increased"})
        self.assertEqual((code, scan["candidates"][0]["value"]), (200, 15))
        self.assertEqual(self.request("scan", "POST", {"target": sid, "action": "reset"})[1]["candidates"], [])
        code, data = self.request("inspect", "POST", {"target": sid, "paths": ["0x1000:i32", "bad"]})
        self.assertEqual(code, 200)
        self.assertEqual(data["results"]["0x1000:i32"]["value"], 15)
        self.assertIn("bad", data["errors"])
        self.assertIn("entries", self.request("describe?target=" + sid)[1])
        first, second = self.watch(sid), self.watch(sid)
        for wid in (first, second):
            self.assertEqual(self.request("watches/poll", "POST", {"watch_id": wid})[1]["changed_count"], 0)
        struct.pack_into("<i", self.memory, 0, 19)
        for wid in (first, second):
            tick = self.request("watches/poll", "POST", {"watch_id": wid})[1]
            self.assertEqual((tick["changes"][0]["delta"], tick["changes"][0]["status"]), (4, "increased"))
        self.assertEqual(self.request("detach", "POST", {"slot_id": sid})[0], 200)
        self.assertEqual(self.request("watches")[1]["watches"], [])
        self.assertEqual(self.request("watches/poll", "POST", {"watch_id": first})[0], 404)
        self.assertEqual(self.request("inspect", "POST", {"target": sid, "path": "0x1000:i32"})[0], 404)
        self.assertFalse(self.backend.handles)

    def test_scan_validation_limits_and_no_bypass(self):
        sid = self.attach()
        with patch.object(self.engine, "execute", wraps=self.engine.execute) as execute:
            for params in ({"action": "mutate"}, {"action": []}, {"mode": {}}, {"value_type": []},
                           {"value": 1e300}, {"value": 10**1000}, {"min_value": True, "mode": "range"},
                           {"value": float("nan")}, {"value": float("inf")}, {"tolerance": -1},
                           {"alignment": True}, {"writable_only": "false"}, {"max_results": 201},
                           {"params": {"operation": "state_mutate"}}, {"include_heap_class": "Demo"}):
                self.assertEqual(self.request("scan", "POST", {"target": sid, "action": "first", "value": 10, **params})[0], 400, params)
            execute.assert_not_called()
        for args in ({"paths": []}, {"paths": [True]}, {"paths": ["x"] * 65}, {"poll_interval_ms": True}, {"poll_interval_ms": 249}):
            self.assertEqual(self.request("watches", "POST", {"target": sid, "paths": ["0x1000:i32"], **args})[0], 400)
        for _ in range(8):
            self.watch(sid)
        self.assertEqual(self.request("watches", "POST", {"target": sid, "paths": ["0x1000:i32"]})[0], 429)

    def test_detach_reattach_and_preserve_other_bindings(self):
        sid = self.attach()
        self.engine.register_target(target_id=sid, hwnd=88)
        self.engine.register_target(target_id="observer", slot_id=sid, pid=123, hwnd=99)
        self.assertEqual(self.request("detach", "POST", {"slot_id": sid})[0], 200)
        self.assertFalse(self.request("processes?q=123")[1]["processes"][0]["attached"])
        self.assertEqual(self.attach(), sid)
        self.assertTrue(self.request("processes?q=123")[1]["processes"][0]["attached"])
        original = self.engine.state_slots[sid]
        self.engine.register_target(target_id="occupied", kind="native", slot_id=sid, pid=123)
        self.assertEqual(self.request("attach", "POST", {"pid": 123, "slot_id": "occupied"})[0], 400)
        self.engine.register_target(target_id="different-pid", kind="native", pid=456)
        self.assertEqual(self.request("attach", "POST", {"pid": 123, "slot_id": "different-pid"})[0], 400)
        self.assertIs(self.engine.state_slots[sid], original)
        self.assertNotIn("occupied", self.engine.state_slots)
        self.assertEqual(self.engine.get_target(sid).hwnd, 88)
        self.assertEqual(self.engine.get_target("observer").hwnd, 99)
        self.assertEqual(self.backend.open_calls, [(123, False), (123, False)])

    def test_slow_sample_does_not_block_close_or_publish_after_close(self):
        sid = self.attach()
        entered, release = threading.Event(), threading.Event()
        read = self.backend.read_bytes

        def slow_read(*args):
            entered.set()
            release.wait(8)
            return read(*args)

        with patch.object(self.backend, "read_bytes", side_effect=slow_read), \
                patch.object(self.ui, "has_subscribers", return_value=True), \
                patch.object(self.ui, "publish_event", wraps=self.ui.publish_event) as publish:
            wid = self.watch(sid, poll_interval_ms=250)
            worker = next(t for t in threading.enumerate() if t.name == "jizai-trainer-poll")
            try:
                self.assertTrue(entered.wait(1))
                self.assertEqual(self.request("watches")[0], 200)
                self.assertEqual(self.request("watches/poll", "POST", {"watch_id": wid})[0], 409)
                self.assertEqual(self.request("watches/close", "POST", {"watch_id": wid})[0], 200)
            finally:
                release.set()
                self.ui.stop()
                worker.join(timeout=3)
            self.assertFalse(worker.is_alive())
            self.assertEqual([call.args[1]["kind"] for call in publish.call_args_list], ["watch_closed"])

    def test_stop_wait_is_bounded_during_blocked_read(self):
        sid = self.attach()
        entered, release = threading.Event(), threading.Event()
        read = self.backend.read_bytes

        def slow_read(*args):
            entered.set()
            release.wait(8)
            return read(*args)

        with patch.object(self.backend, "read_bytes", side_effect=slow_read), \
                patch.object(self.ui, "has_subscribers", return_value=True), \
                patch.object(self.ui, "publish_event", wraps=self.ui.publish_event) as publish:
            self.watch(sid, poll_interval_ms=250)
            worker = next(t for t in threading.enumerate() if t.name == "jizai-trainer-poll")
            stopping = threading.Thread(target=self.ui.stop, daemon=True)
            try:
                self.assertTrue(entered.wait(1))
                stopping.start()
                stopping.join(timeout=2.8)
                self.assertFalse(stopping.is_alive(), "stop blocked before its bounded join")
            finally:
                release.set()
                if stopping.ident is not None:
                    stopping.join(timeout=3)
                worker.join(timeout=3)
            self.assertFalse(worker.is_alive())
            self.assertEqual(publish.call_count, 0)

    def test_live_slot_types_shared_detach_and_discovery(self):
        root = {"hp": 10}
        slot = self.engine.register_state_slot("live", root)
        self.engine.register_target(target_id="shared", slot_id="live")
        code, data = self.request("scan", "POST", {"target": "shared", "value": 10, "value_type": "i32"})
        self.assertEqual(code, 200, data)
        self.assertEqual(data["candidates"][0]["value"], 10)
        code, data = self.request("scan", "POST", {"target": "live", "mode": "range", "min_value": 9, "max_value": 11, "value": 99})
        self.assertEqual((code, data["candidates"][0]["value"]), (200, 10))
        for args in ({"mode": "aob", "pattern": "0A ??"}, {"mode": "range"}, {"mode": "exact"}):
            self.assertEqual(self.request("scan", "POST", {"target": "live", **args})[0], 400)
        wid = self.watch("live", paths=["hp"])
        self.assertEqual(self.request("detach", "POST", {"slot_id": "live"})[0], 200)
        self.assertIs(self.engine.state_slots["live"], slot)
        self.assertEqual(self.request("watches/poll", "POST", {"watch_id": wid})[0], 200)
        with patch.object(self.engine, "list_live_slots", return_value=[{"slot_id": "remote"}]) as live, patch.object(self.engine, "discover_cdp_targets", return_value=[]) as cdp:
            data = self.request("slots?discover=1")[1]
            self.assertEqual(data["live_slots"][0]["slot_id"], "remote")
            live.assert_called_once_with()
            cdp.assert_called_once_with()
        self.assertEqual(root, {"hp": 10})

    def test_process_degrade_python_readonly_and_shared_pid(self):
        with patch.object(self.backend, "list_processes", side_effect=PermissionError("denied")):
            code, data = self.request("processes")
            self.assertEqual((code, data["processes"]), (200, []))
            self.assertIn("denied", data["hint"])
        for limit in ("0", "201", "NaN", "1.5"):
            self.assertEqual(self.request("processes?limit=" + limit)[0], 400)
        handle = SimpleNamespace(slot_id="remote", app_name="demo", endpoint="http://127.0.0.1:1")
        with patch.object(self.engine, "attach_python_pid", return_value=handle) as attach, patch.object(self.engine.jrp_client, "handshake", return_value={"inspect_only": True}):
            code, data = self.request("attach", "POST", {"pid": 123, "mode": "python"})
            self.assertEqual((code, data["inspect_only"]), (201, True))
            attach.assert_called_once_with(123, app_name="", access_mode="inspect_only")
        with patch.object(self.engine, "attach_python_pid", return_value=handle), patch.object(self.engine.jrp_client, "handshake", return_value={"inspect_only": False}), patch.object(self.engine, "detach_python_pid") as detach:
            self.assertEqual(self.request("attach", "POST", {"pid": 123, "mode": "python"})[0], 403)
            detach.assert_not_called()
        sid = self.attach()
        self.engine.register_target(target_id="remote", kind="python", pid=123, slot_id="remote", endpoint=handle.endpoint)
        with patch.object(self.engine, "detach_python_pid") as detach:
            self.assertEqual(self.request("detach", "POST", {"slot_id": "remote"})[0], 400)
            detach.assert_not_called()
        self.assertIn(sid, self.engine.state_slots)

    def test_history_bound_bytes_and_stop_with_active_watch(self):
        sid = self.attach()
        code, data = self.request("scan", "POST", {"target": sid, "mode": "aob", "pattern": "0A ?? ?? ??", "value_type": "bytes", "alignment": 4})
        self.assertEqual((code, len(data["candidates"])), (200, 1))
        code, data = self.request("scan", "POST", {"target": sid, "value_type": "bytes", "value": [10, 0, 0, 0]})
        self.assertEqual((code, data["candidates"][0]["value"]), (200, [10, 0, 0, 0]))
        wid = self.watch(sid)
        for _ in range(121):
            self.assertEqual(self.request("watches/poll", "POST", {"watch_id": wid})[0], 200)
        data = self.request("watches?id=" + wid + "&include_history=1")[1]
        self.assertEqual((len(data["history"]), data["history"][0]["sequence"]), (120, 2))
        self.assertEqual(self.request("watches", "DELETE", {"watch_id": wid})[0], 200)
        self.assertEqual(self.request("watches/poll", "POST", {"watch_id": wid})[0], 404)
        self.watch(sid)
        workers = [t for t in threading.enumerate() if t.name == "jizai-trainer-poll"]
        handler = self.ui._routes[("GET", "/api/trainer/watches")][1]
        self.ui.stop()
        self.assertTrue(all(not t.is_alive() for t in workers))
        from jizaihou.bridges.web_ui import HttpJsonError
        with self.assertRaises(HttpJsonError) as raised:
            handler(SimpleNamespace(path="/api/trainer/watches", command="GET"))
        self.assertEqual(raised.exception.status, 503)
        self.assertIn(sid, self.engine.state_slots)

    def test_unregistration_reaps_worker_and_keeps_engine_slot(self):
        sid = self.attach()
        self.watch(sid)
        worker = next(t for t in threading.enumerate() if t.name == "jizai-trainer-poll")
        self.ui.unregister_plugin("trainer")
        worker.join(timeout=1)
        self.assertFalse(worker.is_alive())
        self.assertEqual(self.request("watches")[0], 404)
        self.assertIn(sid, self.engine.state_slots)

    def test_reregister_stops_previous_worker_without_leak(self):
        from jizaihou.bridges.web_ui_trainer import register_trainer_plugin

        sid = self.attach()
        self.watch(sid)
        old_worker = next(t for t in threading.enumerate() if t.name == "jizai-trainer-poll")
        self.ui.unregister_plugin("trainer")
        register_trainer_plugin(self.ui, process_backend_factory=lambda: self.backend)
        self.assertFalse(old_worker.is_alive())
        self.watch(sid)
        self.ui.stop()
        self.assertFalse(any(t.name == "jizai-trainer-poll" and t.is_alive() for t in threading.enumerate()))

    def test_throttle_sse_and_terminal_stop(self):
        sid = self.attach()
        with patch.object(self.engine, "watch_diff", wraps=self.engine.watch_diff) as diff:
            first = self.watch(sid, poll_interval_ms=250)
            second = self.watch(sid, poll_interval_ms=250)
            workers = [t for t in threading.enumerate() if t.name == "jizai-trainer-poll"]
            self.assertEqual(len(workers), 1)
            time.sleep(0.55)
            diff.assert_not_called()
            with closing(http.client.HTTPConnection(self.ui.host, self.ui.port, timeout=3)) as conn:
                conn.request("GET", "/api/events?topic=trainer", headers={"Authorization": "Bearer trainer-test"})
                with conn.getresponse() as response:
                    self.assertIn("script-src 'self'", response.getheader("Content-Security-Policy", ""))
                    for _ in range(3):
                        response.readline()
                    def event(kind):
                        for _ in range(20):
                            self.assertEqual(response.readline(), b"event: trainer\n")
                            data = json.loads(response.readline()[6:])
                            response.readline()
                            if data["kind"] == kind:
                                return data
                        self.fail("missing " + kind)
                    tick = event("watch_tick")
                    self.assertIn(tick["watch_id"], (first, second))
                    self.assertTrue({"ts", "current", "changes", "changed_count"} <= tick.keys())
                    self.request("watches/close", "POST", {"watch_id": first})
                    self.assertEqual(event("watch_closed")["watch_id"], first)
                    self.request("detach", "POST", {"slot_id": sid})
                    self.assertEqual(event("slot_detached")["slot_id"], sid)
                    self.ui.stop()
            self.assertFalse(workers[0].is_alive())

    def test_frontend_static_contract(self):
        with closing(http.client.HTTPConnection(self.ui.host, self.ui.port, timeout=3)) as conn:
            conn.request("GET", "/plugins/trainer.js")
            with conn.getresponse() as response:
                self.assertEqual(response.status, 200)
                module = response.read().decode("utf-8")
        for word in ("registerPanel", "registerPopout", "memory-watch", "READ-ONLY", "subscribeSSE"):
            self.assertIn(word, module)
        self.assertNotRegex(module, r"innerHTML|\bstyle\s*=|setAttribute\(['\"]style|\beval\s*\(|new Function|data:|#[0-9a-fA-F]{3,8}\b")
        backend = (Path(__file__).resolve().parents[1] / "jizaihou/bridges/web_ui_trainer.py").read_text(encoding="utf-8")
        self.assertNotRegex(backend, r"\.(?:mutate|freeze|unfreeze|add_rule|promote_scanned_address|distill|toggle_skill)\(|state_heap_find|state_trace_(?:start|stop)")

    @unittest.skipUnless(shutil.which("node"), "Node required for DOM runtime probe")
    def test_frontend_dom_race_bound_xss_and_cleanup(self):
        module = Path(__file__).resolve().parents[1] / "jizaihou/bridges/ui_assets/plugins/trainer.js"
        script = r'''
import assert from 'node:assert/strict';
import {pathToFileURL} from 'node:url';
class Element {
  constructor(tag) { this.tagName = tag; this.children = []; this.dataset = {}; this.value = ''; this.checked = false; this._text = ''; }
  set textContent(value) { this._text = String(value); this.children = []; }
  get textContent() { return this._text + this.children.map(n => n.textContent).join(''); }
  append(...nodes) { for (const n of nodes) { n.parent = this; this.children.push(n); } }
  prepend(...nodes) { for (const n of nodes) n.parent = this; this.children.unshift(...nodes); }
  replaceChildren(...nodes) { this.children = []; this._text = ''; this.append(...nodes); }
  setAttribute(key, value) { assert.notEqual(key, 'style'); this[key] = value; }
  get firstElementChild() { return this.children[0]; }
  remove() { this.parent.children.splice(this.parent.children.indexOf(this), 1); }
}
globalThis.document = {createElement: tag => { assert.notEqual(tag, 'img'); return new Element(tag); }};
globalThis.location = {search: '?popout=memory-watch&watch=w1&target=native%3A123'};
const {activate} = await import(pathToFileURL(process.argv[2]).href);
const panels = new Map(), popouts = new Map(), listeners = [], offs = [], targetListeners = new Set(), calls = [];
const malicious = '<img src=x onerror=alert(1)>', sid = 'native:123';
let currentTarget = sid, resolveHistory, mode = 'panel', targetOff = 0, opened;
const record = {watch_id: 'w1', target: sid, paths: [malicious], poll_count: 0};
const tick = (sequence, status = 'increased') => ({kind: 'watch_tick', watch_id: 'w1', target: sid, ts: sequence,
  sequence, changed_count: status === 'unchanged' ? 0 : 1,
  changes: [{path: malicious, after: malicious, before: 1, delta: 2, status}], current: {[malicious]: malicious}});
const ctx = {
  registerPanel: (id, spec) => panels.set(id, spec), registerPopout: (id, spec) => popouts.set(id, spec),
  target: {get: () => currentTarget, set: value => { currentTarget = value; targetListeners.forEach(fn => fn(value)); },
    onChange: fn => { targetListeners.add(fn); return () => { targetOff++; targetListeners.delete(fn); }; }},
  openPopout: (id, params) => { opened = {id, params}; },
  subscribeSSE: (topic, fn) => { assert.equal(topic, 'trainer'); calls.push('subscribe'); listeners.push(fn);
    const off = {count: 0}; offs.push(off); return () => off.count++; },
  api: async (path, options) => {
    calls.push(path);
    if (path.includes('/slots')) return {slots: [{slot_id: sid, app_name: malicious, slot_type: 'native'}]};
    if (path.includes('/processes')) return {processes: [{pid: 123, name: malicious, titles: [malicious], attached: false}]};
    if (path.endsWith('/scan')) return {candidates: [{path: malicious, value: malicious}]};
    if (path.endsWith('/watches/poll')) return tick(9);
    if (path.includes('/watches?id=')) {
      if (mode === 'delayed') return new Promise(resolve => { resolveHistory = resolve; });
      return {...record, history: [tick(1)]};
    }
    if (path.endsWith('/watches')) return options ? record : {watches: [record]};
    throw new Error('unexpected API ' + path);
  }
};
activate(ctx);
const flush = async () => { for (let i = 0; i < 4; i++) await new Promise(resolve => setImmediate(resolve)); };
const all = root => [root, ...root.children.flatMap(all)];
const button = (root, title) => all(root).find(n => n.tagName === 'button' && n.textContent === title);
const panel = new Element('main'), disposePanel = panels.get('trainer').mount(ctx, panel);
await flush();
assert(panel.textContent.includes('READ-ONLY')); assert(panel.textContent.includes(malicious));
const scanSection = panel.children.find(n => n.textContent.includes('Step 2'));
const numeric = all(scanSection).find(n => n.tagName === 'input'); numeric.value = '10';
await button(panel, '首次扫描').onclick();
button(panel, '加入监视').onclick();
assert.equal(all(panel).find(n => n.tagName === 'textarea').value, malicious);
await button(panel, '启动后台监视').onclick();
currentTarget = 'different';
await button(panel, '弹出监控窗 ↗').onclick();
assert.deepEqual(opened, {id: 'memory-watch', params: {watch: 'w1', target: sid}});
const originalApi = ctx.api, bodies = [];
ctx.api = async (path, options) => {
  if (path.endsWith('/slots')) return {slots: [{slot_id:'peer', slot_type:'jrp', inspect_only:true,
    jrp:{version:'1.1', access_mode:'inspect_only', methods:['jrp.inspect','jrp.scan_first','jrp.scan_next']},
    capabilities:['inspect','scan_first','scan_next']}]};
  if (path.endsWith('/scan')) {
    bodies.push(JSON.parse(options.body));
    return {candidates:[{path:'hp', value:1, last_value:0}, {path:'live', value:true, previous:false, last_value:1}]};
  }
  if (path.endsWith('/inspect')) {
    bodies.push(JSON.parse(options.body));
    return {results:{hp:{value:0,rev:1}},errors:{bad:'missing'}};
  }
  return originalApi(path,options);
};
ctx.target.set('peer'); await flush();
assert(panel.textContent.includes('JRP/1.1 · 对端只读 · 当前只读'));
for (const title of ['读取路径树','启动后台监视','执行差分','重置']) assert(button(panel,title).disabled);
const advanced = name => all(scanSection).find(n=>n.tagName==='label' && n._text.startsWith(name)).children[0];
const history = () => all(scanSection).find(n=>n.tagName==='tbody').children.map(row=>row.children[2].textContent);
await button(panel,'首次扫描').onclick();
assert.equal(bodies.at(-1).max_results,200);
assert.deepEqual(history(),['—','—']);
await button(panel,'已变化').onclick();
assert.deepEqual(history(),['0','false']);
advanced('首扫候选').value='201';
await button(panel,'首次扫描').onclick(); assert.equal(bodies.length,2);
advanced('首扫候选').value='2';
all(scanSection).find(n=>n['aria-label']==='值类型').value='f64';
advanced('浮点容差').value='0.001';
await button(panel,'首次扫描').onclick();
assert.equal(bodies.at(-1).max_results,2); assert.equal(bodies.at(-1).tolerance,0.001);
assert(scanSection.textContent.includes('可能已截断'));
all(panel).find(n=>n.tagName==='textarea').value='hp\nbad\nhp';
await button(panel,'读取当前值').onclick();
assert.deepEqual(bodies.at(-1),{target:'peer',paths:['hp','bad']});
assert(panel.textContent.includes('missing'));
ctx.target.set(''); await flush(); assert(!panel.textContent.includes('missing'));
ctx.api = originalApi;
disposePanel(); assert.equal(targetOff, 1); assert.equal(offs[0].count, 1);
mode = 'delayed'; calls.length = 0;
const host = new Element('main'), dispose = popouts.get('memory-watch').mount(ctx, host);
await flush();
assert.equal(calls[0], 'subscribe');
const receive = listeners.at(-1), rows = all(host).find(n => n.tagName === 'tbody');
receive(tick(2)); receive(tick(3));
resolveHistory({...record, history: [tick(1), tick(2)]}); await flush();
assert.equal(rows.children.length, 3); assert(rows.textContent.includes(malicious));
receive({...tick(4), watch_id: 'other'}); assert.equal(rows.children.length, 3);
for (let i = 4; i <= 205; i++) receive(tick(i, 'unchanged'));
assert.equal(rows.children.length, 200); assert(rows.firstElementChild.textContent.includes('6 / w1'));
const controls = host.children[0], inputs = all(controls).filter(n => n.tagName === 'input');
inputs[0].checked = true; inputs[0].onchange(); assert(rows.children.every(n => n.hidden));
receive(tick(206)); assert.equal(rows.children.filter(n => !n.hidden).length, 1);
const pause = button(host, '暂停'); pause.onclick({currentTarget: pause});
const previous = rows.textContent; receive(tick(207)); assert.equal(rows.textContent, previous);
pause.onclick({currentTarget: pause});
button(host, '清屏').onclick(); assert.equal(rows.children.length, 0);
receive(tick(208)); assert.equal(rows.children.length, 1);
receive({kind: 'watch_closed', watch_id: 'w1'}); assert(host.textContent.includes('已关闭'));
dispose(); assert.equal(offs[1].count, 1); receive(tick(209)); assert.equal(rows.children.length, 1);
const early = popouts.get('memory-watch').mount(ctx, new Element('main')); early(); await flush();
assert.equal(offs[2].count, 1);
// A close arriving during history fetch must remain terminal after backfill.
const closedHost = new Element('main'), closeDispose = popouts.get('memory-watch').mount(ctx, closedHost);
await flush(); listeners.at(-1)(tick(2)); listeners.at(-1)({kind: 'watch_closed', watch_id: 'w1'});
resolveHistory({...record, history: [tick(1)]}); await flush();
assert(closedHost.textContent.includes('已关闭')); closeDispose();
'''
        result = subprocess.run([shutil.which("node"), "--input-type=module", "-", str(module)], input=script,
                                text=True, encoding="utf-8", capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)


if __name__ == "__main__":
    unittest.main()
