"""Exercise the opted-in CLI and workbench against a real loopback run bridge."""
from contextlib import redirect_stderr, redirect_stdout
import io
import json
import os
import socket
import time
import unittest
from unittest.mock import patch

from jizaihou.bridges.web_ui import JizaiWebWorkbench
from jizaihou.bridges.web_ui_runs import register_runs_plugin
from jizaihou.cli import main
from jizaihou.protocol.jrp_subscription import JrpRunSubscription
from test_jrp_keepalive import start_server
import test_web_ui_runs as http


class WatchCli(unittest.TestCase):
    def setUp(self):
        start_server(self)
        self.args = ["run", "watch", "--endpoint", self.server.endpoint, "--run-id", "job",
                     "--json", "--hold-s", "45"]

    def test_held_watch_and_release(self):
        self.bridge.update("job", state="finished", kind="finished")
        with patch.dict(os.environ, JIZAIHOU_JRP_TOKEN="fixture-secret"), \
             patch("socket.create_connection", wraps=socket.create_connection) as opened, \
             redirect_stdout(io.StringIO()) as output:
            code = main(self.args + ["--after-epoch", "old", "--after-seq", "0"], engine=self.engine)
        self.assertEqual(code, 0)
        self.assertIn("resync_required", output.getvalue())
        self.assertNotIn("fixture-secret", output.getvalue())
        self.assertFalse(self.manager._tasks)
        self.assertEqual(opened.call_count, 1)

    def test_terminal_tail_after_server_exit(self):
        sub = JrpRunSubscription(self.server.endpoint, "job", auth_token="fixture-secret")
        self.addCleanup(sub.close)
        self.bridge.update("job", state="running")
        self.bridge.update("job", state="finished", kind="finished")
        with sub._condition:
            self.assertTrue(sub._condition.wait_for(lambda: bool(sub.terminal_event), 2))
        self.server.stop()
        sub._reader.join(2)
        with patch("jizaihou.protocol.jrp_subscription.JrpRunSubscription", return_value=sub), \
             redirect_stdout(io.StringIO()) as out, redirect_stderr(io.StringIO()) as err:
            self.assertEqual(main(self.args, engine=self.engine), 0, err.getvalue())
        states = [json.loads(line)["state"] for line in out.getvalue().splitlines() if line.startswith("{")]
        self.assertEqual(states, ["running", "finished"])
        self.assertFalse(self.manager._tasks)

    def test_source_exits_immediately_after_terminal_snapshot(self):
        self.bridge.update("job", state="finished", kind="finished")
        request = JrpRunSubscription._request
        methods = []
        def stop_after_snapshot(sub, method, params, timeout):
            methods.append(method)
            result = request(sub, method, params, timeout)
            self.server.stop()
            sub._reader.join(2)
            return result
        with patch.dict(os.environ, JIZAIHOU_JRP_TOKEN="fixture-secret"), \
             patch.object(JrpRunSubscription, "_request", stop_after_snapshot), \
             redirect_stdout(io.StringIO()) as out, redirect_stderr(io.StringIO()) as err:
            self.assertEqual(main(self.args, engine=self.engine), 0, err.getvalue())
        self.assertEqual(methods, ["jrp.snapshot"])
        self.assertIn("finished", out.getvalue())
        self.assertFalse(self.manager._tasks)

    def test_terminal_push_while_resync_source_exits(self):
        request = JrpRunSubscription._request
        def stop_during_resync(sub, method, params, timeout):
            if method == "jrp.snapshot" and sub._listening and not sub.terminal_event:
                self.bridge.update("job", state="finished", kind="finished")
                with sub._condition:
                    self.assertTrue(sub._condition.wait_for(lambda: bool(sub.terminal_event), 2))
                self.server.stop()
                sub._reader.join(2)
            return request(sub, method, params, timeout)
        with patch.dict(os.environ, JIZAIHOU_JRP_TOKEN="fixture-secret"), \
             patch.object(JrpRunSubscription, "_request", stop_during_resync), \
             redirect_stdout(io.StringIO()) as out, redirect_stderr(io.StringIO()) as err:
            args = self.args + ["--after-epoch", "old", "--after-seq", "0"]
            self.assertEqual(main(args, engine=self.engine), 0, err.getvalue())
        self.assertIn("resync_required", out.getvalue())
        self.assertIn("finished", out.getvalue())
        self.assertFalse(self.manager._tasks)

    def test_resume_finished_after_another_job_advanced(self):
        self.bridge.update("job", state="finished", kind="finished")
        cursor = self.bridge.snapshot("job")["cursor"]
        self.bridge.create("other", target_id="other", cwd=".")
        args = self.args + ["--after-epoch", cursor["epoch"], "--after-seq", str(cursor["seq"])]
        with patch.dict(os.environ, JIZAIHOU_JRP_TOKEN="fixture-secret"), \
             patch.object(JrpRunSubscription, "next_event", side_effect=AssertionError("wait for finished job")), \
             redirect_stdout(io.StringIO()) as out:
            self.assertEqual(main(args, engine=self.engine), 0)
        self.assertIn("finished", out.getvalue())
        self.assertFalse(self.manager._tasks)

    def test_missing_policy_does_not_dial(self):
        self.engine.kernel.commands.unregister("connection.keepalive.plan")
        with patch("socket.create_connection", side_effect=AssertionError), redirect_stderr(io.StringIO()) as err:
            self.assertNotEqual(main(self.args, engine=self.engine), 0)
        self.assertIn("connection_keepalive", err.getvalue())


class _WatchWorkbench(unittest.TestCase):
    call = http.RunsTests.call
    cdp_reuse = False

    def setUp(self):
        start_server(self, cdp_reuse=self.cdp_reuse)
        with patch("jizaihou.bridges.web_ui._BUILTIN_UI_PLUGINS", ()):
            self.ui = JizaiWebWorkbench(self.engine, token="admin", read_only_token="reader")
        with patch.object(self.ui, "plugins_disabled", False):
            register_runs_plugin(self.ui)
        self.ui.start()
        self.addCleanup(self.ui.stop)
        self.start = dict(action="connect", endpoint=self.server.endpoint, run_id="job",
                          auth_token="fixture-secret", hold_s=3600)

    def open(self):
        code, data = self.call("connection", self.start)
        self.assertEqual(code, 200, data)
        self.assertEqual(data["state"], "connected")
        self.assertEqual(data["remaining_s"], 3600)
        self.assertNotIn("fixture-secret", json.dumps(data))
        self.assertNotIn(self.server.endpoint, json.dumps(data))
        return data["connection_id"]


class SharedWatchUi(_WatchWorkbench):
    cdp_reuse = True

    def test_manual_disconnect_keeps_run_alive(self):
        cid = self.open()
        status, data = self.call("connection", dict(action="disconnect", connection_id=cid))
        self.assertEqual(status, 200, data)
        self.assertEqual(data["state"], "closed")
        self.assertFalse(self.manager._tasks)
        self.bridge.update("job", state="running", progress="still running")
        self.open()

    def test_finished_before_attach_releases_immediately(self):
        self.bridge.update("job", state="finished", kind="finished")
        status, data = self.call("connection", self.start)
        self.assertEqual(status, 200, data)
        self.assertEqual(data["events"][0]["snapshot"]["state"], "finished")
        self.assertEqual(data["state"], "closed")
        self.assertFalse(self.manager._tasks)

    def test_resume_finished_after_another_job_advanced(self):
        self.bridge.update("job", state="finished", kind="finished")
        cursor = self.bridge.snapshot("job")["cursor"]
        self.bridge.create("other", target_id="other", cwd=".")
        status, data = self.call("connection", self.start | dict(after_epoch=cursor["epoch"], after_seq=cursor["seq"]))
        self.assertEqual(status, 200, data)
        self.assertEqual(data["state"], "closed")
        self.assertEqual(data["events"][0]["snapshot"]["state"], "finished")
        self.assertFalse(self.manager._tasks)


class WatchUi(_WatchWorkbench):
    def test_single_owner_admin_cursor_and_close(self):
        self.assertEqual(self.call("connection", self.start, reader=True)[0], 403)
        self.assertEqual(self.call("connection", reader=True)[0], 403)
        self.assertEqual(self.call("connection")[1]["state"], "closed")
        cid = self.open()
        self.assertEqual(self.call("connection")[1]["run_id"], "job")
        self.assertEqual(self.call("connection", self.start)[0], 409)
        self.assertEqual(self.call("connection", dict(action="disconnect", connection_id="wrong"))[0], 409)
        self.bridge.update("job", progress="fixture-secret", state="running")
        end = time.monotonic() + 2
        while time.monotonic() < end:
            result = self.call("connection", dict(action="events", connection_id=cid))[1]
            if result.get("events"):
                break
            time.sleep(.01)
        self.assertNotIn("fixture-secret", json.dumps(result))
        self.assertEqual(result["events"][0]["cursor"]["seq"], 2)
        self.now = 31
        self.manager.tick()
        self.assertIsNotNone(self.call("connection")[1]["rtt_ms"])
        op = dict(action="keepalive", connection_id=cid)
        self.assertIsNone(self.call("connection", op | {"hold_s":0})[1]["remaining_s"])
        self.assertEqual(self.call("connection", op | {"hold_s":45})[1]["remaining_s"], 45)
        self.now += 45
        self.manager.tick()
        self.assertEqual(self.call("connection")[1]["reason"], "expired")
        self.assertEqual(self.call("connection", dict(action="events", connection_id=cid))[0], 409)
        self.open()
        self.ui.stop()
        self.assertFalse(self.manager._tasks)

    def test_invalid_fields_no_listener_no_leak(self):
        for fields in ({"endpoint":"example.invalid:1"}, {"hold_s":True}, {"hold_s":-1}, {"hold_s":0},
                       {"auth_token":[]}, {"run_id":"../job"}, {"other":True}, {"after_seq":2}):
            with self.subTest(fields=fields):
                self.assertEqual(self.call("connection", self.start | fields)[0], 400)
        self.assertEqual(self.call("connection?x=y", self.start)[0], 400)
        self.assertEqual(self.call("connection", self.start | {"auth_token":"wrong"})[0], 503)
        self.assertFalse(self.manager._tasks)
        self.engine.kernel.commands.unregister("connection.keepalive.plan")
        self.assertEqual(self.call("connection", self.start)[0], 503)

    def test_terminal_event_auto_releases(self):
        cid = self.open()
        self.bridge.update("job", state="finished", kind="finished")
        end = time.monotonic()+2
        while time.monotonic() < end:
            result = self.call("connection", dict(action="events", connection_id=cid))[1]
            if result.get("events"):
                break
            time.sleep(.01)
        self.assertEqual(result["events"][0]["state"], "finished")
        self.assertEqual(result["state"], "closed")
        self.assertFalse(self.manager._tasks)

    def test_terminal_event_survives_server_exit_before_next_http_pull(self):
        cid = self.open()
        self.bridge.update("job", state="finished", kind="finished")
        end = time.monotonic()+1
        with self.manager._lock:
            stream = next(iter(self.manager._tasks.values())).root
        while not stream._events and time.monotonic() < end:
            time.sleep(.005)
        self.assertTrue(stream._events)
        self.server.stop()
        stream._reader.join(1)
        self.manager.tick()
        self.assertFalse(self.manager._tasks)
        command = dict(action="events", connection_id=cid)
        status, data = self.call("connection", command)
        self.assertEqual(status, 200)
        self.assertEqual(data["state"], "closed")
        self.assertEqual(data["events"][-1]["state"], "finished")
        self.assertEqual(self.call("connection", command)[0], 409)

    def test_return_to_panel_can_collect_unread_tail_once(self):
        cid = self.open()
        stream = next(iter(self.manager._tasks.values())).root
        self.bridge.update("job", state="running")
        self.bridge.update("job", state="finished", kind="finished")
        with stream._condition:
            self.assertTrue(stream._condition.wait_for(lambda: bool(stream.terminal_event), 2))
        self.manager.tick()
        self.assertFalse(self.manager._tasks)
        status, data = self.call("connection")
        self.assertEqual(status, 200, data)
        self.assertIsNone(data["connection_id"])
        self.assertEqual(data.get("pending_connection_id"), cid)
        self.assertEqual(self.call("connection", dict(action="events", connection_id="wrong"))[0], 409)
        command = dict(action="events", connection_id=cid)
        status, data = self.call("connection", command)
        self.assertEqual(status, 200, data)
        self.assertEqual([e["state"] for e in data["events"]], ["running", "finished"])
        self.assertNotIn("pending_connection_id", self.call("connection")[1])
        self.assertEqual(self.call("connection", command)[0], 409)
