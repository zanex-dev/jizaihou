"""Browser commands with a local test transport only."""
import json
import unittest
from unittest.mock import Mock, patch

from jizaihou.bridges.mcp_stdio import JizaiMcpServer
from test_cdp_connections import StubSocket, wait_open
from test_launcher_connections import workbench
from test_managed_cdp_engine import WithEngine
from test_managed_cdp_mcp import tool
import test_web_ui_launcher as web


class BrowserActions(WithEngine, unittest.TestCase):
    call = web.LauncherTests.call

    def setUp(self):
        super().setUp()
        self.server = JizaiMcpServer(self.e, cdp_owner=self.owner)
        self.mount()
        self.refs = self.m.pages(self.owner, self.cid)
        self.ref = self.refs[0]["target_ref"]

    def browser(self, action, **params):
        return tool(self.server, "trainer_attach", action=action, connection_id=self.cid, **params)

    def test_browser_skill_is_opt_in_and_never_reconnects(self):
        def status(**opts):
            return tool(self.server, "cdp_targets", status_only=True, **opts)

        before = len(self.sock.log)
        self.assertIsNone(status(include_skill=True)["browser_skill"])
        commands = self.e.kernel.commands
        commands.register("connection.keepalive.plan", lambda **kw: dict(action="wait", after_s=30, timeout_s=0))
        self.assertNotIn("browser_skill", status())
        guide = Mock(return_value="guide")
        commands.register("connection.keepalive.browser_skill", guide)
        self.assertFalse(status()["keepalive_active"])
        guide.assert_not_called()
        self.browser("cdp_keepalive", hold_s=60)
        reply = status(include_skill=True)
        self.assertEqual(reply["browser_skill"], "guide")
        guide.assert_called_once_with()
        self.assertTrue(reply["keepalive_active"])
        self.assertEqual(reply["connection_id"], self.cid)
        self.browser("cdp_keepalive", hold_s=0)
        self.assertFalse(status()["keepalive_active"])
        commands.unregister("connection.keepalive.browser_skill")
        self.assertIsNone(status(include_skill=True)["browser_skill"])
        self.assertEqual(len(self.sock.log), before)

    def test_browser_skill_status_requires_managed_scope(self):
        for args in (dict(include_skill=True), dict(status_only=True, include_skill="yes"),
                     dict(status_only=True, include_skill=True, connection_id=self.cid)):
            with self.subTest(args=args), self.assertRaises(RuntimeError):
                tool(self.server, "cdp_targets", **args)
        for server in (JizaiMcpServer(self.e, read_only=True), JizaiMcpServer(self.e, desktop_only=True)):
            with self.assertRaises(RuntimeError):
                tool(server, "cdp_targets", status_only=True, include_skill=True)

    def test_open_background_window_activate_close_and_rebind(self):
        original = self.sock.call
        def respond(method, params=None, **kw):
            result = original(method, params, **kw)
            if method == "Target.createTarget":
                return {"targetId": "new"}
            if method == "Target.closeTarget":
                return {"success": True}
            return result

        with patch.object(self.sock, "call", side_effect=respond):
            reply = self.browser("cdp_open", url="https://example.test/", new_window=True, background=True)
            self.assertEqual(self.sock.log[-1], ("Target.createTarget", {
                "url": "https://example.test/", "newWindow": True, "background": True}, None))
            ref = reply["target_ref"]
            self.assertNotEqual(ref, "new")
            self.browser("mount_cdp", target_ref=ref, slot_id="extra")
            self.browser("cdp_activate", target_ref=ref)
            self.assertEqual(self.sock.log[-1], ("Target.activateTarget", {"targetId": "new"}, None))
            self.browser("cdp_close", target_ref=self.ref)
            self.assertEqual(self.sock.log[-1], ("Target.closeTarget", {"targetId": "a"}, None))
            self.assertNotIn("one", self.e._browser_slots[self.owner])
            with self.assertRaises(RuntimeError):
                self.browser("cdp_activate", target_ref=self.ref)
            with self.e.cdp_scope(self.owner):
                self.assertIsNone(self.e.cdp_slot("one"))
                self.assertTrue(self.execute(target="two").ok)
                self.assertTrue(self.execute(target="extra").ok)
                self.assertFalse(self.execute("cdp_call", target="extra", method="Target.createTarget").ok)
            self.browser("cdp_close", target_ref=ref)
            reopened = self.browser("cdp_open")
            self.browser("mount_cdp", target_ref=reopened["target_ref"], slot_id="one")
            with self.e.cdp_scope(self.owner):
                self.assertTrue(self.execute().ok)
            self.assertTrue(self.e.verify_audit()["ok"])

    def test_initialize_advertises_browser_actions_only_to_managed_clients(self):
        request = {"id": 1, "method": "initialize"}
        def instructions(server):
            return server.handle_request(request)["result"]["instructions"]

        guidance = instructions(self.server)
        for word in ("cdp_open", "cdp_activate", "cdp_close", "selector", "SelectionItem"):
            self.assertIn(word, guidance)
        for server in (JizaiMcpServer(self.e, read_only=True), JizaiMcpServer(self.e, desktop_only=True)):
            self.assertNotIn("cdp_open", instructions(server))

    def test_management_is_scoped_and_rejects_untrusted_arguments(self):
        spec = self.server._specs["jizai_trainer_attach"].input_schema["properties"]
        self.assertIn("cdp_open", spec["action"]["enum"])
        self.assertIn("background", spec)
        before = len(self.sock.log)
        for opts in ({"url":"javascript:alert(1)"}, {"url":"file:///private"},
                     {"url":"https://a:b@example.test/"}, {"url":"http://"},
                     {"background":"false"}, {"new_window":1}, {"targetId":"a"}):
            with self.subTest(opts=opts), self.assertRaises(RuntimeError):
                self.browser("cdp_open", **opts)
        for server in (JizaiMcpServer(self.e), JizaiMcpServer(self.e, read_only=True),
                       JizaiMcpServer(self.e, desktop_only=True)):
            with self.assertRaises(RuntimeError):
                tool(server, "trainer_attach", action="cdp_close", connection_id=self.cid, target_ref=self.ref)
        with self.assertRaises(RuntimeError):
            self.browser("cdp_close", target_ref="a")
        self.assertEqual(len(self.sock.log), before)

    def test_rejected_close_preserves_binding(self):
        with patch.object(self.sock, "call", return_value={"success":False}), self.assertRaises(RuntimeError):
            self.browser("cdp_close", target_ref=self.ref)
        with self.e.cdp_scope(self.owner):
            self.assertTrue(self.execute().ok)

    def test_lost_reply_is_unknown_and_not_replayed(self):
        def lost(*args, **kwargs):
            self.sock.close()
            raise ConnectionError("lost")
        with patch.object(self.sock, "call", side_effect=lost) as send:
            result = self.browser("cdp_open", url="about:blank")
        self.assertEqual(send.call_count, 1)
        self.assertFalse(result["ok"])
        self.assertEqual(result["execution_state"], "outcome_unknown")
        self.assertFalse(result["retryable"])

    def test_web_browser_requires_admin_and_current_connection(self):
        self.ui = workbench(self.e)
        self.addCleanup(self.ui.stop)
        body = dict(action="cdp_open", connection_id=self.cid, url="about:blank")
        self.assertEqual(self.call("launcher/cdp/page", body, reader=True)[0], 403)
        self.assertEqual(self.call("launcher/cdp/page", body)[0], 409)
        self.m.disconnect(self.owner, self.cid)
        self.sock = StubSocket()
        cid = self.m.connect(self.ui.cdp_owner, 1234)["connection_id"]
        wait_open(self.m, self.ui.cdp_owner)
        with patch.object(self.sock, "call", return_value={"targetId":"demo"}):
            status, result = self.call("launcher/cdp/page", dict(body, connection_id=cid))
        self.assertEqual(status, 200)
        self.assertIn("target_ref", result)
        page = dict(connection_id=cid, target_ref=result["target_ref"])
        with patch.object(self.sock, "call", return_value={"success":True}) as send:
            for action in ("cdp_activate", "cdp_close"):
                self.assertEqual(self.call("launcher/cdp/page", dict(page, action=action))[0], 200)
            self.assertEqual(self.call("launcher/cdp/page", dict(page, action="cdp_close"))[0], 400)
            self.assertEqual([x.args[0] for x in send.call_args_list],
                             ["Target.activateTarget", "Target.closeTarget"])

    def test_hidden_coordinate_click_is_stopped_before_input(self):
        with self.e.cdp_scope(self.owner), patch.object(self.sock, "call",
                return_value={"result":{"value":True}}) as send:
            result = self.execute("dispatch_click", x=10, y=20)
            self.assertFalse(result.ok)
            self.assertIn("selector", result.error)
            self.assertFalse(result.output["fallback_allowed"])
            self.assertEqual(send.call_count, 1)
            self.assertEqual(send.call_args.args[0], "Runtime.evaluate")
            send.reset_mock()
            result = self.execute("cdp_call", method="Input.dispatchMouseEvent",
                                  params={"type":"mousePressed", "x":10, "y":20})
            self.assertFalse(result.ok)
            self.assertEqual(send.call_count, 1)
            self.assertEqual(send.call_args.args[0], "Runtime.evaluate")

    def test_invalid_css_action_never_sends_input(self):
        with self.e.cdp_scope(self.owner), patch.object(self.sock, "call") as send:
            for op, args in (("dispatch_click", {"selector":""}),
                             ("dispatch_click", {"selector":"button", "button":"right"}),
                             ("insert_text", {"selector":"input"}),
                             ("insert_text", {"selector":"input", "text":None})):
                with self.subTest(op=op, args=args):
                    result = self.execute(op, **args)
                    self.assertFalse(result.ok)
                    self.assertFalse(result.output["fallback_allowed"])
            send.assert_not_called()

    def test_css_actions_use_one_dom_call_without_mouse_fallback(self):
        with self.e.cdp_scope(self.owner), patch.object(self.sock, "call",
                return_value={"result":{"value":{"ok":True}}}) as send:
            for operation in ("dispatch_click", "insert_text"):
                send.reset_mock()
                selector = 'input[name="a"]'
                opts = {"text":'a"\n\\b'} if operation == "insert_text" else {"x":30, "y":32}
                self.assertTrue(self.execute(operation, selector=selector, **opts).ok)
                self.assertEqual(send.call_count, 1)
                method, args = send.call_args.args
                self.assertEqual(method, "Runtime.evaluate")
                self.assertIn(json.dumps(selector), args["expression"])
                if "text" in opts:
                    self.assertIn(json.dumps(opts["text"]), args["expression"])
            send.return_value = {"result":{"value":{"ok":False, "error":"ambiguous_selector"}}}
            result = self.execute("dispatch_click", selector="button", x=10, y=2)
            self.assertFalse(result.ok)
            self.assertIn("ambiguous_selector", result.error)
            self.assertEqual(send.call_count, 2)
