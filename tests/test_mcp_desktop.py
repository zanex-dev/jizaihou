"""Desktop MCP permissions, without host input."""

import unittest
from unittest.mock import Mock, patch

from jizaihou.bridges.mcp_stdio import JizaiMcpServer
from jizaihou.cli import main


class DesktopMcpTests(unittest.TestCase):
    def setUp(self):
        self.engine = Mock()
        self.engine.execute.return_value.to_dict.return_value = {"ok": True}
        self.server = JizaiMcpServer(self.engine, desktop_only=True)

    def call(self, tool, **arguments):
        return self.server.handle_request({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": tool, "arguments": arguments},
        })

    def test_surface_and_cli(self):
        reads = set(JizaiMcpServer(self.engine, read_only=True).tool_names)
        self.assertEqual(set(self.server.tool_names),
                         reads | {"jizai_act", "jizai_visual_act", "jizai_demo_compile"})
        self.assertIn("jizai_trainer_attach", JizaiMcpServer(self.engine).tool_names)
        with patch.object(JizaiMcpServer, "serve_stdio", autospec=True) as serve:
            self.assertEqual(main(["mcp-desktop"], engine=self.engine), 0)
            self.assertEqual(serve.call_args.args[0].tool_names, self.server.tool_names)

    def test_no_indirect_state_or_cdp_writes(self):
        for op in ("state_mutate", "state_freeze", "state_trace_start", "cdp_eval", "speculative_batch"):
            with self.subTest(op=op):
                self.assertIn("error", self.call("jizai_act", domain="desktop", operation=op))
        self.assertIn("error", self.call("jizai_act", domain="reality", operation="invoke"))
        self.assertIn("error", self.call("jizai_visual_act", mode="watch_start", hwnd=1))
        self.assertIn("error", self.call("jizai_demo_compile", session_id="s", name="a", domain="reality"))
        self.assertIn("error", self.call("jizai_trainer_attach", pid=123))
        self.engine.execute.assert_not_called()
        self.engine.compile_demo_session.assert_not_called()

    def test_scope_follows_operation_into_macro(self):
        for name, args, op in (
            ("jizai_observe", {"hwnd": 1}, "snapshot"),
            ("jizai_act", {"domain": "desktop", "operation": "invoke", "params": {"hwnd": 1}}, "invoke"),
            ("jizai_visual_act", {"hwnd": 1}, "visual_rule"),
            ("jizai_state_inspect", {"target": "example"}, "state_inspect"),
        ):
            with self.subTest(name=name):
                self.assertIn("result", self.call(name, **args))
                scope = self.engine.execute.call_args.kwargs["scope"]
                self.assertEqual(scope.allowed_operations, (op,))
