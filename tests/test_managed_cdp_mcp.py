import io
import json
import unittest

from test_cdp_connections import wait_open
from test_managed_cdp_engine import WithEngine
from jizaihou.bridges.mcp_stdio import JizaiMcpServer


def tool(s, name, **kwargs):
    resp=s.handle_request(dict(id=1,method="tools/call",params=dict(name="jizai_"+name,arguments=kwargs)))
    if "error" in resp:
        raise RuntimeError(resp["error"]["message"])
    return json.loads(resp["result"]["content"][0]["text"])


class Mcp(WithEngine, unittest.TestCase):
    def test_title_and_mixed_arguments(self):
        from unittest.mock import patch
        s = JizaiMcpServer(self.e)
        cid = tool(s, "trainer_attach", action="cdp_connect", port=1234)["connection_id"]
        wait_open(self.m, s.cdp_owner)
        page = dict(type="page", targetId="a", title="demo token=private123 ws://localhost:1/devtools/browser/id")
        with patch.object(self.sock, "call", return_value={"targetInfos": [page]}):
            targets = tool(s, "cdp_targets", connection_id=cid)
        self.assertNotIn("private123", str(targets))
        self.assertNotIn("ws://", str(targets))
        with patch.object(self.e, "execute", side_effect=AssertionError("stale request was routed")) as run:
            with self.assertRaises(RuntimeError):
                tool(s, "cdp_eval", expression="ok", ws_url=self.sock.ws_url, connection_id=cid)
            run.assert_not_called()

    def test_flow(self):
        s=JizaiMcpServer(self.e)
        self.assertEqual(len(s.tool_names),26)
        cid=tool(s,"trainer_attach",action="cdp_connect",port=1234)["connection_id"]
        wait_open(self.m,s.cdp_owner)
        p=tool(s,"cdp_targets",connection_id=cid)["targets"][0]
        self.assertNotIn("ws_url",p)
        tool(s,"trainer_attach",action="mount_cdp",connection_id=cid,target_ref=p["target_ref"],slot_id="demo")
        self.assertEqual(tool(s,"cdp_eval",slot_id="demo",expression="ok")["result"]["value"],"s-a")
        self.assertTrue(tool(s,"state_inspect",target="demo",path="x")["ok"])
        with self.assertRaises(RuntimeError):
            tool(s,"cdp_eval",slot_id="demo",ws_url=self.sock.ws_url,expression="ok")
        with self.assertRaises(RuntimeError):
            tool(s,"trainer_attach",action="cdp_disconnect",owner='fake',connection_id=cid)
        for options,count in [({},26),({"read_only":True},13),({"desktop_only":True},16)]:
            other=JizaiMcpServer(self.e,**options)
            self.assertEqual(len(other.tool_names),count)
            with self.assertRaises(RuntimeError):
                tool(other,"cdp_targets",connection_id=cid)
            self.assertFalse(tool(other,"state_inspect",target="demo",path="x")["ok"])
        tool(s,"trainer_attach",action="cdp_disconnect",connection_id=cid)
        self.assertFalse(self.sock.connected)

    def test_frames(self):
        self.e.cdp_scanner.scan = lambda **kwargs: self.fail("status initiated discovery")
        msg=json.dumps(dict(id=1,method="tools/call",params={"name":"jizai_cdp_targets","arguments":{"status_only":True}})).encode()
        for frame in [msg+b'\n', b'Content-Length: %d\r\n\r\n'%len(msg)+msg]:
            out=io.BytesIO()
            JizaiMcpServer(self.e).serve_stdio(io.BytesIO(frame),out)
            self.assertIn(b'closed',out.getvalue())
