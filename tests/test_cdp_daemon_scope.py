import unittest
import time
from test_managed_cdp_engine import WithEngine
from test_managed_cdp_mcp import tool
from jizaihou.bridges.engine_daemon import DaemonEngineClient,JizaiEngineDaemon
from jizaihou.bridges.mcp_stdio import JizaiMcpServer


class Attached(WithEngine,unittest.TestCase):
    def test_closed_client_can_query_after_an_idle_gap(self):
        from unittest.mock import patch
        with JizaiEngineDaemon(self.e) as daemon:
            with DaemonEngineClient(daemon.url, token=daemon.token) as one, DaemonEngineClient(daemon.url, token=daemon.token) as two:
                s = JizaiMcpServer(one)
                self.assertEqual(tool(s, "cdp_targets", status_only=True)["state"], "closed")
                with patch("jizaihou.bridges.engine_daemon.time.monotonic", return_value=time.monotonic()+360):
                    tool(JizaiMcpServer(two), "cdp_targets", status_only=True)
                self.assertEqual(tool(s, "cdp_targets", status_only=True)["state"], "closed")

    def test_scope(self):
        with JizaiEngineDaemon(self.e) as daemon:
            with DaemonEngineClient(daemon.url,token=daemon.token) as one, DaemonEngineClient(daemon.url,token=daemon.token) as two:
                self.assertTrue(one.cdp_reuse)
                s=JizaiMcpServer(one)
                cid=tool(s,'trainer_attach',action='cdp_connect',port=1234)['connection_id']
                other=JizaiMcpServer(two)
                self.assertEqual(tool(other,'cdp_targets',status_only=True)['state'],'closed')
                with self.assertRaises(RuntimeError):
                    tool(other,'cdp_targets',connection_id=cid)
                with self.assertRaises(RuntimeError):
                    tool(JizaiMcpServer(one,read_only=True),'cdp_targets',connection_id=cid)
                two.close()
                end=time.monotonic()+1
                while time.monotonic()<end:
                    if tool(s,'cdp_targets',status_only=True)['state']=='connected':
                        break
                self.assertEqual(len(tool(s,'cdp_targets',connection_id=cid)['targets']),2)
            self.assertFalse(self.sock.connected)
            self.assertFalse(daemon._mcp_clients)
