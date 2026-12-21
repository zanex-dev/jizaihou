import unittest
from unittest.mock import patch
from test_managed_cdp_engine import WithEngine
from jizaihou.cli import build_parser, main


class Host(WithEngine,unittest.TestCase):
    def test_optin(self):
        p=build_parser()
        for command in ['mcp','ui','daemon']:
            self.assertFalse(p.parse_args([command]).cdp_reuse)
            self.assertTrue(p.parse_args([command,'--cdp-reuse']).cdp_reuse)

    def test_combined_owner(self):
        from jizaihou.bridges.web_ui import JizaiWebWorkbench
        instances=[]
        def create(*args,**kwargs):
            instances.append(JizaiWebWorkbench(*args,**kwargs))
            return instances[-1]
        with patch.dict('os.environ',JIZAIHOU_DISABLE_PLUGINS='0'), \
             patch('jizaihou.bridges.web_ui.JizaiWebWorkbench',side_effect=create), \
             patch('jizaihou.bridges.mcp_stdio.JizaiMcpServer.serve_stdio',autospec=True) as serve, \
             patch('sys.stderr'):
            main(['ui','--no-browser','--with-mcp','--cdp-reuse'],engine=self.e)
            self.assertIs(serve.call_args.args[0].cdp_owner,instances[-1].cdp_owner)
            main(['ui','--no-browser','--with-mcp','--cdp-reuse','--mcp-read-only'],engine=self.e)
            self.assertIsNot(serve.call_args.args[0].cdp_owner,instances[-1].cdp_owner)
