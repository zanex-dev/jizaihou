import unittest
from tempfile import TemporaryDirectory
from unittest.mock import patch

from jizaihou.engine import JizaiEngine
from jizaihou.cdp_connections import ConnectionOwner
from jizaihou.core.contracts import ActionIntent
from test_cdp_connections import StubSocket,wait_open


class WithEngine:
    def setUp(self):
        temp=TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.e=JizaiEngine(home=temp.name, load_plugins=False,cdp_reuse=True)
        self.addCleanup(self.e.close)
        self.m=self.e.cdp_connections
        self.owner=ConnectionOwner()
        self.sock=StubSocket()
        self.m._factory=lambda *a,**kw:self.sock
        self.m._resolve=lambda port:self.sock.ws_url

    def mount(self):
        self.cid=self.m.connect(self.owner,1234)['connection_id']
        wait_open(self.m,self.owner)
        pages=self.m.pages(self.owner,self.cid)
        with self.e.cdp_scope(self.owner):
            return [self.e.mount_cdp_page(self.cid,row['target_ref'],name)
                    for row,name in zip(pages,['one','two'])]

    def execute(self,op='evaluate_js',target='one',**params):
        return self.e.execute(ActionIntent('check','cdp',op,target,params or {'expression':'ok'}))


class EngineTests(WithEngine,unittest.TestCase):
    def test_shared(self):
        self.mount()
        with self.e.cdp_scope(self.owner),patch('socket.create_connection',side_effect=AssertionError):
            self.assertEqual(self.execute().output['result']['value'],'s-a')
            self.assertTrue(self.execute('dispatch_click',x=1,y=2).ok)
            self.assertTrue(self.execute('insert_text',text='x').ok)
            self.assertTrue(self.execute('get_compact_ax_tree').ok)
            self.assertEqual(self.execute(target='two').output['result']['value'],'s-b')
            self.assertFalse(self.execute(expression='bad').ok)
            self.assertTrue(self.e.close_target('one')['ok'])
            self.assertTrue(self.execute(target='two').ok)
            self.assertTrue(self.e.verify_audit()['ok'])

    def test_discovery_passive(self):
        with patch.object(self.e.cdp_scanner,'scan',return_value=[]) as scan:
            self.e.discover_cdp_targets()
            self.assertFalse(scan.call_args.kwargs['allow_browser_ws'])

    def test_unknown(self):
        self.mount()
        def lost(*a,**kw):
            self.sock.close()
            raise ConnectionError("connection closed")
        with self.e.cdp_scope(self.owner),patch.object(self.sock,'call',side_effect=lost) as call:
            r=self.execute('dispatch_click',x=1,y=2)
            self.assertFalse(r.ok)
            self.assertEqual(call.call_count,1)
            self.assertEqual(r.output['execution_state'],'outcome_unknown')
            self.assertFalse(r.output['fallback_allowed'])
