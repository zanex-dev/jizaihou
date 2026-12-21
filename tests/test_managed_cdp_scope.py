import unittest
from jizaihou.cdp_connections import ConnectionOwner
from test_managed_cdp_engine import WithEngine


class Isolation(WithEngine,unittest.TestCase):
    def test_bound_action_does_not_publish_endpoints_or_manage_browser(self):
        from unittest.mock import patch
        self.mount()
        with self.e.cdp_scope(self.owner), patch.object(self.e.kernel.storage, "record_receipt") as record:
            self.assertTrue(self.execute().ok)
            recorded = record.call_args.args[0]
            self.assertEqual(recorded.target, "one")
            self.assertNotIn("ws://", str(recorded.params))
            before = len(self.sock.log)
            self.assertFalse(self.execute("cdp_call", method="Target.getTargets").ok)
            self.assertEqual(len(self.sock.log), before)

    def test_cross_task(self):
        a,b=self.mount()
        other=ConnectionOwner()
        with self.e.cdp_scope(other):
            self.assertFalse(self.execute().ok)
            self.assertIsNone(self.e.cdp_slot('one'))
            with self.assertRaises(PermissionError):
                a.inspect('x')
            self.assertFalse(self.e.close_target('one')['ok'])
        with self.e.cdp_scope(self.owner):
            self.assertIs(self.e.cdp_slot('one'),a)
            self.assertFalse(self.execute(ws_url=self.sock.ws_url,expression='ok').ok)
            self.assertIs(self.e.cdp_slot('two'),b)
        self.m.disconnect(self.owner,self.cid)
        with self.e.cdp_scope(self.owner):
            self.assertIsNone(self.e.cdp_slot('one'))
            self.assertFalse(self.execute().ok)

    def test_tainted_and_duplicate(self):
        from jizaihou.core.contracts import ActionIntent
        self.mount()
        with self.e.cdp_scope(self.owner):
            result=self.e.execute(ActionIntent('bad','cdp','evaluate_js','one',
                                                {'expression':'ok'},taint_tags=('external',)))
            self.assertFalse(result.ok)
            page=self.m.pages(self.owner,self.cid)[0]
            with self.assertRaises(ValueError):
                self.e.mount_cdp_page(self.cid,page['target_ref'],'one')
