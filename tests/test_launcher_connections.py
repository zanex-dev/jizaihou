from unittest.mock import patch
import unittest

import test_web_ui_launcher as http_test
from test_cdp_connections import wait_open
from test_managed_cdp_engine import WithEngine
from jizaihou.bridges.web_ui import JizaiWebWorkbench
from jizaihou.bridges.web_ui_launcher import register_launcher_plugin
from jizaihou.bridges.web_ui_trainer_write import register_trainer_write_plugin


def workbench(engine):
    with patch("jizaihou.bridges.web_ui._BUILTIN_UI_PLUGINS", ()):
        ui=JizaiWebWorkbench(engine, token="admin",read_only_token="reader")
    with patch.object(ui,"plugins_disabled",False):
        register_trainer_write_plugin(ui)
        register_launcher_plugin(ui)
    ui.start()
    return ui


class Launcher(WithEngine, unittest.TestCase):
    call=http_test.LauncherTests.call
    arm=http_test.LauncherTests.arm

    def setUp(self):
        super().setUp()
        self.ui=workbench(self.e)
        self.addCleanup(self.ui.stop)

    def test_connect_and_arm(self):
        url="launcher/cdp/"
        command=url+"connection"
        body=dict(action="connect",port=1234)
        self.assertEqual(self.call(command,body,reader=True)[0],403)
        self.assertEqual(self.call(command,dict(body,port=True))[0],400)
        self.assertEqual(self.call(command,dict(body,owner="no"))[0],400)
        code, pending=self.call(command,body)
        self.assertEqual(code,200,pending)
        self.assertEqual(pending['state'],'pending')
        wait_open(self.m,self.ui.cdp_owner)
        cid=pending['connection_id']
        self.assertEqual(self.call(command,body)[1]['connection_id'],cid)
        self.assertNotIn(cid,str(self.call(url+'status',reader=True)))
        self.assertEqual(self.call(command,dict(action='keepalive',connection_id=cid,hold_s=5))[0],503)
        target=self.call(url+'targets')[1]['targets'][0]
        self.assertNotIn('ws_url',target)
        bind=dict(connection_id=cid,target_ref=target['target_ref'],slot_id='test')
        self.assertEqual(self.call(url+'mount',bind)[0],200)
        op=dict(target='test',expression='ok',confirm='test')
        self.assertEqual(self.call(url+'eval',op)[0],409)
        token=self.arm('test')
        self.assertEqual(self.call(url+'eval',op,arm=token)[0],200)
        self.assertEqual(self.call(command,dict(action='disconnect',connection_id='stale'))[0],409)
        self.assertEqual(self.call(command,dict(action='disconnect',connection_id=cid))[0],200)
        self.assertNotEqual(self.call(url+'eval',op,arm=token)[0],200)

    def test_stop(self):
        self.m.connect(self.ui.cdp_owner,1234)
        wait_open(self.m,self.ui.cdp_owner)
        self.ui.stop()
        self.assertFalse(self.sock.connected)
