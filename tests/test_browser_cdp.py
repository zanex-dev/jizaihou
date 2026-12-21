import unittest
from jizaihou.protocol.browser_cdp import BrowserCdp
from jizaihou.protocol.cdp_bridge import CdpProtocolError


class FakeRoot:
    def __init__(self):
        self.events = []
        self.log = []
        self.connected = True
        self.ws_url = 'ws://127.0.0.1:1234/devtools/browser/mock'

    def call(self, method, params=None, *, session_id=None):
        self.log.append((method, params, session_id))
        if method == 'Target.getTargets':
            return {'targetInfos': [dict(targetId=t, type='page', url=u) for t,u in
                        [('a','https://example.test'),('b','about:blank'),('c','devtools://hidden'),
                         ('../fake',''),(True,'')]] + [dict(type='browser',targetId='f')]}
        if method == 'Target.attachToTarget':
            assert params['flatten'] is True
            return {'sessionId':'s-'+params['targetId']}
        if method == 'Runtime.evaluate':
            if params['expression']=='bad':
                return {'exceptionDetails':{'text':'bad'}}
            if 'value_type' in params['expression']:
                return {'result': {'value': {'ok': True, 'value': 42, 'value_type': 'number'}}}
            return {'result':{'value':session_id}}
        return {}

    def drain_events(self):
        events,self.events=self.events,[]
        return events

    def close(self):
        self.connected = False


class Pages(unittest.TestCase):
    def test_closed_page_discards_buffered_events(self):
        root = FakeRoot()
        b = BrowserCdp(root)
        b.list_pages()
        a = b.attach("a")
        root.events = [{"sessionId": "s-a", "method": "event"}]
        a.call("Runtime.enable")
        b.close()
        self.assertEqual(a.drain_events(), [])

    def test_two_pages(self):
        s=FakeRoot()
        b=BrowserCdp(s)
        self.assertEqual([t['targetId'] for t in b.list_pages()],['a','b'])
        with self.assertRaises(ValueError):
            b.attach('c')
        a,other=b.attach('a'),b.attach('b')
        self.assertIs(b.attach('a'),a)
        self.assertEqual(a.evaluate_json('ok'),'s-a')
        with self.assertRaises(CdpProtocolError):
            other.evaluate_json('bad')
        s.events=[dict(method='event',sessionId='s-'+x) for x in 'abb']
        self.assertEqual(len(other.drain_events()),2)
        self.assertEqual(len(a.drain_events()),1)
        a.close()
        a.close()
        self.assertEqual(other.evaluate_json('ok'),'s-b')
        self.assertEqual(sum(m[0]=='Target.detachFromTarget' for m in s.log),1)
        s.events=[dict(method='Target.targetDestroyed',params={'targetId':'b'})]
        with self.assertRaises(CdpProtocolError):
            other.call('Runtime.enable')
        b.close()
        self.assertFalse(s.connected)

    def test_detach_before_new_attachment(self):
        s=FakeRoot()
        b=BrowserCdp(s)
        b.list_pages()
        a=b.attach('a')
        s.events=[dict(method='Target.detachedFromTarget',params={'sessionId':'s-a'})]
        with self.assertRaises(CdpProtocolError):
            a.call('Page.enable')
        b.list_pages()
        current=b.attach('a')
        a.close()
        self.assertTrue(current.connected)
        b.close()
        with self.assertRaises(CdpProtocolError):
            current.call('Page.enable')
