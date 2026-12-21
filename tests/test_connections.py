"""Exercise an injected transport independently of browser and application protocols."""
import ast
from pathlib import Path
from types import SimpleNamespace
import unittest

from jizaihou.connections import ConnectionManager, ConnectionOwner
from jizaihou.core.kernel import CommandRegistry, HookBus


class Transport:
    def __init__(self):
        self.probes = []
        self.last_response = None
        self.closed = False
        self.result = 'ok'

    def poll_open(self):
        return not self.closed

    def probe(self, timeout_s):
        self.probes.append(timeout_s)
        return self.result

    def close(self):
        self.closed = True


class Connections(unittest.TestCase):
    def setUp(self):
        self.kernel = SimpleNamespace(commands=CommandRegistry(), hooks=HookBus())
        self.now = 0
        self.m = ConnectionManager(self.kernel, clock=lambda: self.now, background=False)
        self.addCleanup(self.m.close)
        self.a, self.b = ConnectionOwner(), ConnectionOwner()
        self.transport = Transport()

    def enable(self):
        def plan(*, quiet_s, busy, misses):
            return dict(action='wait' if busy or quiet_s < 10 else 'probe', after_s=0, timeout_s=3)
        self.kernel.commands.register('connection.keepalive.plan', plan)

    def test_policy_injection_and_unload(self):
        with self.assertRaises(LookupError):
            self.m.attach(self.a, self.transport, hold_s=50)
        self.assertFalse(self.transport.closed)
        self.assertEqual(self.m.status(self.a)['state'], 'closed')
        cid = self.m.attach(self.a, self.transport)['connection_id']
        with self.assertRaises(PermissionError):
            self.m.set_hold(self.b, cid, 10)
        with self.assertRaises(ValueError):
            self.m.attach(self.b, self.transport)
        self.enable()
        self.m.set_hold(self.a, cid, 50)
        self.now = 15
        self.transport.last_response = 15
        self.m.tick()
        self.assertEqual(self.transport.probes, [])
        self.now = 25
        self.m.tick()
        self.assertEqual(self.transport.probes, [3])
        self.kernel.commands.unregister('connection.keepalive.plan')
        self.now = 40
        self.m.tick()
        self.assertIsNone(self.m.status(self.a)['remaining_s'])
        self.assertFalse(self.transport.closed)
        self.now = 50
        self.m.tick()
        self.assertTrue(self.transport.closed)
        self.assertEqual(self.transport.probes, [3])

    def test_lifetime_fault_isolation_and_cap(self):
        self.enable()
        other = Transport()
        self.m.attach(self.a, self.transport, hold_s=60)
        self.m.attach(self.b, other, hold_s=21)
        def fault(timeout):
            raise OSError('remote ended')
        self.transport.probe = fault
        self.now = 20
        self.m.tick()
        self.assertEqual(self.m.status(self.a)['state'], 'closed')
        self.assertEqual(other.probes, [1])
        self.now = 21
        self.m.tick()
        self.assertEqual(self.m.status(self.b)['reason'], 'expired')

    def test_busy_and_bad_response(self):
        self.enable()
        self.m.attach(self.a, self.transport, hold_s=300)
        self.now = 15
        self.transport.result = "busy"
        self.m.tick()
        self.assertEqual(self.m.status(self.a)["state"], "connected")
        self.transport.result = "unexpected"
        self.m.tick()
        self.assertTrue(self.transport.closed)

    def test_inflight_activity_and_timeout(self):
        self.enable()
        cid = self.m.attach(self.a, self.transport, hold_s=60)['connection_id']
        with self.assertRaises(PermissionError), self.m.use(self.b, cid):
            self.fail('borrowed')
        with self.m.use(self.a, cid) as transport:
            self.now = 20
            self.m.tick()
            self.assertEqual(self.transport.probes, [])
            transport.last_response = 20
        def response_during_probe(timeout):
            self.transport.last_response = 35
            return 'timeout'
        self.transport.probe = response_during_probe
        self.now = 35
        self.m.tick()
        self.assertEqual(self.m.status(self.a)['state'], 'connected')
        self.now = 60
        with self.assertRaises(ValueError), self.m.use(self.a, cid):
            self.fail('expired')
        self.m.tick()
        self.assertTrue(self.transport.closed)

    def test_generic_layer_has_no_protocol_import(self):
        file = Path(__file__).parents[1]/'jizaihou/connections.py'
        tree = ast.parse(file.read_text(encoding='utf-8'))
        imports = [n.module or '' for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)]
        imports.extend(a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names)
        self.assertFalse(any(name.startswith(('jizaihou.', 'jizai_keepalive')) for name in imports))
        self.assertNotRegex(file.read_text(encoding='utf-8'), r'(?i)\b(cdp|jrp|websocket|chrome)\b')
