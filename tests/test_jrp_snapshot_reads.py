"""Read-only JRP hosts can participate in Tier 0 inspection without implementing batch RPC."""
from contextlib import contextmanager
import json
import tempfile
import unittest
from unittest.mock import patch

from jizaihou.core.contracts import ActionIntent
from jizaihou.engine import JizaiEngine
from jizaihou.protocol import JrpLoopbackClient, JrpProtocolError, mount_reality_slot


class SnapshotReadTests(unittest.TestCase):
    def setUp(self):
        home = self.enterContext(tempfile.TemporaryDirectory())
        self.engine = self.enterContext(JizaiEngine(home=home, load_plugins=False))
        self.root = {"items": [{"name": "鱼饵", "price": 13}], "memo": None, "active": True}
        self.host = self.enterContext(mount_reality_slot(self.root, access_mode="inspect_only",
                                                        auto_announce=False, auth_token="local-fixture"))
        self.peer = dict(endpoint=self.host.endpoint, auth_token="local-fixture")
        # Build the fixture without priming the engine with the unmodified server's capabilities.
        self.hello = JrpLoopbackClient().handshake(**self.peer)
        self.hello.update(methods=["jrp.handshake", "jrp.inspect"],
                          capabilities={"root_kind": "snapshot", "path_mode": "root", "rev_scope": "publish"})
        self.reads = 0
        original = self.host._dispatch

        def dispatch(method, params):
            if method == "jrp.handshake":
                return self.hello
            if method == "jrp.inspect":
                if params.get("path") != ".":
                    raise ValueError("Only . is available")
                self.reads += 1
                return {**original(method, params), "rev": self.reads}
            raise AssertionError(method)

        self.dispatch = dispatch

    @contextmanager
    def only_root(self):
        with patch("jizaihou.protocol.jrp.JRP_METHODS", frozenset(self.hello["methods"])), \
             patch.object(self.host, "_dispatch", side_effect=self.dispatch):
            yield

    def test_single_and_batch_read_one_snapshot_preserving_null_and_errors(self):
        with self.only_root():
            with self.assertRaises(JrpProtocolError) as caught:
                self.engine.jrp_client.inspect(**self.peer, path="items[0].name")
            self.assertEqual(caught.exception.code, -32602)
            single = self.engine.execute(ActionIntent("s", "reality", "state_inspect", "farm",
                                                     params={**self.peer, "path": "items[0].name"}))
            self.assertTrue(single.ok, single.error)
            self.assertEqual((single.output["value"], single.output["rev"]), ("鱼饵", 1))
            paths = [".", "items[0].price", "memo", "items[9]", "items[-1]", "items.count", "_hidden"]
            diff = self.engine.watch_diff("farm", paths, **self.peer)
            self.assertEqual(self.reads, 2)
            self.assertEqual(diff["rev"], 2)
            self.assertEqual(diff["current"], {".": self.root, "items[0].price": 13, "memo": None})
            self.assertEqual([row["status"] for row in diff["changes"]], ["unchanged"] * 3 + ["error"] * 4)
            self.root["items"][0]["price"] = 19
            changed = self.engine.watch_diff("farm", paths, **self.peer)
            self.assertEqual(changed["changes"][1]["delta"], 6)
            self.assertEqual(self.reads, 3)

    def test_monitor_negotiates_once_and_only_calls_advertised_methods(self):
        with self.only_root(), patch.object(self.engine.jrp_client, "call",
                                            wraps=self.engine.jrp_client.call) as calls:
            for n in range(3):
                self.root["active"] = n
                tick = self.engine.watch_diff("farm", ["active", "memo"], **self.peer)
                self.assertEqual(tick["current"]["active"], n)
            self.assertEqual([c.args[1] for c in calls.call_args_list], ["jrp.handshake"] + ["jrp.inspect"] * 3)
            self.hello["capabilities"]["path_mode"] = "indexed"
            self.engine.jrp_client.handshake(**self.peer)
            with self.assertRaisesRegex(RuntimeError, "-32601"):
                self.engine.watch_diff("farm", ["active"], **self.peer)

    def test_expired_read_mode_is_renegotiated(self):
        with self.only_root():
            self.engine.watch_diff("farm", ["active"], **self.peer)
        with patch("jizaihou.protocol.jrp.time.monotonic", return_value=10**12):
            tick = self.engine.watch_diff("farm", ["active"], **self.peer)
        self.assertNotIn("read_source", tick)
        self.assertTrue(tick["current"]["active"])

    def test_authenticated_root_is_not_read_after_refusal(self):
        with self.only_root(), self.assertRaisesRegex(RuntimeError, "-32001"):
            self.engine.watch_diff("farm", ["memo"], endpoint=self.host.endpoint)
        self.assertEqual(self.reads, 0)

    def test_other_hosts_do_not_expand_a_read(self):
        with self.only_root():
            for kind, mode in (("keys", "root"), ("scene", "root"), ("snapshot", "indexed")):
                self.hello["capabilities"].update(root_kind=kind, path_mode=mode)
                self.engine.jrp_client.handshake(**self.peer)
                result = self.engine.execute(ActionIntent("n", "reality", "state_inspect", "farm",
                                                           params={**self.peer, "path": "memo"}))
                self.assertFalse(result.ok)
            self.assertEqual(self.reads, 0)

    def test_incomplete_publication_preserves_last_complete_baseline(self):
        with self.only_root():
            self.engine.watch_diff("farm", ["items[0].price"], **self.peer)
            self.root["items"][0]["price"] = 15
            self.root["cycle"] = self.root
            partial = self.engine.watch_diff("farm", ["items[0].price"], **self.peer)
            self.assertTrue(partial["truncated"])
            del self.root["cycle"]
            self.root["items"][0]["price"] = 19
            next_tick = self.engine.watch_diff("farm", ["items[0].price"], **self.peer)
            self.assertEqual(next_tick["changes"][0]["delta"], 6)

    def test_native_batch_and_single_have_no_penalty_after_handshake(self):
        self.engine.jrp_client.handshake(**self.peer)
        with patch.object(self.engine.jrp_client, "call", wraps=self.engine.jrp_client.call) as calls:
            self.engine.watch_diff("farm", ["memo"], **self.peer)
            result = self.engine.execute(ActionIntent("n", "reality", "state_inspect", "farm",
                                                       params={**self.peer, "path": "active"}))
            self.assertTrue(result.ok)
            self.assertEqual([c.args[1] for c in calls.call_args_list], ["jrp.inspect_batch", "jrp.inspect"])

    def test_invalid_publication_is_not_silently_treated_as_null(self):
        with self.only_root():
            for invalid in ({"path": ".", "rev": 1}, {"path": "other", "rev": 1, "value": {}},
                            {"path": ".", "rev": True, "value": {}},
                            {"path": ".", "rev": 1, "truncated": "false", "value": {}}):
                with self.subTest(invalid=invalid), patch.object(self.engine.jrp_client, "inspect", return_value=invalid):
                    with self.assertRaisesRegex(RuntimeError, "Invalid root snapshot"):
                        self.engine.watch_diff("farm", ["memo"], **self.peer)

    def test_mismatched_or_incomplete_wire_reply_cannot_confirm_a_write(self):
        good = {"jsonrpc": "2.0", "id": 1, "result": {"committed": True, "rev": 1}}
        with patch("jizaihou.protocol.jrp.socket.create_connection") as connect:
            stream = connect.return_value.__enter__.return_value.makefile.return_value.__enter__.return_value
            for reply in ({**good, "id": 2}, {**good, "id": True}, {**good, "jsonrpc": "1.0"},
                          {"jsonrpc": "2.0", "id": 1}, {"result": good["result"]}, {**good, "error": None}):
                with self.subTest(reply=reply), self.assertRaises(JrpProtocolError):
                    stream.readline.return_value = (json.dumps(reply) + "\n").encode()
                    JrpLoopbackClient().commit(**self.peer)
            stream.readline.return_value = json.dumps(good).encode()
            with self.assertRaises(JrpProtocolError):
                JrpLoopbackClient().commit(**self.peer)

    def test_cached_watch_does_not_mix_endpoints_or_erase_good_values_on_error(self):
        with mount_reality_slot({"x": 1}, access_mode="inspect_only", auto_announce=False) as a, \
             mount_reality_slot({"x": 2}, access_mode="inspect_only", auto_announce=False) as b:
            self.engine.watch_diff("farm", ["x"], endpoint=a.endpoint)
            second = self.engine.watch_diff("farm", ["x"], endpoint=b.endpoint)
            self.assertFalse(second["has_baseline"])
            del a.slot.root["x"]
            self.assertEqual(self.engine.watch_diff("farm", ["x"], endpoint=a.endpoint)["changes"][0]["status"],
                             "error")
            a.slot.root["x"] = 6
            change = self.engine.watch_diff("farm", ["x"], endpoint=a.endpoint)["changes"][0]
            self.assertEqual((change["before"], change["delta"]), (1, 5))

    def test_watch_reports_json_boolean_change_and_ignores_incomplete_samples(self):
        paths = ["active", "items"]
        self.engine.watch_diff("farm", paths, **self.peer)
        self.root["active"] = 1
        self.root["items"][0]["price"] = True
        valid = self.engine.watch_diff("farm", paths, **self.peer)
        self.assertEqual(valid["changes"][0]["status"], "changed")
        valid["current"]["items"][0]["price"] = 1
        self.root["items"][0]["price"] = 1
        again = self.engine.watch_diff("farm", paths, **self.peer)
        self.assertEqual(again["changes"][1]["status"], "changed")
        with patch.object(self.host.slot, "inspect_many", return_value={"rev": 10, "values": {}, "errors": {}}):
            partial = self.engine.watch_diff("farm", paths, **self.peer)
            self.assertEqual([r["status"] for r in partial["changes"]], ["error", "error"])
        self.assertEqual(self.engine.watch_diff("farm", paths, **self.peer)["changed_count"], 0)
