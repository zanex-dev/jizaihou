"""Cross-host checks using only public JRP messages and generated adapters."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from jizaihou.bridges.web_ui_trainer import _jrp_summary
from jizaihou.engine import JizaiEngine
from jizaihou.launcher.adapter_emitter import JrpAdapterEmitter
from jizaihou.protocol import JrpLoopbackClient, JrpProtocolError, mount_reality_slot
from jizaihou.state.live_slot import LiveStateSlot, ReadOnlyAddressError


CHECK = Path(__file__).resolve().parents[1] / "tools" / "check_jrp.py"


class InteropTests(unittest.TestCase):
    def setUp(self):
        self.root = {"items": [{"title": "bait"}], "stock": {"bait": 13}, "memo": None}
        self.client = JrpLoopbackClient(timeout=2)

    def emit(self, kind):
        with tempfile.TemporaryDirectory() as tmp:
            return JrpAdapterEmitter().emit(kind, tmp).read_text(encoding="utf-8")

    def check(self, port, *options, success=True):
        result = subprocess.run(
            [sys.executable, "-I", "-B", str(CHECK), str(port), *options],
            env={**os.environ, "JRP_AUTH_TOKEN": "test-interop"}, capture_output=True,
            text=True, encoding="utf-8", timeout=10)
        self.assertNotIn("test-interop", result.stdout + result.stderr)
        self.assertEqual(result.returncode, 0 if success else 1, result.stdout + result.stderr)
        return result.stdout + result.stderr

    def test_native_slot_revision_and_web_capabilities(self):
        with mount_reality_slot(self.root, access_mode="inspect_only", auto_announce=False) as server:
            hello = self.client.handshake(server.endpoint)
            flags = _jrp_summary(hello, None)["capabilities"]
            self.assertEqual((flags["root_kind"], flags["path_mode"], flags["rev_scope"]),
                             ("snapshot", "indexed", "slot"))
            self.root["stock"]["bait"] = 8
            snap = self.client.inspect(server.endpoint)
            self.assertEqual((snap["rev"], snap["value"]["stock"]["bait"]), (hello["rev"], 8))

    def test_standalone_checker_accepts_null_and_never_commits(self):
        with mount_reality_slot(self.root, auth_token="test-interop", auto_announce=False) as server:
            self.check(server.port, "--path", "memo", "--missing", "absent",
                       "--dry-run", "stock.bait", "19")
            self.assertEqual(self.root["stock"]["bait"], 13)
            self.assertIn("memo", self.check(server.port, "--missing", "memo", success=False))

    def test_checker_rejects_incomplete_root_result(self):
        with mount_reality_slot(self.root, access_mode="inspect_only", auto_announce=False) as server:
            with patch.object(server.slot, "inspect", return_value={"path": ".", "rev": 1, "keys": []}):
                self.assertIn("value", self.check(server.port, success=False))
            with patch.object(server.slot, "mutate") as mutate:
                self.assertIn("dry_run", self.check(server.port, "--dry-run", "time", "1", success=False))
                mutate.assert_not_called()

    def test_stable_checker_compares_values_including_json_types(self):
        with mount_reality_slot(self.root, access_mode="inspect_only", auto_announce=False) as server:
            self.check(server.port, "--stable", "--path", "memo", "--missing", "absent")
            original = server.slot.inspect_many

            def inconsistent(paths):
                batch = original(paths)
                batch["values"]["stock.bait"] = True
                return batch

            self.root["stock"]["bait"] = 1
            with patch.object(server.slot, "inspect_many", side_effect=inconsistent):
                self.check(server.port, "--path", "stock.bait")
                self.assertIn("stock.bait", self.check(server.port, "--stable", "--path", "stock.bait",
                                                       success=False))

    def test_stable_checker_cross_checks_snapshot_with_single_and_batch(self):
        class Host:
            items = [{"price": 1}]

            def to_dict(self):
                return {"items": [{"price": True}]}

        with mount_reality_slot(Host(), access_mode="inspect_only", auto_announce=False) as server:
            self.check(server.port, "--path", "items[0].price")
            output = self.check(server.port, "--stable", "--path", "items[0].price", success=False)
            self.assertIn("snapshot", output)
            self.assertIn("items[0].price", output)
        with mount_reality_slot([[None]], access_mode="inspect_only", auto_announce=False) as server:
            self.assertIn("snapshot", self.check(server.port, "--stable", "--path", "[0][0]"))

    def test_python_computed_path_is_evaluated_once_per_read(self):
        class Cart:
            reads = 0

            @property
            def total(self):
                self.reads += 1
                return 1300

        cart = Cart()
        with mount_reality_slot(cart, access_mode="inspect_only", auto_announce=False) as server:
            self.assertEqual(self.client.inspect(server.endpoint, "total")["value"], 1300)
            self.assertEqual(cart.reads, 1)
            batch = self.client.inspect_batch(server.endpoint, ["total", "absent"])
            self.assertEqual(batch["values"], {"total": 1300})
            self.assertEqual(list(batch["errors"]), ["absent"])
            self.assertEqual(cart.reads, 2)

    def test_python_distinguishes_cycles_and_marker_text(self):
        self.root["literal"] = "<circular>"
        with mount_reality_slot(self.root, access_mode="inspect_only", auto_announce=False) as server:
            self.assertFalse(self.client.inspect(server.endpoint).get("truncated"))
            self.root["loop"] = self.root
            self.assertTrue(self.client.inspect(server.endpoint)["truncated"])
            self.assertTrue(self.client.inspect_batch(server.endpoint, ["memo", "."])["truncated"])
            self.assertIn("truncated", self.check(server.port, "--stable", success=False))

    def test_python_revision_and_commit_contract(self):
        with mount_reality_slot(self.root, auth_token="test-interop", auto_announce=False) as server:
            auth = {"auth_token": "test-interop"}
            ep = server.endpoint
            hello = self.client.handshake(ep, **auth)
            caps = _jrp_summary(hello, None)["capabilities"]
            self.assertFalse(caps["expected_rev_required"])
            self.assertEqual(caps["commit_mode"], "none")
            self.assertFalse(self.client.commit(ep, **auth)["committed"])
            for method in ("mutate", "undo", "redo", "commit", "register_entry"):
                for rev in (True, None, "1", -1):
                    with self.subTest(method=method, rev=rev), self.assertRaises(JrpProtocolError) as caught:
                        self.client.call(ep, "jrp." + method, dict(path="stock.bait", value=4, expected_rev=rev),
                                         **auth)
                    self.assertEqual(caught.exception.code, -32002)
            self.assertEqual(self.root["stock"]["bait"], 13)
            registered = self.client.register_entry(ep, {"path": "stock.bait"}, expected_rev=hello["rev"], **auth)
            self.assertEqual(registered["entry"], {"path": "stock.bait"})
        with mount_reality_slot(self.root, auth_token="test-interop", auto_announce=False,
                                commit_hook=lambda root: root["stock"]["bait"]) as server:
            self.assertEqual(self.client.handshake(server.endpoint, **auth)["capabilities"]["commit_mode"], "hook")
            saved = self.client.commit(server.endpoint, **auth)
            self.assertTrue(saved["committed"])
            self.assertEqual(saved["result"], 13)

    def test_checker_checks_handshake_and_preview_contents(self):
        with mount_reality_slot(self.root, auth_token="test-interop", auto_announce=False) as server:
            hello = self.client.handshake(server.endpoint, auth_token="test-interop")
            dispatch = server._dispatch
            with patch.object(server, "_dispatch", side_effect=lambda m, p:
                              hello if m == "jrp.handshake" else dispatch(m, p)):
                hello.pop("capabilities")
                self.assertIn("Unspecified", self.check(server.port))
                hello.pop("slot_id")
                self.assertIn("slot_id", self.check(server.port, success=False))
            invalid = dict(rev=hello["rev"], dry_run=True, diff={"before": 13, "after": 13})
            with patch.object(server.slot, "mutate", return_value=invalid):
                self.assertIn("diff.after", self.check(server.port, "--dry-run", "stock.bait", "19",
                                                       success=False))

    def test_host_history_preserves_native_position_and_uses_normal_guards(self):
        class Document:
            def __init__(self):
                self._edits = ["a"]
                self._position = 0
                self.count = 0

            @property
            def text(self):
                return self._edits[self._position]

            @text.setter
            def text(self, value):
                self._edits.append(value)
                self._position += 1

            def to_dict(self):
                return {"text": self.text, "saved": self._position == 0}

        calls = []

        def history(doc, action):
            calls.append(action)
            doc._position += -1 if action == "undo" else 1
            return True

        editor = Document()
        ns = {}
        exec(self.emit("python_embed"), ns)
        auth = {"auth_token": "test-interop"}
        with ns["attach_jizaihou_slot"](editor, history_hooks={"text": history}, allow_writes=True,
                                        auto_announce=False, **auth) as server:
            ep = server.endpoint
            self.client.mutate(ep, path="text", value="b", dry_run=True, **auth)
            self.assertFalse(self.client.undo(ep, **auth)["undone"])
            self.client.mutate(ep, path="text", value="b", **auth)
            with self.assertRaises(JrpProtocolError) as stale:
                self.client.undo(ep, expected_rev=1, **auth)
            self.assertEqual(stale.exception.code, -32002)
            self.assertEqual(calls, [])
            undo = self.client.undo(ep, expected_rev=2, **auth)
            self.assertEqual(undo["diff"]["after"], {"text": "a", "saved": True})
            redo = self.client.redo(ep, expected_rev=3, **auth)
            self.assertEqual(redo["diff"]["after"], {"text": "b", "saved": False})
            self.assertEqual(editor._edits, ["a", "b"])
            self.client.mutate(ep, path="count", value=1, **auth)
            self.client.undo(ep, **auth)
            self.assertEqual(editor.count, 0)
            self.assertEqual(calls, ["undo", "redo"])

    def test_host_history_refusal_and_drift_leave_the_current_edit_alone(self):
        root, calls = {"body": "a"}, []

        def refuse(document, action):
            calls.append(action)
            return False

        slot = LiveStateSlot("test", root, history_hooks={"body": refuse})
        slot.mutate(path="body", value="b")
        root["body"] = "local edit"
        with self.assertRaises(ReadOnlyAddressError):
            slot.undo()
        self.assertEqual((root["body"], calls), ("local edit", []))
        root["body"] = "b"
        with self.assertRaises(ReadOnlyAddressError):
            slot.undo()
        self.assertEqual((root["body"], calls), ("b", ["undo"]))
        self.assertEqual((slot.rev, slot.can_undo, slot.can_redo), (2, True, False))

    def test_host_history_checks_result_and_invalidates_uncertain_writes(self):
        for mode in ("raise", "wrong value", "missing return", "changed then refused"):
            def broken(document, action):
                document["body"] = "c"
                if mode == "raise":
                    raise RuntimeError("editor failure")
                if mode == "missing return":
                    return None
                return mode == "wrong value"

            with self.subTest(mode=mode):
                slot = LiveStateSlot("test", {"body": "a"}, history_hooks={"body": broken})
                slot.mutate(path="body", value="b")
                with self.assertLogs("jizaihou.state.live_slot", "ERROR"), self.assertRaises(RuntimeError):
                    slot.undo()
                self.assertEqual((slot.rev, slot.can_redo), (3, False))
                self.assertEqual(slot.root["body"], "c")

    def node(self, explicit_root=True, setup=""):
        source = self.emit("node_preload")
        if explicit_root:
            public = dict(self.root, _internal=7)
            source = "globalThis.__JIZAIHOU_ROOT__ = " + json.dumps(public) + ";\n" + setup + "\n" + source
            source = source.replace("const ALLOW_WRITES = false;", "const ALLOW_WRITES = true;")
        source += """
server.ref();
setTimeout(() => process.exit(1), 15000).unref();
"""
        proc = self.enterContext(subprocess.Popen(
            ["node", "--input-type=module", "-"], stdin=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, encoding="utf-8", env={**os.environ, "JIZAIHOU_AUTH_TOKEN": "test-interop"}))
        self.addCleanup(proc.terminate)
        proc.stdin.write(source)
        proc.stdin.close()
        line = proc.stderr.readline().strip()
        self.assertRegex(line, r"^JRP/1\.1 listening on 127\.0\.0\.1:[0-9]+$")
        return int(line.rsplit(":", 1)[1])

    @unittest.skipUnless(shutil.which("node"), "Node unavailable")
    def test_node_getters_are_not_implicit_null_or_implicitly_executed(self):
        port = self.node(setup="""
const data = globalThis.__JIZAIHOU_ROOT__;
data.calls = 0;
Object.defineProperty(data, "total", {enumerable: true, get() { this.calls++; return 1300; }});
""")
        ep = f"127.0.0.1:{port}"
        snap = self.client.inspect(ep)
        self.assertNotIn("total", snap["value"])
        self.assertIsNone(snap["value"]["memo"])
        self.assertTrue(snap["truncated"])
        self.assertEqual(self.client.inspect(ep, "calls")["value"], 0)
        batch = self.client.inspect_batch(ep, [".", "total"])
        self.assertTrue(batch["truncated"])
        self.assertNotIn("total", batch["values"]["."])
        self.assertEqual(batch["values"]["total"], 1300)
        self.assertEqual(self.client.inspect(ep, "calls")["value"], 1)
        self.assertIn("truncated", self.check(port, "--stable", "--path", "total", success=False))

    @unittest.skipUnless(shutil.which("node"), "Node unavailable")
    def test_node_approved_root_getter_updates_with_data(self):
        port = self.node(setup="""
globalThis.__JIZAIHOU_SNAPSHOT_GETTERS__ = ["total"];
Object.defineProperty(globalThis.__JIZAIHOU_ROOT__, "total", {
  enumerable: true, get() { return this.stock.bait * 100; }
});
""")
        ep = f"127.0.0.1:{port}"
        for total in (1300, 1900):
            batch = self.client.inspect_batch(ep, [".", "total"])
            self.assertFalse(batch.get("truncated"))
            self.assertEqual((batch["values"]["."]["total"], batch["values"]["total"]), (total, total))
            self.check(port, "--stable", "--path", "total")
            if total == 1300:
                self.client.mutate(ep, path="stock.bait", value=19, expected_rev=0, auth_token="test-interop")

    @unittest.skipUnless(shutil.which("node"), "Node unavailable")
    def test_node_root_getter_permission_stays_local_and_handles_failure(self):
        port = self.node(setup="""
globalThis.__JIZAIHOU_SNAPSHOT_GETTERS__ = ["total"];
const data = globalThis.__JIZAIHOU_ROOT__;
data.calls = 0;
Object.defineProperty(data.stock, "total", {enumerable: true, get() { data.calls++; return 7; }});
Object.defineProperty(data, "total", {enumerable: true, get() { throw Error("no price"); }});
""")
        ep = f"127.0.0.1:{port}"
        batch = self.client.inspect_batch(ep, [".", "total", "memo"])
        self.assertTrue(batch["truncated"])
        self.assertNotIn("total", batch["values"]["."])
        self.assertNotIn("total", batch["values"]["."]["stock"])
        self.assertEqual(list(batch["errors"]), ["total"])
        self.assertIsNone(batch["values"]["memo"])
        self.assertEqual(self.client.inspect(ep, "calls")["value"], 0)

    @unittest.skipUnless(shutil.which("node"), "Node unavailable")
    def test_node_global_root_stays_a_key_summary(self):
        ep = f"127.0.0.1:{self.node(False)}"
        self.assertEqual(self.client.handshake(ep)["capabilities"]["root_kind"], "keys")
        result = self.client.inspect(ep)
        self.assertIsInstance(result["value"], list)
        self.assertEqual(result["value"], result["keys"])

    @unittest.skipUnless(shutil.which("node"), "Node unavailable")
    def test_node_explicit_root_and_indexed_path(self):
        port = self.node()
        ep = f"127.0.0.1:{port}"
        self.assertEqual(self.client.inspect(ep)["value"], self.root)
        batch = self.client.inspect_batch(ep, ["items[0].title", "memo", "absent"])
        self.assertEqual(batch["values"], {"items[0].title": "bait", "memo": None})
        self.assertEqual(list(batch["errors"]), ["absent"])
        with self.assertRaises(JrpProtocolError) as error:
            self.client.inspect(ep, "items[1]")
        self.assertEqual(error.exception.code, -32003)
        self.check(port, "--path", "items[0].title", "--missing", "absent",
                   "--dry-run", "stock.bait", "19")

    @unittest.skipUnless(shutil.which("node"), "Node unavailable")
    def test_node_indexed_mutate_diff_and_undo(self):
        ep = f"127.0.0.1:{self.node()}"
        rev = self.client.handshake(ep)["rev"]
        path = "items[0].title"
        for preview in (True, False):
            change = self.client.mutate(ep, path=path, value="fish", dry_run=preview,
                                        expected_rev=rev, auth_token="test-interop")
            self.assertEqual(change["diff"], {"before": "bait", "after": "fish"})
            self.assertEqual(change["old_value"], "bait")
            self.assertEqual(self.client.inspect(ep, path)["value"], "bait" if preview else "fish")
        self.client.undo(ep, expected_rev=change["rev"], auth_token="test-interop")
        self.assertEqual(self.client.inspect(ep, path)["value"], "bait")

    @unittest.skipUnless(shutil.which("node"), "Node unavailable")
    def test_node_can_still_assign_a_new_key(self):
        ep = f"127.0.0.1:{self.node()}"
        change = self.client.mutate(ep, path="stock.fish", value=3, expected_rev=0, auth_token="test-interop")
        self.assertEqual(change["diff"], {"before": None, "after": 3})
        self.assertEqual(self.client.inspect(ep, "stock.fish")["value"], 3)
        auth = {"auth_token": "test-interop"}
        undo = self.client.undo(ep, expected_rev=change["rev"], **auth)
        with self.assertRaises(JrpProtocolError) as missing:
            self.client.inspect(ep, "stock.fish")
        self.assertEqual(missing.exception.code, -32003)
        redo = self.client.redo(ep, expected_rev=undo["rev"], **auth)
        self.assertEqual(self.client.inspect(ep, "stock.fish")["value"], 3)
        added = self.client.mutate(ep, path="items[1]", value=4, expected_rev=redo["rev"], **auth)
        self.client.undo(ep, expected_rev=added["rev"], **auth)
        self.assertEqual(self.client.inspect(ep, "items")["value"], self.root["items"])

    @unittest.skipUnless(shutil.which("node"), "Node unavailable")
    def test_node_read_limits_are_visible_and_independent_of_envelope(self):
        self.root["items"] = list(range(150))
        self.root["nested"] = {"a": {"b": {"c": {"d": {"e": {"f": 42}}}}}}
        port = self.node()
        ep = f"127.0.0.1:{port}"
        snap = self.client.inspect(ep)
        self.assertTrue(snap["truncated"])
        self.assertEqual(len(snap["value"]["items"]), 128)
        batch = self.client.inspect_batch(ep, [".", "items[149]"])
        self.assertTrue(batch["truncated"])
        self.assertEqual(batch["values"]["."], snap["value"])
        self.assertEqual(batch["values"]["items[149]"], 149)
        self.assertFalse(self.client.inspect(ep, "items[149]").get("truncated"))
        self.assertIn("truncated", self.check(port))
        self.assertIn("truncated", self.check(port, "--stable", success=False))
        with tempfile.TemporaryDirectory() as tmp, JizaiEngine(home=tmp, load_plugins=False) as engine:
            sample = engine.watch_diff(ep, ["items", "absent"], endpoint=ep)
            self.assertTrue(sample["truncated"])
            self.assertEqual(sample["rev"], snap["rev"])
            self.assertEqual(sample["changes"][1]["status"], "error")
            self.assertFalse(engine.watch_diff(ep, ["items[149]"], endpoint=ep).get("truncated"))

    @unittest.skipUnless(shutil.which("node"), "Node unavailable")
    def test_node_cli_history_with_explicit_revision(self):
        ep = f"127.0.0.1:{self.node()}"
        caps = self.client.handshake(ep)["capabilities"]
        self.assertTrue(caps["expected_rev_required"])
        self.assertEqual(caps["commit_mode"], "none")
        self.client.mutate(ep, path="stock.bait", value=19, expected_rev=0, auth_token="test-interop")
        with tempfile.TemporaryDirectory() as tmp:
            for action, rev, field, expected in (("undo", 1, "undone", True), ("redo", 2, "redone", True),
                                                  ("commit", 3, "committed", False)):
                cli = subprocess.run([sys.executable, "-B", "-m", "jizaihou.cli", "--home", tmp, "trainer", action,
                                      "--endpoint", ep, "--auth-token", "test-interop", "--expected-rev", str(rev)],
                                     text=True, encoding="utf-8", capture_output=True, timeout=10)
                self.assertEqual(cli.returncode, 0, cli.stderr + cli.stdout)
                self.assertIs(json.loads(cli.stdout)["output"][field], expected)
        self.client.register_entry(ep, {"path": "stock.bait"}, expected_rev=3, auth_token="test-interop")

    def test_blender_summary_and_diff(self):
        scene = SimpleNamespace(name="Farm", bait=13)
        ns = {}
        with patch.dict(sys.modules, bpy=SimpleNamespace(context=SimpleNamespace(scene=scene))):
            exec(self.emit("blender_addon"), ns)
        ns.update(_run_on_main_thread=lambda fn: fn(), ALLOW_WRITES=True, AUTH_TOKEN="test-interop")
        dispatch = ns["_dispatch"]
        self.assertTrue(dispatch("jrp.handshake", {})["capabilities"]["expected_rev_required"])
        self.assertFalse(dispatch("jrp.commit", dict(expected_rev=0, auth_token="test-interop"))["committed"])
        self.assertEqual(dispatch("jrp.inspect", {})["value"], "Farm")
        self.assertEqual(dispatch("jrp.inspect_batch", {"paths": [".", "bait"]})["values"],
                         {".": "Farm", "bait": 13})
        change = dispatch("jrp.mutate", dict(path="bait", value=19, expected_rev=0, auth_token="test-interop"))
        self.assertEqual(change["diff"], {"before": 13, "after": 19})

    def test_godot_emitted_contract(self):
        source = self.emit("godot_autoload")
        self.assertIn('"root_kind": "scene", "path_mode": "dotted", "rev_scope": "slot"', source)
        self.assertIn('"diff": {"before": old_val, "after": new_val}', source)
        self.assertIn('"expected_rev_required": true', source)
        self.assertIn('"committed": false', source)
        self.assertIn("_server.get_local_port()", source)
