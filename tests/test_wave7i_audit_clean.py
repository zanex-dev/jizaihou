"""Executable regressions for Wave 7I (audit #1e P2 & stdlib-gate cleanups)."""

from __future__ import annotations

import ast
from collections import deque
from concurrent.futures import ThreadPoolExecutor
import io
import json
from pathlib import Path
import socket
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

from jizaihou.bridges.mcp_stdio import JizaiMcpServer
from jizaihou.bridges.shinobu import JizaiShinobuPlugin
from jizaihou.engine import JizaiEngine
from jizaihou.protocol.jrp import JrpSlotServer
from jizaihou.state.live_slot import LiveStateSlot

_PKG_ROOT = Path(__file__).resolve().parents[1] / "jizaihou"


class Wave7IAuditCleanTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.home = Path(self.tmp.name)

    def test_f2_residual_sibling_and_nested_deepcopy_alias_mutations_mark_uncertain(self) -> None:
        class AliasDeepcopyBox:
            def __init__(self, items: list[int]) -> None:
                self.items = items

            def __deepcopy__(self, memo: dict[int, object]) -> AliasDeepcopyBox:
                # Distinct wrapper object aliasing the same inner list.
                return AliasDeepcopyBox(self.items)

            def __eq__(self, other: object) -> bool:
                return isinstance(other, AliasDeepcopyBox) and self.items == other.items

        class MutatingPopDict(dict):
            mode = "clean"

            def pop(self, key, *default):
                if self.mode == "sibling_list":
                    self["sib_list"].append(999)
                    raise RuntimeError("sibling list mutated before pop error")
                if self.mode == "sibling_bool_flip":
                    self["sib_flag"] = True
                    raise RuntimeError("int->bool sibling flip before pop error")
                if self.mode == "nested_alias_target":
                    self[key].items.append(77)
                    raise RuntimeError("nested alias target mutated before pop error")
                if self.mode == "nested_alias_sibling":
                    self["sib_box"].items.append(88)
                    raise RuntimeError("nested alias sibling mutated before pop error")
                if self.mode == "clean":
                    raise RuntimeError("clean rejection")
                return super().pop(key, *default)

        events: list[tuple[str, dict]] = []
        root = MutatingPopDict(
            sib_list=[1, 2],
            sib_flag=1,
            sib_deque=deque([3, 4], maxlen=4),
            sib_set={10},
        )
        slot = LiveStateSlot(
            "f2_residual",
            root,
            audit_callback=lambda act, payload: events.append((act, dict(payload))),
        )
        self.addCleanup(slot.close)

        # 1) Clean failure with provable built-in siblings -> rev unchanged, no uncertain
        slot.mutate(path="clean_target", value={"nested": [1, (2, "a")], "ba": bytearray(b"xy")})
        rev_clean = slot.rev
        root.mode = "clean"
        with self.assertRaises(RuntimeError):
            slot.undo()
        root.mode = "normal"
        self.assertEqual(slot.rev, rev_clean)
        self.assertTrue(slot.can_undo)
        self.assertEqual(events, [])

        # Complete the undo cleanly, then redo to keep stack busy
        self.assertTrue(slot.undo()["ok"])
        self.assertTrue(slot.redo()["ok"])

        # 2) Sibling list mutated in place without changing dict keys -> uncertain
        events.clear()
        rev_before = slot.rev
        root.mode = "sibling_list"
        with self.assertRaises(RuntimeError):
            slot.undo()
        root.mode = "normal"
        self.assertGreater(slot.rev, rev_before)
        self.assertFalse(slot.can_redo)
        self.assertEqual(root["sib_list"], [1, 2, 999])
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0][0], "state_assignment_failed")
        self.assertEqual(events[0][1]["status"], "uncertain")

        # 3) Sibling int 1 flipped to bool True -> type-strict check catches it -> uncertain
        events.clear()
        slot.mutate(path="target_bool", value="x")
        rev_before = slot.rev
        root.mode = "sibling_bool_flip"
        with self.assertRaises(RuntimeError):
            slot.undo()
        root.mode = "normal"
        self.assertGreater(slot.rev, rev_before)
        self.assertFalse(slot.can_redo)
        self.assertEqual(len(events), 1)

        # 4) Custom object with nested __deepcopy__ alias as target -> uncertain
        events.clear()
        box = AliasDeepcopyBox([5])
        slot.mutate(path="target_box", value=box)
        rev_before = slot.rev
        root.mode = "nested_alias_target"
        with self.assertRaises(RuntimeError):
            slot.undo()
        root.mode = "normal"
        self.assertGreater(slot.rev, rev_before)
        self.assertFalse(slot.can_redo)
        self.assertEqual(len(events), 1)

        # 5) Custom object with nested __deepcopy__ alias as sibling -> uncertain
        events.clear()
        root["sib_box"] = AliasDeepcopyBox([6])
        slot.mutate(path="target_after_box", value=123)
        rev_before = slot.rev
        root.mode = "nested_alias_sibling"
        with self.assertRaises(RuntimeError):
            slot.undo()
        root.mode = "normal"
        self.assertGreater(slot.rev, rev_before)
        self.assertFalse(slot.can_redo)
        self.assertEqual(len(events), 1)

    def test_f2_attr_object_clean_refusal_vs_sibling_and_slots_uncertainty(self) -> None:
        class MutatingAttrObj:
            def __init__(self) -> None:
                self.mode = "clean"
                self.sib = [1, 2]

            def __delattr__(self, name: str) -> None:
                if self.mode == "clean":
                    raise PermissionError("clean delattr refusal")
                if self.mode == "mutate_sib":
                    self.sib.append(99)
                    raise RuntimeError("mutated sibling attr before error")
                super().__delattr__(name)

        events: list[tuple[str, dict]] = []
        obj = MutatingAttrObj()
        slot = LiveStateSlot(
            "f2_attr",
            obj,
            audit_callback=lambda act, payload: events.append((act, dict(payload))),
        )
        self.addCleanup(slot.close)

        slot.mutate(path="dyn", value={"k": [1]})
        rev_clean = slot.rev
        with self.assertRaises(PermissionError):
            slot.undo()
        self.assertEqual(slot.rev, rev_clean)
        self.assertTrue(slot.can_undo)
        self.assertEqual(events, [])

        obj.mode = "mutate_sib"
        with self.assertRaises(RuntimeError):
            slot.undo()
        obj.mode = "normal"
        self.assertGreater(slot.rev, rev_clean)
        self.assertFalse(slot.can_redo)
        self.assertEqual(obj.sib, [1, 2, 99])
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0][1]["status"], "uncertain")

        class SlottedRefusalObj:
            __slots__ = ("keep", "dyn")

            def __init__(self) -> None:
                self.keep = 1

            def __delattr__(self, name: str) -> None:
                raise PermissionError("slotted delattr refusal")

        slot_events: list[tuple[str, dict]] = []
        slotted = SlottedRefusalObj()
        slot_s = LiveStateSlot(
            "f2_slotted",
            slotted,
            audit_callback=lambda act, payload: slot_events.append((act, dict(payload))),
        )
        self.addCleanup(slot_s.close)
        slot_s.mutate(path="dyn", value=42)
        rev_s = slot_s.rev
        with self.assertRaises(PermissionError):
            slot_s.undo()
        self.assertGreater(slot_s.rev, rev_s)
        self.assertEqual(len(slot_events), 1)
        self.assertEqual(slot_events[0][1]["status"], "uncertain")

    def test_inflight_refresh_providers_cannot_bypass_engine_close(self) -> None:
        # Phase 1: refresh_providers paused inside listener before acquiring engine locks
        engine = JizaiEngine(home=self.home, load_plugins=False, drivers=[])
        slot = LiveStateSlot("prov_close_race", {"hp": 100})
        self.addCleanup(slot.close)
        slot.set_audit_callback(None)

        entered_refresh = threading.Event()
        release_refresh = threading.Event()
        orig_refresh = engine.refresh_providers

        def slow_refresh() -> None:
            entered_refresh.set()
            self.assertTrue(release_refresh.wait(timeout=3.0))
            return orig_refresh()

        engine.kernel.providers.remove_listener(engine.refresh_providers)
        engine.kernel.providers.add_listener(slow_refresh)

        with ThreadPoolExecutor(max_workers=1) as pool:
            reg_fut = pool.submit(engine.kernel.providers.register, "state_adapter", "prov_close_race", slot)
            self.assertTrue(entered_refresh.wait(timeout=3.0))

            engine.close()
            release_refresh.set()
            reg_fut.result(timeout=3.0)

        self.assertEqual(engine.state_slots, {})
        self.assertEqual(engine.targets, {})
        self.assertIsNone(slot.audit_callback)
        with self.assertRaises(RuntimeError):
            engine.register_state_slot("after_close", {"hp": 1})
        with self.assertRaises(RuntimeError):
            engine.register_target(target_id="after_close")

        # Phase 2: refresh_providers already mounted adapter, paused right before _inject_slot_audit
        engine2 = JizaiEngine(home=self.home / "e2", load_plugins=False, drivers=[])
        slot2 = LiveStateSlot("prov_close_mid", {"hp": 200})
        self.addCleanup(slot2.close)
        slot2.set_audit_callback(None)

        entered_mid = threading.Event()
        release_mid = threading.Event()
        orig_inject = engine2._inject_slot_audit

        def pause_before_inject(target_slot) -> None:
            if target_slot is slot2:
                entered_mid.set()
                self.assertTrue(release_mid.wait(timeout=3.0))
            return orig_inject(target_slot)

        with ThreadPoolExecutor(max_workers=1) as pool:
            with patch.object(engine2, "_inject_slot_audit", side_effect=pause_before_inject):
                reg_fut2 = pool.submit(engine2.kernel.providers.register, "state_adapter", "prov_close_mid", slot2)
                self.assertTrue(entered_mid.wait(timeout=3.0))
                engine2.close()
                release_mid.set()
                reg_fut2.result(timeout=3.0)

        self.assertEqual(engine2.state_slots, {})
        self.assertEqual(engine2.targets, {})
        self.assertIsNone(slot2.audit_callback)

    def test_inflight_register_slot_and_open_signal_session_rollback_on_close(self) -> None:
        # 1) register_state_slot(existing) clears injected audit callback if closed mid-flight
        engine = JizaiEngine(home=self.home / "reg_close", load_plugins=False, drivers=[])
        slot = LiveStateSlot("reg_race", {"hp": 10})
        self.addCleanup(slot.close)
        slot.set_audit_callback(None)

        orig_inject = engine._inject_slot_audit
        entered_reg = threading.Event()
        release_reg = threading.Event()

        def inject_then_pause(target_slot) -> None:
            orig_inject(target_slot)
            if target_slot is slot:
                entered_reg.set()
                self.assertTrue(release_reg.wait(timeout=3.0))

        with ThreadPoolExecutor(max_workers=1) as pool:
            with patch.object(engine, "_inject_slot_audit", side_effect=inject_then_pause):
                fut = pool.submit(engine.register_state_slot, slot)
                self.assertTrue(entered_reg.wait(timeout=3.0))
                engine.close()
                release_reg.set()
                with self.assertRaises(RuntimeError):
                    fut.result(timeout=3.0)

        self.assertIsNone(slot.audit_callback)
        self.assertEqual(engine.state_slots, {})

        # 2) open_signal_session closes newly created session if closed during setup
        engine2 = JizaiEngine(home=self.home / "sig_close", load_plugins=False, drivers=[])
        self.addCleanup(engine2.close)
        entered_sig = threading.Event()
        release_sig = threading.Event()
        source_closed = threading.Event()

        import jizaihou.signal as signal_mod
        orig_live_session = signal_mod.LiveSignalSession

        class _SlowClosingSource:
            tier = signal_mod.SourceCapabilityTier.OPTIONAL
            source_id = "slow_src"
            kind = "external"

            def poll(self, ts_ms: int):
                return ()

            def capability_status(self) -> dict[str, str]:
                return {"status": "ok"}

            def close(self) -> None:
                source_closed.set()

        def delayed_live_session(*args, **kwargs):
            sess = orig_live_session(*args, **kwargs)
            entered_sig.set()
            self.assertTrue(release_sig.wait(timeout=3.0))
            return sess

        with ThreadPoolExecutor(max_workers=2) as pool:
            with patch.object(signal_mod, "LiveSignalSession", side_effect=delayed_live_session):
                fut2 = pool.submit(
                    engine2.open_signal_session,
                    session_id="sig_race",
                    extra_sources=(_SlowClosingSource(),),
                    enable_recommended=False,
                )
                self.assertTrue(entered_sig.wait(timeout=3.0))
                close_fut = pool.submit(engine2.close)
                deadline = time.monotonic() + 2.0
                while not engine2._closed and time.monotonic() < deadline:
                    time.sleep(0.005)
                self.assertTrue(engine2._closed)
                release_sig.set()
                with self.assertRaises(RuntimeError):
                    fut2.result(timeout=3.0)
                close_fut.result(timeout=3.0)

        self.assertTrue(source_closed.is_set())
        self.assertEqual(engine2.signal_sessions, {})
        self.assertEqual(engine2.targets, {})

    def test_deep_json_nesting_returns_parse_error_and_keeps_loops_alive(self) -> None:
        deep_10k = b"[" * 10000 + b"1" + b"]" * 10000
        deep_200 = b"[" * 200 + b"1" + b"]" * 200

        # 1) JRP loopback server
        slot = LiveStateSlot("jrp_depth", {"ok_val": 7})
        self.addCleanup(slot.close)
        server = JrpSlotServer(slot, auth_token="secret-depth", auto_announce=False).start()
        self.addCleanup(server.stop)

        with socket.create_connection((server.host, server.port), timeout=3.0) as conn:
            rfile = conn.makefile("rb")
            self.addCleanup(rfile.close)

            for idx, payload in enumerate((deep_10k, deep_200), start=1):
                conn.sendall(payload + b"\n")
                err_resp = json.loads(rfile.readline().decode("utf-8"))
                self.assertEqual(err_resp["error"]["code"], -32700)
                self.assertIsNone(err_resp["id"])

                conn.sendall(
                    (
                        f'{{"jsonrpc":"2.0","id":{idx},"method":"jrp.inspect",'
                        f'"params":{{"path":"ok_val"}},"auth_token":"secret-depth"}}\n'
                    ).encode("ascii")
                )
                ok_resp = json.loads(rfile.readline().decode("utf-8"))
                self.assertEqual(ok_resp["id"], idx)
                self.assertEqual(ok_resp["result"]["value"], 7)

        # 2) MCP stdio server (both NDJSON and Content-Length framing)
        for framing in ("ndjson", "content-length"):
            with self.subTest(framing=framing):
                bodies = [
                    deep_10k,
                    deep_200,
                    json.dumps({"id": 99, "method": "tools/list"}).encode("utf-8"),
                ]
                wire = b"".join(
                    (f"Content-Length: {len(b)}\r\n\r\n".encode("ascii") + b)
                    if framing == "content-length"
                    else b + b"\n"
                    for b in bodies
                )
                out = io.BytesIO()
                JizaiMcpServer(object()).serve_stdio(io.BytesIO(wire), out)
                stream = io.BytesIO(out.getvalue())
                responses = []
                while line := stream.readline():
                    if framing == "content-length":
                        length = int(line.split(b":", 1)[1])
                        self.assertEqual(stream.readline(), b"\r\n")
                        line = stream.read(length)
                    responses.append(json.loads(line.decode("utf-8")))
                self.assertEqual([r["error"]["code"] for r in responses[:2]], [-32700, -32700])
                self.assertTrue(all(r["id"] is None for r in responses[:2]))
                self.assertEqual(responses[2]["id"], 99)
                self.assertEqual(len(responses[2]["result"]["tools"]), 26)

    def test_full_package_uses_only_stdlib_and_duck_shinobu_tool_spec(self) -> None:
        allowed_roots = sys.stdlib_module_names | {"jizaihou"}
        violations: list[str] = []
        for py_path in sorted(_PKG_ROOT.rglob("*.py")):
            if "_versions" in py_path.parts:
                continue
            tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=str(py_path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        root_mod = alias.name.split(".", 1)[0]
                        if root_mod not in allowed_roots:
                            violations.append(f"{py_path.relative_to(_PKG_ROOT)}:{node.lineno} import {alias.name}")
                elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                    root_mod = node.module.split(".", 1)[0]
                    if root_mod not in allowed_roots:
                        violations.append(f"{py_path.relative_to(_PKG_ROOT)}:{node.lineno} from {node.module}")
        self.assertEqual(violations, [])

        plugin = JizaiShinobuPlugin(home=self.home)
        self.addCleanup(plugin.close)
        specs = plugin.register_tools()
        self.assertEqual(len(specs), 26)
        self.assertTrue(all(type(s).__name__ == "_DuckToolSpec" for s in specs))

    def test_register_tools_adapts_host_tool_spec_and_kwargs_handler(self) -> None:
        import types

        fake_mod_name = "_jizai_test_strict_host_mod"
        fake_mod = types.ModuleType(fake_mod_name)

        class ToolSpec:
            def __init__(self, *, name: str, description: str, parameters: dict, handler) -> None:
                self.name = name
                self.description = description
                self.parameters = parameters
                self.handler = handler

        class _StrictHost:
            __module__ = fake_mod_name

            def __init__(self) -> None:
                self.tools: dict[str, ToolSpec] = {}

            def register_tool(self, tool: ToolSpec, *, replace: bool = True) -> None:
                if not isinstance(tool, ToolSpec):
                    raise TypeError(f"Expected ToolSpec, got {type(tool).__name__}")
                self.tools[tool.name] = tool

        fake_mod.ToolSpec = ToolSpec  # type: ignore[attr-defined]
        sys.modules[fake_mod_name] = fake_mod
        self.addCleanup(sys.modules.pop, fake_mod_name, None)

        plugin = JizaiShinobuPlugin(home=self.home)
        self.addCleanup(plugin.close)
        host = _StrictHost()
        self.assertEqual(plugin.register_tools(host), [])
        self.assertEqual(len(host.tools), 26)
        self.assertTrue(all(isinstance(t, ToolSpec) for t in host.tools.values()))
        # Invoke a read-only tool with keyword args as Shinobu orchestrator does.
        pulse_tool = host.tools["jizai_pulse"]
        raw = pulse_tool.handler()
        self.assertIsInstance(raw, str)
        parsed = json.loads(raw)
        self.assertIn("status", parsed)


if __name__ == "__main__":
    unittest.main()
