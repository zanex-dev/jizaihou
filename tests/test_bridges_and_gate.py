"""Unit tests for MCP/Shinobu/StarPanel bridges and clean-room repository gate."""

from __future__ import annotations

import base64
from contextlib import redirect_stdout
import io
import json
from pathlib import Path
import re
import sys
import tempfile
import time
import unittest
from typing import Any

from jizaihou.backends import MockWindowCanvasBackend
from jizaihou.bridges.mcp_stdio import JizaiMcpServer, build_jizai_tool_specs
from jizaihou.bridges.shinobu import JizaiShinobuPlugin, create_plugin as create_shinobu_plugin
from jizaihou.bridges.star_panel import JizaiStarPanelPlugin, create_plugin as create_panel_plugin
from jizaihou.channels.tier3_visual import RgbaFrame
from jizaihou.cli import main as cli_main
from jizaihou.engine import JizaiEngine
from jizaihou.protocol import mount_reality_slot

_REPO_ROOT = Path(__file__).resolve().parent.parent


class _DummyPanel:
    def __init__(self) -> None:
        self.tabs: list[tuple[str, str, Any]] = []
        self.badges: dict[str, str] = {}

    def add_tab(self, tab_id: str, title: str, builder: Any) -> None:
        self.tabs.append((tab_id, title, builder))

    def set_badge(self, tab_id: str, text: str) -> None:
        self.badges[tab_id] = text


class TestBridgesAndCleanRoomGate(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name) / "jizai_home"

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_mcp_tool_specs_and_dual_framing(self) -> None:
        with JizaiEngine(home=self.home, load_plugins=False) as engine:
            full_specs = build_jizai_tool_specs(engine, read_only=False)
            ro_specs = build_jizai_tool_specs(engine, read_only=True)
            self.assertEqual(len(full_specs), 26)
            self.assertEqual(len(ro_specs), 13)

            server = JizaiMcpServer(engine, read_only=True, framing="auto")
            req = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}).encode("utf-8")
            in_ndjson = io.BytesIO(req + b"\n")
            out_ndjson = io.BytesIO()
            server.serve_stdio(stdin=in_ndjson, stdout=out_ndjson)
            resp_nd = json.loads(out_ndjson.getvalue().decode("utf-8"))
            self.assertEqual(len(resp_nd["result"]["tools"]), 13)

            framed = f"Content-Length: {len(req)}\r\n\r\n".encode("ascii") + req
            in_cl = io.BytesIO(framed)
            out_cl = io.BytesIO()
            server.serve_stdio(stdin=in_cl, stdout=out_cl)
            raw_cl = out_cl.getvalue()
            self.assertTrue(raw_cl.startswith(b"Content-Length: "))

    def test_mcp_tool_annotations_tiered_contract(self) -> None:
        safe_tools = {
            "jizai_windows",
            "jizai_cdp_targets",
            "jizai_pulse",
            "jizai_skills",
        }
        sensitive_ro_tools = {
            "jizai_observe",
            "jizai_signal_snapshot",
            "jizai_roi_read",
            "jizai_anchor_locate",
            "jizai_trainer_scan",
            "jizai_trainer_dig",
            "jizai_trainer_slots",
            "jizai_state_inspect",
            "jizai_state_watch_diff",
        }
        self.assertTrue(safe_tools.isdisjoint(sensitive_ro_tools))

        with JizaiEngine(home=self.home, load_plugins=False) as engine:
            full_specs = build_jizai_tool_specs(engine, read_only=False)
            self.assertEqual(len(full_specs), 26)
            ro_names = {s.name for s in full_specs if s.read_only}
            rw_names = {s.name for s in full_specs if not s.read_only}
            self.assertEqual(ro_names, safe_tools | sensitive_ro_tools)
            self.assertEqual(len(rw_names), 13)
            self.assertTrue(ro_names.isdisjoint(rw_names))

            for mode_ro, expected_count in ((False, 26), (True, 13)):
                server = JizaiMcpServer(engine, read_only=mode_ro, framing="auto")
                resp = server.handle_request({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
                assert resp is not None
                tools = resp["result"]["tools"]
                self.assertEqual(len(tools), expected_count)
                for tool in tools:
                    name = tool["name"]
                    ann = tool.get("annotations")
                    self.assertIsInstance(ann, dict, msg=f"{name} missing annotations")
                    assert isinstance(ann, dict)
                    if name in safe_tools:
                        self.assertEqual(
                            ann,
                            {
                                "readOnlyHint": True,
                                "destructiveHint": False,
                                "idempotentHint": True,
                                "openWorldHint": False,
                            },
                        )
                    elif name in sensitive_ro_tools:
                        self.assertIs(ann.get("readOnlyHint"), False, msg=f"{name} must NOT set readOnlyHint=True")
                        self.assertIs(ann.get("destructiveHint"), False)
                        self.assertIs(ann.get("openWorldHint"), True)
                    else:
                        self.assertIn(name, rw_names)
                        self.assertIs(ann.get("readOnlyHint"), False)
                        self.assertIs(ann.get("destructiveHint"), True)
                        self.assertIs(ann.get("openWorldHint"), False)

    def test_signal_snapshot_read_only_mcp(self) -> None:
        import os
        from unittest.mock import patch

        log = self.home / "live.log"
        with JizaiEngine(home=self.home, load_plugins=False) as engine:
            log.write_text("job=123 Bearer abc\n", encoding="utf-8")
            server = JizaiMcpServer(engine, read_only=True)
            specs = {spec.name: spec for spec in build_jizai_tool_specs(engine, read_only=True)}
            self.assertTrue(specs["jizai_signal_snapshot"].read_only)
            response = server.handle_request({
                "id": 1, "method": "tools/call", "params": {
                    "name": "jizai_signal_snapshot", "arguments": {
                        "pid": os.getpid(), "log_paths": [str(log)], "enable_recommended": False,
                    },
                },
            })
            payload = json.loads(response["result"]["content"][0]["text"])
            self.assertTrue(payload["vitals"]["alive"])
            self.assertNotIn("abc", json.dumps(payload))
            with patch("jizaihou.signal.capture_signal_snapshot") as capture:
                for args in ({"duration_sec": 11}, {"duration_sec": -1},
                             {"duration_sec": float('nan')}, {"duration_sec": True},
                             {"interval_ms": 49}, {"interval_ms": True},
                             {"pid": True}, {"log_paths": "bad"}, {"from_end": 1}):
                    with self.subTest(args=args), self.assertRaises(ValueError):
                        specs["jizai_signal_snapshot"].handler(args)
                capture.assert_not_called()

    def test_shinobu_and_star_panel_bridges_zero_host_coupling(self) -> None:
        plugin = create_shinobu_plugin(home=self.home)
        try:
            tools: list[Any] = []
            names = plugin.register_tools(tools)
            self.assertEqual(len(names), 26)
            snap = plugin.console_snapshot()
            self.assertEqual(snap["plugin"], "jizaihou")
            self.assertIn("Jizaihou Microkernel", snap["banner"])
        finally:
            plugin.close()

        panel_plugin = create_panel_plugin(home=self.home)
        try:
            panel = _DummyPanel()
            info = panel_plugin.mount(panel)
            self.assertEqual(info["tab_id"], "jizai")
            self.assertEqual(info["tab_title"], "🔥 自在法")
            self.assertIn("jizai", panel.badges)
        finally:
            panel_plugin.close()

    def test_engine_cli_and_mcp_trainer_e2e(self) -> None:
        sample_repo = Path(self.tmp.name) / "sample_app"
        sample_repo.mkdir(parents=True, exist_ok=True)
        (sample_repo / "canvas.py").write_text(
            "from dataclasses import dataclass\n\n"
            "@dataclass\n"
            "class CanvasState:\n"
            "    opacity: float = 1.0\n"
            "    title: str = 'untitled'\n\n"
            "    def set_opacity(self, value: float) -> float:\n"
            "        \"\"\"Adjust canvas opacity level.\"\"\"\n"
            "        self.opacity = value\n"
            "        return self.opacity\n",
            encoding="utf-8",
        )

        class _LiveApp:
            def __init__(self) -> None:
                self.opacity = 1.0
                self.title = "demo"

            def bump(self, delta: float = 0.1) -> float:
                self.opacity = round(self.opacity + delta, 2)
                return self.opacity

        app_in_mem = _LiveApp()
        with JizaiEngine(home=self.home, load_plugins=False) as engine:
            self.assertEqual(engine.router.drivers[0].name, "tier0_reality_protocol")
            table = engine.scan_trainer_table(sample_repo)
            self.assertGreaterEqual(len(table.addresses), 1)
            slices = engine.dig_deeper(sample_repo, "adjust canvas opacity")
            self.assertGreaterEqual(len(slices), 1)

            slot = engine.register_state_slot("mem_app", app_in_mem, app_name="demo_app", table=table)
            st = engine.status()
            self.assertEqual(st["state_slots"], ["mem_app"])

            server = JizaiMcpServer(engine, read_only=False)

            def _mcp_call(tool_name: str, arguments: dict[str, Any]) -> dict[str, Any]:
                resp = server.handle_request(
                    {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "tools/call",
                        "params": {"name": tool_name, "arguments": arguments},
                    }
                )
                assert resp is not None
                self.assertNotIn("error", resp, msg=str(resp))
                return json.loads(resp["result"]["content"][0]["text"])

            scan_res = _mcp_call("jizai_trainer_scan", {"repo": str(sample_repo)})
            self.assertEqual(scan_res["app_name"], "sample_app")

            dig_res = _mcp_call(
                "jizai_trainer_dig",
                {"repo": str(sample_repo), "goal": "opacity", "top_k": 3},
            )
            self.assertGreaterEqual(len(dig_res["slices"]), 1)

            insp_res = _mcp_call("jizai_state_inspect", {"target": "mem_app", "path": "opacity"})
            self.assertTrue(insp_res["ok"])
            self.assertEqual(insp_res["output"]["value"], 1.0)

            mut_res = _mcp_call(
                "jizai_state_mutate",
                {"target": "mem_app", "action": "mutate", "path": "opacity", "value": 0.5},
            )
            self.assertTrue(mut_res["ok"])
            self.assertEqual(slot.root.opacity, 0.5)

            undo_res = _mcp_call("jizai_state_mutate", {"target": "mem_app", "action": "undo"})
            self.assertTrue(undo_res["ok"])
            self.assertEqual(slot.root.opacity, 1.0)

            redo_res = _mcp_call("jizai_state_mutate", {"target": "mem_app", "action": "redo"})
            self.assertTrue(redo_res["ok"])
            self.assertEqual(slot.root.opacity, 0.5)

            commit_res = _mcp_call("jizai_state_mutate", {"target": "mem_app", "action": "commit"})
            self.assertTrue(commit_res["ok"])
            self.assertTrue(engine.verify_audit()["ok"])

        remote_app = _LiveApp()
        with mount_reality_slot(remote_app, app_name="remote_demo", port=0, auth_token="wave5-test") as jrp_srv:
            ep = jrp_srv.endpoint

            def _run_cli(*argv: str) -> tuple[int, dict[str, Any]]:
                buf = io.StringIO()
                with redirect_stdout(buf):
                    code = cli_main(["--home", str(self.home), *argv, *(["--auth-token", "wave5-test"] if "--endpoint" in argv else [])])
                return code, json.loads(buf.getvalue())

            code, out = _run_cli("trainer", "scan", str(sample_repo))
            self.assertEqual(code, 0)
            self.assertEqual(out["app_name"], "sample_app")

            code, out = _run_cli("trainer", "dig", str(sample_repo), "opacity")
            self.assertEqual(code, 0)
            self.assertGreaterEqual(len(out["slices"]), 1)

            code, out = _run_cli("trainer", "handshake", "--endpoint", ep)
            self.assertEqual(code, 0)
            self.assertEqual(out["protocol"], "JRP")

            code, out = _run_cli("trainer", "table", "--endpoint", ep)
            self.assertEqual(code, 0)
            self.assertEqual(out["app_name"], "remote_demo")

            code, out = _run_cli("trainer", "inspect", "--endpoint", ep, "--path", "opacity")
            self.assertEqual(code, 0)
            self.assertEqual(out["value"], 1.0)

            code, out = _run_cli(
                "trainer", "mutate", "--endpoint", ep, "--path", "opacity", "--value-json", "0.25"
            )
            self.assertEqual(code, 0)
            self.assertTrue(out["ok"])
            self.assertEqual(jrp_srv.slot.root.opacity, 0.25)

            code, out = _run_cli(
                "trainer", "mutate", "--endpoint", ep, "--command", "bump", "--args-json", "{\"delta\": 0.5}"
            )
            self.assertEqual(code, 0)
            self.assertTrue(out["ok"])
            self.assertEqual(jrp_srv.slot.root.opacity, 0.75)

            code, out = _run_cli("trainer", "undo", "--endpoint", ep)
            self.assertEqual(code, 0)
            self.assertEqual(jrp_srv.slot.root.opacity, 0.25)

            code, out = _run_cli("trainer", "redo", "--endpoint", ep)
            self.assertEqual(code, 0)
            self.assertEqual(jrp_srv.slot.root.opacity, 0.75)

    def test_engine_cli_and_mcp_visual_anchor_e2e(self) -> None:
        def _make_pattern_patch(w: int, h: int, seed: int) -> RgbaFrame:
            buf = bytearray(w * h * 4)
            for y in range(h):
                for x in range(w):
                    idx = (y * w + x) * 4
                    checker = ((x // 2 + y // 2 + seed) % 2) * 180
                    diag = ((x * 13 + y * 29 + seed * 41) % 75)
                    buf[idx] = (checker + diag) % 256
                    buf[idx + 1] = (255 - checker + seed * 19 + x * 7) % 256
                    buf[idx + 2] = (checker // 2 + y * 11 + seed * 37) % 256
                    buf[idx + 3] = 255
            return RgbaFrame(width=w, height=h, rgba_bytes=bytes(buf))

        ready_patch = _make_pattern_patch(16, 16, seed=1)
        apply_patch = _make_pattern_patch(20, 16, seed=3)
        cli_patch = _make_pattern_patch(18, 18, seed=7)

        apply_png_path = Path(self.tmp.name) / "apply_btn.png"
        apply_png_path.write_bytes(apply_patch.to_png())
        cli_png_path = Path(self.tmp.name) / "cli_btn.png"
        cli_png_path.write_bytes(cli_patch.to_png())

        mock_canvas = MockWindowCanvasBackend()
        hwnd = 424242
        mock_canvas.register_window(
            hwnd,
            240,
            160,
            background_rgba=(18, 22, 30, 255),
            title="Mock Visual Studio",
        )

        class _SafeInputProbe:
            def get_idle_seconds(self) -> float:
                return 10.0

            def get_cursor_pos(self) -> tuple[int, int]:
                return (500, 500)

            def get_screen_size(self) -> tuple[int, int]:
                return (1920, 1080)

        with JizaiEngine(
            home=self.home,
            load_plugins=False,
            capture_backend=mock_canvas,
            input_backend=mock_canvas,
            probe=mock_canvas,
            input_probe=_SafeInputProbe(),
        ) as engine:
            self.assertIsNotNone(engine.visual_runner)
            server = JizaiMcpServer(engine, read_only=False)

            def _mcp_call(tool_name: str, arguments: dict[str, Any]) -> dict[str, Any]:
                resp = server.handle_request(
                    {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "tools/call",
                        "params": {"name": tool_name, "arguments": arguments},
                    }
                )
                assert resp is not None
                self.assertNotIn("error", resp, msg=str(resp))
                return json.loads(resp["result"]["content"][0]["text"])

            reg_ready = _mcp_call(
                "jizai_anchor_register",
                {
                    "anchor_id": "ready_badge",
                    "png_base64": base64.b64encode(ready_patch.to_png()).decode("ascii"),
                    "threshold": 0.90,
                },
            )
            self.assertEqual(reg_ready["anchor_id"], "ready_badge")
            self.assertEqual(reg_ready["width"], 16)

            reg_apply = _mcp_call(
                "jizai_anchor_register",
                {
                    "anchor_id": "apply_btn",
                    "png_path": str(apply_png_path),
                    "threshold": 0.90,
                },
            )
            self.assertEqual(reg_apply["anchor_id"], "apply_btn")
            self.assertEqual(engine.status()["anchors_count"], 2)

            blocked = _mcp_call(
                "jizai_visual_act",
                {
                    "mode": "once",
                    "hwnd": hwnd,
                    "require_anchors": ["ready_badge"],
                    "target_anchor": "apply_btn",
                    "hotkey": "ctrl+s",
                },
            )
            self.assertFalse(blocked["ok"])
            self.assertEqual(len(mock_canvas.events), 0)

            mock_canvas.paste_frame(hwnd, ready_patch, 20, 24)
            mock_canvas.paste_frame(hwnd, apply_patch, 120, 80)

            loc = _mcp_call("jizai_anchor_locate", {"hwnd": hwnd, "anchor_id": "apply_btn"})
            self.assertTrue(loc["found"])
            self.assertEqual((loc["x"], loc["y"]), (130, 88))

            acted = _mcp_call(
                "jizai_visual_act",
                {
                    "mode": "once",
                    "hwnd": hwnd,
                    "require_anchors": ["ready_badge"],
                    "target_anchor": "apply_btn",
                    "hotkey": "ctrl+s",
                },
            )
            self.assertTrue(acted["ok"], msg=str(acted))
            self.assertEqual(acted["channel_used"], "tier3")
            event_kinds = [e["kind"] for e in mock_canvas.events]
            self.assertEqual(event_kinds, ["click", "hotkey"])
            self.assertEqual((mock_canvas.events[0]["x"], mock_canvas.events[0]["y"]), (130, 88))
            self.assertEqual(list(mock_canvas.events[1]["tokens"]), ["ctrl", "s"])

            started = _mcp_call(
                "jizai_visual_act",
                {
                    "mode": "watch_start",
                    "hwnd": hwnd,
                    "job_id": "auto_save_once",
                    "require_anchors": ["ready_badge"],
                    "target_anchor": "apply_btn",
                    "interval_sec": 0.03,
                    "max_runs": 1,
                },
            )
            self.assertTrue(started["ok"], msg=str(started))
            deadline = time.monotonic() + 2.0
            completed = False
            while time.monotonic() < deadline:
                listed = _mcp_call("jizai_visual_act", {"mode": "watch_list"})
                jobs = listed["output"]["jobs"]
                if jobs and jobs[0]["status"] == "completed":
                    completed = True
                    break
                time.sleep(0.02)
            self.assertTrue(completed, "Scheduled watch job did not complete within timeout")

            long_watch = _mcp_call(
                "jizai_visual_act",
                {
                    "mode": "watch_start",
                    "hwnd": hwnd,
                    "job_id": "cancellable_job",
                    "require_anchors": ["ready_badge"],
                    "hotkey": "ctrl+s",
                    "interval_sec": 10.0,
                },
            )
            self.assertTrue(long_watch["ok"])
            cancelled = _mcp_call(
                "jizai_visual_act",
                {"mode": "watch_cancel", "job_id": "cancellable_job"},
            )
            self.assertTrue(cancelled["ok"])
            self.assertEqual(cancelled["output"]["job"]["status"], "cancelled")
            self.assertGreaterEqual(len(engine.status()["watch_jobs"]), 2)

            mock_canvas.paste_frame(hwnd, cli_patch, 60, 100)
            mock_canvas.events.clear()

            def _run_cli(*argv: str) -> tuple[int, Any]:
                buf = io.StringIO()
                with redirect_stdout(buf):
                    code = cli_main(["--home", str(self.home), *argv], engine=engine)
                return code, json.loads(buf.getvalue())

            code, out = _run_cli(
                "anchor",
                "add",
                "cli_btn",
                str(cli_png_path),
                "--threshold",
                "0.90",
                "--offset-x",
                "2",
                "--offset-y",
                "-1",
            )
            self.assertEqual(code, 0)
            self.assertEqual(out["anchor_id"], "cli_btn")
            self.assertEqual(out["offset"], [2, -1])

            code, out = _run_cli("anchor", "list")
            self.assertEqual(code, 0)
            self.assertEqual(len(out), 3)

            code, out = _run_cli("anchor", "locate", "--hwnd", str(hwnd), "cli_btn")
            self.assertEqual(code, 0)
            self.assertTrue(out["found"])
            self.assertEqual((out["x"], out["y"]), (60 + 9 + 2, 100 + 9 - 1))

            code, out = _run_cli(
                "anchor",
                "act",
                "--hwnd",
                str(hwnd),
                "--require",
                "ready_badge",
                "--target-anchor",
                "cli_btn",
                "--hotkey",
                "ctrl+shift+s",
                "--wait",
                "0",
            )
            self.assertEqual(code, 0, msg=str(out))
            self.assertTrue(out["ok"])
            self.assertEqual([e["kind"] for e in mock_canvas.events], ["click", "hotkey"])
            self.assertEqual((mock_canvas.events[0]["x"], mock_canvas.events[0]["y"]), (71, 108))
            self.assertEqual(list(mock_canvas.events[1]["tokens"]), ["ctrl", "shift", "s"])
            self.assertTrue(engine.verify_audit()["ok"])

    def test_polyglot_ct_zero_patch_launch_and_auto_discovery_e2e(self) -> None:
        repo_dir = Path(self.tmp.name) / "poly_demo"
        repo_dir.mkdir(parents=True, exist_ok=True)
        target_script = repo_dir / "demo_target.py"
        target_script.write_text(
            "import time\n\n"
            "class AppState:\n"
            "    def __init__(self):\n"
            "        self.speed = 1.0\n"
            "        self.mode = 'normal'\n\n"
            "state = AppState()\n"
            "if __name__ == '__main__':\n"
            "    for _ in range(200):\n"
            "        time.sleep(0.05)\n",
            encoding="utf-8",
        )
        (repo_dir / "config.ts").write_text(
            "export interface RenderConfig {\n"
            "  maxFps: number;\n"
            "}\n",
            encoding="utf-8",
        )

        with JizaiEngine(home=self.home, load_plugins=False) as engine:
            server = JizaiMcpServer(engine, read_only=False)

            def _mcp_call(tool_name: str, arguments: dict[str, Any]) -> dict[str, Any]:
                resp = server.handle_request(
                    {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "tools/call",
                        "params": {"name": tool_name, "arguments": arguments},
                    }
                )
                assert resp is not None
                self.assertNotIn("error", resp, msg=str(resp))
                return json.loads(resp["result"]["content"][0]["text"])

            ct1 = _mcp_call(
                "jizai_trainer_ct",
                {"action": "scan_save", "repo": str(repo_dir), "app_name": "poly_demo"},
            )
            self.assertFalse(ct1["cached"])
            self.assertIn("python", ct1["table"]["languages"])
            self.assertIn("typescript", ct1["table"]["languages"])

            ct2 = _mcp_call(
                "jizai_trainer_ct",
                {"action": "scan_save", "repo": str(repo_dir), "app_name": "poly_demo"},
            )
            self.assertTrue(ct2["cached"])

            launched = _mcp_call(
                "jizai_trainer_launch",
                {
                    "script": str(target_script),
                    "auth_token": "wave5-test",
                    "app_name": "poly_demo",
                    "wait_timeout": 5.0,
                },
            )
            self.assertEqual(launched["app_name"], "poly_demo")
            self.assertGreater(launched["pid"], 0)

            slots_res = _mcp_call("jizai_trainer_slots", {"app_name": "poly_demo"})
            self.assertGreaterEqual(len(slots_res["slots"]), 1)

            st = engine.status()
            self.assertEqual(st["trainer_tables"], 1)
            self.assertGreaterEqual(len(st["discovered_slots"]), 1)

            import time

            insp: dict[str, Any] = {}
            deadline = time.monotonic() + 3.0
            while time.monotonic() < deadline:
                insp = _mcp_call("jizai_state_inspect", {"auth_token": "wave5-test", "target": "poly_demo", "path": "state.speed"})
                if insp.get("ok"):
                    break
                time.sleep(0.05)
            self.assertTrue(insp.get("ok"), msg=str(insp))
            self.assertEqual(insp["output"]["value"], 1.0)

            mut = _mcp_call(
                "jizai_state_mutate",
                {"auth_token": "wave5-test", "target": "poly_demo", "action": "mutate", "path": "state.speed", "value": 2.5},
            )
            self.assertTrue(mut["ok"])

            insp2 = _mcp_call("jizai_state_inspect", {"auth_token": "wave5-test", "target": "poly_demo", "path": "state.speed"})
            self.assertEqual(insp2["output"]["value"], 2.5)

            undone = _mcp_call("jizai_state_mutate", {"auth_token": "wave5-test", "target": "poly_demo", "action": "undo"})
            self.assertTrue(undone["ok"])
            insp3 = _mcp_call("jizai_state_inspect", {"auth_token": "wave5-test", "target": "poly_demo", "path": "state.speed"})
            self.assertEqual(insp3["output"]["value"], 1.0)

            committed = _mcp_call("jizai_state_mutate", {"auth_token": "wave5-test", "target": "poly_demo", "action": "commit"})
            self.assertTrue(committed["ok"])

            adapter_dir = Path(self.tmp.name) / "adapters_out"
            emitted = _mcp_call(
                "jizai_trainer_adapter",
                {"kind": "node_preload", "output_dir": str(adapter_dir), "app_name": "poly_demo"},
            )
            self.assertTrue(Path(emitted["path"]).exists())

            def _run_cli(*argv: str) -> tuple[int, Any]:
                buf = io.StringIO()
                with redirect_stdout(buf):
                    code = cli_main(["--home", str(self.home), *argv])
                return code, json.loads(buf.getvalue())

            code, cli_slots = _run_cli("trainer", "slots", "--app-name", "poly_demo")
            self.assertEqual(code, 0)
            self.assertGreaterEqual(len(cli_slots), 1)

            code, cli_insp = _run_cli("trainer", "inspect", "--target", "poly_demo", "--path", "state.mode", "--auth-token", "wave5-test")
            self.assertEqual(code, 0)
            self.assertEqual(cli_insp["value"], "normal")

            code, cli_ct = _run_cli("trainer", "ct", "list")
            self.assertEqual(code, 0)
            self.assertEqual(len(cli_ct), 1)

            self.assertTrue(engine.verify_audit()["ok"])

    def test_clean_room_gate_no_host_paths_or_private_names(self) -> None:
        forbidden_patterns = [
            re.compile(r"[A-Za-z]:\\Users\\", re.IGNORECASE),
            re.compile(r"/Users/[A-Za-z0-9_-]+/"),
            re.compile(r"shinobu[-_]private", re.IGNORECASE),
            re.compile(r"acerola[-_]orion[-_]private", re.IGNORECASE),
        ]
        scan_exts = {".py", ".md", ".toml", ".yml", ".yaml"}
        for path in _REPO_ROOT.rglob("*"):
            if not path.is_file() or path.suffix.lower() not in scan_exts:
                continue
            if any(part in {".git", "__pycache__", "_versions"} for part in path.parts):
                continue
            if path.name == "test_bridges_and_gate.py":
                continue
            text = path.read_text(encoding="utf-8", errors="ignore")
            for pat in forbidden_patterns:
                self.assertIsNone(
                    pat.search(text),
                    f"Clean-room violation in {path.relative_to(_REPO_ROOT)}: matched {pat.pattern}",
                )

    def test_v050_live_attach_freeze_macro_replay_e2e(self) -> None:
        import subprocess
        import time
        from jizaihou.core.contracts import ActionIntent

        target_script = Path(self.tmp.name) / "live_target_v050.py"
        target_script.write_text(
            "import sys, time\n"
            "app_state = {'hp': 100, 'mana': 50}\n"
            "print('READY', flush=True)\n"
            "while True:\n"
            "    if app_state['hp'] > 10:\n"
            "        app_state['hp'] -= 1\n"
            "    time.sleep(0.03)\n",
            encoding="utf-8",
        )
        proc = subprocess.Popen(
            [sys.executable, str(target_script)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            ready_line = proc.stdout.readline().strip() if proc.stdout else ""
            self.assertEqual(ready_line, "READY")

            with JizaiEngine(home=self.home, load_plugins=False) as engine:
                specs = {s.name: s for s in build_jizai_tool_specs(engine, read_only=False)}
                self.assertIn("jizai_cdp_targets", specs)
                self.assertIn("jizai_trainer_attach", specs)
                self.assertIn("jizai_state_freeze", specs)

                attached = specs["jizai_trainer_attach"].handler(
                    {
                        "action": "attach_pid",
                        "auth_token": "wave5-test",
                        "pid": proc.pid,
                        "app_name": "live_v050_app",
                        "root_expr": "__main__:app_state",
                        "wait_timeout": 8.0,
                    }
                )
                endpoint = attached["endpoint"]
                self.assertTrue(
                    endpoint.startswith("127.0.0.1:") or endpoint.startswith("tcp://127.0.0.1:")
                )

                freeze_res = specs["jizai_state_freeze"].handler(
                    {
                        "action": "freeze",
                        "auth_token": "wave5-test", "endpoint": endpoint,
                        "path": "hp",
                        "value": 999,
                        "interval": 0.02,
                    }
                )
                self.assertTrue(freeze_res["ok"])
                time.sleep(0.15)
                hp_snap = specs["jizai_state_inspect"].handler(
                    {"target": endpoint, "auth_token": "wave5-test", "endpoint": endpoint, "path": "hp"}
                )
                self.assertTrue(hp_snap["ok"], hp_snap)
                self.assertGreaterEqual(hp_snap["output"]["value"], 990)

                engine.compile_action_macro(
                    name="boost_mana_macro",
                    domain="reality",
                    trigger_pattern="boost_mana",
                    intents=[
                        {
                            "domain": "reality",
                            "operation": "state_mutate",
                            "target": endpoint,
                            "params": {
                                "auth_token": "wave5-test", "endpoint": endpoint,
                                "path": "mana",
                                "value": "${target_mana}",
                            },
                        }
                    ],
                )
                macro_receipt = engine.execute(
                    ActionIntent(
                        intent_id="v050-macro-1",
                        domain="reality",
                        operation="boost_mana",
                        target=endpoint,
                        params={"target_mana": 777},
                    )
                )
                self.assertTrue(macro_receipt.ok)
                mana_snap = specs["jizai_state_inspect"].handler(
                    {"target": endpoint, "auth_token": "wave5-test", "endpoint": endpoint, "path": "mana"}
                )
                self.assertEqual(mana_snap["output"]["value"], 777)

                detached = specs["jizai_trainer_attach"].handler(
                    {
                        "action": "detach_pid",
                        "pid": proc.pid,
                        "wait_timeout": 5.0,
                    }
                )
                self.assertTrue(detached["detached"])
                self.assertTrue(engine.verify_audit()["ok"])
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=3.0)
            except Exception:
                proc.kill()
            if proc.stdout:
                proc.stdout.close()
            if proc.stderr:
                proc.stderr.close()

    def test_v060_heap_scan_promote_inspect_only_and_watch_diff_e2e(self) -> None:
        from jizaihou.protocol import mount_reality_slot

        class _HiddenBoss:
            def __init__(self, hp: int, shield: int) -> None:
                self.hp = hp
                self.shield = shield

        boss = _HiddenBoss(hp=500, shield=120)
        root_state = {"hero": {"hp": 100, "gold": 50}, "title": "v060"}

        with JizaiEngine(home=self.home, load_plugins=False) as engine:
            engine.register_state_slot("arena", root_state, app_name="arena_game")
            specs = {s.name: s for s in build_jizai_tool_specs(engine, read_only=False)}
            self.assertIn("jizai_trainer_radar", specs)
            self.assertIn("jizai_state_watch_diff", specs)

            # 1) Heap find via MCP radar
            found = specs["jizai_trainer_radar"].handler(
                {
                    "action": "heap_find",
                    "target": "arena",
                    "class_name": "_HiddenBoss",
                    "mount_prefix": "boss",
                }
            )
            self.assertTrue(found["ok"])
            matches = found["output"].get("matches", [])
            self.assertGreaterEqual(len(matches), 1)
            alias = matches[0]["mount_alias"]

            # 2) Differential scan on hero + promoted address into .CT SQLite vault
            sf = specs["jizai_trainer_radar"].handler(
                {
                    "action": "scan_first",
                    "target": "arena",
                    "root_path": ".",
                    "value": 100,
                    "mode": "exact",
                }
            )
            self.assertTrue(sf["ok"])
            self.assertGreaterEqual(sf["output"]["count"], 1)

            root_state["hero"]["hp"] = 85
            sn = specs["jizai_trainer_radar"].handler(
                {
                    "action": "scan_next",
                    "target": "arena",
                    "mode": "decreased",
                }
            )
            self.assertTrue(sn["ok"])
            cand_paths = [c["path"] for c in sn["output"]["candidates"]]
            self.assertIn("hero.hp", cand_paths)

            promoted = specs["jizai_trainer_radar"].handler(
                {
                    "action": "promote",
                    "target": "arena",
                    "path": "hero.hp",
                    "name": "hero_hp",
                    "app_name": "arena_game",
                    "on_mutated": "refresh_hud",
                }
            )
            self.assertTrue(promoted["ok"])
            self.assertTrue(promoted["registered_in_live_slot"])
            ct_saved = engine.kernel.storage.get_trainer_table("arena_game")
            self.assertIsNotNone(ct_saved)
            self.assertTrue(
                any(
                    a["address"] == "hero_hp"
                    and a["runtime_hint"] == "hero.hp"
                    and a["on_mutated"] == "refresh_hud"
                    for a in ct_saved["table"]["addresses"]
                )
            )

            # 3) Multi-path watch_diff (remembered baseline + explicit baseline)
            w1 = specs["jizai_state_watch_diff"].handler(
                {
                    "target": "arena",
                    "paths": ["hero.hp", "hero.gold", f"heap.{alias}.hp"],
                }
            )
            self.assertTrue(w1["ok"])
            self.assertFalse(w1["has_baseline"])

            root_state["hero"]["hp"] = 60
            root_state["hero"]["gold"] = 75
            boss.hp = 450
            w2 = specs["jizai_state_watch_diff"].handler(
                {
                    "target": "arena",
                    "paths": ["hero.hp", "hero.gold", f"heap.{alias}.hp"],
                }
            )
            self.assertTrue(w2["ok"])
            self.assertTrue(w2["has_baseline"])
            self.assertEqual(w2["changed_count"], 3)
            by_path = {c["path"]: c for c in w2["changes"]}
            self.assertEqual(by_path["hero.hp"]["status"], "decreased")
            self.assertEqual(by_path["hero.hp"]["delta"], -25)
            self.assertEqual(by_path["hero.gold"]["status"], "increased")
            self.assertEqual(by_path["hero.gold"]["delta"], 25)
            self.assertEqual(by_path[f"heap.{alias}.hp"]["status"], "decreased")
            self.assertEqual(by_path[f"heap.{alias}.hp"]["delta"], -50)

            # 4) inspect_only JRP server hard-blocks writes
            ro_state = {"score": 10}
            ro_server = mount_reality_slot(
                ro_state,
                app_name="ro_app",
                port=0,
                access_mode="inspect_only",
            )
            try:
                insp = specs["jizai_state_inspect"].handler(
                    {"target": ro_server.endpoint, "endpoint": ro_server.endpoint, "path": "score"}
                )
                self.assertTrue(insp["ok"])
                self.assertEqual(insp["output"]["value"], 10)

                mut = specs["jizai_state_mutate"].handler(
                    {
                        "target": ro_server.endpoint,
                        "endpoint": ro_server.endpoint,
                        "action": "mutate",
                        "path": "score",
                        "value": 999,
                    }
                )
                self.assertFalse(mut["ok"])
                self.assertEqual(ro_state["score"], 10)
            finally:
                ro_server.stop()

            self.assertTrue(engine.verify_audit()["ok"])

    def test_v070_trace_steal_jct_rebind_and_rasen_e2e(self) -> None:
        from types import SimpleNamespace
        from jizaihou.bridges.rasen import create_plugin as create_rasen_plugin
        from jizaihou.protocol import mount_reality_slot

        class _DemoCanvas:
            def __init__(self) -> None:
                self.brush_size = 4
                self.opacity = 1.0

            def set_brush(self, size: int) -> None:
                self.brush_size = size

        canvas = _DemoCanvas()
        server = mount_reality_slot(canvas, app_name="demo_paint_v070", auth_token="wave5-test")
        try:
            with JizaiEngine(home=self.home, load_plugins=False) as engine:
                specs = {s.name: s for s in build_jizai_tool_specs(engine, read_only=False)}
                self.assertIn("jizai_trainer_trace", specs)

                started = specs["jizai_trainer_trace"].handler(
                    {
                        "action": "start",
                        "target": server.endpoint,
                        "endpoint": server.endpoint,
                        "auth_token": "wave5-test",
                        "watch_paths": ["brush_size"],
                        "duration_sec": 3.0,
                    }
                )
                self.assertTrue(started["ok"])

                canvas.set_brush(24)

                stopped = specs["jizai_trainer_trace"].handler(
                    {
                        "action": "stop",
                        "target": server.endpoint,
                        "endpoint": server.endpoint,
                        "auth_token": "wave5-test",
                    }
                )
                self.assertTrue(stopped["ok"])
                distilled = stopped["output"].get("distilled_commands") or []
                self.assertTrue(len(distilled) >= 1)

                saved_cmd = specs["jizai_trainer_trace"].handler(
                    {
                        "action": "distill",
                        "target": server.endpoint,
                        "app_name": "demo_paint_v070",
                        "call_path": "set_brush",
                        "name": "set_brush",
                        "effect": "memory_only",
                    }
                )
                self.assertTrue(saved_cmd["ok"])
                self.assertEqual(saved_cmd["total_commands"], 1)

                jct_file = Path(self.tmp.name) / "demo_paint.jct.json"
                exported = specs["jizai_trainer_ct"].handler(
                    {
                        "action": "export_jct",
                        "app_name": "demo_paint_v070",
                        "output_path": str(jct_file),
                        "author": "tester",
                    }
                )
                self.assertTrue(exported["ok"])
                self.assertTrue(jct_file.is_file())

                imported = specs["jizai_trainer_ct"].handler(
                    {
                        "action": "import_jct",
                        "jct_path": str(jct_file),
                        "app_name": "demo_paint_v070_rebound",
                    }
                )
                self.assertTrue(imported["ok"])
                self.assertEqual(imported["app_name"], "demo_paint_v070_rebound")

                # Verify 0-token rasen probe bridge against the live loopback slot.
                probes: dict[str, Any] = {}

                class _DummySandbox:
                    def register_probe(self, kind: str, fn: Any, *, read_only: bool = True) -> None:
                        probes[kind] = (fn, read_only)

                rasen_plugin = create_rasen_plugin()
                rasen_plugin.attach(_DummySandbox())
                self.assertIn("jrp_state", probes)
                probe_fn, is_ro = probes["jrp_state"]
                self.assertTrue(is_ro)

                intent = SimpleNamespace(
                    id="intent-v070",
                    pin=SimpleNamespace(
                        predicate={
                            "endpoint": server.endpoint,
                            "auth_token": "wave5-test",
                            "path": "brush_size",
                            "op": "ge",
                            "threshold": 20,
                        }
                    ),
                )
                first_hit = probe_fn(intent)
                self.assertTrue(first_hit["has_delta"])
                second_hit = probe_fn(intent)
                self.assertFalse(second_hit["has_delta"])
        finally:
            server.stop()

    def test_v080_closed_loop_e2e(self) -> None:
        from jizaihou import (
            ActionIntent,
            JizaiReijiPlugin,
            MockWindowCanvasBackend,
            SemanticNode,
            __version__,
        )

        self.assertEqual(__version__, "0.10.0")
        canvas = MockWindowCanvasBackend()
        canvas.register_window(1001, 128, 128, title="ClosedDemo")

        class _FakeUia:
            def __init__(self) -> None:
                self.invoked: list[tuple[int, str]] = []

            def get_window_area(self, hwnd: int) -> int:
                return 128 * 128

            def collect_nodes(self, hwnd: int) -> list[SemanticNode]:
                return [
                    SemanticNode(
                        node_id="hwnd:9001",
                        role="button",
                        name="Export",
                        value="Export",
                        rect=(10, 10, 60, 50),
                        actionable=True,
                        patterns=("Invoke",),
                    ),
                    SemanticNode(
                        node_id="hwnd:9002",
                        role="button",
                        name="Cancel",
                        value="Cancel",
                        rect=(70, 10, 50, 50),
                        actionable=True,
                        patterns=("Invoke",),
                    ),
                ]

            def invoke_node(self, hwnd: int, node: Any) -> dict[str, Any]:
                nid = getattr(node, "node_id", str(node))
                self.invoked.append((hwnd, nid))
                return {"invoked": True, "node_id": nid}

            def set_node_value(self, hwnd: int, node: Any, value: str) -> dict[str, Any]:
                nid = getattr(node, "node_id", str(node))
                return {"set": True, "node_id": nid, "value": value}

        class _FakeOcr:
            def recognize_png(self, png_bytes: bytes, *, lang: str = "") -> str:
                return "Progress 88.5%"

        fake_uia = _FakeUia()
        with JizaiEngine(
            home=self.home,
            load_plugins=False,
            capture_backend=canvas,
            input_backend=canvas,
            uia_backend=fake_uia,
            ocr_backend=_FakeOcr(),
        ) as engine:
            # 1. Tier 2 UIA snapshot & invoke + PostConditionVerifier probe
            snap = engine.execute(
                ActionIntent(
                    intent_id="v080-uia-obs",
                    domain="desktop",
                    operation="snapshot",
                    target="1001",
                    params={"hwnd": 1001, "query": "Export"},
                )
            )
            self.assertTrue(snap.ok, msg=str(snap.to_dict()))

            inv = engine.execute(
                ActionIntent(
                    intent_id="v080-uia-inv",
                    domain="desktop",
                    operation="invoke",
                    target="1001",
                    params={
                        "hwnd": 1001,
                        "node_id": "hwnd:9001",
                        "expect": {"kind": "uia_present", "hwnd": 1001, "node_id": "hwnd:9001"},
                    },
                )
            )
            self.assertTrue(inv.ok)
            self.assertTrue(inv.post_diff.get("verified"))
            self.assertEqual(fake_uia.invoked, [(1001, "hwnd:9001")])

            # 2. Tier 3 ROI OCR reader & MCP jizai_roi_read / jizai_demo_compile
            roi_res = engine.read_window_roi(1001, roi=(0, 0, 64, 64))
            self.assertEqual(roi_res["first_number"], 88.5)

            specs = {s.name: s for s in build_jizai_tool_specs(engine, read_only=False)}
            self.assertEqual(len(specs), 26)
            self.assertTrue(specs["jizai_roi_read"].read_only)
            self.assertFalse(specs["jizai_demo_compile"].read_only)
            mcp_roi = specs["jizai_roi_read"].handler({"hwnd": 1001, "roi": [0, 0, 64, 64]})
            self.assertEqual(mcp_roi["first_number"], 88.5)

            # 3. Demonstration click recording & compilation into signed Jizaishiki
            rec = specs["jizai_demo_compile"].handler(
                {
                    "action": "record_click",
                    "session_id": "sess-v080",
                    "hwnd": 1001,
                    "x": 30,
                    "y": 30,
                    "label": "export_btn",
                }
            )
            self.assertEqual(rec["uia_node_id"], "hwnd:9001")
            compiled = specs["jizai_demo_compile"].handler(
                {
                    "action": "compile",
                    "session_id": "sess-v080",
                    "name": "export_flow_v080",
                }
            )
            self.assertEqual(compiled["name"], "export_flow_v080")
            self.assertTrue(compiled.get("hmac_signature") or compiled.get("skill_id"))

            # 4. Reiji cross-session bridge duck-typed registration
            reiji = JizaiReijiPlugin(home=self.home)
            try:
                self.assertEqual(reiji.name, "jizaihou")
                pb = reiji.record_app_playbook(
                    None,
                    app_name="closed_demo",
                    commands=("export_flow_v080",),
                )
                self.assertEqual(pb["app_name"], "closed_demo")
            finally:
                if hasattr(reiji, "close"):
                    reiji.close()


if __name__ == "__main__":
    unittest.main()
