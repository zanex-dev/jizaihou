"""Tests for zero-patch Python launcher and polyglot JRP/1.0 adapter emitter."""

from __future__ import annotations

from pathlib import Path
import tempfile
import textwrap
import time
import unittest

from jizaihou.launcher import (
    ADAPTER_TARGETS,
    JrpAdapterEmitter,
    PythonZeroPatchLauncher,
    RuntimeRootSniffer,
)
from jizaihou.protocol.discovery import SlotDiscoveryRegistry


class TestPythonZeroPatchLauncher(unittest.TestCase):
    def test_zero_patch_launch_discover_mutate_undo_and_cleanup(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            home_dir = tmp_path / "jizai_home"
            target_script = tmp_path / "dummy_app.py"
            target_script.write_text(
                textwrap.dedent(
                    """\
                    import threading
                    import time

                    class GameState:
                        def __init__(self):
                            self._lock = threading.Lock()
                            self.hp = 100
                            self.gold = 50
                            self.ticks = 0

                    state = GameState()
                    banner = "ready"

                    while True:
                        with state._lock:
                            state.ticks += 1
                        time.sleep(0.02)
                    """
                ),
                encoding="utf-8",
            )

            launcher = PythonZeroPatchLauncher(home=home_dir)
            registry = SlotDiscoveryRegistry(home=home_dir)

            with launcher.launch(
                script=target_script,
                app_name="dummy_game",
                wait_timeout=6.0,
                auth_token="wave5-test",
            ) as managed:
                self.assertTrue(managed.is_alive())
                self.assertEqual(managed.app_name, "dummy_game")

                # Auto-discovery finds the running loopback slot
                resolved = registry.resolve_endpoint("dummy_game", probe_handshake=True)
                self.assertEqual(resolved, managed.endpoint)

                client = managed.client()
                # Wait briefly for target script globals to initialize
                deadline = time.monotonic() + 3.0
                inspected = None
                while time.monotonic() < deadline:
                    try:
                        inspected = client.inspect(managed.endpoint, path="state.hp", auth_token="wave5-test")
                        break
                    except Exception:
                        time.sleep(0.05)

                self.assertIsNotNone(inspected)
                assert inspected is not None
                self.assertEqual(inspected["value"], 100)

                # Mutate in-place on an object holding a threading.Lock
                mut = client.mutate(managed.endpoint, path="state.hp", value=999, auth_token="wave5-test")
                self.assertIn("rev", mut)
                after_mut = client.inspect(managed.endpoint, path="state.hp", auth_token="wave5-test")
                self.assertEqual(after_mut["value"], 999)

                # Undo restores original value
                client.undo(managed.endpoint, auth_token="wave5-test")
                after_undo = client.inspect(managed.endpoint, path="state.hp", auth_token="wave5-test")
                self.assertEqual(after_undo["value"], 100)

                # Mutate top-level module global directly
                client.mutate(managed.endpoint, path="banner", value="patched", auth_token="wave5-test")
                banner_info = client.inspect(managed.endpoint, path="banner", auth_token="wave5-test")
                self.assertEqual(banner_info["value"], "patched")

            # After exiting context manager, process is terminated and slot is withdrawn
            self.assertFalse(managed.is_alive())
            self.assertEqual(registry.list_active(app_name="dummy_game"), [])

    def test_launch_with_auth_token_and_root_expr(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            home_dir = tmp_path / "jizai_home"
            target_script = tmp_path / "anchored_app.py"
            target_script.write_text(
                textwrap.dedent(
                    """\
                    import time

                    config = {"speed": 1.5, "mode": "normal"}

                    while True:
                        time.sleep(0.02)
                    """
                ),
                encoding="utf-8",
            )

            launcher = PythonZeroPatchLauncher(home=home_dir)
            token = "secret-test-token"
            with launcher.launch(
                script=target_script,
                app_name="anchored_app",
                root_expr="__main__:config",
                auth_token=token,
                wait_timeout=6.0,
            ) as managed:
                client = managed.client()
                deadline = time.monotonic() + 3.0
                inspected = None
                while time.monotonic() < deadline:
                    try:
                        inspected = client.inspect(
                            managed.endpoint,
                            path="speed",
                            auth_token=token,
                        )
                        break
                    except Exception:
                        time.sleep(0.05)

                self.assertIsNotNone(inspected)
                assert inspected is not None
                self.assertEqual(inspected["value"], 1.5)

                client.mutate(managed.endpoint, path="speed", value=3.0, auth_token=token)
                updated = client.inspect(managed.endpoint, path="speed", auth_token=token)
                self.assertEqual(updated["value"], 3.0)

    def test_sniffer_dispatch_hook_inline_without_gui(self) -> None:
        sniffer = RuntimeRootSniffer()
        result = sniffer.dispatch_hook(lambda: 42)
        self.assertEqual(result, 42)

    def test_sniffer_dispatch_hook_qt_cross_thread_and_single_error(self) -> None:
        import sys
        import threading
        import types
        from unittest.mock import patch

        main_qt_thread = object()
        worker_qt_thread = object()
        scheduled: list[tuple[int, object | None]] = []

        class FakeApp:
            @classmethod
            def instance(cls) -> "FakeApp":
                return app_instance

            def thread(self) -> object:
                return main_qt_thread

        app_instance = FakeApp()

        class FakeQThread:
            @staticmethod
            def currentThread() -> object:
                return worker_qt_thread

        class FakeQTimer:
            @staticmethod
            def singleShot(*args: object) -> None:
                if len(args) == 3:
                    delay, receiver, fn = args
                    scheduled.append((int(delay), receiver))
                    assert callable(fn)
                    fn()
                elif len(args) == 2:
                    delay, fn = args
                    scheduled.append((int(delay), None))
                    assert callable(fn)
                    fn()
                else:
                    raise TypeError("unexpected signature")

        qt_widgets = types.ModuleType("PySide6.QtWidgets")
        qt_widgets.QApplication = FakeApp  # type: ignore[attr-defined]
        qt_core = types.ModuleType("PySide6.QtCore")
        qt_core.QThread = FakeQThread  # type: ignore[attr-defined]
        qt_core.QTimer = FakeQTimer  # type: ignore[attr-defined]

        sniffer = RuntimeRootSniffer()
        with patch.dict(
            sys.modules,
            {"PySide6.QtWidgets": qt_widgets, "PySide6.QtCore": qt_core},
        ):
            outcome: dict[str, object] = {}

            def _worker_ok() -> None:
                outcome["value"] = sniffer.dispatch_hook(lambda: "qt-ok")

            t = threading.Thread(target=_worker_ok)
            t.start()
            t.join(timeout=3.0)
            self.assertEqual(outcome.get("value"), "qt-ok")
            self.assertEqual(scheduled, [(0, app_instance)])

            # Exception inside fn must propagate once without fallback re-execution.
            calls = 0
            caught: list[BaseException] = []

            def _boom() -> None:
                nonlocal calls
                calls += 1
                raise ValueError("qt-boom")

            def _worker_err() -> None:
                try:
                    sniffer.dispatch_hook(_boom)
                except BaseException as exc:
                    caught.append(exc)

            t2 = threading.Thread(target=_worker_err)
            t2.start()
            t2.join(timeout=3.0)
            self.assertEqual(calls, 1)
            self.assertEqual(len(caught), 1)
            self.assertIsInstance(caught[0], ValueError)
            self.assertEqual(str(caught[0]), "qt-boom")

            # Fallback to 2-arg QTimer.singleShot(0, runner) on TypeError.
            scheduled.clear()

            class TwoArgQTimer:
                @staticmethod
                def singleShot(delay: int, fn: object) -> None:
                    scheduled.append((delay, None))
                    assert callable(fn)
                    fn()

            qt_core.QTimer = TwoArgQTimer  # type: ignore[attr-defined]
            outcome2: dict[str, object] = {}

            def _worker_fallback() -> None:
                outcome2["value"] = sniffer.dispatch_hook(lambda: "qt-2arg")

            t3 = threading.Thread(target=_worker_fallback)
            t3.start()
            t3.join(timeout=3.0)
            self.assertEqual(outcome2.get("value"), "qt-2arg")
            self.assertEqual(scheduled, [(0, None)])

    def test_sniffer_dispatch_hook_tk_single_error_no_rerun(self) -> None:
        import sys
        import threading
        import types
        from unittest.mock import patch

        class FakeTkRoot:
            def after(self, delay: int, fn: object) -> None:
                assert callable(fn)
                fn()

        fake_tk = types.ModuleType("tkinter")
        fake_tk._default_root = FakeTkRoot()  # type: ignore[attr-defined]

        sniffer = RuntimeRootSniffer()
        calls = 0
        caught: list[BaseException] = []

        def _boom() -> None:
            nonlocal calls
            calls += 1
            raise RuntimeError("tk-boom")

        with patch.dict(sys.modules, {"tkinter": fake_tk}):
            def _worker() -> None:
                try:
                    sniffer.dispatch_hook(_boom)
                except BaseException as exc:
                    caught.append(exc)

            t = threading.Thread(target=_worker)
            t.start()
            t.join(timeout=3.0)

        self.assertEqual(calls, 1)
        self.assertEqual(len(caught), 1)
        self.assertIsInstance(caught[0], RuntimeError)
        self.assertEqual(str(caught[0]), "tk-boom")


class TestJrpAdapterEmitter(unittest.TestCase):
    def test_emit_all_four_targets_and_non_destructive_versioning(self) -> None:
        self.assertEqual(
            ADAPTER_TARGETS,
            ("node_preload", "blender_addon", "godot_autoload", "python_embed"),
        )
        emitter = JrpAdapterEmitter()

        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp)

            node_path = emitter.emit("node_preload", out_dir, app_name="electron_demo", port=19001)
            blender_path = emitter.emit("blender_addon", out_dir, app_name="blender_demo", port=19002)
            godot_path = emitter.emit("godot_autoload", out_dir, app_name="godot_demo", port=19003)
            py_path = emitter.emit("python_embed", out_dir, app_name="py_demo", port=19004)

            self.assertEqual(node_path.suffix, ".mjs")
            self.assertEqual(blender_path.suffix, ".py")
            self.assertEqual(godot_path.suffix, ".gd")
            self.assertEqual(py_path.suffix, ".py")

            node_src = node_path.read_text(encoding="utf-8")
            self.assertIn('import net from "node:net"', node_src)
            self.assertIn("127.0.0.1", node_src)
            self.assertIn("jrp.handshake", node_src)
            self.assertIn("jrp.mutate", node_src)
            self.assertIn("jrp.undo", node_src)
            self.assertIn("-32003", node_src)
            self.assertIn('startsWith("_")', node_src)

            blender_src = blender_path.read_text(encoding="utf-8")
            self.assertIn("bpy.app.timers", blender_src)
            self.assertIn("127.0.0.1", blender_src)
            self.assertIn("jrp.handshake", blender_src)
            self.assertIn("jrp.mutate", blender_src)
            self.assertIn("-32003", blender_src)
            self.assertIn('startswith("_")', blender_src)

            godot_src = godot_path.read_text(encoding="utf-8")
            self.assertIn("TCPServer", godot_src)
            self.assertIn("127.0.0.1", godot_src)
            self.assertIn("jrp.handshake", godot_src)
            self.assertIn("jrp.mutate", godot_src)
            self.assertIn("-32003", godot_src)
            self.assertIn('begins_with("_")', godot_src)

            py_src = py_path.read_text(encoding="utf-8")
            self.assertIn("mount_reality_slot", py_src)
            self.assertIn("auto_announce=True", py_src)

            for source in (node_src, blender_src, godot_src):
                self.assertIn("SPDX-License-Identifier: MIT", source.splitlines()[0])
                self.assertIn("Copyright (c) 2026 zanex-dev (https://github.com/zanex-dev/jizaihou)", source)
            self.assertIn("SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0", py_src.splitlines()[0])
            self.assertNotIn("SPDX-License-Identifier: MIT", py_src)
            self.assertIn("Copyright (c) 2026 zanex-dev (https://github.com/zanex-dev/jizaihou)", py_src)
            self.assertIn("https://polyformproject.org/licenses/noncommercial/1.0.0", py_src)
            notice = (Path(__file__).resolve().parents[1] / "LICENSE").read_text(encoding="utf-8").splitlines()[2]
            self.assertIn("# " + notice, py_src.splitlines())

            # Non-destructive versioning: never overwrite existing file
            node_v1 = emitter.emit("node_preload", out_dir, app_name="electron_demo", port=19011)
            node_v2 = emitter.emit("node_preload", out_dir, app_name="electron_demo", port=19012)
            self.assertEqual(node_v1.name, "jizaihou_jrp_preload_v1.mjs")
            self.assertEqual(node_v2.name, "jizaihou_jrp_preload_v2.mjs")
            self.assertTrue(node_path.exists())
            self.assertIn("19001", node_path.read_text(encoding="utf-8"))
            self.assertIn("19011", node_v1.read_text(encoding="utf-8"))
            self.assertIn("19012", node_v2.read_text(encoding="utf-8"))

    def test_emit_rejects_invalid_target(self) -> None:
        emitter = JrpAdapterEmitter()
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ValueError):
                emitter.emit("unknown_runtime", tmp)


if __name__ == "__main__":
    unittest.main()
