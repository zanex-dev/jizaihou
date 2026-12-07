"""Zero-patch Python target launcher and live runtime root sniffer."""

from __future__ import annotations

import argparse
import atexit
from collections.abc import Callable, Iterator, Mapping, MutableMapping, Sequence
import importlib
import inspect
import os
from pathlib import Path
import queue
import runpy
import signal
import subprocess
import sys
import threading
import time
import types
from typing import Any

from jizaihou.core.storage import resolve_jizai_home
from jizaihou.protocol.discovery import SlotAnnouncement, SlotDiscoveryRegistry
from jizaihou.protocol.jrp import JrpLoopbackClient, mount_reality_slot
from jizaihou.state.live_slot import LiveStateSlot

_IGNORED_TYPES = (types.ModuleType, types.FunctionType, types.BuiltinFunctionType, type)


def _resolve_dotted(obj: Any, attr_path: str) -> Any:
    current = obj
    for part in attr_path.split("."):
        if not part:
            continue
        if part.startswith("_"):
            raise ValueError(f"Private attribute access is forbidden: {part!r}")
        if isinstance(current, Mapping):
            current = current[part]
        else:
            current = getattr(current, part)
    return current


def _detect_tk_root() -> Any | None:
    tk_mod = sys.modules.get("tkinter")
    if tk_mod is None:
        return None
    return getattr(tk_mod, "_default_root", None)


def _detect_qt_context() -> tuple[Any, Any] | None:
    for binding in ("PySide6", "PyQt6", "PySide2", "PyQt5"):
        qt_widgets = sys.modules.get(f"{binding}.QtWidgets")
        if qt_widgets is None:
            continue
        qapp_cls = getattr(qt_widgets, "QApplication", None)
        if qapp_cls is None:
            continue
        instance = getattr(qapp_cls, "instance", None)
        if callable(instance):
            app = instance()
            if app is not None:
                qt_core = sys.modules.get(f"{binding}.QtCore")
                return app, qt_core
    return None


def _detect_qt_app() -> Any | None:
    ctx = _detect_qt_context()
    return ctx[0] if ctx is not None else None


class _ModuleNamespaceProxy(MutableMapping[str, Any]):
    """Live mutable view over a module's public (non-underscore) attributes."""

    def __init__(self, module: types.ModuleType) -> None:
        self._module = module

    def _public_keys(self) -> list[str]:
        result: list[str] = []
        for name, value in vars(self._module).items():
            if name.startswith("_"):
                continue
            if isinstance(value, _IGNORED_TYPES):
                continue
            result.append(name)
        return sorted(result)

    def __getitem__(self, key: str) -> Any:
        if not isinstance(key, str) or key.startswith("_"):
            raise KeyError(key)
        if hasattr(self._module, key):
            return getattr(self._module, key)
        raise KeyError(key)

    def __setitem__(self, key: str, value: Any) -> None:
        if not isinstance(key, str) or key.startswith("_"):
            raise KeyError(f"Cannot set private key: {key!r}")
        setattr(self._module, key, value)

    def __delitem__(self, key: str) -> None:
        if not isinstance(key, str) or key.startswith("_"):
            raise KeyError(key)
        delattr(self._module, key)

    def __iter__(self) -> Iterator[str]:
        return iter(self._public_keys())

    def __len__(self) -> int:
        return len(self._public_keys())


class _DynamicRootView(MutableMapping[str, Any]):
    """Dynamic root proxy exposing target main/package globals and GUI roots."""

    def __init__(self, sniffer: RuntimeRootSniffer) -> None:
        self._sniffer = sniffer

    def _resolve_entries(self) -> dict[str, Any]:
        return self._sniffer.snapshot_entries()

    def __getitem__(self, key: str) -> Any:
        if not isinstance(key, str) or key.startswith("_"):
            raise KeyError(key)
        entries = self._resolve_entries()
        if key in entries:
            return entries[key]
        raise KeyError(key)

    def __setitem__(self, key: str, value: Any) -> None:
        if not isinstance(key, str) or key.startswith("_"):
            raise KeyError(f"Cannot set private key: {key!r}")
        if self._sniffer.assign_entry(key, value):
            return
        raise KeyError(key)

    def __delitem__(self, key: str) -> None:
        raise TypeError("Dynamic root view does not support item deletion")

    def __iter__(self) -> Iterator[str]:
        return iter(self._resolve_entries())

    def __len__(self) -> int:
        return len(self._resolve_entries())

    def __repr__(self) -> str:
        return f"<DynamicRootView keys={sorted(self._resolve_entries().keys())}>"


class RuntimeRootSniffer:
    """Sniffs live runtime state objects and GUI main-thread dispatchers."""

    def __init__(
        self,
        main_module_name: str = "__main__",
        *,
        package_prefix: str = "",
        root_expr: str = "",
    ) -> None:
        self._main_module_name = main_module_name
        self._package_prefix = package_prefix.strip()
        self._root_expr = root_expr.strip()

    @property
    def root_expr(self) -> str:
        return self._root_expr

    def _resolve_root_expr(self) -> Any | None:
        if not self._root_expr:
            return None
        if ":" in self._root_expr:
            mod_name, attr_path = self._root_expr.split(":", 1)
        else:
            mod_name, attr_path = self._root_expr, ""
        mod = sys.modules.get(mod_name)
        if mod is None:
            try:
                mod = importlib.import_module(mod_name)
            except Exception:
                return None
        if not attr_path:
            return _ModuleNamespaceProxy(mod)
        try:
            return _resolve_dotted(mod, attr_path)
        except Exception:
            return None

    def snapshot_entries(self) -> dict[str, Any]:
        """Collect current public state entries from target modules and GUI roots."""
        entries: dict[str, Any] = {}

        if self._root_expr:
            anchored = self._resolve_root_expr()
            if anchored is not None:
                if isinstance(anchored, Mapping):
                    for k, v in anchored.items():
                        if isinstance(k, str) and not k.startswith("_"):
                            entries[k] = v
                else:
                    entries["root"] = anchored
                return entries

        main_mod = sys.modules.get(self._main_module_name)
        if main_mod is not None:
            for name, value in list(vars(main_mod).items()):
                if name.startswith("_"):
                    continue
                if isinstance(value, _IGNORED_TYPES):
                    continue
                entries[name] = value

            pkg_prefix = self._package_prefix or str(getattr(main_mod, "__package__", "") or "")
            if pkg_prefix:
                prefix_dot = f"{pkg_prefix}."
                for mod_name, mod in list(sys.modules.items()):
                    if mod is None or mod is main_mod:
                        continue
                    if mod_name == pkg_prefix or mod_name.startswith(prefix_dot):
                        short_name = mod_name.rsplit(".", 1)[-1]
                        if not short_name.startswith("_") and short_name not in entries:
                            entries[short_name] = _ModuleNamespaceProxy(mod)

        tk_root = _detect_tk_root()
        if tk_root is not None and "tk_root" not in entries:
            entries["tk_root"] = tk_root

        qt_app = _detect_qt_app()
        if qt_app is not None and "qt_app" not in entries:
            entries["qt_app"] = qt_app

        return entries

    def assign_entry(self, key: str, value: Any) -> bool:
        """Write back a top-level key mutation to the underlying module or target."""
        if self._root_expr:
            anchored = self._resolve_root_expr()
            if isinstance(anchored, MutableMapping):
                anchored[key] = value
                return True
            return False

        main_mod = sys.modules.get(self._main_module_name)
        if main_mod is not None and hasattr(main_mod, key):
            setattr(main_mod, key, value)
            return True
        return False

    def build_root_view(self) -> MutableMapping[str, Any]:
        """Return a dynamic live view suitable for LiveStateSlot."""
        return _DynamicRootView(self)

    def dispatch_hook(self, fn: Callable[[], Any]) -> Any:
        """Execute fn on the detected GUI main thread if available, else inline."""
        tk_root = _detect_tk_root()
        if tk_root is not None and hasattr(tk_root, "after"):
            if threading.current_thread() is threading.main_thread():
                return fn()
            return _dispatch_queued(lambda callback: tk_root.after(0, callback), fn)

        qt_ctx = _detect_qt_context()
        if qt_ctx is not None:
            qt_app, qt_core = qt_ctx
            if threading.current_thread() is threading.main_thread():
                return fn()
            if qt_core is not None:
                qthread_cls = getattr(qt_core, "QThread", None)
                current_thread_fn = getattr(qthread_cls, "currentThread", None)
                app_thread_fn = getattr(qt_app, "thread", None)
                if callable(current_thread_fn) and callable(app_thread_fn):
                    try:
                        if current_thread_fn() == app_thread_fn():
                            return fn()
                    except Exception:
                        pass

                qtimer_cls = getattr(qt_core, "QTimer", None)
                single_shot = getattr(qtimer_cls, "singleShot", None)
                if callable(single_shot):
                    def schedule(callback):
                        try:
                            single_shot(0, qt_app, callback)
                        except TypeError:
                            single_shot(0, callback)
                    return _dispatch_queued(schedule, fn)

        return fn()


def _dispatch_queued(schedule, fn):
    results = queue.Queue(maxsize=1)
    lock = threading.Lock()
    state = 'queued'

    def run():
        nonlocal state
        with lock:
            if state != 'queued':
                return
            state = 'running'
        try:
            result = (True, fn())
        except BaseException as exc:
            result = (False, exc)
        with lock:
            results.put(result)
            state = 'done'

    try:
        schedule(run)
        ok, payload = results.get(timeout=5.0)
    except queue.Empty:
        with lock:
            if state == 'queued':
                state = 'cancelled'
                raise TimeoutError('GUI dispatch cancelled before execution') from None
        raise TimeoutError('GUI execution result unknown; do not retry') from None
    except BaseException:
        with lock:
            if state == 'queued':
                state = 'cancelled'
        raise
    if ok:
        return payload
    raise payload


class ManagedTargetProcess:
    """Handle for a zero-patch launched Python target with an active JRP slot."""

    def __init__(
        self,
        process: subprocess.Popen[str],
        announcement: SlotAnnouncement | None,
        *,
        home: Path,
        auth_token: str | None = None,
    ) -> None:
        self._process = process
        self._announcement = announcement
        self._home = home
        self._auth_token = auth_token
        self._output_tail = {'stdout': b'', 'stderr': b''}
        self._drainers = []
        self._drain_stop = threading.Event()
        for name in self._output_tail:
            stream = getattr(process, name)
            if stream is not None:
                os.set_blocking(stream.fileno(), False)
                thread = threading.Thread(target=self._drain, args=(name, stream),
                                          name=f'jrp:{process.pid}:{name}', daemon=True)
                self._drainers.append(thread)
                thread.start()

    def _drain(self, name, stream):
        try:
            while not self._drain_stop.is_set():
                chunk = stream.buffer.raw.read(4096)
                if chunk is None:
                    self._drain_stop.wait(.01)
                elif not chunk:
                    break
                else:
                    self._output_tail[name] = (self._output_tail[name] + chunk)[-8192:]
        finally:
            stream.close()

    @property
    def output_tail(self) -> dict[str, str]:
        return {k: v.decode(getattr(getattr(self._process, k), 'encoding', 'utf-8'), errors='replace')
                .replace('\r\n', '\n') for k, v in self._output_tail.items()}

    @property
    def process(self) -> subprocess.Popen[str]:
        return self._process

    @property
    def pid(self) -> int:
        return int(self._process.pid)

    @property
    def announcement(self) -> SlotAnnouncement:
        return self._announcement

    @property
    def endpoint(self) -> str:
        return self._announcement.endpoint

    @property
    def slot_id(self) -> str:
        return self._announcement.slot_id

    @property
    def app_name(self) -> str:
        return self._announcement.app_name

    @property
    def auth_token(self) -> str | None:
        return self._auth_token

    def is_alive(self) -> bool:
        return self._process.poll() is None

    def client(self, *, timeout: float = 5.0) -> JrpLoopbackClient:
        return JrpLoopbackClient(timeout=timeout)

    def terminate(self, *, timeout: float = 5.0) -> int | None:
        """Gracefully terminate the managed target process and clean up slot metadata."""
        if self._process.poll() is None:
            self._process.terminate()
            try:
                self._process.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                self._process.kill()
                self._process.wait(timeout=timeout)
        for thread in self._drainers:
            thread.join(timeout=timeout)
        self._drain_stop.set()
        for thread in self._drainers:
            thread.join()
        if self._announcement is not None:
            SlotDiscoveryRegistry(home=self._home).withdraw(
                self._announcement.slot_id,
                pid=self.pid,
            )
        return self._process.returncode

    def __enter__(self) -> ManagedTargetProcess:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.terminate()


class PythonZeroPatchLauncher:
    """Launches unmodified Python apps with an injected loopback JRP/1.0 slot."""

    def __init__(self, home: str | Path | None = None) -> None:
        self._home = resolve_jizai_home(home)
        self._registry = SlotDiscoveryRegistry(home=self._home)

    @property
    def home(self) -> Path:
        return self._home

    def launch(
        self,
        *,
        script: str | Path | None = None,
        module: str | None = None,
        args: Sequence[str] = (),
        app_name: str | None = None,
        cwd: str | Path | None = None,
        root_expr: str = "",
        auth_token: str | None = None,
        wait_timeout: float = 5.0,
        access_mode: str = "mutable",
        detached: bool = False,
    ) -> ManagedTargetProcess:
        """Start an unmodified Python script or module and wait for its JRP slot."""
        if bool(script) == bool(module):
            raise ValueError("Specify exactly one of 'script' or 'module'")
        if not isinstance(detached, bool):
            raise TypeError('detached must be a bool')

        effective_app_name = app_name
        cmd: list[str] = [sys.executable, "-m", "jizaihou.launcher.bootstrap_python"]
        if script is not None:
            script_path = Path(script).resolve()
            if not script_path.exists():
                raise FileNotFoundError(f"Target script not found: {script_path}")
            if not effective_app_name:
                effective_app_name = script_path.stem
            cmd.extend(["--script", str(script_path)])
        else:
            assert module is not None
            if not effective_app_name:
                effective_app_name = module.rsplit(".", 1)[-1]
            cmd.extend(["--module", module])

        cmd.extend(["--app-name", effective_app_name, "--home", str(self._home)])
        if root_expr:
            cmd.extend(["--root-expr", root_expr])
        if auth_token:
            cmd.extend(["--auth-token", auth_token])
        if access_mode:
            cmd.extend(["--access-mode", access_mode])
        if detached:
            cmd.append('--detached')
        if args:
            cmd.append("--")
            cmd.extend(str(a) for a in args)

        env = os.environ.copy()
        package_root = str(Path(__file__).resolve().parents[2])
        existing_pypath = env.get("PYTHONPATH", "")
        env["PYTHONPATH"] = (
            f"{package_root}{os.pathsep}{existing_pypath}" if existing_pypath else package_root
        )
        env.setdefault("JIZAIHOU_DISABLE_PLUGINS", "1")

        proc = subprocess.Popen(
            cmd,
            cwd=str(cwd) if cwd is not None else None,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            errors='replace',
            shell=False,
        )
        managed = ManagedTargetProcess(proc, None, home=self._home, auth_token=auth_token)

        client = JrpLoopbackClient(timeout=min(1.0, max(0.2, wait_timeout)))
        deadline = time.monotonic() + float(wait_timeout)
        last_error: str = ""

        while time.monotonic() < deadline:
            if proc.poll() is not None:
                managed.terminate()
                raise RuntimeError(
                    f"Target process exited early (code={proc.returncode}): {managed.output_tail['stderr'].strip()}"
                )

            active = self._registry.list_active(app_name=effective_app_name)
            for ann in active:
                if ann.pid != proc.pid:
                    continue
                try:
                    client.handshake(ann.endpoint, auth_token=auth_token)
                    managed._announcement = ann
                    return managed
                except Exception as exc:
                    last_error = str(exc)

            time.sleep(0.05)

        managed.terminate(timeout=2.0)
        detail = last_error or managed.output_tail['stderr'].strip() or "no slot announcement received"
        raise TimeoutError(
            f"Timed out waiting {wait_timeout}s for JRP slot of {effective_app_name!r}: {detail}"
        )


def _bootstrap_main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m jizaihou.launcher.bootstrap_python",
        description="Zero-patch bootstrapper that mounts a JRP/1.0 slot before running a Python target.",
    )
    target_group = parser.add_mutually_exclusive_group(required=True)
    target_group.add_argument("--script", help="Path to target Python script")
    target_group.add_argument("--module", help="Dotted name of target Python module")
    parser.add_argument("--app-name", required=True, help="Logical app name for slot discovery")
    parser.add_argument("--home", default=None, help="Jizaihou home directory for slot discovery")
    parser.add_argument("--root-expr", default="", help="Optional 'mod:attr' root anchor expression")
    parser.add_argument("--auth-token", default=None, help="Optional JRP bearer auth token")
    parser.add_argument('--detached', action='store_true', help='Discard target output after startup')
    parser.add_argument(
        "--access-mode",
        default="mutable",
        help="Optional JRP slot access mode (e.g. 'mutable' or 'read_only')",
    )
    parser.add_argument("target_args", nargs=argparse.REMAINDER, help="Arguments passed to target")

    ns = parser.parse_args(list(argv) if argv is not None else None)
    target_args = list(ns.target_args)
    if target_args and target_args[0] == "--":
        target_args = target_args[1:]

    sniffer = RuntimeRootSniffer(root_expr=ns.root_expr)
    root_view = sniffer.build_root_view()
    slot_id = f"{ns.app_name}-{os.getpid()}"
    slot = LiveStateSlot(
        slot_id,
        root_view,
        app_name=ns.app_name,
        dispatch_hook=sniffer.dispatch_hook,
    )
    mount_kwargs: dict[str, Any] = {
        "app_name": ns.app_name,
        "port": 0,
        "auth_token": ns.auth_token,
        "home": ns.home,
        "auto_announce": True,
    }
    if "access_mode" in inspect.signature(mount_reality_slot).parameters:
        mount_kwargs["access_mode"] = ns.access_mode
    server = mount_reality_slot(slot, **mount_kwargs)
    if ns.detached:
        with open(os.devnull, 'w') as output:
            for stream in (sys.stdout, sys.stderr):
                stream.flush()
                os.dup2(output.fileno(), stream.fileno())

    stopped = threading.Event()

    def _cleanup() -> None:
        if stopped.is_set():
            return
        stopped.set()
        try:
            server.stop()
        except Exception:
            pass

    atexit.register(_cleanup)

    def _handle_signal(signum: int, _frame: Any) -> None:
        _cleanup()
        raise SystemExit(128 + signum)

    for sig_name in ("SIGTERM", "SIGINT"):
        sig = getattr(signal, sig_name, None)
        if sig is not None:
            try:
                signal.signal(sig, _handle_signal)
            except Exception:
                pass

    try:
        if ns.script:
            script_path = str(Path(ns.script).resolve())
            script_dir = str(Path(script_path).parent)
            if script_dir not in sys.path:
                sys.path.insert(0, script_dir)
            sys.argv = [script_path, *target_args]
            runpy.run_path(script_path, run_name="__main__")
        else:
            sys.argv = [ns.module, *target_args]
            runpy.run_module(ns.module, run_name="__main__", alter_sys=True)
    finally:
        _cleanup()

    return 0


if __name__ == "__main__":
    raise SystemExit(_bootstrap_main())
