"""Shinobu host plugin bridge for jizaihou (pure-stdlib duck-typed ToolSpec)."""

from __future__ import annotations

from dataclasses import dataclass
import inspect
import json
import os
from pathlib import Path
import sys
import threading
from typing import Any, Callable, Mapping, Sequence

from jizaihou import __version__
from jizaihou.bridges.mcp_stdio import build_jizai_tool_specs
from jizaihou.engine import JizaiEngine


@dataclass(frozen=True, slots=True)
class _DuckToolSpec:
    name: str
    description: str
    parameters: dict[str, Any]
    handler: Callable[..., Any]
    read_only: bool = False


class _LazyEngineProxy:
    """Defer JizaiEngine (and SQLite) initialization until a tool or snapshot actually runs."""

    def __init__(self, loader: Callable[[], JizaiEngine]) -> None:
        self._loader = loader

    def __getattr__(self, name: str) -> Any:
        return getattr(self._loader(), name)


class JizaiShinobuPlugin:
    """Entry-point plugin mounting jizaihou tools, CLI, hooks, and console snapshot."""

    name = "jizaihou"
    plugin_id = "jizaihou"
    version = __version__

    def __init__(
        self,
        *,
        home: str | Path | None = None,
        read_only: bool = False,
    ) -> None:
        self._home: str | Path | None = home
        self._read_only = bool(read_only)
        self._kernel_home: Path | None = None
        self._engine_lock = threading.RLock()
        self._engine: JizaiEngine | None = None
        self._closed = False

    def _bind_kernel(self, kernel: Any) -> None:
        if kernel is None:
            return
        kernel_home = getattr(kernel, "home", None)
        if kernel_home is not None and self._kernel_home is None:
            self._kernel_home = Path(kernel_home)

    def _resolve_engine_home(self) -> str | Path | None:
        if self._home is not None:
            return self._home
        if os.environ.get("JIZAIHOU_HOME", "").strip():
            return None
        if self._kernel_home is not None:
            isolated = os.environ.get("SHINOBU_ISOLATED_PLUGIN_HOMES", "").strip().lower()
            force_isolated = isolated in {"1", "true", "yes", "on"}
            is_prod_shinobu = False
            if not force_isolated:
                try:
                    is_prod_shinobu = (
                        self._kernel_home.expanduser().resolve()
                        == (Path.home() / ".shinobu").resolve()
                    )
                except OSError:
                    is_prod_shinobu = False
            if is_prod_shinobu:
                return None
            return self._kernel_home / "jizaihou"
        return None

    def _get_engine(self, kernel: Any = None) -> JizaiEngine:
        with self._engine_lock:
            if self._closed:
                raise RuntimeError("JizaiShinobuPlugin is closed")
            self._bind_kernel(kernel)
            if self._engine is None:
                self._engine = JizaiEngine(home=self._resolve_engine_home())
            return self._engine

    @property
    def engine(self) -> JizaiEngine:
        return self._get_engine()

    def register_tools(self, registry: Any = None) -> list[Any]:
        self._bind_kernel(registry)
        host_mod = sys.modules.get(type(registry).__module__) if registry is not None else None
        host_tool_cls = getattr(host_mod, "ToolSpec", None) if host_mod is not None else None
        if not (isinstance(host_tool_cls, type) and host_tool_cls.__name__ == "ToolSpec"):
            host_tool_cls = None
        engine_proxy: Any = _LazyEngineProxy(lambda: self._get_engine(registry))
        specs: list[Any] = []
        for spec in build_jizai_tool_specs(engine_proxy, read_only=self._read_only):
            if host_tool_cls is not None:
                raw_handler = spec.handler

                def _make_host_handler(fn: Callable[[Mapping[str, Any]], Any]) -> Callable[..., str]:
                    def _wrapped(**kwargs: Any) -> str:
                        result = fn(kwargs)
                        if isinstance(result, str):
                            return result
                        return json.dumps(result, ensure_ascii=False, sort_keys=True, default=str)

                    return _wrapped

                item: Any = host_tool_cls(
                    name=spec.name,
                    description=spec.description,
                    parameters=spec.input_schema,
                    handler=_make_host_handler(raw_handler),
                )
            else:
                item = _DuckToolSpec(
                    name=spec.name,
                    description=spec.description,
                    parameters=spec.input_schema,
                    handler=spec.handler,
                    read_only=spec.read_only,
                )
            if registry is not None:
                if hasattr(registry, "register_tool"):
                    registry.register_tool(item, replace=True)
                elif hasattr(registry, "register"):
                    registry.register(item)
                elif hasattr(registry, "append"):
                    registry.append(item)
            specs.append(item)
        return [] if (registry is not None and hasattr(registry, "register_tool")) else specs

    def register_cli(self, subparsers: Any) -> None:
        if hasattr(subparsers, "add_parser"):
            subparsers.add_parser("jizai", help="Jizaihou tiered actuation commands")

    def register_hooks(self, hook_bus: Any) -> None:
        if hasattr(hook_bus, "register"):
            hook_bus.register("pulse", lambda _ctx=None: self.console_snapshot())

    def console_snapshot(self) -> dict[str, Any]:
        eng = self._get_engine()
        return {
            "plugin": self.plugin_id,
            "version": self.version,
            "banner": eng.render_pulse_banner(),
            "status": eng.status(),
        }

    def build_copilot_snapshot(
        self,
        *,
        app_name: str | None = None,
        paths: Sequence[str] = (),
        max_slots: int = 3,
    ) -> dict[str, Any]:
        """Build a compact, strictly read-only software copilot state snapshot."""
        from jizaihou.bridges.reiji import _sanitize_observation

        eng = self._get_engine()
        limit = max(0, int(max_slots))
        norm_paths = tuple(str(p).strip() for p in paths if str(p).strip())
        target_app = app_name.strip().lower() if isinstance(app_name, str) and app_name.strip() else None

        entries: list[dict[str, Any]] = []

        # 1) In-process registered state slots (read-only inspect)
        for slot_name in sorted(eng.state_slots):
            if len(entries) >= limit:
                break
            slot = eng.state_slots[slot_name]
            slot_app = str(getattr(slot, "app_name", slot_name))
            if target_app is not None and target_app not in (slot_app.lower(), slot_name.lower()):
                continue
            state_map: dict[str, Any] = {}
            inspect_paths = norm_paths if norm_paths else (".",)
            for path in inspect_paths:
                try:
                    res = slot.inspect(path)
                    state_map[path] = res.get("value") if isinstance(res, Mapping) else res
                except Exception as exc:
                    state_map[path] = {"error": str(exc)}
            entries.append(
                {
                    "slot": slot_name,
                    "app_name": slot_app,
                    "source": "in_process",
                    "read_only": True,
                    "state": state_map,
                }
            )

        # 2) Discovered loopback JRP slots (read-only inspect)
        if len(entries) < limit and hasattr(eng, "slot_discovery"):
            for disc in eng.slot_discovery.list_active():
                if len(entries) >= limit:
                    break
                disc_app = str(getattr(disc, "app_name", ""))
                disc_ep = str(getattr(disc, "endpoint", ""))
                if not disc_ep:
                    continue
                if target_app is not None and target_app != disc_app.lower():
                    continue
                state_map = {}
                inspect_paths = norm_paths if norm_paths else (".",)
                for path in inspect_paths:
                    try:
                        res = eng.jrp_client.inspect(disc_ep, path)
                        state_map[path] = res.get("value") if isinstance(res, Mapping) else res
                    except Exception as exc:
                        state_map[path] = {"error": str(exc)}
                entries.append(
                    {
                        "slot": disc_ep,
                        "app_name": disc_app or disc_ep,
                        "source": "jrp_loopback",
                        "read_only": True,
                        "state": state_map,
                    }
                )

        entries = _sanitize_observation(entries)
        if entries:
            lines = ["[Jizaihou Read-Only Copilot Snapshot]"]
            for item in entries:
                compact_state = json.dumps(item["state"], ensure_ascii=False, sort_keys=True, default=str)
                if len(compact_state) > 400:
                    compact_state = compact_state[:397] + "..."
                lines.append(f"- {item['app_name']} ({item['slot']}): {compact_state}")
            text = "\n".join(lines)
        else:
            text = ""

        return {
            "plugin": self.plugin_id,
            "version": self.version,
            "read_only": True,
            "app_name": _sanitize_observation(app_name),
            "slots": entries,
            "slot_count": len(entries),
            "text": text,
        }

    def build_signal_context_snapshot(
        self, *, pid: int | None = None, log_paths: Sequence[str | Path] = (),
        roi_hwnd: int | None = None, roi: tuple[int, int, int, int] | None = None,
        roi_lang: str = '', session_id: str | None = None, duration_sec: float = 0.0,
        top_k: int = 3,
    ) -> dict[str, Any]:
        """按目标获取脱敏事实包；空目标不触碰懒引擎及 SQLite。"""
        result = dict(plugin=self.plugin_id, version=self.version, read_only=True,
                      has_signal=False, packet=None, text='')
        if pid is None and not log_paths and roi_hwnd is None and session_id is None:
            return result
        from jizaihou.signal import SignalSanitizer, capture_signal_snapshot

        if session_id is not None:
            packet = self._get_engine().poll_signal_session(session_id)
        elif roi_hwnd is not None:
            packet = self._get_engine().signal_snapshot(
                pid=pid, log_paths=log_paths, roi_hwnd=roi_hwnd, roi=roi, roi_lang=roi_lang,
                duration_sec=duration_sec, top_k=top_k)
        else:
            packet = capture_signal_snapshot(pid=pid, log_paths=log_paths,
                                             duration_sec=duration_sec, top_k=top_k).to_dict()
        sanitizer = SignalSanitizer(strip_ansi=True)
        def clean(value):
            if isinstance(value, str):
                return sanitizer.sanitize_text(value)
            if isinstance(value, Mapping):
                return {clean(k): clean(v) for k, v in value.items()}
            if isinstance(value, (tuple, list)):
                return [clean(v) for v in value]
            return value

        packet = clean(packet)
        packet['sketch'] = str(packet.get('sketch', '')).encode('utf-8')[:512].decode('utf-8', errors='ignore')
        packet['top_templates'] = (packet.get('top_templates') or [])[:max(0, top_k)]
        compact = {k: packet.get(k) for k in
                   ('phase', 'quiet_ms', 'prompt_detected', 'net_waiting', 'sketch', 'top_templates')}
        result.update(has_signal=True, packet=packet, text='[Jizaihou Read-Only Signal Snapshot]\n'
                      + json.dumps(compact, ensure_ascii=False, separators=(',', ':'), default=str))
        return result

    def inject_trailing_copilot_context(
        self,
        messages: Sequence[Mapping[str, Any]],
        *,
        app_name: str | None = None,
        paths: Sequence[str] = (),
        max_slots: int = 3,
        role: str = "user",
        signal_snapshot: dict[str, Any] | None = None,
    ) -> list[dict[str, Any]]:
        """Append a trailing read-only copilot snapshot without touching the L0 system prompt."""
        cloned: list[dict[str, Any]] = [dict(msg) for msg in messages]
        snapshot = self.build_copilot_snapshot(
            app_name=app_name,
            paths=paths,
            max_slots=max_slots,
        ) if signal_snapshot is None or app_name or paths or self._engine is not None else {'text': '', 'slot_count': 0}
        signal_text = str((signal_snapshot or {}).get('text') or '')
        from jizaihou.bridges.reiji import _sanitize_observation

        text = _sanitize_observation('\n'.join(part for part in (snapshot['text'], signal_text) if part))
        if not text:
            return cloned
        cloned.append(
            {
                "role": 'user' if signal_text else role,
                "content": text,
                "metadata": {
                    "source": "jizaihou.copilot_snapshot",
                    "read_only": True,
                    "slot_count": snapshot["slot_count"],
                },
            }
        )
        return cloned

    @staticmethod
    def _accepts_named_sensor(register_fn: Any) -> bool:
        try:
            sig = inspect.signature(register_fn)
        except (TypeError, ValueError):
            return False
        params = list(sig.parameters.values())
        if any(p.kind is inspect.Parameter.VAR_POSITIONAL for p in params):
            return True
        positional = [
            p
            for p in params
            if p.kind in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
        ]
        return len(positional) >= 2

    def register_sensors(self, registry: Any = None) -> list[dict[str, Any]] | dict[str, dict[str, Any]]:
        """Register read-only Jizaihou copilot state sensors into a host sensor registry."""
        self._bind_kernel(registry)
        sensor: dict[str, Any] = {
            "name": "jizai_copilot_snapshot",
            "plugin": self.plugin_id,
            "read_only": True,
            "collect": self.build_copilot_snapshot,
        }
        if registry is not None:
            if hasattr(registry, "register_sensor"):
                if self._accepts_named_sensor(registry.register_sensor):
                    registry.register_sensor(sensor["name"], sensor)
                    if hasattr(registry, "register_sensors"):
                        return {sensor["name"]: sensor}
                else:
                    registry.register_sensor(sensor)
            elif hasattr(registry, "register"):
                registry.register(sensor)
            elif hasattr(registry, "append"):
                registry.append(sensor)
        return [sensor]

    def setup(self, kernel: Any) -> None:
        self._bind_kernel(kernel)
        if hasattr(kernel, "hooks"):
            self.register_hooks(kernel.hooks)

    def close(self) -> None:
        with self._engine_lock:
            self._closed = True
            if self._engine is not None:
                self._engine.close()


def create_plugin(*_args: Any, **kwargs: Any) -> JizaiShinobuPlugin:
    home = kwargs.get("home")
    read_only = bool(kwargs.get("read_only", False))
    return JizaiShinobuPlugin(home=home, read_only=read_only)
