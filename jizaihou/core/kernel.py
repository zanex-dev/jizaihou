"""Fault-isolated three-slot microkernel for jizaihou."""

from __future__ import annotations

from dataclasses import dataclass
from importlib import metadata as importlib_metadata
import logging
import os
from pathlib import Path
import re
from typing import Any, Callable, Iterable, Mapping

from jizaihou.core.contracts import PROVIDER_KINDS
from jizaihou.core.storage import ENV_HOME, JizaiSQLiteHub, resolve_jizai_home

logger = logging.getLogger(__name__)

ENV_DISABLE_PLUGINS = "JIZAIHOU_DISABLE_PLUGINS"
ENV_DISABLED_PLUGINS = "JIZAIHOU_DISABLED_PLUGINS"

PLUGIN_ENTRY_POINT_GROUP = "jizaihou.plugins"
_PROVIDER_KIND_SET: frozenset[str] = frozenset(PROVIDER_KINDS)
_TRUTHY_VALUES: frozenset[str] = frozenset({"1", "true", "yes", "on"})


def is_plugins_disabled(env: Mapping[str, str] | None = None) -> bool:
    """Return True when global plugin loading is disabled via environment variable."""
    environ = os.environ if env is None else env
    raw = (environ.get(ENV_DISABLE_PLUGINS) or "").strip().lower()
    return raw in _TRUTHY_VALUES


def get_disabled_plugin_names(env: Mapping[str, str] | None = None) -> frozenset[str]:
    """Parse JIZAIHOU_DISABLED_PLUGINS into a normalized frozenset of plugin names."""
    environ = os.environ if env is None else env
    raw = (environ.get(ENV_DISABLED_PLUGINS) or "").strip()
    if not raw:
        return frozenset()
    tokens = re.split(r"[,;\s]+", raw)
    return frozenset(tok.strip().lower() for tok in tokens if tok.strip())


@dataclass(frozen=True, slots=True)
class HookError:
    """Captured exception raised by a hook handler during HookBus.emit."""

    event: str
    plugin_name: str | None
    handler_name: str
    error: str


@dataclass(frozen=True, slots=True)
class HookEmitResult:
    """Aggregated outcome of emitting an event on HookBus."""

    event: str
    results: tuple[Any, ...] = ()
    errors: tuple[HookError, ...] = ()

    @property
    def ok(self) -> bool:
        return len(self.errors) == 0


@dataclass(frozen=True, slots=True)
class _HookEntry:
    priority: int
    order: int
    plugin_name: str | None
    handler: Callable[..., Any]


class HookBus:
    """Slot 1: Fault-isolated, priority-ordered hook bus."""

    def __init__(self) -> None:
        self._entries: dict[str, list[_HookEntry]] = {}
        self._seq: int = 0

    def register(
        self,
        event: str,
        handler: Callable[..., Any],
        *,
        plugin_name: str | None = None,
        priority: int = 100,
    ) -> None:
        if not isinstance(event, str) or not event.strip():
            raise ValueError("Hook event name must be a non-empty string")
        if not callable(handler):
            raise TypeError("Hook handler must be callable")
        bucket = self._entries.setdefault(event, [])
        self._seq += 1
        bucket.append(
            _HookEntry(
                priority=int(priority),
                order=self._seq,
                plugin_name=plugin_name,
                handler=handler,
            )
        )
        bucket.sort(key=lambda item: (item.priority, item.order))

    def unregister(self, event: str, handler: Callable[..., Any]) -> bool:
        bucket = self._entries.get(event)
        if not bucket:
            return False
        before = len(bucket)
        bucket[:] = [item for item in bucket if item.handler is not handler]
        if not bucket:
            self._entries.pop(event, None)
        return len(bucket) < before

    def unregister_plugin(self, plugin_name: str) -> int:
        removed = 0
        for event in list(self._entries):
            bucket = self._entries[event]
            before = len(bucket)
            bucket[:] = [item for item in bucket if item.plugin_name != plugin_name]
            removed += before - len(bucket)
            if not bucket:
                self._entries.pop(event, None)
        return removed

    def emit(self, event: str, *args: Any, **kwargs: Any) -> HookEmitResult:
        entries = list(self._entries.get(event, ()))
        results: list[Any] = []
        errors: list[HookError] = []
        for entry in entries:
            try:
                results.append(entry.handler(*args, **kwargs))
            except Exception as exc:  # noqa: BLE001 — fault isolation
                handler_name = getattr(entry.handler, "__qualname__", repr(entry.handler))
                logger.warning(
                    "Hook handler %s failed on event %s (plugin=%s): %s",
                    handler_name,
                    event,
                    entry.plugin_name,
                    exc,
                )
                errors.append(
                    HookError(
                        event=event,
                        plugin_name=entry.plugin_name,
                        handler_name=handler_name,
                        error=f"{type(exc).__name__}: {exc}",
                    )
                )
        return HookEmitResult(event=event, results=tuple(results), errors=tuple(errors))

    def list_events(self) -> tuple[str, ...]:
        return tuple(sorted(self._entries))

    def handler_count(self, event: str | None = None) -> int:
        if event is None:
            return sum(len(bucket) for bucket in self._entries.values())
        return len(self._entries.get(event, ()))


@dataclass(frozen=True, slots=True)
class ProviderRegistration:
    """Metadata and implementation registered in a ProviderRegistry slot."""

    kind: str
    name: str
    provider: Any
    priority: int = 100
    plugin_name: str | None = None
    order: int = 0


class ProviderRegistry:
    """Slot 2: Kind-validated, priority-ordered provider registry."""

    def __init__(self, allowed_kinds: Iterable[str] = PROVIDER_KINDS) -> None:
        self._allowed_kinds: frozenset[str] = frozenset(allowed_kinds)
        self._buckets: dict[str, list[ProviderRegistration]] = {
            kind: [] for kind in self._allowed_kinds
        }
        self._seq: int = 0
        self._listeners: list[Callable[[], Any]] = []

    def add_listener(self, callback: Callable[[], Any]) -> None:
        if callback not in self._listeners:
            self._listeners.append(callback)

    def remove_listener(self, callback: Callable[[], Any]) -> None:
        if callback in self._listeners:
            self._listeners.remove(callback)

    def _notify_changed(self) -> None:
        for callback in tuple(self._listeners):
            callback()

    def _validate_kind(self, kind: str) -> str:
        if not isinstance(kind, str) or kind not in self._allowed_kinds:
            choices = ", ".join(sorted(self._allowed_kinds))
            raise ValueError(f"Unknown provider kind {kind!r}; expected one of: {choices}")
        return kind

    def register(
        self,
        kind: str,
        name: str,
        provider: Any,
        *,
        priority: int = 100,
        plugin_name: str | None = None,
        replace: bool = True,
    ) -> ProviderRegistration:
        valid_kind = self._validate_kind(kind)
        if not isinstance(name, str) or not name.strip():
            raise ValueError("Provider name must be a non-empty string")
        bucket = self._buckets[valid_kind]
        if any(item.name == name and item.plugin_name == plugin_name for item in bucket):
            if not replace:
                raise ValueError(f"Provider {valid_kind}:{name} is already registered")
            bucket[:] = [item for item in bucket
                         if not (item.name == name and item.plugin_name == plugin_name)]
        self._seq += 1
        reg = ProviderRegistration(
            kind=valid_kind,
            name=name,
            provider=provider,
            priority=int(priority),
            plugin_name=plugin_name,
            order=self._seq,
        )
        bucket.append(reg)
        bucket.sort(key=lambda item: (item.priority, item.order))
        self._notify_changed()
        return reg

    def unregister(self, kind: str, name: str) -> bool:
        valid_kind = self._validate_kind(kind)
        bucket = self._buckets[valid_kind]
        before = len(bucket)
        bucket[:] = [item for item in bucket if item.name != name]
        if len(bucket) < before:
            self._notify_changed()
        return len(bucket) < before

    def unregister_plugin(self, plugin_name: str) -> int:
        removed = 0
        for bucket in self._buckets.values():
            before = len(bucket)
            bucket[:] = [item for item in bucket if item.plugin_name != plugin_name]
            removed += before - len(bucket)
        if removed:
            self._notify_changed()
        return removed

    def get(self, kind: str, name: str | None = None) -> Any | None:
        valid_kind = self._validate_kind(kind)
        bucket = self._buckets[valid_kind]
        if not bucket:
            return None
        if name is None:
            return bucket[0].provider
        for item in bucket:
            if item.name == name:
                return item.provider
        return None

    def list(self, kind: str) -> tuple[ProviderRegistration, ...]:
        valid_kind = self._validate_kind(kind)
        return tuple(self._buckets[valid_kind])

    def list_providers(self, kind: str) -> tuple[Any, ...]:
        return tuple(item.provider for item in self.list(kind))

    def snapshot(self) -> dict[str, list[str]]:
        return {
            kind: [item.name for item in bucket]
            for kind, bucket in sorted(self._buckets.items())
        }


@dataclass(frozen=True, slots=True)
class CommandRegistration:
    """Registered CLI/extension command."""

    name: str
    handler: Callable[..., Any]
    summary: str = ""
    plugin_name: str | None = None


class CommandRegistry:
    """Slot 3: Extensible command registry."""

    def __init__(self) -> None:
        self._commands: dict[str, CommandRegistration] = {}

    def register(
        self,
        name: str,
        handler: Callable[..., Any],
        *,
        summary: str = "",
        plugin_name: str | None = None,
        replace: bool = False,
    ) -> CommandRegistration:
        if not isinstance(name, str) or not name.strip():
            raise ValueError("Command name must be a non-empty string")
        if not callable(handler):
            raise TypeError("Command handler must be callable")
        if name in self._commands and not replace:
            raise ValueError(f"Command {name!r} is already registered")
        reg = CommandRegistration(
            name=name,
            handler=handler,
            summary=str(summary),
            plugin_name=plugin_name,
        )
        self._commands[name] = reg
        return reg

    def unregister(self, name: str) -> bool:
        return self._commands.pop(name, None) is not None

    def unregister_plugin(self, plugin_name: str) -> int:
        to_remove = [
            name for name, reg in self._commands.items() if reg.plugin_name == plugin_name
        ]
        for name in to_remove:
            self._commands.pop(name, None)
        return len(to_remove)

    def get(self, name: str) -> CommandRegistration | None:
        return self._commands.get(name)

    def list_commands(self) -> tuple[CommandRegistration, ...]:
        return tuple(self._commands[name] for name in sorted(self._commands))

    def dispatch(self, name: str, *args: Any, **kwargs: Any) -> Any:
        reg = self._commands.get(name)
        if reg is None:
            raise KeyError(f"Unknown command: {name!r}")
        return reg.handler(*args, **kwargs)


@dataclass(frozen=True, slots=True)
class PluginLoadRecord:
    """Outcome of loading a plugin into JizaiKernel."""

    name: str
    status: str  # "loaded" | "skipped" | "failed"
    source: str
    version: str = "0.0.0"
    error: str | None = None


class PluginContext:
    """Scoped registration facade passed to plugin setup(ctx)."""

    def __init__(self, kernel: JizaiKernel, plugin_name: str) -> None:
        self._kernel = kernel
        self._plugin_name = plugin_name

    @property
    def kernel(self) -> JizaiKernel:
        return self._kernel

    @property
    def plugin_name(self) -> str:
        return self._plugin_name

    @property
    def home(self) -> Path:
        return self._kernel.home

    @property
    def storage(self) -> JizaiSQLiteHub:
        return self._kernel.storage

    def register_hook(
        self,
        event: str,
        handler: Callable[..., Any],
        *,
        priority: int = 100,
    ) -> None:
        self._kernel.hooks.register(
            event,
            handler,
            plugin_name=self._plugin_name,
            priority=priority,
        )

    def register_provider(
        self,
        kind: str,
        name: str,
        provider: Any,
        *,
        priority: int = 100,
        replace: bool = True,
    ) -> ProviderRegistration:
        return self._kernel.providers.register(
            kind,
            name,
            provider,
            priority=priority,
            plugin_name=self._plugin_name,
            replace=replace,
        )

    def register_command(
        self,
        name: str,
        handler: Callable[..., Any],
        *,
        summary: str = "",
        replace: bool = False,
    ) -> CommandRegistration:
        return self._kernel.commands.register(
            name,
            handler,
            summary=summary,
            plugin_name=self._plugin_name,
            replace=replace,
        )


class JizaiKernel:
    """Fault-isolated three-slot microkernel (hooks, providers, commands)."""

    def __init__(
        self,
        *,
        home: str | Path | None = None,
        db_path: str | Path | None = None,
        storage: JizaiSQLiteHub | None = None,
        env: Mapping[str, str] | None = None,
        auto_load_plugins: bool = True,
    ) -> None:
        self._env = dict(os.environ if env is None else env)
        self._home = resolve_jizai_home(home, env=self._env)
        self._owns_storage = storage is None
        if storage is not None:
            self._storage = storage
        elif db_path is not None:
            self._storage = JizaiSQLiteHub(db_path=db_path)
        else:
            self._storage = JizaiSQLiteHub(home=self._home, env=self._env)

        self.hooks = HookBus()
        self.providers = ProviderRegistry(PROVIDER_KINDS)
        self.commands = CommandRegistry()

        self._plugins: dict[str, Any] = {}
        self._plugin_records: dict[str, PluginLoadRecord] = {}

        if auto_load_plugins:
            self.load_entry_point_plugins()

    @property
    def home(self) -> Path:
        return self._home

    @property
    def storage(self) -> JizaiSQLiteHub:
        return self._storage

    @property
    def loaded_plugins(self) -> tuple[str, ...]:
        return tuple(sorted(self._plugins))

    @property
    def plugin_records(self) -> tuple[PluginLoadRecord, ...]:
        return tuple(self._plugin_records[k] for k in sorted(self._plugin_records))

    def _cleanup_plugin_slots(self, plugin_name: str) -> None:
        self.hooks.unregister_plugin(plugin_name)
        self.providers.unregister_plugin(plugin_name)
        self.commands.unregister_plugin(plugin_name)

    def register_plugin(
        self,
        plugin: Any,
        *,
        name: str | None = None,
        source: str = "manual",
    ) -> PluginLoadRecord:
        """Load a single plugin object (must expose setup(ctx) or be callable(ctx))."""
        resolved_name = (
            name
            or getattr(plugin, "name", None)
            or getattr(plugin, "__name__", None)
            or type(plugin).__name__
        )
        plugin_name = str(resolved_name).strip()
        if not plugin_name:
            raise ValueError("Plugin name must be non-empty")

        version = str(getattr(plugin, "version", "0.0.0"))
        disabled = get_disabled_plugin_names(self._env)
        if plugin_name.lower() in disabled:
            record = PluginLoadRecord(
                name=plugin_name,
                status="skipped",
                source=source,
                version=version,
                error="disabled via JIZAIHOU_DISABLED_PLUGINS",
            )
            self._plugin_records[plugin_name] = record
            return record

        if plugin_name in self._plugins:
            self.unload_plugin(plugin_name)

        ctx = PluginContext(self, plugin_name)
        try:
            setup_fn = getattr(plugin, "setup", None)
            if callable(setup_fn):
                setup_fn(ctx)
            elif callable(plugin):
                plugin(ctx)
            else:
                raise TypeError(
                    f"Plugin {plugin_name!r} must expose a callable setup(ctx) or be callable"
                )
        except Exception as exc:  # noqa: BLE001 — fault isolation
            self._cleanup_plugin_slots(plugin_name)
            logger.warning("Plugin %s failed during setup: %s", plugin_name, exc)
            record = PluginLoadRecord(
                name=plugin_name,
                status="failed",
                source=source,
                version=version,
                error=f"{type(exc).__name__}: {exc}",
            )
            self._plugin_records[plugin_name] = record
            return record

        self._plugins[plugin_name] = plugin
        record = PluginLoadRecord(
            name=plugin_name,
            status="loaded",
            source=source,
            version=version,
        )
        self._plugin_records[plugin_name] = record
        return record

    def unload_plugin(self, plugin_name: str) -> bool:
        plugin = self._plugins.pop(plugin_name, None)
        self._cleanup_plugin_slots(plugin_name)
        if plugin is None:
            return False
        teardown_fn = getattr(plugin, "teardown", None)
        if callable(teardown_fn):
            try:
                teardown_fn(self)
            except Exception as exc:  # noqa: BLE001 — fault isolation
                logger.warning("Plugin %s failed during teardown: %s", plugin_name, exc)
        return True

    def load_entry_point_plugins(
        self,
        *,
        group: str = PLUGIN_ENTRY_POINT_GROUP,
        entry_points: Iterable[Any] | None = None,
    ) -> list[PluginLoadRecord]:
        """Discover and load plugins from importlib.metadata entry points."""
        if is_plugins_disabled(self._env):
            return []
        disabled = get_disabled_plugin_names(self._env)
        discovered = (
            list(importlib_metadata.entry_points(group=group))
            if entry_points is None
            else list(entry_points)
        )
        records: list[PluginLoadRecord] = []
        for ep in discovered:
            ep_name = str(getattr(ep, "name", "")).strip() or repr(ep)
            ep_value = str(getattr(ep, "value", ep_name))
            if ep_name.lower() in disabled:
                record = PluginLoadRecord(
                    name=ep_name,
                    status="skipped",
                    source=ep_value,
                    error="disabled via JIZAIHOU_DISABLED_PLUGINS",
                )
                self._plugin_records[ep_name] = record
                records.append(record)
                continue
            try:
                factory = ep.load()
                plugin_obj = factory() if callable(factory) and not hasattr(factory, "setup") else factory
            except Exception as exc:  # noqa: BLE001 — fault isolation
                logger.warning("Entry point %s failed to load: %s", ep_name, exc)
                record = PluginLoadRecord(
                    name=ep_name,
                    status="failed",
                    source=ep_value,
                    error=f"{type(exc).__name__}: {exc}",
                )
                self._plugin_records[ep_name] = record
                records.append(record)
                continue
            records.append(self.register_plugin(plugin_obj, name=ep_name, source=ep_value))
        return records

    def status(self) -> dict[str, Any]:
        return {
            "home": str(self._home),
            "plugins_disabled": is_plugins_disabled(self._env),
            "disabled_plugins": sorted(get_disabled_plugin_names(self._env)),
            "loaded_plugins": list(self.loaded_plugins),
            "plugin_records": [
                {
                    "name": rec.name,
                    "status": rec.status,
                    "source": rec.source,
                    "version": rec.version,
                    "error": rec.error,
                }
                for rec in self.plugin_records
            ],
            "hooks": list(self.hooks.list_events()),
            "providers": self.providers.snapshot(),
            "commands": [cmd.name for cmd in self.commands.list_commands()],
            "storage": self._storage.stats(),
        }

    def close(self) -> None:
        for plugin_name in list(self._plugins):
            self.unload_plugin(plugin_name)
        if self._owns_storage:
            self._storage.close()

    def __enter__(self) -> JizaiKernel:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()


__all__ = [
    "CommandRegistration",
    "CommandRegistry",
    "ENV_DISABLED_PLUGINS",
    "ENV_DISABLE_PLUGINS",
    "ENV_HOME",
    "HookBus",
    "HookEmitResult",
    "HookError",
    "JizaiKernel",
    "PLUGIN_ENTRY_POINT_GROUP",
    "PluginContext",
    "PluginLoadRecord",
    "ProviderRegistration",
    "ProviderRegistry",
    "get_disabled_plugin_names",
    "is_plugins_disabled",
    "resolve_jizai_home",
]
