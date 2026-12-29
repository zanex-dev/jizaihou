"""Unified facade engine for the jizaihou tiered actuation microkernel."""

from __future__ import annotations

from collections import ChainMap
from collections.abc import Mapping, Sequence
from contextvars import ContextVar
from copy import deepcopy
from dataclasses import replace
import logging
import re
from pathlib import Path
import sys
import threading
import time
from typing import Any, TYPE_CHECKING
import uuid
import weakref

if TYPE_CHECKING:
    from jizaihou.analyzer.trainer_table import (
        AsyncDeepMiner,
        DeepSlice,
        JizaiTrainerTable,
        QuickTableBuilder,
    )
    from jizaihou.compiler.ooda_loop import OodaController
    from jizaihou.launcher.adapter_emitter import JrpAdapterEmitter
    from jizaihou.launcher.attach_python import AttachedTargetHandle, PythonLivePidAttacher
    from jizaihou.launcher.bootstrap_python import ManagedTargetProcess, PythonZeroPatchLauncher
    from jizaihou.security.backup import JizaiBackupManager
    from jizaihou.signal.sources import LiveSignalSession
    from jizaihou.state.native_slot import NativeProcessSlot

from jizaihou.backends import (
    Win32CaptureBackend,
    Win32HybridUiaBackend,
    Win32InputBackend,
)
from jizaihou.channels.base import ChannelDriver
from jizaihou.channels.tier0_programmatic import Tier0ProgrammaticDriver
from jizaihou.channels.tier1_cdp import LoopbackCdpClient, Tier1CdpDriver, SUPPORTED_CDP_OPERATIONS
from jizaihou.cdp_connections import CdpConnections
from jizaihou.connections import ConnectionManager
from jizaihou.channels.tier1_com import Tier1ComDriver
from jizaihou.channels.tier2_uia import Tier2SemanticUiaDriver, UiaBackend
from jizaihou.channels.tier3_visual import (
    CaptureBackend,
    InputBackend,
    RgbaFrame,
    Tier3VisualFallbackDriver,
)
from jizaihou.compiler import DemonstrationRecorder
from jizaihou.compiler.weaver import JizaishikiCompiler
from jizaihou.core.contracts import (
    ActionIntent,
    ActionReceipt,
    CompiledJizaishiki,
    TargetHandle,
    WindowGeometry,
)
from jizaihou.core.kernel import JizaiKernel
from jizaihou.protocol import (
    CdpPortScanner,
    CdpVirtualStateSlot,
    JrpLoopbackClient,
    PersistentCdpSession,
    SlotDiscoveryRegistry,
    Tier0RealityProtocolDriver,
)
from jizaihou.router import ChannelWaterfallRouter, PostConditionVerifier
from jizaihou.security.live_guard import (
    HumanYieldGuard,
    InputProbe,
    PreDispatchLiveGuard,
    Win32WindowProbe,
    WindowProbe,
)
from jizaihou.security.taint_gate import (
    AuditChainLedger,
    CapabilityScope,
    TaintPolicyGate,
)
from jizaihou.state import LiveStateSlot
from jizaihou.vision import (
    AnchorCatalog,
    OcrBackend,
    PatchAnchorGrounder,
    PatchTemplateMatcher,
    RoiTextReader,
    VisualAnchorRunner,
    compute_roi_pixel_diff,
)

_STATE_ROOT_UNSET = object()
_CDP_SLOT_CLS = CdpVirtualStateSlot


def _is_native_slot(slot: Any) -> bool:
    """不触发 native_slot 导入的前提下判断对象是否为 NativeProcessSlot。"""
    mod = sys.modules.get("jizaihou.state.native_slot")
    cls = getattr(mod, "NativeProcessSlot", None) if mod is not None else None
    return cls is not None and isinstance(slot, cls)


def _same_reading(left: Any, right: Any) -> bool:
    """Compare JSON values without treating booleans as numeric 0 and 1."""
    if isinstance(left, bool) or isinstance(right, bool):
        return left is right
    if isinstance(left, dict) and isinstance(right, dict):
        return left.keys() == right.keys() and all(_same_reading(v, right[k]) for k, v in left.items())
    if isinstance(left, list) and isinstance(right, list):
        return len(left) == len(right) and all(_same_reading(a, b) for a, b in zip(left, right))
    return left == right


def _enumerate_win32_windows(probe: WindowProbe) -> list[dict[str, Any]]:
    if sys.platform != "win32":
        return []
    import ctypes
    from ctypes import wintypes

    user32 = ctypes.windll.user32
    hwnds: list[int] = []

    @ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
    def _cb(hwnd: int, _lparam: int) -> bool:
        if user32.IsWindowVisible(hwnd):
            length = user32.GetWindowTextLengthW(hwnd)
            if length > 0:
                hwnds.append(int(hwnd))
        return True

    try:
        user32.EnumWindows(_cb, 0)
    except OSError:
        return []

    results: list[dict[str, Any]] = []
    for h in hwnds[:50]:
        geom = probe.get_window_geometry(h)
        if geom is not None:
            is_iconic = getattr(user32, "IsIconic", None)
            results.append({**geom.to_dict(), "is_minimized": bool(is_iconic(h)) if callable(is_iconic) else False})
    return results


class _BrowserSlots(Mapping):
    """Expose only the current caller's pages to the existing state driver."""
    def __init__(self, engine):
        self.engine = engine

    def __getitem__(self, key):
        slot = self.engine.cdp_slot(key)
        if slot is None:
            raise KeyError(key)
        return slot

    def __iter__(self):
        return iter(self.engine._browser_slots.get(self.engine.cdp_connections.owner, {}).copy())

    def __len__(self):
        return len(self.engine._browser_slots.get(self.engine.cdp_connections.owner, {}))


class JizaiEngine:
    """High-level facade uniting kernel, security gate, waterfall router, and compiler."""

    def __init__(
        self,
        home: str | Path | None = None,
        *,
        load_plugins: bool = True,
        cdp_reuse: bool = False,
        drivers: Sequence[ChannelDriver] | None = None,
        probe: WindowProbe | None = None,
        capture_backend: CaptureBackend | None = None,
        input_backend: InputBackend | None = None,
        input_probe: InputProbe | None = None,
        uia_backend: UiaBackend | None = None,
        ocr_backend: OcrBackend | None = None,
    ) -> None:
        self.kernel = JizaiKernel(home=home, auto_load_plugins=load_plugins)
        self.probe: WindowProbe = probe or Win32WindowProbe()
        self.live_guard = PreDispatchLiveGuard(self.probe)
        self.human_guard = HumanYieldGuard(input_probe=input_probe)
        self.policy_gate = TaintPolicyGate()
        self.audit_ledger = AuditChainLedger(self.kernel.storage)
        self.compiler = JizaishikiCompiler(self.kernel.storage)
        self._staging: Any | None = None
        self.escalation_advisor: Any | None = None
        self._ooda: OodaController | None = None
        self._backup_manager: JizaiBackupManager | None = None
        self._backup_lock = threading.RLock()
        self.cdp_client = LoopbackCdpClient()
        self._table_builder: QuickTableBuilder | None = None
        self._deep_miner: AsyncDeepMiner | None = None
        self.state_slots: dict[str, LiveStateSlot | CdpVirtualStateSlot] = {}
        self.jrp_client = JrpLoopbackClient()
        self.slot_discovery = SlotDiscoveryRegistry(home=self.kernel.home)
        self._python_launcher: PythonZeroPatchLauncher | None = None
        self._pid_attacher: PythonLivePidAttacher | None = None
        self.cdp_scanner = CdpPortScanner()
        self._browser_slots = {}
        self._cdp_action = ContextVar("cdp_action", default=None)
        self.cdp_connections = CdpConnections(self.kernel, retire=self._retire_browser) if cdp_reuse else None
        self.connections = self.cdp_connections or ConnectionManager(self.kernel)
        self.cdp_sessions: dict[str, PersistentCdpSession] = {}
        self._adapter_emitter: JrpAdapterEmitter | None = None
        self.managed_processes: dict[str, ManagedTargetProcess] = {}
        self._watch_baselines: dict[tuple[str, str, tuple[str, ...]], dict[str, Any]] = {}
        self.signal_sessions: dict[str, LiveSignalSession] = {}
        self._signal_lock = threading.RLock()
        self._signal_guards = {}
        self._signal_closed = False
        self.targets: dict[str, TargetHandle] = {}
        self._auto_session_targets: set[str] = set()
        self._target_lock = threading.RLock()
        self._provider_lock = threading.RLock()
        self._closed = False
        self._provider_state_slots: dict[str, Any] = {}
        self._closed_provider_slots: dict[str, Any] = {}
        self._retiring_slots: dict[int, Any] = {}
        self._retired_slots: weakref.WeakSet[Any] = weakref.WeakSet()
        self._retired_fallback_slots: dict[int, Any] = {}
        self._pending_slot_registrations: dict[int, tuple[Any, int]] = {}
        self._retained_cdp_aliases: set[str] = set()
        self._audit_inject_lock = threading.RLock()
        self._slot_audit_callback = self.audit_ledger.append
        self._explicit_drivers = drivers is not None
        self._default_policy_gate = self.policy_gate
        self._default_compiler = self.compiler

        self.anchor_catalog = AnchorCatalog(self.kernel.home / "anchors")
        self.patch_matcher = PatchTemplateMatcher()
        self.grounder = PatchAnchorGrounder(self.anchor_catalog, matcher=self.patch_matcher)
        self._default_grounder = self.grounder

        if capture_backend is not None:
            self.capture_backend: CaptureBackend | None = capture_backend
        elif sys.platform == "win32":
            self.capture_backend = Win32CaptureBackend()
        else:
            self.capture_backend = None

        if input_backend is not None:
            self.input_backend: InputBackend | None = input_backend
        elif sys.platform == "win32":
            self.input_backend = Win32InputBackend()
        else:
            self.input_backend = None

        self.uia_backend: UiaBackend = uia_backend if uia_backend is not None else Win32HybridUiaBackend()
        self.roi_reader: RoiTextReader | None = (
            RoiTextReader(self.capture_backend, ocr_backend=ocr_backend)
            if self.capture_backend is not None
            else None
        )
        self.demo_recorder = DemonstrationRecorder(
            self.compiler,
            self.anchor_catalog,
            capture_backend=self.capture_backend,
            uia_backend=self.uia_backend,
        )

        self.visual_runner: VisualAnchorRunner | None = (
            VisualAnchorRunner(
                catalog=self.anchor_catalog,
                capture_backend=self.capture_backend,
                input_backend=self.input_backend,
                matcher=self.patch_matcher,
                live_guard=self.live_guard,
                human_guard=self.human_guard,
                audit_callback=self.audit_ledger.append,
            )
            if (self.capture_backend is not None and self.input_backend is not None)
            else None
        )

        self.verifier = PostConditionVerifier()
        self._register_default_verifier_probes()

        active_drivers: Sequence[ChannelDriver] = (
            tuple(drivers)
            if drivers is not None
            else (
                Tier0RealityProtocolDriver(
                    slots=ChainMap(self.state_slots, _BrowserSlots(self)) if cdp_reuse else self.state_slots,
                    client=self.jrp_client,
                    discovery=self.slot_discovery,
                ),
                Tier0ProgrammaticDriver(),
                Tier1CdpDriver(client=self.cdp_client, binding=self._cdp_action.get),
                Tier1ComDriver(),
                Tier2SemanticUiaDriver(backend=self.uia_backend),
                Tier3VisualFallbackDriver(
                    capture_backend=self.capture_backend,
                    input_backend=self.input_backend,
                    grounder=self.grounder,
                    guard=self.human_guard,
                    runner=self.visual_runner,
                    live_guard=self.live_guard,
                    probe=self.probe,
                ),
            )
        )
        self.router = ChannelWaterfallRouter(
            active_drivers,
            policy_gate=self.policy_gate,
            audit_ledger=self.audit_ledger,
            compiler=self.compiler,
            verifier=self.verifier,
        )
        for kind, provider in (("policy_guard", self.policy_gate),
                               ("skill_compiler", self.compiler), ("grounder", self.grounder)):
            self.kernel.providers.register(kind, "builtin", provider, priority=1000)
        self._builtin_drivers = tuple(active_drivers)
        if not self._explicit_drivers:
            for driver in active_drivers:
                self.kernel.providers.register("channel_driver", driver.name, driver, priority=1000)
        self.kernel.providers.add_listener(self.refresh_providers)
        self.refresh_providers()

    @property
    def staging(self) -> Any:
        if self._staging is None:
            from jizaihou.compiler.staging import CandidateStagingGate

            self._staging = CandidateStagingGate(
                self.kernel.storage,
                policy_gate=self.policy_gate,
                compiler=self.compiler,
                get_target=self.get_target,
            )
        return self._staging

    @staging.setter
    def staging(self, value: Any) -> None:
        self._staging = value

    @property
    def ooda(self) -> OodaController:
        if self._ooda is None:
            from jizaihou.compiler.ooda_loop import OodaController

            self._ooda = OodaController(self)
        return self._ooda

    @ooda.setter
    def ooda(self, value: OodaController | None) -> None:
        self._ooda = value

    @property
    def backup_manager(self) -> JizaiBackupManager:
        mgr = self._backup_manager
        if mgr is None:
            with self._backup_lock:
                mgr = self._backup_manager
                if mgr is None:
                    from jizaihou.security.backup import JizaiBackupManager

                    mgr = JizaiBackupManager(
                        self.kernel.storage,
                        home=self.kernel.home,
                    )
                    self._backup_manager = mgr
        return mgr

    @backup_manager.setter
    def backup_manager(self, value: JizaiBackupManager | None) -> None:
        with self._backup_lock:
            self._backup_manager = value

    def _auto_backup_status_summary(self) -> dict[str, Any]:
        mgr = self._backup_manager
        if mgr is None:
            policy_path = self.kernel.home / "backup_policy.json"
            backup_dir = self.kernel.home / "backups"
            if not policy_path.exists() and not backup_dir.exists():
                return {
                    "enabled": False,
                    "backup_on_close": True,
                    "include_signal_corpus": False,
                    "max_snapshots": 10,
                    "max_total_mb": 128,
                    "policy_persisted": False,
                    "snapshot_count": 0,
                    "total_bytes": 0,
                    "total_mb": 0.0,
                    "last_backup_at": None,
                    "last_reason": None,
                    "last_error": None,
                }
            try:
                mgr = self.backup_manager
            except Exception as exc:
                return {
                    "enabled": False,
                    "backup_on_close": True,
                    "include_signal_corpus": False,
                    "max_snapshots": 10,
                    "max_total_mb": 128,
                    "policy_persisted": policy_path.is_file() and not policy_path.is_symlink(),
                    "snapshot_count": 0,
                    "total_bytes": 0,
                    "total_mb": 0.0,
                    "last_backup_at": None,
                    "last_reason": None,
                    "last_error": str(exc),
                }
        st = mgr.status()
        pol = st["policy"]
        return {
            "enabled": bool(st["enabled"]),
            "backup_on_close": bool(pol["backup_on_close"]),
            "include_signal_corpus": bool(pol["include_signal_corpus"]),
            "max_snapshots": int(pol["max_snapshots"]),
            "max_total_mb": int(pol["max_total_mb"]),
            "policy_persisted": bool(st["policy_persisted"]),
            "snapshot_count": int(st["snapshot_count"]),
            "total_bytes": int(st["total_bytes"]),
            "total_mb": float(st["total_mb"]),
            "last_backup_at": st["last_backup_at"],
            "last_reason": st["last_reason"],
            "last_error": st["last_error"],
        }

    def _maybe_backup_on_close(self) -> None:
        if self.kernel.storage.closed:
            return
        mgr = self._backup_manager
        if mgr is None:
            policy_path = self.kernel.home / "backup_policy.json"
            is_junction = getattr(policy_path, "is_junction", None)
            if (
                policy_path.is_symlink()
                or (callable(is_junction) and is_junction())
                or not policy_path.is_file()
            ):
                return
            mgr = self.backup_manager
        if mgr.policy.enabled and mgr.policy.backup_on_close:
            mgr.maybe_backup(reason="close")

    @property
    def table_builder(self) -> QuickTableBuilder:
        if self._table_builder is None:
            from jizaihou.analyzer.trainer_table import QuickTableBuilder

            self._table_builder = QuickTableBuilder()
        return self._table_builder

    @table_builder.setter
    def table_builder(self, value: QuickTableBuilder | None) -> None:
        self._table_builder = value

    @property
    def deep_miner(self) -> AsyncDeepMiner:
        if self._deep_miner is None:
            from jizaihou.analyzer.trainer_table import AsyncDeepMiner

            self._deep_miner = AsyncDeepMiner()
        return self._deep_miner

    @deep_miner.setter
    def deep_miner(self, value: AsyncDeepMiner | None) -> None:
        self._deep_miner = value

    @property
    def python_launcher(self) -> PythonZeroPatchLauncher:
        if self._python_launcher is None:
            from jizaihou.launcher.bootstrap_python import PythonZeroPatchLauncher

            self._python_launcher = PythonZeroPatchLauncher(home=self.kernel.home)
        return self._python_launcher

    @python_launcher.setter
    def python_launcher(self, value: PythonZeroPatchLauncher | None) -> None:
        self._python_launcher = value

    @property
    def pid_attacher(self) -> PythonLivePidAttacher:
        if self._pid_attacher is None:
            from jizaihou.launcher.attach_python import PythonLivePidAttacher

            self._pid_attacher = PythonLivePidAttacher(home=self.kernel.home)
        return self._pid_attacher

    @pid_attacher.setter
    def pid_attacher(self, value: PythonLivePidAttacher | None) -> None:
        self._pid_attacher = value

    @property
    def adapter_emitter(self) -> JrpAdapterEmitter:
        if self._adapter_emitter is None:
            from jizaihou.launcher.adapter_emitter import JrpAdapterEmitter

            self._adapter_emitter = JrpAdapterEmitter()
        return self._adapter_emitter

    @adapter_emitter.setter
    def adapter_emitter(self, value: JrpAdapterEmitter | None) -> None:
        self._adapter_emitter = value

    def _is_slot_retired_locked(self, slot: Any) -> bool:
        if self._retiring_slots.get(id(slot)) is slot:
            return True
        if self._retired_fallback_slots.get(id(slot)) is slot:
            return True
        try:
            return slot in self._retired_slots
        except TypeError:
            return False

    def _begin_retire_slots_locked(self, slots: Sequence[Any]) -> list[Any]:
        unique: list[Any] = []
        seen: set[int] = set()
        for slot in slots:
            if slot is None or id(slot) in seen:
                continue
            seen.add(id(slot))
            self._retiring_slots[id(slot)] = slot
            unique.append(slot)
        return unique

    def _finish_retire_slots(self, slots: Sequence[Any]) -> None:
        if not slots:
            return
        with self._provider_lock, self._target_lock:
            for slot in slots:
                if self._retiring_slots.get(id(slot)) is slot:
                    del self._retiring_slots[id(slot)]
                try:
                    self._retired_slots.add(slot)
                except TypeError:
                    self._retired_fallback_slots[id(slot)] = slot

    def _is_cdp_session_shared_locked(
        self,
        session: Any,
        *,
        exclude_slot_id: str,
        exclude_target: Any,
    ) -> bool:
        target_ws = getattr(session, "ws_url", None)
        for key, registered in self.state_slots.items():
            if not isinstance(registered, _CDP_SLOT_CLS):
                continue
            reg_session = registered._session
            if reg_session is session:
                return True
            if key != exclude_slot_id and target_ws is not None and getattr(reg_session, "ws_url", None) == target_ws:
                return True
        for key, sess in self.cdp_sessions.items():
            if key in self._retained_cdp_aliases:
                continue
            if key != exclude_slot_id and (
                sess is session
                or (target_ws is not None and getattr(sess, "ws_url", None) == target_ws)
            ):
                return True
        return target_ws is not None and any(
            t is not exclude_target and t.ws_url == target_ws for t in self.targets.values()
        )

    def _pop_orphaned_retained_cdp_sessions_locked(self) -> list[Any]:
        orphans: list[Any] = []
        for alias in tuple(self._retained_cdp_aliases):
            sess = self.cdp_sessions.get(alias)
            if sess is None:
                self._retained_cdp_aliases.discard(alias)
                continue
            if not self._is_cdp_session_shared_locked(
                sess, exclude_slot_id="", exclude_target=None,
            ):
                del self.cdp_sessions[alias]
                self._retained_cdp_aliases.discard(alias)
                orphans.append(sess)
        return orphans

    def _close_retired_slots(
        self,
        retiring: Sequence[Any],
        *,
        trace_only: bool = False,
        extra_session: Any | None = None,
        extra_sessions: Sequence[Any] = (),
    ) -> None:
        sessions_to_close = [s for s in extra_sessions if s is not None]
        if extra_session is not None:
            sessions_to_close.append(extra_session)
        if not retiring and not sessions_to_close:
            return
        errors: list[Exception] = []
        try:
            for old_slot in retiring:
                try:
                    if trace_only and isinstance(old_slot, _CDP_SLOT_CLS):
                        old_slot.close(close_session=False)
                    else:
                        close_fn = getattr(old_slot, "close", None)
                        if callable(close_fn):
                            close_fn()
                except Exception as exc:
                    errors.append(exc)
        finally:
            try:
                seen_sessions: set[int] = set()
                for sess in sessions_to_close:
                    if id(sess) in seen_sessions:
                        continue
                    seen_sessions.add(id(sess))
                    try:
                        sess.close()
                    except Exception as exc:
                        errors.append(exc)
            finally:
                self._finish_retire_slots(retiring)
                self._clear_injected_audit_on_retired(retiring)
        if errors:
            if len(errors) == 1:
                raise errors[0]
            raise ExceptionGroup("Retired slot cleanup failed", errors)

    def _prepare_replaced_slot_locked(
        self,
        slot_id: str,
        old_slot: Any,
        *,
        synced_target: Any,
    ) -> tuple[list[Any], bool, Any | None]:
        if old_slot is None or any(reg is old_slot for reg in self.state_slots.values()):
            return [], False, None
        if self._provider_state_slots.get(slot_id) is old_slot:
            self._closed_provider_slots[slot_id] = old_slot
            del self._provider_state_slots[slot_id]
        retiring = self._begin_retire_slots_locked((old_slot,))
        if isinstance(old_slot, _CDP_SLOT_CLS):
            old_session = old_slot._session
            if self._is_cdp_session_shared_locked(
                old_session, exclude_slot_id=slot_id, exclude_target=synced_target,
            ):
                return retiring, True, None
            if self.cdp_sessions.get(slot_id) is old_session:
                del self.cdp_sessions[slot_id]
            return retiring, False, old_session
        return retiring, False, None

    def refresh_providers(self) -> None:
        """将注册槽的当前优胜实现装配到运行时，保留手工资源所有权。"""
        inject_candidates: list[tuple[str, Any]] = []
        removed_adapters: list[Any] = []
        with self._provider_lock, self._target_lock:
            if self._closed:
                return
            providers = self.kernel.providers
            self.escalation_advisor = providers.get("escalation_advisor")
            self.policy_gate = providers.get("policy_guard") or self._default_policy_gate
            self.router.policy_gate = self.policy_gate
            self.compiler = providers.get("skill_compiler") or self._default_compiler
            self.router.compiler = self.compiler
            if self._staging is not None:
                self._staging.policy_gate = self.policy_gate
                self._staging.compiler = self.compiler
            self.demo_recorder._compiler = self.compiler
            self.grounder = providers.get("grounder") or self._default_grounder
            for driver in self._builtin_drivers:
                if isinstance(driver, Tier3VisualFallbackDriver):
                    driver._grounder = self.grounder
            if not self._explicit_drivers:
                drivers = []
                names, identities = set(), set()
                for driver in providers.list_providers("channel_driver"):
                    if driver.name not in names and id(driver) not in identities:
                        drivers.append(driver)
                        names.add(driver.name)
                        identities.add(id(driver))
                self.router.set_drivers(drivers)
            desired = {}
            for adapter in providers.list_providers("state_adapter"):
                slot_id = (adapter.get("slot_id") if isinstance(adapter, Mapping)
                           else getattr(adapter, "slot_id", None))
                if slot_id:
                    desired.setdefault(slot_id, adapter)
            for slot_id, closed_adapter in tuple(self._closed_provider_slots.items()):
                if desired.get(slot_id) is not closed_adapter:
                    del self._closed_provider_slots[slot_id]
            for slot_id, adapter in tuple(self._provider_state_slots.items()):
                if desired.get(slot_id) is not adapter:
                    if self.state_slots.get(slot_id) is adapter:
                        del self.state_slots[slot_id]
                        if slot_id not in desired:
                            self._unbind_targets(slot_id=slot_id)
                    del self._provider_state_slots[slot_id]
                    removed_adapters.append(adapter)
            for slot_id, adapter in desired.items():
                if self._closed_provider_slots.get(slot_id) is adapter or self._is_slot_retired_locked(adapter):
                    continue
                if slot_id not in self.state_slots or self.state_slots[slot_id] is self._provider_state_slots.get(slot_id):
                    self.state_slots[slot_id] = adapter
                    self._provider_state_slots[slot_id] = adapter
                    self._sync_target(slot_id, slot_id=slot_id)
                    inject_candidates.append((slot_id, adapter))
        self._clear_injected_audit_on_retired(removed_adapters)
        for slot_id, adapter in inject_candidates:
            with self._provider_lock, self._target_lock:
                still_active = (
                    not self._closed
                    and self.state_slots.get(slot_id) is adapter
                    and self._provider_state_slots.get(slot_id) is adapter
                    and not self._is_slot_retired_locked(adapter)
                )
            if still_active:
                self._inject_slot_audit(adapter)

    def register_target(
        self, handle: TargetHandle | None = None, *, target_id: str = "",
        kind: str = "composite", app_name: str = "", slot_id: str | None = None,
        pid: int | None = None, hwnd: int | None = None, endpoint: str | None = None,
        ws_url: str | None = None, signal_session_id: str | None = None,
        metadata: Mapping[str, Any] | None = None,
    ) -> TargetHandle:
        values = dict(kind=kind, app_name=app_name, slot_id=slot_id, pid=pid, hwnd=hwnd,
                      endpoint=endpoint, ws_url=ws_url, signal_session_id=signal_session_id)
        if handle is not None:
            target_id = target_id or handle.target_id
            values = {
                key: (
                    value
                    if value not in (None, "") and not (key == "kind" and value == "composite")
                    else getattr(handle, key)
                )
                for key, value in values.items()
            }
            metadata = {**handle.metadata, **(metadata or {})}
        target_id = target_id or uuid.uuid4().hex
        with self._target_lock:
            if self._closed:
                raise RuntimeError("Engine is closed")
            sid = values['signal_session_id']
            with self._signal_lock:
                session = self.signal_sessions.get(sid)
                if any(g[1].is_set() for k, g in self._signal_guards.items()
                       if k == sid or (session is not None and self.signal_sessions.get(k) is session)):
                    raise RuntimeError('Signal session is closing')
            self._auto_session_targets.discard(target_id)
            if (sid in self._auto_session_targets
                    and self.targets.get(sid) == TargetHandle(sid, signal_session_id=sid)):
                del self.targets[sid]
                self._auto_session_targets.remove(sid)
            target = self.targets.setdefault(target_id, TargetHandle(target_id))
            for key, value in values.items():
                if value is not None and value != "" and not (key == "kind" and value == "composite"):
                    setattr(target, key, value)
            target.metadata.update(metadata or {})
            return target

    def get_target(self, target_id: str) -> TargetHandle | None:
        with self._target_lock:
            return self.targets.get(target_id)

    def list_targets(self) -> list[dict[str, Any]]:
        with self._target_lock:
            return [target.to_dict() for target in self.targets.values()]

    def _sync_target(self, default_id: str, **fields: Any) -> TargetHandle:
        with self._target_lock:
            for key in ("slot_id", "pid", "ws_url", "hwnd", "signal_session_id"):
                value = fields.get(key)
                if value is not None:
                    match = next((t for t in self.targets.values() if getattr(t, key) == value
                                  and all(fields.get(binding) is None or getattr(t, binding) is None
                                          or fields[binding] == getattr(t, binding)
                                          for binding in ("slot_id", "signal_session_id"))), None)
                    if match is not None:
                        return self.register_target(target_id=match.target_id, **fields)
            return self.register_target(target_id=default_id, **fields)

    def _unbind_targets(self, **bindings: Any) -> None:
        with self._target_lock:
            for target_id, target in tuple(self.targets.items()):
                changed = False
                for key, value in bindings.items():
                    if getattr(target, key) == value:
                        setattr(target, key, None)
                        changed = True
                if changed and all(getattr(target, key) is None for key in (
                    "slot_id", "pid", "hwnd", "endpoint", "ws_url", "signal_session_id"
                )):
                    del self.targets[target_id]
                    self._auto_session_targets.discard(target_id)

    def close_target(self, target_id: str) -> dict[str, Any]:
        if self.cdp_connections:
            owner = self.cdp_connections.owner
            with self._target_lock:
                page = self._browser_slots.get(owner, {}).pop(target_id, None)
            if page:
                page.close()
                return {"target_id": target_id, "ok": True}
        if self._ooda is not None:
            self._ooda.stop_for_target(target_id=target_id)
        with self._provider_lock, self._target_lock:
            target = self.targets.pop(target_id, None)
            self._auto_session_targets.discard(target_id)
            if target is None:
                return {"target_id": target_id, "ok": False}
            def bindings(targets):
                keys = {t.slot_id for t in targets} - {None}
                identities = {id(self.state_slots[k]) for k in keys if k in self.state_slots}
                keys.update(k for k, s in self.state_slots.items() if id(s) in identities)
                pids = {t.pid for t in targets} - {None}
                pids.update(p.pid for k, p in self.managed_processes.items() if k in keys)
                ws = {t.ws_url for t in targets} - {None}
                ws.update(s.ws_url for k, s in self.cdp_sessions.items() if k in keys)
                ws.update(s._session.ws_url for k, s in self.state_slots.items()
                          if k in keys and isinstance(s, CdpVirtualStateSlot))
                return keys, pids, ws
            slot_keys, remaining_pids, remaining_ws = bindings(tuple(self.targets.values()))
            closing_keys, pids, ws = bindings((target,))
            slots = {k: s for k, s in self.state_slots.items()
                     if (k in closing_keys or (isinstance(s, CdpVirtualStateSlot) and s._session.ws_url in ws))
                     and k not in slot_keys
                     and not (isinstance(s, CdpVirtualStateSlot) and s._session.ws_url in remaining_ws)}
            closing_keys.update(slots)
            cdps = {k: s for k, s in self.cdp_sessions.items()
                    if (k in closing_keys or getattr(s, 'ws_url', None) in ws)
                    and k not in slot_keys
                    and getattr(s, 'ws_url', None) not in remaining_ws}
            processes = {k: p for k, p in self.managed_processes.items()
                         if (k in closing_keys or p.pid in pids)
                         and k not in slot_keys and p.pid not in remaining_pids}
            for key, resource in slots.items():
                if self._provider_state_slots.get(key) is resource:
                    self._closed_provider_slots[key] = resource
                    del self._provider_state_slots[key]
            for registry, selected in ((self.state_slots, slots), (self.cdp_sessions, cdps),
                                       (self.managed_processes, processes)):
                for key in selected:
                    del registry[key]
            self._retained_cdp_aliases.difference_update(cdps)
            orphan_cdps = self._pop_orphaned_retained_cdp_sessions_locked()
            retiring = self._begin_retire_slots_locked(
                tuple(s for s in slots.values() if all(reg is not s for reg in self.state_slots.values()))
            )
        result: dict[str, Any] = {"target_id": target_id, "ok": target is not None}

        def cleanup(key: str, action: Any) -> None:
            try:
                action()
                if key not in result:
                    result[key] = {"ok": True}
            except Exception as exc:
                prev = result.get(key)
                err = str(exc)
                if isinstance(prev, dict) and not prev.get("ok", True):
                    errors = list(prev.get("errors") or ([prev["error"]] if prev.get("error") else []))
                    errors.append(err)
                    result[key] = {"ok": False, "error": errors[0], "errors": errors}
                else:
                    result[key] = {"ok": False, "error": err}
                result["ok"] = False

        try:
            if target.signal_session_id is not None:
                cleanup("signal_session", lambda: self.close_signal_session(target.signal_session_id, _only_unreferenced=True))
            closed = set()
            for name, items in (('state_slot', slots), ('cdp_session', cdps), ('managed_process', processes)):
                for resource in items.values():
                    identity = ('pid', resource.pid) if name == 'managed_process' else id(resource)
                    action = resource.terminate if name == 'managed_process' else getattr(resource, 'close', None)
                    if identity not in closed and callable(action):
                        cleanup(name, action)
                        closed.add(identity)
                        if isinstance(resource, CdpVirtualStateSlot):
                            closed.add(id(resource._session))
            for sess in orphan_cdps:
                identity = id(sess)
                action = getattr(sess, 'close', None)
                if identity not in closed and callable(action):
                    cleanup('cdp_session', action)
                    closed.add(identity)
        finally:
            self._finish_retire_slots(retiring)
            self._clear_injected_audit_on_retired(retiring)
        return result

    def _acquire_pending_slot_locked(self, slot: Any) -> None:
        entry = self._pending_slot_registrations.get(id(slot))
        count = 1 if entry is None else entry[1] + 1
        self._pending_slot_registrations[id(slot)] = (slot, count)

    def _is_slot_owned_locked(self, slot: Any) -> bool:
        if self._closed or self._is_slot_retired_locked(slot):
            return False
        pending = self._pending_slot_registrations.get(id(slot))
        return (
            any(reg is slot for reg in self.state_slots.values())
            or (pending is not None and pending[0] is slot and pending[1] > 0)
        )

    def _release_pending_slot_locked(self, slot: Any) -> None:
        entry = self._pending_slot_registrations.get(id(slot))
        if entry is None:
            return
        if entry[1] > 1:
            self._pending_slot_registrations[id(slot)] = (entry[0], entry[1] - 1)
        else:
            self._pending_slot_registrations.pop(id(slot), None)

    def _inject_slot_audit(self, slot: Any) -> None:
        setter = getattr(slot, "set_audit_callback", None)
        if not callable(setter):
            return
        with self._audit_inject_lock:
            with self._provider_lock, self._target_lock:
                if not self._is_slot_owned_locked(slot):
                    return
            if _is_native_slot(slot):
                from jizaihou.state.write_wal import WriteAheadLog

                slot.set_write_wal(WriteAheadLog(self.kernel.storage))
            if getattr(slot, "audit_callback", None) is not None:
                return
            setter(self._slot_audit_callback)
            with self._provider_lock, self._target_lock:
                still_owned = self._is_slot_owned_locked(slot)
            if not still_owned and getattr(slot, "audit_callback", None) is self._slot_audit_callback:
                setter(None)

    def _clear_injected_audit_on_retired(self, slots: Sequence[Any]) -> None:
        if not slots:
            return
        unique_slots = list({id(slot): slot for slot in slots}.values())
        errors: list[Exception] = []
        with self._audit_inject_lock:
            for slot in unique_slots:
                with self._provider_lock, self._target_lock:
                    if self._is_slot_owned_locked(slot):
                        continue
                try:
                    setter = getattr(slot, "set_audit_callback", None)
                    if callable(setter) and getattr(slot, "audit_callback", None) is self._slot_audit_callback:
                        setter(None)
                except Exception as exc:
                    errors.append(exc)
        if errors:
            if len(errors) == 1:
                raise errors[0]
            raise ExceptionGroup("Injected audit callback cleanup failed", errors)

    def _register_default_verifier_probes(self) -> None:
        def _probe_jrp_equals(
            intent: ActionIntent, receipt: ActionReceipt, expect: Mapping[str, Any]
        ) -> tuple[bool, dict[str, Any]]:
            target = str(expect.get("target") or intent.target or "")
            path = str(expect.get("path") or "")
            expected_val = expect.get("value")
            if not path:
                return False, {"error": "jrp_equals requires 'path'"}
            if target in self.state_slots:
                res = self.state_slots[target].inspect(path)
                actual = res.get("value")
                return _same_reading(actual, expected_val), {"path": path, "expected": expected_val, "actual": actual}
            endpoint = str(expect.get("endpoint") or intent.params.get("endpoint") or "")
            if not endpoint and target:
                ann = self.slot_discovery.resolve(target)
                if ann is not None:
                    endpoint = ann.endpoint
            if not endpoint:
                return False, {"error": f"No JRP slot or endpoint found for target {target!r}"}
            res = self.jrp_client.read_state(
                endpoint, "jrp.inspect", {"path": path},
                auth_token=str(expect.get("auth_token") or intent.params.get("auth_token") or "") or None,
            )
            actual = res.get("value")
            return _same_reading(actual, expected_val), {"path": path, "expected": expected_val, "actual": actual}

        def _probe_uia_presence(
            intent: ActionIntent, receipt: ActionReceipt, expect: Mapping[str, Any], *, want_present: bool
        ) -> tuple[bool, dict[str, Any]]:
            hwnd = int(expect.get("hwnd", intent.params.get("hwnd", 0)))
            query = str(expect.get("query") or expect.get("name") or "").lower()
            node_id = str(expect.get("node_id") or "")
            nodes = self.uia_backend.collect_nodes(hwnd)
            matched = False
            for node in nodes:
                if node_id and node.node_id == node_id:
                    matched = True
                    break
                if query and (query in node.name.lower() or query in node.role.lower()):
                    matched = True
                    break
            ok = matched if want_present else (not matched)
            return ok, {"hwnd": hwnd, "matched": matched, "want_present": want_present}

        def _probe_anchor_presence(
            intent: ActionIntent, receipt: ActionReceipt, expect: Mapping[str, Any], *, want_present: bool
        ) -> tuple[bool, dict[str, Any]]:
            hwnd = int(expect.get("hwnd", intent.params.get("hwnd", 0)))
            anchor_id = str(expect.get("anchor_id") or "")
            if not anchor_id or self.capture_backend is None:
                return False, {"error": "anchor probe requires anchor_id and capture_backend"}
            frame = self.capture_backend.capture_window(hwnd)
            try:
                hit = self.grounder.locate(
                    png_bytes=frame.to_png() if isinstance(frame, RgbaFrame) else frame,
                    query=anchor_id, hwnd=hwnd)
            except KeyError:
                raise
            except LookupError:
                hit = None
            found = hit is not None
            ok = found if want_present else (not found)
            return ok, {"hwnd": hwnd, "anchor_id": anchor_id, "found": found, "want_present": want_present}

        def _probe_roi_changed(
            intent: ActionIntent, receipt: ActionReceipt, expect: Mapping[str, Any]
        ) -> tuple[bool, dict[str, Any]]:
            hwnd = int(expect.get("hwnd", intent.params.get("hwnd", 0)))
            min_diff = float(expect.get("min_diff", 0.01))
            roi_raw = expect.get("roi")
            roi = tuple(int(v) for v in roi_raw) if isinstance(roi_raw, (list, tuple)) and len(roi_raw) == 4 else None
            baseline = expect.get("baseline_frame")
            if self.capture_backend is None or baseline is None:
                return False, {"error": "roi_changed requires capture_backend and baseline_frame"}
            after = self.capture_backend.capture_window(hwnd)
            diff = compute_roi_pixel_diff(baseline, after, roi=roi)
            return diff >= min_diff, {"hwnd": hwnd, "diff": diff, "min_diff": min_diff}

        self.verifier.register_probe("jrp_equals", _probe_jrp_equals)
        self.verifier.register_probe(
            "uia_present", lambda i, r, e: _probe_uia_presence(i, r, e, want_present=True)
        )
        self.verifier.register_probe(
            "uia_absent", lambda i, r, e: _probe_uia_presence(i, r, e, want_present=False)
        )
        self.verifier.register_probe(
            "anchor_present", lambda i, r, e: _probe_anchor_presence(i, r, e, want_present=True)
        )
        self.verifier.register_probe(
            "anchor_absent", lambda i, r, e: _probe_anchor_presence(i, r, e, want_present=False)
        )
        self.verifier.register_probe("roi_changed", _probe_roi_changed)

    def __enter__(self) -> JizaiEngine:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def close(self) -> None:
        errors: list[Exception] = []
        self.connections.close()
        if self._ooda is not None:
            self._ooda.close()
        self.kernel.providers.remove_listener(self.refresh_providers)
        retiring: list[Any] = []
        pending_slots_to_clear: list[Any] = []
        session_ids: tuple[str, ...] = ()
        slots_to_close: list[Any] = []
        cdps_to_close: list[Any] = []
        procs_to_close: list[Any] = []
        try:
            with self._provider_lock, self._target_lock:
                self._closed = True
                with self._signal_lock:
                    self._signal_closed = True
                    session_ids = tuple(self.signal_sessions)
                slots_to_close = list({id(s): s for s in self.state_slots.values()}.values())
                pending_slots_to_clear = [
                    entry[0] for entry in self._pending_slot_registrations.values()
                ]
                closed_cdp = {
                    id(s._session) for s in slots_to_close if isinstance(s, CdpVirtualStateSlot)
                }
                for slot_id, resource in tuple(self._provider_state_slots.items()):
                    self._closed_provider_slots[slot_id] = resource
                self._provider_state_slots.clear()
                self.state_slots.clear()
                retiring = self._begin_retire_slots_locked(slots_to_close)
                cdps_to_close = [
                    sess
                    for sess in {id(s): s for s in self.cdp_sessions.values()}.values()
                    if id(sess) not in closed_cdp
                ]
                self.cdp_sessions.clear()
                self._retained_cdp_aliases.clear()
                procs_to_close = list({p.pid: p for p in self.managed_processes.values()}.values())
                self.managed_processes.clear()
                self.targets.clear()
                self._auto_session_targets.clear()

            for sid in session_ids:
                try:
                    self.close_signal_session(sid)
                except Exception as exc:
                    errors.append(exc)
            for slot in slots_to_close:
                try:
                    slot.close()
                except Exception as exc:
                    errors.append(exc)
            for session in cdps_to_close:
                try:
                    session.close()
                except Exception as exc:
                    errors.append(exc)
            for proc in procs_to_close:
                try:
                    proc.terminate()
                except Exception as exc:
                    errors.append(exc)
        finally:
            try:
                self._finish_retire_slots(retiring)
                self._clear_injected_audit_on_retired([*retiring, *pending_slots_to_clear])
            except Exception as exc:
                errors.append(exc)
            try:
                if self.visual_runner is not None:
                    self.visual_runner.close()
            except Exception as exc:
                errors.append(exc)
            finally:
                try:
                    uia_close = getattr(self.uia_backend, "close", None)
                    if callable(uia_close):
                        uia_close()
                except Exception as exc:
                    errors.append(exc)
                try:
                    self._maybe_backup_on_close()
                except Exception:
                    logging.getLogger(__name__).warning("Auto-backup on close failed", exc_info=True)
                try:
                    self.kernel.close()
                except Exception as exc:
                    errors.append(exc)
        if errors:
            raise ExceptionGroup('Engine resource cleanup failed', errors)

    def status(self) -> dict[str, Any]:
        from jizaihou.security.self_health import collect_self_health

        with self._target_lock:
            target_count = len(self.targets)
        with self._signal_lock:
            signal_count = len(self.signal_sessions)
        with self._provider_lock:
            cdp_count = len(self.cdp_sessions)
        k_status = self.kernel.status()
        audit_info = self.verify_audit()
        skills = self.compiler.list_skills()
        anchors = self.anchor_catalog.list_anchors()
        watch_jobs = self.visual_runner.list_jobs() if self.visual_runner is not None else []
        discovered_slots = [s.to_dict() for s in self.slot_discovery.list_active()]
        trainer_tables = int(k_status.get("storage", {}).get("trainer_tables", 0))
        self_health = collect_self_health(
            hub=self.kernel.storage,
            home=self.kernel.home,
            active_sessions=signal_count + cdp_count,
        )
        return {
            **k_status,
            "drivers": [
                {"name": d.name, "tier": d.tier.value} for d in self.router.drivers
            ],
            "skills_total": len(skills),
            "skills_active": sum(1 for s in skills if not self.compiler.is_suspended(s.skill_id)),
            "state_slots": sorted(self.state_slots),
            "discovered_slots": discovered_slots,
            "trainer_tables": trainer_tables,
            "anchors_count": len(anchors),
            "watch_jobs": watch_jobs,
            "audit_ok": bool(audit_info.get("ok", False)),
            "audit_entries": int(audit_info.get("entries", 0)),
            "signal_sessions": signal_count,
            "signal_rules": len(self.list_signal_rules()),
            "ooda_loops": len(self._ooda.list_loops()) if self._ooda is not None else 0,
            "has_escalation_advisor": self.escalation_advisor is not None,
            "escalation_advisor_available": (
                self._ooda.advisor_available
                if self._ooda is not None
                else (not self._closed and self.escalation_advisor is not None)
            ),
            "targets": target_count,
            "auto_backup": self._auto_backup_status_summary(),
            "self_health": self_health,
        }

    def _signal_sources(self, roi_hwnd, roi, roi_lang, extra_sources):
        from jizaihou.signal.sources import SourceCapabilityTier

        sources = tuple(extra_sources)
        for index, source in enumerate(sources):
            missing = [
                name for name in ("poll", "capability_status", "close")
                if not callable(getattr(source, name, None))
            ]
            if not hasattr(source, "tier"):
                missing.insert(0, "tier")
            if missing:
                raise TypeError(
                    f"extra_sources[{index}] ({type(source).__name__}) violates SignalSourceProtocol; "
                    f"missing: {', '.join(missing)}"
                )
            try:
                SourceCapabilityTier(source.tier)
            except ValueError as exc:
                raise TypeError(
                    f"extra_sources[{index}] ({type(source).__name__}).tier must be a valid "
                    f"SourceCapabilityTier, got {source.tier!r}"
                ) from exc
        if roi_hwnd is not None:
            from jizaihou.vision.signal_source import VisionRoiSignalSource

            sources += (VisionRoiSignalSource(roi_hwnd, roi, lang=roi_lang,
                                             roi_reader=self.roi_reader),)
        return sources

    def signal_snapshot(self, *, pid: int | None = None, log_paths: Sequence[str | Path] = (),
                        roi_hwnd: int | None = None, roi: tuple[int, int, int, int] | None = None,
                        roi_lang: str = '', extra_sources: Sequence[Any] = (),
                        duration_sec: float = 0.0, interval_ms: int = 100, from_end: bool = False,
                        enable_recommended: bool = True, top_k: int = 5) -> dict[str, Any]:
        from jizaihou.signal import capture_signal_snapshot

        return capture_signal_snapshot(
            pid=pid, log_paths=log_paths,
            extra_sources=self._signal_sources(roi_hwnd, roi, roi_lang, extra_sources),
            duration_sec=duration_sec, interval_ms=interval_ms, from_end=from_end,
            enable_recommended=enable_recommended, top_k=top_k).to_dict()

    def open_signal_session(self, *, session_id: str | None = None, pid: int | None = None,
                            log_paths: Sequence[str | Path] = (), roi_hwnd: int | None = None,
                            roi: tuple[int, int, int, int] | None = None, roi_lang: str = '',
                            extra_sources: Sequence[Any] = (), enable_recommended: bool = True,
                            from_end: bool = False, window_size: int = 1024, sample_limit: int = 16,
                            top_k: int = 5, long_lived: bool = True) -> str:
        """登记只读会话；重复 ID 报错，保留原会话且不创建新采集句柄。"""
        from jizaihou.signal import LiveSignalSession

        sid = uuid.uuid4().hex if session_id is None else session_id
        if not isinstance(sid, str) or not sid.strip():
            raise ValueError('session_id 须为非空字符串')
        with self._signal_lock:
            if self._signal_closed:
                raise RuntimeError('Engine is closed')
            if sid in self.signal_sessions:
                raise ValueError('session_id 已存在')
            lock, closing = threading.RLock(), threading.Event()
            self._signal_guards[sid] = (lock, closing)
            self.signal_sessions[sid] = None
            lock.acquire()
        created_session: LiveSignalSession | None = None
        try:
            created_session = LiveSignalSession(
                pid=pid, log_paths=log_paths,
                extra_sources=self._signal_sources(roi_hwnd, roi, roi_lang, extra_sources),
                enable_recommended=enable_recommended, from_end=from_end,
                window_size=window_size, sample_limit=sample_limit, top_k=top_k,
                long_lived=long_lived)
            with self._target_lock, self._signal_lock:
                if self._closed or self._signal_closed:
                    raise RuntimeError('Engine is closed')
                self.signal_sessions[sid] = created_session
                new = sid not in self.targets
                target = self._sync_target(sid, signal_session_id=sid, pid=pid, hwnd=roi_hwnd)
                if new and target.target_id == sid and pid is None and roi_hwnd is None:
                    self._auto_session_targets.add(sid)
        except BaseException:
            with self._signal_lock:
                popped_session = self.signal_sessions.pop(sid, None)
                self._signal_guards.pop(sid, None)
            to_close = popped_session if popped_session is not None else created_session
            if to_close is not None:
                to_close.close()
            raise
        finally:
            lock.release()
        return sid

    def poll_signal_session(self, session_id: str, *, ts_ms: int | None = None) -> dict[str, Any]:
        with self._signal_lock:
            if session_id not in self.signal_sessions:
                raise KeyError(session_id)
            lock, closing = self._signal_guards.setdefault(session_id, (threading.RLock(), threading.Event()))
        with lock:
            if closing.is_set():
                raise KeyError(session_id)
            return self.signal_sessions[session_id].poll(ts_ms).to_dict()

    def close_signal_session(self, session_id: str, *, _only_unreferenced: bool = False) -> bool:
        from contextlib import ExitStack

        with self._target_lock, self._signal_lock:
            if session_id not in self.signal_sessions:
                return False
            session = self.signal_sessions[session_id]
            aliases = [sid for sid, s in self.signal_sessions.items()
                       if sid == session_id or (session is not None and s is session)]
            if _only_unreferenced and any(t.signal_session_id in aliases for t in self.targets.values()):
                return False
            guards = [self._signal_guards.setdefault(sid, (threading.RLock(), threading.Event()))
                      for sid in aliases]
            if any(closing.is_set() for _, closing in guards):
                return False
            for _, closing in guards:
                closing.set()
            guard = self._signal_guards[session_id]
        if self._ooda is not None:
            for sid in aliases:
                self._ooda.stop_for_target(session_id=sid)
        with ExitStack() as stack:
            for lock, _ in guards:
                stack.enter_context(lock)
            with self._signal_lock:
                if self._signal_guards.get(session_id) is not guard:
                    return False
                session = self.signal_sessions.get(session_id)
            try:
                if session is not None:
                    session.close()
            finally:
                for sid in aliases:
                    self._unbind_targets(signal_session_id=sid)
                with self._signal_lock:
                    for sid in aliases:
                        self.signal_sessions.pop(sid, None)
                        self._signal_guards.pop(sid, None)
        return True

    def stage_candidate(self, kind, payload, **options):
        if kind == "policy_patch":
            return self.staging.stage_policy_patch(payload, **options)
        if kind == "skill":
            return self.staging.stage_skill(payload, **options)
        raise ValueError("invalid candidate kind")

    def get_candidate(self, candidate_id):
        return self.kernel.storage.get_candidate(candidate_id)

    def list_candidates(self, **options):
        return self.kernel.storage.list_candidates(**options)

    def validate_candidate(self, candidate_id, **options):
        return self.staging.validate_candidate(candidate_id, **options)

    def promote_candidate(self, candidate_id, **options):
        return self.staging.promote_candidate(candidate_id, **options)

    def reject_candidate(self, candidate_id, **options):
        return self.staging.reject_candidate(candidate_id, **options)

    def save_signal_rule(self, rule):
        from jizaihou.compiler.signal_trigger import SignalTriggerRule

        if not isinstance(rule, SignalTriggerRule):
            rule = SignalTriggerRule.from_dict(rule)
        self.kernel.storage.save_signal_rule(rule.to_dict())
        return rule

    def get_signal_rule(self, rule_id):
        data = self.kernel.storage.get_signal_rule(rule_id)
        if data is None:
            return None
        from jizaihou.compiler.signal_trigger import SignalTriggerRule

        return SignalTriggerRule.from_dict(data)

    def list_signal_rules(self, *, target_id=None, enabled_only=False, include_global=False):
        rows = self.kernel.storage.list_signal_rules(
            target_id=target_id, enabled_only=enabled_only, include_global=include_global
        )
        if not rows:
            return []
        from jizaihou.compiler.signal_trigger import SignalTriggerRule

        return [SignalTriggerRule.from_dict(data) for data in rows]

    def delete_signal_rule(self, rule_id):
        return self.kernel.storage.delete_signal_rule(rule_id)

    def step_ooda(self, session_id, **options):
        return self.ooda.step(session_id, **options)

    def start_ooda_loop(self, loop_id, session_id, **options):
        with self._target_lock:
            self._auto_session_targets.discard(options.get('target_id') or session_id)
        return self.ooda.start_loop(loop_id, session_id, **options)

    def stop_ooda_loop(self, loop_id):
        if self._ooda is None:
            return False
        return self._ooda.stop_loop(loop_id)

    def list_ooda_loops(self):
        if self._ooda is None:
            return []
        return self._ooda.list_loops()

    def locate_anchor(
        self,
        hwnd: int,
        anchor_id: str,
        *,
        roi: tuple[int, int, int, int] | None = None,
    ) -> dict[str, Any]:
        if isinstance(hwnd, bool) or not isinstance(hwnd, int) or hwnd <= 0:
            raise ValueError("hwnd must be a positive integer")
        if self.capture_backend is None:
            raise RuntimeError("No capture_backend is configured on this platform")
        spec = self.anchor_catalog.get(anchor_id)
        frame = self.capture_backend.capture_window(hwnd)
        effective_roi = roi if roi is not None else spec.roi_hint
        match = self.patch_matcher.locate_patch(
            frame,
            spec.to_frame(),
            threshold=spec.threshold,
            roi=effective_roi,
            offset=spec.offset,
        )
        return {
            "hwnd": hwnd,
            "anchor_id": spec.anchor_id,
            "found": match.found,
            "score": round(match.score, 6),
            "threshold": spec.threshold,
            "x": match.x,
            "y": match.y,
            "top_left": list(match.top_left),
            "size": list(match.size),
            "scale": match.scale,
        }

    def register_state_slot(
        self,
        slot_id: str | LiveStateSlot | NativeProcessSlot,
        root: Any = _STATE_ROOT_UNSET,
        *,
        app_name: str = "app",
        table: Any = None,
    ) -> LiveStateSlot | NativeProcessSlot:
        """登记已有槽实例，或按原有 (slot_id, root) 形式构造新槽。"""
        is_new_slot = not (isinstance(slot_id, LiveStateSlot) or _is_native_slot(slot_id))
        if not is_new_slot:
            if root is not _STATE_ROOT_UNSET:
                raise TypeError("root must be omitted when registering an existing state slot")
            slot = slot_id
            with self._provider_lock, self._target_lock:
                if self._closed:
                    raise RuntimeError("Engine is closed")
                if self._is_slot_retired_locked(slot):
                    raise RuntimeError("State slot is closing or closed")
                self._acquire_pending_slot_locked(slot)
        else:
            if root is _STATE_ROOT_UNSET:
                raise TypeError("root is required when registering by slot_id")
            with self._provider_lock, self._target_lock:
                if self._closed:
                    raise RuntimeError("Engine is closed")
            slot = LiveStateSlot(
                slot_id=slot_id,
                root=root,
                app_name=app_name,
                table=table,
            )
            aborted_before_track = False
            with self._provider_lock, self._target_lock:
                if self._closed:
                    aborted_before_track = True
                else:
                    self._acquire_pending_slot_locked(slot)
            if aborted_before_track:
                slot.close()
                raise RuntimeError("Engine is closed")

        pending_tracked = True
        mounted = False
        try:
            self._inject_slot_audit(slot)
            with self._provider_lock, self._target_lock:
                if self._closed:
                    raise RuntimeError("Engine is closed")
                if self._is_slot_retired_locked(slot):
                    raise RuntimeError("State slot is closing or closed")
                old = self.state_slots.get(slot.slot_id)
                self.state_slots[slot.slot_id] = slot
                mounted = True
                synced = self._sync_target(slot.slot_id, slot_id=slot.slot_id, app_name=slot.app_name)
                retiring, trace_only, _ = self._prepare_replaced_slot_locked(
                    slot.slot_id, old, synced_target=synced,
                )
                orphan_cdps = self._pop_orphaned_retained_cdp_sessions_locked()
                self._release_pending_slot_locked(slot)
                pending_tracked = False
        except BaseException:
            if pending_tracked:
                with self._provider_lock, self._target_lock:
                    self._release_pending_slot_locked(slot)
            self._clear_injected_audit_on_retired((slot,))
            if is_new_slot and not mounted:
                slot.close()
            raise
        self._close_retired_slots(retiring, trace_only=trace_only, extra_sessions=orphan_cdps)
        return slot

    def scan_trainer_table(
        self,
        repo_root: str | Path,
        *,
        max_files: int = 150,
    ) -> JizaiTrainerTable:
        return self.table_builder.build_base_table(repo_root, max_files=max_files)

    def build_or_load_ct_table(
        self,
        repo_root: str | Path,
        *,
        app_name: str | None = None,
        max_files: int = 150,
        force_rescan: bool = False,
    ) -> tuple[JizaiTrainerTable, bool]:
        from jizaihou.analyzer.trainer_table import JizaiTrainerTable, compute_repo_fingerprint

        root = Path(repo_root).resolve()
        effective_name = (app_name or root.name or "app").strip()
        fingerprint = compute_repo_fingerprint(root, max_files=max_files)
        if not force_rescan:
            cached = self.kernel.storage.get_trainer_table(effective_name)
            if cached is not None and fingerprint and cached.get("repo_fingerprint") == fingerprint:
                return JizaiTrainerTable.from_dict(cached["table"]), True
        table = self.table_builder.build_base_table(root, max_files=max_files)
        if table.app_name != effective_name:
            raw = table.to_dict()
            raw["app_name"] = effective_name
            table = JizaiTrainerTable.from_dict(raw)
        self.kernel.storage.save_trainer_table(table, repo_root=str(root))
        return table, False

    def list_live_slots(
        self,
        *,
        app_name: str | None = None,
        probe_handshake: bool = False,
    ) -> list[dict[str, Any]]:
        return [
            ann.to_dict()
            for ann in self.slot_discovery.list_active(
                app_name=app_name,
                probe_handshake=probe_handshake,
            )
        ]

    def launch_python_target(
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
        proc = self.python_launcher.launch(
            script=script,
            module=module,
            args=args,
            app_name=app_name,
            cwd=cwd,
            root_expr=root_expr,
            auth_token=auth_token,
            wait_timeout=wait_timeout,
            access_mode=access_mode,
            detached=detached,
        )
        if not detached:
            self.managed_processes[proc.slot_id] = proc
        self._sync_target(proc.slot_id, kind="python", slot_id=proc.slot_id, pid=proc.pid,
                          endpoint=proc.endpoint, app_name=proc.app_name)
        return proc

    def attach_python_pid(
        self,
        pid: int,
        *,
        app_name: str | None = None,
        root_expr: str = "",
        auth_token: str | None = None,
        wait_timeout: float = 5.0,
        access_mode: str = "mutable",
    ) -> AttachedTargetHandle:
        handle = self.pid_attacher.attach(
            pid,
            app_name=app_name,
            root_expr=root_expr,
            auth_token=auth_token,
            wait_timeout=wait_timeout,
            access_mode=access_mode,
        )
        self._sync_target(handle.slot_id, kind="python", slot_id=handle.slot_id, pid=handle.pid,
                          endpoint=handle.endpoint, app_name=handle.app_name)
        return handle

    def detach_python_pid(
        self,
        pid: int,
        *,
        wait_timeout: float = 3.0,
    ) -> dict[str, Any]:
        result = self.pid_attacher.detach(pid, wait_timeout=wait_timeout)
        if not result.get("detached"):
            return result
        with self._provider_lock, self._target_lock:
            detached = [t for t in self.targets.values() if t.pid == pid]
            slot_ids = list(dict.fromkeys(t.slot_id for t in detached if t.slot_id is not None))
            for target in detached:
                target.endpoint = None
            detached_slots = []
            for slot_id in slot_ids:
                slot = self.state_slots.pop(slot_id, None)
                if slot is not None:
                    if self._provider_state_slots.get(slot_id) is slot:
                        self._closed_provider_slots[slot_id] = slot
                        del self._provider_state_slots[slot_id]
                    if all(reg is not slot for reg in self.state_slots.values()):
                        detached_slots.append(slot)
            retiring = self._begin_retire_slots_locked(detached_slots)
            for slot_id in slot_ids:
                self._unbind_targets(slot_id=slot_id)
            for target_id, target in tuple(self.targets.items()):
                if target.pid == pid and target.slot_id is None:
                    target.endpoint = None
                    if (
                        target.signal_session_id is None
                        and target.hwnd is None
                        and target.ws_url is None
                    ):
                        del self.targets[target_id]
                        self._auto_session_targets.discard(target_id)
            orphan_cdps = self._pop_orphaned_retained_cdp_sessions_locked()
        self._close_retired_slots(retiring, extra_sessions=orphan_cdps)
        return result

    def attach_native_pid(
        self,
        pid: int,
        *,
        slot_id: str | None = None,
        app_name: str = "",
        inspect_only: bool = True,
        backend: Any = None,
        guard: Any = _STATE_ROOT_UNSET,
        max_undo: int = 128,
    ) -> NativeProcessSlot:
        """Attach a native OS process as a guarded NativeProcessSlot (defaults to inspect_only=True)."""
        from jizaihou.backends.win32_memory import AntiCheatGuard
        from jizaihou.state.native_slot import NativeProcessSlot

        effective_slot_id = (slot_id or f"native:{pid}").strip()
        effective_app = (app_name or f"pid_{pid}").strip()
        effective_guard = AntiCheatGuard() if guard is _STATE_ROOT_UNSET else guard
        slot = NativeProcessSlot(
            slot_id=effective_slot_id,
            pid=pid,
            backend=backend,
            app_name=effective_app,
            inspect_only=inspect_only,
            guard=effective_guard,
            max_undo=max_undo,
        )
        try:
            self.register_state_slot(slot)
        except BaseException:
            slot.close()
            raise
        self._sync_target(
            slot.slot_id,
            kind="native",
            slot_id=slot.slot_id,
            pid=pid,
            app_name=slot.app_name,
        )
        return slot

    def list_native_wal(self, *, slot_id: str | None = None, status: str | None = None,
                        limit: int = 50) -> list[dict[str, Any]]:
        from jizaihou.state.write_wal import WriteAheadLog

        return WriteAheadLog(self.kernel.storage).list(slot_id=slot_id, status=status, limit=limit)

    def recover_native_wal(self, *, slot_id: str | None = None, wal_id: str | None = None,
                           dry_run: bool = False) -> dict[str, Any]:
        from jizaihou.state.write_wal import WriteAheadLog

        with self._provider_lock:
            slots = dict(self.state_slots)
        return WriteAheadLog(self.kernel.storage).recover(
            slots, slot_id=slot_id, wal_id=wal_id, dry_run=dry_run)

    def detach_native_pid(
        self,
        pid_or_slot_id: int | str,
    ) -> dict[str, Any]:
        """Detach and close mounted NativeProcessSlot instance(s) by PID or slot_id."""
        with self._provider_lock, self._target_lock:
            matched_ids: list[str] = []
            for sid, slot in list(self.state_slots.items()):
                if not _is_native_slot(slot):
                    continue
                if isinstance(pid_or_slot_id, int) and not isinstance(pid_or_slot_id, bool):
                    if slot.pid == pid_or_slot_id:
                        matched_ids.append(sid)
                elif sid == str(pid_or_slot_id):
                    matched_ids.append(sid)
            if not matched_ids:
                return {"detached": False, "slot_ids": [], "target": pid_or_slot_id}
            detached_slots = []
            for sid in matched_ids:
                slot = self.state_slots.pop(sid, None)
                if slot is not None and all(reg is not slot for reg in self.state_slots.values()):
                    detached_slots.append(slot)
            retiring = self._begin_retire_slots_locked(detached_slots)
            for sid in matched_ids:
                self._unbind_targets(slot_id=sid)
            orphan_cdps = self._pop_orphaned_retained_cdp_sessions_locked()
        self._close_retired_slots(retiring, extra_sessions=orphan_cdps)
        return {"detached": True, "slot_ids": matched_ids, "target": pid_or_slot_id}

    def cdp_scope(self, owner):
        if not self.cdp_connections:
            raise RuntimeError("Browser reuse disabled")
        return self.cdp_connections.scope(owner)

    def manage_cdp_page(self, action, connection_id, **options):
        manager = self.cdp_connections
        if not manager or manager.owner is None:
            raise PermissionError("Missing browser task")
        result = manager.manage_page(manager.owner, connection_id, action, options)
        if action == "cdp_close" and result["ok"]:
            with self._target_lock:
                slots = self._browser_slots.get(manager.owner, {})
                for name, slot in tuple(slots.items()):
                    if not slot._session.connected:
                        del slots[name]
        self.audit_ledger.append("browser_page_action", {"action": action, "ok": result["ok"]})
        return result

    def cdp_slot(self, name):
        if self.cdp_connections:
            with self._target_lock:
                slots = self._browser_slots.get(self.cdp_connections.owner, {})
                slot = slots.get(name)
                if slot is not None and not slot._session.connected:
                    del slots[name]
                    return None
                return slot
        return None

    def _retire_browser(self, browser):
        with self._target_lock:
            for owner, slots in tuple(self._browser_slots.items()):
                for key, slot in tuple(slots.items()):
                    if slot._session.browser is browser:
                        del slots[key]
                if not slots:
                    del self._browser_slots[owner]

    def mount_cdp_page(self, connection_id, target_ref, slot_id):
        manager = self.cdp_connections
        if not manager or manager.owner is None:
            raise PermissionError("Missing browser task")
        if not isinstance(slot_id, str) or not re.fullmatch(r"[\w.-]{1,128}", slot_id):
            raise ValueError("Invalid slot")
        page = manager.bind(manager.owner, connection_id, target_ref)
        with self._provider_lock, self._target_lock:
            slots = self._browser_slots.setdefault(manager.owner, {})
            if self._closed or not page.connected or slot_id in self.state_slots or slot_id in self.targets:
                raise ValueError("Unavailable slot")
            if self.cdp_slot(slot_id) or any(s._session is page for s in slots.values()):
                raise ValueError("Slot or page already mounted")
            slot = CdpVirtualStateSlot(slot_id, session=page, root_expr="globalThis")
            slots[slot_id] = slot
            return slot

    def discover_cdp_targets(
        self,
        ports: Sequence[int] | None = None,
        *,
        timeout: float = 0.5,
        devtools_active_port: str | Path | None = None,
    ) -> list[dict[str, Any]]:
        if self.cdp_connections:
            return self.cdp_scanner.scan(ports=ports, timeout=timeout,
                                         devtools_active_port=devtools_active_port, allow_browser_ws=False)
        if devtools_active_port is not None:
            return self.cdp_scanner.scan(ports=ports, timeout=timeout, devtools_active_port=devtools_active_port)
        if ports is None:
            return self.cdp_scanner.scan(timeout=timeout)
        return self.cdp_scanner.scan(ports=ports, timeout=timeout)

    def mount_cdp_slot(
        self,
        slot_id: str,
        ws_url: str,
        *,
        app_name: str = "cdp_app",
        root_expr: str = "globalThis",
    ) -> CdpVirtualStateSlot:
        with self._provider_lock, self._target_lock:
            if self._closed:
                raise RuntimeError("Engine is closed")
        session = PersistentCdpSession(ws_url)
        slot = CdpVirtualStateSlot(
            slot_id,
            session=session,
            app_name=app_name,
            root_expr=root_expr,
        )
        aborted_closed = False
        with self._provider_lock, self._target_lock:
            if self._closed:
                aborted_closed = True
            else:
                old_slot = self.state_slots.get(slot_id)
                old_session = self.cdp_sessions.pop(slot_id, None)
                self.cdp_sessions[slot_id] = session
                self.state_slots[slot_id] = slot
                synced = self._sync_target(slot_id, kind="cdp", slot_id=slot_id, ws_url=ws_url, app_name=app_name)
                retiring, trace_only, closed_slot_session = self._prepare_replaced_slot_locked(
                    slot_id, old_slot, synced_target=synced,
                )
                close_old_session: Any | None = None
                if old_session is not None and old_session is not closed_slot_session:
                    if self._is_cdp_session_shared_locked(
                        old_session, exclude_slot_id=slot_id, exclude_target=synced,
                    ):
                        if all(sess is not old_session for sess in self.cdp_sessions.values()):
                            alias = f"{slot_id}@{id(old_session)}"
                            while alias in self.cdp_sessions:
                                alias = f"{alias}_"
                            self.cdp_sessions[alias] = old_session
                            self._retained_cdp_aliases.add(alias)
                    else:
                        close_old_session = old_session
                orphan_cdps = self._pop_orphaned_retained_cdp_sessions_locked()
        if aborted_closed:
            closed_in_place = False
            try:
                slot.close()
                closed_in_place = True
            finally:
                if not closed_in_place or not isinstance(slot, _CDP_SLOT_CLS):
                    try:
                        session.close()
                    except Exception:
                        pass
            raise RuntimeError("Engine is closed")
        self._close_retired_slots(
            retiring,
            trace_only=trace_only,
            extra_session=close_old_session,
            extra_sessions=orphan_cdps,
        )
        return slot

    def watch_diff(
        self,
        target: str,
        paths: Sequence[str],
        *,
        baseline: Mapping[str, Any] | None = None,
        sample_delay_sec: float = 0.0,
        endpoint: str | None = None,
        auth_token: str | None = None,
    ) -> dict[str, Any]:
        norm_paths = list(dict.fromkeys(str(p).strip() for p in paths if str(p).strip()))
        if not norm_paths:
            raise ValueError("paths must contain at least one non-empty path")

        sample_meta = {}

        def _sample() -> tuple[dict[str, Any], dict[str, str]]:
            params: dict[str, Any] = {"paths": list(norm_paths)}
            if endpoint:
                params["endpoint"] = endpoint
            if auth_token is not None:
                params["auth_token"] = auth_token
            intent = ActionIntent(
                intent_id=f"watch-diff-{int(time.time() * 1000)}",
                domain="reality",
                operation="state_inspect_batch",
                target=str(target or endpoint or ""),
                params=params,
            )
            receipt = self.execute(intent)
            if not receipt.ok:
                raise RuntimeError(receipt.error or "state_inspect_batch failed")
            out = receipt.output or {}
            if type(out.get("rev")) is int:
                sample_meta["rev"] = out["rev"]
            if out.get("truncated") is True:
                sample_meta["truncated"] = True
            if out.get("read_source") == "snapshot":
                sample_meta["read_source"] = "snapshot"
            values: dict[str, Any] = {}
            errors: dict[str, str] = {}
            items = out.get("items")
            if isinstance(items, list):
                for item in items:
                    if not isinstance(item, Mapping):
                        continue
                    p = str(item.get("path", ""))
                    if item.get("ok", True) and "error" not in item and "value" in item:
                        values[p] = item["value"]
                    else:
                        errors[p] = str(item.get("error") or "inspect error")
            elif isinstance(out.get("values"), Mapping):
                for p, val in out["values"].items():
                    values[str(p)] = val
                if isinstance(out.get("errors"), Mapping):
                    errors.update({str(k): str(v) for k, v in out["errors"].items()})
            for p in norm_paths:
                if p in errors:
                    values.pop(p, None)
                elif p not in values:
                    errors[p] = "Path missing from batch response"
            return values, errors

        cache_key = (str(target or endpoint or ""), str(endpoint or ""), tuple(norm_paths))
        delay = float(sample_delay_sec)
        has_baseline = True

        if baseline is not None:
            before_values = {str(k): v for k, v in baseline.items()}
            before_errors: dict[str, str] = {}
            after_values, after_errors = _sample()
        elif delay > 0.0:
            before_values, before_errors = _sample()
            time.sleep(delay)
            after_values, after_errors = _sample()
        else:
            prev = self._watch_baselines.get(cache_key)
            after_values, after_errors = _sample()
            if prev is None:
                has_baseline = False
                before_values = dict(after_values)
                before_errors = dict(after_errors)
            else:
                before_values = dict(prev)
                before_errors = {}

        if after_values and not sample_meta.get("truncated"):
            # Keep the last good value of each field through temporary read failures.
            self._watch_baselines[cache_key] = {
                **self._watch_baselines.get(cache_key, {}), **deepcopy(after_values)
            }

        def _is_num(v: Any) -> bool:
            return isinstance(v, (int, float)) and not isinstance(v, bool)

        changes: list[dict[str, Any]] = []
        changed_count = 0
        for p in norm_paths:
            if p in after_errors:
                changes.append(
                    {
                        "path": p,
                        "status": "error",
                        "before": before_values.get(p),
                        "after": None,
                        "delta": None,
                        "error": after_errors[p],
                    }
                )
                continue
            if p in before_errors:
                changes.append(
                    {
                        "path": p,
                        "status": "error",
                        "before": None,
                        "after": after_values.get(p),
                        "delta": None,
                        "error": before_errors[p],
                    }
                )
                continue

            b_val = before_values.get(p)
            a_val = after_values.get(p)
            delta: int | float | None = None
            if not has_baseline or p not in before_values or _same_reading(b_val, a_val):
                status = "unchanged"
                if _is_num(b_val) and _is_num(a_val):
                    delta = a_val - b_val
            elif _is_num(b_val) and _is_num(a_val):
                delta = a_val - b_val
                status = "increased" if a_val > b_val else "decreased"
                changed_count += 1
            else:
                status = "changed"
                changed_count += 1

            changes.append(
                {
                    "path": p,
                    "status": status,
                    "before": b_val,
                    "after": a_val,
                    "delta": delta,
                }
            )

        return {
            "ok": True,
            "target": str(target or endpoint or ""),
            "paths": norm_paths,
            "has_baseline": has_baseline,
            "changed_count": changed_count,
            "changes": changes,
            "current": after_values,
            **sample_meta,
        }

    def promote_scanned_address(
        self,
        target: str,
        path: str,
        *,
        name: str,
        app_name: str | None = None,
        writable: bool = True,
        on_mutated: str = "",
        summary: str = "",
        endpoint: str | None = None,
        auth_token: str | None = None,
    ) -> dict[str, Any]:
        if not isinstance(path, str) or not path.strip():
            raise ValueError("path must be a non-empty string")
        if not isinstance(name, str) or not name.strip():
            raise ValueError("name must be a non-empty string")
        clean_path, clean_name = path.strip(), name.strip()
        with self._target_lock:
            if self._closed:
                raise RuntimeError("Engine is closed")
            handle = self.targets.get(target)
            endpoint = endpoint or (handle.endpoint if handle is not None else None)
            slot_id = (handle.slot_id if handle is not None else None) or target
            params: dict[str, Any] = {"path": clean_path}
            if endpoint:
                params["endpoint"] = endpoint
            if auth_token is not None:
                params["auth_token"] = auth_token
            diagnostic = dict(attempted=True, ok=False, error=None, value_type="any")
            try:
                insp = self.execute(ActionIntent(
                    intent_id=f"promote-insp-{uuid.uuid4().hex}", domain="reality",
                    operation="state_inspect", target="" if endpoint else slot_id, params=params))
                if insp.ok and isinstance(insp.output, Mapping) and "value" in insp.output:
                    diagnostic.update(ok=True, value_type=type(insp.output["value"]).__name__)
                else:
                    diagnostic["error"] = insp.error or "Probe returned no value"
            except Exception as exc:
                diagnostic["error"] = str(exc)
            from jizaihou.analyzer.trainer_table import JizaiTrainerTable, StateAddressEntry

            entry = StateAddressEntry(
                address=clean_name, kind=diagnostic["value_type"], source_file="<runtime_scan>",
                lineno=1, writable=bool(writable), summary=str(summary or f"Promoted from {clean_path}"),
                runtime_hint=clean_path, on_mutated=str(on_mutated or ""))
            slot = self.state_slots.get(slot_id)
            registered_in_live_slot = False
            effective_app = (app_name or "").strip()
            if slot is not None:
                slot_app = getattr(slot, "app_name", "")
                effective_app = effective_app or (slot_app if slot_app != "app" else "") or target
                if callable(getattr(slot, "register_table_entry", None)):
                    slot.register_table_entry(entry)
                    registered_in_live_slot = True
                elif callable(getattr(slot, "register_entry", None)):
                    try:
                        slot.register_entry(clean_name, clean_path, writable=bool(writable), on_mutated=str(on_mutated or ""))
                    except TypeError:
                        slot.register_entry(clean_name, clean_path, writable=bool(writable))
                    registered_in_live_slot = True
            effective_app = effective_app or (handle.app_name if handle is not None else "") or str(target or "app").strip() or "app"
            with self.kernel.storage.transaction(mode="IMMEDIATE"):
                cached = self.kernel.storage.get_trainer_table(effective_app)
                repo_root = ""
                if cached is not None and isinstance(cached.get("table"), Mapping):
                    raw_ct = dict(cached["table"])
                    repo_root = str(cached.get("repo_root") or "")
                    raw_ct["addresses"] = [a for a in raw_ct.get("addresses", []) if a.get("address") != clean_name]
                    raw_ct["addresses"].append(entry.to_dict())
                    table = JizaiTrainerTable.from_dict(raw_ct)
                else:
                    table = JizaiTrainerTable(app_name=effective_app, root_hint="", addresses=(entry,), commands=())
                self.kernel.storage.save_trainer_table(table, repo_root=repo_root)
            registered_remote, remote_error = False, None
            if endpoint:
                try:
                    receipt = self.execute(ActionIntent(
                        intent_id=f"promote-register-{uuid.uuid4().hex}", domain="reality",
                        operation="state_register_entry", target="",
                        params={**params, "entry": entry.to_dict()}))
                    registered_remote = receipt.ok
                    remote_error = None if receipt.ok else receipt.error or "Remote registration failed"
                except Exception as exc:
                    remote_error = str(exc)
            return {
                "ok": True, "app_name": effective_app, "target": target, "entry": entry.to_dict(),
                "registered_in_live_slot": registered_in_live_slot, "total_addresses": len(table.addresses),
                "probe_diagnostic": diagnostic, "registered_remote": registered_remote, "remote_error": remote_error,
            }

    def distill_traced_command(
        self,
        target: str,
        call_path: str,
        *,
        name: str = "",
        app_name: str | None = None,
        category: str = "mutate",
        effect: str = "external_io",
        params_schema: Mapping[str, Any] | None = None,
        summary: str = "",
    ) -> dict[str, Any]:
        """Persist a distilled traced command recipe into the SQLite .CT vault."""
        clean_path = str(call_path).strip()
        if not clean_path:
            raise ValueError("call_path must be a non-empty string")
        clean_name = str(name).strip() or clean_path.rsplit(".", 1)[-1] or "traced_cmd"
        effective_app = str(app_name or "").strip()
        if not effective_app:
            effective_app = str(target or "app").strip() or "app"

        from jizaihou.analyzer.trainer_table import BaseCommandEntry, JizaiTrainerTable

        entry = BaseCommandEntry(
            name=clean_name,
            category=str(category or "mutate").strip() or "mutate",
            call_path=clean_path,
            params_schema=dict(params_schema) if isinstance(params_schema, Mapping) else {},
            source_file="<traced>",
            lineno=1,
            summary=str(summary or f"Distilled traced command -> {clean_path}"),
            effect=str(effect or "external_io").strip() or "external_io",
        )

        cached = self.kernel.storage.get_trainer_table(effective_app)
        repo_root = ""
        if cached is not None and isinstance(cached.get("table"), Mapping):
            raw_ct = dict(cached["table"])
            repo_root = str(cached.get("repo_root") or "")
            cmds = [
                c for c in raw_ct.get("commands", [])
                if c.get("name") != clean_name and c.get("call_path") != clean_path
            ]
            cmds.append(entry.to_dict())
            raw_ct["commands"] = cmds
            table = JizaiTrainerTable.from_dict(raw_ct)
        else:
            table = JizaiTrainerTable(
                app_name=effective_app,
                root_hint="",
                addresses=(),
                commands=(entry,),
            )

        self.kernel.storage.save_trainer_table(table, repo_root=repo_root)
        return {
            "ok": True,
            "app_name": effective_app,
            "target": target,
            "entry": entry.to_dict(),
            "total_commands": len(table.commands),
        }

    def export_jct_file(
        self,
        app_name: str,
        output_path: str | Path,
        *,
        author: str = "",
        notes: str = "",
    ) -> dict[str, Any]:
        """Export a stored SQLite .CT trainer table into a portable .jct.json bundle."""
        record = self.kernel.storage.get_trainer_table(app_name)
        if record is None or not isinstance(record.get("table"), Mapping):
            raise KeyError(f"No stored trainer table for {app_name!r}")
        from jizaihou.analyzer.jct_bundle import export_jct_bundle
        from jizaihou.analyzer.trainer_table import JizaiTrainerTable

        table = JizaiTrainerTable.from_dict(record["table"])
        payload = export_jct_bundle(table, output_path, author=author, notes=notes)
        return {
            "ok": True,
            "app_name": app_name,
            "output_path": str(Path(output_path)),
            "format_version": str(payload.get("format_version") or payload.get("jct_version") or ""),
            "checksum_sha256": str(
                payload.get("checksum_sha256")
                or payload.get("checksum")
                or payload.get("sha256")
                or ""
            ),
            "address_count": len(table.addresses),
            "command_count": len(table.commands),
        }

    def import_jct_file(
        self,
        jct_path: str | Path,
        *,
        app_name: str | None = None,
        rebind_repo: str | Path | None = None,
        rebind_slot: Any | None = None,
        min_confidence: float = 0.65,
        save: bool = True,
    ) -> dict[str, Any]:
        """Import a .jct.json bundle with optional repo/slot fuzzy structural rebinding."""
        from jizaihou.analyzer.jct_bundle import (
            load_jct_bundle,
            rebind_bundle_to_slot,
            rebind_bundle_to_table,
        )
        from jizaihou.analyzer.trainer_table import JizaiTrainerTable

        bundle = load_jct_bundle(jct_path, verify_checksum=True)
        table = bundle.table
        report = None
        if rebind_repo is not None:
            target_table = self.table_builder.build_base_table(
                rebind_repo,
                app_name=app_name or bundle.table.app_name,
            )
            table, report = rebind_bundle_to_table(
                bundle,
                target_table,
                min_confidence=min_confidence,
            )
        elif rebind_slot is not None:
            table, report = rebind_bundle_to_slot(
                bundle,
                rebind_slot,
                min_confidence=min_confidence,
            )
        if app_name and table.app_name != app_name:
            raw = table.to_dict()
            raw["app_name"] = app_name
            table = JizaiTrainerTable.from_dict(raw)
        if save:
            self.kernel.storage.save_trainer_table(
                table,
                repo_root=str(rebind_repo or ""),
            )
        return {
            "ok": True,
            "app_name": table.app_name,
            "saved": bool(save),
            "table": table.to_dict(),
            "rebind_report": report.to_dict() if report is not None else None,
        }

    def emit_jrp_adapter(
        self,
        kind: str,
        output_dir: str | Path,
        *,
        app_name: str = "app",
        port: int = 0,
    ) -> Path:
        return self.adapter_emitter.emit(kind, output_dir, app_name=app_name, port=port)

    def dig_deeper(
        self,
        repo_root: str | Path,
        goal: str,
        *,
        top_k: int = 5,
        max_files: int = 150,
    ) -> tuple[DeepSlice, ...]:
        return self.deep_miner.plan_deep_slices(
            repo_root,
            goal,
            top_k=top_k,
            max_files=max_files,
        )

    def list_windows(self) -> list[dict[str, Any]]:
        return _enumerate_win32_windows(self.probe)

    def read_window_roi(
        self,
        hwnd: int,
        roi: tuple[int, int, int, int] | None = None,
        *,
        lang: str = "",
    ) -> dict[str, Any]:
        if self.roi_reader is None:
            raise RuntimeError("No capture_backend available for ROI reading")
        res = self.roi_reader.read_roi(hwnd, roi=roi, lang=lang)
        if hasattr(res, "to_dict"):
            return res.to_dict()
        from dataclasses import asdict

        data = asdict(res)
        if isinstance(data.get("numbers"), tuple):
            data["numbers"] = list(data["numbers"])
        if isinstance(data.get("roi"), tuple):
            data["roi"] = list(data["roi"])
        return data

    def record_demo_click(
        self,
        session_id: str,
        *,
        hwnd: int,
        x: int,
        y: int,
        button: str = "left",
        label: str = "",
    ) -> dict[str, Any]:
        sample = self.demo_recorder.record_click(
            session_id,
            hwnd=hwnd,
            x=x,
            y=y,
            button=button,
            label=label,
        )
        if hasattr(sample, "to_dict"):
            return sample.to_dict()
        from dataclasses import asdict

        return asdict(sample)

    def compile_demo_session(
        self,
        session_id: str,
        *,
        name: str,
        domain: str = "desktop",
        trigger_pattern: str = "",
        prefer_uia_invoke: bool = False,
        stage_candidate: bool = False,
    ) -> CompiledJizaishiki:
        return self.demo_recorder.compile_session(
            session_id,
            name=name,
            domain=domain,
            trigger_pattern=trigger_pattern or f"demo:{name}",
            prefer_uia_invoke=prefer_uia_invoke, stage_candidate=stage_candidate,
        )

    def execute(
        self,
        intent: ActionIntent,
        scope: CapabilityScope | None = None,
    ) -> ActionReceipt:
        routed = intent
        page = None
        if self.cdp_connections and intent.operation in SUPPORTED_CDP_OPERATIONS:
            slot = self.cdp_slot(intent.target)
            if slot:
                page = slot._session
                # Keep the validated loopback host visible to the policy gate.
                addr = "" if "ws_url" in intent.params else page.ws_url
                routed = replace(intent, target=page.ws_url, params={**intent.params, "ws_url": addr})
        self.kernel.hooks.emit("before_act", {"intent": intent.to_dict()})
        token = self._cdp_action.set((routed.target, page) if page else None)
        try:
            receipt = self.router.route(routed, scope=scope)
        finally:
            self._cdp_action.reset(token)
        self.kernel.storage.record_receipt(intent, receipt)
        self.kernel.hooks.emit("after_act", {"receipt": receipt.to_dict()})
        mgr = self._backup_manager
        if mgr is not None and mgr.policy.enabled:
            try:
                mgr.maybe_backup(reason="event")
            except Exception:
                logging.getLogger(__name__).warning("Auto-backup on event failed", exc_info=True)
        return receipt

    def compile_skill(
        self,
        name: str,
        domain: str,
        trigger_pattern: str,
        receipts: Sequence[ActionReceipt],
        input_schema: Mapping[str, Any] | None = None,
        *,
        steps_override: Sequence[Mapping[str, Any]] | None = None,
        stage_candidate: bool | None = None,
    ) -> CompiledJizaishiki:
        return self.compiler.compile_from_trace(
            name=name,
            domain=domain,
            trigger_pattern=trigger_pattern,
            receipts=receipts,
            input_schema=input_schema,
            steps_override=steps_override,
            stage_candidate=stage_candidate,
        )

    def compile_action_macro(
        self,
        name: str,
        domain: str,
        trigger_pattern: str,
        intents: Sequence[ActionIntent | Mapping[str, Any]],
        input_schema: Mapping[str, Any] | None = None,
        *, stage_candidate: bool = False,
    ) -> CompiledJizaishiki:
        return self.compiler.compile_action_macro(
            name=name,
            domain=domain,
            trigger_pattern=trigger_pattern,
            intents=intents,
            input_schema=input_schema,
            stage_candidate=stage_candidate,
        )

    def verify_audit(self) -> dict[str, Any]:
        return self.audit_ledger.verify()

    def render_pulse_banner(self) -> str:
        st = self.status()
        audit_badge = "OK" if st["audit_ok"] else "TAMPERED"
        return (
            f"Jizaihou Microkernel | drivers={len(st['drivers'])} "
            f"| skills={st['skills_active']}/{st['skills_total']} "
            f"| audit={audit_badge} ({st['audit_entries']})"
        )
