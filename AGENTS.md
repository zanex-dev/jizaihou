# AGENTS.md — jizaihou (`v0.11.0`)

- **Runtime**: Python `>= 3.15` pure standard library (`dependencies = []`).
- **Testing**: Tiered verification (zero `ResourceWarning` via `-W error::ResourceWarning`; never emit real desktop input):
  - **L1 (routine single-module / bugfix, ~2–10s)**: run the changed module's tests plus its coupled subpackage tests from the table below.
  - **L2 (shared core / engine / router / protocol / MCP edits, ~15–30s)**: run impacted domain tests plus core gates (`test_core`, `test_bridges_and_gate`, `test_signal_architecture`).
  - **L3 (major release / cross-wave refactor / dedicated regression audit, ~4m)**: run the full dual-mode suite (`JIZAIHOU_DISABLE_PLUGINS=1` and `0`) plus `signal audit` & `signal bench`.
- **Safety**: Unit tests must never emit real mouse/keyboard input to host windows; inject mock probes/backends.
- **Clean-Room Rule**: Keep zero host-specific absolute paths, zero private package imports, and zero third-party runtime dependencies inside the repository.
- **Frozen Kernel Boundaries**: `jizaihou/core/` stays strictly one-way (zero imports from upper subpackages); `jizaihou/signal/kernel.py` stays `< 200` lines and depends only on `schema.py` + `contracts.py`.

## Subpackage Responsibilities (12 Subpackages + Root Facade)

| Subpackage | Responsibility |
| --- | --- |
| `jizaihou/` (root) | Top-level exports (`__init__.py`), facade lifecycle & cross-modal target registry (`engine.py`), cost-gated actuation waterfall & macro preflight router (`router.py`), unified CLI (`cli.py`). |
| `jizaihou/core/` | Immutable contracts (`ActionIntent`, `ActionReceipt`, `ChannelTier`, `TargetHandle`, `ExecutionOutcome` meta, `EscalationPacket`/`PolicyPatch`/`EscalationDecision`), SQLite WAL hub (`JizaiSQLiteHub` with `.CT` vault, `signal_trigger_rules`, `automation_candidates` CAS staging, `cli_runs`/`cli_handoffs`, native `write_wal`), 6-slot microkernel (`JizaiKernel`, `HookBus`, `CommandRegistry`, `ProviderRegistry`). |
| `jizaihou/state/` | In-place live state slot (`LiveStateSlot` + static `describe_path` + leaf-level `undo`/`redo`), 0-token freezer/watch daemon (`StateFreezerEngine`), heap instance radar & differential value scanner (`HeapScannerEngine`), PEP 669 `sys.monitoring` reverse what-writes tracer (`WhatWritesTracer` in `tracer.py`), guarded `NativeProcessSlot` numeric/text/unknown/pointer/compound-struct scans and explicit native WAL recovery (`native_slot.py`, `native_struct_scan.py`, `write_wal.py`). |
| `jizaihou/protocol/` | `JRP/1.1` 23-method loopback NDJSON JSON-RPC 2.0 server/client & `Tier0RealityProtocolDriver` (`jrp.py`), bounded run event bridge (`RunEventBridge`), loopback slot discovery (`SlotDiscoveryRegistry`), persistent RFC 6455 CDP session & JS virtual state slot (`CdpVirtualStateSlot`). |
| `jizaihou/analyzer/` | `.CT` trainer table schema & AST builder (`QuickTableBuilder`), multi-language lexical scanner (`PolyglotScanner` across Python/JS/TS/Rust/Go/C#/GDScript/C++), bounded async deep miner (`AsyncDeepMiner`), portable `.jct.json` export/import & structural Jaccard rebinding (`jct_bundle.py`). |
| `jizaihou/launcher/` | Zero-patch Python launcher & Tk/Qt main-thread dispatch (`PythonZeroPatchLauncher`), live PID `sys.remote_exec` hot-attacher (`PythonLivePidAttacher`), single-file `JRP/1.1` adapter emitter (`JrpAdapterEmitter` for Node/Blender/Godot/Python), controlled CLI runner & Git snapshot handoff (`cli_runner.py`, `cli_demo_target.py`). |
| `jizaihou/channels/` | Cost-gated four-tier actuation drivers: Tier 0 programmatic/JRP (`tier0_programmatic.py`), Tier 1 loopback CDP & COM (`tier1_cdp.py`, `tier1_com.py`), Tier 2 pruned UIA with safe fallback gates (`tier2_uia.py`), Tier 3 HWND ROI visual anchor fallback (`tier3_visual.py`). |
| `jizaihou/vision/` | Pure-stdlib RFC 2083 PNG codec & 2× pyramid ZNCC template matcher (`PatchTemplateMatcher`, `AnchorCatalog`), 0-token visual combo & watch runner (`VisualAnchorRunner`), HWND ROI OCR & pixel diff (`RoiTextReader`), read-only third-track visual signal source (`VisionRoiSignalSource`). |
| `jizaihou/compiler/` | HMAC-signed parameterized macro compiler & trace distiller (`JizaishikiCompiler`), click demonstration recorder (`DemonstrationRecorder`), staging/quarantine CAS promotion gate (`CandidateStagingGate` in `staging.py`), per-target isolated declarative rule trigger & `outcome_unknown` permanent breaker (`SignalRuleTrigger`), multi-flight OODA controller with advisor budgets & exponential backoff (`OodaController`). |
| `jizaihou/security/` | CaMeL taint & least-privilege policy gate (`TaintPolicyGate`), anti-truncation SHA-256 audit chain (`AuditChainLedger`), 1ms pre-dispatch drift lock & 0ms human-yield guard (`live_guard.py`), optional event-throttled SQLite hot snapshot, safe preflight/atomic restore & clean-room corpus backup manager (`backup.py`: `BackupPolicy`, `JizaiBackupManager`), read-only self-health metrics & opt-in top resource process radar (`self_health.py`: `collect_self_health`, `sample_top_resource_processes`). |
| `jizaihou/signal/` | Frozen 4-slot streaming signal microkernel (`kernel.py` < 200L, `contracts.py`, `schema.py`, `sanitizer.py`, `detector.py`), v2 default plugins (`adapters.py` + optional `MultilineStackAdapter`, `templates.py` cardinality-entropy delayed union-find, `phases.py` joint phase state machine, `sketch.py` ≤512B EWMA-CUSUM surprisal sketch), read-only PID/log sources & `LiveSignalSession` (`sources.py`), flight recorder & offline benchmark (`recorder.py`, `collector.py`, `benchmark.py`, `targets.py`). |
| `jizaihou/bridges/` | Dual-framing 26-tool Stdio MCP server (`JizaiMcpServer`, 13 read-only), loopback dual-token Web workbench (`web_ui.py`) with 15 panels / 18 optional plugins, authenticated shared engine (`engine_daemon.py`), prospective probe bridge (`rasen.py`), cross-session playbook bridge (`reiji.py`), companion tail-context bridge (`shinobu.py`), and lazy-Tkinter Star Panel modifier console (`star_panel.py`). |
| `jizaihou/backends/` | Pure-`ctypes` Win32 window/capture/input backends (`win32_actuation.py`), non-blocking `SendMessageTimeoutW` + pure-`ctypes` COM STA `IUIAutomation` & hybrid UIA backends (`win32_uia.py`), guarded native process memory (`win32_memory.py`), zero-syscall mock canvas (`mock_actuation.py`). |

## Large-File Symbol Map (>500 Lines)

Run `python -B tools/update_symbol_map.py` to refresh this section or append `--check` for a read-only diff. The map lists the three longest public top-level definitions per module plus selected entry points.

<!-- BEGIN GENERATED SYMBOL MAP -->
- `jizaihou/analyzer/jct_bundle.py` (`1180L`): `export_jct_bundle` L366, `load_jct_bundle` L412, `rebind_bundle_to_table` L571, `rebind_bundle_to_slot` L854.
- `jizaihou/analyzer/polyglot.py` (`1219L`): `PolyglotSymbolBlock` L145, `strip_comments_and_strings` L160, `PolyglotScanner` L338.
- `jizaihou/analyzer/trainer_table.py` (`1332L`): `JizaiTrainerTable` L628, `QuickTableBuilder` L761, `AsyncDeepMiner` L1096.
- `jizaihou/backends/win32_actuation.py` (`1115L`): `Win32TargetStateError` L77, `HotkeyChord` L308, `parse_hotkey_chord` L332, `Win32CaptureBackend` L622, `Win32InputBackend` L759.
- `jizaihou/backends/win32_uia.py` (`833L`): `GUID` L27, `Win32NativeUiaBackend` L208, `Win32ComUiaBackend` L435, `Win32HybridUiaBackend` L748.
- `jizaihou/bridges/engine_daemon.py` (`510L`): `JizaiEngineDaemon` L79, `DaemonEngineClient` L342.
- `jizaihou/bridges/mcp_stdio.py` (`1894L`): `JizaiToolSpec` L27, `build_jizai_tool_specs` L84, `JizaiMcpServer` L1664.
- `jizaihou/bridges/rasen.py` (`830L`): `make_jrp_state_probe` L90, `make_visual_roi_probe` L295, `make_signal_probe` L619, `JizaiRasenPlugin` L737.
- `jizaihou/bridges/web_ui.py` (`724L`): `HttpJsonError` L70, `read_json_body` L76, `JizaiWebWorkbench` L167.
- `jizaihou/bridges/web_ui_trainer.py` (`622L`): `_jrp_endpoint` L19, `register_trainer_plugin` L88.
- `jizaihou/channels/tier1_cdp.py` (`603L`): `DevToolsApproval` L154, `LoopbackCdpClient` L220, `Tier1CdpDriver` L466.
- `jizaihou/channels/tier2_uia.py` (`512L`): `SemanticTreePruner` L52, `Win32MessageUiaBackend` L194, `Tier2SemanticUiaDriver` L242.
- `jizaihou/channels/tier3_visual.py` (`876L`): `encode_rgba_to_png` L42, `RgbaFrame` L79, `CaptureBackend` L130, `InputBackend` L139, `VisualGrounder` L153, `Tier3VisualFallbackDriver` L193.
- `jizaihou/cli.py` (`1571L`): `build_parser` L48, `_run_backup` L652, `main` L766.
- `jizaihou/compiler/ooda_loop.py` (`547L`): `OodaStepOutcome` L18, `build_escalation_packet` L43, `OodaController` L124.
- `jizaihou/core/contracts.py` (`655L`): `WindowGeometry` L208, `ActionIntent` L338, `EscalationPacket` L402, `ActionReceipt` L515.
- `jizaihou/core/kernel.py` (`660L`): `HookBus` L74, `ProviderRegistry` L173, `JizaiKernel` L427.
- `jizaihou/core/storage.py` (`1476L`): `resolve_jizai_home` L36, `summarize_binary` L55, `JizaiSQLiteHub` L221 (`backup_fingerprint` L1296, `snapshot_to` L1329, `reopen` L1448).
- `jizaihou/engine.py` (`2441L`): `JizaiEngine` L166 (`backup_manager` L354, `status` L1143, `list_native_wal` L1691, `recover_native_wal` L1697, `execute` L2362).
- `jizaihou/launcher/adapter_emitter.py` (`1041L`): `JrpAdapterEmitter` L1007.
- `jizaihou/launcher/bootstrap_python.py` (`638L`): `RuntimeRootSniffer` L150, `ManagedTargetProcess` L327, `PythonZeroPatchLauncher` L434.
- `jizaihou/launcher/cli_runner.py` (`525L`): `ControlledRunProfile` L20, `ControlledCliRunner` L61, `run_cli` L443.
- `jizaihou/protocol/cdp_bridge.py` (`1678L`): `PersistentCdpSession` L98, `CdpPortScanner` L387, `CdpVirtualStateSlot` L483.
- `jizaihou/protocol/jrp.py` (`1701L`): `JrpSlotServer` L426, `JrpLoopbackClient` L898, `Tier0RealityProtocolDriver` L1409.
- `jizaihou/router.py` (`602L`): `PostConditionVerifier` L49, `ChannelWaterfallRouter` L152.
- `jizaihou/security/backup.py` (`1518L`): `BackupError` L54, `BackupPolicy` L244, `JizaiBackupManager` L307 (`maybe_backup` L606, `backup_now` L647, `verify_snapshot` L937, `restore_snapshot` L1270).
- `jizaihou/security/self_health.py` (`584L`): `collect_self_health` L120, `sample_top_resource_processes` L485.
- `jizaihou/security/taint_gate.py` (`726L`): `CapabilityScope` L304, `TaintPolicyGate` L342, `AuditChainLedger` L595.
- `jizaihou/signal/recorder.py` (`562L`): `ProcessVitalProbe` L28, `NativeProcessVitalProbe` L32, `ScopeFlightRecorder` L290.
- `jizaihou/signal/sources.py` (`686L`): `SourceCapabilityTier` L25, `SignalSourceProtocol` L31, `PidAttachSource` L296, `FileTailSource` L386, `SignalFactPacket` L483, `LiveSignalSession` L517.
- `jizaihou/state/live_slot.py` (`2209L`): `RevisionConflictError` L31, `ObjectGraphResolver` L165, `LiveStateSlot` L762.
- `jizaihou/state/native_slot.py` (`950L`): `NativeProcessSlot` L126.
- `jizaihou/state/native_struct_scan.py` (`1137L`): `scan_struct` L860.
- `jizaihou/state/scanner.py` (`587L`): `HeapInstanceMatch` L174, `ScanCandidate` L198, `HeapScannerEngine` L217.
- `jizaihou/state/tracer.py` (`794L`): `TracedCallEvent` L278, `DistilledCommandCandidate` L310, `WhatWritesTracer` L339.
- `jizaihou/vision/patch_matcher.py` (`1104L`): `AnchorCatalog` L126, `PatchTemplateMatcher` L844, `PatchAnchorGrounder` L1035.
- `jizaihou/vision/workflow_runner.py` (`882L`): `VisualStepRule` L79, `ScheduledWatchJob` L196, `VisualAnchorRunner` L237.
<!-- END GENERATED SYMBOL MAP -->

## Verification Entry Points

- **L3 · Dual-mode full suite** (required before major releases, cross-wave refactors, or dedicated full audits, zero `ResourceWarning`):
  - `JIZAIHOU_DISABLE_PLUGINS=1 python -B -W error::ResourceWarning -m unittest discover -s tests -v`
  - `JIZAIHOU_DISABLE_PLUGINS=0 python -B -W error::ResourceWarning -m unittest discover -s tests -v`
- **Signal corpus clean-room audit & benchmark** (L3 / `signal/` changes):
  - `python -B -m jizaihou.cli signal audit`
  - `python -B -m jizaihou.cli signal bench`
- **L1 / L2 · Subpackage-to-Coupled-Tests Map** (run targeted tests for day-to-day changes instead of full L3; set `PYTHONPATH=.;tests` when running tests that import sibling helpers like `test_managed_cdp_mcp`):

| Changed Subpackage | Coupled Test Modules (`PYTHONPATH=.;tests python -B -W error::ResourceWarning -m unittest ...`) |
| --- | --- |
| `jizaihou/` (root `engine`/`router`/`cli`) | `tests.test_core` `tests.test_engine_router_cli` `tests.test_bridges_and_gate` `tests.test_engine_daemon` `tests.test_auto_backup` `tests.test_self_health` |
| `jizaihou/core/` | `tests.test_core` `tests.test_bridges_and_gate` `tests.test_signal_architecture` `tests.test_wave7b_audit_atomicity` `tests.test_auto_backup` |
| `jizaihou/state/` | `tests.test_live_slot` `tests.test_state_freezer` `tests.test_heap_scanner_and_preflight` `tests.test_what_writes_tracer` `tests.test_native_memory` `tests.test_native_advanced_scan` `tests.test_native_struct_scan` `tests.test_native_encoded_int_types` `tests.test_native_wal_recovery` |
| `jizaihou/protocol/` | `tests.test_jrp_protocol` `tests.test_jrp_interop` `tests.test_jrp_snapshot_reads` `tests.test_jrp_write_outcomes` `tests.test_cdp_bridge` `tests.test_managed_cdp_engine` `tests.test_managed_cdp_mcp` |
| `jizaihou/analyzer/` | `tests.test_trainer_table` `tests.test_polyglot_scanner` `tests.test_jct_bundle_rebind` `tests.test_wave8_r2_analyzer_and_promote` |
| `jizaihou/launcher/` | `tests.test_launcher_and_adapters` `tests.test_live_attach` `tests.test_wave7c_lifecycle_and_launcher` `tests.test_wave8_r1_adapters_and_outcome` |
| `jizaihou/channels/` | `tests.test_tier0_tier1` `tests.test_tier2_tier3` `tests.test_engine_router_cli` `tests.test_wave6_realhost` `tests.test_wave61` `tests.test_uia_snapshot_diagnostics` |
| `jizaihou/vision/` | `tests.test_vision_matcher` `tests.test_visual_workflow_runner` `tests.test_winrt_memory_ocr` `tests.test_roi_reader_and_rasen_visual` |
| `jizaihou/compiler/` | `tests.test_verifier_and_demo_recorder` `tests.test_wave8_r4_compiler_staging` `tests.test_foundation_hardening_signal_ooda` |
| `jizaihou/security/` | `tests.test_security_and_guards` `tests.test_foundation_hardening_security` `tests.test_token_scoping` `tests.test_wave7b_policy_binding` `tests.test_auto_backup` `tests.test_self_health` |
| `jizaihou/signal/` | `tests.test_signal_architecture` `tests.test_signal_v2` `tests.test_signal_v25_core` `tests.test_signal_v25_sources` `tests.test_signal_collector_benchmark` `tests.test_signal_cli_e2e` |
| `jizaihou/bridges/mcp_stdio.py` | `tests.test_bridges_and_gate` `tests.test_mcp_desktop` `tests.test_native_struct_scan` `tests.test_native_m1b_wiring` `tests.test_managed_cdp_mcp` `tests.test_browser_actions` |
| `jizaihou/bridges/web_ui*.py` | `discover -s tests -p "test_web_ui*.py"` + `tests.test_token_scoping` `tests.test_engine_daemon` |
| `jizaihou/backends/` | `tests.test_backends_actuation` `tests.test_win32_uia_backend` `tests.test_native_memory` `tests.test_wave8_r3_win32_com_uia` `tests.test_wave6_realhost` `tests.test_uia_snapshot_diagnostics` |
| `tools/update_symbol_map.py` | `tests.test_symbol_map` |

## Workbench Plugin Map

- Navigation groups: observation `overview(0)`, `signal(20)`, `signal_lab(22)`, `observe(25)`; modification/analysis `trainer(30)`, `ct_table(32)`, `scan_lab(35)`, `trainer_trace(37)`, `analyzer(38)`; vision/runs `runs(15)`, `vision(27)`, `launcher(28)`; audit/automation `audit(40)`, `approval(45)`, `automation(47)`.
- Optional topbar plugins: `daemon(5)`, `evidence(80)`; capability-only plugins: `trainer_write`, `wal`. These and the 14 optional navigation panels form `_BUILTIN_UI_PLUGINS` (18 records), plus always-registered overview and two themes. The CT owner/ID is `ct_table`, with `/api/ct/` routes. Global disable retains only overview/themes and does not import optional plugins.
- Popouts: `live-pulse`, `signal-stream`, `window-inspector`, `memory-watch`, `audit-tail`. Plugin guide: `docs/WEB_UI_PLUGINS.md`; complete HTTP/arming/SSE contracts: `PROTOCOL.md` / `PROTOCOL_ZH.md` sections 6-10.
- Keep the exact `_CSP`, the shipped `phantom-crimson` preset ID, `shinobu_studio_preset`, all 11 T01 write contracts and conservative overlapping-WAL recovery refusal. Vision uses memory RGBA plus canvas `putImageData`; whole frames never enter disk, audit or evidence, and no CSP image-source expansion is allowed. Only explicit bounded anchor crops persist. Complete Wave 4 routes: protocol §8.7; Wave 5 routes, scoped arming and memory-only WinRT OCR: §8.8.
- UI/shared-engine gates: `tests/test_web_ui*.py`, especially `test_web_ui_trainer_write_contract.py`, `test_web_ui_wal.py`, `test_web_ui_sse_reconnect.py`, `test_web_ui_daemon_ui.py`, `test_web_ui_evidence.py`, `test_web_ui_approval.py`, `test_web_ui_trainer_trace.py`; native/policy gates: `test_native_wal_recovery.py`, `test_native_advanced_scan.py`, `test_token_scoping.py`, `test_engine_daemon.py`.

## Wave 5 Assembly

- Full UI registry: 132 method/path pairs (21 added), 15 panels, 18 optional plugins.
- Coverage: memory-only WinRT OCR; visual rules/watch/offset; JRP attach/watch/watch_diff and explicit read_write; native unknown/text scans and heap discovery; full JCT/CT controls; skill/macro/candidate staging; seven-domain act; UIA/COM controls; signal extract/collect; target lifecycle; profile runs and remote watch.
- Browser verification: headless Chrome with `PersistentCdpSession`, four shipped presets × all 15 panels, controlled mock backends, reader 403 gates, no console/page/CSP errors.
- Existing T01 Arm/Audit/WAL, clean-room, signal kernel and native overlapping-WAL refusal gates remain authoritative. Fast targets retain `-S` startup and the 25-target `<8s` test.

## Wave 6 Contracts

- CDP discovery prefers `/json/list`, then uses explicit `devtools_active_port` or `LOCALAPPDATA` candidates with a bounded local file and loopback `Target.getTargets`; fallback targets carry `discovery=browser_ws`, refusal records are diagnostics. Browser debugging consent remains manual.
- For `click`, `type_text`, `key_press` and `hotkey`, a positive `params.await_user_focus_ms` passively waits for foreground and 800 ms of idle time in one budget (up to 30000 ms). Default 0 checks for 350 ms idle immediately. Request foreground explicitly with `window_focus`. Only use `ignore_human_yield=true` for authorized uninterrupted input. It skips idle checks while preserving corner stop, cancellation and foreground protection. Grounding precedes final checks. Inspect `post_diff.waited_ms` and `phase` when diagnosing waits.
- In UIA snapshots, `query` ranks nodes. Check `matched_count` and `truncation_reason` before concluding a target is absent. Increasing `max_nodes` only raises the output cap. Browser reuse requires full MCP with `--cdp-reuse`. Check `jizai_cdp_targets(status_only=true)` for this client's `keepalive_active` and `remaining_s`.
- The existing tier-sorted router prefers supported CDP operations; desktop physical coordinates are not automatically translated into CDP CSS coordinates.
- Workbench uses ledger `count` for overview audit totals, shared text-only `kit.emptyState`, labelled empty vision selectors and responsive layouts. Static `_versions` routes are hard-refused by `bridges/web_ui.py` (`45834b6`) so local backup assets are never served.
- Wave 6.1 & `v0.10.0` convergence: added opt-in human-yield diagnostics, tiered MCP annotations & `jizai mcp-desktop` (16-tool desktop profile with operation-scope macro propagation), large-memory tiered/vectorized native scanning + 2 MiB MCP radar preview cap, default `Win32HybridUiaBackend` (no silent downgrade on `fallback_allowed=False`/`outcome_unknown`), dynamic `JRP/1.1` handshake advertisement + capability-aware Web Trainer, and the Between (`between-light`/`between-night`) shell refresh. Dual-mode verification: 1,006 tests pass in each plugin mode with zero `ResourceWarning`; signal audit/bench use 73 episodes, with schema/clean-room valid and benchmark `within_budget=true`.
- Headless Chrome: four presets × 15 panels × 1280/900px = 120 cases, plus bare/reader = 60; all 180 pass with zero console/page/CSP errors, no page overflow or anchor/OCR overlap, matching ledger counts and no mock input events.
