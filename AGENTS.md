# AGENTS.md — jizaihou (`v0.10.0`)

- **Runtime**: Python `>= 3.15` pure standard library (`dependencies = []`).
- **Testing**: Run `python -B -W error::ResourceWarning -m unittest discover -s tests -v` under both `JIZAIHOU_DISABLE_PLUGINS=1` and `JIZAIHOU_DISABLE_PLUGINS=0`.
- **Safety**: Unit tests must never emit real mouse/keyboard input to host windows; inject mock probes/backends.
- **Clean-Room Rule**: Keep zero host-specific absolute paths, zero private package imports, and zero third-party runtime dependencies inside the repository.
- **Frozen Kernel Boundaries**: `jizaihou/core/` stays strictly one-way (zero imports from upper subpackages); `jizaihou/signal/kernel.py` stays `< 200` lines and depends only on `schema.py` + `contracts.py`.

## Subpackage Responsibilities (12 Subpackages + Root Facade)

| Subpackage | Responsibility |
| --- | --- |
| `jizaihou/` (root) | Top-level exports (`__init__.py`), facade lifecycle & cross-modal target registry (`engine.py`), cost-gated actuation waterfall & macro preflight router (`router.py`), unified CLI (`cli.py`). |
| `jizaihou/core/` | Immutable contracts (`ActionIntent`, `ActionReceipt`, `ChannelTier`, `TargetHandle`, `ExecutionOutcome` meta, `EscalationPacket`/`PolicyPatch`/`EscalationDecision`), SQLite WAL hub (`JizaiSQLiteHub` with `.CT` vault, `signal_trigger_rules`, `automation_candidates` CAS staging, `cli_runs`/`cli_handoffs`, native `write_wal`), 6-slot microkernel (`JizaiKernel`, `HookBus`, `CommandRegistry`, `ProviderRegistry`). |
| `jizaihou/state/` | In-place live state slot (`LiveStateSlot` + static `describe_path` + leaf-level `undo`/`redo`), 0-token freezer/watch daemon (`StateFreezerEngine`), heap instance radar & differential value scanner (`HeapScannerEngine`), PEP 669 `sys.monitoring` reverse what-writes tracer (`WhatWritesTracer` in `tracer.py`), guarded `NativeProcessSlot` numeric/text/unknown/pointer scans and explicit native WAL recovery (`native_slot.py`, `write_wal.py`). |
| `jizaihou/protocol/` | `JRP/1.1` 23-method loopback NDJSON JSON-RPC 2.0 server/client & `Tier0RealityProtocolDriver` (`jrp.py`), bounded run event bridge (`RunEventBridge`), loopback slot discovery (`SlotDiscoveryRegistry`), persistent RFC 6455 CDP session & JS virtual state slot (`CdpVirtualStateSlot`). |
| `jizaihou/analyzer/` | `.CT` trainer table schema & AST builder (`QuickTableBuilder`), multi-language lexical scanner (`PolyglotScanner` across Python/JS/TS/Rust/Go/C#/GDScript/C++), bounded async deep miner (`AsyncDeepMiner`), portable `.jct.json` export/import & structural Jaccard rebinding (`jct_bundle.py`). |
| `jizaihou/launcher/` | Zero-patch Python launcher & Tk/Qt main-thread dispatch (`PythonZeroPatchLauncher`), live PID `sys.remote_exec` hot-attacher (`PythonLivePidAttacher`), single-file `JRP/1.1` adapter emitter (`JrpAdapterEmitter` for Node/Blender/Godot/Python), controlled CLI runner & Git snapshot handoff (`cli_runner.py`, `cli_demo_target.py`). |
| `jizaihou/channels/` | Cost-gated four-tier actuation drivers: Tier 0 programmatic/JRP (`tier0_programmatic.py`), Tier 1 loopback CDP & COM (`tier1_cdp.py`, `tier1_com.py`), Tier 2 pruned UIA with safe fallback gates (`tier2_uia.py`), Tier 3 HWND ROI visual anchor fallback (`tier3_visual.py`). |
| `jizaihou/vision/` | Pure-stdlib RFC 2083 PNG codec & 2× pyramid ZNCC template matcher (`PatchTemplateMatcher`, `AnchorCatalog`), 0-token visual combo & watch runner (`VisualAnchorRunner`), HWND ROI OCR & pixel diff (`RoiTextReader`), read-only third-track visual signal source (`VisionRoiSignalSource`). |
| `jizaihou/compiler/` | HMAC-signed parameterized macro compiler & trace distiller (`JizaishikiCompiler`), click demonstration recorder (`DemonstrationRecorder`), staging/quarantine CAS promotion gate (`CandidateStagingGate` in `staging.py`), per-target isolated declarative rule trigger & `outcome_unknown` permanent breaker (`SignalRuleTrigger`), multi-flight OODA controller with advisor budgets & exponential backoff (`OodaController`). |
| `jizaihou/security/` | CaMeL taint & least-privilege policy gate (`TaintPolicyGate`), anti-truncation SHA-256 audit chain (`AuditChainLedger`), 1ms pre-dispatch drift lock & 0ms human-yield guard (`live_guard.py`). |
| `jizaihou/signal/` | Frozen 4-slot streaming signal microkernel (`kernel.py` < 200L, `contracts.py`, `schema.py`, `sanitizer.py`, `detector.py`), v2 default plugins (`adapters.py` + optional `MultilineStackAdapter`, `templates.py` cardinality-entropy delayed union-find, `phases.py` joint phase state machine, `sketch.py` ≤512B EWMA-CUSUM surprisal sketch), read-only PID/log sources & `LiveSignalSession` (`sources.py`), flight recorder & offline benchmark (`recorder.py`, `collector.py`, `benchmark.py`, `targets.py`). |
| `jizaihou/bridges/` | Dual-framing 26-tool Stdio MCP server (`JizaiMcpServer`, 13 read-only), loopback dual-token Web workbench (`web_ui.py`) with 15 panels / 18 optional plugins, authenticated shared engine (`engine_daemon.py`), prospective probe bridge (`rasen.py`), cross-session playbook bridge (`reiji.py`), companion tail-context bridge (`shinobu.py`), and lazy-Tkinter Star Panel modifier console (`star_panel.py`). |
| `jizaihou/backends/` | Pure-`ctypes` Win32 window/capture/input backends (`win32_actuation.py`), non-blocking `SendMessageTimeoutW` + pure-`ctypes` COM STA `IUIAutomation` & hybrid UIA backends (`win32_uia.py`), guarded native process memory (`win32_memory.py`), zero-syscall mock canvas (`mock_actuation.py`). |

## Large-File Symbol Map (>500 Lines)

- `jizaihou/analyzer/jct_bundle.py` (`1180L`): `export_jct_bundle` L366, `rebind_bundle_to_slot` L854.
- `jizaihou/analyzer/polyglot.py` (`1219L`): `PolyglotSymbolBlock` L145, `PolyglotScanner` L338.
- `jizaihou/analyzer/trainer_table.py` (`1332L`): `QuickTableBuilder` L761, `AsyncDeepMiner` L1096.
- `jizaihou/backends/win32_actuation.py` (`1090L`): `Win32TargetStateError` L77, `HotkeyChord` L308, `Win32CaptureBackend` L622, `Win32InputBackend` L718.
- `jizaihou/backends/win32_uia.py` (`711L`): `GUID` L27, `Win32NativeUiaBackend` L190, `Win32ComUiaBackend` L407, `Win32HybridUiaBackend` L643.
- `jizaihou/bridges/mcp_stdio.py` (`1443L`): `build_jizai_tool_specs` L28, `JizaiMcpServer` L1266.
- `jizaihou/bridges/rasen.py` (`830L`): `JizaiRasenPlugin` L737.
- `jizaihou/bridges/web_ui.py` (`709L`): `HttpJsonError` L70, `JizaiWebWorkbench` L165.
- `jizaihou/bridges/web_ui_trainer.py` (`556L`): `_jrp_endpoint` L18, `register_trainer_plugin` L53.
- `jizaihou/channels/tier3_visual.py` (`837L`): `RgbaFrame` L79, `CaptureBackend` L130, `InputBackend` L139, `VisualGrounder` L153, `Tier3VisualFallbackDriver` L193.
- `jizaihou/cli.py` (`1333L`): `build_parser` L36, `main` L562.
- `jizaihou/compiler/ooda_loop.py` (`547L`): `OodaStepOutcome` L18, `OodaController` L124.
- `jizaihou/core/contracts.py` (`645L`): `ActionIntent` L328, `ActionReceipt` L505, `EscalationPacket` L392.
- `jizaihou/core/kernel.py` (`660L`): `ProviderRegistry` L173, `JizaiKernel` L427.
- `jizaihou/core/storage.py` (`1197L`): `JizaiSQLiteHub` L131.
- `jizaihou/engine.py` (`2060L`): `JizaiEngine` L133, `list_native_wal` L1422, `recover_native_wal` L1428, `execute` L2000.
- `jizaihou/launcher/adapter_emitter.py` (`966L`): `JrpAdapterEmitter` L932.
- `jizaihou/launcher/bootstrap_python.py` (`638L`): `RuntimeRootSniffer` L150, `ManagedTargetProcess` L327, `PythonZeroPatchLauncher` L434.
- `jizaihou/protocol/cdp_bridge.py` (`1527L`): `PersistentCdpSession` L63, `CdpVirtualStateSlot` L335.
- `jizaihou/protocol/jrp.py` (`1570L`): `JrpSlotServer` L425, `JrpLoopbackClient` L880, `Tier0RealityProtocolDriver` L1293.
- `jizaihou/router.py` (`590L`): `PostConditionVerifier` L49, `ChannelWaterfallRouter` L152.
- `jizaihou/security/taint_gate.py` (`726L`): `CapabilityScope` L304, `TaintPolicyGate` L342, `AuditChainLedger` L595.
- `jizaihou/signal/recorder.py` (`502L`): `ProcessVitalProbe` L25, `NativeProcessVitalProbe` L29, `ScopeFlightRecorder` L240.
- `jizaihou/signal/sources.py` (`660L`): `SourceCapabilityTier` L25, `SignalSourceProtocol` L31, `PidAttachSource` L295, `FileTailSource` L383, `SignalFactPacket` L480, `LiveSignalSession` L497.
- `jizaihou/state/live_slot.py` (`2167L`): `LiveStateSlot` L755.
- `jizaihou/state/native_slot.py` (`609L`): `NativeProcessSlot` L102.
- `jizaihou/state/scanner.py` (`587L`): `HeapInstanceMatch` L174, `ScanCandidate` L198, `HeapScannerEngine` L217.
- `jizaihou/state/tracer.py` (`794L`): `TracedCallEvent` L278, `DistilledCommandCandidate` L310, `WhatWritesTracer` L339.
- `jizaihou/vision/patch_matcher.py` (`1104L`): `AnchorCatalog` L126, `PatchTemplateMatcher` L844.
- `jizaihou/vision/workflow_runner.py` (`864L`): `VisualStepRule` L79, `ScheduledWatchJob` L191, `VisualAnchorRunner` L231.

## Verification Entry Points

- Dual-mode full suite (1,006 tests discovered at v0.10.0; both modes must pass with zero `ResourceWarning`):
  - `JIZAIHOU_DISABLE_PLUGINS=1 python -B -W error::ResourceWarning -m unittest discover -s tests -v`
  - `JIZAIHOU_DISABLE_PLUGINS=0 python -B -W error::ResourceWarning -m unittest discover -s tests -v`
- Signal corpus clean-room audit & benchmark:
  - `python -B -m jizaihou.cli signal audit`
  - `python -B -m jizaihou.cli signal bench`
- Key gate test modules:
  - `tests/test_core.py` (metadata, contracts, SQLite hub, kernel)
  - `tests/test_bridges_and_gate.py` (26-tool MCP, bridges, clean-room path/private-name gate, E2E)
  - `tests/test_signal_architecture.py` (frozen signal microkernel & AST stdlib/unidirectional dependency gates)
  - `tests/test_wave8_r1_adapters_and_outcome.py` through `tests/test_wave8_r4_compiler_staging.py` (JRP/1.1 adapters, static analysis, non-blocking/COM UIA, staging quarantine & OODA/trigger/recorder/weaver convergence)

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
- Desktop single actions accept integer `params.await_user_focus_ms=0..30000` (default 0). Wait for foreground, then >=0.8s idle in one budget; check corner/cancel, then full unchanged human/live guards before dispatch. Grounding precedes final checks. Refused focus adds `needs_user_focus`, `hwnd`; waits add `waited_ms`/`phase` (`focus`, `idle`, `ready`, `guards`). No security-module edits or foreground-lock bypass.
- The existing tier-sorted router prefers supported CDP operations; desktop physical coordinates are not automatically translated into CDP CSS coordinates.
- Workbench uses ledger `count` for overview audit totals, shared text-only `kit.emptyState`, labelled empty vision selectors and responsive layouts. Static `_versions` routes are hard-refused by `bridges/web_ui.py` (`45834b6`) so local backup assets are never served.
- Wave 6.1 & `v0.10.0` convergence: added opt-in human-yield diagnostics, tiered MCP annotations & `jizai mcp-desktop` (16-tool desktop profile with operation-scope macro propagation), large-memory tiered/vectorized native scanning + 2 MiB MCP radar preview cap, default `Win32HybridUiaBackend` (no silent downgrade on `fallback_allowed=False`/`outcome_unknown`), dynamic `JRP/1.1` handshake advertisement + capability-aware Web Trainer, and the Between (`between-light`/`between-night`) shell refresh. Dual-mode verification: 1,006 tests pass in each plugin mode with zero `ResourceWarning`; signal audit/bench use 73 episodes, with schema/clean-room valid and benchmark `within_budget=true`.
- Headless Chrome: four presets × 15 panels × 1280/900px = 120 cases, plus bare/reader = 60; all 180 pass with zero console/page/CSP errors, no page overflow or anchor/OCR overlap, matching ledger counts and no mock input events.
