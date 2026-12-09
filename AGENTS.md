# AGENTS.md — jizaihou (`v0.9.0`)

- **Runtime**: Python `>= 3.15` pure standard library (`dependencies = []`).
- **Testing**: Run `python -B -W error::ResourceWarning -m unittest discover -s tests -v` under both `JIZAIHOU_DISABLE_PLUGINS=1` and `JIZAIHOU_DISABLE_PLUGINS=0`.
- **Safety**: Unit tests must never emit real mouse/keyboard input to host windows; inject mock probes/backends.
- **Clean-Room Rule**: Keep zero host-specific absolute paths, zero private package imports, and zero third-party runtime dependencies inside the repository.
- **Frozen Kernel Boundaries**: `jizaihou/core/` stays strictly one-way (zero imports from upper subpackages); `jizaihou/signal/kernel.py` stays `< 200` lines and depends only on `schema.py` + `contracts.py`.

## Subpackage Responsibilities (12 Subpackages + Root Facade)

| Subpackage | Responsibility |
| --- | --- |
| `jizaihou/` (root) | Top-level exports (`__init__.py`), facade lifecycle & cross-modal target registry (`engine.py`), cost-gated actuation waterfall & macro preflight router (`router.py`), unified CLI (`cli.py`). |
| `jizaihou/core/` | Immutable contracts (`ActionIntent`, `ActionReceipt`, `ChannelTier`, `TargetHandle`, `ExecutionOutcome` meta, `EscalationPacket`/`PolicyPatch`/`EscalationDecision`), SQLite WAL hub (`JizaiSQLiteHub` with `.CT` vault, `signal_trigger_rules`, `automation_candidates` CAS staging, `cli_runs`/`cli_handoffs`), 6-slot microkernel (`JizaiKernel`, `HookBus`, `CommandRegistry`, `ProviderRegistry`). |
| `jizaihou/state/` | In-place live state slot (`LiveStateSlot` + static `describe_path` + leaf-level `undo`/`redo`), 0-token freezer/watch daemon (`StateFreezerEngine`), heap instance radar & differential value scanner (`HeapScannerEngine`), PEP 669 `sys.monitoring` reverse what-writes tracer (`WhatWritesTracer`). |
| `jizaihou/protocol/` | `JRP/1.1` 23-method loopback NDJSON JSON-RPC 2.0 server/client & `Tier0RealityProtocolDriver` (`jrp.py`), bounded run event bridge (`RunEventBridge`), loopback slot discovery (`SlotDiscoveryRegistry`), persistent RFC 6455 CDP session & JS virtual state slot (`CdpVirtualStateSlot`). |
| `jizaihou/analyzer/` | `.CT` trainer table schema & AST builder (`QuickTableBuilder`), multi-language lexical scanner (`PolyglotScanner` across Python/JS/TS/Rust/Go/C#/GDScript/C++), bounded async deep miner (`AsyncDeepMiner`), portable `.jct.json` export/import & structural Jaccard rebinding (`jct_bundle.py`). |
| `jizaihou/launcher/` | Zero-patch Python launcher & Tk/Qt main-thread dispatch (`PythonZeroPatchLauncher`), live PID `sys.remote_exec` hot-attacher (`PythonLivePidAttacher`), single-file `JRP/1.1` adapter emitter (`JrpAdapterEmitter` for Node/Blender/Godot/Python), controlled CLI runner & Git snapshot handoff (`cli_runner.py`, `cli_demo_target.py`). |
| `jizaihou/channels/` | Cost-gated four-tier actuation drivers: Tier 0 programmatic/JRP (`tier0_programmatic.py`), Tier 1 loopback CDP & COM (`tier1_cdp.py`, `tier1_com.py`), Tier 2 pruned UIA with safe fallback gates (`tier2_uia.py`), Tier 3 HWND ROI visual anchor fallback (`tier3_visual.py`). |
| `jizaihou/vision/` | Pure-stdlib RFC 2083 PNG codec & 2× pyramid ZNCC template matcher (`PatchTemplateMatcher`, `AnchorCatalog`), 0-token visual combo & watch runner (`VisualAnchorRunner`), HWND ROI OCR & pixel diff (`RoiTextReader`), read-only third-track visual signal source (`VisionRoiSignalSource`). |
| `jizaihou/compiler/` | HMAC-signed parameterized macro compiler & trace distiller (`JizaishikiCompiler`), click demonstration recorder (`DemonstrationRecorder`), staging/quarantine CAS promotion gate (`CandidateStagingGate` in `staging.py`), per-target isolated declarative rule trigger & `outcome_unknown` permanent breaker (`SignalRuleTrigger`), multi-flight OODA controller with advisor budgets & exponential backoff (`OodaController`). |
| `jizaihou/security/` | CaMeL taint & least-privilege policy gate (`TaintPolicyGate`), anti-truncation SHA-256 audit chain (`AuditChainLedger`), 1ms pre-dispatch drift lock & 0ms human-yield guard (`live_guard.py`). |
| `jizaihou/signal/` | Frozen 4-slot streaming signal microkernel (`kernel.py` < 200L, `contracts.py`, `schema.py`, `sanitizer.py`, `detector.py`), v2 default plugins (`adapters.py` + optional `MultilineStackAdapter`, `templates.py` cardinality-entropy delayed union-find, `phases.py` joint phase state machine, `sketch.py` ≤512B EWMA-CUSUM surprisal sketch), read-only PID/log sources & `LiveSignalSession` (`sources.py`), flight recorder & offline benchmark (`recorder.py`, `collector.py`, `benchmark.py`, `targets.py`). |
| `jizaihou/bridges/` | Dual-framing 26-tool Stdio MCP server (`JizaiMcpServer`, 13 read-only), loopback Web workbench (`web_ui.py`) with signal/trainer/observe/audit plugins, prospective probe bridge (`rasen.py`), cross-session playbook bridge (`reiji.py`), companion tail-context bridge (`shinobu.py`), and lazy-Tkinter Star Panel modifier console (`star_panel.py`). |
| `jizaihou/backends/` | Pure-`ctypes` Win32 window/capture/input backends (`win32_actuation.py`), non-blocking `SendMessageTimeoutW` + pure-`ctypes` COM STA `IUIAutomation` & hybrid UIA backends (`win32_uia.py`), zero-syscall mock canvas (`mock_actuation.py`). |

## Large-File Symbol Map (>500 Lines)

- `jizaihou/engine.py`: `JizaiEngine` facade — provider hot-refresh (`refresh_providers`), cross-modal target registry (`register_target`/`close_target`), JRP/CDP slot mount & transactional `promote_scanned_address`, signal sessions (`signal_snapshot`/`open_signal_session`), signal rules & OODA lifecycle, candidate staging/promotion, `execute`, `compile_skill`.
- `jizaihou/state/live_slot.py`: `LiveStateSlot` (`RLock`-serialized `inspect`/`inspect_many`/`describe_path`/`mutate`/`undo`/`redo`/`commit`, `ReadOnlyAddressError`, heap radar/scan/freezer/tracer hooks).
- `jizaihou/protocol/jrp.py`: 23-method `JRP/1.1` `JrpSlotServer` (`inspect_only` `-32004`, `auth_token` mandatory on write/event listeners), `JrpLoopbackClient` (`run_snapshot`/`run_respond`/`iter_run_events`), `Tier0RealityProtocolDriver`, `mount_reality_slot`.
- `jizaihou/protocol/cdp_bridge.py`: RFC 6455 `PersistentCdpSession`, `CdpPortScanner`, `CdpVirtualStateSlot` (inspect/mutate/undo/redo/heap radar/scan/lossless JS trace).
- `jizaihou/analyzer/trainer_table.py` & `polyglot.py` & `jct_bundle.py`: `QuickTableBuilder`, bounded `AsyncDeepMiner`, `PolyglotScanner` lexical comment/string stripping & reports, `.jct.json` SHA-256 bundles & static `describe_path` rebinding.
- `jizaihou/bridges/mcp_stdio.py`: `build_jizai_tool_specs` (26 tools / 13 read-only) & `JizaiMcpServer` dual-framing stdio loop.
- `jizaihou/bridges/web_ui.py`: `JizaiWebWorkbench` plugin registration, exact API routes, bounded SSE, external static bundles, loopback Bearer/Host/Origin gates and strict CSP. Plugin guide: `docs/WEB_UI_PLUGINS.md`.
- `jizaihou/cli.py`: Unified `jizai` CLI parser (`status`, `windows`, `act`, `run`, `trainer`, `cdp`, `uia`, `anchor`, `signal`, `skills`, `audit`, `mcp`).
- `jizaihou/core/storage.py`: `JizaiSQLiteHub` WAL hub, `IMMEDIATE` transactions, `.CT` vault, `action_receipts`, `audit_chain`, `signal_trigger_rules`, `automation_candidates` CAS, `cli_runs`/`cli_handoffs`.
- `jizaihou/core/kernel.py`: `JizaiKernel`, `HookBus`, `CommandRegistry`, 6-slot `ProviderRegistry` with hot-listener callbacks & atomic rollback.
- `jizaihou/backends/win32_uia.py` & `win32_actuation.py`: Non-blocking `Win32NativeUiaBackend`, dedicated STA `Win32ComUiaBackend` (TypeLib-verified vtable slots), `Win32HybridUiaBackend`, DPI-aware `PrintWindow`/`SendInput`.
- `jizaihou/vision/patch_matcher.py` & `workflow_runner.py`: Pure-Python PNG codec, 2× pyramid ZNCC `PatchTemplateMatcher`, `AnchorCatalog`, `VisualAnchorRunner`.
- `jizaihou/launcher/adapter_emitter.py` & `bootstrap_python.py` & `cli_runner.py`: Unified `JRP/1.1` single-file adapters, Tk/Qt queued state-machine dispatch, `ControlledRunProfile` & Git snapshot handoff.
- `jizaihou/security/taint_gate.py`: `CapabilityScope`, `TaintPolicyGate`, `AuditChainLedger`.

## Verification Entry Points

- Dual-mode full suite (740 tests at T04, zero `ResourceWarning` required):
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
