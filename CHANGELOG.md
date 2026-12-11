# Changelog

**English** | [简体中文](./CHANGELOG_ZH.md)

All notable changes to **`jizaihou`** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## Wave 6 - 2026-12-11

- Added loopback `DevToolsActivePort` / browser-WebSocket CDP discovery when `/json/list` is unavailable, with explicit refusal diagnostics and existing virtual-slot mounting.
- Added bounded `await_user_focus_ms` for desktop single actions: user focus, 0.8s input idle, then complete human/live guard checks. Default behavior and foreground-lock restrictions remain unchanged.
- Unified workbench audit counts with the ledger; added shared text-only empty states, labelled empty vision selectors, responsive navigation/topbar, local table scrolling and active-state/spacing fixes. No new theme, preset, dependency or CSP change.

## [0.9.0] - 2026-12-07 — Public Launch: Dual-Track 0-Token Signal Microkernel, JRP/1.1 Event Handoffs, Pure-ctypes COM UIA, Staging Gate & Full-Stack Hardening

First public source-available release of **`jizaihou` (自在法)** on Python `>= 3.15` pure standard library (`dependencies = []`), unifying the 4-tier desktop actuation waterfall, the frozen 0-token dual-track signal microkernel, `JRP/1.1` event-driven CLI handoffs, pure-`ctypes` COM STA `IUIAutomation`, and `CandidateStagingGate` quarantine promotion (**654/654 dual-mode tests passing with `-W error::ResourceWarning`**).

### Added
- **Dual-Track 0-Token Signal Microkernel (`jizaihou/signal/`, `jizaihou/vision/signal_source.py`)**:
  - Frozen 4-slot microkernel (`kernel.py` < 200 lines) with default v2 plugins: multi-column log adapters (plus optional `MultilineStackAdapter`), bounded cardinality-entropy delayed union-find template mining (`0.9978` pairwise micro F1 and `24.21×` compression on 15 public Loghub-2k datasets / 30,000 lines), joint process+log phase state machine (`0.0%` deep-compute false positives, `100%` blocked/crash recall), and EWMA-CUSUM surprisal sketch capped at `≤ 512` UTF-8 bytes with periodic zero-drift `_reanchor()`.
  - Read-only PID, file-tail, and lazy visual ROI signal sources (`PidAttachSource`, `FileTailSource`, `VisionRoiSignalSource`, `LiveSignalSession`, `SignalFactPacket`), CLI `jizai signal {watch,extract,audit,bench,...}`, and read-only MCP `jizai_signal_snapshot` (26 tools / 13 read-only).
- **6-Slot Microkernel, OODA Backbone & Staging Quarantine Gate (`jizaihou/core/`, `jizaihou/compiler/`)**:
  - Hot-refreshable 6-slot `ProviderRegistry` (adding `escalation_advisor`) with atomic rollback and thread-safe cross-modal target registry in `JizaiEngine`.
  - `CandidateStagingGate` (`compiler/staging.py`) + SQLite `automation_candidates` table with fail-closed allowlist verification, digest conflict checks, and single-`IMMEDIATE`-transaction CAS promotion + hash-chained audit logging.
  - Multi-flight `OodaController` (per-`(session_id, target_id)` isolation, global advisor quotas, exponential backoff, late-result invalidation) and per-`(target_id, rule_id)` `SignalRuleTrigger` with permanent `blocked_unknown` tripping on `outcome_unknown`.
- **`JRP/1.1` Event Bridge & Controlled CLI Closed Loop (`jizaihou/protocol/run_events.py`, `jizaihou/launcher/cli_runner.py`, `docs/JRP_SPEC.md`)**:
  - Extended `JRP` to `1.1` (23 methods total: 20 existing + `jrp.listen`, `jrp.snapshot`, `jrp.respond`) with bounded 128-event ring buffers, epoch/seq cursor resynchronization, mandatory `auth_token` on write/event listeners, SQLite `cli_runs`/`cli_handoffs` deduplication, and pure `MIT` licensing for `docs/JRP_SPEC.md` and standalone cross-process client adapter outputs (`node_preload`, `blender_addon`, `godot_autoload`; `python_embed` depends on the runtime and has no MIT exemption).
  - Added `ControlledRunProfile` (`jizai run {demo,exec,watch,card,snapshot,respond}`) for controlled `impl → frozen Git diff review → deterministic cross-window approval` workflows with `shell=False`, `stdin=DEVNULL`, and secret-filtered env allowlists.
- **Pure-`ctypes` COM STA UIA & Non-Blocking Win32 Backends (`jizaihou/backends/win32_uia.py`, `jizaihou/channels/tier2_uia.py`)**:
  - Upgraded `Win32NativeUiaBackend` to non-blocking `SendMessageTimeoutW(..., SMTO_ABORTIFHUNG)` with password/read-only/disabled control guards.
  - Added dedicated STA-thread `Win32ComUiaBackend` (pure `ctypes` against TypeLib-verified `UIAutomationCore.dll` GUIDs and vtable slots, paired `BSTR`/`SAFEARRAY`/COM release) and `Win32HybridUiaBackend`.
- **ExecutionOutcome Contract & Unified `JRP/1.1` Adapters (`jizaihou/core/contracts.py`, `jizaihou/router.py`, `jizaihou/launcher/adapter_emitter.py`)**:
  - Added `EXECUTION_STATES` / `execution_outcome_meta` preventing automatic retry or silent fallback to Tier 3 on `outcome_unknown`, `retryable=False`, or permission/security denials, with metadata propagation from failed macro sub-steps.
  - Unified `node_preload`, `blender_addon` (`selectors.DefaultSelector` non-blocking loop + generation isolation), `godot_autoload` (nested paths & `dry_run`), and `python_embed` onto `JRP/1.1` with default `ALLOW_WRITES = False` (`inspect_only`, `-32004`).
- **Static Analysis & Safe Replay Hardening (`jizaihou/state/live_slot.py`, `jizaihou/analyzer/`, `jizaihou/compiler/`)**:
  - Added side-effect-free `LiveStateSlot.describe_path`, multi-language comment/string lexical stripping & structured reports in `PolyglotScanner`, bounded `AsyncDeepMiner`, private-attribute-free `.jct.json` rebinding, `IMMEDIATE`-transactional `promote_scanned_address`, thread-safe `DemonstrationRecorder` with optional `prefer_uia_invoke`, and recursive redacted/binary placeholder rejection in `JizaishikiCompiler.compile_from_trace` + pre-dispatch macro preflight in `router.py`.
- **Public Repository Packaging & Docs**:
  - Published bilingual `README.md` / `README_ZH.md`, `CHANGELOG.md` / `CHANGELOG_ZH.md`, `glama.json`, Python 3.15 `Dockerfile`, and GitHub Actions CI (`ubuntu-latest` + `windows-latest`, `actions/*@v7`).

---

## [0.8.0] - 2026-11-30 — Closed-Source Waterfall Closure & Ecosystem Bridges

### Added
- **Pure-`ctypes` Win32 UIA Backend (`jizaihou/backends/win32_uia.py`, `jizaihou/channels/tier2_uia.py`)**: Wired native Win32 control tree traversal, role mapping, invoke, and value setting into Tier 2.
- **Cross-Tier Post-Condition Verifier & Click Demonstration Recorder (`jizaihou/router.py`, `jizaihou/compiler/demo_recorder.py`)**: Added post-dispatch verification across tiers and click-to-skill recording/compilation (`jizai record-click`, `jizai compile-demo`).
- **HWND ROI Text/Pixel Reader & Visual Probe (`jizaihou/vision/roi_reader.py`, `jizaihou/bridges/rasen.py`)**: Added zero-dependency ROI pixel diffing and WinRT OCR reader with 0-token `visual_roi` probe bridge (`jizai anchor read-roi`).
- **Reiji-Maigo & Star Panel Bridges (`jizaihou/bridges/reiji.py`, `jizaihou/bridges/star_panel.py`)**: Added cross-session playbook memory bridge (`JizaiReijiPlugin`) and lazy-Tkinter live modifier console viewmodel (`JizaiStarPanelPlugin`), plus Shinobu `ToolSpec` compatibility bridge.

---

## [0.7.0] - 2026-11-30

### Added
- **Reverse What-Writes Tracer (`jizaihou/state/tracer.py`, `jizaihou/state/live_slot.py`)**: Added `WhatWritesTracer`, `TracedCallEvent`, `DistilledCommandCandidate` using Python 3.15 `sys.monitoring` (with `sys.setprofile` fallback and guaranteed Tool ID release) to record business calls/state mutations and distill `BaseCommandEntry` recipes; expanded `VALID_COMMAND_EFFECTS` with `memory_only` and `external_io`.
- **Portable `.jct.json` Bundles & Fuzzy Structural Rebinding (`jizaihou/analyzer/jct_bundle.py`)**: Added `JCT_FORMAT_VERSION`, `EntryStructuralFingerprint`, `RebindMatch`, `RebindReport`, `JctBundle`, `export_jct_bundle`, `load_jct_bundle`, `rebind_bundle_to_table`, and `rebind_bundle_to_slot` with path sanitization, SHA-256 tamper protection, and cross-version Jaccard structural rebinding.
- **0-Token Prospective State Probe & Copilot Context Bridge (`jizaihou/bridges/rasen.py`, `jizaihou/bridges/shinobu.py`)**: Added `JizaiRasenPlugin`, `make_jrp_state_probe` (loopback read-only `jrp_state` probe with deduplication) plus `JizaiShinobuPlugin.build_copilot_snapshot`, `inject_trailing_copilot_context` (zero `L0` pollution), and `register_sensors`.
- **CDP JS Call Spy & `JRP` Trace RPCs (`jizaihou/protocol/cdp_bridge.py`, `jizaihou/protocol/jrp.py`, `jizaihou/security/taint_gate.py`)**: Added lossless JS method tracing (`trace_start`/`trace_stop`) in `CdpVirtualStateSlot` and `jrp.trace_start`/`jrp.trace_stop` under `JRP_WRITE_METHODS` (hard `-32004` in `inspect_only` mode).

---

## [0.6.0] - 2026-11-30

### Added
- **`.CT` Schema & Qt Main-Thread Dispatch**: Added `VALID_COMMAND_EFFECTS`, `StateAddressEntry.on_mutated`, `BaseCommandEntry.effect`, `access_mode="mutable"|"inspect_only"`, and Qt/Tk main-thread safe dispatch.
- **Heap Instance Radar, Differential Value Scanner & Safe Dry-Run (`jizaihou/state/scanner.py`, `jizaihou/state/live_slot.py`)**: Added `HeapScannerEngine`, `inspect_many`, `find_heap_instances`, `scan_first`/`scan_next`/`scan_reset`, `heap.<alias>` dereferencing, side-effect-aware `dry_run=True` preflight, and `on_mutated` hooks.
- **CDP `Runtime.queryObjects` Heap Radar & JS Differential Scan (`jizaihou/protocol/cdp_bridge.py`)**: Added JS heap instance discovery and differential value scanning.
- **`inspect_only` Access Mode & Scanner RPCs**: Added hard `-32004` write-lock in `inspect_only` mode, `jrp.inspect_batch`/`jrp.heap_find`/`jrp.scan_*`, `JizaiEngine.watch_diff`, and `promote_scanned_address`.

---

## [0.5.0] - 2026-11-29

### Added
- **0-Token State Freezer & Conditional Trigger Daemon (`jizaihou/state/freezer.py`)**: Added `StateFreezerEngine`, `FreezeRule`, and `WatchTriggerRule` with `record_undo=False` undo-stack protection.
- **Python 3.15 Live PID Hot-Attach (`jizaihou/launcher/attach_python.py`)**: Added `PythonLivePidAttacher` using `sys.remote_exec(pid, script_path)` for zero-restart JRP attachment.
- **Persistent CDP Session & Virtual State Slot (`jizaihou/protocol/cdp_bridge.py`)**: Added RFC 6455 `PersistentCdpSession`, `CdpPortScanner`, and `CdpVirtualStateSlot` with prototype traversal guards.
- **Jizaishiki Parameterized Replay VM & Persistent Circuit Breaker (`jizaihou/compiler/weaver.py`, `jizaihou/router.py`, `jizaihou/core/storage.py`)**: Added `${param}` template rendering, SQLite `skill_runtime_state` persistence, and real multi-step macro replay.

---

## [0.4.0] - 2026-11-29

### Added
- **In-Place `LiveStateSlot` & Leaf-Level Undo/Redo**: Replaced whole-tree `deepcopy` snapshots with in-place mutation and leaf-level inverse stacks preserving host object identity.
- **Polyglot `.CT` Scanner & Repository Fingerprinting (`jizaihou/analyzer/polyglot.py`)**: Zero-dependency scanning across Python, JS/TS, Rust, Go, C#, GDScript, and config files with deterministic cache invalidation.
- **SQLite `.CT` Vault, Local Slot Discovery Radar & Zero-Patch Launcher**: Added `trainer_tables`, `SlotDiscoveryRegistry`, `PythonZeroPatchLauncher`, and `JrpAdapterEmitter`.

---

## [0.3.0] - 2026-11-29

### Added
- **Zero-Dependency PNG Codec & Pyramid ZNCC Patch Matcher (`jizaihou/vision/`)**: Added RFC 2083 `decode_png_to_rgba`, `AnchorCatalog`, 2× pyramid sparse-pruned ZNCC `PatchTemplateMatcher`, and `VisualAnchorRunner`.
- **Win32 Production Actuation & Zero-Syscall Mock Canvas (`jizaihou/backends/`)**: Added `Win32CaptureBackend`, `Win32InputBackend` (multi-monitor virtual desktop coordinate normalization), and `MockWindowCanvasBackend`.

---

## [0.2.0] - 2026-11-29

### Added
- **AI Trainer Table & Async Deep Miner (`jizaihou/analyzer/`)**: Added `QuickTableBuilder`, `JizaiTrainerTable`, and `AsyncDeepMiner`.
- **Live In-Memory State Slot & `JRP/1.0` Open Protocol (`jizaihou/state/`, `jizaihou/protocol/`, `docs/JRP_SPEC.md`)**: Added `LiveStateSlot`, `ObjectGraphResolver`, `JrpSlotServer`, `JrpLoopbackClient`, `Tier0RealityProtocolDriver`, and `mount_reality_slot`.

---

## [0.1.0] - 2026-11-29

### Added
- Core immutable contracts, SQLite WAL storage hub, and microkernel (`jizaihou/core/`).
- CaMeL taint policy gate, anti-truncation SHA-256 audit ledger, 1ms `PreDispatchLiveGuard`, and 0ms `HumanYieldGuard` (`jizaihou/security/`).
- Four-tier channel drivers (`jizaihou/channels/`), `ChannelWaterfallRouter`, HMAC-signed `JizaishikiCompiler`, `JizaiEngine`, `jizai` CLI, dual-framing Stdio MCP server, Shinobu bridge, and lazy-Tkinter Star Panel plugin.
