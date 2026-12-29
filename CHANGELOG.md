# Changelog

**English** | [简体中文](./CHANGELOG_ZH.md)

All notable changes to **`jizaihou`** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [Unreleased]

## [0.11.0] - 2026-12-29 — Backups, browser tabs and Windows controls

- **Back up a running workspace.** Use `jizai backup run` or the Audit panel to take a SQLite snapshot. Verify the checksum and audit chain before restoring. Automatic backups are off by default. You can limit retention by snapshot count and total size. `jizai backup restore <snapshot_id>` previews the restore. Add `--apply` to replace the database.
- **Check resource use.** `jizai status` and the Audit panel show memory use, thread count, active sessions and SQLite write-ahead log warnings. Use `jizai status --top-processes` to include other processes.
- **Work in a background tab.** With [browser reuse](docs/launcher_cdp_session_reuse.md) enabled, the full MCP server and workbench can open tabs or windows, activate a tab and close it. On a mounted page, use a unique CSS selector to click a control or replace text without moving the desktop pointer. Disconnecting leaves tabs open.
- **Reconnect to an approved browser.** If the browser issues an authorization token, the same task can reuse it from memory on an explicit reconnect. On Windows, trusted sessions of the same client can opt into sharing one connection. Each session keeps its own page references and hold time. With [jizai-keepalive 0.2.0](https://github.com/zanex-dev/jizai-addons/blob/main/CHANGELOG.md), `jizai_cdp_targets(status_only=true, include_skill=true)` returns the browser guide alongside connection status.
- **Inspect Windows controls.** UI Automation snapshots report match counts, truncation reasons, selected tabs and switch states. Set a switch with a Boolean value and check the readback. Keyboard and mouse actions now wait for focus without bringing the target window forward. Request `window_focus` explicitly to bring a window forward.
- **Match related fields in one scan.** `NativeProcessSlot.scan_struct` and `jizai_trainer_radar(action="struct_scan")` can filter a bounded set of native records by several fields and extract values from matches. Windows process listings include the executable path when available.
- **Work with tagged integers.** Native slots can now read, scan and perform authorized writes of 32-bit `ruby_fixnum` and `v8_smi` values.
- **Startup and maintenance.** Package exports and several engine components now load on demand. Concurrent clients retry SQLite setup when the first connection is still enabling WAL. CI checks the [symbol map](AGENTS.md) against the source.

### Local app integration

- Run `python -m jizaihou.cli trainer demo` to compare two fields in a temporary farm. The [C# walkthrough](docs/JRP_PROTOCOL_QUICKSTART.md) and [checker](tools/check_jrp.py) cover a host with just a handshake and a root read.
- The workbench and MCP can compare individual fields from a single root snapshot per sample. A missing field, a truncated response and a JSON null have distinct results.
- The Python wheel now includes the workbench assets. Browser connection reuse is opt-in. An [optional plugin](docs/connection_keepalive.md) can also keep an existing browser or JRP event connection active.
- [Log imports](docs/signal_observation.md) distinguish recorded timestamps from line order. Live observation retains the first confirmed process exit.
- The [JRP handshake](docs/JRP_SPEC.md) advertises whether `expected_rev` is required and what `commit` does. Regenerate existing Node, Blender or Godot adapters and merge your customizations. Python hosts can connect their own undo history through `history_hooks`. The driver does not replay a write after a failed post-write check.
- Set `panel=trainer` in the workbench URL fragment to open the registered Trainer panel directly.

### Fixed & CI
- **Cross-Platform CI & Deterministic Test Stability (`jizaihou/bridges/web_ui.py`, `tests/`)**:
  - Resolved Windows 8.3 short temp paths and Linux platform/`WINFUNCTYPE` mocks in web/CI tests.
  - Raised Node ESM cold-start timeout in `test_wave61` for Windows CI runners and froze the monotonic clock in the `trainer_write` rate-limit contract test to eliminate runner jitter.

---

## [0.10.0] - 2026-12-17 — Loopback 15-Panel Web Workbench, Native Memory Slot & WAL, Shared Engine Daemon, `mcp-desktop` & Between Shell

Major capability release on Python `>= 3.15` pure standard library (`dependencies = []`), expanding **`jizaihou` (自在法)** from a core bridge microkernel into a complete local operator workbench with guarded native process memory scanning, write-ahead WAL recovery, authenticated shared-engine daemon RPC, desktop-scoped MCP (`jizai mcp-desktop`), real-host browser/focus ergonomics, and the **Between (映界)** shell (**1,006/1,006 dual-mode tests passing with `-W error::ResourceWarning`**).

### Added
- **Loopback 15-Panel Web Workbench & "Between (映界)" Shell (`jizai ui`, `jizaihou/bridges/web_ui*.py`, `ui_assets/`)**:
  - Added dual-token (`admin` / `read_only`) loopback Web workbench with **15 navigation panels**, **18 optional built-in plugins**, **132 exact HTTP route pairs**, 5 live streaming popouts (`live-pulse`, `signal-stream`, `window-inspector`, `memory-watch`, `audit-tail`), command palette, armed write approval with permanent circuit breakers, and strict zero-dependency CSP.
  - Added full-stack panels covering Signal & Offline Signal Lab, Observe, Trainer & CT Table workspace, Scan Lab, Trace & Heap Radar, Source Analyzer, CDP & Zero-Patch Launcher, Vision canvas with memory-only WinRT OCR (whole frames never hit disk, audit, or evidence; only bounded anchor crops persist), Controlled CLI Run cards, Audit/Approval/Automation consoles, Shared Daemon controls, and sanitized checksummed evidence export.
  - Added the **"Between (映界 / 两个窗口之间)"** shell refresh: two new presets (`between-light` / `between-night` alongside the 4 existing themes, keeping `moss-tactical` as default), 15 inline SVG navigation icons, appearance dialog, topbar `#spotlight`, `ctx.hasPanel()` / `ctx.navigate(id, prefill)` cross-panel bridge, explicit-confirmation Vision → Signal handoff, CT action-column decluttering, unified ledger audit counts, and shared text-only empty states.
- **Native Process Memory Slot, Large-Memory Vectorized Scanning & Write-Ahead WAL (`jizaihou/state/native_slot.py`, `native_pointer_scan.py`, `write_wal.py`, `backends/win32_memory.py`)**:
  - Added guarded `NativeProcessSlot` for numeric, text, AOB, unknown-initial, and bounded pointer scans with signature rebinding and admin-gated in-place access transitions.
  - Added write-ahead WAL persistence (`write_wal` SQLite table) with explicit `list_native_wal` / `recover_native_wal` recovery and conservative overlapping-WAL refusal.
  - Upgraded native scanning with 4 MiB chunk reads, mode-tiered memory budgets (`unknown` capped at 16 MiB default / 64 MiB max; value/AOB/text up to 4 GiB default / 8 GiB max / 500k candidates), `start_address` / `end_address` range pagination with `next_address` cursors, vectorized `bytes.find` / literal-anchor / `struct.Struct.iter_unpack` / `heapq.merge` matching, and expanded pointer scan ceilings (64 MiB per region / 512 MiB total).
- **Authenticated Shared Engine Daemon & Request-Level Token Scoping (`jizaihou/bridges/engine_daemon.py`, `jizai daemon`)**:
  - Added loopback authenticated shared-engine daemon RPC for multi-client local coordination, with read-only capability scopes and request-level Web token role isolation.
- **Tiered MCP Annotations, `jizai mcp-desktop` (16-Tool Desktop Profile) & 2 MiB Preview Cap (`jizaihou/bridges/mcp_stdio.py`, `jizaihou/cli.py`)**:
  - Annotated all 26 MCP tools across three explicit trust tiers (4 low-sensitivity read-only diagnostics; 9 high-sensitivity inspection tools intentionally marked `readOnlyHint=False, openWorldHint=True` to prevent silent host auto-approval; 13 write tools marked `destructiveHint=True`).
  - Added `jizai mcp-desktop` exposing 16 local-engine tools (13 read-only tools + desktop-scoped `jizai_act`, one-shot `jizai_visual_act`, and desktop `jizai_demo_compile`) with `CapabilityScope.allowed_operations` propagated into macro steps while hard-blocking process attachment, state mutation, freezing, and CDP script eval.
  - Extended `jizai_trainer_radar` with `start_address`, `end_address`, `preview_limit`, and a post-serialization 2 MiB preview ceiling to stay safely inside the 8 MiB MCP frame cap.
- **Real-Host Browser Discovery, Bounded Focus Waits & Wave 6.1 Human-Yield Opt-In (`protocol/cdp_bridge.py`, `router.py`, `security/live_guard.py`)**:
  - Added loopback `DevToolsActivePort` / browser-WebSocket CDP fallback discovery when `/json/list` is unavailable, emitting explicit refusal diagnostics (`discovery=browser_ws`) while keeping browser debug consent manual.
  - Added bounded `await_user_focus_ms` (`0..30000`, default `0`) for single desktop actions (wait for user focus, then `≥ 0.8s` input idle, then unchanged human/live guards) and Wave 6.1 opt-in human-yield diagnostics.

### Changed
- **Tier 2 UIA Hybrid Default & Strict Fallback Guard (`engine.py`, `channels/tier2_uia.py`, `backends/win32_uia.py`)**: Switched default Tier 2 UIA backend to `Win32HybridUiaBackend` (COM STA first) and strictly re-raise when `fallback_allowed=False` or `execution_state="outcome_unknown"` instead of silently degrading to native handles.
- **Dynamic `JRP/1.1` Handshake & Remote-Capability-Aware Trainer (`protocol/jrp.py`, `bridges/web_ui_trainer.py`, `ui_assets/plugins/trainer.js`)**: `jrp.handshake` now advertises `jrp.listen` / `jrp.snapshot` / `jrp.respond` dynamically based on actual `event_bridge` and `readonly` state; the Web Trainer caches sanitized capability summaries (never leaking tokens/endpoints), adapts controls dynamically, and adds two-column staging, batch path reads, float tolerance, quick relock, and IME composition protection.

### Fixed, Security & Verification
- **Static `_versions` Backup Route Denial (`bridges/web_ui.py`)**: Hard-refused serving `_versions/` historical backup directories from workbench static asset routes (`45834b6`).
- **Verification**: Verified **1,006/1,006 tests passing** in both `JIZAIHOU_DISABLE_PLUGINS=1` and `JIZAIHOU_DISABLE_PLUGINS=0` modes under `-W error::ResourceWarning`, plus `jizai signal audit` (73 episodes / 36,343 lines, 0 clean-room leaks) and `jizai signal bench` (`within_budget=true`).

---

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
