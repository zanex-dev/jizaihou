# Jizaihou (自在法) — Integration Protocol & Architecture Contract (`v0.10.0`)

<p align="center">
  <strong>English</strong> · <a href="PROTOCOL_ZH.md">简体中文</a> · <a href="README.md">README</a> · <a href="README_ZH.md">README (中文)</a> · <a href="docs/JRP_SPEC.md">JRP/1.1 Spec (MIT)</a> · <a href="AGENTS.md">Architecture Map</a> · <a href="CHANGELOG.md">Changelog</a> · <a href="LICENSE">License</a>
</p>

> **Contract Baseline**: `jizaihou` **`v0.10.0`** · **Author**: [`zanex-dev`](https://github.com/zanex-dev) · **Repo**: [`zanex-dev/jizaihou`](https://github.com/zanex-dev/jizaihou) · **Runtime**: Python `>=3.15` (`dependencies = []`) · **CLI**: `jizai`
> **License Boundary**: Public protocol specifications (`*PROTOCOL*.md`), `docs/JRP_SPEC.md`, and only the generated outputs of the three standalone cross-process client templates (`node_preload`, `blender_addon`, `godot_autoload`) are licensed under [MIT](https://spdx.org/licenses/MIT.html); retain the copyright and permission notice when copying or redistributing this specification, its templates, or substantial portions thereof. Except for this whitelist and third-party materials with their own notices, all other files remain under the **`PolyForm-Noncommercial-1.0.0`** Noncommercial Source-Available license ([`LICENSE`](LICENSE)); uses outside its Permitted Purpose require prior written authorization from zanex-dev. The `adapter_emitter.py` generator source, runtime-dependent `python_embed` helper, and entire kernel remain PolyForm NC and are not MIT-exempt.
> **MIT Notice**: Copyright (c) 2026 zanex-dev. Retain the copyright and permission notice when redistributing.

This document defines the authoritative integration contract for embedding, extending, or interoperating with **`jizaihou`** as a standalone microkernel or inside multi-kernel host runtimes.

---

## 1. Responsibility Boundaries & One-Way Dependency Direction

### 1.1 Dual-Microkernel Ownership Split

`jizaihou` separates **actuation/control orchestration** from **zero-token streaming signal distillation** across two strictly layered microkernels:

| Microkernel | Location & Constraint | Responsibility | Out-of-Scope |
| --- | --- | --- | --- |
| **Primary Microkernel (`JizaiKernel`)** | `jizaihou/core/kernel.py` + `contracts.py` + `storage.py` (strictly one-way: **zero imports** from upper subpackages) | Immutable actuation/OODA contracts, WAL SQLite hub (`JizaiSQLiteHub`), fault-isolated 3-slot kernel (`HookBus`, `ProviderRegistry`, `CommandRegistry`), and `entry_points("jizaihou.plugins")` lifecycle with atomic rollback. | Never imports channel drivers, vision, signal sources, CLI, MCP, or external host frameworks. |
| **Frozen Signal Sub-Kernel (`SignalStreamKernel`)** | `jizaihou/signal/kernel.py` (`111` lines) & `contracts.py` (`59` lines) — AST-locked `< 200` lines & git-frozen | Deterministic event routing, monotonic `ts_ms` replay, bounded sliding-window bookkeeping, and 4-slot plugin dispatch (`SignalComponentRegistry`). | Never embeds log-format regexes, OS syscalls, I/O, network sockets, or LLM calls; depends **only** on relative `.schema` and `.contracts`. |

### 1.2 Strict Dependency Direction (Zero Reverse Coupling)

```text
External Hosts / Bridges (CLI · Stdio MCP · Shinobu · Reiji-Maigo · Rasen-Fuukin · Star Panel)
        │  (optional duck-typed entry points; zero top-level host imports)
        ▼
Facade & Control Plane (JizaiEngine · ChannelWaterfallRouter · OodaController · CandidateStagingGate · SignalRuleTrigger)
        │
        ├──────────────────────────────┬──────────────────────────────────┐
        ▼                              ▼                                  ▼
Security & Persistence          Actuation & Analysis              Signal Ingestion & Frozen Sub-Kernel
(TaintPolicyGate ·              (LiveStateSlot · JRP/1.1 ·        (PidAttachSource · FileTailSource ·
 PreDispatchLiveGuard ·          CDP · COM · ctypes UIA ·          VisionRoiSignalSource · LiveSignalSession
 HumanYieldGuard ·               PatchTemplateMatcher ·            ──► SignalStreamKernel [FROZEN <200L])
 AuditChainLedger)               .CT / .jct.json / Launcher)
        │
        ▼
Primary Core (jizaihou/core/: contracts · storage · kernel) ──► Python 3.15+ Stdlib ONLY
```

- **Hard rule**: `jizaihou/core/` must never import any sibling/upper subpackage (`engine`, `router`, `channels`, `state`, `protocol`, `vision`, `signal`, `compiler`, `security`, `bridges`, `backends`, `launcher`, `analyzer`).
- **Hard rule**: External ecosystem bridges (`jizaihou/bridges/{rasen,reiji,shinobu,star_panel}.py`) never import sibling host packages at module top level; they interoperate strictly through duck-typed protocols and lazy imports (`tkinter` is imported only inside `JizaiStarPanelPlugin._build_tab`).

### 1.3 Environment Variables & Bare-Kernel Degradation (`JIZAIHOU_DISABLE_PLUGINS=1`)

| Environment Variable | Accepted Values | Effect |
| --- | --- | --- |
| `JIZAIHOU_HOME` | Directory path (default `~/.jizaihou`) | Stores `jizaihou.db`, `anchors/`, `signal_corpus/`, `exports/`, and slot/daemon discovery records. Explicit `home=` argument takes precedence. |
| `JIZAIHOU_DISABLE_PLUGINS` | Truthy: `1`, `true`, `yes`, `on` (case-insensitive) | Disables automatic `entry_points("jizaihou.plugins")` discovery and optional workbench plugins (§7), running in **pure bare-kernel mode**. |
| `JIZAIHOU_DISABLED_PLUGINS` | Names split by `[,;\s]+` (case-insensitive) | Selectively skips named plugins (`status="skipped"`) during both entry-point discovery and manual `register_plugin()`. |
| `JIZAIHOU_MACRO_HMAC_SECRET` | Secret string | Optional shared HMAC key for `JizaishikiCompiler` (pair with `require_custom_secret=True` to reject the default public `integrity_only` key). |
| `SHINOBU_ISOLATED_PLUGIN_HOMES` | Truthy: `1`, `true`, `yes`, `on` | Forces `JizaiShinobuPlugin` to place its `jizaihou` storage under `<kernel_home>/jizaihou` instead of sharing default home resolution. |

**Bare-kernel guarantee (`JIZAIHOU_DISABLE_PLUGINS=1` or `load_plugins=False`)**:
- All built-in tier drivers (`priority=1000`), default `TaintPolicyGate`, `JizaishikiCompiler`, `PatchAnchorGrounder`, SQLite WAL hub, `LiveStateSlot`, `JRP/1.1`, `SignalStreamKernel`, `CandidateStagingGate`, `SignalRuleTrigger`, `OodaController`, CLI, and 26-tool Stdio MCP server remain **100% operational** without any external plugin.
- `engine.escalation_advisor` cleanly degrades to `None`; OODA still executes 0-token local deterministic rules and reports `advisor_status(...).reason == "no_advisor"` without crashing.

---

## 2. Scope Boundaries (Non-Goals), Known Long-Tail Limitations & V2 Filter/Denoiser Slots

### 2.1 Non-Goals (Explicitly Out of Scope)

1. **No Full-Screen VLM / Heavy Vision Stack**: `jizaihou` deliberately refuses to bundle OpenCV, RapidOCR, OmniParser, or screenshot-loop VLM agents. `jizaihou/vision/` is strictly scoped to small `.png` precondition/target patch matching (2× pyramid ZNCC) and read-only HWND ROI text/pixel diffing.
2. **No Built-In LLM Client or Model Routing**: The microkernel never opens external HTTP LLM APIs or bundles model SDKs; LLM intelligence is injected exclusively through the `escalation_advisor` provider slot or external MCP/bridge callers.
3. **No Non-Loopback Network Services**: `JRP/1.1` and CDP clients/servers hard-reject non-loopback hosts (`127.0.0.1`, `localhost`, `::1` only). Remote network orchestration is out of scope.
4. **No Cross-Platform Universal GUI Injection or OS Process Sandboxing**: Native Win32/UIA actuation targets Windows (`sys.platform == "win32"`); `ControlledRunProfile` read-only file flags on frozen Git trees are workflow guards, not OS-level containers/sandboxes.
5. **No Automatic Silent Retry on Ambiguous Side Effects**: Receipts marked `execution_state="outcome_unknown"`, `retryable=False`, or security/permission denials are never silently retried or degraded to blind Tier 3 clicking/typing.

### 2.2 Known Long-Tail Issues & Unresolved Limitations (`v0.10.0`)

Integrators **must** account for the following verified real-world limitations in `v0.10.0`:

| # | Area | Verified Behavior / Limitation | Required Integrator Handling |
| --- | --- | --- | --- |
| 1 | **Bare-Kernel OODA Advisor** | `engine.escalation_advisor` defaults to `None` in bare-kernel mode. | Mount an `EscalationAdvisor` via `kernel.providers.register("escalation_advisor", ..., priority<1000)` or a `jizaihou.plugins` entry point before expecting LLM escalation decisions. |
| 2 | **Non-Win32 / Headless Graphics** | On non-Win32 platforms (or when no custom backend is injected), `capture_backend`, `input_backend`, `roi_reader`, and `visual_runner` degrade to `None`; `VisionRoiSignalSource` transitions to `status="degraded"` on capture failure. | Inject mock/custom backends for headless testing (`MockWindowCanvasBackend`), or restrict non-Win32 deployments to Tier 0 (`JRP/1.1` / `.CT` / CLI) + Tier 1 (`CDP`) + PID/Log signals. |
| 3 | **Permanent `outcome_unknown` Breaker** | When an executed rule returns `post_diff["execution_state"] == "outcome_unknown"`, `SignalRuleTrigger` permanently trips `(target_id, rule_id)` into `breaker_state="blocked_unknown"` (`skipped_reason="outcome_unknown_blocked"`). | **Never auto-retry.** Manually verify external state. Web approval exposes no reset and retains audited blocks after loop retirement (§8.6). |
| 4 | **PID Probe Degradation & Monotonic Clock** | When `PidAttachSource` reports critical degradation (`identity_unavailable`, `process_unavailable_or_access_denied`, or `pid_identity_changed`), `LiveSignalSession.poll()` conservatively converts `SETTLED_DONE` into `STALLED_DRIFT` (clearing `settled_at_ms`). Direct `SignalStreamKernel.feed()` rejects out-of-order `ts_ms` with `ValueError`. | Ensure custom `SignalSourceProtocol` implementations emit monotonic non-decreasing `ts_ms` (note `LiveSignalSession` clamps to `max(self._ts_ms, event.ts_ms)` before feeding), and monitor `packet.capabilities` for degraded PID probes. |
| 5 | **Frozen Signal Kernel & Log Enum Split** | `jizaihou/signal/kernel.py` (`111` lines) and `contracts.py` (`59` lines) are permanently frozen; default `templates.py` protects bounded uppercase enum tokens (`cardinality < 6` or `entropy < 2.25` bits), causing minor recall splits on 2/15 Loghub datasets (`Android`, `Hadoop`, see [docs/signal_v2_validation.md](docs/signal_v2_validation.md)). | Build all v2+ signal customizations strictly via `SignalComponentRegistry` 4 slots or outer wrappers—never edit `signal/kernel.py`. |
| 6 | **Controlled CLI Scope & Default Macro Key** | `jizai run exec` (`ControlledRunProfile`) supports static non-interactive argv (`shell=False`, `stdin=DEVNULL`, `attempt=1`), records untracked files by name only, and defers interactive PTY forwarding; `JizaishikiCompiler` defaults to a public `integrity_only` HMAC key. | Do not use `jizai run exec` for interactive TTY sessions; for authenticated macros, set `JIZAIHOU_MACRO_HMAC_SECRET` and pass `require_custom_secret=True`. |
| 7 | **Cross-Repo Bridge Hook Mismatches** | `JizaiShinobuPlugin.register_hooks()` calls `hook_bus.register("pulse", ...)` whereas `shinobu-public` `HookBus` only exposes `.on()`, never emits `"pulse"`, and `JizaiShinobuPlugin` does not subscribe to `before_turn`. Likewise, `RasenEngine` does not auto-emit `rasen.sandbox.attach`, and `JizaiEngine` does not auto-emit `jizai.playbook.updated` / `jizai.skill.suspended`. | In multi-kernel assemblies, explicitly call `plugin.attach(sandbox)` / `inject_trailing_copilot_context()` or have the orchestrator bridge/emit these cross-repo events rather than relying on silent `pulse` registration. |

### 2.3 Reserved V2 `Filter / Denoiser` Extension Slots (Zero V1 Code Changes)

In `v0.10.0`, all three V2 `Filter / Denoiser` hooks operate as **identity pass-throughs** with **zero code modifications** and **zero edits to frozen `jizaihou/signal/kernel.py`**:

```text
  [Raw Sources: PID / FileTail / VisionROI / Custom]
                        │
          ┌─────────────▼─────────────┐
          │ Slot A: Source / Adapter  │  Wrap SignalSourceProtocol via extra_sources=...
          │   Pre-Filter (Optional)   │  OR SignalComponentRegistry.register("adapter", factory)
          └─────────────┬─────────────┘
                        │  Monotonic LogLineEvent | ProcessPulseSample
                        ▼
      ╔═══════════════════════════════════╗
      ║  SignalStreamKernel (FROZEN 111L) ║  4-slot registry: adapter / miner / phase / sketch
      ╚═════════════════╤═════════════════╝
                        │  SignalFactPacket (sketch <= 512 UTF-8 bytes)
          ┌─────────────▼─────────────┐
          │ Slot B: FactPacket Post-  │  Intercept LiveSignalSession.poll() output BEFORE
          │   Denoiser (Optional)     │  SignalRuleTrigger / build_escalation_packet /
          │                           │  make_signal_probe / build_signal_context_snapshot
          └─────────────┬─────────────┘
                        │  Smoothed / Debounced SignalFactPacket
                        ▼
      [OodaController / SignalRuleTrigger / External Bridges]
                        │
          ┌─────────────▼─────────────┐
          │ Slot C: Provider & Bridge │  JizaiKernel.providers.register(..., priority < 1000)
          │  Summary Denoiser (Opt.)  │  wrapping escalation_advisor / policy_guard / grounder,
          │                           │  OR bridge-exit compaction (Rasen / Reiji / Shinobu)
          └───────────────────────────┘
```

**Three Mandatory Security Invariants for Any V2 `Filter / Denoiser`**:
1. **No Security Boundary Weakening**: Filters/denoisers must never downgrade `L2` blocks, strip `taint_tags`, launder `untrusted_external` into `assistant`/`user_verified`, bypass loopback validation, or suppress `outcome_unknown` permanent circuit-breaking.
2. **Monotonicity, Redaction & Byte-Budget Preservation**: Slot A/B extensions must preserve non-decreasing `ts_ms`, must never re-introduce raw credentials/ANSI escapes stripped by `SignalSanitizer`, and must maintain the `≤ 512` UTF-8 byte cap on `SignalFactPacket.sketch` and `token_budget * 4` byte cap on `EscalationPacket`.
3. **Zero Frozen-Kernel Mutation & Identity Equivalence**: `jizaihou/signal/kernel.py` remains untouched (`git status --porcelain` clean); when no filter/denoiser is mounted, behavior is 100% bit-for-bit identical to the V1 baseline.

---

## 3. Core Data, Event, State Machine & Protocol/Version Contracts

### 3.1 Core Immutable Contracts (`jizaihou/core/contracts.py`)

| Symbol | Values / Key Fields | Contract Invariants |
| --- | --- | --- |
| `ChannelTier` | `tier0`, `tier1`, `tier2`, `tier3` | Strict rank order (`tier_rank`: 0→3). `ActionIntent.preferred_tier <= max_tier`. |
| `OriginTrust` | `user_verified`, `assistant`, `untrusted_external` | Governs CaMeL taint evaluation; untrusted rule patches/advisor intents without explicit scope cannot be laundered to `assistant`. |
| `ApprovalTier` | `L0`, `L1`, `L2` | Returned by `TaintPolicyGate.evaluate()`: `L0` safe, `L1` approval-gated, `L2` hard-forbidden (privacy/auth markers & destructive admin commands). |
| `EXECUTION_STATES` | `not_started`, `completed`, `failed`, `outcome_unknown` | Constructed via `execution_outcome_meta(execution_state, retryable=..., fallback_allowed=..., reason_code=...)`. |
| `ActionIntent` | `intent_id`, `domain`, `operation`, `target`, `params`, `preferred_tier`, `max_tier`, `origin_trust`, `taint_tags` | Frozen dataclass; deep-copies `params`; JSON round-trip via `to_dict()` / `from_dict()`. Note: internal domains such as `"reality"` / `"cdp"` are distinct from `reiji-maigo` / `rasen-fuukin` 5-domain enums and must be mapped explicitly when bridging across kernels. |
| `ActionReceipt` | `intent_id`, `ok`, `channel_used`, `approval_tier`, `pre_guard_passed`, `output`, `post_diff`, `error`, `elapsed_ms` | Frozen dataclass; `post_diff` carries verification and `ExecutionOutcome` metadata. |
| `CompiledJizaishiki` | `skill_id`, `name`, `domain`, `trigger_pattern`, `tier`, `steps`, `input_schema`, `seal_hmac` | Parameterized macro (`${param}`); rejects nested regex quantifiers and redacted/binary replay placeholders. |
| `TargetHandle` | `target_id`, `kind`, `app_name`, `slot_id`, `pid`, `hwnd`, `endpoint`, `ws_url`, `signal_session_id`, `metadata` | Cross-modal incremental target binding synchronized by `JizaiEngine`. |
| `EscalationPacket` | `packet_id`, `session_id`, `target_id`, `reason`, `phase`, `quiet_ms`, `prompt_detected`, `net_waiting`, `spike`, `cold_start_sketch`, `top_templates`, `sample_lines`, `slots`, `available_actions`, `token_budget=500`, `created_at` | Built by `build_escalation_packet()`; sanitized and deterministically truncated to `≤ token_budget * 4` UTF-8 JSON bytes. |
| `PolicyPatch` | `patch_id`, `rule_id`, `action` (`upsert`\|`disable`\|`delete`), `rule_payload`, `rationale`, `origin_trust` | Validated and quarantined via `CandidateStagingGate` before touching live tables. |
| `EscalationDecision` | `packet_id`, `advisor_name`, `intents`, `patches`, `note`, `metadata` | `packet_id` must match the active in-flight `EscalationPacket` or it is rejected. |
| `EscalationAdvisor` | Protocol: `name: str`, `advise(packet) -> EscalationDecision \| None` (optional `advise_bounded(packet, cancel_event=..., deadline_monotonic=...)`) | Plugged into `ProviderRegistry` slot `escalation_advisor`. |

### 3.2 Signal Sub-Kernel & Fact Packet Contracts (`jizaihou/signal/`)

- **`SignalPhase` (`StrEnum`)**: `STREAMING`, `DEEP_COMPUTING`, `BLOCKED_YIELD`, `SETTLED_DONE`, `STALLED_DRIFT`.
- **`SourceCapabilityTier` (`StrEnum`)**: `required`, `recommended`, `optional`.
- **`SignalSourceProtocol`**: `tier: SourceCapabilityTier`, `poll(ts_ms: int) -> Sequence[ProcessPulseSample | LogLineEvent]`, `capability_status() -> dict[str, Any]`, `close() -> None`.
- **`SignalFactPacket` (frozen dataclass)**: `ts_ms`, `phase`, `quiet_ms`, `net_waiting`, `prompt_detected`, `settled_at_ms`, `vitals`, `sketch` (sanitized, hard-capped **`≤ 512` UTF-8 bytes**), `top_templates`, `capabilities`, `spike`.
- **`EpisodeMeta`**: `schema_version = "1"`, strict validation via `validate_episode_bundle()`.

### 3.3 Emitted & Consumed Events

| Event Name | Bus / Bridge | Payload Schema | Notes |
| --- | --- | --- | --- |
| `before_act` | `JizaiKernel.hooks` | `{"intent": intent.to_dict()}` | Emitted by `JizaiEngine.execute()` immediately prior to routing; hook exceptions are fault-isolated (`HookEmitResult.errors`) and **cannot block execution** — place blocking rules in the `policy_guard` provider slot. |
| `after_act` | `JizaiKernel.hooks` | `{"receipt": receipt.to_dict()}` | Emitted by `JizaiEngine.execute()` after SQLite receipt recording. |
| `rasen.sandbox.attach` | Host Rasen hook bus (orchestrator-emitted) | `sandbox` or `{"sandbox": ...}` | Consumed by `JizaiRasenPlugin` (`setup(kernel)` also binds `kernel.sandbox` directly) to attach read-only `jrp_state`, `visual_roi`, and `signal_phase` probes; note `RasenEngine` does not auto-emit this event. |
| `jizai.playbook.updated` | Host Reiji hook bus (orchestrator-emitted) | `{target, app_name, addresses, commands, jct_sha256, supersede_card_id}` | Declarative listener slot on `JizaiReijiPlugin` (`JizaiEngine` does not auto-emit it); sanitized, tagged `untrusted_external`, prefixed with `[untrusted external observation] `. |
| `jizai.skill.suspended` | Host Reiji hook bus (orchestrator-emitted) | `{target, skill_id, skill_name, error}` | Declarative listener slot on `JizaiReijiPlugin` (`JizaiEngine` does not auto-emit it); persists skill circuit-break records under `untrusted_external`. |
| `pulse` | Legacy duck-typed bus (not native `shinobu-public`) | `_ctx` (ignored) | `JizaiShinobuPlugin.register_hooks()` calls `hook_bus.register("pulse", ...)`; however `shinobu-public` `HookBus` only exposes `.on()` and never emits `"pulse"`—call `console_snapshot()` directly. |

### 3.4 Safety & Control State Machines

1. **`CandidateStagingGate` (`jizaihou/compiler/staging.py`)**:
   - States: `pending_review` → (`validate_candidate`) → `validated` **or** `quarantined`; `validated` → (`promote_candidate`, single `IMMEDIATE` transaction + revision CAS + `base_digest` match + signature re-check) → `promoted`; any non-promoted state → (`reject_candidate`) → `rejected`.
   - Every transition appends a sealed `audit_events` record (`candidate_staged`, `candidate_validated`, `candidate_quarantined`, `candidate_promoted`, `candidate_rejected`).
2. **`SignalRuleTrigger` (`jizaihou/compiler/signal_trigger.py`)**:
   - Isolated per `(target_id, rule_id)` key; enforces edge-triggering, cooldown (`cooldown_ms`), and breaker states `closed` → `open` (`max_consecutive_failures=3`, `breaker_cooldown_ms=30_000`) → `half_open` → `closed`.
   - On `post_diff["execution_state"] == "outcome_unknown"`, transitions irreversibly to **`blocked_unknown`** (`skipped_reason="outcome_unknown_blocked"`).
3. **`OodaController` (`jizaihou/compiler/ooda_loop.py`)**:
   - Isolated per `(session_id, target_id)` or `loop_key`; enforces single in-flight advisor per key, global cap `max_global_flights=4`, incident fingerprint deduplication, exponential backoff (`base_backoff_ms=1000` to `max_backoff_ms=60000`), and stale-decision invalidation on phase/target/advisor change.
   - Proposed `PolicyPatch` objects from advisors are routed through `engine.stage_candidate("policy_patch", ...)` (never written directly to live rule tables) when `allow_patch_persist=True`.
4. **`AuditChainLedger` (`jizaihou/security/taint_gate.py`, `jizaihou/core/storage.py`)**:
   - SHA-256 chain (`prev_hash|event_type|actor|intent_id|payload_json|created_at`), seeded by 64-zero genesis hash, with `audit_meta` (`expected_count`, `tail_hash`) preventing silent tail truncation and automatic credential redaction + binary digest summarization.

### 3.5 Protocol, Storage & Versioning Contracts

| Contract | Current Version | Key Wire / Persistence Limits |
| --- | --- | --- |
| **JRP (`jizaihou/protocol/jrp.py`)** | `JRP_VERSION = "1.1"` | Loopback TCP (`127.0.0.1`/`localhost`/`::1`) + NDJSON JSON-RPC 2.0; **`23` methods** (`JRP_WRITE_METHODS` = `11` state write methods returning `-32004` in `inspect_only`, plus `jrp.respond` approval write requiring `auth_token` + event bridge); `4 MiB` max line on Python server (`1 MiB` / `16` conns on thin adapters); JSON depth `≤ 128`. Full spec: [docs/JRP_SPEC.md](docs/JRP_SPEC.md). |
| **JCT Bundle (`jizaihou/analyzer/jct_bundle.py`)** | `JCT_FORMAT_VERSION = "1.0"` | Portable `.jct.json` trainer bundle with relative path sanitization, SHA-256 tamper digest, and cross-version structural Jaccard rebinding. |
| **SQLite Hub (`jizaihou/core/storage.py`)** | `SCHEMA_VERSION = "1"` | WAL mode (`synchronous=NORMAL`, `foreign_keys=ON`, `busy_timeout=5000`); **`12` tables**: `meta`, `action_receipts`, `compiled_skills`, `audit_events`, `audit_meta`, `trainer_tables`, `skill_runtime_state`, `signal_trigger_rules`, `automation_candidates`, `cli_runs`, `cli_handoffs`, `write_wal`. |
| **SemVer Policy** | `0.10.0` (SemVer 2.0.0) | `0.x` preserves slot names, `JRP/1.1` error codes, `JCT 1.0`, and SQLite schema `1` backward compatibility; `jizaihou/signal/kernel.py` remains permanently frozen. |

---

## 4. Integration Mount Points & Fault-Degradation Matrix

### 4.1 Extension & Host Integration Surfaces

| Surface | Entry / API | Details |
| --- | --- | --- |
| **External Plugins (`entry_points`)** | `entry_points("jizaihou.plugins")` or `kernel.register_plugin(plugin)` | Plugin exposes `setup(ctx: PluginContext)` (or is callable `plugin(ctx)`) + optional `teardown(kernel)`. Setup failure rolls back all hooks/providers/commands registered by that plugin and records `PluginLoadRecord(status="failed")`. |
| **6-Slot Hot-Swappable Providers** | `kernel.providers.register(kind, name, provider, priority=...)` | Valid kinds (`PROVIDER_KINDS`): `channel_driver`, `grounder`, `policy_guard`, `skill_compiler`, `state_adapter`, `escalation_advisor`. Built-ins register at `priority=1000` (lower number wins). Mutations invoke `JizaiEngine.refresh_providers()` automatically; unloading reverts cleanly to built-ins (or `None` for `escalation_advisor`). |
| **4-Slot Frozen Signal Registry** | `SignalComponentRegistry.register(slot, factory)` | Valid slots: `adapter`, `miner`, `phase`, `sketch`. Factories instantiate fresh per-stream state via `JointSignalDetector(registry)`. Plus `extra_sources` accepting `SignalSourceProtocol`. |
| **`JRP/1.1` Reality Slots** | `mount_reality_slot(...)`, `JrpSlotServer`, `JrpLoopbackClient`, `JrpAdapterEmitter` | 5-line Python embed or emitted single-file thin adapters (`node_preload`, `blender_addon`, `godot_autoload`, `python_embed`; default `ALLOW_WRITES = False`). |
| **4 Ecosystem Bridges** | `pyproject.toml` entry points (all zero top-level host coupling) | • `rasen_fuukin.plugins` → `JizaiRasenPlugin`: listens to `rasen.sandbox.attach` (or binds `kernel.sandbox` via `setup(kernel)`), registers 3 read-only probes (`jrp_state`, `visual_roi`, `signal_phase`).<br>• `reiji_maigo.plugins` → `JizaiReijiPlugin`: exposes declarative slots `jizai.playbook.updated` & `jizai.skill.suspended` (must be emitted by host/orchestrator), sanitizes paths/credentials, forces `source="untrusted_external"` + `[untrusted external observation] ` prefix.<br>• `shinobu.plugins` → `JizaiShinobuPlugin`: uses `_LazyEngineProxy` (no SQLite creation until first call), registers tools & `jizai_copilot_snapshot` sensor; `inject_trailing_copilot_context()` must be explicitly invoked by host/wrapper (bridge does not subscribe to `before_turn`), appending trailing read-only `role="user"` context without touching L0 system prompt.<br>• `acerola_orion.plugins` → `JizaiStarPanelPlugin`: `TAB_ID="jizai"`, headless `build_console_viewmodel()`, lazy `import tkinter` inside `_build_tab` only. |
| **Stdio MCP Server** | `jizai mcp [--read-only] [--framing auto\|ndjson\|content-length]` / `JizaiMcpServer` | JSON-RPC 2.0 over `stdin`/`stdout`, `protocolVersion = "2024-11-05"`, `8 MiB` frame cap, **26 tools** total (**13 target-read-only tools** under `--read-only`: `jizai_signal_snapshot`, `jizai_windows`, `jizai_observe`, `jizai_skills`, `jizai_pulse`, `jizai_trainer_scan`, `jizai_trainer_dig`, `jizai_state_inspect`, `jizai_anchor_locate`, `jizai_trainer_slots`, `jizai_cdp_targets`, `jizai_state_watch_diff`, `jizai_roi_read`). **Scope notes**: (1) `--read-only` prevents target mutations via tool filtering, but CLI still opens a normal writable `JizaiEngine` and `jizai_state_inspect` records local receipts via `engine.execute()` (not SQLite disk zero-write); (2) prefer local connection config over passing raw `auth_token` in tool arguments, and ensure any host forwarding `auth_token` redacts arguments before event/DB persistence. |
| **Desktop MCP** | `jizai mcp-desktop` | Local engine only. Adds `jizai_act` (desktop operations), `jizai_visual_act` (once) and `jizai_demo_compile` (desktop). The operation scope propagates to macro steps. Process attachment, state mutation, freezing and CDP evaluation remain unavailable through this interface. |
| **Web Workbench / Shared Engine** | `jizai ui` / `jizai daemon` | Loopback dual-token workbench, 15 panels and exact plugin routes (§7–§9); explicit shared-engine assembly and authenticated daemon RPC (§6.1). |
| **Unified CLI** | `jizai <subcommand>` (`jizaihou.cli:main`) | 15 command groups: `ui`, `daemon`, `status`, `windows`, `act`, `run`, `trainer`, `cdp`, `uia`, `anchor`, `signal`, `skills`, `audit`, `mcp`, `mcp-desktop`. |

### 4.2 Fault & Degradation Matrix

| Fault / Condition | Kernel / Engine Behavior | Recovery Path |
| --- | --- | --- |
| Plugin raises inside `setup(ctx)` | Atomic slot rollback (`_cleanup_plugin_slots`), `PluginLoadRecord(status="failed")`; other plugins and core unaffected. | Inspect `engine.status()["plugin_records"]`; fix or block via `JIZAIHOU_DISABLED_PLUGINS`. |
| Hook handler raises during `before_act` / `after_act` | Captured into `HookEmitResult.errors` and logged; execution continues uninterrupted. | Inspect logs or hook return results; unregister faulty plugin. |
| `escalation_advisor` absent (`None`) or throws / times out | OODA records error, applies exponential backoff (`1s`→`60s`), keeps 0-token local trigger rules running; late/stale decisions are discarded. | Mount/fix advisor provider or adjust budgets via `engine.ooda.configure_budgets(...)`. |
| Non-loopback JRP/CDP URL or missing `auth_token` on writable JRP | Rejected immediately at parse/`start()` time (`-32001` unauthorized / `ValueError`). | Bind strictly to `127.0.0.1` / `localhost` / `::1` and supply matching `auth_token`. |
| Write to `inspect_only` slot or `writable=False` path | Hard-rejected with `ReadOnlyAddressError` / JRP `-32004`; no silent fallback to Tier 3. | Native slots can switch access in place through the admin confirmation gate (§8.2); JRP listeners still require mutable access, auth_token and writable entries. |
| Action receipt returns `execution_state="outcome_unknown"` | Router blocks automatic retry & visual fallback; `SignalRuleTrigger` permanently trips `blocked_unknown`. | Verify real external state out-of-band; Web approval does not reset audited blocks (§8.6). |
| Non-Win32 OS / unavailable ROI capture | `capture_backend`/`input_backend`/`visual_runner` become `None`; `VisionRoiSignalSource` reports `status="degraded"` and yields `()`. | Use Tier 0/1 channels and PID/log signals, or inject custom/mock backends. |
| `FileTailSource` sees missing file or NUL bytes | Missing file → `status="waiting"` (`()`); NUL byte → `status="disabled"` (`binary_data_rejected`) and raises `ValueError`. | Point `log_paths` exclusively at plain-text files with allowed extensions (`.log`, `.txt`, `.jsonl`, `.json`, `.out`, `.err`, `.csv`). |
| `PidAttachSource` loses PID identity / permission | `LiveSignalSession.poll()` converts `SETTLED_DONE` → `STALLED_DRIFT` and clears `settled_at_ms`. | Re-attach to valid PID or check process permissions. |

---

## 5. Minimal Runnable Assembly Examples & Troubleshooting

> **Safety Note**: Both examples below execute strictly against in-memory `LiveStateSlot` and temporary plain-text log files inside `tempfile.TemporaryDirectory()`. They emit **zero real mouse/keyboard input** and open **zero network ports**.

### 5.1 Standalone Bare-Kernel Usage (`LiveStateSlot` + `signal_snapshot`)

```python
from pathlib import Path
import tempfile

from jizaihou import ActionIntent, JizaiEngine, capture_signal_snapshot

with tempfile.TemporaryDirectory() as tmp:
    home = Path(tmp) / "jizai_home"
    log_file = Path(tmp) / "worker.log"
    log_file.write_text("INFO step=1 status=running\nINFO step=2 status=done\n", encoding="utf-8")

    app_state = {"render": {"samples": 32, "denoiser": "off"}}

    with JizaiEngine(home=home, load_plugins=False) as engine:
        # 1) Register an in-process LiveStateSlot (0ms deterministic Tier 0 control)
        engine.register_state_slot("demo_slot", app_state, app_name="demo_app")

        read_receipt = engine.execute(
            ActionIntent(
                intent_id="bare-read-1",
                domain="reality",
                operation="state_inspect",
                target="demo_slot",
                params={"path": "render.samples"},
            )
        )
        assert read_receipt.ok and read_receipt.output["value"] == 32

        write_receipt = engine.execute(
            ActionIntent(
                intent_id="bare-write-1",
                domain="reality",
                operation="state_mutate",
                target="demo_slot",
                params={"path": "render.samples", "value": 64, "expected_rev": 1},
            )
        )
        assert write_receipt.ok and app_state["render"]["samples"] == 64
        assert engine.verify_audit()["ok"] is True

        # 2) Capture a 0-token read-only signal snapshot from a plain-text log
        pkt = capture_signal_snapshot(log_paths=[log_file], duration_sec=0.0)
        assert len(pkt.sketch.encode("utf-8")) <= 512
        print("5.1 OK:", read_receipt.output["value"], "->", app_state["render"]["samples"], pkt.phase.value)
```

### 5.2 Hot-Mounting an External `escalation_advisor` Provider via `JizaiKernel` Plugin

```python
from pathlib import Path
import tempfile

from jizaihou import (
    EscalationDecision,
    EscalationPacket,
    JizaiEngine,
    OriginTrust,
    PolicyPatch,
)


class DemoAdvisor:
    name = "demo_advisor"

    def advise(self, packet: EscalationPacket) -> EscalationDecision:
        return EscalationDecision(
            packet_id=packet.packet_id,
            advisor_name=self.name,
            patches=(
                PolicyPatch(
                    patch_id="patch-demo-1",
                    rule_id="rule-on-prompt",
                    action="upsert",
                    rule_payload={
                        "rule_id": "rule-on-prompt",
                        "domain": "reality",
                        "operation": "state_inspect",
                        "target": "demo_slot",
                        "phases": ["BLOCKED_YIELD"],
                        "require_prompt": True,
                        "param_template": {"path": "status"},
                    },
                    rationale="Inspect slot state when prompt blocks progress",
                    origin_trust=OriginTrust.ASSISTANT,
                ),
            ),
            note="Proposed read-only rule staged for review",
        )


class DemoAdvisorPlugin:
    name = "demo_advisor_plugin"
    version = "1.0.0"

    def __init__(self) -> None:
        self.events: list[str] = []

    def setup(self, ctx) -> None:
        ctx.register_hook("after_act", lambda payload: self.events.append(payload["receipt"]["intent_id"]))
        ctx.register_provider("escalation_advisor", "demo_advisor", DemoAdvisor(), priority=50)

    def teardown(self, _kernel) -> None:
        self.events.clear()


with tempfile.TemporaryDirectory() as tmp:
    home = Path(tmp) / "jizai_home"
    log_file = Path(tmp) / "agent.log"
    log_file.write_text("Waiting for confirmation\nContinue? [y/N]\n", encoding="utf-8")

    plugin = DemoAdvisorPlugin()
    with JizaiEngine(home=home, load_plugins=False) as engine:
        assert engine.escalation_advisor is None  # Bare kernel has no built-in advisor

        rec = engine.kernel.register_plugin(plugin)
        assert rec.status == "loaded"
        assert engine.escalation_advisor is not None  # Hot-wired via ProviderRegistry listener

        sid = engine.open_signal_session(session_id="sess-demo", log_paths=[log_file])
        outcome = engine.step_ooda(sid, allow_patch_persist=True)
        assert outcome.escalated is True
        assert outcome.escalation_reason == "blocked_yield"
        assert len(outcome.staged_candidates) == 1
        assert engine.list_signal_rules() == []  # Staged in quarantine, never written directly to live rules

        # Unloading the plugin cleanly reverts escalation_advisor back to None
        assert engine.kernel.unload_plugin("demo_advisor_plugin") is True
        assert engine.escalation_advisor is None
        print("5.2 OK: staged_candidate =", outcome.staged_candidates[0])
```

### 5.3 Quick Troubleshooting & Integration Pitfalls

| Symptom / Error | Root Cause | Fix |
| --- | --- | --- |
| `ValueError: preferred_tier (...) cannot exceed max_tier (...)` | `ActionIntent` requested a higher `preferred_tier` than `max_tier`. | Ensure `tier_rank(preferred_tier) <= tier_rank(max_tier)`. |
| JRP returns `-32004` (`ReadOnlyAddressError`) | Slot is `inspect_only` (default on all thin adapters) or entry has `writable=False`. | Mount with `access_mode="mutable"` + non-empty `auth_token` and writable entry. |
| JRP `start()` refuses to bind or returns `-32001` | Writable/event-bridged listener missing `auth_token`, or non-loopback host passed. | Bind only `127.0.0.1`/`localhost`/`::1` and send matching `auth_token` (or `token`). |
| `OodaStepOutcome.escalated` stays `False` | No `escalation_advisor` registered, incident fingerprint unchanged, backoff active, or budget exhausted. | Check `engine.ooda.advisor_status(session_id, target_id=...)` to inspect exact `reason`. |
| `PolicyPatch` does not appear in `list_signal_rules()` | By design, OODA stages patches into `automation_candidates` (`pending_review`). | Call `engine.validate_candidate(cid, scope=...)` then `engine.promote_candidate(cid)` (CAS). |
| Rule skipped with `outcome_unknown_blocked` | Prior execution returned `execution_state="outcome_unknown"` and tripped permanent breaker. | Verify external side effects manually; Web editing, deletion and loop retirement cannot clear the audited block (§8.6). |
| `ValueError: 流式事件须按时间非递减喂入` | Direct `SignalStreamKernel.feed()` received decreasing `ts_ms`. | Sort events by `(ts_ms, isinstance(ev, ProcessPulseSample))` or ingest through `LiveSignalSession`. |
| `ResourceWarning` under `-W error::ResourceWarning` | `JizaiEngine`, `LiveSignalSession`, `JrpSlotServer`, or plugin bridges were not closed. | Always use `with JizaiEngine(...) as engine:` / `close()` in `finally` blocks. |
| `test_clean_room_gate_no_host_paths_or_private_names` fails | Absolute host home paths or private companion package identifiers leaked into repo `.py`/`.md`/`.toml`/`.yaml`. | Replace host paths with relative paths or `tempfile.TemporaryDirectory()`, and remove private package references. |

---

## 6. Native Memory, Capability Scopes & Shared Engine

This supplement covers the implemented W2B–W3C workbench and v4 P2 fixes at the existing `v0.9.0` runtime baseline. It does not change JRP/1.1, the 26-tool/13-read-only MCP surface, or the frozen signal kernel.

- `CapabilityScope` (`security/taint_gate.py`) adds `read_only: bool=False` and normalized `allowed_operations: tuple[str, ...]=()`. Non-boolean read_only values are rejected; operation names are trimmed, lowercased and deduplicated. A read-only scope rejects non-read operations, shell domains, command-bearing parameters and non-whitelisted CDP calls (`read_only_scope_denied`). A nonempty operation allowlist is an additional restriction (`operation_not_allowed`), never a replacement for other policy checks.
- `NativeProcessSlot` defaults to `inspect_only=True`. Switching `slot.inspect_only` changes access in place; the writable process handle is acquired on the first actual write, without detach/reattach. Process identity, anti-cheat and policy gates remain active.
- Native first scans support numeric `exact`/`range`, `aob`, numeric `unknown` baselines and `text` (`value_type=utf8|utf16le`, `ignore_case`); subsequent scans support differential filtering. `scan_pointer_chains(target_address, ...)` returns bounded `chains` and `truncated`. Native `.jct.json` rebinding uses exact/signature evidence and reports `unresolved_reasons`; it does not introduce fuzzy native-memory matching.
- `write_wal` persists before target writes, with `wal_id`, `slot_id`, `pid`, `resolved_path`, `address`, module name/base, `value_type`, before/after bytes, `source`, status, timestamps and error. Status values are `pending`, `committed`, `rolled_back`, `failed`. Freeze writes participate in the native undo stack and retain their `source`; the bounded history defaults to 128 entries.
- `JizaiEngine.list_native_wal(slot_id=None, status=None, limit=50)` returns decoded records. `recover_native_wal(slot_id=None, wal_id=None, dry_run=False)` returns `dry_run`, per-record `eligible/reason`, `recovered_count` and `rejected_count`. Recovery checks attachment, PID/liveness, recoverable status, writable access, module identity/base, resolved address and byte lengths; committed records additionally require current bytes to match their after-bytes. Recovery is explicit, never automatic on startup. CLI: `jizai trainer wal` / `jizai trainer recover`.

### 6.1 Daemon transport and ownership

- `JizaiEngineDaemon` listens only on `127.0.0.1`, serves authenticated `POST /rpc`, and serializes engine operations. This HTTP RPC is distinct from JRP JSON-RPC: the body is `{method, args:[], kwargs:{}}`, with `{result:...}` or `{error, error_type}` responses. The body limit is 8 MiB; missing/bad Bearer returns 401, a different path 404, another verb 405, invalid arguments 400 and unexpected handler errors 500.
- `<home>/daemon.lock` prevents a second owner. `<home>/daemon.json` records PID, host, port, URL, started_at, instance_id, home and the private token. Startup refuses a live recorded owner; shutdown removes only its own discovery record. The discovery file is local credential material, not a UI response.
- RPC allowlist: `status`, `list_windows`, `list_targets`, `get_target`, `list_live_slots`, `signal_snapshot`, `open_signal_session`, `poll_signal_session`, `close_signal_session`, `verify_audit`, `list_candidates`, `list_signal_rules`, `list_ooda_loops`, `render_pulse_banner`, `discover_cdp_targets`, `watch_diff`, `read_window_roi`; special methods are `metadata`, `execute`, `mcp`, `state_slots`, `compiler.list_skills`, `web_open`, `web_request`, `web_events`, `web_close`. Arbitrary engine method dispatch is not exposed.
- `web_open` allocates one owner-side workbench per client (`client_id`, maximum 8) and a 256-frame event queue. `web_request` forwards exact registered plugin routes using `command/path/role/body/arm`; reader restrictions apply at both the attached HTTP server and owner. Arms, watches and trace ownership remain client-local while the engine is shared. `web_close` releases that client's UI resources without stopping the owner or other clients. Attached-client shutdown reclaims local HTTP resources even if remote close fails.
- CLI assembly: `jizai ui --with-mcp`, `jizai daemon --with-ui`, `jizai ui --attach-daemon [URL]`, `jizai mcp --attach-daemon [URL]`; optional `--daemon-token` supplies explicit credentials. UI/MCP share one engine only when assembled or attached explicitly. `manifest.engine_mode` is `standalone`, `with_mcp`, `daemon_host` or `attached_daemon`.
- The engine owner opts in with `jizai mcp --cdp-reuse`, `jizai ui --cdp-reuse` or `jizai daemon --cdp-reuse`. The default is off. `metadata.cdp_reuse` advertises the owner setting. An explicit request to attach with reuse fails if the owner lacks support. Local `jizai ui --with-mcp --cdp-reuse` shares one task between the admin workbench and full MCP. Read-only MCP, `mcp-desktop` and other clients do not inherit approval.
- With reuse enabled, the authenticated `mcp_open` and `mcp_close` RPCs allocate and release a private handle for forwarding full MCP requests through `mcp`. Web clients retain their `web_open` and `web_close` lifecycle. Each client releases its own connections. Idle and fixed deadlines still apply after unexpected client loss. The discovery file carries no browser endpoint, browser grant or client handle.

## 7. Workbench Transport, Registration & Authentication

- `JizaiWebWorkbench` accepts loopback hosts only. Every `/api/*` request requires exactly one `Authorization: Bearer ...` header. The optional `read_only_token` must differ from the admin token; manifest fields `auth_role=admin|read_only` and `read_only` describe the authenticated role. Unsafe Host/Origin returns 403 `forbidden_origin_or_host`; a missing/bad Bearer returns 401 `unauthorized`.
- Registered non-read requests from a reader return 403 `readonly_token` before body parsing or arming checks, unless the route is explicitly target-read-only. Read-only here protects target state, not zero local persistence: observation may update local sessions, receipts or audit data. Trainer inspect-only attach/detach/scan/inspect/watch operations, Signal sessions/snapshot, Observe snapshot, Scan Lab analysis and evidence export are reader-accessible.
- Normal JSON bodies are objects, UTF-8, at most 65536 bytes; invalid framing/type/length is rejected. Route-specific fields are whitelisted. Missing registered APIs return 404 `api_route_not_found`; unhandled handler failures return 500 `api_handler_failed` without exception details. Static files allow GET/HEAD, safe-root paths and single byte ranges (206 / invalid range 416); unsafe or missing static paths return 403.
- Public GET/HEAD `/health` returns service health; exact GET/HEAD `/favicon.ico` returns 204 with no body and needs no Bearer. These exceptions do not open any API. Ordinary responses retain no-store, nosniff and no-referrer headers.

The exact CSP remains:

```text
default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; object-src 'none'; frame-ancestors 'none'
```

Scripts/styles must be external same-origin assets. Plugins must construct DOM nodes and use CSS tokens: no eval, innerHTML, inline style/script, or data/blob image-source exemptions. Vision renders bounded in-memory RGBA through canvas `putImageData`; see §8.7.

Python registration: `register_api_route(method, path, handler, plugin_name=..., read_only=False)` accepts exact static `/api/...` paths only; query/body carry parameters. Reserved core routes and duplicate keys are rejected. `register_ui_plugin(id, title=..., module_url=..., order=..., icon=..., popouts=..., plugin_name=...)`, `register_theme(...)`, `register_stop_hook(...)`, `has_subscribers(topic)` and `publish_event(topic, payload)` are the extension surfaces. Manifest plugin records carry `id/title/kind/plugin_name/status` plus applicable `module_url/order/icon/popouts/css_url/presets`; status is `active`, `skipped` or `failed`. External plugins use `jizai-ui-plugin.json` and same-origin `/ext/<id>/...` assets; see [docs/WEB_UI_PLUGINS.md](docs/WEB_UI_PLUGINS.md).

Default frontend roles (widget/capability entries do not create extra navigation panels):

| ID | Frontend role / order | Popout |
| --- | --- | --- |
| `overview` | Panel / 0 | `live-pulse` |
| `signal` | Panel / 20 | `signal-stream` |
| `observe` | Panel / 25 | `window-inspector` |
| `trainer` | Memory panel / 30 | `memory-watch` |
| `scan_lab` | Panel / 35 | — |
| `trainer_trace` | Panel / 37 | — |
| `audit` | Panel / 40 | `audit-tail` |
| `approval` | Panel / 45 | — |
| `ct_table` | Panel / 32 | — |
| `launcher` | Panel / 28 | — |
| `vision` | Panel / 27 | — |
| `analyzer` | Panel / 38 | — |
| `signal_lab` | Panel / 22 | — |
| `runs` | Panel / 15 | — |
| `automation` | Panel / 47 | — |
| `daemon` | Topbar widget / 5 | — |
| `evidence` | Topbar widget / 80 | — |
| `trainer_write`, `wal` | Capability only | — |

The 18 optional `_BUILTIN_UI_PLUGINS` entries provide 14 navigation panels, two topbar widgets and two capabilities; overview makes 15 navigation panels. `JIZAIHOU_DISABLE_PLUGINS=1` leaves only overview and built-in `bare-default`/`mystes-pack` themes, without importing optional UI plugins or registering their routes. `JIZAIHOU_DISABLED_PLUGINS` selectively skips owners/IDs case-insensitively; the CT owner/ID is `ct_table`, while its HTTP prefix is `/api/ct/`. `JizaiEngine(load_plugins=False)` alone controls engine entry points; it does not replace the UI environment switch.

## 8. Workbench HTTP API

### 8.1 Exact route index

All routes below are authenticated. Parameters of GET routes are query parameters; other routes use JSON unless a DELETE selector is stated. `?` marks optional fields; fields shown are the integration-facing request/response summaries. Write routes require admin credentials; additional arming requirements are stated per route.

| Method / exact path | Request fields | Response fields | Contract |
| --- | --- | --- | --- |
| `GET /api/ui/manifest` | — | `version, engine_mode, auth_role, read_only, plugins_disabled, plugins, themes, popouts, api_routes, default_theme, default_preset` | Registry and role |
| `GET /api/status` | — | `status, slots` | Engine snapshot |
| `GET /api/targets` | — | `targets` | Target directory |
| `GET /api/events` | `topic?` | `hello; system / signal / trainer / daemon` | Bounded SSE; see §9 |
| `GET /api/mystes/pulse` | — | `connected, pulse?; mode=standalone on degradation` | Degrades when companion is absent |
| `POST /api/signal/snapshot` | `pid?, target_id?, log_paths<=4?, roi_hwnd?, roi?, roi_lang?, from_end?, enable_recommended?, top_k=0..20?, duration_ms=0..10000 or duration_sec=0..10?, interval_ms=50..5000?` | `SignalFactPacket snapshot` | Read-only snapshot; source defines signal options |
| `GET /api/signal/sessions` | `id?, include_logs=0\|1` | `sessions or session summary` | Existing sessions |
| `POST /api/signal/sessions` | `pid?, target_id?, log_paths<=4?, roi_hwnd?, roi?, roi_lang?, from_end?, enable_recommended?, top_k=0..20?, poll_interval_ms=250..5000` | `201 session summary` | At most 8 sessions; source options are validated |
| `POST /api/signal/sessions/poll` | `session_id` | `fact / logs` | Manual poll |
| `POST /api/signal/sessions/close` | `session_id` | `session_id, closed` | Close session |
| `DELETE /api/signal/sessions` | `id or body.session_id` | `session_id, closed` | Close session |
| `GET /api/trainer/processes` | `q?, limit=1..200` | `processes, hint?` | Matches process/PID/window; empty list and hint on unavailable backend |
| `GET /api/trainer/slots` | `discover=1?` | `slots, active_watches_count, live_slots?, cdp_targets?` | Slot summaries include capabilities |
| `POST /api/trainer/attach` | `mode=native\|python, pid, slot_id?, app_name?, inspect_only=true?, access_mode=inspect_only?` | `201 slot summary` | Inspect-only; Python slot_id is automatic |
| `POST /api/trainer/detach` | `slot_id or pid` | `detach result` | Exactly one selector; shared-PID guard |
| `POST /api/trainer/scan` | `target, action=first\|next\|reset, mode, value_type, value?, min_value?, max_value?, pattern?, alignment?, writable_only?, tolerance?, max_results=1..200` | `bounded candidates` | Modes/types in §8.1 |
| `POST /api/trainer/inspect` | `target, path or paths<=32` | `target, results, errors` | Per-path errors; 403 propagates |
| `GET /api/trainer/describe` | `target, path=.?` | `structure, entries, rules` | Read-only structure; 400 if unsupported |
| `GET /api/trainer/watches` | `id?, include_history=0\|1` | `watches or watch summary/history` | Last 120 frames |
| `POST /api/trainer/watches` | `target, path or paths<=64, poll_interval_ms=250..5000, label?` | `201 watch summary` | At most 8 watches; one subscriber-gated worker |
| `POST /api/trainer/watches/poll` | `watch_id` | `watch_tick payload` | Manual sample |
| `POST /api/trainer/watches/close` | `watch_id` | `watch_id, closed` | Close watch |
| `DELETE /api/trainer/watches` | `id or body.watch_id` | `watch_id, closed` | Close watch |
| `GET /api/observe/windows` | `q<=200?, limit=1..300, visible_only=0\|1` | `windows, platform_supported` | Read-only windows |
| `POST /api/observe/snapshot` | `hwnd>0, query<=200?, max_nodes=1..2000` | `hwnd, ok, tier, tree or nodes, matched_count, truncated, truncation_reason, error, platform_supported` | At most Tier 2; untrusted_external; no visual fallback |
| `GET /api/observe/cdp` | `ports<=16?, timeout=0.1..1.0` | `targets, platform_supported` | Ports 1..65535; only boolean has_websocket_debugger_url |
| `GET /api/observe/focus` | — | `supported, platform_supported, window` | Read-only foreground window |
| `GET /api/audit/verify` | — | `ok, checked_at, broken_at, broken_hashes, detail_error?` | Broken-chain hashes use 12-character prefixes |
| `GET /api/audit/health` | `top_processes=0\|1?` | `ok, self_health, top_processes?` | Set to 1 to sample other processes |
| `GET /api/audit/backup/status` | `limit=1..200?` | Policy, `snapshots, self_health` | Newest snapshots first |
| `POST /api/audit/backup/config` | One or more of `enabled, min_interval_sec, audit_delta_threshold, backup_on_close, include_signal_corpus, max_snapshots, max_total_mb` | Updated policy and snapshot list | Admin. Automatic backups start disabled |
| `POST /api/audit/backup/run` | `reason?, verify_audit?:bool` | `snapshot, status, snapshots, self_health` | Admin. Verifies the audit chain by default |
| `POST /api/audit/backup/verify` | `snapshot_id` | Verification report with `ok, errors` | Readers can verify a snapshot |
| `POST /api/audit/backup/restore` | `snapshot_id, dry_run?:bool, allow_active_daemon?:bool` | Preflight or restore report | Admin. Defaults to a preview. Only `dry_run=false` replaces the database |
| `GET /api/audit/records` | `limit=1..200, before?, after?, domain?, operation?, ok=0\|1?` | `records, next_before, next_after, has_more, window_limit, window_full, window_start, gap` | Exclusive before/after; 500-row window |
| `GET /api/audit/receipts` | `limit=1..200, before?` | `supported, receipts, cursor/window metadata` | supported=false when unavailable |
| `GET /api/skills/list` | — | `supported, skills` | Signature validity; source=unknown / compiled_at=null |
| `GET /api/audit/overview` | — | `skill_count, candidate_counts, candidates, signal_rules, ooda_loops, audit` | 500-candidate window with counts/window flags |
| `POST /api/trainer/write/arm` | `target` | `arm_token, target, expires_in=60` | Admin; slot may still be inspect-only |
| `POST /api/trainer/write/disarm` | `target?` | `disarmed` | Admin; absent target disarms this workbench |
| `POST /api/trainer/write/toggle-writable` | `target, writable:bool, confirm=slot_id` | `target, inspect_only` | Admin; in-place native-only toggle; no arm required |
| `POST /api/trainer/write/mutate` | `target, path, value, value_type?, dry_run:bool?, expected_rev:int?` | `before, after, rev, diff` | Armed; preview also authorized; conflict 409 |
| `POST /api/trainer/write/undo` | `target` | `state result` | Armed; existing history |
| `POST /api/trainer/write/redo` | `target` | `state result` | Armed; existing history |
| `POST /api/trainer/write/commit` | `target` | `state result` | Armed; clears undo/redo history |
| `POST /api/trainer/write/freeze` | `target, path, value, interval_ms=1..60000` | `rule (includes instance_id)` | Armed; 32 per slot / 128 globally |
| `POST /api/trainer/write/unfreeze` | `target, rule_id` | `state result` | Armed |
| `POST /api/trainer/write/panic` | `{}` | `unfrozen_count, disarmed_count` | Admin, no arm; stops freezes/disarms, does not restore values |
| `GET /api/trainer/write/rules` | `target?` | `rules (with target)` | Reader allowed |
| `GET /api/trainer/write/history` | `target` | `supported, rev?, undo, redo` | Native path/source entries; other slots supported=false |
| `GET /api/trainer/write/jct/files` | — | `files<=200` | exports filenames only |
| `POST /api/trainer/write/jct/export` | `app_name, filename` | `export result (without output_path)` | Admin, no arm; 409 export_exists on existing file |
| `POST /api/trainer/write/jct/import` | `filename, app_name?` | `import result` | Admin, no arm; confined exports file |
| `GET /api/trainer/wal` | `target?, status=pending\|applied\|rolled_back\|rejected\|all, pending_only=0\|1, limit=1..200` | `records, pending_count, window_limit=1000, window_full, has_more` | applied maps to committed; rejected maps to failed |
| `POST /api/trainer/write/recover` | `target?, wal_ids?, dry_run:bool=false` | `dry_run, results, recovered_count, rejected_count` | Admin only; actual recovery armed; see §8.2 |
| `POST /api/scan/session` | `target, mode=unknown\|utf8\|utf16le\|exact\|range\|aob, value?, min_value?, max_value?, value_type?, pattern?, case_sensitive:bool?, alignment?, writable_only?, max_results=1..200` | `candidate_count, candidates, truncated` | Native read-only analysis; actual parameters reach read-only policy |
| `POST /api/scan/filter` | `target, action=next\|reset, mode?, value?, min_value?, max_value?, tolerance?, max_results=1..200` | `candidate_count, candidates, truncated` | Iterative filter/reset |
| `POST /api/scan/pointer-chains` | `target, target_address, max_depth=1..5, max_offset?, max_results=1..100` | `chains, truncated` | Includes resolved_address / value_preview |
| `GET /api/scan/jct/files` | — | `files<=200` | exports filenames |
| `POST /api/scan/jct/rebind-preview` | `target, filename` | `entries: entry_id, status, new_address?, reason` | <=1MiB / 200 entries; preserves scan state, no file writes |
| `GET /api/daemon/status` | — | `mode, mcp_attached, slot_count, recent_changes<=32` | No owner token / home path |
| `POST /api/evidence/export` | `sections, window_ms=1..86400000?, note<=500?` | `JSON attachment: schema_version=1, created_at, host_redacted=true, sections, note, manifest` | Reader allowed; see §8.5 |
| `GET /api/approval/candidates` | `status?` | `candidates<=200 (with payload_diff, validation, diagnostics)` | Candidate states in §3.4 |
| `POST /api/approval/candidates/validate` | `candidate_id` | `candidate` | Admin; no arm required |
| `POST /api/approval/candidates/promote` | `candidate_id, reason, target?` | `candidate, reason` | Armed; CAS / breaker / single atomic audit |
| `POST /api/approval/candidates/reject` | `candidate_id, reason, target?` | `candidate, reason` | Armed; persists reason |
| `GET /api/approval/rules` | — | `rules (breaker_blocked, breaker_hint)` | Parameters redacted |
| `POST /api/approval/rules` | `rule or {rule_id, enabled:bool}` | `rule` | Armed; toggles preserve original template/source_trust |
| `DELETE /api/approval/rules` | `rule_id` | `deleted` | Armed; permanent-breaker rules cannot be deleted |
| `GET /api/approval/ooda` | — | `loops` | Preserves breaker facts before retirement |
| `POST /api/approval/ooda/stop` | `loop_id` | `stopped` | Admin, no arm; no start endpoint |
| `POST /api/trainer/trace/start` | `target, path, max_hits=1..500, duration_s>0..60` | `trace result` | Armed; Python LiveStateSlot / CDP only |
| `POST /api/trainer/trace/stop` | `target` | `trace result` | Armed; stops only this UI session |
| `GET /api/trainer/trace/hits` | `target, after=0..500` | `active, events<=500, next_after, error?` | Only this UI generation's hits |
| `POST /api/trainer/radar/find` | `target, type_name, limit=1..200` | `heap matches` | Armed; Python / CDP |
| `POST /api/trainer/radar/promote` | `target, path, name, confirm=slot_id` | `promotion result` | Armed and confirmed; registers read-only entry |

Trainer's basic `scan` accepts `mode=exact|range|aob|changed|unchanged|increased|decreased`, `value_type=i32|u32|i64|u64|f32|f64|bytes`; first scans allow only exact/range/aob. Non-native slots reject AOB/bytes and next-round range scans. Bytes arrays contain 1..256 integers in 0..255. Attach rejects non-true `inspect_only` or any `access_mode` other than `inspect_only` (`readonly_enforced`). Detach closes associated watches, refuses ambiguous PID selection and protects shared PID resources. Watch values normalize NaN/Infinity to null.

### 8.2 Armed writes and WAL recovery

`X-Jizai-Arm` contains the arm token, bound to the resolved slot ID, actual slot object and 60-second monotonic TTL. Slot replacement invalidates authorization; writes to inspect-only slots return 403 `readonly_slot`. Missing authorization returns 409 `not_armed`, expiration 409 `arm_expired`, another target 403 `arm_target_mismatch`, revision mismatch 409 `rev_conflict`; anti-cheat denial returns 403 `anticheat_blocked`. Primitive type checks reject booleans in integer fields. Arm secrets are returned only by the arm response, never broadcast through SSE.

`mutate/undo/redo/commit` share a per-target 20 operations/second token bucket (capacity 20), returning 429 `rate_limited`; freeze declarations instead enforce 32 rules per slot / 128 globally (`freeze_limit`). Writes reuse policy, receipts, audit and native WAL; anti-cheat denial does not consume the arm. Panic stops freezes and disarms; normal UI shutdown removes only its owned freezes, preserves externally owned rules, and releases its workers. Neither operation silently rolls back values.

JCT file access is confined to `<home>/exports` and safe `.jct.json` basenames; traversal, symlinks/junctions and root escapes are forbidden. Exports never overwrite an existing file. Import/export do not imply arbitrary filesystem access.

WAL records expose `wal_id/target/path/before/after/source/status/created_at/rejected_reason`; pending_count is calculated over the bounded 1000-record window, not the entire database. Sources identify mutate/freeze/history/recovery operations. Native history returns the most recent 128 path/source entries per stack.

Recovery `wal_ids`, when supplied, is a unique list of 1..1000 lowercase 32-hex IDs; unknown IDs return 404 `wal_not_found`, cross-target IDs 403 `arm_target_mismatch`. Dry-run does not require an arm, but still requires admin credentials. Actual recovery requires one authorized target and uses writer → provider → slot locking with object revalidation. Clients submit the IDs they previewed; later unreviewed writes are not added.

Each result reports `eligible/reason`. Partial overlapping selection sets deliberately retain conservative `current_value_mismatch` refusal: current bytes no longer match that record's after-bytes, so recovery must not overwrite an unselected newer write. There is no expansion of the recovery set or safety-gate relaxation. Successful recovery registers its local revisions, emits `trainer:wal_recovered` with counts, and appends `native_wal_recovered` to the audit chain.

### 8.3 Read-only native Scan Lab

Scan Lab requires a native slot (400 `unsupported_slot`) and sends actual request parameters through `CapabilityScope(read_only=True)`. It returns at most 200 candidates, with total `candidate_count/truncated`; UTF modes map to native text scans with case sensitivity control. Pointer results are capped at 100 chains / depth 5 and include `resolved_address/value_preview`. Rebinding accepts only a confined exports file of at most 1 MiB / 200 entries, returns `exact/rebound/ambiguous/unresolved`, preserves the current scan state and writes no bundle.

### 8.4 Trace and heap radar

Only Python `LiveStateSlot` and `CdpVirtualStateSlot` are supported; native slots return 400 `unsupported_slot`. All four POST operations require target-bound arming, including heap discovery. Trace start bounds are 1..500 hits and 0 < duration_s <= 60; existing traces return 409 `trace_in_use`, exhausted per-UI capacity returns 429 `trace_limit` (maximum 8 tracked slots). Hits use a bounded sequence cursor.

Timer callbacks and cleanup act only on this UI generation's session. Python tracer/deadline identity and CDP owner markers are checked; slot replacement and external takeover cannot inherit old authorization. An externally replaced trace returns `trace_replaced` without reading or stopping the external trace. Radar promotion additionally requires typed slot confirmation and policy approval, and registers a read-only address. Frontend timelines fold call frames and aggregate the top 20 call sites.

### 8.5 Evidence attachment

`sections` is a unique nonempty subset of `status/signal/trainer/observe/audit/wal` (maximum 6). Missing providers or the absent Signal plugin cause unavailable sections to be omitted. Signal exports existing session summaries without starting collection; WAL reads at most 200 records, optionally filtered by window_ms.

The server writes no export file: it returns a JSON attachment with `Content-Disposition`. `manifest` maps each included section name to SHA-256 of that section's canonical UTF-8 JSON (`ensure_ascii=False`, sorted keys, compact separators, `allow_nan=False`). Redaction covers absolute paths, usernames, sensitive dictionary keys/values, both actual UI tokens and attached daemon Bearer. The final HTTP exit re-redacts and recomputes hashes; attached responses retain attachment headers. The client revokes its temporary download URL in finally without adding any image-source CSP permission.

### 8.6 Approval, audit consistency and permanent breakers

Candidate status is `pending_review/validated/quarantined/promoted/rejected`. Promote/reject require a nonblank reason of at most 500 characters and arming for all targets inferred from candidate payloads, existing rules and macro steps; an explicit target is used only when the payload has no target. Promotion reuses staging validation, revision CAS, digest/signature checks and the original transaction. Its single `candidate_promoted` audit event includes the sanitized, at-most-500-character `reason`; reject also persists the sanitized reason. Attached forwarding removes the real UI/daemon credentials before persistence.

Rule toggles preserve the original unredacted `param_template/source_trust`; replacing an existing rule authorizes both old and new targets. Enabled declarations undergo policy preflight. Approval stores `blocked_unknown` facts before loop retirement, shares them across workbenches of the same engine and restores audited `ooda_rule_fire` outcome_unknown facts. Editing/deleting/promoting such rules returns 409 `outcome_unknown_blocked`; stopping or retiring a loop does not reset the breaker. No public skill-enable or OODA-start route is provided.

Audit queries use a 500-row window and bounded cursor pages; `before/after` are exclusive and an `after` cursor advances in bounded batches. Gaps/window saturation are explicit. Malformed audit payloads return 409 `audit_payload_not_json` for records, or `detail_error=audit_payload_not_json` for verification. Skills without a compiler return supported=false; missing provenance is source=unknown / compiled_at=null. Sensitive parameters, authorization and cross-field secret echoes are redacted; hashes are shown with 12-character prefixes in the UI.

Common plugin errors include 400 invalid/unknown fields, 403 permission/policy/path/anti-cheat denial, 404 missing slot/watch/file/candidate, 409 conflict/busy, 429 bounded-capacity/rate limits and 503 stopped plugin. In particular: `watch_busy/watch_limit/trainer_stopped`, `trainer_write_stopped`, `path_forbidden`, `invalid_scan`, `invalid_trace_request`, `invalid_approval` retain their route-specific status/error pairs.

### 8.7 Wave 4: CT, launcher, vision, analyzer, signal lab, runs and automation

All routes inherit §7 authentication and Host/Origin gates. **R** permits readers; **A** requires admin. **T** additionally requires the existing target-bound 60-second trainer `X-Jizai-Arm`; **S** requires a separate automation scope token, valid for 60 seconds and consumed by one matching operation. Unknown body fields are rejected. Read-only protects target state; local audits, analysis sessions and explicitly requested exports can persist.

| Exact method / path | Request | Response / access |
| --- | --- | --- |
| `GET /api/ct/tables` | `limit=1..200?` | `tables, limit`; R |
| `GET /api/ct/table` | `app_name` | `table` with entries/groups; R |
| `POST /api/ct/tables` | `app_name, entries<=500?, groups<=500?, version>=1?` | Saved SQLite table; A, no arm |
| `DELETE /api/ct/tables` | `app_name` in body or query | `deleted, app_name`; A |
| `POST /api/ct/bind` | `app_name, target` | `entries` with resolved/value/status; R |
| `POST /api/ct/apply-entry` | `target, action=mutate\|freeze\|unfreeze, path?, value?, value_type?, interval_ms?, rule_id?, dry_run?, expected_rev?` | Original trainer result; A+T, original WAL/audit/freeze limits |
| `GET /api/launcher/cdp/status` | No parameters, reuse only | R sees `state, keepalive_available`. A also sees `connection_id, remaining_s, last_response_age_s, rtt_ms, reason` |
| `POST /api/launcher/cdp/connection` | `action=connect, port` or `action=keepalive, connection_id, hold_s` or `action=disconnect, connection_id` | A, reuse only. Returns status. Stale IDs give 409 and enabling keepalive without its policy gives 503 |
| `POST /api/launcher/cdp/page` | `connection_id, action=cdp_open\|cdp_activate\|cdp_close` | `ok, target_ref?` | A, reuse only. Open accepts `url?, new_window?, background?`. Activate and close require `target_ref` |
| `GET /api/launcher/cdp/targets` | `ports<=16?, timeout=0.1..1?` | R sees local `title, ws_url` without credential queries. Connected A receives `connection_id` and `target_ref, title` per page |
| `POST /api/launcher/cdp/mount` | `slot_id, ws_url, app_name?, root_expr?` or `slot_id, connection_id, target_ref` | A, returns `slot_id, target`. The two binding forms are mutually exclusive |
| `POST /api/launcher/cdp/eval` | `target, expression<=4096, confirm=slot_id` | `result` or bounded truncated preview; A+T |
| `GET /api/launcher/python/processes` | — | Owned `processes`; R |
| `POST /api/launcher/python/start` | `script or module, args<=32?, app_name?, cwd?, root_expr?, wait_timeout=1..15?, confirm=launch` | `launch_id, pid, slot_id, access_mode=inspect_only`; A, at most 4 |
| `POST /api/launcher/python/stop` | `launch_id` | `stopped, launch_id`; A, owned process only |
| `POST /api/launcher/trace/distill` | `target, call_path, name?, app_name?, category?, effect?, summary?` | CT distillation result; A+T |
| `GET /api/vision/anchors` | — | Anchor metadata only; R |
| `POST /api/vision/frame` | `hwnd>0, max_dim=240..960?` | `orig_width, orig_height, width, height, scale_x, scale_y, frame_sha256, encoding=rgba_b64, rgba_base64`; R |
| `POST /api/vision/roi-text` | `hwnd, roi=[x,y,w,h]?, lang<=64?` | `hwnd, roi, text, numbers, first_number`; R, memory OCR only |
| `POST /api/vision/locate` | `hwnd, anchor_id, roi?` | `found, score, threshold, x, y, top_left, size, scale`; R, no input |
| `POST /api/vision/anchors/register` | `hwnd, anchor_id, roi, threshold=0.5..1?, offset=[dx,dy]?` | `anchor`; A, explicit crop at most 512×512 |
| `POST /api/analyzer/scan` | `repo_root, app_name?, max_files=1..150?, save_to_ct:bool?, force_rescan:bool?` | `app_name, saved, cached, summary, entries<=200`; R, save_to_ct requires A |
| `POST /api/analyzer/dig` | `repo_root, goal<=500, top_k=1..10?, max_files=1..150?` | Ranked `slices`, snippets <=4096 bytes; R |
| `GET /api/analyzer/adapters` | — | `adapters, files<=100`; R |
| `POST /api/analyzer/adapters/emit` | `kind, app_name, port=0..65535?` | `filename, kind, preview<=120 lines, integration`; A, 409 on existing file |
| `POST /api/signal-lab/audit` | `corpus_dir?` | `ok, schema_valid, clean_room_valid, episode_count, total_bytes, total_lines, errors<=200`; R |
| `POST /api/signal-lab/bench` | `corpus_dir?, settle_tolerance_ms=50..2000?, budget_ms=200..10000?` | `report, episodes<=200`; R, single flight, 409 when busy |
| `POST /api/signal-lab/ingest` | Episode metadata + `log_path, max_lines=1..2000?, long_lived:bool?` | `episode`; A, confined UTF-8 text log |
| `POST /api/signal-lab/record` | Episode metadata + `argv[1..16], confirm=record, timeout_sec=1..30?, sample_interval_ms=50..1000?` | 202 `job_id, status`; A, at most 2 active jobs |
| `GET /api/signal-lab/jobs` | `job_id?` | `jobs` or `job`, status/elapsed/result/error; R, at most 32 retained |
| `POST /api/signal-lab/jobs/cancel` | `job_id` | `job`; A, cancellation reaps owned recording |
| `GET /api/runs/list` | `limit=1..200?` | Redacted `runs, limit`; R |
| `GET /api/runs/detail` | `run_id` | `run, handoffs`; R, log_tail <=8192 bytes / signal_sketch <=512 bytes |
| `POST /api/runs/respond` | `run_id, decision_id, expected_revision>=1, answer<=2000` | Applied/already_applied response; A, 409 on stale revision |
| `POST /api/runs/start-demo` | `confirm=start_demo, cwd?, run_id?` | 201 `run_id, state`; A, at most 2 active owned demos |
| `POST /api/runs/cancel` | `run_id` | `run_id, state`; A, 409 if not UI-owned |
| `POST /api/automation/arm` | `scope_key=demo\|skills\|ooda\|act:<target>\|disarm` | `arm_token, scope_key, expires_in=60` or `armed=false`; A |
| `GET /api/automation/skills/status` | — | `skills` with `blocked_unknown`; R |
| `POST /api/automation/demo/record-click` | `session_id, hwnd, x, y, button?, label?` | `sample`; A+S(demo) |
| `POST /api/automation/demo/compile` | `session_id, name, domain?, trigger_pattern, prefer_uia_invoke:bool?, stage_candidate?` | `candidate_id, skill_id, name, status=pending_review, next_panel=approval`; A+S(demo), always quarantined |
| `POST /api/automation/skills/toggle` | `skill_id, enabled:bool, reason<=500` | `skill_id, enabled, reason`; A+S(skills), permanent unknown-outcome blocker |
| `POST /api/automation/ooda/start` | `loop_id, session_id, interval_sec=1..300?, max_steps=1..50?, allow_patch_persist=false?` | Owned observation loop; A+S(ooda) |
| `POST /api/automation/ooda/step` | `session_id, allow_patch_persist=false?` | OODA step outcome; A+S(ooda) |
| `POST /api/automation/act` | `domain, operation, target, params?, max_tier=0..3?, reason, confirm=domain:operation:target` | `receipt`; A+S(act:target), policy-denied 403 includes receipt |

CT entries use `entry_id, path, alias?, group?, value_type?`; duplicate IDs/groups and malformed paths/types are rejected. CT apply delegates to the original trainer route and retains its authorization, WAL and ownership checks. Launcher accepts only loopback `ws://`, confines scripts/cwd to engine home, never replaces an existing target, and checks session/slot identity before evaluation. Stop hooks terminate only UI-owned launches.

Vision base64 is a JSON transport encoding, never a data URL. The browser decodes bounded RGBA into `ImageData` and calls `putImageData`; no image URL, CSP expansion or inline style is needed. Whole frames remain in memory and are cleared on target switch/unmount; neither frames nor RGBA payloads enter disk, audit records or evidence attachments. Frame audit contains only dimensions, HWND and a 12-character hash. Only explicitly registered <=512×512 anchor crops persist. Memory OCR is required; Wave 5 supplies a memory-only WinRT backend. Disk backends return 503 `ocr_requires_memory_backend`; see §8.8. `JIZAIHOU_DISABLE_VISION=1` makes vision handlers return 404, including for readers.

Analyzer rejects system/private directories, traversal and symlink/junction trees. Adapter outputs stay in `home/exports/adapters`, never overwrite files, and preserve existing license boundaries. Signal Lab paths stay within engine home without links/traversal; episode metadata is `episode_id, tier=A|B|C, track, software, log_format, expected_phase?`. Output stays in `signal_lab_corpus`. Jobs are bounded/cancellable; shutdown waits for owned workers and processes. Bench uses `BaselineStubDetector`; results describe that detector.

Runs reads never recover another owner's snapshots. Demo cwd must be an empty child of engine home. Responses use revision CAS; cancellation/shutdown affect only UI-owned runners. Automation tokens are independent of trainer tokens: wrong scope returns 403; missing/expired tokens return 409. Act tokens bind target identity and HWND/PID/slot/endpoint/ws_url; parameter overrides and matched macros are rejected. OODA is Tier 0 read-only, one flight, at most 50 iterations/60 seconds with advisor budgets, and never persists patches. Unknown outcomes remain permanently blocked across live and durable history. All actions still traverse engine policy/live guards.

### 8.8 Wave 5: complete controls, scoped writes and memory-only OCR

Wave 5 retains 15 navigation panels, 18 optional plugins and the exact §7 CSP. The table covers the **21 routes** added in Wave 5. For the current route list, read `api_routes` from `GET /api/ui/manifest`. The existing §8.1/§8.7 routes remain available; the extensions in this section describe their current contracts. **R**, **A**, **T** and **S** retain the meanings in §8.7. Every privileged route rejects `read_only_token` with 403 before dispatch. Conditional routes enforce admin inside the handler before mounting or writing.

| Exact method / path | Request | Response / access |
| --- | --- | --- |
| `POST /api/targets/register` | `target_id?, kind?, app_name?, slot_id?, pid?, hwnd?, endpoint?, ws_url?, signal_session_id?, metadata?` | `target`; A; endpoints must be loopback, credentials/query/fragment forbidden; response omits metadata/endpoints |
| `POST /api/targets/close` | `target_id, confirm=true or target_id` | Close result; A; shared resource ownership retained; target ID only in audit/event |
| `POST /api/trainer/watch-diff` | `target or endpoint, paths[1..64], baseline?:object, sample_delay_sec=0..10?, auth_token?` | `current, changes, changed_count`; R; endpoint validated as loopback, credential redacted |
| `POST /api/trainer/write/watch` | `target, watch_path, op=eq\|ne\|lt\|le\|gt\|ge, threshold, action_path?, action_value?, action_command?, action_args?:object, interval_ms=1..60000?, cooldown_sec=0..86400?, max_triggers?, rule_id?` | Original `state_watch` result; A+T; max 32 per target / 128 total, 20/s bucket shared with value/history writes |
| `POST /api/trainer/write/unwatch` | `target, rule_id` | Original `state_unwatch` result; A+T |
| `POST /api/scan/heap-find` | `target or endpoint, class_name, module_prefix?, attr_names<=64?, constructor_expr?, mount_prefix?, max_results=1..200?, auth_token?, confirm?` | Heap discovery result; R for empty mount_prefix; nonempty prefix requires A and `confirm=mount_heap`; engine policy still applies |
| `GET /api/vision/watch` | — | Bounded job summaries without rule text/results; R |
| `POST /api/vision/arm` | `hwnd` | `hwnd, arm_token, expires_in=60`; A; window-bound token |
| `POST /api/vision/act` | Visual rule fields + `hwnd, confirm=true, wait_timeout_sec=0..15?` | `ok, intent_id, channel_used, pre_guard_passed, error`; A; one-shot vision arm, `visual_rule` scope |
| `POST /api/vision/watch/start` | Visual rule fields + `hwnd, job_id, interval_sec=0.1..3600?, max_runs?, confirm=true` | Action receipt summary; A; one-shot vision arm, `anchor_watch` scope |
| `POST /api/vision/watch/cancel` | `hwnd, job_id, confirm=true` | Action receipt summary; A; one-shot arm and matching job HWND |
| `POST /api/automation/skill/compile` | `name, domain, trigger_pattern, receipts<=100, input_schema?, steps_override?, stage_candidate=true?, confirm=skill/compile` | `skill_id, candidate_id, status, next_panel`; A+S(skills); nonempty receipts or override required |
| `POST /api/automation/macro/compile` | `name, domain, trigger_pattern, intents[1..100], input_schema?, stage_candidate=true?, confirm=macro/compile` | Same compilation summary; A+S(skills) |
| `POST /api/automation/candidates/stage` | `kind=policy_patch\|skill, payload, target_id?, source_kind?, source_id?, confirm=candidates/stage` | `candidate_id, status=pending_review, next_panel=approval`; A+S(skills) |
| `POST /api/observe/arm` | `scope_key=uia-act\|com-probe\|disarm` | `arm_token, scope_key, expires_in=60` or `armed=false`; A; independent one-shot token |
| `POST /api/observe/uia-act` | `hwnd, node_id or query, operation=invoke\|set_value, value?:string<=4096\|bool, confirm=uia:operation:hwnd` | `receipt`. Requires A and a matching observe arm. Limited to UIA. Rejects matched macros. |
| `POST /api/observe/com-probe` | `prog_id, member, action=get\|describe\|inspect\|invoke\|set, args<=16?, value?, confirm=com:action:prog_id:member` | `receipt`; A + matching observe arm; COM identifier validation and existing driver allowlist |
| `POST /api/signal-lab/extract` | `text<=8192, template<=4096` | Extracted template slots; R |
| `POST /api/signal-lab/collect` | `tier=a\|b\|c, corpus_dir?, fast?:bool, source_dir?, datasets?, ingest_specs<=20?, download=false?, confirm_download=false?, timeout_sec=1..20?, confirm=collect-<tier>` | 202 `job_id, status`; A; 2 active jobs / 32 retained, overlapping corpus exclusion, cancellable |
| `POST /api/runs/start-profile` | `cwd, profile_file, frozen_root, run_id?, confirm=start_profile` | 201 `run_id, state`; A; all paths confined to home, no traversal/ADS/links/junctions; existing validated profile, 2 owned active runs |
| `POST /api/runs/watch` | `endpoint, run_id, auth_token?, after_epoch?, after_seq>=0?, max_events=1..200?` | `events, epoch, seq`; R; loopback JRP only, no query string; bounded pull, epoch resync, token/path redaction |

**UIA snapshots.** Call `jizai_observe` with a positive `hwnd`, optional `query` and optional positive `max_nodes` (default 40). A query ranks results. A successful snapshot can contain unrelated nodes even when `matched_count` is zero. A match means that the name, value, role or node ID contains the query or any of its words, ignoring case. The count excludes filtered containers and small nodes, precedes the output cap, and is zero for a blank query.

Check `output.truncated` and `output.truncation_reason` before concluding a control is absent. Partial snapshots report the first applicable reason in priority order — `collection_timeout`, `collection_max_nodes`, `collection_max_depth`, `max_nodes`. The last one is the output limit. Increasing it cannot extend the collection budget. A complete snapshot has a null reason. The workbench also reports `web_max_depth` for its nesting limit and `upstream` when an older driver only signals truncation.

For desktop `jizai_act`, put the handle in `params.hwnd`. For `invoke` and `set_value`, use a fresh `params.node_id` or a unique `params.query`. A `target` equal to the window handle does not select a control. Use `params.query` to search for that number explicitly. Desktop click offsets are physical pixels relative to the top left of the window. `type_text`, `key_press` and `hotkey` take `text`, `key` and `hotkey` respectively.

**UIA switches.** On Windows, `jizai_observe` reports `Toggle` in `patterns` and a separate `toggle_state` of `on`, `off` or `indeterminate`. Use the same session's `node_id` with `jizai_act`, domain `desktop`, operation `set_value` and params `{"hwnd":123,"node_id":"<id>","value":false}` to turn a switch off. Use JSON `true` to turn it on. Strings remain text. The driver rechecks the live state, skips a match, refuses an indeterminate state, and calls Toggle at most once. Check `post_diff.before`, `after` and `changed` on success. If readback cannot confirm the change, the result is `outcome_unknown` with no retry or mouse fallback. Observe again before deciding what to do.

`trainer/attach` additionally accepts `mode=jrp` with `endpoint, target_id, auth_token?`. Native/Python/JRP attachments remain inspect-only by default. Writable attachment needs admin, `inspect_only=false` or `access_mode=mutable|read_write`, `allow_read_write=true`, and `confirm=enable_read_write`. A JRP handshake and target identity bind the server-side credential; the browser receives no auth token. `launcher/python/start` uses the same opt-in with `read_write_confirm=enable_read_write` in addition to `confirm=launch`; mutable launches generate their credential server-side. Stop/detach check owned process and binding identities. `trainer/write/commit` already existed; Wave 5 adds its frontend control and retains A+T authorization.

Trainer scans and Scan Lab sessions expose `unknown`, `utf8`, `utf16le`, `case_sensitive`, `alignment`, `writable_only`, numeric type selection and bounded exact/range rescans. Native-only modes fail on unsupported slots. JCT export adds `author, notes`; import adds `rebind_repo` or local `rebind_slot` (mutually exclusive), `min_confidence=0..1` and `save:bool`. Export files stay under `home/exports`, never overwrite and reject links; rebind repositories stay under home. `trainer/write/rules` retains `rules` as the freeze-list alias and adds `freezes, watches`. Owned watches are released on detach/panic/stop; unrelated rules remain intact. CT controls expose the existing full `apply-entry` contract, including `value_type, interval_ms, rule_id, dry_run, expected_rev`; dispatch still delegates to the original trainer authorization/WAL/audit path.

Visual rule fields are `require_anchors, forbid_anchors` (at most 64 each), `target_anchor?, button, double:bool, hotkey, type_text<=4096, max_drift_px=0..4096, require_foreground:bool, min_idle_sec=0..60, scales[1..16]` (each 0.1..4). Wait time is capped at 15 seconds. Anchor offsets are signed integer pairs and survive registration/reload/locate/rule use. Vision arm headers must occur exactly once. Watch shutdown joins only this workbench's owned runtime identities. Audit contains HWND/operation and bounded metadata, never rule text, OCR text or pixels.

`WinRtOcrBackend.supports_in_memory=True` and `requires_temp_file=False`: PNG bytes travel as JSON/base64 over stdin to hidden, noninteractive PowerShell (`shell=False`); WinRT uses `InMemoryRandomAccessStream`, `DataWriter` and `BitmapDecoder`. Writer, bitmap and stream are disposed in `finally`; no PNG path, temporary image file or file-based fallback exists. `roi-text` requires explicit memory-backend capabilities and rejects a disk backend with 503 `ocr_requires_memory_backend`. Complete frames and OCR images stay in memory; only explicitly registered bounded anchor crops persist. Subprocess failures expose a return code, never stderr or the image payload. Canvas/CSP, audit and evidence boundaries remain unchanged.

Compilation defaults to quarantine (`pending_review`, Approval); `stage_candidate=false` explicitly saves a compiled skill and still requires skills arming/confirmation. Seven-domain single-step act supports desktop/UIA/visual/CDP/trainer/JRP/COM operations through the existing engine policy, tier ceiling and live guard; `expect` retries, macro matches and target-binding overrides are rejected. Observe actions use a separate arm and bounded COM member/argument validation. Signal A uses fixed commands or explicit confined logs; B defaults to local official-dataset files, with download requiring two explicit booleans; C uses built-in controlled targets. Worker errors expose the exception type only. Targets publish `targets` events (`target_id, kind=registered|closed`) without credentials; clients refresh the target snapshot. Profiles never accept command argv from the HTTP body; commands come from the validated home-local profile.

#### Persistent JRP run subscriptions

With the optional `connection_keepalive` policy, use `jizai run watch --endpoint <loopback> --run-id <run> --hold-s 3600`. The positive duration sets a fixed deadline. The CLI reads `JIZAIHOU_JRP_TOKEN` and uses one socket for `jrp.snapshot`, `jrp.listen` and read-only `jrp.handshake` probes. The reader correlates JSON-RPC replies by request ID and queues `jrp.event` notifications separately. Omitting the flag retains the original listener. An explicit hold fails before connecting if the policy is missing.

The Runs panel registers two admin-only routes when the policy is available at startup. Endpoints are loopback only. Query strings are rejected. The original bounded `POST /api/runs/watch` remains available to readers.

| Route | Operation | Behavior |
| --- | --- | --- |
| `GET /api/runs/connection` | No arguments | Local status only. Adds `run_id` while connected. After a source disconnects, unread events add `run_id` and `pending_connection_id` to the closed state |
| `POST /api/runs/connection` | `action=connect, endpoint, run_id, hold_s, auth_token?, after_epoch?, after_seq?` | Explicitly opens one subscription per workbench. Returns `connection_id`, status and initial events |
| Same POST | `action=events, connection_id` | Returns up to 100 events per pull. Overflow beyond 128 queued events requests resync. After disconnect, pass `pending_connection_id` as `connection_id` to drain the unread queue once. The field disappears when the queue is empty or a new subscription replaces it |
| Same POST | `action=keepalive, connection_id, hold_s` or `action=disconnect, connection_id` | Zero restores the 300-second idle limit. Disconnect ends observation and leaves the run alone. Stale IDs give 409 |

See the [shared connection manager and adapter contract](docs/connection_keepalive.md).

### 8.9 Wave 6: browser discovery and user-assisted focus

By default, CDP discovery still prefers `/json/list`. If it fails or is empty, `CdpPortScanner.scan()` and `engine.discover_cdp_targets()` accept `devtools_active_port`; otherwise the host checks the standard Chrome, Edge and Chromium directories under `LOCALAPPDATA`, then the local absolute directories in `JIZAIHOU_CDP_USER_DATA_DIRS` in order. Separate directories with the platform path separator (a semicolon on Windows). Only `DevToolsActivePort` is read in each directory. An invalid candidate does not hide other browsers. An explicit file is always used on its own. The local file is read at most 4097 bytes and rejected above 4096 bytes; its port must match the scanned port and its browser path must be `/devtools/browser/<id>`. A loopback `PersistentCdpSession` calls `Target.getTargets`; ordinary target records retain `id/type/title/url/webSocketDebuggerUrl/host/port`, adding `discovery="browser_ws"`. Page endpoints use `/devtools/page/<targetId>` and support the existing virtual-slot mount. Diagnostic records have `reason_code=cdp_active_port_invalid|cdp_browser_ws_refused` and `host_hint`; they are not mountable targets. Launcher returns them separately as `diagnostics`. Browser debugging consent must be granted by the user; discovery never clicks or bypasses a prompt.

For `click`, `type_text`, `key_press` and `hotkey`, a positive `params.await_user_focus_ms` waits passively. The input operation leaves other windows in the foreground and minimized targets minimized. Use the explicit `window_focus` operation to request foreground and restore a minimized target. `window_restore` is also available for an explicit restore.

The budget is an integer from 0 to 30000 ms. Booleans are rejected. Zero, the default, checks for 350 ms of idle time immediately. A positive budget covers both foreground and at least 800 ms of idle time, polling at most every 100 ms. Losing foreground while waiting for idle stops the action. For authorized uninterrupted input, `ignore_human_yield=true` skips only the idle checks. It can interfere with the user's mouse. Foreground checks, cancellation, the corner stop and window identity and geometry checks still apply to foreground input. `speculative_batch` rejects this option.

Inspect `post_diff.waited_ms` and `phase` (`focus`, `idle`, `ready`, `guards`). Focus refusals include `needs_user_focus`, `hwnd`, `reason_code` and `host_hint`. A timeout reports `foreground_lock` or `human_input_active`. MCP and workbench automation use the same parameters.

If the final guard checks exhaust the budget, the receipt reports `phase="guards"` and refuses dispatch. Other final guard rejections retain their existing receipt format. The existing tier-sorted router already tries supported CDP operations before Tier 3. Desktop physical coordinates are not translated automatically into CDP CSS viewport coordinates; callers use the supported CDP operation and binding explicitly.

#### Explicit browser approval and optional keepalive

With `--cdp-reuse`, discovery uses HTTP and local endpoint validation only. A browser requiring approval yields `cdp_connect_required`. Status reads never run discovery. The standalone workbench with all built-ins enabled has 139 method/path pairs in its base configuration. CDP reuse adds three routes and persistent JRP subscriptions add two. Check `api_routes` in `GET /api/ui/manifest` for the active set.

1. Full MCP calls `jizai_trainer_attach(action="cdp_connect", port=...)` to obtain `pending` and a `connection_id`. If the target browser prompts for debugging approval, allow up to 60 seconds for the user to confirm. Check `jizai_cdp_targets(status_only=true)`. After refusal, cancellation or timeout the user must explicitly reconnect.
2. Once `connected`, choose a page with `jizai_cdp_targets(connection_id=...)`, then call `jizai_trainer_attach(action="mount_cdp", connection_id=..., target_ref=..., slot_id=...)`. Use the slot with `jizai_state_inspect(target=..., path=...)`, `jizai_cdp_eval(slot_id=..., expression=...)` or supported page actions in the same task. The existing direct `ws_url` form remains independent. Launcher evaluation still requires arming and typed slot confirmation.
3. The ordinary idle limit is 300 seconds. The optional `connection_keepalive` plugin registers `connection.keepalive.plan`. Set a fixed deadline with `jizai_trainer_attach(action="cdp_keepalive", connection_id=..., hold_s=3600)`. Zero restores ordinary idle expiry. After 30 quiet seconds the host sends a Ping. Five seconds without a matching Pong puts the connection in `suspect` and suspends actions. One recheck follows after five seconds. Busy connections defer probes. Status reads and probes never extend the deadline.
4. Cancel or close with `jizai_trainer_attach(action="cdp_disconnect", connection_id=...)`. A Close frame, EOF, failed recheck or expiry moves the connection to `closed` and invalidates the old bindings. Actions with unknown results are never replayed. See the [operator guide](docs/launcher_cdp_session_reuse.md) for setup, rollback and simulated measurements.

An explicit reconnect by the same task to the same browser instance can reuse a browser-issued debugging grant. Grants stay in memory and never appear in tool arguments or replies. Standalone full MCP processes on Windows may opt into [connection sharing within one desktop client](docs/launcher_cdp_session_reuse.md) using the host environment variable `JIZAIHOU_CDP_SHARE_KEY`. Each window still connects explicitly and retains its own connection ID, page references, slots and hold duration. The last release closes the browser socket.

## 9. Frontend Context, Themes & SSE

Navigation uses native collapsible groups: observation (`overview`, `signal`, `signal_lab`, `observe`), modification/analysis (`trainer`, `ct_table`, `scan_lab`, `trainer_trace`, `analyzer`), vision/runs (`runs`, `vision`, `launcher`), and audit/automation (`audit`, `approval`, `automation`). Each group preserves panel order; external panels appear in a separate extension group. Selecting a panel through the palette opens its group and updates the sole `aria-current=page` button. At 390px navigation becomes a two-column block above the workbench; wide tables scroll locally. Read-only rendering also hides disabled analyzer export/save controls and CT freeze inputs.

`ctx` exposes `api`, `subscribeSSE`, `target`, `theme`, `openPopout`, `registerPanel`, `registerPopout`, `registerTheme`, `registerTopbarWidget`, `registerCommand`, `kit` and `manifest`. `registerCommand(id,{title,group,hotkey?,run,when?,confirm?})` validates atomically and returns a disposer; duplicate shortcuts warn and preserve the first registration, and failed plugin activation rolls back command/shortcut slots.

Ctrl+K / Ctrl+P open the palette, fuzzy subsequence matching returns at most 100 commands, arrows/Enter/Escape navigate and closing restores focus. Editable inputs are not hijacked. Panel/popout/target/theme/quiet commands are built in. Trainer recover/panic/lock-readonly commands require admin and an active writer; PANIC requires a second confirmation and read-only locking supplies the resolved slot confirmation. `ctx.kit` provides a table capped at 200 rows, badges, folded JSON trees, status/confirmation controls and user-initiated hash copying. It creates text nodes, never interprets supplied markup.

`mystes-pack` reuses four existing preset IDs: `moss-tactical`, `endfield-paper`, `monet-linen`, `phantom-crimson`. The fourth shipped ID is phantom-crimson, not phantom-noir; no new preset or alias is introduced. CSS token palettes remain authoritative. `bare-default` remains available. `shinobu_studio_preset` and `shinobu_studio_quiet` persist preset/quiet; `jizai_workbench_theme` stores theme ID. Themes/targets synchronize through BroadcastChannel and storage events. Quiet and prefers-reduced-motion disable motion. Dense write internals and Scan Lab pointer/rebind controls are folded; bounded tables scroll locally on narrow screens.

API tokens arrive in the URL fragment, move into sessionStorage, and are immediately removed with history.replaceState. SSE uses authenticated fetch to `GET /api/events?topic=...`; the initial `hello` contains a workbench snapshot, then named topic events contain JSON. Subscriber queues hold 64 frames (oldest dropped on overflow); idle streams send a heartbeat every 10 seconds. Clients must refresh snapshots after gaps; there is no durable replay guarantee.

| Topic / kind | Key payload fields |
| --- | --- |
| `hello` / every subscription | Workbench snapshot; `system` is a subscription topic, not a periodic built-in publisher |
| `signal` / `fact`, `log`, `session_closed` | session_id, ts; fact / line as applicable |
| `trainer` / `watch_tick` | watch_id, target, ts, sequence, changed_count, changes, current |
| `trainer` / `watch_closed`, `watch_error`, `slot_detached` | watch_id/error or slot_id |
| `trainer` / `armed`, `panic`, `wal_recovered` | target/expires_in; unfrozen_count/disarmed_count; recovered_count/rejected_count |
| `trainer` / `trace_stopped`, `trace_error` | target; trace_error additionally includes error |
| `daemon` and `trainer` / `slot_attached`, `slot_detached`, `rev_bumped` | slot_id; rev_bumped adds current_rev and conflict_source |
| `daemon` / `connection_error` | error type |

In shared modes, a 250ms worker observes cached slot revisions; standalone does not start this worker. `recent_changes` retains 32 entries. `rev_bumped.conflict_source=workbench|external` uses actual write receipts and freeze-rule instances with bounded revision history. `FreezeRule` output includes `instance_id` to distinguish a new external rule reusing the same rule_id. Mixed local/external revisions remain external, and attached clients forward owner classification rather than reclassifying. Existing freezer audit field sets/counts do not change.

`ctx.subscribeSSE` reconnects after network loss, service restart or EOF, with delays 500/1000/2000/4000/5000ms (cap 5000); a successful connection resets backoff and clears its disconnect notice. HTTP 401/403, disposer invocation and pagehide abort and clear reconnect timers. Fresh hello/events resume after reconnection without reloading the page.

## 10. Verification Baseline

Wave 6 main passes 975 tests in each plugin mode with zero `ResourceWarning`. Signal audit validates 73 episodes (schema and clean-room valid); the joint benchmark reports `within_budget=true`. Focus tests inject input/window probes and a virtual clock; discovery tests use a loopback fake browser WS and verify virtual-slot mounting. Headless Chrome passes four presets × 15 panels × 1280/900px (120 cases), plus bare/read-only checks (60): no page overflow, anchor/OCR overlap or console/page/CSP errors; ledger counts match and mock input events remain empty. Existing assertions, tool counts, CSP and frozen paths remain unchanged.

Wave 5 assembly runs `python -B -W error::ResourceWarning -m unittest discover -s tests -v` separately with `JIZAIHOU_DISABLE_PLUGINS=0` and `=1`, plus `python -B -m jizaihou.cli signal audit` (ok/schema_valid/clean_room_valid must all be true). Both modes discover 959 tests; the current count is recorded in `AGENTS.md`. Tests inject mock backends and never send real host mouse/keyboard input or capture host windows. T01's 11 armed-write black-box contracts remain authoritative. Wave 5 headless Chrome checks cover all 15 panels × four shipped presets (60 combinations), every Wave 5 capability through its frontend controls and authenticated endpoints, reader 403 gates, strict CSP and resource cleanup. Wave 4 additionally covered 1440/390px, quiet/reduced-motion, timers, favicon and SSE restart recovery.
