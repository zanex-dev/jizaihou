# Jizaihou (自在法) — Integration Protocol & Architecture Contract (`v0.9.0`)

<p align="center">
  <strong>English</strong> · <a href="PROTOCOL_ZH.md">简体中文</a> · <a href="README.md">README</a> · <a href="README_ZH.md">README (中文)</a> · <a href="docs/JRP_SPEC.md">JRP/1.1 Spec (MIT)</a> · <a href="AGENTS.md">Architecture Map</a> · <a href="CHANGELOG.md">Changelog</a> · <a href="LICENSE">License</a>
</p>

> **Contract Baseline**: `jizaihou` **`v0.9.0`** · **Author**: [`zanex-dev`](https://github.com/zanex-dev) · **Repo**: [`zanex-dev/jizaihou`](https://github.com/zanex-dev/jizaihou) · **Runtime**: Python `>=3.15` (`dependencies = []`) · **CLI**: `jizai`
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
| `JIZAIHOU_HOME` | Directory path (default `~/.jizaihou`) | Stores `jizaihou.db`, `anchors/`, `signal_corpus/`, and discovery records. Explicit `home=` argument takes precedence. |
| `JIZAIHOU_DISABLE_PLUGINS` | Truthy: `1`, `true`, `yes`, `on` (case-insensitive) | Disables automatic `entry_points("jizaihou.plugins")` discovery in `JizaiKernel`, running in **pure bare-kernel mode**. |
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

### 2.2 Known Long-Tail Issues & Unresolved Limitations (`v0.9.0`)

Integrators **must** account for the following verified real-world limitations in `v0.9.0`:

| # | Area | Verified Behavior / Limitation | Required Integrator Handling |
| --- | --- | --- | --- |
| 1 | **Bare-Kernel OODA Advisor** | `engine.escalation_advisor` defaults to `None` in bare-kernel mode. | Mount an `EscalationAdvisor` via `kernel.providers.register("escalation_advisor", ..., priority<1000)` or a `jizaihou.plugins` entry point before expecting LLM escalation decisions. |
| 2 | **Non-Win32 / Headless Graphics** | On non-Win32 platforms (or when no custom backend is injected), `capture_backend`, `input_backend`, `roi_reader`, and `visual_runner` degrade to `None`; `VisionRoiSignalSource` transitions to `status="degraded"` on capture failure. | Inject mock/custom backends for headless testing (`MockWindowCanvasBackend`), or restrict non-Win32 deployments to Tier 0 (`JRP/1.1` / `.CT` / CLI) + Tier 1 (`CDP`) + PID/Log signals. |
| 3 | **Permanent `outcome_unknown` Breaker** | When an executed rule returns `post_diff["execution_state"] == "outcome_unknown"`, `SignalRuleTrigger` permanently trips `(target_id, rule_id)` into `breaker_state="blocked_unknown"` (`skipped_reason="outcome_unknown_blocked"`). | **Never auto-retry.** Manually verify external state, then explicitly reset by updating the rule's action definition (`update_rules`) or recreating the trigger/controller. |
| 4 | **PID Probe Degradation & Monotonic Clock** | When `PidAttachSource` reports critical degradation (`identity_unavailable`, `process_unavailable_or_access_denied`, or `pid_identity_changed`), `LiveSignalSession.poll()` conservatively converts `SETTLED_DONE` into `STALLED_DRIFT` (clearing `settled_at_ms`). Direct `SignalStreamKernel.feed()` rejects out-of-order `ts_ms` with `ValueError`. | Ensure custom `SignalSourceProtocol` implementations emit monotonic non-decreasing `ts_ms` (note `LiveSignalSession` clamps to `max(self._ts_ms, event.ts_ms)` before feeding), and monitor `packet.capabilities` for degraded PID probes. |
| 5 | **Frozen Signal Kernel & Log Enum Split** | `jizaihou/signal/kernel.py` (`111` lines) and `contracts.py` (`59` lines) are permanently frozen; default `templates.py` protects bounded uppercase enum tokens (`cardinality < 6` or `entropy < 2.25` bits), causing minor recall splits on 2/15 Loghub datasets (`Android`, `Hadoop`, see [docs/signal_v2_validation.md](docs/signal_v2_validation.md)). | Build all v2+ signal customizations strictly via `SignalComponentRegistry` 4 slots or outer wrappers—never edit `signal/kernel.py`. |
| 6 | **Controlled CLI Scope & Default Macro Key** | `jizai run exec` (`ControlledRunProfile`) supports static non-interactive argv (`shell=False`, `stdin=DEVNULL`, `attempt=1`), records untracked files by name only, and defers interactive PTY forwarding; `JizaishikiCompiler` defaults to a public `integrity_only` HMAC key. | Do not use `jizai run exec` for interactive TTY sessions; for authenticated macros, set `JIZAIHOU_MACRO_HMAC_SECRET` and pass `require_custom_secret=True`. |
| 7 | **Cross-Repo Bridge Hook Mismatches** | `JizaiShinobuPlugin.register_hooks()` calls `hook_bus.register("pulse", ...)` whereas `shinobu-public` `HookBus` only exposes `.on()`, never emits `"pulse"`, and `JizaiShinobuPlugin` does not subscribe to `before_turn`. Likewise, `RasenEngine` does not auto-emit `rasen.sandbox.attach`, and `JizaiEngine` does not auto-emit `jizai.playbook.updated` / `jizai.skill.suspended`. | In multi-kernel assemblies, explicitly call `plugin.attach(sandbox)` / `inject_trailing_copilot_context()` or have the orchestrator bridge/emit these cross-repo events rather than relying on silent `pulse` registration. |

### 2.3 Reserved V2 `Filter / Denoiser` Extension Slots (Zero V1 Code Changes)

In `v0.9.0`, all three V2 `Filter / Denoiser` hooks operate as **identity pass-throughs** with **zero code modifications** and **zero edits to frozen `jizaihou/signal/kernel.py`**:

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
| **SQLite Hub (`jizaihou/core/storage.py`)** | `SCHEMA_VERSION = "1"` | WAL mode (`synchronous=NORMAL`, `foreign_keys=ON`, `busy_timeout=5000`); **`11` tables**: `meta`, `action_receipts`, `compiled_skills`, `audit_events`, `audit_meta`, `trainer_tables`, `skill_runtime_state`, `signal_trigger_rules`, `automation_candidates`, `cli_runs`, `cli_handoffs`. |
| **SemVer Policy** | `0.9.0` (SemVer 2.0.0) | `0.x` preserves slot names, `JRP/1.1` error codes, `JCT 1.0`, and SQLite schema `1` backward compatibility; `jizaihou/signal/kernel.py` remains permanently frozen. |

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
| **Unified CLI** | `jizai <subcommand>` (`jizaihou.cli:main`) | 12 command groups: `status`, `windows`, `act`, `run`, `trainer`, `cdp`, `uia`, `anchor`, `signal`, `skills`, `audit`, `mcp`. |

### 4.2 Fault & Degradation Matrix

| Fault / Condition | Kernel / Engine Behavior | Recovery Path |
| --- | --- | --- |
| Plugin raises inside `setup(ctx)` | Atomic slot rollback (`_cleanup_plugin_slots`), `PluginLoadRecord(status="failed")`; other plugins and core unaffected. | Inspect `engine.status()["plugin_records"]`; fix or block via `JIZAIHOU_DISABLED_PLUGINS`. |
| Hook handler raises during `before_act` / `after_act` | Captured into `HookEmitResult.errors` and logged; execution continues uninterrupted. | Inspect logs or hook return results; unregister faulty plugin. |
| `escalation_advisor` absent (`None`) or throws / times out | OODA records error, applies exponential backoff (`1s`→`60s`), keeps 0-token local trigger rules running; late/stale decisions are discarded. | Mount/fix advisor provider or adjust budgets via `engine.ooda.configure_budgets(...)`. |
| Non-loopback JRP/CDP URL or missing `auth_token` on writable JRP | Rejected immediately at parse/`start()` time (`-32001` unauthorized / `ValueError`). | Bind strictly to `127.0.0.1` / `localhost` / `::1` and supply matching `auth_token`. |
| Write to `inspect_only` slot or `writable=False` path | Hard-rejected with `ReadOnlyAddressError` / JRP `-32004`; no silent fallback to Tier 3. | Re-mount with `access_mode="mutable"` + `auth_token` if mutation is intended. |
| Action receipt returns `execution_state="outcome_unknown"` | Router blocks automatic retry & visual fallback; `SignalRuleTrigger` permanently trips `blocked_unknown`. | Verify real external state out-of-band before resetting rule state. |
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
| Rule skipped with `outcome_unknown_blocked` | Prior execution returned `execution_state="outcome_unknown"` and tripped permanent breaker. | Verify external side effect manually before updating/resetting the rule. |
| `ValueError: 流式事件须按时间非递减喂入` | Direct `SignalStreamKernel.feed()` received decreasing `ts_ms`. | Sort events by `(ts_ms, isinstance(ev, ProcessPulseSample))` or ingest through `LiveSignalSession`. |
| `ResourceWarning` under `-W error::ResourceWarning` | `JizaiEngine`, `LiveSignalSession`, `JrpSlotServer`, or plugin bridges were not closed. | Always use `with JizaiEngine(...) as engine:` / `close()` in `finally` blocks. |
| `test_clean_room_gate_no_host_paths_or_private_names` fails | Absolute host home paths or private companion package identifiers leaked into repo `.py`/`.md`/`.toml`/`.yaml`. | Replace host paths with relative paths or `tempfile.TemporaryDirectory()`, and remove private package references. |
