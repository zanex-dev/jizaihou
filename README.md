<h1 align="center">Jizaihou (自在法)</h1>

<p align="center">
  <strong>A zero-dependency automation tool that lets AI control and monitor local desktop apps and browsers through native interfaces—instead of fragile full-screen screenshots and blind mouse clicking (<code>v0.10.0</code>).</strong>
</p>

<p align="center">
  <a href="https://github.com/zanex-dev/jizaihou/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/zanex-dev/jizaihou/actions/workflows/ci.yml/badge.svg" /></a>
  <a href="pyproject.toml"><img alt="Version 0.10.0" src="https://img.shields.io/badge/Version-0.10.0-38bdf8?style=flat-square" /></a>
  <a href="tests/"><img alt="Tests 1006/1006 passing" src="https://img.shields.io/badge/Tests-1006%2F1006%20Dual--Mode-brightgreen?style=flat-square" /></a>
  <a href="LICENSE"><img alt="License: PolyForm NC 1.0 + JRP MIT" src="https://img.shields.io/badge/License-PolyForm%20NC%201.0%20%7C%20JRP%20MIT-e11d48?style=flat-square" /></a>
  <a href="pyproject.toml"><img alt="Python 3.15+ (0 deps)" src="https://img.shields.io/badge/Python-3.15%2B%20(0%20deps)-3776AB?style=flat-square&logo=python&logoColor=white" /></a>
  <img alt="Stdio / 127.0.0.1 Only" src="https://img.shields.io/badge/Network-stdio%20%2F%20127.0.0.1%20only-059669?style=flat-square" />
</p>

<p align="center">
  <a href="README.md"><strong>English</strong></a> · <a href="README_ZH.md"><strong>简体中文</strong></a> · <a href="PROTOCOL.md">Protocol Contract</a> · <a href="PROTOCOL_ZH.md">协议契约</a> · <a href="docs/JRP_SPEC.md">JRP/1.1 Protocol Spec (MIT)</a> · <a href="docs/wave5_cli.md">Controlled CLI Guide</a> · <a href="AGENTS.md">Architecture Map</a> · <a href="CHANGELOG.md">Changelog</a>
</p>

Most AI computer-use tools take full-screen screenshots on every step, guess pixel coordinates, and burn tokens watching logs—breaking the moment a window moves. **`jizaihou`** flips that around: it connects straight to an app's own interface, browser debugging port, or OS UI controls first, and only falls back to matching tiny button images when a closed-source app truly leaves no other door open.

- **Use the App's Front Door First, Not Blind Clicking**: Prefers direct software hooks, browser controls, and native Windows UI controls for fast, accurate actions—and uses lightweight small-patch anchors only as a last resort.
- **Watch Long Local Jobs at 0 Tokens**: Monitors local builds, renders, AI inference, or cross-tool runs without feeding noisy logs to your LLM, escalating only a tiny summary when something actually stalls, fails, or needs your decision.
- **Safe by Default, Hands Off When You Touch the Mouse**: Runs 100% locally with zero third-party packages, blocks password fields and risky silent retries, logs every action in a tamper-evident audit chain, and immediately yields control the instant you move your mouse or press a key.

👉 Ready to try it? Jump straight to [60-Second Quick Start](#-60-second-quick-start).

> 💡 **Reading Tip**: Everything above the divider is written in plain language so you can quickly see what this does and how to try it. Below the divider are deeper architecture, protocol, and security details. If any term or mechanism feels unfamiliar, just ask your AI assistant to explain it in plain English. If you are an **AI coding agent or system integrator**, jump straight to [AGENTS.md](AGENTS.md) and [PROTOCOL.md](PROTOCOL.md).

---

## 🔒 Zero-Trust Security Self-Verification (Audit in 3 Seconds)

Desktop automation and process-bridging kernels sit directly on top of your OS input queue, live application state, and local repositories. A prompt-injected log line that auto-approves a shell write, or an ambiguous UI timeout that silently retries a payment click, is unacceptable. `jizaihou` enforces deterministic, fail-closed security invariants from line one:

1. **100% Zero Third-Party Runtime Dependencies (`dependencies = []`)**: The 6-slot microkernel, SQLite WAL hub, `JRP/1.1` NDJSON JSON-RPC server/client, RFC 6455 WebSocket CDP bridge, RFC 2083 PNG codec & ZNCC template matcher, streaming dual-track signal engine, pure-`ctypes` COM STA `IUIAutomation` & Win32 backends, and 26-tool dual-framing `Stdio MCP` server run **100% on the Python `>= 3.15` standard library** — zero `pip` supply-chain surface.
2. **Loopback & Stdio Only (`127.0.0.1` / `localhost` / `::1` Hard Lock)**:
   - `JrpSlotServer`, `JrpLoopbackClient`, `PersistentCdpSession`, and all 4 cross-ecosystem adapters hard-reject non-loopback hosts at parse time (SSRF immunity);
   - Writable or event-bridged `JRP/1.1` listeners require a non-empty `auth_token` (constant-time `hmac.compare_digest`); all generated single-file adapters default to `ALLOW_WRITES = False` (`inspect_only`, hard `-32004` on writes);
   - `jizai mcp` speaks strictly over local `stdin/stdout` pipes with bounded frames and zero open ports.
3. **Six-Layer Execution & Control Armor (`jizaihou/security/`, `compiler/staging.py`, `router.py`)**:
   - **CaMeL Taint & Least-Privilege Policy Gate (`taint_gate.py`)**: Blocks untrusted external intents from escalating into shell execution, disk writes, non-readonly CDP calls, or state mutations; privacy shield markers are hard-locked to `L2_FORBIDDEN`;
   - **Staging & Quarantine CAS Gate (`staging.py`)**: Model-proposed `PolicyPatch` rules and distilled skills never write directly to live tables — they enter SQLite `automation_candidates` (`pending_review`) and require allowlist + digest CAS validation before atomic promotion;
   - **No-Silent-Retry `ExecutionOutcome` Contract (`contracts.py`, `router.py`, `signal_trigger.py`)**: Receipts carrying `execution_state="outcome_unknown"`, `retryable=False`, or security/permission rejections strictly forbid automatic retry and forbid silent fallback to Tier 3 visual clicking (`set_value` never degrades to blind typing; `SignalRuleTrigger` permanently trips `blocked_unknown` per target/rule);
   - **1ms Pre-Dispatch Drift Lock & 0ms Human-Yield Guard (`live_guard.py`)**: Locks Win32 `PER_MONITOR_AWARE_V2` DPI, checks target window geometry milliseconds before dispatch, and yields immediately on human mouse/keyboard activity or 4-corner failsafes;
   - **Password & Read-Only Control Protection (`win32_uia.py`, `tier2_uia.py`)**: Non-blocking `SendMessageTimeoutW(..., SMTO_ABORTIFHUNG)` + COM STA `get_CurrentIsPassword` / `get_CurrentIsReadOnly` block reading or mutating sensitive controls;
   - **Anti-Truncation SHA-256 Audit Chain (`AuditChainLedger`)**: Every execution, background watch write, freeze mutation, and staging promotion is hash-chained and verified via `jizai audit verify`.
4. **3-Second Source Audit Command**:

```powershell
# PowerShell — inspect every network, subprocess, socket, and bind-address call across the package:
Get-ChildItem .\jizaihou -Recurse -Filter *.py | Select-String -Pattern "HTTPConnection|urlopen|subprocess|socket|0\.0\.0\.0|shell=True"
```

```bash
# Linux / macOS
grep -rnE "HTTPConnection|urlopen|subprocess|socket|0\.0\.0\.0|shell=True" ./jizaihou
```

---

## ✨ Design Philosophy: A Universal Neural Bridge, Not Another Screen-Clicking Agent

Named after **Jizaihou (自在法, *Unrestricted Method*)** — intervening directly in underlying structure rather than fumbling at surface appearances — `jizaihou` was born from two concrete engineering frustrations:

1. **Why click pixels when software has a backend?** Traditional GUI Computer-Use agents burn thousands of multimodal tokens per step taking full-screen screenshots, guessing coordinates, and breaking whenever a window shifts. Inspired by **game trainers (`.CT` address tables)**, `jizaihou` treats controllable/open-source apps as inspectable live state machines: scan core state & command tables in seconds, mount an in-place **JRP/1.1** reality slot with optimistic `rev` locking and `undo/redo`, and let your own LLM asynchronously mine deeper capabilities into portable, rebindable `.jct.json` bundles.
2. **Stop burning tokens & writing brittle glue scripts to babysit local software.** Chaining cross-vendor coding agents, long local renders, or background builds usually forces developers to write fragile polling scripts or burn flagship tokens watching verbose logs. `jizaihou` unifies **Mutate · Observe · Escalate**: a frozen, zero-dependency dual-track signal kernel watches process telemetry + plain-text logs at **0 LLM tokens** in steady state, emits deterministic handoff events on completion, and only escalates a sanitized **`< 500`-token (`≤ 512`-byte) sketch** when blocked or stalled — letting your model crystallize the fix into a local deterministic rule or macro.

| Dimension | Screenshot-First GUI Agents | Ad-Hoc Wrapper / Polling Scripts | **Jizaihou (自在法)** |
|---|---|---|---|
| **Runtime Dependencies** | VLM APIs + Playwright / OpenCV / OCR | Fragile glue per tool | **`dependencies = []` (100% Python 3.15+ Stdlib)** |
| **Control Path** | Full-screen VLM guessing on every step | Hardcoded single-app hacks | **Dual-Track: Tier 0 JRP/1.1 & `.CT` → Tier 1 CDP/COM → Tier 2 Pure-ctypes UIA → Tier 3 ROI Patch** |
| **Steady-State Token Cost** | High continuous multimodal token burn | Unstructured log dumps into context | **0-Token Local Monitoring, Freezing, Macros & Watchers; `< 500`-Token Escalation Only When Needed** |
| **State Safety & Recovery** | Blind clicks, irreversible misclicks | Race-prone edits, silent retries | **Optimistic `rev` Locks, Leaf-Level `undo/redo`, `outcome_unknown` Breaker & Staging CAS Gate** |
| **Visual Restraint** | Heavy full-screen OCR / VLM pipelines | None or brittle coordinates | **Strict Minimum Vision: Small Precondition + Target `.png` Patch Anchors Only (0-Token ZNCC)** |
| **Security Boundary** | Weak prompt/action separation | Implicit shell & credential leaks | **CaMeL Taint Gate, Loopback Lock, `inspect_only` `-32004`, 0ms Human-Yield & SHA-256 Audit Chain** |

### Four Target Workloads ("Minimal Kernel + Your Own LLM Fills the Slots")

- **A. Cross-Vendor CLI Agent Handoffs**: Run controlled `impl → frozen Git review → deterministic cross-window approval` pipelines (`jizai run exec` / `watch` / `respond`) over `JRP/1.1` without shell injection or fragile keepalive loops.
- **B. Long-Running Local Inference, Rendering & Build Pipelines**: Observe process vitals and noisy stdout/stderr streams at 0 tokens (`jizai signal watch` / `extract`), distinguishing `DEEP_COMPUTING` from real `BLOCKED_YIELD` or `STALLED_DRIFT`, and escalating compact sketches only on anomalies.
- **C. Open-Source Software & Single-Player Engine Trainer Ecosystem**: Scan polyglot repos into SQLite `.CT` vaults, attach live Python 3.15 processes via `sys.remote_exec`, run Cheat-Engine-style differential value scans & `sys.monitoring` what-writes traces, share `.jct.json` tables, or drop in a 5-line `JRP/1.1` slot.
- **D. Closed-Source Desktop Fallback**: Walk OS front doors first (Loopback CDP / COM / pure-`ctypes` COM STA & Win32 UIA), dropping to 2× pyramid ZNCC small-patch anchors only for custom-drawn controls.

### 🧪 Candid Author's Note: Honest Boundaries in `v0.10.0`

1. **Deliberate Visual Restraint**: `jizaihou` intentionally refuses to bundle OpenCV, RapidOCR, OmniParser, or full-screen VLM state machines. Vision in `jizaihou/vision/` is deliberately scoped to **small precondition/target `.png` anchor alignment + WinRT ROI diffing** when backend/UIA doors are genuinely closed.
2. **Real-World Scope of `jizai run exec` Today**: `ControlledRunProfile` currently executes static non-interactive argv profiles (`shell=False`, `stdin=DEVNULL`, `attempt=1`) with Git tree diff freezing (`change.patch` + `status.txt` + `snapshot.json`). Note that file read-only bits on frozen directories are not an OS sandbox, untracked files are recorded by name only unless staged, and interactive PTY forwarding is deliberately left for future milestones.
3. **Pragmatic Tradeoffs in Log Template Mining**: To prevent swallowing semantic uppercase state tokens (e.g., `ACTION_DOWN` vs `ACTION_UP`), the default `templates.py` plugin protects bounded enum tokens until cardinality `≥ 6` and entropy `≥ 2.25` bits. On 2 of 15 public Loghub datasets (`Android` and `Hadoop`), this causes minor recall splits documented transparently in [docs/signal_v2_validation.md](docs/signal_v2_validation.md).

---

## 🧭 Full-Stack Architecture

```mermaid
flowchart TB
    subgraph Entry["Zero-Coupling Host Bridges (CLI · 26-Tool MCP · Ecosystem Plugins)"]
        CLI["Unified CLI (jizai)"]
        MCP["Dual-Frame Stdio MCP (26 Tools / 13 Read-Only)"]
        Bridges["Bridges: Shinobu · Reiji-Maigo · Rasen-Fuukin · Star Panel"]
    end

    subgraph Control["Observe · Decide · Stage · Actuate (0-Token Steady State)"]
        Signal["Frozen 4-Slot Signal Microkernel (PID + Log + ROI -> ≤512B Sketch)"]
        OODA["OodaController & SignalRuleTrigger (Multi-Flight · Backoff · Breaker)"]
        Staging["CandidateStagingGate (SQLite CAS Quarantine -> Verified Promotion)"]
        Compiler["JizaishikiCompiler & DemoRecorder (HMAC Parameterized Macros)"]
    end

    subgraph Security["Zero-Trust Armor (jizaihou/security)"]
        Gate["CaMeL Taint & Capability Gate"]
        Guard["1ms Pre-Dispatch Drift Lock & 0ms Human-Yield Guard"]
        Audit["Anti-Truncation SHA-256 AuditChainLedger"]
    end

    subgraph Waterfall["Dual-Track Cost-Gated Actuation Waterfall (ChannelWaterfallRouter)"]
        T0["Tier 0: JRP/1.1 LiveStateSlot · .CT Vault · Zero-Patch / PID Attach · Controlled CLI"]
        T1["Tier 1: Loopback RFC 6455 CDP Virtual Slot & Whitelisted COM"]
        T2["Tier 2: Pure-ctypes COM STA IUIAutomation & Non-Blocking Win32 UIA"]
        T3["Tier 3: HWND PrintWindow + Pure-Python PNG ZNCC Anchor Fallback"]
    end

    Entry --> Gate
    Signal --> OODA
    OODA -->|"PolicyPatch / Skill"| Staging
    Staging -->|"CAS Promote"| Compiler
    OODA --> Gate
    Compiler --> Gate
    Gate --> Waterfall
    Guard --- T2
    Guard --- T3
    Waterfall --> Audit
    Staging --> Audit
```

### 6-Slot Microkernel (`JizaiKernel` + `JizaiSQLiteHub`)

`jizaihou/core/` is strictly one-way (zero imports from upper layers) and exposes 6 hot-swappable provider slots with atomic rollback and live refresh listeners (`JizaiEngine.refresh_providers()`):
`channel_driver` · `grounder` · `policy_guard` · `skill_compiler` · `state_adapter` · `escalation_advisor` (plus external plugins via `entry_points("jizaihou.plugins")`).

---

## 📊 Dual-Track Signal Microkernel Benchmark (`jizaihou/signal/`)

Evaluated via `jizai signal audit` & `jizai signal bench` over **73 episodes / 36,343 lines** (including **15 public Loghub-2k datasets totaling 30,000 ground-truth lines**, evaluated blind without dataset or software name heuristics; full per-dataset breakdown in [docs/signal_v2_validation.md](docs/signal_v2_validation.md)):

| Metric | Measured Result | Notes |
|---|---:|---|
| **Loghub-2k Pairwise Micro F1 (15 datasets, 30,000 lines)** | **`0.9978`** | `1.0000` on Apache, HDFS, OpenStack, Proxifier; `0.9999+` on Windows, Hadoop, Zookeeper, BGL |
| **Template Compression Ratio** | **`24.21×`** | Bounded `8192`-slot table + cardinality-entropy delayed union-find |
| **Deep-Compute False-Positive Rate** | **`0.0%`** | Joint process vitals + log stream avoids false stall alerts during silent compute |
| **Blocked / Yield Recall** | **`100.0%`** | Detects prompts, REPLs & TUI choice stalls without sending stdin |
| **Crash / Stall Recall** | **`100.0%`** | Bounded crash window + non-zero exit & silent hang detection |
| **Max Cold-Start Escalation Sketch** | **`474` UTF-8 bytes** (`475` tokens) | Hard-capped `≤ 512` bytes via EWMA-CUSUM surprisal + transition rarity |
| **Pure Streaming Inference (73 episodes / 36,343 lines)** | **`~349 ms`** | Pure Python 3.15 stdlib, single thread, zero ML models |
| **Corpus Clean-Room Audit** | **`0` leaks** | `schema_valid=true`, `clean_room_valid=true` across 73 episodes |

---

## 🚀 60-Second Quick Start

### 1. Install & Verify (Zero Third-Party Dependencies)

```bash
pip install -e . --no-deps
jizai status --banner
jizai audit verify
# Optional: launch the loopback 15-panel Web workbench (zero external deps)
jizai ui
```

### 2. Embed JRP/1.1 in Any Python 3.15+ App (5 Lines)

```python
from jizaihou import mount_reality_slot
import secrets

app_state = {"config": {"theme": "dark", "autosave": True}}
auth_token = secrets.token_urlsafe(32)
server = mount_reality_slot(app_state, app_name="my_open_app", port=0, auth_token=auth_token)
print(f"JRP/1.1 ready at {server.endpoint}")
```

Stop cleanly with `server.stop()` when finished. Pass the same private `auth_token` to both `mount_reality_slot(...)` and write calls (`JrpLoopbackClient.mutate(...)` / `jizai trainer mutate`). For Node.js, Blender, Godot, or embedded Python apps, emit a single-file zero-dependency adapter:

```bash
jizai trainer emit-adapter node_preload --out ./jrp_node.mjs
jizai trainer emit-adapter blender_addon --out ./jrp_blender.py
jizai trainer emit-adapter godot_autoload --out ./jrp_godot.gd
```

### 3. Scan `.CT` Tables, Hot-Attach Live PIDs, Run Controlled CLI Loops & Signal Snapshots

```bash
# Polyglot .CT scan & portable .jct.json bundle export
jizai trainer scan ./my_open_app
jizai trainer ct export my_open_app --out ./my_open_app.jct.json

# Live Python 3.15 PID attach (sys.remote_exec) & 0-token freeze/watch
jizai trainer attach --pid 12345 --access-mode inspect_only
jizai cdp scan

# Controlled impl -> frozen review -> deterministic approval loop (docs/wave5_cli.md)
jizai --home .jizai-demo run demo --answer accept
jizai --home .jizai-demo run card

# Zero-token dual-track signal observation (PID + log file)
jizai signal watch --log ./app.log --once

# Closed-source minimal visual patch anchor actuation (0-token ZNCC)
jizai anchor add ready_icon ./ready.png --threshold 0.90
jizai anchor act --hwnd 123456 --require ready_icon --target-anchor apply_btn --hotkey ctrl+s
```

### 4. Mount as a 26-Tool Dual-Framing Stdio MCP Server

Add to any MCP host (Claude Code, Codex CLI, Antigravity, Cursor):

```json
{
  "mcpServers": {
    "jizaihou": {
      "command": "jizai",
      "args": ["mcp", "--read-only"]
    }
  }
}
```

> Pass `--read-only` to expose only the **13 strictly read-only inspection/snapshot tools** (`jizai_signal_snapshot`, `jizai_windows`, `jizai_observe`, `jizai_pulse`, `jizai_trainer_scan`, `jizai_state_inspect`, `jizai_anchor_locate`, `jizai_trainer_slots`, `jizai_cdp_targets`, `jizai_state_watch_diff`, `jizai_roi_read`, etc.); omit `--read-only` to expose all **26 tools** governed by the CaMeL taint gate and audit chain.

> Run `jizai mcp-desktop` for **16 tools**. It adds desktop actions, one-shot visual actions and demonstration recording/compilation to the 13 inspection tools. Desktop input can affect the active window. Verify the target before calling.

> **Macro HMAC Seal Note**: `JizaishikiCompiler` uses a public `integrity_only` key by default. For shared-secret authentication, inject `hmac_secret` or set `JIZAIHOU_MACRO_HMAC_SECRET` and pass `require_custom_secret=True`.

---

## 🧩 Testing & Verification

```powershell
# Dual-mode full test suite (1,006 tests, zero ResourceWarning)
$env:JIZAIHOU_DISABLE_PLUGINS = "1"; python -B -W error::ResourceWarning -m unittest discover -s tests -v
$env:JIZAIHOU_DISABLE_PLUGINS = "0"; python -B -W error::ResourceWarning -m unittest discover -s tests -v
```

---

## 🌐 Part of the `zanex-dev` 7-Microkernel Ecosystem

All 7 microkernels share **zero hard cross-dependencies** — interlock the full stack or drop `jizaihou` standalone into any MCP/CLI workflow:

- [`zanex-dev/jizaihou`](https://github.com/zanex-dev/jizaihou) (**自在法**, `v0.10.0`) — Universal Software Bridge, JRP/1.1, 4-Tier Actuation, 15-Panel Web Workbench & 0-Token Signal Microkernel
- [`zanex-dev/shinobu`](https://github.com/zanex-dev/shinobu) (**忍野忍**, `v1.6.0`) — Zero-Dependency AI Companion Runtime (Local Desktop + 7×24 Cloud-Edge)
- [`zanex-dev/reiji-maigo`](https://github.com/zanex-dev/reiji-maigo) (**零时迷子**, `v0.4.0`) — Dual-Layer Bitemporal Working Memory & Three-Bee Swarm Microkernel
- [`zanex-dev/rasen-fuukin`](https://github.com/zanex-dev/rasen-fuukin) (**螺旋风琴**, `v0.7.0`) — Prospective Intention, Fuzetsu Sandbox & VoI Whisper Microkernel
- [`zanex-dev/acerola-orion`](https://github.com/zanex-dev/acerola-orion) (**雅赛劳拉莉昂**) — 7-Decimal Quota Astrolabe, 250s KV Warmth Radar & Immutable Version Vault
- [`zanex-dev/agent-blindfold`](https://github.com/zanex-dev/agent-blindfold) (**刃下心**) — Local Media Privacy & Anti-Ban `PreToolUse` Physical Firewall
- [`zanex-dev/kiss-shot`](https://github.com/zanex-dev/kiss-shot) (**铁血**) — End-to-End AES-256-GCM Encrypted Cloud GPU Inference Bridge

---

## ⚖️ Dual Licensing

- **Default Scope**: Except for the MIT whitelist below and third-party materials with their own notices, all other repository files use the [PolyForm Noncommercial License 1.0.0](LICENSE) (`PolyForm-Noncommercial-1.0.0`, Noncommercial Source-Available); uses outside its Permitted Purpose require prior written authorization from zanex-dev. The `adapter_emitter.py` generator source, runtime-dependent `python_embed` helper, and entire kernel are included and are not MIT-exempt.
- **MIT Whitelist**: Public protocol specifications (`*PROTOCOL*.md`, `docs/JRP_SPEC.md`) and only the generated outputs of the three standalone cross-process client templates (`node_preload`, `blender_addon`, `godot_autoload`) are licensed under [MIT](https://spdx.org/licenses/MIT.html); retain the copyright and permission notice when copying or redistributing the specification, templates, or substantial portions thereof. Copyright (c) 2026 zanex-dev.
- **Contributions**: Issues and discussions are welcome; without a prior written contributor license agreement granting `zanex-dev` commercial dual-licensing rights, external code pull requests are not merged and external copyrightable patches or contributions submitted via Issues, Discussions, or other channels are not incorporated (factual feedback may be independently re-implemented).
