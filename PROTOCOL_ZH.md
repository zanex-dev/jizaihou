# Jizaihou（自在法）— 集成协议与架构契约（`v0.11.0`）

<p align="center">
  <a href="PROTOCOL.md">English</a> · <strong>简体中文</strong> · <a href="README.md">README</a> · <a href="README_ZH.md">README (中文)</a> · <a href="docs/JRP_SPEC.md">JRP/1.1 协议规范 (MIT)</a> · <a href="AGENTS.md">架构导览</a> · <a href="CHANGELOG_ZH.md">更新日志</a> · <a href="LICENSE">许可证</a>
</p>

> **契约基线**：`jizaihou` **`v0.11.0`** · **作者**：[`琢玹 (zanex-dev)`](https://github.com/zanex-dev) · **源仓**：[`zanex-dev/jizaihou`](https://github.com/zanex-dev/jizaihou) · **运行环境**：Python `>=3.15`（`dependencies = []`） · **CLI**：`jizai`
> **双许可边界**：本仓公开协议规范文档（`*PROTOCOL*.md`）、`docs/JRP_SPEC.md` 与三个跨进程独立客户端模板的生成输出（`node_preload`、`blender_addon`、`godot_autoload`）按纯 [MIT](https://spdx.org/licenses/MIT.html) 条款开放，复制或再分发本协议规范、模板及其实质部分时须保留版权与许可声明。除上述白名单及自带声明的第三方材料外，其余全部文件均受 **`PolyForm-Noncommercial-1.0.0`** 非商业源码可见许可（[`LICENSE`](LICENSE)）约束；超出 Permitted Purpose 的使用须事先取得 zanex-dev 书面授权。`adapter_emitter.py` 生成器源码、依赖运行时的 `python_embed` helper 与整个内核均属 PolyForm NC，不享受 MIT 豁免。
> **MIT 署名**：Copyright (c) 2026 zanex-dev。再分发时须保留版权与许可声明。

本文档是 **`jizaihou`** 作为独立微内核或嵌合至多核宿主运行时时的权威协议、边界与挂载契约。

---

## 1. 职责边界与单向依赖方向

### 1.1 双微内核职责切分

`jizaihou` 将**执行控制编排**与**0-Token 流式信号脱水**解耦到两座严格分层的微内核中：

| 微内核 | 位置与冻结约束 | 核心职责 | 明确边界（不负责） |
| --- | --- | --- | --- |
| **主微内核（`JizaiKernel`）** | `jizaihou/core/kernel.py` + `contracts.py` + `storage.py`（严格单向：**零导入**任何上层子包） | 不可变执行/OODA 契约、SQLite WAL 中枢（`JizaiSQLiteHub`）、故障隔离三槽内核（`HookBus`、`ProviderRegistry`、`CommandRegistry`）以及 `entry_points("jizaihou.plugins")` 发现与失败原子回滚。 | 绝不导入通道驱动、视觉、信号源、CLI、MCP 或外部宿主框架。 |
| **冻结信号子核（`SignalStreamKernel`）** | `jizaihou/signal/kernel.py`（`111` 行）与 `contracts.py`（`59` 行）—— AST 硬锁 `< 200` 行且 git 冻结 | 确定性事件路由、单调 `ts_ms` 归并回放、有界滑窗记账，以及四槽插件调度（`SignalComponentRegistry`）。 | 绝不内嵌日志正则、OS 系统调用、文件/网络 I/O 或大模型调用；仅相对导入 `.schema` 与 `.contracts`。 |

### 1.2 严格单向依赖拓扑（零反向耦合）

```text
外部宿主与桥接层（CLI · Stdio MCP · 忍野忍 · 零时迷子 · 螺旋风琴 · 星盘控制台）
        │  （可选鸭子类型 entry_points；顶层零外部宿主包导入）
        ▼
门面与控制平面（JizaiEngine · ChannelWaterfallRouter · OodaController · CandidateStagingGate · SignalRuleTrigger）
        │
        ├──────────────────────────────┬──────────────────────────────────┐
        ▼                              ▼                                  ▼
零信任安全与审计                执行通道与静态分析                信号采集与冻结子核
(TaintPolicyGate ·              (LiveStateSlot · JRP/1.1 ·        (PidAttachSource · FileTailSource ·
 PreDispatchLiveGuard ·          CDP · COM · ctypes UIA ·          VisionRoiSignalSource · LiveSignalSession
 HumanYieldGuard ·               PatchTemplateMatcher ·            ──► SignalStreamKernel [冻结 <200L])
 AuditChainLedger)               .CT / .jct.json / Launcher)
        │
        ▼
主微内核（jizaihou/core/：contracts · storage · kernel）──► 仅依赖 Python 3.15+ 标准库
```

- **硬约束**：`jizaihou/core/` 严禁导入任何同级或上层子包（`engine`、`router`、`channels`、`state`、`protocol`、`vision`、`signal`、`compiler`、`security`、`bridges`、`backends`、`launcher`、`analyzer`）。
- **硬约束**：四向外部生态桥（`jizaihou/bridges/{rasen,reiji,shinobu,star_panel}.py`）严禁在模块顶层导入外部宿主包，全部通过鸭子类型协议与懒导入交互（`tkinter` 仅在 `JizaiStarPanelPlugin._build_tab` 内部导入）。

### 1.3 环境变量与裸核降级（`JIZAIHOU_DISABLE_PLUGINS=1`）

| 环境变量 | 生效取值 | 作用 |
| --- | --- | --- |
| `JIZAIHOU_HOME` | 目录路径（默认 `~/.jizaihou`） | 存放 `jizaihou.db`、`anchors/`、`signal_corpus/`、`exports/` 与槽/Daemon 发现记录；显式传入 `home=` 时优先于环境变量。 |
| `JIZAIHOU_DISABLE_PLUGINS` | 真值：`1`、`true`、`yes`、`on`（不区分大小写） | 全局关闭 `entry_points("jizaihou.plugins")` 自动加载及可选工作台插件（§7），进入**纯裸核模式**。 |
| `JIZAIHOU_DISABLED_PLUGINS` | `[,;\s]+` 分隔插件名（不区分大小写） | 按名称精准禁用指定插件（自动发现与手动 `register_plugin()` 均记为 `status="skipped"`）。 |
| `JIZAIHOU_MACRO_HMAC_SECRET` | 自定义密钥串 | 为 `JizaishikiCompiler` 注入共享封签密钥（配合 `require_custom_secret=True` 拒绝默认公开 `integrity_only` 密钥）。 |
| `SHINOBU_ISOLATED_PLUGIN_HOMES` | 真值：`1`、`true`、`yes`、`on` | 强制 `JizaiShinobuPlugin` 将数据目录隔离在 `<kernel_home>/jizaihou` 下。 |

**裸核降级保证（`JIZAIHOU_DISABLE_PLUGINS=1` 或 `load_plugins=False`）**：
- 内置四层通道驱动（`priority=1000`）、默认 `TaintPolicyGate`、`JizaishikiCompiler`、`PatchAnchorGrounder`、SQLite WAL 中枢、`LiveStateSlot`、`JRP/1.1`、`SignalStreamKernel`、`CandidateStagingGate`、`SignalRuleTrigger`、`OodaController`、CLI 及 26 工具 Stdio MCP 服务端均 **100% 独立可用**。
- `engine.escalation_advisor` 安全降级为 `None`；OODA 继续以 0 Token 执行本地确定性触发规则，并在 `advisor_status(...).reason` 中清晰返回 `"no_advisor"`，绝不抛异常崩溃。

---

## 2. 适用边界（Non-Goals）、已知长尾清单与二代 `Filter / Denoiser` 预留接入位

### 2.1 明确不做什么（Non-Goals）

1. **不做重型全屏视觉 / VLM 代理栈**：刻意拒绝捆绑 OpenCV、RapidOCR、OmniParser 或全屏截图盲点循环；`jizaihou/vision/` 仅限前置/目标小 `.png` 锚点匹配（2× 金字塔 ZNCC）与只读 HWND ROI 文本/像素差分。
2. **不内置 LLM 客户端或模型调度器**：微内核不直接发起外部大模型 HTTP 请求、不捆绑模型 SDK；大模型决策仅经由 `escalation_advisor` Provider 槽或外部 MCP/桥接宿主按需接入。
3. **不开放非回环网络监听或远程转发**：`JRP/1.1` 与 CDP 仅允许回环地址（`127.0.0.1`、`localhost`、`::1`），非回环主机在解析期硬拒绝。
4. **不做跨平台通用 GUI 鼠键注入或 OS 级进程沙箱**：原生 Win32/UIA 仅面向 Windows（`sys.platform == "win32"`）；`ControlledRunProfile` 对冻结 Git 树设置的只读文件位仅属工作流保护，而非 OS 容器沙箱。
5. **不做模糊副作用静默重试或盲降级**：凡回执标明 `execution_state="outcome_unknown"`、`retryable=False` 或权限/安全拒写，严禁自动重放，严禁静默降级为 Tier 3 视觉盲点/盲打字。

### 2.2 已知长尾问题与暂未修复清单（`v0.11.0` 实况）

以下均为当前 `v0.11.0` 仓内经源码实证的真实边界与长尾项，集成方须显式适配：

| 序号 | 所属模块 | 实证现状与限制 | 集成方建议做法 |
| --- | --- | --- | --- |
| 1 | **裸核无内置顾问** | 裸核下 `engine.escalation_advisor` 默认为 `None`，OODA 无法自行向大模型求助。 | 通过 `kernel.providers.register("escalation_advisor", ..., priority<1000)` 或 `jizaihou.plugins` 热挂载外部 `EscalationAdvisor`。 |
| 2 | **非 Win32 / 无图形后端降级** | 非 `win32` 平台且未手动注入后端时，`capture_backend`、`input_backend`、`roi_reader`、`visual_runner` 自动降级为 `None`；`VisionRoiSignalSource` 捕获异常后转为 `status="degraded"` 只读降级态（不支持跨平台通用 GUI 注入）。 | 无头单测注入 `MockWindowCanvasBackend`；非 Win32 生产环境聚焦 Tier 0（`JRP/1.1`/`.CT`/CLI）+ Tier 1（`CDP`）+ PID/日志信号。 |
| 3 | **`outcome_unknown` 不可逆永久熔断** | 规则执行回执包含 `post_diff["execution_state"] == "outcome_unknown"` 时，`SignalRuleTrigger` 将 `(target_id, rule_id)` 永久置入 `breaker_state="blocked_unknown"`（返回 `skipped_reason="outcome_unknown_blocked"`）。 | **严禁自动重试。** 须人工核实外部真实状态；Web 审批不提供复位入口，循环退休后仍保留审计熔断事实（§8.6）。 |
| 4 | **`PidAttachSource` 关键探针降级与单调时钟** | 当进程探针出现 `identity_unavailable`、`process_unavailable_or_access_denied` 或 `pid_identity_changed` 时，`LiveSignalSession.poll()` 会将 `SETTLED_DONE` 保守强转为 `STALLED_DRIFT`（并清空 `settled_at_ms`）；直喂 `SignalStreamKernel.feed()` 遇 `ts_ms` 回退直接抛 `ValueError`。 | 外部 `SignalSourceProtocol` 喂入 `ts_ms` 须单调非递减（经 `LiveSignalSession` 采集时内部会自动钳位到 `max(self._ts_ms, event.ts_ms)`），并检查 `packet.capabilities` 告警。 |
| 5 | **冻结信号子核与日志枚举拆组取舍** | `jizaihou/signal/kernel.py`（`111` 行）与 `contracts.py`（`59` 行）被 AST 与 git 永久冻结；默认 `templates.py` 对有界大写枚举常量（基数 `< 6` 或熵 `< 2.25` bits）保守保护，在 15 组 Loghub 考卷的 2 组（`Android`、`Hadoop`）带来轻微召回拆组（见 [docs/signal_v2_validation.md](docs/signal_v2_validation.md)）。 | 一切 v2+/二代信号扩展只能经 `SignalComponentRegistry` 四槽或外层包滤波实现，严禁修改 `signal/kernel.py`。 |
| 6 | **受控 CLI 范围与默认宏封签密钥** | `jizai run exec`（`ControlledRunProfile`）当前仅支持静态非交互 `argv`（`shell=False`、`stdin=DEVNULL`、`attempt=1`），未跟踪文件仅记文件名，暂不支持交互式 PTY 转发；`JizaishikiCompiler` 默认公开 `integrity_only` 密钥。 | 交互式 TTY 暂勿走 `jizai run exec`；需要共享密钥认证宏时务必配置 `JIZAIHOU_MACRO_HMAC_SECRET` + `require_custom_secret=True`。 |
| 7 | **跨仓桥接钩子与宿主总线约定差异** | `JizaiShinobuPlugin.register_hooks()` 调用 `hook_bus.register("pulse", ...)`，但 `shinobu-public` 的 `HookBus` 仅暴露 `.on()` 且不发射 `"pulse"`，同时该桥未监听 `before_turn`；此外 `RasenEngine` 不自动发射 `rasen.sandbox.attach`，`JizaiEngine` 亦不自动发射 `jizai.playbook.updated` / `jizai.skill.suspended`。 | 多核联合装配时须显式调用 `plugin.attach(sandbox)` / `inject_trailing_copilot_context()`，或由编排器总线转接/发射上述跨仓事件，勿依赖静默空挂的 `pulse`。 |

### 2.3 二代 `Filter / Denoiser` 预留接入位（V1 零代码改动、恒等透传）

在 `v0.11.0` 中，以下三个二代 `Filter / Denoiser` 槽位均处于**恒等透传（Identity Pass-Through）**状态，**零改动任何 `.py` 源码**，且**绝对不触碰冻结的 `jizaihou/signal/kernel.py`**：

```text
  [原始只读采集源：PID / FileTail / VisionROI / 自定义源]
                        │
          ┌─────────────▼─────────────┐
          │ Slot A：信号源入口/适配槽 │  装饰 SignalSourceProtocol 经 extra_sources=... 传入
          │   前置过滤/降噪（可选）   │  或经 SignalComponentRegistry.register("adapter", factory)
          └─────────────┬─────────────┘
                        │  时间单调非递减 LogLineEvent | ProcessPulseSample
                        ▼
      ╔═══════════════════════════════════╗
      ║ SignalStreamKernel（冻结 111 行） ║  四槽注册表：adapter / miner / phase / sketch
      ╚═════════════════╤═════════════════╝
                        │  SignalFactPacket（sketch <= 512 UTF-8 字节）
          ┌─────────────▼─────────────┐
          │ Slot B：事实包后置滤波槽  │  拦截 LiveSignalSession.poll() 输出，位于
          │   抖动平滑/惊奇滤波（可选）│  SignalRuleTrigger / build_escalation_packet /
          │                           │  make_signal_probe / build_signal_context_snapshot 之前
          └─────────────┬─────────────┘
                        │  平滑/去抖后的 SignalFactPacket
                        ▼
      [OodaController / SignalRuleTrigger / 外部生态桥]
                        │
          ┌─────────────▼─────────────┐
          │ Slot C：Provider 与桥出口 │  JizaiKernel.providers.register(..., priority < 1000)
          │   摘要降噪/二次脱敏（可选）│  包裹 escalation_advisor / policy_guard / grounder，
          │                           │  或在 Rasen / Reiji / Shinobu 桥出口压缩摘要
          └───────────────────────────┘
```

**二代 `Filter / Denoiser` 必须遵守的三条安全不变量**：
1. **安全边界只收不放**：滤波或降噪插件绝不得削弱 `L2` 禁令、擦除 `taint_tags`、将 `untrusted_external` 洗白为 `assistant`/`user_verified`、绕过回环校验或抑制 `outcome_unknown` 永久熔断。
2. **单调性、脱敏与字节预算不变量**：Slot A/B 必须保持 `ts_ms` 单调非递减，严禁回灌已被 `SignalSanitizer` 剥离的凭据或 ANSI 转义序列，且必须维持 `SignalFactPacket.sketch` `≤ 512` UTF-8 字节与 `EscalationPacket` `≤ token_budget * 4` 字节硬顶。
3. **冻结内核零改动与恒等透传等价**：`jizaihou/signal/kernel.py` 始终保持零改动（`git status --porcelain` 洁净）；未挂载任何 Filter/Denoiser 时行为与 V1 基准 100% 等价。

---

## 3. 核心数据、事件、状态机与协议/版本契约

### 3.1 核心不可变数据契约（`jizaihou/core/contracts.py`）

| 符号 | 枚举值 / 核心字段 | 契约不变量 |
| --- | --- | --- |
| `ChannelTier` | `tier0`、`tier1`、`tier2`、`tier3` | 严格成本序（`tier_rank`：0→3），要求 `preferred_tier <= max_tier`。 |
| `OriginTrust` | `user_verified`、`assistant`、`untrusted_external` | 驱动 CaMeL 污点判定；无显式授权 `scope` 时，不可信规则补丁或顾问意图绝不可洗白为 `assistant`。 |
| `ApprovalTier` | `L0`、`L1`、`L2` | `TaintPolicyGate.evaluate()` 输出：`L0` 安全放行、`L1` 需审批、`L2` 硬禁止（隐私/鉴权标记与高危管理命令）。 |
| `EXECUTION_STATES` | `not_started`、`completed`、`failed`、`outcome_unknown` | 由 `execution_outcome_meta(execution_state, retryable=..., fallback_allowed=..., reason_code=...)` 构造。 |
| `ActionIntent` | `intent_id`、`domain`、`operation`、`target`、`params`、`preferred_tier`、`max_tier`、`origin_trust`、`taint_tags` | 不可变 dataclass；深拷贝 `params`；提供 `to_dict()` / `from_dict()`。注：`jizaihou` 内部域（如 `"reality"` / `"cdp"`）不在 `reiji-maigo` / `rasen-fuukin` 的 5 锁定域内，跨核传递须显式映射。 |
| `ActionReceipt` | `intent_id`、`ok`、`channel_used`、`approval_tier`、`pre_guard_passed`、`output`、`post_diff`、`error`、`elapsed_ms` | 不可变回执；`post_diff` 承载后置校验结果与 `ExecutionOutcome` 元信息。 |
| `CompiledJizaishiki` | `skill_id`、`name`、`domain`、`trigger_pattern`、`tier`、`steps`、`input_schema`、`seal_hmac` | 参数化技能宏（`${param}`）；拒绝嵌套正则量词及含脱敏/二进制占位符的不可重放轨迹。 |
| `TargetHandle` | `target_id`、`kind`、`app_name`、`slot_id`、`pid`、`hwnd`、`endpoint`、`ws_url`、`signal_session_id`、`metadata` | `JizaiEngine` 维护的跨通道增量目标视图。 |
| `EscalationPacket` | `packet_id`、`session_id`、`target_id`、`reason`、`phase`、`quiet_ms`、`prompt_detected`、`net_waiting`、`spike`、`cold_start_sketch`、`top_templates`、`sample_lines`、`slots`、`available_actions`、`token_budget=500`、`created_at` | 由 `build_escalation_packet()` 生成；全字段脱敏并按优先级硬裁剪至 `≤ token_budget * 4` UTF-8 JSON 字节。 |
| `PolicyPatch` | `patch_id`、`rule_id`、`action`（`upsert`\|`disable`\|`delete`）、`rule_payload`、`rationale`、`origin_trust` | 必须经 `CandidateStagingGate` 暂存校验与 CAS 晋升，禁直写活表。 |
| `EscalationDecision` | `packet_id`、`advisor_name`、`intents`、`patches`、`note`、`metadata` | `packet_id` 必须与当前在途 `EscalationPacket` 精确匹配，否则拒收。 |
| `EscalationAdvisor` | Protocol：`name: str`、`advise(packet) -> EscalationDecision \| None`（可选 `advise_bounded(packet, cancel_event=..., deadline_monotonic=...)`） | 挂载至 `ProviderRegistry` 的 `escalation_advisor` 槽位。 |

### 3.2 冻结信号子核与事实包契约（`jizaihou/signal/`）

- **`SignalPhase`（`StrEnum`）**：`STREAMING`、`DEEP_COMPUTING`、`BLOCKED_YIELD`、`SETTLED_DONE`、`STALLED_DRIFT`。
- **`SourceCapabilityTier`（`StrEnum`）**：`required`、`recommended`、`optional`。
- **`SignalSourceProtocol`**：`tier: SourceCapabilityTier`、`poll(ts_ms: int) -> Sequence[ProcessPulseSample | LogLineEvent]`、`capability_status() -> dict[str, Any]`、`close() -> None`。
- **`SignalFactPacket`（不可变 dataclass）**：`ts_ms`、`phase`、`quiet_ms`、`net_waiting`、`prompt_detected`、`settled_at_ms`、`vitals`、`sketch`（经脱敏且硬封顶 **`≤ 512` UTF-8 字节**）、`top_templates`、`capabilities`、`spike`。
- **`EpisodeMeta`**：`schema_version = "1"`，由 `validate_episode_bundle()` 做严格结构与时间戳非递减校验。

### 3.3 实发与监听事件契约

| 事件名 | 总线 / 宿主 | 载荷结构 | 说明 |
| --- | --- | --- | --- |
| `before_act` | `JizaiKernel.hooks` | `{"intent": intent.to_dict()}` | `JizaiEngine.execute()` 路由前发射；回调异常被故障隔离收集至 `HookEmitResult.errors` 且**无法阻断动作执行**，硬阻断规则必须放在 `policy_guard` Provider 槽位。 |
| `after_act` | `JizaiKernel.hooks` | `{"receipt": receipt.to_dict()}` | `JizaiEngine.execute()` 落盘回执后发射。 |
| `rasen.sandbox.attach` | 螺旋风琴宿主总线（需编排器显式发射） | `sandbox` 或 `{"sandbox": ...}` | `JizaiRasenPlugin` 监听（`setup(kernel)` 亦会在存在 `kernel.sandbox` 时直接绑定），挂载 3 只读探针：`jrp_state`、`visual_roi`、`signal_phase`；注：`RasenEngine` 默认不自动发射该事件。 |
| `jizai.playbook.updated` | 零时迷子宿主总线（需编排器显式发射） | `{target, app_name, addresses, commands, jct_sha256, supersede_card_id}` | `JizaiReijiPlugin` 声明式监听槽（`JizaiEngine` 本身不自动发射）；强制清洗路径/凭据、降权 `untrusted_external`、附加 `[untrusted external observation] ` 前缀。 |
| `jizai.skill.suspended` | 零时迷子宿主总线（需编排器显式发射） | `{target, skill_id, skill_name, error}` | `JizaiReijiPlugin` 声明式监听槽（`JizaiEngine` 本身不自动发射）；按不可信外部观测写入技能熔断记录。 |
| `pulse` | 遗留鸭子类型总线（非 `shinobu-public` 原生事件） | `_ctx`（忽略） | `JizaiShinobuPlugin.register_hooks()` 尝试 `hook_bus.register("pulse", ...)`；但 `shinobu-public` `HookBus` 仅支持 `.on()` 且不发射 `"pulse"`，建议直接调用 `console_snapshot()`。 |

### 3.4 核心安全与控制状态机

1. **`CandidateStagingGate`（`jizaihou/compiler/staging.py`）**：
   - 状态迁移：`pending_review` →（`validate_candidate`）→ `validated` 或 `quarantined`；`validated` →（`promote_candidate`，单 `IMMEDIATE` 事务 + 版本号 CAS + `base_digest` 冲突检验 + 签名复验）→ `promoted`；任意未晋升态 →（`reject_candidate`）→ `rejected`。
   - 每次流转均封存入 `audit_events`（`candidate_staged`、`candidate_validated`、`candidate_quarantined`、`candidate_promoted`、`candidate_rejected`）。
2. **`SignalRuleTrigger`（`jizaihou/compiler/signal_trigger.py`）**：
   - 按 `(target_id, rule_id)` 隔离边沿触发、冷却（`cooldown_ms`）与熔断器状态机：`closed` → `open`（默认 `max_consecutive_failures=3`、`breaker_cooldown_ms=30_000`）→ `half_open` → `closed`。
   - 遇 `post_diff["execution_state"] == "outcome_unknown"` 时不可逆转入 **`blocked_unknown`**（返回 `skipped_reason="outcome_unknown_blocked"`）。
3. **`OodaController`（`jizaihou/compiler/ooda_loop.py`）**：
   - 按 `(session_id, target_id)` 或 `loop_key` 隔离：单键单在途顾问、全局并发上限 `max_global_flights=4`、事故指纹去重、指数退避（`base_backoff_ms=1000` 至 `max_backoff_ms=60000`），且在相位完成/目标切换/顾问更换时自动作废过期在途结果。
   - 当 `allow_patch_persist=True` 时，顾问建议的 `PolicyPatch` 一律经 `engine.stage_candidate("policy_patch", ...)` 落入隔离暂存区，绝不直写活表。
4. **`AuditChainLedger`（`jizaihou/security/taint_gate.py`、`jizaihou/core/storage.py`）**：
   - SHA-256 链式哈希（`prev_hash|event_type|actor|intent_id|payload_json|created_at`，64 个 `0` 创世哈希），叠加 `audit_meta`（`expected_count`、`tail_hash`）防尾部截断，自动执行凭据脱敏与二进制摘要替换。

### 3.5 协议、存储与 SemVer 契约

| 契约维度 | 当前版本 | 关键边界与限制 |
| --- | --- | --- |
| **JRP（`jizaihou/protocol/jrp.py`）** | `JRP_VERSION = "1.1"` | 回环 TCP（`127.0.0.1`/`localhost`/`::1`）+ NDJSON JSON-RPC 2.0；**`23` 个方法**（`JRP_WRITE_METHODS` 共 `11` 个状态写方法，在 `inspect_only` 下硬返 `-32004`，另含需 `auth_token` 与事件桥的 `jrp.respond` 审批写入）；Python 服务端单行上限 `4 MiB`（跨生态薄适配器 `1 MiB` / `16` 并发）；JSON 深度上限 `128`。完整规范见 [docs/JRP_SPEC.md](docs/JRP_SPEC.md)。 |
| **JCT 攻略包（`jizaihou/analyzer/jct_bundle.py`）** | `JCT_FORMAT_VERSION = "1.0"` | 可移植 `.jct.json` 包：自动路径相对化脱敏、SHA-256 防篡改校验与跨版本 Jaccard 结构重绑。 |
| **SQLite 中枢（`jizaihou/core/storage.py`）** | `SCHEMA_VERSION = "1"` | WAL 模式（`synchronous=NORMAL`、`foreign_keys=ON`、`busy_timeout=5000`）；**`12` 张表**：`meta`、`action_receipts`、`compiled_skills`、`audit_events`、`audit_meta`、`trainer_tables`、`skill_runtime_state`、`signal_trigger_rules`、`automation_candidates`、`cli_runs`、`cli_handoffs`、`write_wal`。 |
| **SemVer 策略** | `0.11.0`（SemVer 2.0.0） | `0.x` 保持槽位名、`JRP/1.1` 错误码、`JCT 1.0` 与 SQLite `SCHEMA_VERSION="1"` 向后兼容；`jizaihou/signal/kernel.py` 永久冻结。 |

---

## 4. 嵌合挂载点与异常降级矩阵

### 4.1 全部挂载点总览

| 挂载面 | 入口 / API | 行为与契约细节 |
| --- | --- | --- |
| **外部插件（`entry_points`）** | `entry_points("jizaihou.plugins")` 或 `kernel.register_plugin(plugin)` | 插件须提供 `setup(ctx: PluginContext)`（或自身可调用 `plugin(ctx)`）及可选 `teardown(kernel)`；初始化异常时自动回滚该插件全部已注册槽位，并记为 `PluginLoadRecord(status="failed")`。 |
| **6 类热插拔 Provider** | `kernel.providers.register(kind, name, provider, priority=...)` | 合法类别（`PROVIDER_KINDS`）：`channel_driver`、`grounder`、`policy_guard`、`skill_compiler`、`state_adapter`、`escalation_advisor`。内置实现均为 `priority=1000`（数值越小优先级越高）；变更通过 `add_listener` 自动触发 `JizaiEngine.refresh_providers()` 热装配，卸载后平滑回退默认实现（`escalation_advisor` 回退为 `None`）。 |
| **4 槽冻结信号扩展** | `SignalComponentRegistry.register(slot, factory)` | 合法槽位：`adapter`、`miner`、`phase`、`sketch`；工厂为每条流构造独立状态并经 `JointSignalDetector(registry)` 生效；额外只读源经 `extra_sources`（`SignalSourceProtocol`）接入。 |
| **`JRP/1.1` 原位状态槽** | `mount_reality_slot(...)`、`JrpSlotServer`、`JrpLoopbackClient`、`JrpAdapterEmitter` | 5 行嵌入 Python 应用，或一键发射零依赖单文件跨生态适配器（`node_preload`、`blender_addon`、`godot_autoload`、`python_embed`，默认 `ALLOW_WRITES = False`）。 |
| **四向零硬依赖生态桥** | `pyproject.toml` 声明的 entry-points | • `rasen_fuukin.plugins` → `JizaiRasenPlugin`：监听 `rasen.sandbox.attach`（或经 `setup(kernel)` 直接绑定 `kernel.sandbox`），挂载 3 只读探针（`jrp_state`、`visual_roi`、`signal_phase`）。<br>• `reiji_maigo.plugins` → `JizaiReijiPlugin`：暴露 `jizai.playbook.updated` / `jizai.skill.suspended` 声明式监听槽（需宿主/编排器显式发射），自动脱敏并强制降权 `source="untrusted_external"` + `[untrusted external observation] ` 前缀。<br>• `shinobu.plugins` → `JizaiShinobuPlugin`：`_LazyEngineProxy` 惰性初始化避免空载建库；暴露工具与 `jizai_copilot_snapshot` 传感器；`inject_trailing_copilot_context()` 须由宿主/外层显式调用（桥接本身未订阅 `before_turn`），尾部追加只读 `role="user"` 消息，零污染 L0 系统提示。<br>• `acerola_orion.plugins` → `JizaiStarPanelPlugin`：`TAB_ID="jizai"`，提供无头 `build_console_viewmodel()`，仅在 `_build_tab` 中懒导入 `tkinter`。 |
| **双帧 Stdio MCP 服务端** | `jizai mcp [--read-only] [--framing auto\|ndjson\|content-length]` / `JizaiMcpServer` | 本地 `stdin`/`stdout` JSON-RPC 2.0，`protocolVersion = "2024-11-05"`，单帧上限 `8 MiB`，共 **26 工具**（`--read-only` 过滤为 **13 个目标只读工具**：`jizai_signal_snapshot`、`jizai_windows`、`jizai_observe`、`jizai_skills`、`jizai_pulse`、`jizai_trainer_scan`、`jizai_trainer_dig`、`jizai_state_inspect`、`jizai_anchor_locate`、`jizai_trainer_slots`、`jizai_cdp_targets`、`jizai_state_watch_diff`、`jizai_roi_read`）。**边界说明**：(1) `--read-only` 禁止外部目标写工具，但 CLI 仍初始化普通可写 `JizaiEngine` 且 `jizai_state_inspect` 经 `engine.execute()` 会写本地回执（保护目标而非 SQLite 磁盘零写）；(2) 优先由本地配置提供凭据而非模型明文传 `auth_token`，经外部宿主转发时宿主须在事件与入库前脱敏参数。 |
| **桌面 MCP** | `jizai mcp-desktop` | 只接本地引擎。增加 `jizai_act`（桌面操作）、`jizai_visual_act`（单次执行）和 `jizai_demo_compile`（桌面示范）。操作限制传递到宏步骤。此入口不提供进程附加、状态修改、冻结或 CDP 脚本执行。 |
| **Web 工作台 / 共享引擎** | `jizai ui` / `jizai daemon` | 回环双令牌工作台、15 面板与精确插件路由（§7–§9）；显式共享引擎装配及鉴权 Daemon RPC（§6.1）。 |
| **统一命令行 CLI** | `jizai <subcommand>`（`jizaihou.cli:main`） | 15 组子命令：`ui`、`daemon`、`status`、`windows`、`act`、`run`、`trainer`、`cdp`、`uia`、`anchor`、`signal`、`skills`、`audit`、`mcp`、`mcp-desktop`。 |

### 4.2 异常与降级矩阵

| 异常 / 触发条件 | 微内核 / 引擎行为 | 恢复与排查路径 |
| --- | --- | --- |
| 插件 `setup(ctx)` 抛异常 | 自动调用 `_cleanup_plugin_slots` 原子清理，记录 `PluginLoadRecord(status="failed")`，不影响内核与其他插件。 | 查看 `engine.status()["plugin_records"]`，修复或通过 `JIZAIHOU_DISABLED_PLUGINS` 屏蔽。 |
| `before_act` / `after_act` 钩子抛异常 | 异常被捕获进 `HookEmitResult.errors` 并打日志，主执行链不受中断。 | 核查日志或钩子返回值，卸载异常插件。 |
| `escalation_advisor` 缺失、异常或超时 | OODA 记录错误并按指数退避（`1s`→`60s`），0-Token 本地规则持续工作；迟到或过期决策自动丢弃。 | 热挂载/修复顾问 Provider，或调用 `engine.ooda.configure_budgets(...)` 调整预算。 |
| 非回环 JRP/CDP 地址或可写 JRP 缺 `auth_token` | 解析期或 `start()` 立即拒绝（`-32001` 未鉴权 / `ValueError`）。 | 仅绑定 `127.0.0.1`/`localhost`/`::1`，并传入一致的 `auth_token`。 |
| 写入 `inspect_only` 槽或 `writable=False` 地址 | 硬返回 `ReadOnlyAddressError` / JRP `-32004`，严禁静默降级至 Tier 3。 | 原生槽可通过管理员确认门原位切换（§8.2）；JRP 监听端仍要求 mutable 权限、auth_token 及可写条目。 |
| 动作回执返回 `execution_state="outcome_unknown"` | 路由器阻断自动重试与视觉降级；`SignalRuleTrigger` 永久熔断为 `blocked_unknown`。 | 人工核实外部状态；Web 审批不会重置已有审计熔断（§8.6）。 |
| 非 Win32 系统或 ROI 抓屏后端不可用 | `capture_backend`/`input_backend`/`visual_runner` 降级为 `None`；`VisionRoiSignalSource` 转 `status="degraded"` 并返回 `()`。 | 优先使用 Tier 0/1 通道与 PID/日志信号，或在无头环境中注入模拟后端。 |
| `FileTailSource` 遇文件未创建或含 NUL 字节 | 文件不存在 → `status="waiting"`（`()`）；含 `\x00` → `status="disabled"`（`binary_data_rejected`）并抛 `ValueError`。 | 仅向 `log_paths` 传入合法明文后缀（`.log`、`.txt`、`.jsonl`、`.json`、`.out`、`.err`、`.csv`）。 |
| `PidAttachSource` 进程身份失效或无权访问 | `LiveSignalSession.poll()` 将 `SETTLED_DONE` 保守改判为 `STALLED_DRIFT` 并清零 `settled_at_ms`。 | 重新绑定有效 PID 或检查进程查询权限。 |

---

## 5. 最小可跑拼装范例与排障速查

> **安全声明**：以下两段范例全程仅操作进程内 `LiveStateSlot` 与 `tempfile.TemporaryDirectory()` 中的临时明文日志文件，**绝不触发真实鼠键输入**，也**不打开任何网络端口**。

### 5.1 纯裸核单用（`LiveStateSlot` + `capture_signal_snapshot`）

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
        # 1) 注册进程内 LiveStateSlot（0ms 确定性 Tier 0 状态读写）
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

        # 2) 从临时明文日志采集 0-Token 只读信号快照
        pkt = capture_signal_snapshot(log_paths=[log_file], duration_sec=0.0)
        assert len(pkt.sketch.encode("utf-8")) <= 512
        print("5.1 OK:", read_receipt.output["value"], "->", app_state["render"]["samples"], pkt.phase.value)
```

### 5.2 外部 `escalation_advisor` Provider 热挂载与 `JizaiKernel` 插件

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
        assert engine.escalation_advisor is None  # 裸核无默认顾问

        rec = engine.kernel.register_plugin(plugin)
        assert rec.status == "loaded"
        assert engine.escalation_advisor is not None  # 经 ProviderRegistry 监听器自动热装配

        sid = engine.open_signal_session(session_id="sess-demo", log_paths=[log_file])
        outcome = engine.step_ooda(sid, allow_patch_persist=True)
        assert outcome.escalated is True
        assert outcome.escalation_reason == "blocked_yield"
        assert len(outcome.staged_candidates) == 1
        assert engine.list_signal_rules() == []  # 自动落入隔离暂存区，绝不直写活表

        # 卸载插件后自动回退为 None
        assert engine.kernel.unload_plugin("demo_advisor_plugin") is True
        assert engine.escalation_advisor is None
        print("5.2 OK: staged_candidate =", outcome.staged_candidates[0])
```

### 5.3 快速排障与集成避坑速查

| 现象 / 报错 | 根本原因 | 解决方案 |
| --- | --- | --- |
| `ValueError: preferred_tier (...) cannot exceed max_tier (...)` | `ActionIntent` 指定的 `preferred_tier` 高于 `max_tier`。 | 保证 `tier_rank(preferred_tier) <= tier_rank(max_tier)`。 |
| JRP 返回 `-32004`（`ReadOnlyAddressError`） | 槽位处于 `inspect_only`（全部单文件薄适配器默认只读）或条目为 `writable=False`。 | 需要修改时以 `access_mode="mutable"` + `auth_token` 挂载并确认条目可写。 |
| JRP `start()` 拒绝启动或返回 `-32001` | 可写/事件桥监听器未提供 `auth_token`，或传入了非回环主机地址。 | 仅绑定 `127.0.0.1`/`localhost`/`::1`，并传递一致的 `auth_token`（或 `token`）。 |
| `OodaStepOutcome.escalated` 始终为 `False` | 未注册 `escalation_advisor`、同事故指纹已去重、处于退避窗或预算耗尽。 | 调用 `engine.ooda.advisor_status(session_id, target_id=...)` 查看精确 `reason`。 |
| 顾问返回的 `PolicyPatch` 未进入 `list_signal_rules()` | 安全设计要求变更一律先入 `automation_candidates`（`pending_review`）。 | 先调 `engine.validate_candidate(cid, scope=...)`，通过后再调 `engine.promote_candidate(cid)` 原子晋升。 |
| 规则被跳过且原因为 `outcome_unknown_blocked` | 此前执行返回 `execution_state="outcome_unknown"` 触发不可逆熔断。 | 人工核实外部副作用；Web 编辑、删除与循环退休均不能解除审计熔断（§8.6）。 |
| `ValueError: 流式事件须按时间非递减喂入` | 直接向 `SignalStreamKernel.feed()` 喂入了乱序 `ts_ms`。 | 按 `(ts_ms, isinstance(ev, ProcessPulseSample))` 归并排序，或改用 `LiveSignalSession`。 |
| `-W error::ResourceWarning` 报未关闭资源 | `JizaiEngine`、`LiveSignalSession`、`JrpSlotServer` 或桥接插件未显式关闭。 | 一律使用 `with` 上下文管理器或在 `finally` 中调用 `.close()`。 |
| `test_clean_room_gate_no_host_paths_or_private_names` 失败 | 仓内 `.py`/`.md`/`.toml`/`.yaml` 混入了宿主机家目录绝对路径或私有扩展包名。 | 改用相对路径或 `tempfile.TemporaryDirectory()`，并清理私有包引用。 |

---

## 6. 原生内存、权限作用域与共享引擎

本节补齐现有 `v0.9.0` 基线中已实现的 W2B–W3C 工作台及 v4 P2 修复，不改变 JRP/1.1、26 工具/13 只读 MCP 接口或冻结信号内核。

- `CapabilityScope`（`security/taint_gate.py`）新增 `read_only: bool=False` 与归一化的 `allowed_operations: tuple[str, ...]=()`。read_only 拒绝非布尔值；操作名去首尾空白、转小写并去重。只读作用域拒绝非只读操作、shell 域、携带命令的参数与非白名单 CDP 调用（`read_only_scope_denied`）。非空操作白名单是附加限制（`operation_not_allowed`），不能替代其他策略门。
- `NativeProcessSlot` 默认 `inspect_only=True`。切换 `slot.inspect_only` 原位改变访问模式，首次真实写入才升级可写进程句柄，无需 detach/reattach；进程身份、反作弊与策略门继续生效。
- 原生首扫支持数值 `exact`/`range`、`aob`、数值 `unknown` 基线与 `text`（`value_type=utf8|utf16le`、`ignore_case`），后续可逐轮差分过滤。`scan_pointer_chains(target_address, ...)` 返回有界 `chains` 和 `truncated`。原生 `.jct.json` 重绑定采用精确/签名证据并报告 `unresolved_reasons`，不引入原生内存模糊匹配。
- `write_wal` 在目标写入前持久化，记录 `wal_id`、`slot_id`、`pid`、`resolved_path`、`address`、模块名/基址、`value_type`、写前/写后字节、`source`、状态、时间和错误。状态为 `pending`、`committed`、`rolled_back`、`failed`。冻结写入进入原生撤销栈并保留 `source`，历史默认最多 128 条。
- `JizaiEngine.list_native_wal(slot_id=None, status=None, limit=50)` 返回解码记录；`recover_native_wal(slot_id=None, wal_id=None, dry_run=False)` 返回 `dry_run`、逐条 `eligible/reason`、`recovered_count`、`rejected_count`。恢复核对附着、PID/存活、可恢复状态、可写权限、模块身份/基址、解析地址及字节长度；已 committed 的记录还要求当前字节等于写后字节。恢复必须显式调用，启动时不自动执行。CLI：`jizai trainer wal` / `jizai trainer recover`。

### 6.1 Daemon 传输与归属

- `JizaiEngineDaemon` 仅监听 `127.0.0.1`，提供 Bearer 鉴权的 `POST /rpc` 并串行派发引擎操作。此 HTTP RPC 与 JRP JSON-RPC 不同：请求为 `{method, args:[], kwargs:{}}`，响应为 `{result:...}` 或 `{error, error_type}`。请求体上限 8 MiB；无效 Bearer 返回 401、其他路径 404、其他方法 405、非法参数 400、非预期处理异常 500。
- `<home>/daemon.lock` 排除第二个 owner；`<home>/daemon.json` 记录 PID、host、port、URL、started_at、instance_id、home 及私有 token。启动拒绝仍存活的已登记 owner，停止仅删除本实例拥有的发现记录。发现文件属于本地凭据材料，不是 UI 响应。
- RPC 白名单：`status`、`list_windows`、`list_targets`、`get_target`、`list_live_slots`、`signal_snapshot`、`open_signal_session`、`poll_signal_session`、`close_signal_session`、`verify_audit`、`list_candidates`、`list_signal_rules`、`list_ooda_loops`、`render_pulse_banner`、`discover_cdp_targets`、`watch_diff`、`read_window_roi`；特殊方法为 `metadata`、`execute`、`mcp`、`state_slots`、`compiler.list_skills`、`web_open`、`web_request`、`web_events`、`web_close`。不开放任意引擎方法派发。
- `web_open` 为每个客户端创建一个 owner 侧工作台（`client_id`，最多 8 个）及 256 帧事件队列。`web_request` 按 `command/path/role/body/arm` 转发精确注册的插件路由，附着 HTTP 端与 owner 两侧都校验只读角色。引擎共享，布防、监视及追踪归属仍按客户端隔离。`web_close` 仅释放本客户端 UI 资源，不停止 owner 或其他客户端；远端关闭失败时，附着端仍先回收本地 HTTP 资源。
- CLI 装配：`jizai ui --with-mcp`、`jizai daemon --with-ui`、`jizai ui --attach-daemon [URL]`、`jizai mcp --attach-daemon [URL]`，可用 `--daemon-token` 显式提供凭据。只有明确装配/附着时 UI 与 MCP 才共享同一引擎。`manifest.engine_mode` 为 `standalone`、`with_mcp`、`daemon_host`、`attached_daemon`。
- 持有引擎的 `jizai mcp`、`jizai ui` 或 `jizai daemon` 可加 `--cdp-reuse`，默认关闭。`metadata.cdp_reuse` 表示宿主是否支持，附着端显式要求而宿主未开启时启动失败。本地 `jizai ui --with-mcp --cdp-reuse` 让管理员工作台和完整 MCP 共用一个任务。`--mcp-read-only`、`mcp-desktop` 和其他客户端不继承这项授权。
- 复用模式下，守护进程增加经认证的 `mcp_open` 和 `mcp_close`。完整 MCP 客户端由宿主分配私有句柄，`mcp` 转发沿用该句柄。工作台沿用 `web_open` 与 `web_close`。客户端关闭只释放自己的连接，异常退出后连接受空闲期限或已设置的截止时间限制。浏览器地址、授权和句柄不写入发现文件。

## 7. 工作台传输、注册与鉴权

- `JizaiWebWorkbench` 仅接受回环主机。全部 `/api/*` 请求要求唯一的 `Authorization: Bearer ...` 头。可选 `read_only_token` 必须不同于管理员 token；manifest 的 `auth_role=admin|read_only` 与 `read_only` 表示当前鉴权角色。不安全 Host/Origin 返回 403 `forbidden_origin_or_host`，缺失或错误 Bearer 返回 401 `unauthorized`。
- 对已注册的非只读请求，只读令牌在解析请求体或布防检查前优先返回 403 `readonly_token`，显式标记目标只读的路由除外。这里保护目标状态，不承诺本地零持久化：观测可更新本地会话、回执或审计。Trainer 只读附着/分离/扫描/读取/监视、Signal 会话/快照、Observe 快照、Scan Lab 分析和证据导出均允许只读令牌。
- 常规 JSON 请求体须为 UTF-8 对象，上限 65536 字节，非法分帧/类型/长度被拒绝；各路由按白名单校验字段。无路由返回 404 `api_route_not_found`；未处理的插件异常返回 500 `api_handler_failed`，不回显异常详情。静态资源仅允许 GET/HEAD、安全根内路径与单段字节 Range（206，非法 Range 为 416），不安全或不存在的静态路径返回 403。
- 公开 GET/HEAD `/health` 返回服务健康；精确 GET/HEAD `/favicon.ico` 无需 Bearer，返回 204 空响应。这些例外不开放任何 API。普通响应保留 no-store、nosniff、no-referrer 头。

CSP 严格保持原值：

```text
default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; object-src 'none'; frame-ancestors 'none'
```

脚本/样式必须为外部同源资源。插件使用 DOM 节点构造与 CSS Token，不使用 eval、innerHTML、内联样式/脚本或 data/blob 图片来源豁免。Vision 以 canvas `putImageData` 渲染有界内存 RGBA，详见 §8.7。

Python 注册入口：`register_api_route(method, path, handler, plugin_name=..., read_only=False)` 仅接受精确静态 `/api/...` 路径，参数走 query/body；保留核心路由与重复键被拒绝。另有 `register_ui_plugin(id, title=..., module_url=..., order=..., icon=..., popouts=..., plugin_name=...)`、`register_theme(...)`、`register_stop_hook(...)`、`has_subscribers(topic)`、`publish_event(topic, payload)`。manifest 插件记录含 `id/title/kind/plugin_name/status` 及适用的 `module_url/order/icon/popouts/css_url/presets`，状态为 `active`、`skipped`、`failed`。外部插件使用 `jizai-ui-plugin.json` 与同源 `/ext/<id>/...` 资源，详见 [docs/WEB_UI_PLUGINS.md](docs/WEB_UI_PLUGINS.md)。

默认前端职责如下（顶栏控件与能力记录不会新增导航面板）：

| ID | 前端职责 / order | 弹窗 |
| --- | --- | --- |
| `overview` | 面板 / 0 | `live-pulse` |
| `signal` | 面板 / 20 | `signal-stream` |
| `observe` | 面板 / 25 | `window-inspector` |
| `trainer` | Memory 面板 / 30 | `memory-watch` |
| `scan_lab` | 面板 / 35 | — |
| `trainer_trace` | 面板 / 37 | — |
| `audit` | 面板 / 40 | `audit-tail` |
| `approval` | 面板 / 45 | — |
| `ct_table` | 面板 / 32 | — |
| `launcher` | 面板 / 28 | — |
| `vision` | 面板 / 27 | — |
| `analyzer` | 面板 / 38 | — |
| `signal_lab` | 面板 / 22 | — |
| `runs` | 面板 / 15 | — |
| `automation` | 面板 / 47 | — |
| `daemon` | 顶栏控件 / 5 | — |
| `evidence` | 顶栏控件 / 80 | — |
| `trainer_write`, `wal` | 仅能力记录 | — |

18 条可选 `_BUILTIN_UI_PLUGINS` 提供 14 个导航面板、2 个顶栏控件和 2 项能力，加上 overview 共 15 个导航面板。`JIZAIHOU_DISABLE_PLUGINS=1` 仅保留总览及内置 `bare-default`/`mystes-pack` 主题，不导入可选 UI 插件或注册其路由。`JIZAIHOU_DISABLED_PLUGINS` 按 owner/ID 不区分大小写精确禁用；CT 的 owner/ID 为 `ct_table`，HTTP 前缀为 `/api/ct/`。`JizaiEngine(load_plugins=False)` 只控制引擎 entry points，不能替代 UI 环境开关。

## 8. 工作台 HTTP API

### 8.1 精确路由索引

下表全部路由均需鉴权。GET 字段为查询参数，其他请求使用 JSON，DELETE 指定查询选择器时除外。`?` 表示可选；表中列出集成方所需的请求/响应摘要。写路由须管理员令牌，附加布防要求逐路由标注。

| 方法 / 精确路径 | 请求字段 | 响应字段 | 契约 |
| --- | --- | --- | --- |
| `GET /api/ui/manifest` | — | `version, engine_mode, auth_role, read_only, plugins_disabled, plugins, themes, popouts, api_routes, default_theme, default_preset` | 注册表与角色 |
| `GET /api/status` | — | `status, slots` | 引擎快照 |
| `GET /api/targets` | — | `targets` | 目标目录 |
| `GET /api/events` | `topic?` | `hello; system / signal / trainer / daemon` | 有界 SSE，见 §9 |
| `GET /api/mystes/pulse` | — | `connected, pulse?; mode=standalone on degradation` | 缺伴随端时降级 |
| `POST /api/signal/snapshot` | `pid?, target_id?, log_paths<=4?, roi_hwnd?, roi?, roi_lang?, from_end?, enable_recommended?, top_k=0..20?, duration_ms=0..10000 or duration_sec=0..10?, interval_ms=50..5000?` | `SignalFactPacket snapshot` | 只读快照；信号选项见源码 |
| `GET /api/signal/sessions` | `id?, include_logs=0\|1` | `sessions or session summary` | 现有会话 |
| `POST /api/signal/sessions` | `pid?, target_id?, log_paths<=4?, roi_hwnd?, roi?, roi_lang?, from_end?, enable_recommended?, top_k=0..20?, poll_interval_ms=250..5000` | `201 session summary` | 最多 8 会话；源参数受校验 |
| `POST /api/signal/sessions/poll` | `session_id` | `fact / logs` | 手动采样 |
| `POST /api/signal/sessions/close` | `session_id` | `session_id, closed` | 关闭会话 |
| `DELETE /api/signal/sessions` | `id or body.session_id` | `session_id, closed` | 关闭会话 |
| `GET /api/trainer/processes` | `q?, limit=1..200` | `processes, hint?` | 进程名/PID/窗口匹配；后端不可用时空列表和提示 |
| `GET /api/trainer/slots` | `discover=1?` | `slots, active_watches_count, live_slots?, cdp_targets?` | 槽位摘要含 capabilities |
| `POST /api/trainer/attach` | `mode=native\|python, pid, slot_id?, app_name?, inspect_only=true?, access_mode=inspect_only?` | `201 slot summary` | 仅只读；Python slot_id 自动分配 |
| `POST /api/trainer/detach` | `slot_id or pid` | `detach result` | 二选一；共享 PID 保护 |
| `POST /api/trainer/scan` | `target, action=first\|next\|reset, mode, value_type, value?, min_value?, max_value?, pattern?, alignment?, writable_only?, tolerance?, max_results=1..200` | `bounded candidates` | 模式/类型见 §8.1 |
| `POST /api/trainer/inspect` | `target, path or paths<=32` | `target, results, errors` | 逐路径容错；403 上抛 |
| `GET /api/trainer/describe` | `target, path=.?` | `structure, entries, rules` | 结构只读；无能力返回 400 |
| `GET /api/trainer/watches` | `id?, include_history=0\|1` | `watches or watch summary/history` | 最近 120 帧 |
| `POST /api/trainer/watches` | `target, path or paths<=64, poll_interval_ms=250..5000, label?` | `201 watch summary` | 最多 8 实例；单线程、订阅者门控 |
| `POST /api/trainer/watches/poll` | `watch_id` | `watch_tick payload` | 手动采样 |
| `POST /api/trainer/watches/close` | `watch_id` | `watch_id, closed` | 关闭监视 |
| `DELETE /api/trainer/watches` | `id or body.watch_id` | `watch_id, closed` | 关闭监视 |
| `GET /api/observe/windows` | `q<=200?, limit=1..300, visible_only=0\|1` | `windows, platform_supported` | 只读窗口列表 |
| `POST /api/observe/snapshot` | `hwnd>0, query<=200?, max_nodes=1..2000` | `hwnd, ok, tier, tree or nodes, matched_count, truncated, truncation_reason, error, platform_supported` | 上限 Tier 2；untrusted_external，禁止视觉回落 |
| `GET /api/observe/cdp` | `ports<=16?, timeout=0.1..1.0` | `targets, platform_supported` | 端口 1..65535；仅布尔 has_websocket_debugger_url |
| `GET /api/observe/focus` | — | `supported, platform_supported, window` | 只读前台窗口 |
| `GET /api/audit/verify` | — | `ok, checked_at, broken_at, broken_hashes, detail_error?` | 断链哈希仅 12 字符前缀 |
| `GET /api/audit/health` | `top_processes=0\|1?` | `ok, self_health, top_processes?` | 设为 1 才采样其他进程 |
| `GET /api/audit/backup/status` | `limit=1..200?` | 策略、`snapshots, self_health` | 快照按时间从新到旧排列 |
| `POST /api/audit/backup/config` | 至少指定一项 `enabled, min_interval_sec, audit_delta_threshold, backup_on_close, include_signal_corpus, max_snapshots, max_total_mb` | 更新后的策略与快照列表 | 仅管理员。自动备份默认关闭 |
| `POST /api/audit/backup/run` | `reason?, verify_audit?:bool` | `snapshot, status, snapshots, self_health` | 仅管理员。默认校验审计链 |
| `POST /api/audit/backup/verify` | `snapshot_id` | 含 `ok, errors` 的校验报告 | 只读用户也可校验快照 |
| `POST /api/audit/backup/restore` | `snapshot_id, dry_run?:bool, allow_active_daemon?:bool` | 预检或恢复报告 | 仅管理员。默认预检，仅 `dry_run=false` 时替换数据库 |
| `GET /api/audit/records` | `limit=1..200, before?, after?, domain?, operation?, ok=0\|1?` | `records, next_before, next_after, has_more, window_limit, window_full, window_start, gap` | before/after 互斥；窗口 500 |
| `GET /api/audit/receipts` | `limit=1..200, before?` | `supported, receipts, cursor/window metadata` | 能力缺失 supported=false |
| `GET /api/skills/list` | — | `supported, skills` | 签名有效性；source=unknown / compiled_at=null |
| `GET /api/audit/overview` | — | `skill_count, candidate_counts, candidates, signal_rules, ooda_loops, audit` | 候选窗口 500，含窗口与计数字段 |
| `POST /api/trainer/write/arm` | `target` | `arm_token, target, expires_in=60` | 管理员；不要求已可写 |
| `POST /api/trainer/write/disarm` | `target?` | `disarmed` | 管理员；省略 target 撤销本工作台全部布防 |
| `POST /api/trainer/write/toggle-writable` | `target, writable:bool, confirm=slot_id` | `target, inspect_only` | 管理员；仅原生槽，原位切换，无需布防 |
| `POST /api/trainer/write/mutate` | `target, path, value, value_type?, dry_run:bool?, expected_rev:int?` | `before, after, rev, diff` | 布防；预览同样要求授权，冲突 409 |
| `POST /api/trainer/write/undo` | `target` | `state result` | 布防；复用内核历史 |
| `POST /api/trainer/write/redo` | `target` | `state result` | 布防；复用内核历史 |
| `POST /api/trainer/write/commit` | `target` | `state result` | 布防；清理撤销栈 |
| `POST /api/trainer/write/freeze` | `target, path, value, interval_ms=1..60000` | `rule (includes instance_id)` | 布防；每槽 32 / 全局 128 |
| `POST /api/trainer/write/unfreeze` | `target, rule_id` | `state result` | 布防 |
| `POST /api/trainer/write/panic` | `{}` | `unfrozen_count, disarmed_count` | 管理员，无需布防；停止冻结并撤防，不恢复原值 |
| `GET /api/trainer/write/rules` | `target?` | `rules (with target)` | 只读可用 |
| `GET /api/trainer/write/history` | `target` | `supported, rev?, undo, redo` | 原生槽条目 path/source；其他槽 supported=false |
| `GET /api/trainer/write/jct/files` | — | `files<=200` | 仅 exports 文件名 |
| `POST /api/trainer/write/jct/export` | `app_name, filename` | `export result (without output_path)` | 管理员，无需布防；已存在文件 409 export_exists |
| `POST /api/trainer/write/jct/import` | `filename, app_name?` | `import result` | 管理员，无需布防；exports 内受限文件 |
| `GET /api/trainer/wal` | `target?, status=pending\|applied\|rolled_back\|rejected\|all, pending_only=0\|1, limit=1..200` | `records, pending_count, window_limit=1000, window_full, has_more` | applied 映射 committed，rejected 映射 failed |
| `POST /api/trainer/write/recover` | `target?, wal_ids?, dry_run:bool=false` | `dry_run, results, recovered_count, rejected_count` | 仅管理员；正式恢复需布防，见 §8.2 |
| `POST /api/scan/session` | `target, mode=unknown\|utf8\|utf16le\|exact\|range\|aob, value?, min_value?, max_value?, value_type?, pattern?, case_sensitive:bool?, alignment?, writable_only?, max_results=1..200` | `candidate_count, candidates, truncated` | 原生只读分析；真实参数进入只读策略门 |
| `POST /api/scan/filter` | `target, action=next\|reset, mode?, value?, min_value?, max_value?, tolerance?, max_results=1..200` | `candidate_count, candidates, truncated` | 逐轮筛选/重置 |
| `POST /api/scan/pointer-chains` | `target, target_address, max_depth=1..5, max_offset?, max_results=1..100` | `chains, truncated` | 含 resolved_address / value_preview |
| `GET /api/scan/jct/files` | — | `files<=200` | exports 内文件名 |
| `POST /api/scan/jct/rebind-preview` | `target, filename` | `entries: entry_id, status, new_address?, reason` | <=1MiB / 200 条；保留扫描会话，不写文件 |
| `GET /api/daemon/status` | — | `mode, mcp_attached, slot_count, recent_changes<=32` | 无 owner token / home 路径 |
| `POST /api/evidence/export` | `sections, window_ms=1..86400000?, note<=500?` | `JSON attachment: schema_version=1, created_at, host_redacted=true, sections, note, manifest` | 只读可用，详见 §8.5 |
| `GET /api/approval/candidates` | `status?` | `candidates<=200 (with payload_diff, validation, diagnostics)` | 候选状态见 §3.4 |
| `POST /api/approval/candidates/validate` | `candidate_id` | `candidate` | 管理员；无布防要求 |
| `POST /api/approval/candidates/promote` | `candidate_id, reason, target?` | `candidate, reason` | 布防；CAS / 熔断门 / 唯一原子审计 |
| `POST /api/approval/candidates/reject` | `candidate_id, reason, target?` | `candidate, reason` | 布防；原因持久化 |
| `GET /api/approval/rules` | — | `rules (breaker_blocked, breaker_hint)` | 参数脱敏 |
| `POST /api/approval/rules` | `rule or {rule_id, enabled:bool}` | `rule` | 布防；保留启停前的真实模板与 source_trust |
| `DELETE /api/approval/rules` | `rule_id` | `deleted` | 布防；永久熔断规则拒绝删除 |
| `GET /api/approval/ooda` | — | `loops` | 退休前保存熔断事实 |
| `POST /api/approval/ooda/stop` | `loop_id` | `stopped` | 管理员，无需布防；未开放启动入口 |
| `POST /api/trainer/trace/start` | `target, path, max_hits=1..500, duration_s>0..60` | `trace result` | 布防；仅 Python LiveStateSlot / CDP |
| `POST /api/trainer/trace/stop` | `target` | `trace result` | 布防；仅停止本 UI 会话 |
| `GET /api/trainer/trace/hits` | `target, after=0..500` | `active, events<=500, next_after, error?` | 仅读本 UI 本代命中 |
| `POST /api/trainer/radar/find` | `target, type_name, limit=1..200` | `heap matches` | 布防；Python / CDP |
| `POST /api/trainer/radar/promote` | `target, path, name, confirm=slot_id` | `promotion result` | 布防加确认；登记只读地址 |

Trainer 基础 `scan` 的模式为 `mode=exact|range|aob|changed|unchanged|increased|decreased`，类型为 `value_type=i32|u32|i64|u64|f32|f64|bytes`；首扫仅 exact/range/aob。非原生槽拒绝 AOB/bytes 和后续 range 扫描。字节数组须为 1..256 个 0..255 整数。附着拒绝非 true 的 `inspect_only` 或非 `inspect_only` 的 `access_mode`（`readonly_enforced`）。分离关闭关联监视，拒绝含混 PID 并保护共享 PID 资源；监视值中的 NaN/Infinity 归一化为 null。

### 8.2 布防写入与 WAL 恢复

`X-Jizai-Arm` 携带布防令牌，绑定解析后的 slot ID、实际槽对象及 60 秒单调时钟 TTL；替换槽对象使旧授权失效。只读槽写入返回 403 `readonly_slot`；未布防为 409 `not_armed`、到期 409 `arm_expired`、跨目标 403 `arm_target_mismatch`、版本冲突 409 `rev_conflict`、反作弊拒绝 403 `anticheat_blocked`。整数参数拒绝 bool。布防密钥仅在 arm 响应返回，不通过 SSE 广播。

`mutate/undo/redo/commit` 共用每目标 20 次/秒、容量 20 的令牌桶，超限返回 429 `rate_limited`；冻结声明另限每槽 32 / 全局 128（`freeze_limit`）。写入复用策略、回执、审计及原生 WAL，反作弊拒绝不消耗布防。PANIC 停止冻结并撤防；正常 UI 关闭仅移除自己拥有的冻结规则、保留外部规则并释放工作线程，两者均不静默回滚值。

JCT 文件访问限 `<home>/exports` 下安全的 `.jct.json` 文件名，拒绝路径穿越、符号链接/junction 及根目录逃逸；导出不覆盖既有文件。导入/导出不等同于任意文件系统访问。

WAL 记录对外字段为 `wal_id/target/path/before/after/source/status/created_at/rejected_reason`；pending_count 在最多 1000 条的窗口内统计，不代表整个数据库。source 区分 mutate/freeze/历史/恢复等操作；原生历史每栈最多返回最近 128 条 path/source。

提供 `wal_ids` 时须为 1..1000 个互异的小写 32 位十六进制 ID；未知 ID 为 404 `wal_not_found`，跨目标 ID 为 403 `arm_target_mismatch`。dry_run 不要求布防，但仍须管理员令牌。正式恢复要求唯一已授权目标，按 writer → provider → slot 锁序并复核槽对象；客户端提交已预览的 ID，后续未审阅写入不会自动加入。

逐条结果提供 `eligible/reason`。部分重叠选择集有意保留保守 `current_value_mismatch` 拒绝：当前字节已不同于该记录写后值，不能覆盖未选择的新写入。没有扩大恢复集合或放宽安全门。成功恢复登记本工作台版本，发出含计数的 `trainer:wal_recovered`，并追加 `native_wal_recovered` 审计。

### 8.3 原生只读 Scan Lab

Scan Lab 要求原生槽（否则 400 `unsupported_slot`），真实请求参数进入 `CapabilityScope(read_only=True)` 策略门。返回最多 200 候选及总量 `candidate_count/truncated`；UTF 模式映射原生 text 扫描并支持大小写控制。指针结果最多 100 条、深度 5，包含 `resolved_address/value_preview`。重绑定仅接受 exports 内不超过 1 MiB / 200 条目的受限文件，返回 `exact/rebound/ambiguous/unresolved`，保留当前扫描会话且不写包文件。

### 8.4 追踪与堆雷达

仅支持 Python `LiveStateSlot` 与 `CdpVirtualStateSlot`，原生槽返回 400 `unsupported_slot`。四个 POST（包括堆发现）均须目标绑定布防。追踪限制为 1..500 命中、0 < duration_s <= 60；已有追踪返回 409 `trace_in_use`，本 UI 容量耗尽返回 429 `trace_limit`（最多登记 8 个槽），命中使用有界序号游标。

定时回调与清理仅作用于本 UI 本代会话；核对 Python tracer/deadline 身份及 CDP owner 标记，槽替换和外部接管不能继承旧授权。外部替换返回 `trace_replaced`，不读取、不停止外部追踪。雷达晋升还须手输 slot 确认和策略审批，仅登记只读地址；前端时间线折叠调用帧并聚合 Top 20 调用点。

### 8.5 证据附件

`sections` 为 `status/signal/trainer/observe/audit/wal` 的非空无重复子集（最多 6 个）。缺 provider 或 Signal 插件缺席时跳过对应不可用分区。Signal 仅导出现有会话摘要，不新增采集；WAL 最多读取 200 条，可按 window_ms 筛选。

服务端不写导出文件，直接返回带 `Content-Disposition` 的 JSON 附件。`manifest` 将分区名映射到该分区 canonical UTF-8 JSON 的 SHA-256（`ensure_ascii=False`、键排序、紧凑分隔符、`allow_nan=False`）。脱敏覆盖绝对路径、用户名、敏感字典键/值、真实 UI 双令牌及附着 Daemon Bearer；最终 HTTP 出口再次脱敏并重算哈希，附着响应保留附件头。客户端在 finally 回收临时下载 URL，不增加图片 CSP 来源权限。

### 8.6 审批、审计一致性与永久熔断

候选状态为 `pending_review/validated/quarantined/promoted/rejected`。晋升/拒绝须非空且最多 500 字符的 reason，并为候选载荷、既有规则和宏步骤推导出的全部目标布防；仅在载荷无目标时使用显式 target。晋升复用 staging 校验、版本 CAS、摘要/签名复查及原事务；唯一 `candidate_promoted` 审计事件包含清洗后最多 500 字符的 `reason`，拒绝也持久化清洗原因。附着转发在持久化前剔除真实 UI/Daemon 凭据。

规则启停保留原始未脱敏 `param_template/source_trust`；替换既有规则同时授权旧、新目标。启用声明经过策略预检。审批在循环退休前保存 `blocked_unknown` 事实，同引擎多工作台共享，并从审计 `ooda_rule_fire` 的 outcome_unknown 恢复；编辑/删除/晋升被阻断规则返回 409 `outcome_unknown_blocked`，停止或退休循环不会解除熔断。不开放技能启用或 OODA 启动路由。

审计查询采用 500 条窗口及有界游标分页；`before/after` 互斥，after 按有界批次推进，明确报告缺口和窗口饱和。审计 payload 非法时，记录查询返回 409 `audit_payload_not_json`，校验返回 `detail_error=audit_payload_not_json`。无编译器时技能接口 supported=false；缺少来源信息时 source=unknown / compiled_at=null。敏感参数、Authorization 与跨字段密钥回显被脱敏；前端哈希显示 12 字符前缀。

插件通用错误包括 400 非法/未知字段、403 权限/策略/路径/反作弊拒绝、404 槽/监视/文件/候选不存在、409 冲突/忙、429 容量/频率超限、503 插件已停止。`watch_busy/watch_limit/trainer_stopped`、`trainer_write_stopped`、`path_forbidden`、`invalid_scan`、`invalid_trace_request`、`invalid_approval` 按各路由保留其状态码与 error。

### 8.7 Wave 4：CT、Launcher、Vision、Analyzer、Signal Lab、Runs 与 Automation

以下路由继承 §7 的鉴权及 Host/Origin 门禁。**R** 允许只读令牌；**A** 要求管理员；**T** 另要求原有目标绑定、60 秒有效的 trainer `X-Jizai-Arm`；**S** 要求独立的 automation 作用域令牌，60 秒内仅供一次匹配操作使用。未知 body 字段被拒绝。只读保护目标状态，本地审计、分析会话和明确请求的导出仍可持久化。

| 精确方法 / 路径 | 请求 | 响应 / 权限 |
| --- | --- | --- |
| `GET /api/ct/tables` | `limit=1..200?` | `tables, limit`；R |
| `GET /api/ct/table` | `app_name` | `table`，含 entries/groups；R |
| `POST /api/ct/tables` | `app_name, entries<=500?, groups<=500?, version>=1?` | SQLite 保存结果；A，无需布防 |
| `DELETE /api/ct/tables` | body 或 query 的 `app_name` | `deleted, app_name`；A |
| `POST /api/ct/bind` | `app_name, target` | `entries`，含 resolved/value/status；R |
| `POST /api/ct/apply-entry` | `target, action=mutate\|freeze\|unfreeze, path?, value?, value_type?, interval_ms?, rule_id?, dry_run?, expected_rev?` | 原 trainer 响应；A+T，保留 WAL/审计/冻结限制 |
| `GET /api/launcher/cdp/status` | 无参数，仅复用模式 | R 只返回 `state, keepalive_available`。A 另有 `connection_id, remaining_s, last_response_age_s, rtt_ms, reason` |
| `POST /api/launcher/cdp/connection` | `action=connect, port` 或 `action=keepalive, connection_id, hold_s` 或 `action=disconnect, connection_id` | A，返回当前状态。过期标识返回 409，缺少保活策略时开启保活返回 503 |
| `POST /api/launcher/cdp/page` | `connection_id, action=cdp_open\|cdp_activate\|cdp_close` | `ok, target_ref?` | A，仅限连接复用。打开页面可传 `url?, new_window?, background?`。切换和关闭页面必须传 `target_ref` |
| `GET /api/launcher/cdp/targets` | `ports<=16?, timeout=0.1..1?` | R 可查本地 `title, ws_url`，省略带凭据的查询。已连接的 A 收到 `connection_id` 与各页 `target_ref, title` |
| `POST /api/launcher/cdp/mount` | `slot_id, ws_url, app_name?, root_expr?` 或 `slot_id, connection_id, target_ref` | A，返回 `slot_id, target`。两种挂载方式互斥 |
| `POST /api/launcher/cdp/eval` | `target, expression<=4096, confirm=slot_id` | `result` 或有界截断预览；A+T |
| `GET /api/launcher/python/processes` | — | 本端托管 `processes`；R |
| `POST /api/launcher/python/start` | `script or module, args<=32?, app_name?, cwd?, root_expr?, wait_timeout=1..15?, confirm=launch` | `launch_id, pid, slot_id, access_mode=inspect_only`；A，最多 4 项 |
| `POST /api/launcher/python/stop` | `launch_id` | `stopped, launch_id`；A，仅本端托管进程 |
| `POST /api/launcher/trace/distill` | `target, call_path, name?, app_name?, category?, effect?, summary?` | CT 蒸馏结果；A+T |
| `GET /api/vision/anchors` | — | 仅锚点元数据；R |
| `POST /api/vision/frame` | `hwnd>0, max_dim=240..960?` | `orig_width, orig_height, width, height, scale_x, scale_y, frame_sha256, encoding=rgba_b64, rgba_base64`；R |
| `POST /api/vision/roi-text` | `hwnd, roi=[x,y,w,h]?, lang<=64?` | `hwnd, roi, text, numbers, first_number`；R，仅内存 OCR |
| `POST /api/vision/locate` | `hwnd, anchor_id, roi?` | `found, score, threshold, x, y, top_left, size, scale`；R，不发送输入 |
| `POST /api/vision/anchors/register` | `hwnd, anchor_id, roi, threshold=0.5..1?, offset=[dx,dy]?` | `anchor`；A，显式裁剪最多 512×512 |
| `POST /api/analyzer/scan` | `repo_root, app_name?, max_files=1..150?, save_to_ct:bool?, force_rescan:bool?` | `app_name, saved, cached, summary, entries<=200`；R，保存需 A |
| `POST /api/analyzer/dig` | `repo_root, goal<=500, top_k=1..10?, max_files=1..150?` | 排序 `slices`，片段最多 4096 字节；R |
| `GET /api/analyzer/adapters` | — | `adapters, files<=100`；R |
| `POST /api/analyzer/adapters/emit` | `kind, app_name, port=0..65535?` | `filename, kind, preview<=120 lines, integration`；A，已有文件返回 409 |
| `POST /api/signal-lab/audit` | `corpus_dir?` | `ok, schema_valid, clean_room_valid, episode_count, total_bytes, total_lines, errors<=200`；R |
| `POST /api/signal-lab/bench` | `corpus_dir?, settle_tolerance_ms=50..2000?, budget_ms=200..10000?` | `report, episodes<=200`；R，单飞，忙时 409 |
| `POST /api/signal-lab/ingest` | 样本元数据 + `log_path, max_lines=1..2000?, long_lived:bool?` | `episode`；A，工作区内 UTF-8 明文日志 |
| `POST /api/signal-lab/record` | 样本元数据 + `argv[1..16], confirm=record, timeout_sec=1..30?, sample_interval_ms=50..1000?` | 202 `job_id, status`；A，最多 2 个活跃作业 |
| `GET /api/signal-lab/jobs` | `job_id?` | `jobs` 或 `job`，含 status/elapsed/result/error；R，保留最多 32 项 |
| `POST /api/signal-lab/jobs/cancel` | `job_id` | `job`；A，取消并回收本端录制 |
| `GET /api/runs/list` | `limit=1..200?` | 脱敏 `runs, limit`；R |
| `GET /api/runs/detail` | `run_id` | `run, handoffs`；R，log_tail <=8192 字节、signal_sketch <=512 字节 |
| `POST /api/runs/respond` | `run_id, decision_id, expected_revision>=1, answer<=2000` | applied/already_applied 响应；A，旧版本返回 409 |
| `POST /api/runs/start-demo` | `confirm=start_demo, cwd?, run_id?` | 201 `run_id, state`；A，最多 2 个活跃托管 demo |
| `POST /api/runs/cancel` | `run_id` | `run_id, state`；A，非本端运行返回 409 |
| `POST /api/automation/arm` | `scope_key=demo\|skills\|ooda\|act:<target>\|disarm` | `arm_token, scope_key, expires_in=60` 或 `armed=false`；A |
| `GET /api/automation/skills/status` | — | `skills`，含 blocked_unknown；R |
| `POST /api/automation/demo/record-click` | `session_id, hwnd, x, y, button?, label?` | `sample`；A+S(demo) |
| `POST /api/automation/demo/compile` | `session_id, name, domain?, trigger_pattern, prefer_uia_invoke:bool?, stage_candidate?` | `candidate_id, skill_id, name, status=pending_review, next_panel=approval`；A+S(demo)，始终隔离 |
| `POST /api/automation/skills/toggle` | `skill_id, enabled:bool, reason<=500` | `skill_id, enabled, reason`；A+S(skills)，保留未知结果永久阻断 |
| `POST /api/automation/ooda/start` | `loop_id, session_id, interval_sec=1..300?, max_steps=1..50?, allow_patch_persist=false?` | 本端观察循环；A+S(ooda) |
| `POST /api/automation/ooda/step` | `session_id, allow_patch_persist=false?` | OODA 单步结果；A+S(ooda) |
| `POST /api/automation/act` | `domain, operation, target, params?, max_tier=0..3?, reason, confirm=domain:operation:target` | `receipt`；A+S(act:target)，策略拒绝 403 携带回执 |

CT 条目为 `entry_id, path, alias?, group?, value_type?`，拒绝重复 ID/分组及非法路径/类型。apply 委派原 trainer 路由，保留授权、WAL 与所有权检查。Launcher 仅接受回环 `ws://`，脚本/cwd 限于引擎 home，不覆盖已有目标；求值前核查会话/槽身份。停机钩子仅终止本端托管进程。

Vision 的 base64 只是 JSON 传输编码，不构造 data URL。前端解码有界 RGBA 为 `ImageData`，使用 `putImageData`，不需要图片 URL、CSP 扩展或内联样式。完整帧只驻内存，切换目标/卸载即清空；帧及 RGBA 内容不入磁盘、审计或证据包。帧审计只含尺寸、HWND 和 12 字符哈希。仅显式登记的 <=512×512 锚点裁剪持久化。OCR 必须走内存后端；Wave 5 已提供纯内存 WinRT 后端。磁盘后端返回 503 `ocr_requires_memory_backend`，详见 §8.8。`JIZAIHOU_DISABLE_VISION=1` 令全部视觉 handler 返回 404，只读角色也适用。

Analyzer 拒绝系统/隐私目录、穿越及符号链接/junction 树。适配器写入 `home/exports/adapters`，不覆盖文件，保持既有许可边界。Signal Lab 路径限定在引擎 home 内且禁止链接/穿越；样本元数据为 `episode_id, tier=A|B|C, track, software, log_format, expected_phase?`，输出限于 `signal_lab_corpus`。作业有界且可取消，停机等待本端线程和进程回收。bench 使用 `BaselineStubDetector`，结果描述该检测器。

Runs 读取不恢复其他 owner 的快照；demo cwd 必须是引擎 home 的空子目录。响应走版本 CAS，取消/停机仅影响本端 runner。Automation 与 trainer 令牌互不替代：作用域错误 403，缺失/过期 409。act 令牌绑定目标身份及 HWND/PID/slot/endpoint/ws_url，拒绝参数越权和宏匹配。OODA 为 Tier 0 只读、单飞、最多 50 步/60 秒并受 advisor 预算约束，永不持久化 patch。未知结果在运行态和持久历史中均永久阻断。所有动作仍经过引擎策略和 live guard。

### 8.8 Wave 5：全量控件、作用域写入与纯内存 OCR

Wave 5 保持 15 个导航面板、18 个可选插件及 §7 的精确 CSP。下表记录 Wave 5 新增的 **21 条路由**。当前可用路由见 `GET /api/ui/manifest` 返回的 `api_routes`。§8.1/§8.7 既有路由继续有效，本节补充其当前扩展契约。**R**、**A**、**T**、**S** 沿用 §8.7 定义；所有受限路由在分发前以 403 拒绝 `read_only_token`，条件式路由在挂载或写入前再次核验 admin。

| 精确方法 / 路径 | 请求 | 响应 / 权限 |
| --- | --- | --- |
| `POST /api/targets/register` | `target_id?, kind?, app_name?, slot_id?, pid?, hwnd?, endpoint?, ws_url?, signal_session_id?, metadata?` | `target`；A；端点仅回环，禁止凭据/query/fragment；响应不含 metadata/端点 |
| `POST /api/targets/close` | `target_id, confirm=true 或 target_id` | 关闭结果；A；保留共享资源所有权判断；审计/事件只含目标 ID |
| `POST /api/trainer/watch-diff` | `target 或 endpoint, paths[1..64], baseline?:object, sample_delay_sec=0..10?, auth_token?` | `current, changes, changed_count`；R；端点校验回环、凭据脱敏 |
| `POST /api/trainer/write/watch` | `target, watch_path, op=eq\|ne\|lt\|le\|gt\|ge, threshold, action_path?, action_value?, action_command?, action_args?:object, interval_ms=1..60000?, cooldown_sec=0..86400?, max_triggers?, rule_id?` | 原始 `state_watch` 结果；A+T；每目标 32 / 全局 128，与改值/历史写共用 20/s 桶 |
| `POST /api/trainer/write/unwatch` | `target, rule_id` | 原始 `state_unwatch` 结果；A+T |
| `POST /api/scan/heap-find` | `target 或 endpoint, class_name, module_prefix?, attr_names<=64?, constructor_expr?, mount_prefix?, max_results=1..200?, auth_token?, confirm?` | 堆实例发现；空 mount_prefix 为 R；非空须 A 和 `confirm=mount_heap`，仍经过引擎策略 |
| `GET /api/vision/watch` | — | 有界作业摘要，不含规则文本/执行结果；R |
| `POST /api/vision/arm` | `hwnd` | `hwnd, arm_token, expires_in=60`；A；绑定窗口 |
| `POST /api/vision/act` | 视觉规则字段 + `hwnd, confirm=true, wait_timeout_sec=0..15?` | `ok, intent_id, channel_used, pre_guard_passed, error`；A；视觉单次布防，`visual_rule` 作用域 |
| `POST /api/vision/watch/start` | 视觉规则字段 + `hwnd, job_id, interval_sec=0.1..3600?, max_runs?, confirm=true` | 动作回执摘要；A；视觉单次布防，`anchor_watch` 作用域 |
| `POST /api/vision/watch/cancel` | `hwnd, job_id, confirm=true` | 动作回执摘要；A；单次布防且作业 HWND 必须匹配 |
| `POST /api/automation/skill/compile` | `name, domain, trigger_pattern, receipts<=100, input_schema?, steps_override?, stage_candidate=true?, confirm=skill/compile` | `skill_id, candidate_id, status, next_panel`；A+S(skills)；receipts 或 override 至少一项非空 |
| `POST /api/automation/macro/compile` | `name, domain, trigger_pattern, intents[1..100], input_schema?, stage_candidate=true?, confirm=macro/compile` | 同上编译摘要；A+S(skills) |
| `POST /api/automation/candidates/stage` | `kind=policy_patch\|skill, payload, target_id?, source_kind?, source_id?, confirm=candidates/stage` | `candidate_id, status=pending_review, next_panel=approval`；A+S(skills) |
| `POST /api/observe/arm` | `scope_key=uia-act\|com-probe\|disarm` | `arm_token, scope_key, expires_in=60` 或 `armed=false`；A；独立单次令牌 |
| `POST /api/observe/uia-act` | `hwnd, node_id 或 query, operation=invoke\|set_value, value?:string<=4096\|bool, confirm=uia:operation:hwnd` | `receipt`。需要 A 和对应的 observe 布防，限 UIA 层级，拒绝匹配宏。 |
| `POST /api/observe/com-probe` | `prog_id, member, action=get\|describe\|inspect\|invoke\|set, args<=16?, value?, confirm=com:action:prog_id:member` | `receipt`；A + 对应 observe 布防；COM 标识符校验及既有驱动白名单 |
| `POST /api/signal-lab/extract` | `text<=8192, template<=4096` | 模板槽位提取结果；R |
| `POST /api/signal-lab/collect` | `tier=a\|b\|c, corpus_dir?, fast?:bool, source_dir?, datasets?, ingest_specs<=20?, download=false?, confirm_download=false?, timeout_sec=1..20?, confirm=collect-<tier>` | 202 `job_id, status`；A；活跃作业 2 / 保留 32，语料目录重叠互斥、支持取消 |
| `POST /api/runs/start-profile` | `cwd, profile_file, frozen_root, run_id?, confirm=start_profile` | 201 `run_id, state`；A；路径限 home，禁穿越/ADS/链接/junction；既有合法 profile，活跃托管运行最多 2 项 |
| `POST /api/runs/watch` | `endpoint, run_id, auth_token?, after_epoch?, after_seq>=0?, max_events=1..200?` | `events, epoch, seq`；R；仅回环 JRP，禁止 query string；有界拉取、epoch 重同步、凭据/路径脱敏 |

**UIA 快照。** 调用 `jizai_observe` 时传入正整数 `hwnd`，可选 `query` 和正整数 `max_nodes`（默认 40）。查询词参与排序。快照成功时，即使 `matched_count` 为 0，也可能返回其他控件。名称、值、角色或节点 ID 包含完整查询词或按空白拆分后的任意一个词，就计为命中，匹配时忽略大小写。先过滤过小的控件和空容器，再统计命中数，最后限制返回条数。查询为空时命中数记为 0。

判断控件是否存在前，先检查 `output.truncated` 和 `output.truncation_reason`。快照不完整时，依次优先报告采集超时 `collection_timeout`、采集节点上限 `collection_max_nodes`、采集深度上限 `collection_max_depth`、返回条数上限 `max_nodes`。调高返回条数只对最后一种情况有效。快照完整时原因为 `null`。工作台还会报告显示层数上限 `web_max_depth`，以及旧驱动未指明原因的截断 `upstream`。

桌面 `jizai_act` 将窗口句柄放在 `params.hwnd`。执行 `invoke` 或 `set_value` 时，使用刚观察到的 `params.node_id` 或能唯一定位控件的 `params.query`。与窗口句柄相同的 `target` 不会用于选择控件。确需搜索该数字时请显式填写 `params.query`。桌面点击坐标是相对窗口左上角的物理像素偏移。`type_text`、`key_press`、`hotkey` 分别使用 `text`、`key`、`hotkey`。

**UIA 开关。** 在 Windows 上，`jizai_observe` 会在 `patterns` 中列出 `Toggle`，并用 `toggle_state` 单独报告 `on`、`off` 或 `indeterminate`。要关闭开关，在同一会话中调用 `jizai_act`，指定 `domain=desktop`、`operation=set_value`，将 `params` 设为 `{"hwnd":123,"node_id":"<观察到的 ID>","value":false}`。开启时用 JSON 布尔值 `true`。字符串仍按文本处理。驱动在操作前重读状态，已经匹配就跳过，状态不确定就停下。每次请求最多切换一次。成功时可查看 `post_diff` 的 `before`、`after` 和 `changed`。回读无法确认时返回 `outcome_unknown`，不会重试写入或改用鼠标。请重新观察后再决定下一步。

`trainer/attach` 新增 `mode=jrp`，使用 `endpoint, target_id, auth_token?`。Native/Python/JRP 默认 inspect-only；读写附着须 admin、`inspect_only=false` 或 `access_mode=mutable|read_write`、`allow_read_write=true`、`confirm=enable_read_write`。JRP 握手和目标身份绑定服务端凭据，浏览器不接收 auth_token。`launcher/python/start` 采用同样的显式读写选择，在 `confirm=launch` 之外另需 `read_write_confirm=enable_read_write`，凭据在服务端生成。停止/卸载核验托管进程和绑定身份。`trainer/write/commit` 后端原已存在，Wave 5 补齐前端控件，保留 A+T 授权。

Trainer 扫描与 Scan Lab session 暴露 `unknown`、`utf8`、`utf16le`、`case_sensitive`、`alignment`、`writable_only`、数值类型及有界精确/范围复扫；原生专用模式在不支持的槽位上拒绝。JCT 导出增加 `author, notes`；导入增加互斥的 `rebind_repo` / 本地 `rebind_slot`、`min_confidence=0..1`、`save:bool`。导出限 `home/exports`，禁止覆盖/链接；重绑定仓库限 home。`trainer/write/rules` 保留 `rules` 作为冻结列表别名，另返回 `freezes, watches`；detach/panic/stop 回收本端 Watch，保留其他规则。CT 控件开放既有完整 `apply-entry` 参数，包括 `value_type, interval_ms, rule_id, dry_run, expected_rev`；仍委派原 trainer 授权/WAL/审计链。

视觉规则字段为 `require_anchors, forbid_anchors`（各最多 64 项）、`target_anchor?, button, double:bool, hotkey, type_text<=4096, max_drift_px=0..4096, require_foreground:bool, min_idle_sec=0..60, scales[1..16]`（各 0.1..4）。等待上限 15 秒。锚点 offset 为有符号整数对，登记/重载/定位/连招全链保留。视觉布防头必须恰好一个；停机只 join 本工作台拥有的 runtime 身份。审计仅记 HWND/operation 与有界元数据，不含规则文本、OCR 文本或像素。

`WinRtOcrBackend.supports_in_memory=True`、`requires_temp_file=False`：PNG 字节经 JSON/base64 stdin 进入隐藏非交互 PowerShell（`shell=False`）；WinRT 采用 `InMemoryRandomAccessStream`、`DataWriter` 和 `BitmapDecoder`，writer/bitmap/stream 在 `finally` 释放。没有 PNG 路径、临时图片或文件回退。`roi-text` 要求明确的内存能力声明，磁盘后端返回 503 `ocr_requires_memory_backend`。完整帧及 OCR 图像只驻内存，只有显式登记的有界锚点裁剪持久化。子进程失败只暴露返回码，不回传 stderr 或图片载荷；canvas/CSP、审计、证据边界保持不变。

编译默认隔离至 Approval（`pending_review`）；`stage_candidate=false` 显式直接保存技能，仍须 skills 布防及确认。七域单步 act 经既有引擎策略、层级上限与 live guard，拒绝 `expect` 重试、匹配宏及目标绑定覆盖。Observe 使用独立布防与有界 COM 成员/参数校验。Signal A 使用固定命令或显式授权日志，B 默认本地官方数据集文件，下载另需两项明确布尔确认，C 使用内置受控目标；worker 错误仅暴露异常类型。目标管理发布 `targets` 事件（`target_id, kind=registered|closed`），不含凭据，客户端刷新目标快照。Profile 路由不接受 HTTP argv，命令来自 home 内已校验 profile。

#### JRP 运行事件长连接

可选插件 `connection_keepalive` 可供 `jizai run watch --endpoint <回环地址> --run-id <任务> --hold-s 3600` 使用。正整数秒数指定固定期限。命令沿用 `JIZAIHOU_JRP_TOKEN`，只在原连接上发出 `jrp.snapshot`、`jrp.listen` 和只读探测 `jrp.handshake`。按 JSON-RPC 请求编号核对响应，单独处理 `jrp.event`。省略 `--hold-s` 沿用原监听方式。显式要求保活但缺少插件时，在连接前报错。

运行卡片注册时如有该策略，工作台增加两个管理员接口。仅允许本机回环 JRP，拒绝查询串。普通 `POST /api/runs/watch` 仍可用于只读短拉取。

| 接口 | 操作 | 行为 |
| --- | --- | --- |
| `GET /api/runs/connection` | 无参数 | 只查本端状态。连接期间含 `run_id`。来源断开且仍有未读通知时，关闭状态带有 `run_id` 和 `pending_connection_id` |
| `POST /api/runs/connection` | `action=connect, endpoint, run_id, hold_s, auth_token?, after_epoch?, after_seq?` | 显式订阅并保活。返回 `connection_id`、状态和初始事件。每个工作台最多一条 |
| 同上 | `action=events, connection_id` | 每次取最多 100 条通知。队列超过 128 条时通过 `resync_required` 重新同步。来源断开后可将 `pending_connection_id` 作为 `connection_id` 分页取回未读通知，每条只能取一次。取完或建立新订阅后该字段消失 |
| 同上 | `action=keepalive, connection_id, hold_s` 或 `action=disconnect, connection_id` | 0 恢复 300 秒空闲回收。断开只结束监听，不会取消任务。陈旧标识返回 409 |

详见[通用连接管理和适配器契约](docs/connection_keepalive.md)。

### 8.9 Wave 6：浏览器回退发现与用户辅助聚焦

默认模式下，CDP 发现仍优先 `/json/list`。失败或为空时，`CdpPortScanner.scan()` 与 `engine.discover_cdp_targets()` 接受显式 `devtools_active_port`；否则先检查 `LOCALAPPDATA` 下 Chrome、Edge 和 Chromium 的标准用户数据目录，再按顺序检查宿主环境变量 `JIZAIHOU_CDP_USER_DATA_DIRS` 指定的本机绝对目录（Windows 用分号分隔）。每个目录只读取 `DevToolsActivePort`。单个文件异常时继续查找其他候选。显式指定的文件具有排他优先级。只读本地文件最多读取 4097 字节，超过 4096 字节即拒绝；文件端口须匹配被探端口，浏览器路径须为 `/devtools/browser/<id>`。回环 `PersistentCdpSession` 调用 `Target.getTargets`；普通目标保留 `id/type/title/url/webSocketDebuggerUrl/host/port`，增加 `discovery="browser_ws"`，页面端点为 `/devtools/page/<targetId>`，可沿用虚拟槽挂载。诊断记录使用 `reason_code=cdp_active_port_invalid|cdp_browser_ws_refused` 与 `host_hint`，不作为可挂载目标；Launcher 单独返回 `diagnostics`。调试确认必须由用户批准，发现流程不点击或绕过提示。

执行 `click`、`type_text`、`key_press`、`hotkey` 时，正数 `params.await_user_focus_ms` 只会被动等待。普通输入不会主动切换前台或还原最小化窗口。需要主动请求前台并还原目标时显式调用 `window_focus`。也可以用 `window_restore` 单独请求还原。

预算接受 0 到 30000 毫秒的整数，拒绝布尔值。默认 0 会立即检查输入是否已空闲 350 毫秒。正数预算覆盖等待前台和等待至少 800 毫秒输入空闲两个阶段，轮询间隔最多 100 毫秒。等待空闲期间切走前台会中止操作。经用户授权连续操作时，可以用 `ignore_human_yield=true` 跳过空闲检查，可能与用户争用鼠标。前台输入仍须通过焦点、取消、四角急停、窗口身份和几何位置检查。`speculative_batch` 不接受这个开关。

通过 `post_diff.waited_ms` 和 `phase`（`focus`、`idle`、`ready`、`guards`）查看等待耗时和阶段。聚焦被拒时回执含 `needs_user_focus`、`hwnd`、`reason_code` 和 `host_hint`。超时报告 `foreground_lock` 或 `human_input_active`。MCP 与工作台自动化使用同一组参数。

最终守卫检查耗尽预算时，回执使用 `phase="guards"` 并拒绝派发；其他最终守卫拒绝保留既有回执格式。现有 router 已按层级优先尝试受支持的 CDP 操作，再到 Tier 3。Desktop 物理坐标不自动翻译为 CDP CSS 视口坐标；调用方显式使用受支持的 CDP 操作及绑定。

#### 显式连接与可选保活

启用 `--cdp-reuse` 时，扫描只做 HTTP 发现和本地文件校验。需要浏览器授权时返回 `cdp_connect_required`。状态查询不发起扫描。独立工作台启用全部内置插件时，基础配置有 139 个方法与路径组合。CDP 复用增加 3 条路由，JRP 持久订阅增加 2 条。客户端以 `GET /api/ui/manifest` 返回的 `api_routes` 为准。

1. 完整 MCP 调 `jizai_trainer_attach(action="cdp_connect", port=...)`，拿到 `pending` 和 `connection_id`。若目标浏览器提示调试授权，由本人确认，等待上限 60 秒。通过 `jizai_cdp_targets(status_only=true)` 查状态。拒绝、取消或超时后须手动重连。
2. 状态为 `connected` 后，用 `jizai_cdp_targets(connection_id=...)` 选页，再调 `jizai_trainer_attach(action="mount_cdp", connection_id=..., target_ref=..., slot_id=...)`。同一任务中的 `jizai_state_inspect(target=..., path=...)`、`jizai_cdp_eval(slot_id=..., expression=...)` 和支持的页面动作复用该槽位。原有 `ws_url` 直连方式独立使用。Launcher 求值仍需布防并手输槽位 ID。
3. 普通空闲 300 秒后释放。可选插件 `connection_keepalive` 通过 `connection.keepalive.plan` 提供策略。用 `jizai_trainer_attach(action="cdp_keepalive", connection_id=..., hold_s=3600)` 设固定期限，传 0 关闭保活并恢复普通计时。空闲 30 秒发一次 Ping，5 秒未收到匹配的 Pong 进入 `suspect` 并暂停操作，等 5 秒复核一次。忙碌时推迟探测。状态查询和心跳不续期。
4. 用 `jizai_trainer_attach(action="cdp_disconnect", connection_id=...)` 取消等待或立即断开。收到关闭帧、EOF、复核失败或到期时状态变为 `closed`，旧绑定失效，结果未知的操作不重放。安装、回退和模拟测量见[操作指南](docs/launcher_cdp_session_reuse.md)。

同一任务主动重连同一浏览器实例时可复用浏览器签发的调试授权，令牌仅驻留内存，不出现在协议参数或返回值中。Windows 独立完整 MCP 可通过宿主环境变量 `JIZAIHOU_CDP_SHARE_KEY` 选择[同一桌面客户端内的连接共享](docs/launcher_cdp_session_reuse.md)。各窗口仍要显式连接，独立管理连接编号、页面引用、槽位与保活。最后一个窗口退出时关闭浏览器连接。

## 9. 前端上下文、主题与 SSE

侧栏采用原生可折叠分组：核心观测（`overview`、`signal`、`signal_lab`、`observe`），修改与逆向（`trainer`、`ct_table`、`scan_lab`、`trainer_trace`、`analyzer`），视觉与运行（`runs`、`vision`、`launcher`），审计与自动化（`audit`、`approval`、`automation`）。组内保留面板 order，外部面板进入独立扩展组；命令面板切换会展开目标组并更新唯一的 `aria-current=page` 按钮。390px 下导航变为工作区上方的双列区块，宽表局部滚动。只读角色还隐藏 Analyzer 已禁用的保存/导出控件和 CT 冻结输入。

`ctx` 提供 `api`、`subscribeSSE`、`target`、`theme`、`openPopout`、`registerPanel`、`registerPopout`、`registerTheme`、`registerTopbarWidget`、`registerCommand`、`kit`、`manifest`。`registerCommand(id,{title,group,hotkey?,run,when?,confirm?})` 原子校验并返回 disposer；重复快捷键告警且保留首个注册者，插件激活失败时回滚命令/快捷键槽。

Ctrl+K / Ctrl+P 打开命令面板，模糊子序列匹配最多显示 100 条；方向键/Enter/Escape 操作，关闭归还焦点，不劫持可编辑输入。内置面板/弹窗/目标/主题/quiet 命令；Trainer recover/panic/lock-readonly 仅管理员且写插件激活时可用。PANIC 二次确认，锁只读携带解析后的 slot 确认。`ctx.kit` 提供最多 200 行表格、badge、折叠 JSON 树、状态/确认控件与用户点击复制哈希；只创建文本节点，不解释传入标记。

`mystes-pack` 沿用四个既有预设 ID：`moss-tactical`、`endfield-paper`、`monet-linen`、`phantom-crimson`。现有第四套实际 ID 是 phantom-crimson，并非 phantom-noir，不新增预设或别名。CSS Token 色卡为准，另保留 `bare-default`。`shinobu_studio_preset`、`shinobu_studio_quiet` 持久化预设/降噪，`jizai_workbench_theme` 存主题 ID；主题/目标通过 BroadcastChannel 与 storage 事件同步。quiet 与 prefers-reduced-motion 关闭动效；繁杂写入底层控件、Scan Lab 指针链/重绑定默认折叠，窄屏宽表局部滚动。

API token 由 URL fragment 进入 sessionStorage，立即通过 history.replaceState 清洗地址栏。SSE 以带鉴权的 fetch 访问 `GET /api/events?topic=...`，首帧 `hello` 为工作台快照，此后按 topic 发 JSON 事件。每订阅者队列 64 帧，满时丢弃最旧帧，空闲每 10 秒发心跳；发生缺口后客户端须刷新快照，不提供持久重放保证。

| topic / kind | 关键载荷 |
| --- | --- |
| `hello` / 每个订阅 | 工作台快照；`system` 可供订阅，但内置端不周期发布状态 |
| `signal` / `fact`, `log`, `session_closed` | session_id、ts；按事件附 fact / line |
| `trainer` / `watch_tick` | watch_id、target、ts、sequence、changed_count、changes、current |
| `trainer` / `watch_closed`, `watch_error`, `slot_detached` | watch_id/error 或 slot_id |
| `trainer` / `armed`, `panic`, `wal_recovered` | target/expires_in；unfrozen_count/disarmed_count；recovered_count/rejected_count |
| `trainer` / `trace_stopped`, `trace_error` | target；trace_error 另含 error |
| `daemon` 与 `trainer` / `slot_attached`, `slot_detached`, `rev_bumped` | slot_id；rev_bumped 另含 current_rev、conflict_source |
| `daemon` / `connection_error` | error 类型 |

共享模式每 250ms 观察槽位缓存版本，standalone 不启动此线程，`recent_changes` 保留 32 条。`rev_bumped.conflict_source=workbench|external` 使用真实写回执、冻结规则实例及有界版本历史判定。`FreezeRule` 输出含 `instance_id`，用于识别外部复用同 rule_id 的新实例；本端/外部混合版本保持 external，附着端转发 owner 判定，不二次推断。原 freezer 审计字段与条数不变。

`ctx.subscribeSSE` 在断网、服务重启或 EOF 后按 500/1000/2000/4000/5000ms 重连（封顶 5000），成功连接重置退避并清除对应断连提示；HTTP 401/403、disposer 及 pagehide 中止连接并清除重连计时器。重连后无需刷新页面即可重新接收 hello/事件。

## 10. 验证基线

Wave 6 main 两种插件模式各通过 975 项测试，`ResourceWarning` 为 0。signal audit 校验 73 个 episode，schema 与 clean-room 全有效；joint benchmark 的 `within_budget=true`。聚焦测试注入输入/窗口探针与虚拟时钟，发现测试使用回环假浏览器 WS 并验证虚拟槽挂载。无头 Chrome 四预设 × 15 面板 × 1280/900px 共 120 组，加裸皮/只读 60 组，全部通过；无页面溢出、锚点/OCR 重叠或 console/page/CSP 错误，审计数一致，mock 输入为空。既有断言、工具数量、CSP 与冻结路径保持不变。

Wave 5 装配分别设置 `JIZAIHOU_DISABLE_PLUGINS=0`、`=1` 运行 `python -B -W error::ResourceWarning -m unittest discover -s tests -v`，另执行 `python -B -m jizaihou.cli signal audit`（ok/schema_valid/clean_room_valid 全 true）。两种模式各发现 959 项测试，当前总数记录在 `AGENTS.md`。单测注入模拟后端，绝不发送真实主机鼠键或截取主机窗口。T01 的 11 条布防写入黑盒契约保持有效。Wave 5 无头 Chrome 验证覆盖 15 面板 × 四套既有预设共 60 组、全部 Wave 5 能力的前端控件与鉴权接口、只读 403、严格 CSP 和资源回收。Wave 4 另已覆盖 1440/390px、quiet/减少动效、计时器、favicon 及 SSE 停服恢复。
