# Jizaihou（自在法）— 集成协议与架构契约（`v0.9.0`）

<p align="center">
  <a href="PROTOCOL.md">English</a> · <strong>简体中文</strong> · <a href="README.md">README</a> · <a href="README_ZH.md">README (中文)</a> · <a href="docs/JRP_SPEC.md">JRP/1.1 协议规范 (MIT)</a> · <a href="AGENTS.md">架构导览</a> · <a href="CHANGELOG_ZH.md">更新日志</a> · <a href="LICENSE">许可证</a>
</p>

> **契约基线**：`jizaihou` **`v0.9.0`** · **作者**：[`琢玹 (zanex-dev)`](https://github.com/zanex-dev) · **源仓**：[`zanex-dev/jizaihou`](https://github.com/zanex-dev/jizaihou) · **运行环境**：Python `>=3.15`（`dependencies = []`） · **CLI**：`jizai`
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
| `JIZAIHOU_HOME` | 目录路径（默认 `~/.jizaihou`） | 存放 `jizaihou.db`、`anchors/`、`signal_corpus/` 与本地槽发现记录；显式传入 `home=` 时优先于环境变量。 |
| `JIZAIHOU_DISABLE_PLUGINS` | 真值：`1`、`true`、`yes`、`on`（不区分大小写） | 全局关闭 `JizaiKernel` 的 `entry_points("jizaihou.plugins")` 自动加载，进入**纯裸核模式**。 |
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

### 2.2 已知长尾问题与暂未修复清单（`v0.9.0` 实况）

以下均为当前 `v0.9.0` 仓内经源码实证的真实边界与长尾项，集成方须显式适配：

| 序号 | 所属模块 | 实证现状与限制 | 集成方建议做法 |
| --- | --- | --- | --- |
| 1 | **裸核无内置顾问** | 裸核下 `engine.escalation_advisor` 默认为 `None`，OODA 无法自行向大模型求助。 | 通过 `kernel.providers.register("escalation_advisor", ..., priority<1000)` 或 `jizaihou.plugins` 热挂载外部 `EscalationAdvisor`。 |
| 2 | **非 Win32 / 无图形后端降级** | 非 `win32` 平台且未手动注入后端时，`capture_backend`、`input_backend`、`roi_reader`、`visual_runner` 自动降级为 `None`；`VisionRoiSignalSource` 捕获异常后转为 `status="degraded"` 只读降级态（不支持跨平台通用 GUI 注入）。 | 无头单测注入 `MockWindowCanvasBackend`；非 Win32 生产环境聚焦 Tier 0（`JRP/1.1`/`.CT`/CLI）+ Tier 1（`CDP`）+ PID/日志信号。 |
| 3 | **`outcome_unknown` 不可逆永久熔断** | 规则执行回执包含 `post_diff["execution_state"] == "outcome_unknown"` 时，`SignalRuleTrigger` 将 `(target_id, rule_id)` 永久置入 `breaker_state="blocked_unknown"`（返回 `skipped_reason="outcome_unknown_blocked"`）。 | **严禁自动重试。** 须人工核实外部真实状态后，通过变更规则动作定义（`update_rules`）或重建触发器显式复位。 |
| 4 | **`PidAttachSource` 关键探针降级与单调时钟** | 当进程探针出现 `identity_unavailable`、`process_unavailable_or_access_denied` 或 `pid_identity_changed` 时，`LiveSignalSession.poll()` 会将 `SETTLED_DONE` 保守强转为 `STALLED_DRIFT`（并清空 `settled_at_ms`）；直喂 `SignalStreamKernel.feed()` 遇 `ts_ms` 回退直接抛 `ValueError`。 | 外部 `SignalSourceProtocol` 喂入 `ts_ms` 须单调非递减（经 `LiveSignalSession` 采集时内部会自动钳位到 `max(self._ts_ms, event.ts_ms)`），并检查 `packet.capabilities` 告警。 |
| 5 | **冻结信号子核与日志枚举拆组取舍** | `jizaihou/signal/kernel.py`（`111` 行）与 `contracts.py`（`59` 行）被 AST 与 git 永久冻结；默认 `templates.py` 对有界大写枚举常量（基数 `< 6` 或熵 `< 2.25` bits）保守保护，在 15 组 Loghub 考卷的 2 组（`Android`、`Hadoop`）带来轻微召回拆组（见 [docs/signal_v2_validation.md](docs/signal_v2_validation.md)）。 | 一切 v2+/二代信号扩展只能经 `SignalComponentRegistry` 四槽或外层包滤波实现，严禁修改 `signal/kernel.py`。 |
| 6 | **受控 CLI 范围与默认宏封签密钥** | `jizai run exec`（`ControlledRunProfile`）当前仅支持静态非交互 `argv`（`shell=False`、`stdin=DEVNULL`、`attempt=1`），未跟踪文件仅记文件名，暂不支持交互式 PTY 转发；`JizaishikiCompiler` 默认公开 `integrity_only` 密钥。 | 交互式 TTY 暂勿走 `jizai run exec`；需要共享密钥认证宏时务必配置 `JIZAIHOU_MACRO_HMAC_SECRET` + `require_custom_secret=True`。 |
| 7 | **跨仓桥接钩子与宿主总线约定差异** | `JizaiShinobuPlugin.register_hooks()` 调用 `hook_bus.register("pulse", ...)`，但 `shinobu-public` 的 `HookBus` 仅暴露 `.on()` 且不发射 `"pulse"`，同时该桥未监听 `before_turn`；此外 `RasenEngine` 不自动发射 `rasen.sandbox.attach`，`JizaiEngine` 亦不自动发射 `jizai.playbook.updated` / `jizai.skill.suspended`。 | 多核联合装配时须显式调用 `plugin.attach(sandbox)` / `inject_trailing_copilot_context()`，或由编排器总线转接/发射上述跨仓事件，勿依赖静默空挂的 `pulse`。 |

### 2.3 二代 `Filter / Denoiser` 预留接入位（V1 零代码改动、恒等透传）

在 `v0.9.0` 中，以下三个二代 `Filter / Denoiser` 槽位均处于**恒等透传（Identity Pass-Through）**状态，**零改动任何 `.py` 源码**，且**绝对不触碰冻结的 `jizaihou/signal/kernel.py`**：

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
| **SQLite 中枢（`jizaihou/core/storage.py`）** | `SCHEMA_VERSION = "1"` | WAL 模式（`synchronous=NORMAL`、`foreign_keys=ON`、`busy_timeout=5000`）；**`11` 张表**：`meta`、`action_receipts`、`compiled_skills`、`audit_events`、`audit_meta`、`trainer_tables`、`skill_runtime_state`、`signal_trigger_rules`、`automation_candidates`、`cli_runs`、`cli_handoffs`。 |
| **SemVer 策略** | `0.9.0`（SemVer 2.0.0） | `0.x` 保持槽位名、`JRP/1.1` 错误码、`JCT 1.0` 与 SQLite `SCHEMA_VERSION="1"` 向后兼容；`jizaihou/signal/kernel.py` 永久冻结。 |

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
| **统一命令行 CLI** | `jizai <subcommand>`（`jizaihou.cli:main`） | 12 组子命令：`status`、`windows`、`act`、`run`、`trainer`、`cdp`、`uia`、`anchor`、`signal`、`skills`、`audit`、`mcp`。 |

### 4.2 异常与降级矩阵

| 异常 / 触发条件 | 微内核 / 引擎行为 | 恢复与排查路径 |
| --- | --- | --- |
| 插件 `setup(ctx)` 抛异常 | 自动调用 `_cleanup_plugin_slots` 原子清理，记录 `PluginLoadRecord(status="failed")`，不影响内核与其他插件。 | 查看 `engine.status()["plugin_records"]`，修复或通过 `JIZAIHOU_DISABLED_PLUGINS` 屏蔽。 |
| `before_act` / `after_act` 钩子抛异常 | 异常被捕获进 `HookEmitResult.errors` 并打日志，主执行链不受中断。 | 核查日志或钩子返回值，卸载异常插件。 |
| `escalation_advisor` 缺失、异常或超时 | OODA 记录错误并按指数退避（`1s`→`60s`），0-Token 本地规则持续工作；迟到或过期决策自动丢弃。 | 热挂载/修复顾问 Provider，或调用 `engine.ooda.configure_budgets(...)` 调整预算。 |
| 非回环 JRP/CDP 地址或可写 JRP 缺 `auth_token` | 解析期或 `start()` 立即拒绝（`-32001` 未鉴权 / `ValueError`）。 | 仅绑定 `127.0.0.1`/`localhost`/`::1`，并传入一致的 `auth_token`。 |
| 写入 `inspect_only` 槽或 `writable=False` 地址 | 硬返回 `ReadOnlyAddressError` / JRP `-32004`，严禁静默降级至 Tier 3。 | 若确实需要写入，显式以 `access_mode="mutable"` + `auth_token` 重挂。 |
| 动作回执返回 `execution_state="outcome_unknown"` | 路由器阻断自动重试与视觉降级；`SignalRuleTrigger` 永久熔断为 `blocked_unknown`。 | 人工核实外部状态后再更新/重置规则。 |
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
| 规则被跳过且原因为 `outcome_unknown_blocked` | 此前执行返回 `execution_state="outcome_unknown"` 触发不可逆熔断。 | 人工核实外部状态后，通过更新规则定义或重建触发器复位。 |
| `ValueError: 流式事件须按时间非递减喂入` | 直接向 `SignalStreamKernel.feed()` 喂入了乱序 `ts_ms`。 | 按 `(ts_ms, isinstance(ev, ProcessPulseSample))` 归并排序，或改用 `LiveSignalSession`。 |
| `-W error::ResourceWarning` 报未关闭资源 | `JizaiEngine`、`LiveSignalSession`、`JrpSlotServer` 或桥接插件未显式关闭。 | 一律使用 `with` 上下文管理器或在 `finally` 中调用 `.close()`。 |
| `test_clean_room_gate_no_host_paths_or_private_names` 失败 | 仓内 `.py`/`.md`/`.toml`/`.yaml` 混入了宿主机家目录绝对路径或私有扩展包名。 | 改用相对路径或 `tempfile.TemporaryDirectory()`，并清理私有包引用。 |
