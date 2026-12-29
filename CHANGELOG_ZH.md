# 更新日志 (Changelog)

[English](./CHANGELOG.md) | **简体中文**

**`jizaihou`（自在法）** 的所有重要版本演进与安全加固均记录于本文件。

格式遵循 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/)，版本号遵循 [语义化版本 2.0.0](https://semver.org/lang/zh-CN/)。

---

## [Unreleased]

## [0.11.0] - 2026-12-29 — 数据库备份、浏览器标签页与 Windows 控件

- **运行中也能备份。** 用 `jizai backup run` 或工作台的 Audit 面板创建 SQLite 快照，恢复前可校验快照文件的 SHA-256 和审计链。自动备份默认关闭，可按快照数量和总容量限制保留范围。`jizai backup restore <snapshot_id>` 默认只预检，加上 `--apply` 才会替换数据库。
- **查看资源占用。** `jizai status` 和 Audit 面板会显示自在法的内存占用、线程数和活跃会话，并在 SQLite 预写日志过大时提醒你。命令行只在指定 `--top-processes` 时采样其他进程。
- **在后台标签页操作。** 开启[浏览器连接复用](docs/launcher_cdp_session_reuse.md)后，完整 MCP 和工作台都能新建标签页或窗口、切换和关闭标签页。挂载页面后，用唯一匹配的 CSS 选择器就能点击控件或替换文本，桌面鼠标保持原位。断开连接会保留标签页。
- **复用已获授权的浏览器连接。** 如果浏览器签发了授权令牌，同一任务手动重连时可以复用内存中的令牌。在 Windows 上，同一可信客户端的多个会话可选择共用一条连接，各自管理页面引用和保活时长。安装[保活插件 0.2.0](https://github.com/zanex-dev/jizai-addons/blob/main/CHANGELOG_ZH.md)后，调用 `jizai_cdp_targets(status_only=true, include_skill=true)` 可同时获取操作指南和连接状态。
- **看清 Windows 控件状态。** UI 自动化快照会显示匹配数量、截断原因、选中的标签页和开关状态。可用布尔值设置开关并核对回读结果。键鼠操作等待焦点时不再主动切换前台窗口，需要切换时显式调用 `window_focus`。
- **一次匹配多个相关字段。** `NativeProcessSlot.scan_struct` 和 `jizai_trainer_radar(action="struct_scan")` 支持在限定范围内按多个字段筛选原生内存中的记录，并提取匹配值。Windows 进程列表会在可用时显示可执行文件路径。
- **支持标记整数。** 原生槽位现在可以读取、扫描和按权限写入 32 位 `ruby_fixnum` 和 `v8_smi`。
- **启动与维护。** 包导出和部分引擎组件改为按需加载。多个客户端首次同时打开数据库时，若 SQLite 正在启用 WAL，其他客户端会重试。CI 会对照源码检查[符号索引](AGENTS.md)。

### 应用接入与工作台

- 新增 `python -m jizaihou.cli trainer demo`，用临时农场演示两次只读采样。[C# 示例](docs/JRP_PROTOCOL_QUICKSTART.md#zh)和[检查脚本](tools/check_jrp.py)覆盖只实现握手与根读取的应用。
- 工作台和 MCP 可从每次采样的一份根快照中比较多个字段，区分缺失字段、截断响应和 JSON 空值。
- Python 安装包补齐工作台资源。浏览器连接复用可按需开启。通过[可选保活插件](docs/connection_keepalive.md)可维持已建立的浏览器连接或 JRP 运行事件订阅。
- [日志导入](docs/signal_observation.md#zh)区分真实时间戳与行序，实时观测保留首次确认的进程退出时间。
- [JRP 适配器](docs/JRP_SPEC.md)的握手会说明是否要求 `expected_rev` 以及 `commit` 的含义。升级已有 Node、Blender 或 Godot 适配器时，请重新生成模板并合并本地改动。Python 宿主可通过 `history_hooks` 接入自己的撤销记录。实际写入后的校验失败时，驱动不会重放写入。
- 在工作台地址的 `#` 片段中设置 `panel=trainer`，可直接打开已注册的修改器面板。

### 修复与 CI
- **跨平台 CI 与单测确定性加固（`jizaihou/bridges/web_ui.py`、`tests/`）**：
  - 修复 Windows 8.3 短临时目录路径解析与 Linux 平台/`WINFUNCTYPE` 测试桩兼容问题。
  - 放宽 Windows CI 环境下 `test_wave61` 的 Node ESM 冷启动超时阈值，并在 `trainer_write` 速率限制契约测试中冻结单调时钟，消除云端 runner 调度抖动。

---

## [0.10.0] - 2026-12-17 — 15 面板回环 Web 工作台、原生进程内存槽与 WAL 恢复、共享引擎 Daemon、`mcp-desktop` 与「映界」壳层

基于 Python `>= 3.15` 纯标准库（`dependencies = []`）的重大演进版本：将 **`jizaihou`（自在法）** 从纯桥接微内核全面扩展为完整的本机操作工作台，集成守卫式原生进程内存扫描、写前 WAL 恢复、鉴权共享引擎 Daemon、桌面专属 MCP 档位（`jizai mcp-desktop`）、实机宿主发现/让权增强与 **Between（映界 / 两个窗口之间）** 界面壳层（裸核与全插件双模式 **`1,006/1,006` 项单测在 `-W error::ResourceWarning` 下全绿通过**）。

### 新增与升级
- **15 面板回环 Web 工作台与「Between（映界）」壳层（`jizai ui`、`jizaihou/bridges/web_ui*.py`、`ui_assets/`）**：
  - 新增双令牌（`admin` / `read_only`）本机回环工作台：集成 **15 个导航面板**、**18 个可选内置插件**、**132 组精确 HTTP 路由对**、5 个独立实时流式弹窗（`live-pulse`、`signal-stream`、`window-inspector`、`memory-watch`、`audit-tail`）、全局命令面板、布防写控审批与永久熔断机制，全程零第三方前端依赖与严格 CSP。
  - 全栈面板覆盖信号流与离线信号实验室、窗口观测、修改器与 CT 表工作区、扫描实验室、追踪会话与堆雷达、多语言源码分析器、CDP 与零改源码启动器、纯内存 RGBA 视觉画布与内存 WinRT OCR（整帧永不落盘、不入审计与证据包，仅显式有界锚点裁切持久化）、受控 CLI 运行卡、审计/审批/自动化台、共享 Daemon 控制以及脱敏校验和证据导出。
  - 落地 **「Between（映界 / 两个窗口之间）」** 壳层升级：追加 `between-light`（映界·白昼）与 `between-night`（映界·曜夜）双预设（保留原有 4 套主题且默认启动预设不变）、15 个内联 SVG 导航图标、外观弹窗、顶栏 `#spotlight`、`ctx.hasPanel()` / `ctx.navigate(id, prefill)` 跨面板跳转桥、带显式勾选确认的 Vision → Signal 联动、CT 表操作列降噪、统一 ledger 审计计数与共享纯文本空态。
- **原生进程内存槽、大内存向量化扫描与写前 WAL 恢复（`jizaihou/state/native_slot.py`、`native_pointer_scan.py`、`write_wal.py`、`backends/win32_memory.py`）**：
  - 新增守卫式 `NativeProcessSlot`，支持数值、文本、AOB、未知初值与有界指针扫描、特征签名重绑及管理员确认门控的原位读写切换。
  - 新增写前 WAL 持久化（SQLite `write_wal` 表）与显式恢复接口（`list_native_wal` / `recover_native_wal`），对重叠写操作采取保守拒绝策略。
  - 升级原生扫描管线：4 MiB 分块读取、按模式分档预算（`unknown` 维持 16 MiB 默认 / 64 MiB 上限；值/AOB/文本支持 4 GiB 默认 / 8 GiB 上限 / 500k 候选）、`start_address` / `end_address` 区间分段与 `next_address` 续扫游标、`bytes.find` / 最长字面量锚点 / `struct.Struct.iter_unpack` / `heapq.merge` 向量化提速，以及指针扫描上限扩容（单区 64 MiB / 总量 512 MiB）。
- **鉴权共享引擎 Daemon 与请求级令牌分权（`jizaihou/bridges/engine_daemon.py`、`jizai daemon`）**：
  - 新增回环鉴权共享引擎守护进程 RPC，支持本地多客户端协作，并落地只读 Scope 与 Web 请求级令牌角色隔离。
- **MCP 三档安全 Annotations、`jizai mcp-desktop`（16 工具桌面档）与 2 MiB 预览帧硬限（`jizaihou/bridges/mcp_stdio.py`、`jizaihou/cli.py`）**：
  - 为全部 26 个 MCP 工具补齐三档显式 `annotations`（4 个低敏诊断只读；9 个高敏观测刻意设 `readOnlyHint=False, openWorldHint=True` 防宿主静默放行；13 个写工具设 `destructiveHint=True`）。
  - 新增独立子命令 `jizai mcp-desktop`（暴露 16 工具：13 只读观测 + 仅限 `desktop` 域的 `jizai_act`、单次 `jizai_visual_act` 与桌面 `jizai_demo_compile`），强制仅连本地引擎并将 `CapabilityScope.allowed_operations` 向下透传至宏步骤，严格屏蔽进程附加、状态修改、冻结与 CDP 脚本执行。
  - 为 `jizai_trainer_radar` 新增 `start_address` / `end_address` / `preview_limit` 参数，并施加重序列化后 2 MiB 预览字节上限以安全留在 8 MiB MCP 单帧限额内。
- **实机浏览器发现、有界聚焦等待与 Wave 6.1 可选让权诊断（`protocol/cdp_bridge.py`、`router.py`、`security/live_guard.py`）**：
  - CDP 在 `/json/list` 不可用时支持回环 `DevToolsActivePort` / 浏览器 WebSocket 回退发现（标记 `discovery=browser_ws` 并输出明确拒绝诊断），保持浏览器调试授权手动可控。
  - 桌面单步动作新增有界 `await_user_focus_ms`（`0..30000`，默认 `0`：等用户切焦 → 静止 `≥ 0.8s` → 走完整 human/live 守卫）以及 Wave 6.1 可选真人让权诊断。

### 变更与增强
- **Tier 2 UIA 默认切换混合后端并禁止静默降级（`engine.py`、`channels/tier2_uia.py`、`backends/win32_uia.py`）**：默认切换为 `Win32HybridUiaBackend`（COM STA 优先），遇 `fallback_allowed=False` 或 `execution_state="outcome_unknown"` 时严格上抛，不再静默回落原生句柄。
- **`JRP/1.1` 动态握手方法宣告与 Web Trainer 远程能力感知（`protocol/jrp.py`、`bridges/web_ui_trainer.py`、`ui_assets/plugins/trainer.js`）**：`jrp.handshake` 按实际 `event_bridge` 挂载与 `readonly` 状态动态宣告 `jrp.listen` / `jrp.snapshot` / `jrp.respond`；Web Trainer 以白名单缓存净化后的能力摘要（不泄令牌与端点）、按能力启禁用控件，并重构双栏舞台、支持批量路径读取、浮点容差、一键锁回只读与 IME 输入保护。

### 修复、安全与验证
- **阻断静态路由暴露 `_versions/` 备份（`bridges/web_ui.py`）**：工作台静态资产路由硬拒绝任何 `_versions/` 历史留底路径访问（`45834b6`）。
- **全量回归验证**：`JIZAIHOU_DISABLE_PLUGINS=1` 与 `JIZAIHOU_DISABLE_PLUGINS=0` 双模式 **`1,006/1,006` 项单测全绿**（零 `ResourceWarning`），`jizai signal audit`（73 组 / 36,343 行零泄露）与 `jizai signal bench`（`within_budget=true`）全部通过。

---

## [0.9.0] - 2026-12-07 — 公开首发版：双轨 0-Token 信号微内核、JRP/1.1 事件交棒、纯 ctypes COM UIA、候选隔离晋升与全栈加固

**`jizaihou`（自在法）** 基于 Python `>= 3.15` 纯标准库（`dependencies = []`）的首个公开源码版本，完整贯通四级桌面执行瀑布流、冻结双轨 0-Token 信号微内核、`JRP/1.1` 事件驱动受控 CLI 闭环、纯 `ctypes` COM STA `IUIAutomation` 以及 `CandidateStagingGate` 候选隔离晋升门禁（裸核与全插件双模式 **`654/654` 项单测在 `-W error::ResourceWarning` 下全绿通过**）。

### 新增与升级
- **双轨 0-Token 信号微内核（`jizaihou/signal/`、`jizaihou/vision/signal_source.py`）**：
  - 冻结四槽信号微内核（`kernel.py` < 200 行）及 v2 默认插件：多列日志剥头/附注折叠适配器（另提供可选 `MultilineStackAdapter`）、有界基数熵延迟并查集模板挖掘（15 组公开 Loghub-2k 共 30,000 行真值盲测成对 Micro F1 **`0.9978`**、压缩比 **`24.21×`**）、进程体征与日志联立相位状态机（深计算误报 **`0.0%`**、让渡与崩溃挂死召回 **`100%`**），以及带周期零漂移 `_reanchor()` 的 EWMA-CUSUM 惊奇度摘要（硬限 `≤ 512` UTF-8 字节）。
  - 新增分级只读采集源（`PidAttachSource`、`FileTailSource`、`VisionRoiSignalSource`）、`LiveSignalSession`、`SignalFactPacket`，补齐 `jizai signal {watch,extract,audit,bench,...}` 与只读 MCP 工具 `jizai_signal_snapshot`（总计 26 工具 / 13 只读）。
- **六槽微内核、OODA 控制主干与候选隔离晋升门禁（`jizaihou/core/`、`jizaihou/compiler/`）**：
  - `ProviderRegistry` 扩展至 6 槽（新增 `escalation_advisor`），支持 `JizaiEngine.refresh_providers` 热装配与原子回滚及带锁跨模态目标注册表。
  - 新增 `CandidateStagingGate`（`compiler/staging.py`）与 SQLite `automation_candidates` 表：顾问补丁与提炼技能一律先入隔离暂存区（`pending_review`），经空白名单 fail-closed 校验、基线摘要冲突检测与单 `IMMEDIATE` 事务 CAS 原子晋升并入审计链。
  - `OodaController` 升级为按 `(session_id, target_id)` 隔离的多路并发控制（全局顾问配额、连续失败指数退避、迟到结果作废）；`SignalRuleTrigger` 按 `(target_id, rule_id)` 隔离熔断器，遇 `outcome_unknown` 永久阻断不自动重放。
- **`JRP/1.1` 事件桥接与受控 CLI 闭环（`jizaihou/protocol/run_events.py`、`jizaihou/launcher/cli_runner.py`、`docs/JRP_SPEC.md`）**：
  - 协议升版至 `JRP/1.1`（保留 20 个旧方法，新增 `jrp.listen`、`jrp.snapshot`、`jrp.respond` 共 23 方法），提供 128 事件环形缓冲、游标过期自动重同步、可写/事件监听强制鉴权及 SQLite `cli_runs`/`cli_handoffs` 事务去重；正式确立《JRP/1.1 协议规范文档》（`docs/JRP_SPEC.md`）与三个跨进程独立客户端模板生成输出（`node_preload`、`blender_addon`、`godot_autoload`）采用纯 **`MIT`** 许可（`python_embed` 依赖内核运行时，无 MIT 豁免）。
  - 新增 `ControlledRunProfile` 与 `jizai run {demo,exec,watch,card,snapshot,respond}`，打通「受控实现 → Git 整树冻结评审 → 跨窗口确定性审批」闭环（固定 `shell=False`、`stdin=DEVNULL` 与敏感变量过滤白名单）。
- **纯 `ctypes` COM STA UIA 与非阻塞 Win32 后端（`jizaihou/backends/win32_uia.py`、`jizaihou/channels/tier2_uia.py`）**：
  - `Win32NativeUiaBackend` 全量改用 `SendMessageTimeoutW(..., SMTO_ABORTIFHUNG)`，拦截密码框/只读/禁用控件与挂起超时。
  - 新增纯 `ctypes` 专用 COM STA 线程 `Win32ComUiaBackend`（基于本机 `UIAutomationCore.dll` TypeLib 实测 GUID 与 vtable 槽位，严格配对释放 `BSTR`/`SAFEARRAY`/COM 指针）及 `Win32HybridUiaBackend`。
- **`ExecutionOutcome` 元契约与多端 `JRP/1.1` 适配器统一（`jizaihou/core/contracts.py`、`jizaihou/router.py`、`jizaihou/launcher/adapter_emitter.py`）**：
  - 落地 `EXECUTION_STATES` / `execution_outcome_meta`，阻断 `outcome_unknown`、`retryable=False` 及权限/安全拒写的自动重试与向 Tier 3 视觉静默降级，并透传宏子步骤失败元数据。
  - 统一 `node_preload`、`blender_addon`（`selectors.DefaultSelector` 真非阻塞循环 + 隔代隔离）、`godot_autoload`（嵌套路径与 `dry_run` 预检）及 `python_embed` 至 `JRP/1.1`，默认 `ALLOW_WRITES = False`（`inspect_only`，写操作拦截 `-32004`）。
- **静态分析、无副作用描述与安全回放加固（`jizaihou/state/live_slot.py`、`jizaihou/analyzer/`、`jizaihou/compiler/`）**：
  - 新增无副作用 `LiveStateSlot.describe_path`、`PolyglotScanner` 多语言注释/字符串词法剥离与结构化警告报告、`AsyncDeepMiner` 有界队列与回调隔离、脱离私有属性的 `.jct.json` 结构重绑、`IMMEDIATE` 事务级 `promote_scanned_address`、`DemonstrationRecorder` 线程安全索引与可选 `prefer_uia_invoke`，以及 `JizaishikiCompiler.compile_from_trace` 递归拦截脱敏/二进制占位与路由器派发前全步骤宏预检。
- **公开仓库基础设施与双语文档**：
  - 完整交付中英双语 `README.md` / `README_ZH.md`、`CHANGELOG.md` / `CHANGELOG_ZH.md`、`glama.json`、Python 3.15 `Dockerfile` 及 GitHub Actions 双平台 CI（`ubuntu-latest` + `windows-latest`，`actions/*@v7`）。

---

## [0.8.0] - 2026-11-30 — 闭源轨闭环总成与跨核生态桥接

### 新增
- **纯 `ctypes` Win32 UIA 后端（`jizaihou/backends/win32_uia.py`、`jizaihou/channels/tier2_uia.py`）**：贯通 Tier 2 原生控件树遍历、角色映射、触发与赋值。
- **跨层后置断言校验与演示点击录制（`jizaihou/router.py`、`jizaihou/compiler/demo_recorder.py`）**：支持跨层后置断言自愈与示范点击编译（`jizai record-click`、`jizai compile-demo`）。
- **HWND ROI 读字/像素差分与 `visual_roi` 探针（`jizaihou/vision/roi_reader.py`、`jizaihou/bridges/rasen.py`）**：支持零依赖局部像素差分、WinRT OCR 与 0-Token 前瞻视觉探针（`jizai anchor read-roi`）。
- **零时迷子与星盘控制台桥接（`jizaihou/bridges/reiji.py`、`jizaihou/bridges/star_panel.py`）**：新增跨会话攻略记忆桥（`JizaiReijiPlugin`）、懒加载 Tkinter 实时修改器视图模型（`JizaiStarPanelPlugin`）及忍野忍宿主 `ToolSpec` 适配桥。

---

## [0.7.0] - 2026-11-30

### 新增
- **反向“谁改了值”追踪器（`jizaihou/state/tracer.py`）**：基于 Python 3.15 PEP 669 `sys.monitoring`（回退 `sys.setprofile`）记录业务调用与状态改写并提炼 `BaseCommandEntry`。
- **便携 `.jct.json` 攻略包与跨版本模糊重绑（`jizaihou/analyzer/jct_bundle.py`）**：支持路径脱敏、SHA-256 防篡改与基于 Jaccard 结构指纹的跨版本重绑。
- **0-Token 状态探针与伴侣尾部上下文桥接（`jizaihou/bridges/rasen.py`、`jizaihou/bridges/shinobu.py`）**：零 `L0` 前缀污染尾部上下文注入与回环只读 `jrp_state` 探针。
- **CDP JS 方法追踪与 `jrp.trace_start`/`trace_stop`**：纳入 `JRP_WRITE_METHODS` 与 CaMeL 污点门禁，只读模式硬锁 `-32004`。

---

## [0.6.0] - 2026-11-30

### 新增
- **`.CT` 副作用分级与 Qt/Tk 主线程安全派发**：新增 `effect`（`pure`/`memory_only`/`external_io`）、`on_mutated` 与 `access_mode="mutable"|"inspect_only"`。
- **堆实例雷达与 Cheat Engine 风格差分搜值（`jizaihou/state/scanner.py`、`cdp_bridge.py`）**：支持 Python `gc` / CDP `Runtime.queryObjects` 堆寻址与多轮数值跳变筛选（`watch_diff`、`promote_scanned_address`）。

---

## [0.5.0] - 2026-11-29

### 新增
- **0-Token 数值冻结与条件守望守护（`jizaihou/state/freezer.py`）**：后台锁值不污染 `undo` 栈。
- **Python 3.15 活体 PID 热附着（`jizaihou/launcher/attach_python.py`）**：基于 `sys.remote_exec` 免重启注入 `JRP` 槽位。
- **持久化 CDP 会话与虚拟状态槽（`jizaihou/protocol/cdp_bridge.py`）**：单连接 RFC 6455 WebSocket 接管 Electron/Chromium 状态并阻断原型链逃逸。
- **自在式参数化宏重放 VM 与 SQLite 持久化熔断器**。

---

## [0.4.0] - 2026-11-29

### 新增
- **原位 `LiveStateSlot` 与叶子级 `undo/redo`**：取消整树 `deepcopy`，保留宿主对象身份并兼容含锁对象。
- **多语言 `.CT` 扫描器与仓库指纹缓存（`polyglot.py`）**：覆盖 Python、JS/TS、Rust、Go、C#、GDScript 与配置文件。
- **SQLite `.CT` 金库、本地槽位发现雷达（`SlotDiscoveryRegistry`）、免改源码 Python 启动器与跨生态单文件适配器生成器**。

---

## [0.3.0] - 2026-11-29

### 新增
- **纯标准库 RFC 2083 PNG 编解码与 2× 金字塔 ZNCC 小图锚点匹配（`jizaihou/vision/`）**与 0-Token 连招/看门狗（`VisualAnchorRunner`）。
- **Win32 截屏/多屏坐标归一化键鼠后端与零系统调用仿真画布（`MockWindowCanvasBackend`）**。

---

## [0.2.0] - 2026-11-29

### 新增
- **AI `.CT` 基础表 AST 提取器与异步深挖器（`jizaihou/analyzer/`）**。
- **活体内存对象槽与 `JRP/1.0` 回环协议（`jizaihou/state/`、`jizaihou/protocol/`、`docs/JRP_SPEC.md`）**。

---

## [0.1.0] - 2026-11-29

### 新增
- 不可变契约、SQLite WAL 存储中心与微内核底座（`jizaihou/core/`）。
- CaMeL 污点权限铁闸、防截断 SHA-256 审计链、1ms 防漂移锁与 0ms 真人让权守卫（`jizaihou/security/`）。
- 四级通道瀑布流驱动、成本路由器、HMAC 宏编译器、`JizaiEngine`、`jizai` CLI、双帧 Stdio MCP 与忍野忍/星盘桥接插件。
