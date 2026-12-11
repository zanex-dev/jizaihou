# 更新日志 (Changelog)

[English](./CHANGELOG.md) | **简体中文**

**`jizaihou`（自在法）** 的所有重要版本演进与安全加固均记录于本文件。

格式遵循 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/)，版本号遵循 [语义化版本 2.0.0](https://semver.org/lang/zh-CN/)。

---

## Wave 6 - 2026-12-11

- CDP 在 `/json/list` 不可用时，通过回环 `DevToolsActivePort` / 浏览器 WebSocket 回退发现，提供明确拒绝诊断并沿用虚拟槽挂载。
- Desktop 单步新增有界 `await_user_focus_ms`：等待用户聚焦、输入静止 0.8 秒，再执行完整 human/live 守卫；默认行为与前台锁约束不变。
- 工作台审计计数统一取 ledger，增加纯文本空态、视觉空下拉标签、响应式导航/顶栏、表格局部滚动及激活态/间距修缮；不新增主题、预设、依赖或修改 CSP。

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
