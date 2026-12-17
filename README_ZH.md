<h1 align="center">Jizaihou (自在法)</h1>

<p align="center">
  <strong>让 AI 优先用软件原生接口（而不是盲目全屏截屏乱点鼠标）来安全、稳定操控与监控本地桌面软件和浏览器的零依赖自动化工具（<code>v0.10.0</code>）。</strong>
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
  <a href="README.md"><strong>English</strong></a> · <a href="README_ZH.md"><strong>简体中文</strong></a> · <a href="PROTOCOL_ZH.md">协议与嵌合契约</a> · <a href="PROTOCOL.md">Protocol Contract</a> · <a href="docs/JRP_SPEC.md">JRP/1.1 协议规范 (MIT)</a> · <a href="docs/wave5_cli.md">受控 CLI 指南</a> · <a href="AGENTS.md">架构导览</a> · <a href="CHANGELOG_ZH.md">更新日志</a>
</p>

市面上的桌面 AI 代理大多靠“每步截全屏 + 猜坐标点鼠标”，又慢又费 Token，窗口一挪位就点歪。**`jizaihou`（自在法）**换了条更稳的路：优先直连软件自己的内部接口、浏览器和系统原生控件，实在没有接口的闭源软件才退回局部小图定位兜底。

- **先走软件正门，不靠截屏盲点**：能直接读写软件状态、调浏览器或系统控件就绝不盲点像素，操作更快更准、不随窗口缩放或移位翻车。
- **本地盯任务不烧 Token，出事再叫 AI**：盯编译、渲染、本地大模型推理或跨工具流程时稳态零 Token 消耗，只有真的卡死、报错或需要你拍板时，才发一段极简摘要叫醒 AI。
- **默认克制防乱来，你动键鼠立刻让权**：纯 Python 标准库零外部依赖、只在本机运行，自动拦截密码框和危险的静默重试；全程记录防篡改操作日志，你只要一碰鼠标或键盘，它立刻停手让权。

👉 想直接试跑？跳到 [60 秒快速上手](#-60-秒快速上手)。

> 💡 **阅读提示**：分割线以上尽量用大白话讲清它能干嘛、怎么上手；分割线以下是偏深入的原理、架构与安全细节。如果看到任何没看懂的术语或机制，直接把本页或协议文件发给你的 AI 助手，让它用白话给你讲清楚就行。如果你是来接入、审计或二次开发的 **AI 编程助手 / 架构师**，请直接阅读 [AGENTS.md](AGENTS.md) 与 [PROTOCOL_ZH.md](PROTOCOL_ZH.md)。

---

## 🔒 零信任安全自证（3 秒源码验毒）

桌面控制与进程桥接微内核直接触及操作系统输入队列、应用内存状态与本地代码仓库：一条带提示词注入的日志若能自动批准写盘，或一次结果不明的 UI 超时若被静默重放，都可能酿成不可逆事故。`jizaihou` 从第一行代码起即锁死确定性 `fail-closed` 安全边界：

1. **100% 零第三方运行时依赖（`dependencies = []`）**：六槽微内核、SQLite WAL 中枢、`JRP/1.1` NDJSON JSON-RPC 服务端/客户端、RFC 6455 WebSocket CDP 桥、RFC 2083 纯标准库 PNG 编解码与 ZNCC 小图匹配器、双轨流式信号内核、纯 `ctypes` COM STA `IUIAutomation` 与 Win32 后端、以及 26 工具双帧 `Stdio MCP` 服务端，全部基于 Python `>= 3.15` 标准库实现，零外部 `pip` 供应链风险。
2. **仅限本机回环与 `Stdio`（硬锁 `127.0.0.1` / `localhost` / `::1`）**：
   - `JrpSlotServer`、`JrpLoopbackClient`、`PersistentCdpSession` 与全部 4 端单文件跨生态适配器在解析阶段即硬拒绝任何非回环主机名/公网 IP（彻底防 SSRF）；
   - 可写或挂载事件桥的 `JRP/1.1` 监听器强制要求非空 `auth_token`（`hmac.compare_digest` 恒定时间比对）；全部单文件适配器默认 `ALLOW_WRITES = False`（`inspect_only`，写操作一律返回 `-32004`）；
   - `jizai mcp` 仅走本机 `stdin/stdout` 管道，有界帧长、零监听端口。
3. **六层执行与控制装甲（`jizaihou/security/`、`compiler/staging.py`、`router.py`）**：
   - **CaMeL 污点与最小权限铁闸（`taint_gate.py`）**：阻断外部不可信输入提权至 Shell 执行、任意写盘、非只读 CDP 调用或状态写入；隐私护盾标记硬锁 `L2_FORBIDDEN`；
   - **候选隔离暂存与 CAS 晋升门禁（`staging.py`）**：模型顾问产出的 `PolicyPatch` 规则与提炼技能一律先落入 SQLite `automation_candidates`（`pending_review`），严禁直写活表生效；必须通过空白名单 fail-closed 校验、基线摘要冲突检测与单 `IMMEDIATE` 事务 CAS 原子晋升；
   - **禁止静默重放/降级的 `ExecutionOutcome` 元契约（`contracts.py`、`router.py`、`signal_trigger.py`）**：凡回执标明 `execution_state="outcome_unknown"`、`retryable=False` 或权限/安全拒写，严禁自动重试，严禁静默降级到 Tier 3 视觉点击（`set_value` 绝不降级盲打字；`SignalRuleTrigger` 按 `(target_id, rule_id)` 进入 `blocked_unknown` 永久熔断）；
   - **1ms 派发前防漂移锁 & 0ms 真人让权守卫（`live_guard.py`）**：锁定 Win32 `PER_MONITOR_AWARE_V2` DPI，派发前毫秒级校验窗口几何，真人碰键鼠或触及屏幕四角立即让权急停；
   - **密码框/只读/禁用控件与非阻塞 UIA 保护（`win32_uia.py`、`tier2_uia.py`）**：原生句柄层全量采用 `SendMessageTimeoutW(..., SMTO_ABORTIFHUNG)`，COM STA 专用线程基于本机 `UIAutomationCore.dll` 实测 vtable 槽位拦截密码与只读控件，严格配对释放 `BSTR`/`SAFEARRAY`/COM 指针；
   - **防截断 SHA-256 审计账本（`AuditChainLedger`）**：动作派发、后台冻结/守望逐次写入与候选晋升全链路入链，随时通过 `jizai audit verify` 验真。
4. **3 秒源码自审命令**：

```powershell
# PowerShell — 一键核查全仓网络、子进程与监听边界调用：
Get-ChildItem .\jizaihou -Recurse -Filter *.py | Select-String -Pattern "HTTPConnection|urlopen|subprocess|socket|0\.0\.0\.0|shell=True"
```

```bash
# Linux / macOS
grep -rnE "HTTPConnection|urlopen|subprocess|socket|0\.0\.0\.0|shell=True" ./jizaihou
```

---

## ✨ 设计哲学：通用神经桥接层，而非盲点屏幕的臃肿代理

取名自**「自在法（Jizaihou）」**——直接拨动底层结构干涉软件现实，而不是拿笨拙的蛮力去砸像素表象。它源自两个极其真实的工程痛点：

1. **为什么能直穿后端的软件，偏要靠全屏截图盲点？** 传统 GUI Computer-Use 代理每步截全屏、烧几千多模态 Token 猜坐标，窗口一偏就翻车。受**游戏修改器（`.CT` 基址表）**启发，`jizaihou` 把开源与可控软件当成透明状态机：秒扫核心状态与命令表，通过 **JRP/1.1** 原位状态槽实现 `0ms` 确定性读写、乐观锁 `rev` 与 `undo/redo`，再把深层能力交给使用者自己的大模型异步深挖并沉淀为可分享、可结构重绑的 `.jct.json` 攻略包。
2. **别再为盯住本地软件而写脆弱胶水脚本或持续烧 Token。** 串联跨厂 AI 编程 Agent、盯住本地生图/渲染或长构建进程，往往让人陷进轮询保活与日志噪音泥潭。`jizaihou` 将 **修改（Mutate）· 监控（Observe）· 桥接上浮（Escalate）** 三位一体：冻结的零依赖双轨信号微内核在稳态下以 **0 Token** 监控进程体征与明文日志，完工发确定性交棒事件，仅在卡死、需审批或异常漂移时吐出 **`< 500 Token`（`≤ 512` 字节）精简求救素描**，由上游大模型或人类一次定型并沉淀为本地确定性规则/宏。

| 维度 | 全屏截图系 GUI Agent | 临时手写轮询/套壳脚本 | **Jizaihou（自在法）** |
|---|---|---|---|
| **运行时依赖** | 重 VLM API + Playwright / OpenCV / OCR | 碎片化单点胶水 | **`dependencies = []`（100% Python 3.15+ 标准库）** |
| **执行通道** | 每步全屏截屏猜坐标 | 写死单一软件黑客脚本 | **双轨瀑布流：Tier 0 JRP/1.1 & `.CT` → Tier 1 CDP/COM → Tier 2 纯 ctypes UIA → Tier 3 ROI 小图锚点** |
| **稳态算力成本** | 持续燃烧大量多模态 Token | 原始海量日志灌爆上下文 | **稳态 0-Token 本地监控/锁值/宏回放；仅异常时 `< 500 Token` 精准上浮** |
| **状态安全与恢复** | 盲点误触不可逆 | 竞态写坏、静默重试 | **乐观锁 `rev`、叶子级 `undo/redo`、`outcome_unknown` 永久熔断与 CAS 隔离晋升** |
| **视觉克制度** | 堆砌重型全屏 OCR / VLM | 无或脆弱绝对坐标 | **极度克制：仅做前置依赖小图守卫 + 目标按键小图对齐（0-Token ZNCC）** |
| **安全护栏** | 提示词与动作权限混杂 | 隐式 Shell 与密钥泄漏 | **CaMeL 污点闸门、回环硬锁、`inspect_only` `-32004`、0ms 让权与 SHA-256 审计链** |

### 四大黄金场景（「最小底座 + 使用者自有大模型填空」）

- **场景 A｜跨厂 AI 编程 Agent 与本地工具免保活串联**：通过 `JRP/1.1` 事件桥接跑通「受控实现 → Git 整树冻结评审 → 跨窗口确定性审批」（`jizai run exec` / `watch` / `respond`），零 Shell 拼接、零轮询失真。
- **场景 B｜长耗时本地推理、生图渲染与重型构建监控**：以 0 Token 盯住 `FFmpeg`、`Blender`、`ComfyUI`、`Ollama`、`PyTorch` 或测试构建链的进程体征与明文日志，准确区分 `DEEP_COMPUTING`（真在闷头算）与 `BLOCKED_YIELD` / `STALLED_DRIFT`（真卡住/挂死）。
- **场景 C｜开源软件与单机引擎修改器生态**：多语言秒扫 `.CT` 金库、Python 3.15 `sys.remote_exec` 活体热附着、Cheat Engine 风格差分搜值 + PEP 669 `sys.monitoring` 反向追踪谁改了值、跨版本 `.jct.json` 分享，以及 5 行接入开放的 `JRP/1.1` 插槽。
- **场景 D｜无 API 闭源桌面软件轻量兜底**：先走 OS 正门（回环 CDP / COM / 纯 `ctypes` COM STA 与 Win32 UIA），仅在自绘控件处退至“前置依赖小图 + 目标落点小图”做 0-Token 确定性操作。

### 🧪 作者坦诚说明：`v0.10.0` 的真实边界与刻意取舍

1. **刻意克制前端视觉**：`jizaihou` 明确拒绝捆绑 OpenCV、RapidOCR、OmniParser 或全屏 VLM 状态机。`jizaihou/vision/` 的唯一职责是在后端与 UIA 真正摸不到时，提供**小切片锚点对齐与局部 ROI 差分**。
2. **当前 `jizai run exec` 的实况范围**：`ControlledRunProfile` 当前面向静态非交互命令（`shell=False`、`stdin=DEVNULL`、`attempt=1`）并产出 Git 整树冻结快照（`change.patch`、`status.txt`、`snapshot.json`）。需要坦诚说明：文件只读属性并非 OS 级沙箱，未跟踪文件仅记文件名（不进二进制补丁），运行中交互式 PTY 转发留待后续里程碑推进。
3. **日志模板挖掘的客观取舍**：为避免吞掉纯大写语义状态常量（如 `ACTION_DOWN` 与 `ACTION_UP`），默认 `templates.py` 插件在同上下文达到 `6` 个不同值且熵 `≥ 2.25` bits 前保留枚举保护。这在 15 组 Loghub 公开考卷中的 2 组（`Android` 与 `Hadoop`）带来轻微召回拆组取舍，完整明细透明记录于 [docs/signal_v2_validation.md](docs/signal_v2_validation.md)。

---

## 🧭 全栈架构全景

```mermaid
flowchart TB
    subgraph Entry["零顶层耦合宿主桥接层 (CLI · 26 工具 MCP · 生态插件)"]
        CLI["统一命令行 (jizai)"]
        MCP["双帧 Stdio MCP (26 工具 / 13 只读)"]
        Bridges["生态桥：忍野忍 · 零时迷子 · 螺旋风琴 · 星盘控制台"]
    end

    subgraph Control["观测 · 决策 · 隔离晋升 · 执行（稳态 0 Token）"]
        Signal["冻结四槽信号微内核 (PID + 日志 + ROI -> ≤512B 素描)"]
        OODA["OodaController & SignalRuleTrigger (多路并发 · 指数退避 · 永久熔断)"]
        Staging["CandidateStagingGate (SQLite CAS 隔离暂存 -> 验证晋升)"]
        Compiler["JizaishikiCompiler & DemoRecorder (HMAC 参数化技能宏)"]
    end

    subgraph Security["六层零信任装甲 (jizaihou/security)"]
        Gate["CaMeL 污点与最小权限铁闸"]
        Guard["1ms 防漂移锁 & 0ms 真人让权守卫"]
        Audit["防截断 SHA-256 审计账本"]
    end

    subgraph Waterfall["双轨成本瀑布流 (ChannelWaterfallRouter)"]
        T0["Tier 0：JRP/1.1 原位槽 · .CT 金库 · 免改源码/PID 热附着 · 受控 CLI"]
        T1["Tier 1：回环 RFC 6455 CDP 虚拟槽 & 白名单 COM"]
        T2["Tier 2：纯 ctypes COM STA IUIAutomation & 非阻塞 Win32 UIA"]
        T3["Tier 3：HWND PrintWindow + 纯标准库 PNG ZNCC 小图锚点兜底"]
    end

    Entry --> Gate
    Signal --> OODA
    OODA -->|"PolicyPatch / 技能"| Staging
    Staging -->|"CAS 原子晋升"| Compiler
    OODA --> Gate
    Compiler --> Gate
    Gate --> Waterfall
    Guard --- T2
    Guard --- T3
    Waterfall --> Audit
    Staging --> Audit
```

### 六槽可热插拔微内核（`JizaiKernel` + `JizaiSQLiteHub`）

`jizaihou/core/` 严守单向依赖（零上层子包导入），开放 6 类标准 Provider 插槽并支持失败原子回滚与引擎热刷新（`JizaiEngine.refresh_providers()`）：
`channel_driver` · `grounder` · `policy_guard` · `skill_compiler` · `state_adapter` · `escalation_advisor`（并经 `entry_points("jizaihou.plugins")` 自动加载外部插件）。

---

## 📊 双轨信号微内核实测基准（`jizaihou/signal/`）

通过 `jizai signal audit` 与 `jizai signal bench` 在 **73 组 / 36,343 行**语料上盲测（含 **15 组 Loghub-2k 公开考卷共 30,000 行逐行真值**，不读取任何数据集名或软件名特判；逐组明细见 [docs/signal_v2_validation.md](docs/signal_v2_validation.md)）：

| 评测指标 | 实测结果 | 说明 |
|---|---:|---|
| **Loghub-2k 成对 Micro F1（15 组 / 30,000 行）** | **`0.9978`** | Apache、HDFS、OpenStack、Proxifier 均达 `1.0000`；Windows、Hadoop、Zookeeper、BGL 均 `≥ 0.9998` |
| **日志模板压缩比** | **`24.21×`** | 有界 `8192` 模板表 + 基数熵延迟并查集归并 |
| **深计算静默误报率** | **`0.0%`** | 进程体征 + 日志流联立相位，避免闷头计算误判卡死 |
| **阻塞 / 提示让渡召回率** | **`100.0%`** | 捕获交互提示、REPL 与 TUI 选择阻塞，绝不盲写 `stdin` |
| **崩溃 / 挂死召回率** | **`100.0%`** | 有限崩溃窗口恢复 + 非零退出与静默挂死捕获 |
| **最大冷启动上浮素描** | **`474` UTF-8 字节**（`475` tokens） | EWMA-CUSUM 惊奇度 + 转移稀有度，硬封顶 `≤ 512` 字节 |
| **纯流式推理耗时（73 组 / 36,343 行）** | **`~349 ms`** | 纯 Python 3.15 标准库单线程，零机器学习模型依赖 |
| **语料洁净室审计** | **`0` 泄漏** | 73 组全量 `schema_valid=true`、`clean_room_valid=true` |

---

## 🚀 60 秒快速上手

### 1. 安装与核验（零第三方依赖）

```bash
pip install -e . --no-deps
jizai status --banner
jizai audit verify
# 可选：启动本机回环 15 面板 Web 工作台（零第三方依赖）
jizai ui
```

### 2. 任意 Python 3.15+ 开源应用 5 行代码接入 JRP/1.1

```python
from jizaihou import mount_reality_slot
import secrets

app_state = {"config": {"theme": "dark", "autosave": True}}
auth_token = secrets.token_urlsafe(32)
server = mount_reality_slot(app_state, app_name="my_open_app", port=0, auth_token=auth_token)
print(f"JRP/1.1 ready at {server.endpoint}")
```

退出时调用 `server.stop()` 优雅释放回环端口。写操作须在 `mount_reality_slot(...)` 与客户端（`JrpLoopbackClient.mutate(...)` / `jizai trainer mutate`）传入相同的私密 `auth_token`。非 Python 生态可一键生成零依赖单文件 JRP/1.1 适配器：

```bash
jizai trainer emit-adapter node_preload --out ./jrp_node.mjs
jizai trainer emit-adapter blender_addon --out ./jrp_blender.py
jizai trainer emit-adapter godot_autoload --out ./jrp_godot.gd
```

### 3. `.CT` 扫描、活体附着、受控 CLI 闭环、信号监控与视觉锚点

```bash
# 多语言 .CT 扫描与可分享 .jct.json 攻略包导出
jizai trainer scan ./my_open_app
jizai trainer ct export my_open_app --out ./my_open_app.jct.json

# Python 3.15 活体 PID 热附着 (sys.remote_exec) 与 CDP 目标雷达
jizai trainer attach --pid 12345 --access-mode inspect_only
jizai cdp scan

# 受控「实现 -> 冻结评审 -> 确定性审批」演练（详见 docs/wave5_cli.md）
jizai --home .jizai-demo run demo --answer accept
jizai --home .jizai-demo run card

# 0-Token 双轨信号观测（PID + 日志增量）
jizai signal watch --log ./app.log --once

# 闭源桌面轻量小图锚点操作（0-Token 2× 金字塔 ZNCC）
jizai anchor add ready_icon ./ready.png --threshold 0.90
jizai anchor act --hwnd 123456 --require ready_icon --target-anchor apply_btn --hotkey ctrl+s
```

### 4. 作为 26 工具双帧 Stdio MCP 服务端挂载

直接接入 Claude Code、Codex CLI、Antigravity、Cursor 等任意 MCP 宿主：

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

> 传入 `--read-only` 仅暴露 **13 个严格只读观测/快照工具**（`jizai_signal_snapshot`、`jizai_windows`、`jizai_observe`、`jizai_pulse`、`jizai_trainer_scan`、`jizai_state_inspect`、`jizai_anchor_locate`、`jizai_trainer_slots`、`jizai_cdp_targets`、`jizai_state_watch_diff`、`jizai_roi_read` 等）；省略该参数则开放全部 **26 个工具**（全程受 CaMeL 污点闸门与 SHA-256 审计链管控）。

> 使用 `jizai mcp-desktop` 启动 **16 个工具**的桌面档。在 13 个只读工具之外，增加桌面操作、单次视觉操作、示范录制与编译。桌面输入可能影响前台窗口，请先核对目标。

> **宏封签密钥说明**：`JizaishikiCompiler` 默认使用公开密钥仅做 `integrity_only` 完整性校验；如需共享密钥认证，请向 `JizaishikiCompiler` 注入 `hmac_secret` 或设置 `JIZAIHOU_MACRO_HMAC_SECRET`，并开启 `require_custom_secret=True` 拒绝默认公开密钥。

---

## 🧩 双模式测试验证

```powershell
# 裸核与全插件双模式全量测试（1,006 项，零 ResourceWarning）
$env:JIZAIHOU_DISABLE_PLUGINS = "1"; python -B -W error::ResourceWarning -m unittest discover -s tests -v
$env:JIZAIHOU_DISABLE_PLUGINS = "0"; python -B -W error::ResourceWarning -m unittest discover -s tests -v
```

---

## 🌐 `zanex-dev` 七核零依赖微内核生态

7 座微内核之间保持 **0 相互硬依赖**——既可全栈咬合，也可单拎 `jizaihou` 独立插入任意 MCP/CLI 工作流：

- [`zanex-dev/jizaihou`](https://github.com/zanex-dev/jizaihou)（**自在法**，`v0.10.0`）— 通用软件神经桥接层、JRP/1.1、四级执行瀑布流、15 面板 Web 工作台与 0-Token 信号微内核
- [`zanex-dev/shinobu`](https://github.com/zanex-dev/shinobu)（**忍野忍**，`v1.6.0`）— 零依赖 AI 伴侣微内核运行时（本地桌面 + 7×24 云边协同）
- [`zanex-dev/reiji-maigo`](https://github.com/zanex-dev/reiji-maigo)（**零时迷子**，`v0.4.0`）— 双层工作记忆、双时态状态机与三蜂蒸馏微内核
- [`zanex-dev/rasen-fuukin`](https://github.com/zanex-dev/rasen-fuukin)（**螺旋风琴**，`v0.7.0`）— 前瞻意图滚筒、封绝只读沙箱与 VoI 耳语微内核
- [`zanex-dev/acerola-orion`](https://github.com/zanex-dev/acerola-orion)（**雅赛劳拉莉昂**）— 7 位精度配额星盘、250s 缓存余温雷达与不可删冷库
- [`zanex-dev/agent-blindfold`](https://github.com/zanex-dev/agent-blindfold)（**刃下心**）— Coding Agent 本地媒体隐私与防封号 `PreToolUse` 物理防火墙
- [`zanex-dev/kiss-shot`](https://github.com/zanex-dev/kiss-shot)（**铁血**）— 不可信云 GPU 端到端 AES-256-GCM 加密推理桥

---

## ⚖️ 双许可协议（Dual Licensing）

- **默认范围**：除下述 MIT 白名单与自带声明的第三方材料外，全仓其余文件均适用 [PolyForm Noncommercial License 1.0.0](LICENSE)（`PolyForm-Noncommercial-1.0.0`，非商业源码可见许可）；超出 Permitted Purpose 的使用须事先取得 zanex-dev 书面授权。`adapter_emitter.py` 生成器源码、依赖运行时的 `python_embed` helper 与整个内核均属此范围，不享受 MIT 豁免。
- **MIT 白名单**：公开协议规范（`*PROTOCOL*.md`、`docs/JRP_SPEC.md`）及三个跨进程独立客户端模板的生成输出（`node_preload`、`blender_addon`、`godot_autoload`）按纯 [MIT](https://spdx.org/licenses/MIT.html) 条款开放，复制或再分发本协议规范、模板及其实质部分时须保留版权与许可声明。Copyright (c) 2026 zanex-dev。
- **外部贡献**：欢迎通过 Issue 交流与反馈；在未事先签署允许 `zanex-dev` 进行商业双许可的书面贡献者授权协议前，本仓库暂不合并外部代码 PR，也不直接采纳通过 Issue、Discussion 或其他渠道提交的外部可版权代码/文档补丁（无书面协议时仅可基于事实性问题反馈独立实现）。
