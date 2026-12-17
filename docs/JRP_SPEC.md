# JRP/1.1 — Jizai Reality Protocol（自在干涉协议）开放标准规范

> **版本**：`1.1` · **作者**：[`琢玹 (zanex-dev)`](https://github.com/zanex-dev) · **源仓**：[`zanex-dev/jizaihou`](https://github.com/zanex-dev/jizaihou) · **传输层**：Loopback TCP + NDJSON (JSON-RPC 2.0) · **方法数**：`23`（状态干涉 `20` + 运行事件交棒 `3`）
> **双许可边界**：本规范、`*PROTOCOL*.md` 与三个跨进程独立客户端模板的生成输出（`node_preload`、`blender_addon`、`godot_autoload`）按纯 [MIT](https://spdx.org/licenses/MIT.html) 开放。Copyright (c) 2026 zanex-dev；再分发须保留版权与许可声明。`adapter_emitter.py` 生成器源码、依赖运行时的 `python_embed` helper 与整个内核均受 **`PolyForm-Noncommercial-1.0.0`** 非商业源码可见许可（[`../LICENSE`](../LICENSE)）约束，不享受 MIT 豁免。

---

## 0. 协议规范与引擎代码的双许可声明（Dual-License Separation）

为便于桌面软件、游戏引擎与创作工具按 MIT 条款接入或独立实现 **JRP/1.1** 插槽，本协议采用**规范开放、引擎受控**的许可分离策略：

- **MIT 白名单**：本规范、`*PROTOCOL*.md` 与 `JrpAdapterEmitter` 生成的三个跨进程独立客户端模板输出（`node_preload`、`blender_addon`、`godot_autoload`）以纯 [MIT](https://spdx.org/licenses/MIT.html) 开放，复制或再分发本协议规范、模板及其实质部分时须保留版权与许可声明。Copyright (c) 2026 zanex-dev。
- **默认范围**：除 MIT 白名单及自带声明的第三方材料外，全仓其余文件，包括 `adapter_emitter.py` 生成器源码、依赖 `jizaihou` 运行时的 `python_embed` helper 模板和整个内核，均受 [LICENSE](../LICENSE)（**PolyForm Noncommercial License 1.0.0**）非商业源码可见许可约束；超出 Permitted Purpose 的使用须事先取得 zanex-dev 书面授权。

---

## 1. 设计目标与双轨定位

**JRP/1.1（Jizai Reality Protocol，自在干涉协议）** 是面向 AI Agent 与本地桌面应用设计的**零依赖、进程内实时对象态干涉与运行事件交棒协议**。

在 `jizaihou` 的双轨架构中：
- **开源/可控软件轨道（Tier 0 — JRP/1.1）**：应用通过 5 行代码挂载 `LiveStateSlot` + `JrpSlotServer`（或加载单文件跨生态适配器），直接向 Agent 暴露可寻址、可校验、可撤销的内存状态表与有界运行事件流，以 `0ms` 确定性状态读写与事件交棒替代低效全屏截图。
- **闭源软件轨道（Tier 1 / 2 / 3）**：对无源码或未接入 JRP 的应用，自动沿成本瀑布流受控降级至回环 CDP/COM、纯 `ctypes` COM STA / Win32 非阻塞 UIA 语义树，或 HWND ROI 局部小图锚点兜底。

---

## 2. 传输层、帧格式与鉴权硬边界

- **纯回环防 SSRF 硬锁**：服务端与客户端**仅允许回环地址** `127.0.0.1`、`localhost`、`::1`（`LOOPBACK_HOSTS`），任何非回环主机名或公网/局域网 IP 在解析阶段直接拒绝。
- **帧封装**：每条消息为一行紧凑 UTF-8 JSON，以 `\n`（LF）结尾（NDJSON），遵循 **JSON-RPC 2.0** 规范。
- **帧长与并发边界**：Python 主服务端单行最大 `4 MiB`（`4 * 1024 * 1024` 字节）；单文件跨生态适配器（Node / Blender / Godot）默认单行最大 `1 MiB`（`1048576` 字节）并限制并发连接数上限（`16`），超限立即拒绝。
- **默认只读与监听鉴权（双字段兼容）**：
  - 可写（`access_mode="mutable"`）或挂载事件桥（可回审批）的监听器**必须配置非空 `auth_token`**，否则 `start()` 拒绝绑定端口；纯 `inspect_only` 且无事件桥可省略密钥；
  - 全部单文件跨生态适配器默认 `ALLOW_WRITES = False`（`inspect_only`），写操作必须显式开启并配齐密钥；
  - 客户端在请求顶层或 `params` 中携带 `auth_token` 或兼容别名 `token`，服务端使用恒定时间比对（`hmac.compare_digest`）。

### 请求与响应帧示例

```json
{"jsonrpc":"2.0","id":1,"method":"jrp.handshake","params":{}}
```

```json
{"jsonrpc":"2.0","id":1,"result":{"protocol":"JRP","version":"1.1","slot_id":"slot-my_open_app","app_name":"my_open_app","rev":1,"access_mode":"mutable","inspect_only":false,"auth_required":true,"methods":["jrp.commit","jrp.freeze","jrp.handshake","jrp.heap_find","jrp.inspect","jrp.inspect_batch","jrp.listen","jrp.mutate","jrp.redo","jrp.register_entry","jrp.respond","jrp.rules","jrp.scan_first","jrp.scan_next","jrp.scan_reset","jrp.snapshot","jrp.table","jrp.trace_start","jrp.trace_stop","jrp.undo","jrp.unfreeze","jrp.unwatch","jrp.watch"]}}
```

```json
{"jsonrpc":"2.0","id":2,"error":{"code":-32002,"message":"Slot 'slot-my_open_app': revision conflict (expected_rev=1, actual_rev=2)","data":{"expected_rev":1,"actual_rev":2,"slot_id":"slot-my_open_app"}}}
```

### 统一协议错误码表

| 错误码 | 含义 | 触发条件 |
| :--- | :--- | :--- |
| `-32700` | `ParseError` | 非法 UTF-8 或 JSON 语法解析失败 |
| `-32600` | `InvalidRequest` | 非法 JSON-RPC 帧或单帧超长 |
| `-32601` | `MethodNotFound` | 方法名不在 JRP/1.1 白名单内 |
| `-32602` | `InvalidParams` | 必填参数缺失或参数类型不合法 |
| `-32001` | `Unauthorized` | 缺少或错误的 `auth_token` / `token` |
| `-32002` | `RevisionConflictError` | `expected_rev` 非严格整数或与槽位当前 `rev` 不一致 |
| `-32003` | `ObjectAddressError` | 路径语法错误、双下划线穿越拦截或目标不存在 |
| `-32004` | `ReadOnlyAddressError` | `inspect_only` 模式拒写，或对 `writable=False` / `readonly=True` 地址写入 |

> **统一鉴权校验顺序**：四端适配器（Python / Node / Blender / Godot）严格按 **`inspect_only` 只读拦截（`-32004`） → 写鉴权（`-32001`） → 方法白名单（`-32601`） → 严格整型 `expected_rev`（`-32002`）** 顺序校验。

---

## 3. 23 大 JSON-RPC 方法全景规范

### 3.1 基础状态读写与事务（8 个核心方法）

| 方法名 | 对应 `ActionIntent` 操作 | 权限属性 | 说明 |
| :--- | :--- | :--- | :--- |
| `jrp.handshake` | *(握手探活)* | 只读 | 返回协议版本 `1.1`、槽位 `slot_id`、当前 `rev`、`access_mode` 与能力列表 |
| `jrp.table` | `state_table` | 只读 | 返回当前实时状态表（含点分地址、类型、是否只读等元数据） |
| `jrp.inspect` | `state_inspect` | 只读 | 按点分路径 `path`（兼容 `address`）或 `@alias` 读取实时值与 `rev` |
| `jrp.mutate` | `state_mutate` | **写操作** | 原位修改值或调用命令；支持 `expected_rev`、`dry_run`、`effect`，返回 `rev` 与 `diff.{before,after}` |
| `jrp.undo` | `state_undo` | **写操作** | 原位回滚最近一次已记录的 `mutate` 变更，恢复旧值并递增 `rev` |
| `jrp.redo` | `state_redo` | **写操作** | 原位重做最近一次 `undo` 的变更并递增 `rev` |
| `jrp.commit` | `state_commit` | **写操作** | 触发宿主注册的持久化/提交回调（落盘、刷新 UI 或写入配置） |
| `jrp.register_entry` | `state_register_entry` | **写操作** | 动态向状态表注册新的地址条目（支持 `entry` 包裹或平铺字段） |

### 3.2 0-Token 冻结、条件守望、堆雷达、差分搜值与反向追踪（12 个扩展方法）

| 方法名 | 对应 `ActionIntent` 操作 | 权限属性 | 说明 |
| :--- | :--- | :--- | :--- |
| `jrp.inspect_batch` | `state_inspect_batch` | 只读 | 单次批量读取多个路径的值与错误状态 |
| `jrp.rules` | `state_rules` | 只读 | 查询当前活动冻结规则与条件守望规则 |
| `jrp.scan_first` | `state_scan_first` | 只读 | Cheat Engine 风格首轮差分搜值（`exact`/`range` 等） |
| `jrp.scan_next` | `state_scan_next` | 只读 | 后续多轮收敛筛选（`changed`/`unchanged`/`increased`/`decreased`/`exact`/`range`） |
| `jrp.scan_reset` | `state_scan_reset` | 只读 | 重置当前差分搜值候选集 |
| `jrp.freeze` | `state_freeze` | **写操作** | 启动 0-Token 本地锁值规则（不污染 `undo` 栈） |
| `jrp.unfreeze` | `state_unfreeze` | **写操作** | 解除指定路径锁值规则 |
| `jrp.watch` | `state_watch` | **写操作** | 启动 0-Token 条件触发守望规则 |
| `jrp.unwatch` | `state_unwatch` | **写操作** | 移除指定条件守望规则 |
| `jrp.heap_find` | `state_heap_find` | **写操作** | 基于 Python `gc` 或 CDP `Runtime.queryObjects` 检索活动堆实例并挂载至 `heap.<alias>` |
| `jrp.trace_start` | `state_trace_start` | **写操作** | 启动窗口期调用追踪（Python PEP 669 `sys.monitoring` / CDP 无损 JS 包装） |
| `jrp.trace_stop` | `state_trace_stop` | **写操作** | 停录并立即释放监测工具 ID / 还原 JS 函数，返回 `what_wrote` 与提炼命令候选 |

### 3.3 JRP/1.1 运行事件流与确定性交棒（3 个新增方法）

客户端应按 `jrp.handshake` 返回的 `methods` 逐项判断运行事件能力。未挂载事件桥时省略下表三项，只读事件桥仅列出 `jrp.listen` 和 `jrp.snapshot`，可响应的事件桥列出全部三项。状态槽的 `access_mode` 单独约束状态读写，不能用它判断能否回应运行决策。旧服务端可能列出未配置的方法，客户端仍需处理调用失败。

| 方法名 | 参数 | 权限属性 | 说明 |
| :--- | :--- | :--- | :--- |
| `jrp.listen` | `{run_id, after: {epoch, seq} 或 null}` | 只读订阅 | 每条 NDJSON 连接订阅一个运行；先返回游标，再推送 `jrp.event`；`null` 从当前游标开始不重放历史 |
| `jrp.snapshot` | `{run_id}` | 只读 | 返回缓存快照：`stage`、`attempt`、`state`、`revision`、`pending`、`result`、`cursor`、`signal_phase`、`signal_sketch`（≤512B）、`log_tail` 及五行卡字段 |
| `jrp.respond` | `{run_id, decision_id, expected_revision, answer}` | **审批写入** | 仅接受宿主预设 `choices` 中精确匹配的字符串；返回 `applied` / `already_applied` / `stale` / `rejected` |

---

## 4. 点分寻址、乐观锁与安全红线

### 点分寻址规则（`ObjectGraphResolver`）
- 支持映射键（`dict` / `MutableMapping`）、对象属性（`dataclass` / 普通实例）、非负列表索引（如 `items[0].title`）、`heap.<alias>` 以及 `@alias` 表别名解引用。
- 仅允许以字母或数字开头的合法段名；无副作用探查通过 `describe_path`（基于 `inspect.getattr_static`）执行，绝不触发 `@property` getter 求值。

### 安全红线
1. **严禁双下划线与原型链穿越**：任何包含 `__` 的路径段（如 `__class__`、`__globals__`、`__dict__`）或 JS 原型链关键字（`__proto__`、`prototype`、`constructor`）均直接阻断并返回 `-32003`。
2. **只读条目与 `inspect_only` 双重硬锁**：标记为 `writable=False` / `readonly=True` 的地址，或处于 `inspect_only` 模式的槽位，拒绝全部 `JRP_WRITE_METHODS` 并返回 `-32004`。
3. **CaMeL 污点闸门与 `ExecutionOutcome` 语义**：全部状态写/冻结/堆挂载/追踪方法受不可信外部输入污点阻断与 SHA-256 审计链记录；返回 `outcome_unknown`、`retryable=false` 或权限拒写时，路由器与触发器严格禁止静默重试或降级至视觉点击。
4. **原位修改与乐观锁 `rev`**：每个 `LiveStateSlot` 维护单调递增整数 `rev`（初始 `1`），由槽级 `RLock` 串行化 `expected_rev` 校验与原位叶子级写入，保留宿主对象身份并支持含 `threading.Lock` 对象的安全 `undo/redo`。

---

## 5. 第三方开源软件 5 行代码嵌入示例

Python 3.15+ 开源项目可通过以下真实签名接入 JRP/1.1，使 AI Agent 通过 `jizai trainer` 或 MCP 工具读取与安全修改实时状态。先由宿主设置随机密钥环境变量 `JRP_AUTH_TOKEN`：

> 此示例调用 PolyForm NC 运行时，使用内核须遵守其许可，不能据此主张 MIT 豁免。

```python
from jizaihou import mount_reality_slot
from os import environ
app_state = {"config": {"theme": "dark", "autosave": True}, "editor": {"font_size": 14}}
server = mount_reality_slot(app_state, app_name="my_open_app", port=0, auth_token=environ["JRP_AUTH_TOKEN"])
print(f"JRP/1.1 listening on {server.endpoint}")
# 退出时调用 server.stop() 优雅释放回环端口；不要输出密钥。
```

随后可通过 CLI 或 Python 客户端直接交互：

```bash
jizai trainer table --endpoint 127.0.0.1:<port> --auth-token "$JRP_AUTH_TOKEN"
jizai trainer inspect --endpoint 127.0.0.1:<port> --path config.theme --auth-token "$JRP_AUTH_TOKEN"
jizai trainer mutate --endpoint 127.0.0.1:<port> --auth-token "$JRP_AUTH_TOKEN" --path config.theme --value-json '"light"'
jizai trainer undo --endpoint 127.0.0.1:<port> --auth-token "$JRP_AUTH_TOKEN"
```

非 Python 生态可通过 `jizai trainer emit-adapter` 导出三个 MIT 跨进程独立客户端模板（`node_preload`、`blender_addon`、`godot_autoload`）；`python_embed` 则是依赖 `jizaihou` 运行时的 PolyForm NC helper，不属于 MIT 豁免。

---

## 6. JRP/1.1 事件交棒与崩溃语义细节

- **事件载荷零密钥、零原始日志**：事件仅包含身份 `(run_id, stage, attempt)`、状态、`revision` 与游标 `{epoch, seq}`，触发客户端主动拉取 `jrp.snapshot`：

```json
{"jsonrpc":"2.0","method":"jrp.event","params":{"kind":"state_changed","run_id":"demo","stage":"review","attempt":1,"revision":8,"state":"running","cursor":{"epoch":"opaque-epoch","seq":8}}}
```

- **四种事件类型**：`state_changed`、`decision_required`、`finished`、`resync_required`。默认内存环形缓冲 `128` 条事件，日志尾部上限 `8192` 字节，信号素描上限 `512` 字节。
- **断线重同步与重启诚实语义**：断线携带上次游标重连 `jrp.listen`，若 `epoch` 变化或游标过期则推送 `resync_required`，客户端自动拉取 `jrp.snapshot` 后续订。宿主重启后即便 PID 存活身份匹配，因已失去原退出句柄与管道，一律标记为 `unknown` 并清空待决审批，绝不猜测成功或自动重拉。
- **审批严格只记录选择**：`jrp.respond` 仅接受宿主预设 `choices` 精确匹配字符串，绝不转为 shell 命令、绝不提升权限、绝不向子进程写入 `stdin`，日志中的 `[y/N]` 文本不会触发任何自动同意。

受控 CLI 演练、真实仓库 profile 配置与运行卡说明参见 [受控 CLI 闭环指南](wave5_cli.md)。
