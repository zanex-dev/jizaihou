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

**JRP/1.1（Jizai Reality Protocol，自在干涉协议）** 让本地应用主动向客户端提供状态。宿主决定公开哪些数据、何时更新、允许哪些操作。游戏规则、界面逻辑和领域命令由宿主负责。

在 `jizaihou` 的双轨架构中：
- **开源/可控软件轨道（Tier 0 — JRP/1.1）**：应用可独立实现下方两个只读方法，也可挂载 `LiveStateSlot` + `JrpSlotServer` 或加载单文件适配器，按需开放寻址、修改、撤销与运行事件。
- **闭源软件轨道（Tier 1 / 2 / 3）**：对无源码或未接入 JRP 的应用，自动沿成本瀑布流受控降级至回环 CDP/COM、纯 `ctypes` COM STA / Win32 非阻塞 UIA 语义树，或 HWND ROI 局部小图锚点兜底。

---

### 最小只读接入

[中文快速接入](JRP_PROTOCOL_QUICKSTART.md#zh) · [English guide and runnable C# sample](JRP_PROTOCOL_QUICKSTART.md)

已有状态快照的应用只需实现 **`jrp.handshake` 和 `jrp.inspect(".")`**。第 3 节列出的其余 21 个方法均可省略。实现这两次交互无需安装自在法。监听 `127.0.0.1`，用 UTF-8 编码，每行一个 JSON 对象，以 LF 结束。下面每组第一行是请求，第二行是响应。客户端可为每次请求新建连接。

```jsonl
{"jsonrpc":"2.0","id":1,"method":"jrp.handshake","params":{}}
{"jsonrpc":"2.0","id":1,"result":{"protocol":"JRP","version":"1.1","slot_id":"farm","app_name":"Farm","rev":1,"access_mode":"inspect_only","inspect_only":true,"auth_required":false,"methods":["jrp.handshake","jrp.inspect"],"capabilities":{"root_kind":"snapshot","path_mode":"root","rev_scope":"publish"}}}
```

```jsonl
{"jsonrpc":"2.0","id":2,"method":"jrp.inspect","params":{"path":"."}}
{"jsonrpc":"2.0","id":2,"result":{"path":".","rev":1,"value":{"time":740,"stock":{"bait":13}}}}
```

握手按上例提供协议名、版本、槽位和应用名、修订号、访问模式、鉴权要求与方法列表。客户端先看 `methods`，再按 `access_mode` 判断状态写权限。`capabilities` 中的可选字段说明方法的具体行为。旧端省略时含义未知，客户端保留对旧响应的处理，忽略不认识的扩展字段。

| 字段 | 取值与含义 |
| --- | --- |
| `root_kind` | `snapshot` 返回宿主选定的数据，`keys` 返回公开键名数组，`scene` 返回场景名称。三者都放在 `result.value`。 |
| `path_mode` | `root` 仅支持 `.`，请求子路径返回 `-32602`。`dotted` 还支持 `stock.bait`，`indexed` 还支持 `items[0].title` 这样的非负整数下标。 |
| `rev_scope` | `publish` 每发布一次快照就递增，内容可以相同。`slot` 由槽位维护，宿主绕过槽位直接修改对象时，值可能变化而 `rev` 不变。 |
| `strict_expected_rev` | 为真时，赋值、撤销、重做、提交和注册条目会校验传入的修订号。传入空值、字符串、布尔值或过期修订号均返回 `-32002`。 |
| `expected_rev_required` | 为真时，上述操作（含预演）必须带上 `expected_rev`。三个独立模板要求必填。Python 主服务允许旧客户端省略。 |
| `commit_mode` | `none` 无提交操作，返回 `committed: false`。`hook` 调用宿主回调，正常返回后 `committed: true`，回调输出见 `result`。`ack` 仅确认当前状态。是否写入磁盘由宿主定义。 |

- 读取成功时返回 `path`、非负整数 `rev` 和 `value`。值可以是 `null`。支持的寻址方式下，目标不存在返回 `-32003`。如实现 `jrp.inspect_batch`，按请求路径分别填入 `values` 和 `errors`。
- JSON-RPC 响应应回传请求的整数 `id` 与 `jsonrpc: "2.0"`，且只包含 `result`、`error` 其中之一。每帧以 LF 结束。回环客户端拒绝编号不符、响应不完整或同时返回两个结果字段的消息。
- 读取结果因数量或深度上限、循环引用而不完整时，返回 `result.truncated: true`。批量读取中任一项不完整就标记整批。客户端应改读更具体的路径，避免将部分结果用作完整清单或写回原对象。旧端可能不报告截断。
- 写入前读取当前 `rev`，作为 `expected_rev` 原样回传。重新连接到新槽位时重新读取。不要假设初始值、跨槽位比较或仅凭修订号判定数据未变化。
- 可选的 `jrp.mutate` 赋值操作返回 `diff.before` 与 `diff.after`。预演（`dry_run: true`）返回预期结果，保持原值和修订号。实际写入返回写后读到的值。单文件模板保留旧字段 `old_value` 和 `value`。

Node 模板默认只列最多 64 个全局键名。要提供快照，在加载模板前将选定的状态对象赋给 `globalThis.__JIZAIHOU_ROOT__`。单个对象或数组最多返回 128 项。Blender 和 Godot 模板的根值为场景名称。已有适配器需重新生成并合并本地定制，才会带上新增字段。

**计算属性。** Node 模板遍历对象时默认省略访问器并标记 `truncated: true`，保留真正的 `null`。按路径直接读取仍会求值。宿主可以在导入前列出允许在快照中计算的根属性。只选择无副作用、运行成本低的 getter。名单只适用于显式根对象自身的可枚举字段，同名嵌套属性不会继承。计算抛错时，快照同样省略该项并标记不完整。

```js
globalThis.__JIZAIHOU_ROOT__ = cart;
globalThis.__JIZAIHOU_SNAPSHOT_GETTERS__ = ["totalCents"];
await import("./jizaihou_jrp_preload.mjs");
```

### 只提供根快照时怎样监视字段

宿主只需声明 `jrp.inspect`、`root_kind: "snapshot"` 和 `path_mode: "root"`。自在法 Tier 0 收到字段读取、监视或差分请求后，每次采样只读一次 `.`，再在客户端按公开键和非负数组下标取值。例如工作台中每行写一条 `time` 和 `stock.bait`，或从 MCP 调用 `jizai_state_watch_diff`。

```json
{"target":"farm","endpoint":"127.0.0.1:8771","paths":["time","stock.bait"],"baseline":{"time":740,"stock.bait":10}}
```

以上例的 13 个鱼饵为当前值，相对指定基线增加 3。两项取自同一次发布。返回值带 `read_source: "snapshot"` 和原修订号。缺失路径逐项报错，`null` 保留为有效值。路径只解析 JSON 数据，不执行宿主方法。低层 `JrpLoopbackClient.inspect`、`inspect_batch` 和独立检查器仍直接验证宿主实际支持的方法。仅提供键名或场景名时不启用本地取值。

客户端按端口地址短暂记录寻址方式，最多 64 项、有效期 5 秒，主动握手会更新记录。每次读取仍由宿主验证权限，记录中没有令牌和快照。观察不同端口时分别维护差分基线。读取失败的字段保留上次有效值，截断的采样不更新基线。

### 本地检查

在仓库根目录运行 [check_jrp.py](../tools/check_jrp.py)，只需 Python 标准库。将 `8771` 换成应用实际端口。有鉴权时用环境变量 `JRP_AUTH_TOKEN` 传入客户端密钥。默认检查握手、根读取和已声明的批量读取，只发读请求。

```bash
python tools/check_jrp.py 8771
```

默认模式对截断发出警告，允许实时数据变化。给静态测试数据加上 `--stable`，检查器会逐项比较单读与批读结果，遇到截断或不一致即失败。只支持单读的宿主会重复读取进行比较。对 `root_kind=snapshot`，指定 `--path` 还会核对该字段在根快照中的值。静态样本应包含所选字段，支持点分键和非负下标，例如 `items[0].price`。宿主特有的 `@别名` 跳过这一步。

下面的可选检查仅用于静止、可丢弃的测试实例。该实例须支持子路径与写入预演，存在 `stock.bait` 且没有 `absent`。脚本只在对端明确声明可写且支持预演时发送 `dry_run`，随后回读核对原值与修订号。

```bash
python tools/check_jrp.py 8771 --stable --path stock.bait --missing absent --dry-run stock.bait 19
```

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

> 客户端按错误码处理失败。鉴权、只读限制、方法检查与修订号校验的先后次序取决于实现。只读端可直接省略写方法。

---

## 3. 23 大 JSON-RPC 方法全景规范

### 3.1 基础状态读写与事务（8 个方法，其中 2 个为最小只读接入所需）

| 方法名 | 对应 `ActionIntent` 操作 | 权限属性 | 说明 |
| :--- | :--- | :--- | :--- |
| `jrp.handshake` | *(握手探活)* | 只读 | 返回协议版本 `1.1`、槽位 `slot_id`、当前 `rev`、`access_mode` 与能力列表 |
| `jrp.table` | `state_table` | 只读 | 返回当前实时状态表（含点分地址、类型、是否只读等元数据） |
| `jrp.inspect` | `state_inspect` | 只读 | 按点分路径 `path`（兼容 `address`）或 `@alias` 读取实时值与 `rev` |
| `jrp.mutate` | `state_mutate` | **写操作** | 原位修改值或调用命令；支持 `expected_rev`、`dry_run`、`effect`，返回 `rev` 与 `diff.{before,after}` |
| `jrp.undo` | `state_undo` | **写操作** | 原位回滚最近一次已记录的 `mutate` 变更，恢复旧值并递增 `rev` |
| `jrp.redo` | `state_redo` | **写操作** | 原位重做最近一次 `undo` 的变更并递增 `rev` |
| `jrp.commit` | `state_commit` | **写操作** | 按 `commit_mode` 执行。检查 `committed` 及宿主结果，不能仅凭 RPC 成功判定已保存。 |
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

### Python 槽位的点分寻址规则（`ObjectGraphResolver`）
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
jizai trainer mutate --endpoint 127.0.0.1:<port> --auth-token "$JRP_AUTH_TOKEN" --path config.theme --value-json '"light"' --expected-rev <读取返回的rev>
jizai trainer undo --endpoint 127.0.0.1:<port> --auth-token "$JRP_AUTH_TOKEN" --expected-rev <修改返回的rev>
```

`mutate`、`undo`、`redo` 和 `commit` 均接受 `--expected-rev`。冲突后重新读取并核对目标。模板端使用环境变量 `JIZAIHOU_AUTH_TOKEN`，检查脚本从 `JRP_AUTH_TOKEN` 获取同一密钥。

**编辑器的原生历史。** 已有撤销栈的 Python 应用可以向 `LiveStateSlot`、`mount_reality_slot` 或生成的 `attach_jizaihou_slot` 传入 `history_hooks={"body": apply_history}`。传入已有槽位时，在创建槽位时配置。键为别名解析后的实际字段路径。只有对已有字段的赋值记录会使用对应回调，其他记录继续使用通用撤销逻辑。JRP 消息保持不变。

```python
def apply_history(document, action):
    # 示例中的编辑器方法须检查本次编辑仍位于自己的历史栈顶。
    return document.undo_edit() if action == "undo" else document.redo_edit()
```

回调在宿主调度线程和槽位锁内收到根对象及 `"undo"` 或 `"redo"`。成功返回 `True`，拒绝时保持状态不变并返回 `False`。槽位在调用前检查当前字段，调用后核对目标值，拒绝时不会再用赋值覆盖内容。字段值相同也可能是两次不同编辑，历史记录身份及保存标记由宿主负责。回调抛错、返回契约错误或结果不符时，槽位上调修订号并清除重做栈，调用方应重新读取状态。

**写入后的校验。** 自在法 Tier 0 驱动对实际 JRP 写操作关闭自动重试和降级。写入已执行但后置校验失败时，回执可同时出现 `execution_state=completed` 和 `verified=false`。超时等结果不明的情形返回 `outcome_unknown`。再次执行前先核对宿主状态。读取和赋值预演仍可按 `expect` 重试。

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
