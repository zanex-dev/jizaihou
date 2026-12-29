<h1 align="center">自在法 · 完整技术导览</h1>

<p align="center">
  <a href="README_ZH.md">← 回到引导文章</a> · <a href="GUIDE.md">English</a> · <a href="PROTOCOL_ZH.md">接口契约</a> · <a href="https://github.com/zanex-dev/jizaihou/blob/0421f043c3f64946b82c263d18ad88b668a2ce9e/README_ZH.md">原版页面存档</a>
</p>

工作台、命令行和 MCP 都使用自在法这个软件桥接层。应用可以通过 [JRP](#connect) 提供状态并声明允许的操作。[Computer Use](#channels) 让自在法能与应用界面交互，[插件](#ecosystem) 则可以接入特定应用的数据和功能。下文沿用原版的章节顺序。

[01 安全](#safety)　[02 设计取舍](#design)　[03 架构](#architecture)　[04 实测](#bench)　[05 接入](#start)　[06 验证](#checks)　[07 生态](#ecosystem)　[08 许可](#license)

**版本范围**　请使用 v0.11.0 或更高版本运行演示、监视根快照或复用浏览器连接。空闲保活还需安装[可选插件](docs/connection_keepalive.md)。[查看更新记录](CHANGELOG_ZH.md)

<a id="safety"></a>

## 01　安全边界

<a id="uncertain"></a>

### 提交后没收到回执，还能再试吗？

**先查结果。** 假设游戏已经执行了「补充鱼饵」，但连接在返回确认前中断。第二次点击可能让库存从 13 变成 16。接口没回消息，无法据此断定第一次操作失败。

当执行层报告 `outcome_unknown`，路由器会停止自动重试，也不会换到视觉通道再点一遍。触发这次操作的自动规则会对相应目标进入 `blocked_unknown`。

1. 重新读取目标应用的当前值，核对操作记录或版本号。
2. 如果库存已经是 13，检查同一份快照中的时间是否仍为 740。数值符合预期时无需补点。
3. 如果证据不足，保留待核实状态。涉及并发写入时，还要核对变更来源，单看数字无法判断是谁改的。

[异常处理矩阵](PROTOCOL_ZH.md#42-异常与降级矩阵) · [回到文章](README_ZH.md#demo)

### 把读取、执行和审批分开

| 你希望助手做什么 | 建议入口 | 实际影响 |
| --- | --- | --- |
| 读状态、看变化 | `jizai mcp --read-only` | 提供观察工具，宿主仍可限制公开字段 |
| 使用桌面输入 | `jizai mcp-desktop` | 能影响前台窗口，操作前核对当前目标 |
| 需要更完整的动作集 | `jizai mcp` | 工具可见性、应用的写权限与审批分别检查 |

JRP 监听本机回环地址。主机启用写入或运行事件桥时需要凭据。只读槽位拒绝写入。来自日志的一段文字本身不授予操作权限。自动化候选需要经过验证和审批，动作审计可用 `jizai audit verify` 检查。

<a id="design"></a>

## 02　设计思路与取舍

每次要接入一个软件，可以先问两个问题。它能直接告诉我什么？它允许我做什么？游戏能告诉你库存，浏览器能告诉你表单内容。已知这些值，就可以独立验证动作的效果。

<a id="snapshot"></a>

### 一份快照怎样同时回答两个问题？

如果分别去读库存和时间，游戏可能在两次请求之间推进一帧。让应用在同一时刻发布所需字段，客户端就能把它们作为一组来比较。

```json
{"rev":1,"value":{"time":740,"stock":{"bait":13}}}
```

1. 宿主在握手中声明 `root_kind=snapshot` 和 `path_mode=root`。每次采样，客户端请求一次根路径 `.`。
2. 客户端从同一份 `value` 读取 `time` 和 `stock.bait`。将这次结果与已有基线比较。若没有基线，先采一次，待应用变化后再采一次。
3. 按字段检查结果。路径不存在、响应截断、字段值恰好为 `null` 各有不同含义。缺失项不能当成 0。

快照很大时，每次传输整份数据也有成本。可把高频字段单独发布，或增加按路径读取的能力。[两组最小报文](docs/JRP_SPEC.md#最小只读接入) · [动手接入](#connect)

### 四种工作方式

| 场景 | 先用什么 | 应用保留的职责 |
| --- | --- | --- |
| 游戏、编辑器和创作工具 | JRP 快照、字段监视 | 公开范围、规则、撤销与保存 |
| 编译、转码与渲染 | 本机进程与日志 | 给出可核对的退出状态和输出 |
| 多窗口协作 | 运行卡片与待审批决定 | 审核依据和下一步的决定 |
| 网页和桌面软件 | 可用的浏览器接口、系统控件或局部图像 | 窗口焦点、交互权限与目标识别 |

<a id="architecture"></a>

## 03　架构全景

工作台、命令行和 MCP 都把目标交给引擎。引擎根据目标能力与权限选择执行通道，把动作结果交还调用方。任务观测可以独立运行，自动规则发起的动作也必须经过权限检查。

<a id="channels"></a>

### 一个按钮可以有几种操作方式？

优先选能准确描述目标、又有权限执行当前动作的接口。原生字段能直接读出数值，控件能给出名称，局部图像则适合没有语义信息的自绘区域。

| 层级 | 能用的接口 | 例子 |
| --- | --- | --- |
| Tier 0 | 应用接口、JRP | 读取 `stock.bait`，保留版本号 |
| Tier 1 | 本机 CDP、COM | 操作浏览器页面或应用公开的对象 |
| Tier 2 | Windows UI Automation、Win32 | 按控件身份定位对话框里的按钮 |
| Tier 3 | 指定窗口的局部图像 | 在限定范围内定位自绘图标 |

**从一个目标开始。** 接入自己的软件，先试[只读快照](#connect)。使用浏览器时，运行 `jizai ui --cdp-reuse`，在「启动与挂载」里选择连接，按浏览器提示亲自确认。需要手动切到 Windows 窗口时，桌面单步动作可设置 `await_user_focus_ms`。拒绝授权、失去必要焦点或结果未知，都会限制后续执行。

[连接复用与保活](docs/launcher_cdp_session_reuse.md#启动与使用) · [窗口聚焦与停止条件](PROTOCOL_ZH.md#89-wave-6浏览器回退发现与用户辅助聚焦)

### 六个插件扩展点

动作通道 `channel_driver`、目标定位 `grounder`、策略 `policy_guard`、技能编译 `skill_compiler`、状态适配 `state_adapter` 和顾问 `escalation_advisor` 各有分工。只想增加一张工作台面板时，可从[最小面板](docs/WEB_UI_PLUGINS.md#插件声明与禁用)开始。需要扩展引擎时再查看[模块与测试地图](AGENTS.md)。

<a id="bench"></a>

## 04　双轨信号与实测

<a id="signals"></a>

### 日志不动了，怎样判断任务有没有结束？

**先核对进程，再解释最后几行日志。** 一次渲染可能长时间没有输出。进程刚退出时，日志也可能还没读完。把两种信号分开保留，既能记录第一次确认退出的时间，又能继续读完剩余日志。

将下方示例里的进程号和路径替换为同一个任务的实际值。先用 `--once` 查看一次，再按需要持续观察。

```bash
jizai signal watch --pid 12345 --log ./build.log --once
```

| 看到的情况 | 下一步 |
| --- | --- |
| 日志没有新增，进程仍在运行 | 继续观察进程或检查是否在等待输入 |
| 无法核对进程身份或退出码 | 查 `capabilities` 和 `vitals`，保持完成状态未确认 |
| 评审进程已经退出 | 再看运行卡的 `state` 与 `pending`，保留未完成的审批 |

### 两种指标分别告诉你什么

在历史验证的 15 组公开日志、30,000 行标注数据上，模板分组的成对 micro F1 约为 **0.9978**。这个分数衡量相似日志能否正确分组。判断某次任务是否结束，还得看进程与输入提示等证据。比如只靠日志，长时间沉默和计算中的程序很难区分。

[逐组数据与已知取舍](docs/signal_v2_validation.md#逐组对照) · [时间戳与日志导入](docs/signal_observation.md#zh)

<a id="start"></a>

## 05　从本机试跑到接入应用

在解压后的源码根目录使用 Python 3.15+。第一条命令只运行临时示例，第二条把自在法安装到当前 Python 环境中。

```bash
python -m jizaihou.cli trainer demo
python -m pip install --no-deps .
```

<a id="connect"></a>

### 给自己的程序加入两个只读方法

`jrp.handshake` 声明版本、访问模式和可用方法。收到参数 `{"path":"."}` 的 `jrp.inspect` 请求时，用 `result.value` 返回快照，`result.rev` 标记版本。跨语言通信使用回环 TCP 上逐行传输的 UTF-8 JSON。

[运行独立 C# 示例](docs/JRP_PROTOCOL_QUICKSTART.md#zh)。把下面的端口换成示例打印的值。固定样本使用 `--stable` 比较重复读数，数据实时变化时去掉这个参数。

```bash
python tools/check_jrp.py 8771 --stable
```

<a id="workbench"></a>

### 在工作台复现库存检查

先让上面的 C# 示例保持运行，再用 `jizai ui` 打开工作台。首页的命令行演示执行完就会关闭临时服务。

1. 打开「修改器 → 切换 / 附着进程 → JRP 外部端点直连」。选择 JRP，填入示例地址和目标名 `farm`，保持只读并确认附着。
2. 在「多路径基线差分」里分两行填写 `time` 和 `stock.bait`。基线填写 `{"time":740,"stock.bait":10}`。
3. 点击「执行差分」。C# 固定样本的库存始终为 13，差值 +3 来自你提供的基线。换成实时应用时，可以先将当前值设为基线，操作后再比较。

<a id="approval"></a>

### 在另一个窗口确认下一步

评审程序成功退出只能说明评审过程结束。把决定单独保存，能让人在另一个终端核对结果后再答复。

在两个终端使用相同的临时 `JIZAIHOU_JRP_TOKEN`，不要把凭据放进命令或截图。进入同一源码目录，在窗口 A 运行演练，窗口 B 查询待决状态。

```bash
python -m jizaihou.cli --home .jizai-demo run demo --wait-sec 120
```

```bash
python -m jizaihou.cli --home .jizai-demo run snapshot
```

按[跨窗口演练](docs/wave5_cli.md#跨窗口人工审批演练)核对任务 ID、决定 ID 和当前版本后再答复。先确认你看的就是这一轮任务。

<a id="assistant"></a>

### 给 AI 助手只读权限

先使用 `jizai mcp --read-only`。支持 `mcpServers` 的客户端可以使用下列配置。

```json
{"mcpServers":{"jizaihou":{"command":"jizai","args":["mcp","--read-only"]}}}
```

把正在运行的示例地址和基线交给助手，让它调用 `jizai_state_watch_diff`。[完整参数](docs/JRP_PROTOCOL_QUICKSTART.md#watch-two-fields-from-the-same-publication)

<a id="checks"></a>

## 06　双模式验证

在同一份源码中分别关闭和启用插件，可以区分宿主自身的问题与扩展加载带来的影响。[完整测试命令](docs/README.md#local-checks--本地验证) · [首次运行测试](tests/test_first_run.py)

<a id="ecosystem"></a>

## 07　插件和相关项目

需要本机诊断、隐私策略或连接保活，可从[公开插件仓](https://github.com/zanex-dev/jizai-addons/blob/main/README_ZH.md)按需安装。项目之间的连接通过各自的插件入口建立。[应用插件](README_ZH.md#addons) · [相关项目](docs/README.md#related-projects--相关项目)

<a id="license"></a>

## 08　许可与贡献

- **默认范围**：除下述 MIT 白名单与自带声明的第三方材料外，全仓其余文件均适用 [PolyForm Noncommercial License 1.0.0](LICENSE)（`PolyForm-Noncommercial-1.0.0`，非商业源码可见许可）；超出 Permitted Purpose 的使用须事先取得 zanex-dev 书面授权。`adapter_emitter.py` 生成器源码、依赖运行时的 `python_embed` helper 与整个内核均属此范围，不享受 MIT 豁免。
- **MIT 白名单**：公开协议规范（`*PROTOCOL*.md`、`docs/JRP_SPEC.md`）及三个跨进程独立客户端模板的生成输出（`node_preload`、`blender_addon`、`godot_autoload`）按纯 [MIT](https://spdx.org/licenses/MIT.html) 条款开放，复制或再分发本协议规范、模板及其实质部分时须保留版权与许可声明。Copyright (c) 2026 zanex-dev。
- **外部贡献**：欢迎通过 Issue 交流与反馈；在未事先签署允许 `zanex-dev` 进行商业双许可的书面贡献者授权协议前，本仓库暂不合并外部代码 PR，也不直接采纳通过 Issue、Discussion 或其他渠道提交的外部可版权代码/文档补丁（无书面协议时仅可基于事实性问题反馈独立实现）。

[返回引导文章](README_ZH.md) · [回到第一章](#safety)
