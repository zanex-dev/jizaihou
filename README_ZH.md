<p align="center">
  <img src="docs/assets/jizaihou.svg" width="100%" alt="Jizaihou · 自在法 — stock.bait 10 → 13" />
</p>

<p align="center">
  <a href="README.md">English</a> · <a href="https://github.com/zanex-dev/jizaihou/blob/caa074f02f005ecc1ff809d7a977d114bfe2e411/README_ZH.md"><strong>📖 阅读原文</strong></a> · <a href="#demo">试一试</a> · <a href="GUIDE_ZH.md#connect">接入 JRP</a> · <a href="#addons">插件</a> · <a href="docs/README.md#zh">文档</a>
</p>

> **[📖 想先看全貌？阅读原版完整导览 →](https://github.com/zanex-dev/jizaihou/blob/0421f043c3f64946b82c263d18ad88b668a2ce9e/README_ZH.md)**<br/>
> 从设计取舍一路读到实测和接入。使用新版源码？[按原章节看新版做法](GUIDE_ZH.md)。

**「出门钓鱼前，帮我把鱼饵补到 13 个吧。」**

背包里已经有几个了？还差几个？自在法让 AI 助手先看一眼软件里的数据，在你允许的范围内动手，做完再看看结果。

不用装游戏，也不用连模型。[一条命令就能试试](#demo)。如果你在写自己的软件，可以用 [JRP（自在干涉协议）](docs/JRP_PROTOCOL_QUICKSTART.md#zh) 告诉助手能看到什么、能做什么。

## 以《星露谷物语》为例

早上 7 点 40 分，你准备出门钓鱼。背包里有 10 个鱼饵，还差 3 个。

假设你写了个模组，通过 JRP 提供背包库存和游戏时间，还加了一个「补充鱼饵」按钮。点一次，就从储物箱里拿 3 个放进背包。

**助手该点几次？** 它先读库存。已有 13 个就不用点，只有 10 个就点一次。再读一次，就能确认鱼饵有没有补到 13 个，游戏时间是否还停在 7 点 40 分。[怎样同时核对库存和时间？](GUIDE_ZH.md#snapshot)

**如果按钮只能在界面上点呢？** 经你授权，自在法可以通过[界面操作（Computer Use）](GUIDE_ZH.md#channels)在游戏窗口中找到并点击按钮。想了解现有的游戏适配，可以看看[《星露谷物语》和 RPG Maker 插件](#addons)。

**有时候，最要紧的是别多点一次。** 如果第一次提交其实成功了，只是回执迟到，再点一次就可能把库存加到 16。执行结果未知时，自在法会停止自动重试，先让你查清当前值。[哪些情况必须停手，怎么继续？](GUIDE_ZH.md#uncertain)

## 如果你正在测试这个模组

鱼饵检查通过了，整套测试还得跑一阵。日志几分钟没动，程序可能正在计算，也可能在等你输入。自在法在本机一起看进程和日志，等待期间无需反复调用模型。[它怎样判断任务真的结束了？](GUIDE_ZH.md#signals)

如果还有一步需要人确认，评审程序顺利退出后，运行卡片依然可以保留待审批状态。你可以换个窗口查看结果，再作决定。[亲手试一次跨窗口审批](GUIDE_ZH.md#approval)

<a id="demo"></a><a id="install"></a>

## 不装游戏，也能试试库存检查

自在法的核心只用 Python 3.15+ 标准库。[下载 main 源码](https://github.com/zanex-dev/jizaihou/archive/refs/heads/main.zip)，解压后在含有 `pyproject.toml` 的目录运行。

```bash
python -m jizaihou.cli trainer demo
```

命令会启动一个临时农场，把内存里的鱼饵从 10 个加到 13 个，时间保持在 `740`（早上 7 点 40 分）。自在法通过 JRP 只读连接比较两次数据，输出中的 `changed_count` 应为 **1**。整个过程无需游戏、模组或 AI 模型。[v0.11.0](https://github.com/zanex-dev/jizaihou/releases/tag/v0.11.0) 已包含这个演示。

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/watch-diff-night.png">
  <img src="docs/assets/watch-diff-light.png" alt="自在法工作台的多路径基线差分。鱼饵增加 3，时间保持 740。" width="100%">
</picture>

<a id="jrp"></a><a id="mcp"></a>

[打开工作台重做这次比较](GUIDE_ZH.md#workbench) · [把自己的程序接入 JRP](GUIDE_ZH.md#connect) · [通过 MCP 给助手只读权限](GUIDE_ZH.md#assistant)

<details>
<summary>想直接跑 Python？展开查看库存示例</summary>

在源码目录或已安装自在法的环境运行。示例应用改自己的库存，客户端只读取。

```python
from jizaihou import JrpLoopbackClient, mount_reality_slot

farm = {"time": 740, "stock": {"bait": 10}}
server = mount_reality_slot(farm, app_name="farm", access_mode="inspect_only")
try:
    client = JrpLoopbackClient()
    before = client.inspect(server.endpoint, "stock.bait")["value"]
    farm["stock"]["bait"] += 3
    after = client.inspect(server.endpoint, "stock.bait")["value"]
    print(before, after, after - before)  # 10 13 3
finally:
    server.stop()
```

</details>

<a id="addons"></a>

## 按需安装插件

- **[通用工具包](https://github.com/zanex-dev/jizai-addons/blob/main/README_ZH.md)**　一个压缩包提供模型诊断、上下文、任务队列和隐私查询，四个工具可单独接入。另有刃下心、模型指纹面板和模型观察插件。
- **[长连接保活](docs/connection_keepalive.md#开始使用)**　在等待任务时保持已授权的浏览器连接或 JRP 事件订阅。可自行选择保活时长。
- **[星露谷物语](https://github.com/zanex-dev/jizaihou-stardew)**　在一台 Windows 电脑上和 1–3 位 AI 农场帮手一起玩。需要游戏和相应的模组环境。
- **[RPG Maker](https://github.com/zanex-dev/jizai-rpg)**　查看 VX Ace 存档，或连接 MV/MZ 游戏查看道具、角色和变量。

[完整技术导览](GUIDE_ZH.md) · [协议与接口](PROTOCOL_ZH.md) · [报告问题](https://github.com/zanex-dev/jizaihou/issues)

## 许可与贡献

- **默认范围**：除下述 MIT 白名单与自带声明的第三方材料外，全仓其余文件均适用 [PolyForm Noncommercial License 1.0.0](LICENSE)（`PolyForm-Noncommercial-1.0.0`，非商业源码可见许可）；超出 Permitted Purpose 的使用须事先取得 zanex-dev 书面授权。`adapter_emitter.py` 生成器源码、依赖运行时的 `python_embed` helper 与整个内核均属此范围，不享受 MIT 豁免。
- **MIT 白名单**：公开协议规范（`*PROTOCOL*.md`、`docs/JRP_SPEC.md`）及三个跨进程独立客户端模板的生成输出（`node_preload`、`blender_addon`、`godot_autoload`）按纯 [MIT](https://spdx.org/licenses/MIT.html) 条款开放，复制或再分发本协议规范、模板及其实质部分时须保留版权与许可声明。Copyright (c) 2026 zanex-dev。
- **外部贡献**：欢迎通过 Issue 交流与反馈；在未事先签署允许 `zanex-dev` 进行商业双许可的书面贡献者授权协议前，本仓库暂不合并外部代码 PR，也不直接采纳通过 Issue、Discussion 或其他渠道提交的外部可版权代码/文档补丁（无书面协议时仅可基于事实性问题反馈独立实现）。
