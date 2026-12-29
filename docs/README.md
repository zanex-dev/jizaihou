# Jizaihou guides · 自在法文档

[Home](../README.md) · [中文索引](#zh) · [Changelog](../CHANGELOG.md)

## Choose a starting point

| Goal | Guide | Try it locally |
| --- | --- | --- |
| See what changed in an app | [First run](../README.md) | `python -m jizaihou.cli trainer demo` |
| Publish a snapshot from another language | [C# host and verification](JRP_PROTOCOL_QUICKSTART.md) · [JRP/1.1 messages](JRP_SPEC.md#最小只读接入) | `python tools/check_jrp.py --help` |
| Read app state from an assistant | [MCP setup](../README.md#mcp) · [Permissions](../PROTOCOL.md) | `jizai mcp --help` |
| Observe a running task | [Exit status and log timing](signal_observation.md) · [Approval flow](wave5_cli.md) | `jizai run watch --help` |
| Reuse a browser session | [Browser setup](launcher_cdp_session_reuse.md) · [Keepalive](connection_keepalive.md) | `jizai ui --help` |
| Build a web panel | [Web plugin guide](WEB_UI_PLUGINS.md) · [Hello example](../examples/web_ui_plugin_hello) | `jizai ui --ui-plugin-dir ./examples/web_ui_plugin_hello` |

Run commands from the repository root. The `jizai` entry point requires [installation](../README.md#install). The C# example publishes fixed data and can run on its own. The workbench UI and some detailed guides are in Chinese.

### How the pieces fit together

- The [engine](../jizaihou/engine.py) holds app targets and state. The [router](../jizaihou/router.py) selects an eligible way to perform each action. A denied action or an unknown write outcome stops automatic fallback.
- A [JRP host](JRP_PROTOCOL_QUICKSTART.md) publishes application data. Clients can read that data over loopback. The [workbench](WEB_UI_PLUGINS.md), CLI and MCP are client interfaces.
- [Background observation](signal_observation.md) combines log lines and process signals. [Benchmark results](signal_v2_validation.md) cover the evaluated samples. Log grouping accuracy and task completion detection measure different things.
- For integration details see the [protocol contract](../PROTOCOL.md), [module and test map](../AGENTS.md) and [license](../LICENSE).

<a id="zh"></a>

## 按任务查文档

[返回中文首页](../README_ZH.md) · [更新记录](../CHANGELOG_ZH.md) · [公开插件下载](https://github.com/zanex-dev/jizai-addons/blob/main/README_ZH.md)

| 目标 | 推荐阅读 | 可以先运行 |
| --- | --- | --- |
| 看两次采样之间变了什么 | [只读农场演示](../README_ZH.md) | `python -m jizaihou.cli trainer demo` |
| 给其他语言写的应用加接口 | [C# 最小示例](JRP_PROTOCOL_QUICKSTART.md#zh) · [JRP 报文](JRP_SPEC.md#最小只读接入) | `python tools/check_jrp.py --help` |
| 让助手查看应用状态 | [MCP 配置](../README_ZH.md#mcp) · [权限边界](../PROTOCOL_ZH.md) | `jizai mcp --help` |
| 观察任务、核对完成时间 | [进程与日志](signal_observation.md#zh) · [运行卡片和审批](wave5_cli.md) | `jizai run watch --help` |
| 在同一任务里沿用浏览器连接 | [连接复用](launcher_cdp_session_reuse.md) · [安装保活插件](connection_keepalive.md#开始使用) | `jizai ui --help` |
| 制作工作台面板 | [插件指南](WEB_UI_PLUGINS.md) · [Hello 示例](../examples/web_ui_plugin_hello) | `jizai ui --ui-plugin-dir ./examples/web_ui_plugin_hello` |

在仓库根目录执行上述命令。使用 `jizai` 前请先[安装](../README_ZH.md#install)。C# 示例可以单独运行，应用只需提供快照和握手。

### 从哪里读源码

- [引擎](../jizaihou/engine.py)登记应用目标与状态，[路由](../jizaihou/router.py)选择可用通道。遇到权限拒绝或写入结果不明时会停止自动回退。
- [JRP 宿主](JRP_PROTOCOL_QUICKSTART.md#zh)决定应用公开什么数据。命令行、MCP 和[工作台](WEB_UI_PLUGINS.md)都可以作为客户端，通过本机回环连接读取状态。
- [任务观测](signal_observation.md#zh)综合日志和进程信号。[算法验证记录](signal_v2_validation.md)中的日志分组分数和任务完成识别率分别衡量两件事。分析日志相似度时看前者，判断任务能否交棒时看后者。
- 进一步查阅[协议契约](../PROTOCOL_ZH.md)、[模块与测试地图](../AGENTS.md)和[许可证](../LICENSE)。

## Local checks · 本地验证

Use Python 3.15+ and Node.js for the full suite. Run both plugin modes. The optional keepalive integration test reads the source directory specified in `JIZAI_TEST_KEEPALIVE_DIR`.

完整测试需要 Python 3.15+ 和 Node.js。下面的命令在 PowerShell 中分别关闭和打开插件。需要联测保活插件时，将环境变量 `JIZAI_TEST_KEEPALIVE_DIR` 指向[插件源码目录](https://github.com/zanex-dev/jizai-addons/tree/main/plugins/jizai-keepalive)。

```powershell
$env:JIZAIHOU_DISABLE_PLUGINS = '1'
python -B -W error::ResourceWarning -m unittest discover -s tests -v
$env:JIZAIHOU_DISABLE_PLUGINS = '0'
python -B -W error::ResourceWarning -m unittest discover -s tests -v
```

**Windows · `missing config value GIT_CONFIG_VALUE_0`**

If a test passes alone but fails in the full suite, restoring `os.environ` may have dropped an empty value passed to Git. In a fresh PowerShell session, set `$env:GIT_CONFIG_COUNT = '0'` and rerun the commands above. This ignores all numbered Git overrides in that session. Close it after the check.

如果单独运行测试能通过，全量运行时 Git 却报这个错，可能是测试恢复 `os.environ` 时丢失了原本留空的 `GIT_CONFIG_VALUE_0`。可在临时 PowerShell 窗口执行 `$env:GIT_CONFIG_COUNT = '0'` 后重跑上面的命令。该设置会忽略当前会话中所有带编号的 Git 配置项，复测后关闭窗口即可。

## Related projects · 相关项目

[Shinobu · 忍野忍](https://github.com/zanex-dev/shinobu) · [Reiji Maigo · 零时迷子](https://github.com/zanex-dev/reiji-maigo) · [Rasen Fuukin · 螺旋风琴](https://github.com/zanex-dev/rasen-fuukin) · [Acerola Orion](https://github.com/zanex-dev/acerola-orion) · [Agent Blindfold · 刃下心](https://github.com/zanex-dev/agent-blindfold) · [Kiss-Shot · 铁血](https://github.com/zanex-dev/kiss-shot)
