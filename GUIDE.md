<h1 align="center">Jizaihou · Technical guide</h1>

<p align="center">
  <a href="README.md">← Back to the article</a> · <a href="GUIDE_ZH.md">中文</a> · <a href="PROTOCOL.md">Interface contract</a> · <a href="https://github.com/zanex-dev/jizaihou/blob/0421f043c3f64946b82c263d18ad88b668a2ce9e/README.md">Original README</a>
</p>

The workbench, CLI and MCP server share the same software bridge. Apps can use [JRP](#connect) to publish state and declare which actions they allow. [Computer Use](#channels) lets Jizaihou interact with the user interface, and [plugins](#ecosystem) can expose app-specific data and features. This guide follows the original chapter order.

[01 Safety](#safety) · [02 Design](#design) · [03 Architecture](#architecture) · [04 Evidence](#bench) · [05 Integration](#start) · [06 Tests](#checks) · [07 Ecosystem](#ecosystem) · [08 License](#license)

**Version**　Use v0.11.0 or later for the demo, root snapshot watches and browser connection reuse. Keeping idle connections open also requires the [optional plugin](docs/connection_keepalive.md). [Changelog](CHANGELOG.md)

<a id="safety"></a>

## 01　Safety boundaries

<a id="uncertain"></a>

### Is it safe to retry a click that got no reply?

**Check the outcome first.** The game may have restocked bait and lost its connection before the reply arrived. Clicking twice could take the count from 13 to 16.

When the execution layer reports `outcome_unknown`, the router blocks automatic retries and visual fallback. An automated rule that caused the action enters `blocked_unknown` for that target.

1. Read the current value and compare it with the operation log or revision.
2. If the count is already 13, check that time is still 740 in the same snapshot. A second click is unnecessary when the intended change is already there.
3. If other writers could have changed the value, check the origin of the change. Leave the outcome unresolved if the evidence is insufficient.

[Failure handling](PROTOCOL.md#42-fault--degradation-matrix) · [Try the example](README.md#demo)

### Separate observation, execution and approval

| Task | Entry point | Effect |
| --- | --- | --- |
| Read values or compare snapshots | `jizai mcp --read-only` | The host still chooses which fields to share |
| Provide desktop input | `jizai mcp-desktop` | Can affect the foreground window. Check the target first |
| Expose the full set of tools | `jizai mcp` | Tool visibility, write permission and approval are separate checks |

The JRP service listens on loopback. Writable hosts and event bridges require authentication. A read-only slot rejects writes. Log text cannot grant privileges. Automation candidates go through review, and `jizai audit verify` checks the audit trail.

<a id="design"></a>

## 02　Design decisions

Two questions shape an integration. What can the app tell you directly? Which actions will it allow? A game can publish inventory and a browser can expose a form value. Either gives you a way to check the effect of an action independently.

<a id="snapshot"></a>

### How does one snapshot answer two questions?

The game may advance a frame between separate queries for inventory and time. Publishing both fields together gives the client a consistent pair.

```json
{"rev":1,"value":{"time":740,"stock":{"bait":13}}}
```

1. The host advertises `root_kind=snapshot` and `path_mode=root`. The client requests the root path `.` once per sample.
2. Read `time` and `stock.bait` from that same `value`. Compare the result with a baseline. If you have no baseline, sample once before the change and once after.
3. Check each field. Missing paths, truncated results and valid JSON nulls have different meanings. A missing field cannot be treated as zero.

Large snapshots increase transfer costs. Publish a smaller set of frequently read fields or add direct path reads. [Wire examples](docs/JRP_SPEC.md#最小只读接入) · [Build a host](#connect)

### Four common uses

| Scenario | Start with | The application or operator decides |
| --- | --- | --- |
| Games and editors | JRP snapshots and field watches | Rules, undo and persistence |
| Builds and renders | Process status and logs | Exit status and expected outputs |
| Cross-window reviews | Run cards and pending decisions | Whether to approve the next step |
| Web and desktop apps | Browser interfaces, controls or local image regions | Focus, permissions and target identity |

<a id="architecture"></a>

## 03　Architecture

The workbench, CLI and MCP pass targets to the engine. The engine checks which routes the target supports and which it may use, then returns a receipt. Observation can run independently. Actions triggered by rules still go through permission checks.

<a id="channels"></a>

### How does Jizaihou choose a route?

Use the most direct authorized interface that can describe the target. A field provides a value. A control may have a name. A bounded image region can locate a custom icon.

| Tier | Interface | Example |
| --- | --- | --- |
| 0 | App interface or JRP | Read `stock.bait` with its revision |
| 1 | Local CDP or COM | Work with a web page or an application object |
| 2 | Windows UI Automation or Win32 | Locate a button in a dialog |
| 3 | Visual anchor | Locate a custom icon in a specific window region |

For your own app, start with [read-only state](#connect). For a browser, launch `jizai ui --cdp-reuse` and personally confirm any browser prompt before reusing the connection. Windows desktop actions can use `await_user_focus_ms` to let you bring the target forward. Permission denials, lost focus and unknown action outcomes restrict further execution.

[Browser session reuse](docs/launcher_cdp_session_reuse.md#启动与使用) · [Focus and stop conditions](PROTOCOL.md#89-wave-6-browser-discovery-and-user-assisted-focus)

### Six plugin extension points

The engine exposes `channel_driver`, `grounder`, `policy_guard`, `skill_compiler`, `state_adapter` and `escalation_advisor`. For a UI extension, start with the [panel guide](docs/WEB_UI_PLUGINS.md#插件声明与禁用). For engine extensions see the [module and test map](AGENTS.md).

<a id="bench"></a>

## 04　Observation and measurements

<a id="signals"></a>

### Has a task finished when the log goes quiet?

**Check the process before interpreting the last line.** Rendering can continue without producing output. The log reader may also have buffered lines after exit. Tracking these separately preserves the first confirmed exit time and lets the reader finish draining the log.

Replace the sample process ID and file with those of the same task. Use `--once` for an initial observation.

```bash
jizai signal watch --pid 12345 --log ./build.log --once
```

| Observation | Next check |
| --- | --- |
| No new lines and the process is running | Continue observing or check for an input prompt |
| Process identity or exit code unavailable | Inspect `capabilities` and `vitals` before treating the task as complete |
| Review process exited | Check `state` and `pending` for a decision that still needs approval |

### Interpreting the benchmark

The recorded validation scored about **0.9978 pairwise micro F1** for template grouping on 30,000 labeled lines from 15 public datasets. That metric describes how well similar log lines are grouped. Determining when a job ends also requires process evidence and prompt handling.

[Per-dataset results](docs/signal_v2_validation.md#逐组对照) · [Timing and log replay](docs/signal_observation.md#replay-an-existing-log)

<a id="start"></a>

## 05　Try it and integrate an app

Run these commands with Python 3.15+ in the source folder. The first runs a temporary demo. The second installs Jizaihou in the current environment.

```bash
python -m jizaihou.cli trainer demo
python -m pip install --no-deps .
```

<a id="connect"></a>

### Implement two read-only methods

Use `jrp.handshake` to advertise the version, permissions and supported methods. For `jrp.inspect` with `{"path":"."}`, return a snapshot in `result.value` and its revision in `result.rev`. Exchange UTF-8 JSON over loopback TCP, one message per line.

Run the [standalone C# example](docs/JRP_PROTOCOL_QUICKSTART.md#run-the-c-sample). Replace the port with the one it prints. Use `--stable` for the fixed fixture and omit it for live data.

```bash
python tools/check_jrp.py 8771 --stable
```

<a id="workbench"></a>

### Repeat the inventory check in the workbench

Keep the C# host running and launch `jizai ui`. The separate CLI demo closes its own temporary service on exit.

1. In 修改器, open 切换 / 附着进程 and choose JRP. Enter the address and target ID `farm`. Confirm a read-only attachment.
2. In the `watch_diff` panel enter `time` and `stock.bait` on separate lines. Enter `{"time":740,"stock.bait":10}` as the baseline.
3. Choose 执行差分. The C# fixture always returns 13. The +3 comes from your baseline. For a live app, capture the current values first and compare after the action.

<a id="approval"></a>

### Try a two-window review

A successful review process can still leave a decision pending. Saving that decision separately lets an operator review the result in a second terminal.

Use the same temporary `JIZAIHOU_JRP_TOKEN` in both terminals. Keep credentials out of commands and screenshots. From the same source folder, start the demo in window A and read the pending state in window B.

```bash
python -m jizaihou.cli --home .jizai-demo run demo --wait-sec 120
```

```bash
python -m jizaihou.cli --home .jizai-demo run snapshot
```

Check the run ID, decision ID and revision before responding. The [two-window walkthrough](docs/wave5_cli.md#跨窗口人工审批演练) shows the command.

<a id="assistant"></a>

### Give an assistant read access

Start with `jizai mcp --read-only`. Clients supporting `mcpServers` can use this configuration.

```json
{"mcpServers":{"jizaihou":{"command":"jizai","args":["mcp","--read-only"]}}}
```

Give the assistant the live endpoint and baseline, then ask it to call `jizai_state_watch_diff`. [Example arguments](docs/JRP_PROTOCOL_QUICKSTART.md#watch-two-fields-from-the-same-publication)

<a id="checks"></a>

## 06　Testing in two modes

Running the same suite with plugins off and on helps distinguish host behavior from plugin effects. [Full test commands](docs/README.md#local-checks--本地验证) · [First-run test](tests/test_first_run.py)

<a id="ecosystem"></a>

## 07　Plugins and related projects

The [add-on repository](https://github.com/zanex-dev/jizai-addons) includes optional diagnostics, privacy controls and keepalive. Related projects integrate through plugin entry points. [App plugins](README.md#addons) · [Related projects](docs/README.md#related-projects--相关项目)

<a id="license"></a>

## 08　License and contributions

- **Default Scope**: Except for the MIT whitelist below and third-party materials with their own notices, all other repository files use the [PolyForm Noncommercial License 1.0.0](LICENSE) (`PolyForm-Noncommercial-1.0.0`, Noncommercial Source-Available); uses outside its Permitted Purpose require prior written authorization from zanex-dev. The `adapter_emitter.py` generator source, runtime-dependent `python_embed` helper, and entire kernel are included and are not MIT-exempt.
- **MIT Whitelist**: Public protocol specifications (`*PROTOCOL*.md`, `docs/JRP_SPEC.md`) and only the generated outputs of the three standalone cross-process client templates (`node_preload`, `blender_addon`, `godot_autoload`) are licensed under [MIT](https://spdx.org/licenses/MIT.html); retain the copyright and permission notice when copying or redistributing the specification, templates, or substantial portions thereof. Copyright (c) 2026 zanex-dev.
- **Contributions**: Issues and discussions are welcome; without a prior written contributor license agreement granting `zanex-dev` commercial dual-licensing rights, external code pull requests are not merged and external copyrightable patches or contributions submitted via Issues, Discussions, or other channels are not incorporated (factual feedback may be independently re-implemented).

[Back to the article](README.md) · [First chapter](#safety)
