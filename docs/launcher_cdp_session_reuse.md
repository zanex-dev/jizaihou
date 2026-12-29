# 在 Chrome、Edge 等浏览器中复用连接与按需保活

**已实现，默认关闭。** 同一任务在获得调试权限后，可通过一条浏览器连接列页、挂载、读状态和执行获准的页面动作。基础复用由自在法提供。需要等待几十分钟时，再启用独立插件 `jizai-keepalive`。断开后需要手动重连。浏览器若显示调试授权提示，由本人确认。[Chrome 的调试授权说明](https://developer.chrome.com/blog/chrome-devtools-mcp-debug-your-browser-session)介绍了新连接的确认流程。

## 启动与使用

同一保活策略也支持自在法的 JRP 运行事件订阅。命令行监听和其他协议适配方法见[通用连接保活](connection_keepalive.md)。

以下命令在新版自在法的仓库根目录运行，使用 Python 3.15 或更新版本。先运行 `python -m jizaihou.cli ui --help`，确认有 `--cdp-reuse`。基础连接复用由宿主提供。需要在空闲时保持连接，再按[保活插件安装说明](connection_keepalive.md#开始使用)下载对应的 wheel。

按任务选一种启动方式。使用已更新的命令行入口时，可将 `python -m jizaihou.cli` 写作 `jizai`。

| 使用场景 | 启动命令 | 连接归属 |
| --- | --- | --- |
| 单独打开工作台 | `python -m jizaihou.cli ui --cdp-reuse` | 本次工作台 |
| 只用完整 MCP | `python -m jizaihou.cli mcp --cdp-reuse` | 同一个持续运行的 MCP 进程 |
| 同一任务同时用工作台和 MCP | 由 MCP 客户端启动 `python -m jizaihou.cli ui --with-mcp --cdp-reuse` | 本进程的管理员工作台和完整 MCP 共用。标准输出留给 MCP 协议 |
| 附着到守护进程 | 先启动 `python -m jizaihou.cli daemon --cdp-reuse`，再分别运行 `jizai ui --attach-daemon` 或 `jizai mcp --attach-daemon` | 客户端各自授权。复用开关由守护进程决定 |

1. 在浏览器里开启本机远程调试，记下实际端口。默认检查本机 Chrome、Edge 和 Chromium 的标准用户数据目录。须有与端口匹配的 `DevToolsActivePort` 文件。其他目录的配置方法见下文。
2. 进入「启动与挂载」，填写**连接端口**，点「连接浏览器」。如果浏览器弹出调试请求，请本人确认。等待上限 60 秒，期间可以取消。刷新状态不会建连。拒绝、超时或撤销后需要重新点击。
3. 显示「已连接」后，点「扫描本地 CDP」，选择页面并填入唯一槽位 ID，点「挂为虚拟槽位」。需要求值时，展开「受控 JS 求值」，布防当前目标并手输槽位 ID。布防有效期 60 秒，切换目标后重新布防。
4. 默认空闲 5 分钟释放。装好插件后可点「保持连接」，初始建议 60 分钟。面板显示最近响应距今、最近一次心跳往返耗时、剩余时长和结束原因。切走面板只会停止界面轮询，宿主继续计时。
5. **关闭保活**恢复普通空闲计时。**立即断开**结束本次连接并作废旧页面绑定。断线不自动重拨，发出后结果未知的操作不重放。

仅用 MCP 时，先通过 `jizai_trainer_attach` 的 `cdp_connect` 发起连接，用 `jizai_cdp_targets(status_only=true)` 查状态。随后以 `connection_id` 列页，用 `mount_cdp` 提交 `connection_id, target_ref, slot_id`。后续求值传 `slot_id`。直接使用 `ws_url` 仍会按旧路径建立独立连接。操作参数和只读边界见[协议 §8.9](../PROTOCOL_ZH.md#89-wave-6浏览器回退发现与用户辅助聚焦)。

### 同时读取浏览器子技能与保活状态

安装 `jizai-keepalive` 0.2.0 后，在完整 MCP 中调用 `jizai_cdp_targets(status_only=true, include_skill=true)`，即可取回随包提供的 `browser_skill`。子技能涵盖复用、按需保活、开窗、切页和后台操作。未安装、已禁用或旧版插件会返回 `browser_skill=null`，基础浏览器操作照常可用。后续只查状态时省略 `include_skill`。

两个客户端各自启动 MCP 时，分别核实启动参数中有 `--cdp-reuse`。状态查询不会触发授权或延长保活时间。`keepalive_available=true` 表示已加载保活策略，`state=connected` 表示已建连。`keepalive_active=true` 和正数 `remaining_s` 表示此连接在保活期内。用 `cdp_keepalive` 设置时长后可再次查询确认。

### 断开后再次连接

浏览器确认调试请求后，如果在成功握手中返回 `X-DevTools-Auth-Token`，自在法只在内存中保留这份授权。同一任务主动重连同一浏览器实例时，会把它交还浏览器验证。更换端口文件、浏览器地址或任务后，原授权不会跟过去。浏览器拒绝后不会自动重试。普通网页连接、直接指定的 `ws_url` 和扫描均不使用这份授权。

[Chrome 159 的确认流程](https://github.com/chromium/chromium/blob/159.0.8154.113/content/browser/devtools/devtools_http_handler.cc#L810-L822)每次新建调试连接都请求确认。[Chromium 主线](https://github.com/chromium/chromium/blob/main/content/browser/devtools/devtools_http_handler.cc#L813-L875)增加了按浏览器能力签发和校验授权的流程。实际是否签发由浏览器决定。

### 同一 Windows 客户端的多个对话窗口

默认每个进程独立连接。若多个对话窗口来自同一个受信任的桌面客户端，可在它启动的完整 `mcp --cdp-reuse` 进程环境中设置 `JIZAIHOU_CDP_SHARE_KEY`，使用 `secrets.token_hex(32)` 生成一次，供这些窗口共用。只在该客户端的本机配置里保存，避免写入系统环境、日志或仓库。工作台、守护进程、只读和桌面精简模式不加入。

每个窗口仍需主动调用 `cdp_connect`。相同父进程、自在法数据目录、共享密钥与浏览器实例才能通过本机命名管道共用一条浏览器连接。首次授权仍由本人确认。加入的窗口都可以列出和操作该浏览器中的页面，适合权限相同的任务。连接编号、页面引用、槽位、页面事件和保活期限分别管理。

只用完某个临时标签时，调用 `cdp_close` 关闭该标签。需要退出当前窗口的连接时，调用 `cdp_disconnect`。最后一个窗口退出或到期后，浏览器套接字立即关闭。此时若浏览器曾签发授权，本机辅助进程最多再保留 30 分钟的内存授权，否则约一秒后退出。没有自动重拨。要停用共享，移除该环境变量并重启对应 MCP 进程。

## 开窗、切换与关闭

已连接时，工作台管理员可在「启动与挂载」填写地址，新建标签页或独立窗口。默认勾选「后台打开」。扫描到的每个页面都有「切换到此页」和「关闭此页」。关闭会要求确认，未保存的内容可能丢失。只想结束自动化时，用「立即断开」即可，浏览器里的页面会保留。

在完整 MCP 中，下面的动作均通过 `jizai_trainer_attach` 调用，使用当前任务已有的 `connection_id`。

| 动作 | 参数和作用 |
| --- | --- |
| `cdp_open` | `url` 默认 `about:blank`，也接受不带账号密码的 HTTP(S) 地址。`new_window` 默认为 `false`，独立开窗时设为 `true`。`background` 默认 `true`，向浏览器请求后台打开。成功返回 `target_ref`，可直接挂载 |
| `mount_cdp` | 传 `target_ref` 和自定义的 `slot_id`，绑定页面，后续操作不必切换到前台 |
| `cdp_activate` | 传 `target_ref`，在浏览器中激活标签页 |
| `cdp_close` | 传 `target_ref`，实际关闭该标签页并使绑定失效。需要保留页面时请勿调用 |

`target_ref` 取自新建结果或当前连接的 `jizai_cdp_targets` 列表，只在该任务、该连接有效。开页成功时网站可能仍在加载，操作前先检查目标元素。若返回 `outcome_unknown`，先核对页面，避免重复开页、关闭或提交。

## 后台操作和 Windows 标签切换

挂载后，优先用 `jizai_act` 按唯一 CSS 选择器操作当前页面主文档。下面两次调用分别替换文本和点击按钮。

```json
{"domain":"cdp","target":"browser","operation":"insert_text","params":{"selector":"#search","text":"自在法"}}
```

```json
{"domain":"cdp","target":"browser","operation":"dispatch_click","params":{"selector":"button.search"}}
```

- 选择器必须恰好命中一个可用元素。文本替换支持普通文本框、搜索框、电话、网址、邮箱和多行文本框，触发 `input` 与 `change` 事件。拒绝只读框和密码框。
- 点击调用元素自身的 `click()`。网站可能要求真实用户手势，操作后应核对页面结果。受管页面隐藏时，坐标鼠标指令会先停止并提示使用选择器。不会自动切到前台或接管鼠标。
- Windows 窗口也可通过 `jizai_observe(hwnd=窗口句柄, query="tabitem")` 查看标签。支持 `SelectionItem` 的节点带 `is_selected`。需要切换时，向 `jizai_act` 传 `domain="desktop"`、`operation="invoke"` 和 `params={hwnd, node_id}`，按原有桌面权限检查后调用 UI Automation 的 `Select`。这条路径仅切换界面标签。

## 自定义浏览器目录

浏览器需要提供本机 CDP 浏览器连接，支持列出页面、挂载子会话和 WebSocket 心跳。[微软的 Edge 调试文档](https://learn.microsoft.com/en-us/microsoft-edge/devtools/protocol/)介绍了 Edge 和 Chrome 共用的调试接口。[Firefox 141 发行说明](https://developer.mozilla.org/en-US/docs/Mozilla/Firefox/Releases/141)记录了 Firefox 移除实验性 CDP 的变更，当前入口不适用于该版本及后续未提供 CDP 的版本。

对于独立测试实例或其他兼容浏览器，可以在启动自在法的进程环境里设置 `JIZAIHOU_CDP_USER_DATA_DIRS`。填写直接包含 `DevToolsActivePort` 的本机绝对目录。Windows 用分号分隔多个目录。不要填写文件名、`Default` 子目录、网络共享、链接或联接点。宿主先检查标准目录，再按顺序核对额外目录，不递归查找，不自动发起连接。显式指定单个文件的库调用仍只检查那个文件。

用独立的 `--user-data-dir` 和 `--remote-debugging-port=0` 启动测试浏览器后，可在 PowerShell 中将下方目录替换成该实例的实际目录，在自在法主仓执行以下命令。把读出的端口号填到工作台。

```powershell
$profileDir = Join-Path $env:LOCALAPPDATA 'BrowserLab\User Data'
Get-Content -LiteralPath (Join-Path $profileDir 'DevToolsActivePort') -TotalCount 1
$env:JIZAIHOU_CDP_USER_DATA_DIRS = $profileDir
python -m jizaihou.cli ui --cdp-reuse
```

使用 MCP 或守护进程时，该变量应由持有连接的进程继承。去掉额外目录设置并重启宿主即可恢复默认查找范围。

### 本机实测

| 场景 | 结果 |
| --- | --- |
| Edge 159 的工作台 | 挂载测试页，空闲约 30 秒和 60 秒各收到一次心跳，仍能读取原页面。断开后连接全部释放 |
| 独立目录中的 Edge 159 和完整 MCP | 心跳后仍可读取原页面。保活 45 秒，在约 45.3 秒时观察到自动释放 |
| Edge 159、Chrome 159 和自定义目录中的 Chrome for Testing 158 | 三个独立任务同时连接。心跳后各自读回原测试页，跨任务使用连接编号被拒绝，逐个断开互不影响 |
| 独立目录中的 Chrome Headless Shell 158 | 约 30.8 秒后原页和原连接均可用，心跳往返 0.7 毫秒 |
| Edge 159 和 Chrome 159 指定固定调试端口 | 本次测试能列出页面，但浏览器没有写出端口文件，无法进入保活流程。改用自动分配端口并读取文件中的实际端口即可 |

这些测试使用独立临时用户数据目录，未改动日常浏览器配置。其他品牌及版本须逐一验证。

## 停用和回退

- 只停保活时，在 `JIZAIHOU_DISABLED_PLUGINS` 的逗号分隔列表中加入 `connection_keepalive` 并重启宿主，也可在该环境运行 `python -m pip uninstall jizai-keepalive`。基础复用仍可用。全局 `JIZAIHOU_DISABLE_PLUGINS=1` 也会停用 Launcher。
- 恢复旧模式前先断开，再去掉持有引擎的进程上的 `--cdp-reuse` 并重启。若附着端曾显式要求此参数，也要同步去掉。无需修改浏览器授权设置。

## 模拟联测结果

[端到端测试](../tests/test_cdp_reuse_flow.py)使用本机回环服务和临时用户数据目录。服务在新模式下只接受浏览器根连接。测试记录收到的握手请求、子会话、Ping 和点击次数，用模拟时钟推进长时间等待。

| 场景 | 实测 |
| --- | --- |
| 未连接时刷新两次 | 0 次握手 |
| 两个并发连接请求，随后列页、挂载、读取、求值、工作台布防求值、切换到第二页 | 合计 1 次握手 |
| 保活 60 分钟 | 模拟第 45 分钟读原页成功，剩余 900 秒。第 60 分钟释放。手动重连后累计 2 次握手 |
| 发出点击后收到 EOF | 只收到 1 次点击请求，结果标为 `outcome_unknown` |
| 错误 Pong、空闲撤销 | 首次超时暂停页面操作，复核失败即断开。空闲收到关闭信号时可在未启用保活的情况下回收 |

另外从独立包源码离线构建了 0.1.0 wheel。启用插件时，宿主从 wheel 自动发现策略，在模拟的 45 分钟内收到 90 次匹配的 Pong。禁用插件时没有加载该模块，基础连接仍可用，空闲 300 秒后释放。通过命令行启动工作台和完整 MCP，实测两端操作同一模拟浏览器时也只有一次握手。

[授权复用测试](../tests/test_cdp_authorization.py)覆盖原生授权、切换浏览器、拒绝、并发连接和撤销。另在 Windows 上以两个独立的完整 MCP 进程连接 Chrome 159，首次手动确认后第二个进程约 0.11 秒完成连接。第一个进程断开后，另一个仍可打开、挂载、读取和关闭空白页。连续一小时的运行表现仅做了模拟验证。

## 改造前的测量基线

以下记录对应 v0.10.0（`0421f04`）的默认连接路径。

在同一个 `JizaiEngine` 中，用[回环模拟服务](../tests/test_cdp_bridge.py)和临时 `DevToolsActivePort` 按下表顺序实测。让 `/json/list` 失败以触发浏览器回退路径，插件开关两种模式下结果一致。计数来自服务端 `ws_connections`，只统计握手，未推算真实弹窗次数。

| 同一页面上的操作 | 新建连接 | 原因 |
| --- | ---: | --- |
| 调两次 `jizai_cdp_targets` | 2 | [CdpPortScanner.scan](../jizaihou/protocol/cdp_bridge.py#L373) 每次用临时连接调用 `Target.getTargets`，离开 `with` 就关闭 |
| 挂载一次，连续两次 `slot.inspect` | 1 | [mount_cdp_slot](../jizaihou/engine.py#L1555) 把页面连接保存在槽位中 |
| 对已挂载页面调两次 `jizai_cdp_eval` | 2 | [MCP 求值](../jizaihou/bridges/mcp_stdio.py#L190) 传入页面地址，最终由 [LoopbackCdpClient.call_method](../jizaihou/channels/tier1_cdp.py#L238) 逐次建连、关闭 |
| 再次读取原槽位 | 0 | 原页面连接依然可用 |

这组操作共建立 **5 条连接**。延长扫描超时可以给用户留出点「允许」的时间，但扫描结束后连接仍会关闭。要减少重复请求，发现、挂载和执行操作都要复用连接。

在同一个模拟服务上，两次调用之间关闭对端还暴露了两种断流问题。

| 模拟情况 | v0.10.0 实测结果 |
| --- | --- |
| 对端发送 WebSocket Close 帧 | 空闲时 `connected` 仍为真。下次调用读到关闭帧后才变为假，再调用一次就发生了第二次握手 |
| 对端直接结束字节流，没有发送 Close 帧 | 调用报出 `Unexpected EOF` 后，`connected` 仍为真 |

## 引擎和插件的分工

- [宿主](../jizaihou/cdp_connections.py)持有连接，按任务和连接代次验证访问。进入 `suspect` 时暂停业务操作，过期、撤销和释放都使旧绑定失效。连接就绪与回收通知只携带状态和原因。
- [浏览器会话](../jizaihou/protocol/browser_cdp.py)使用 `Target.getTargets` 列页，仅对选中的页面调用 [Target.attachToTarget](https://github.com/ChromeDevTools/devtools-protocol/blob/master/pdl/domains/Target.pdl) 并传 `flatten=true`。顶层 `sessionId` 区分响应和事件。关闭一个子会话不会影响兄弟页面。
- 独立包的 `connection_keepalive` 入口注册 `connection.keepalive.plan`。它只接收空闲秒数、忙碌标记和连续超时次数。空闲 30 秒后建议发 Ping。等待 5 秒超时后再等 5 秒复核一次，忙碌则延后。卸载插件会停止主动探测，原有截止时间仍然有效。
- [协议层](../jizaihou/protocol/cdp_bridge.py)在原连接上发送 [Ping 并匹配对应的 Pong](https://www.rfc-editor.org/rfc/rfc6455.html#section-5.5.2)，和页面请求共用收包锁。收到关闭帧或 EOF 后清理原连接。心跳只更新最近响应时间和延迟。到期时间由用户的保活操作设定。
- [Launcher](../jizaihou/bridges/web_ui_launcher.py)和[完整 MCP](../jizaihou/bridges/mcp_stdio.py)通过 `engine.execute` 执行受管动作。权限校验使用绑定的本机地址，操作回执保留槽位名。只读与桌面客户端无法接管已授权的调试连接。
