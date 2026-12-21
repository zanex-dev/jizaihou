# Web 工作台插件开发指南

外部插件由 `jizai ui --ui-plugin-dir <directory>` 显式挂载，目录不会执行 Python。
最小样例位于 `examples/web_ui_plugin_hello/`。后端扩展由宿主明确调用注册函数，
或通过 `engine.kernel.hooks.register("workbench.init", callback, plugin_name="hello")` 接入。

## 插件声明与禁用

目录必须包含 `jizai-ui-plugin.json`：

```json
{"id":"hello","kind":"panel","title":"Hello","entry":"hello.js","order":90,
 "popouts":[{"id":"hello-live","title":"Hello Live"}]}
```

`id` 使用 `[a-z0-9][a-z0-9_-]*`；`kind` 为 `panel`、`bundle` 或 `theme`。
面板入口为 `.js`，主题入口为 `.css`。入口必须是目录内相对路径，禁止越界、符号链接逃逸与执行文件。
静态资源通过 `/ext/<id>/` 提供，允许 `.js/.css/.json/.html/.svg`。
外部目录与后端注册函数使用同一个 `plugin_name`，不要重复注册面板 ID。

`JIZAIHOU_DISABLE_PLUGINS=1|true|yes|on` 禁用可选插件；
`JIZAIHOU_DISABLED_PLUGINS` 接受逗号、分号或空白分隔的名称，忽略大小写。
核心 overview 和主题保留。禁用项记为 `skipped`，注册失败记为 `failed`。
Wave 4 的 `_BUILTIN_UI_PLUGINS` 共 18 条：14 个可选导航面板、2 个顶栏控件、
2 项能力；加上核心 overview，前端共 15 个导航面板。daemon/evidence 的后端
manifest 记录虽使用 `kind=panel`，其 JS 实际只注册顶栏控件，不能据此多算导航。
`unregister_plugin(name)` 移除路由、静态根、元数据与停机钩子；不会执行被移除的钩子。
后台插件必须自行保证实例失活后退出，且同名重注册不会复活旧实例。

## 后端路由与生命周期

```python
from jizaihou.bridges.web_ui import HttpJsonError, read_json_body

def register_hello_plugin(workbench):
    def echo(request):
        body = read_json_body(request, max_bytes=4096)
        if body.keys() - {"text"}:
            raise HttpJsonError(400, "unknown_field")
        if not isinstance(body.get("text"), str):
            raise HttpJsonError(400, "invalid_text")
        return {"text": body["text"]}
    workbench.register_api_route("POST", "/api/hello/echo", echo, plugin_name="hello")
```

路由是精确静态路径，匹配 `/api/[A-Za-z0-9_/-]+`；参数走 query/body。
核心 `/api/ui/manifest`、`/api/status`、`/api/targets`、`/api/events`、`/api/mystes/pulse` 不可覆盖。
handler 返回字典即响应 JSON；也可 `send_json(request, status, payload)` 后返回 `None`。
`HttpJsonError(status, code)` 对应 `{"error":code}`。其它异常记日志并返回通用 500。
`read_json_body` 拒绝重复 Content-Length、Transfer-Encoding、超大/非对象/非法 JSON 与非有限数。

所有 API 继承回环 Host/Origin 校验和 Bearer 鉴权，插件不得自行放宽。
请求只读角色必须在后端拒绝写操作；纯查询 POST 必须明确声明只读。
写操作通过引擎 ActionIntent/公开接口、管理员令牌与 `X-Jizai-Arm` 布防，
不得直接调用进程写后端。布防失效、PANIC、只读槽与反作弊拒绝必须如实反馈。

`publish_event(topic, payload)` 发布严格 JSON；topic 为 `[A-Za-z0-9_.-]+`。
每个 SSE 队列最多 64 帧，满时丢最旧；客户端必须能通过 REST 恢复状态。
`has_subscribers(topic)` 用于无人订阅时节流。
`register_stop_hook(callback, plugin_name=...)` 在工作台停止时回收线程、句柄与会话；
`stop()` 为终态，不可重新启动。

## 前端契约

ES module 导出 `activate(ctx)`，通过以下插槽注册：

| API | spec |
| --- | --- |
| `registerPanel(id, spec)` | `title, icon?, iconPath?, order?, mount`（`iconPath` 为可选 `24x24` 纯 SVG `<path d>` 路径串，校验通过后以原生线框图标渲染） |
| `registerPopout(id, spec)` | `title, mount` |
| `registerTheme(id, spec)` | `title, css_url, presets` |
| `registerTopbarWidget(id, spec)` | `mount` |

`mount(ctx, container)` 必须返回 cleanup，回收定时器、监听器和订阅。
模块激活失败会回滚本模块新增插槽。CSS 通过带唯一 ID 的 `<link rel="stylesheet">` 幂等载入。

| ctx 成员 | 说明 |
| --- | --- |
| `api(path, options?)` | 同源 `/api/*` JSON 请求，自动带 Bearer；失败抛 Error |
| `subscribeSSE(topic, callback)` | 返回 dispose；回调参数为 data、eventName |
| `target.get/set/onChange` | 当前槽位/目标，与弹窗同步；onChange 返回 off |
| `theme.get/list/set/onChange` | 当前主题、preset、quiet；监听必须清理 |
| `hasPanel(panelId)` | 仅主窗口中已注册的面板返回 true |
| `navigate(panelId)` | 异步清理当前视图并切换到已注册面板。弹窗或未知 ID 会拒绝跳转 |
| `openPopout(id, params?)` | 打开 manifest 声明的弹窗，token 由壳管理 |
| `manifest` | 能力与插件状态快照，先探测能力再调用 |

Wave 6 新增 `ctx.kit.emptyState(title, detail='')`：返回带 `jz-empty` 类及
`role="status"` 的 div，标题与说明均经 `textContent` 写入，不解释 HTML，
不写内联样式。CT 无表、追踪/堆雷达、审批、运行列表与只读自动化使用该函数；
异步刷新仍须检查原有 disposed/generation 身份，清理后不得让晚到响应重建内容。
空窗口/锚点 select 保留占位 option；900px 以上页面不产生横向滚动，宽表只在
容器内滚动，481–1100px 使用图标侧栏。导航仅当前项携带 `aria-current="page"`。
总览审计计数与审计面板统一使用 ledger 校验的 `count`，不从 receipt 数推断。
`_versions` 静态路由本波按裁决不改：不存在文件的 403 不代表目录隔离，存在的
旧文件仍可能被访问，不能将该目录视为已隔离。

## CSP 与测试

默认响应策略：

```text
default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; object-src 'none'; frame-ancestors 'none'
```

使用 `createElement`、`textContent` 与 CSS 类；禁止 HTML 字符串插入、内联样式、
eval、新建动态函数、外域资源与 data URL。令牌不得写入日志、query 或 localStorage。
目标窗口标题、日志与内存字符串均为不可信数据。

测试用临时 home、`JizaiEngine(home=..., load_plugins=False, drivers=[])` 与 mock 后端，
不产生真实输入或真实进程写入。至少验证 401、Host/Origin 403、非法 body 400、
只读角色写请求 403、卸载后 404、禁用不导入、cleanup 和静态 CSP 扫描。
运行 `python -B -W error::ResourceWarning -m unittest ... -v`。

## 版本与集成

Wave 5 沿用以下内置导航分组，组内遵循 `order`：

| 组 | 面板 ID（order） |
| --- | --- |
| 核心观测 | `overview(0)`、`signal(20)`、`signal_lab(22)`、`observe(25)` |
| 修改与逆向 | `trainer(30)`、`ct_table(32)`、`scan_lab(35)`、`trainer_trace(37)`、`analyzer(38)` |
| 视觉与运行 | `runs(15)`、`vision(27)`、`launcher(28)` |
| 审计与自动化 | `audit(40)`、`approval(45)`、`automation(47)` |

分组使用原生 details/summary，命令面板切换自动展开当前组；外部插件仍按 order
进入“扩展面板”组，不需要新增 manifest 字段。1440px 使用左侧栏，390px 使用上方
双列导航。主题只引用既有 CSS Token，四套 preset 和 quiet 的存储键保持不变。

| 新插件 owner / 注册函数 | HTTP 前缀 | 接入重点 |
| --- | --- | --- |
| `ct_table` / `register_ct_plugin` | `/api/ct/` | SQLite 表编辑；只读绑定；apply 委派原 trainer 布防/WAL/冻结所有权 |
| `launcher` / `register_launcher_plugin` | `/api/launcher/` | 回环 CDP；home 内默认 inspect-only / 显式 read_write Python；本端进程回收 |
| `vision` / `register_vision_plugin` | `/api/vision/` | 内存 RGBA + canvas；只有显式锚点裁剪可持久化 |
| `analyzer` / `register_analyzer_plugin` | `/api/analyzer/` | 只读扫描/深挖；管理员保存 CT 和生成不覆盖适配器 |
| `signal_lab` / `register_signal_lab_plugin` | `/api/signal-lab/` | 只读 audit/bench；管理员 ingest/record/cancel；2 个有界 worker |
| `runs` / `register_runs_plugin` | `/api/runs/` | 只读卡片/远程 watch；版本 CAS 响应；本端 demo/profile 回收 |
| `automation` / `register_automation_plugin` | `/api/automation/` | 单次作用域布防；候选隔离；永久 unknown 阻断；受控 OODA/单步动作 |

以上函数位于 `jizaihou.bridges.web_ui_<name>`；CT 模块名为 `web_ui_ct`。
禁用 owner 使用 `ct_table`，不是 HTTP 路径中的 `ct`。若 `trainer_write` 被禁用，
CT apply、Launcher 求值/蒸馏返回 503 `trainer_write_unavailable`，不提供绕过路径。
`JIZAIHOU_DISABLE_PLUGINS=1` 不导入任何可选插件，只保留 overview 和两套主题。

Launcher 支持[同一任务复用 Chrome、Edge 等浏览器的调试连接](launcher_cdp_session_reuse.md)。持有引擎的宿主启用 `--cdp-reuse` 后，
面板通过 `manifest.api_routes` 检查 `GET /api/launcher/cdp/status` 和 `POST /api/launcher/cdp/connection`。
可见面板只轮询状态，卸载时取消请求和计时器。管理员主动确认连接后，以 `connection_id, target_ref, slot_id`
挂载页面，求值仍须布防。读者只见脱敏状态。基础复用无需保活包。
可选的 `connection_keepalive` 由宿主从 Python 入口点加载，提供 `connection.keepalive.plan`。
前端根据 `keepalive_available` 控制按钮，页面脚本不直接连接浏览器。

Vision 的 `rgba_base64` 仅为 JSON 编码，前端解码为 `ImageData` 并 `putImageData`，
禁止图片 URL、完整帧落盘或将帧写入审计/证据包。帧审计只含尺寸、HWND、短哈希；
切换目标或离开面板清空内存。显式锚点 ROI 最多 512×512；Wave 5 的 WinRT OCR
经 stdin + WinRT 内存流识别，`supports_in_memory=True`、`requires_temp_file=False`，
不写临时 PNG；其他磁盘后端仍返回 503。只读角色隐藏写控件；后端鉴权仍为最终授权依据。
运行卡片在注册时检查保活策略。支持时，管理员可从「远程运行 Watch 事件流」显式连接。只读用户仍可手动拉取或短轮询。切换面板只取消前端计时器，关闭工作台才释放本端订阅。用 `GET /api/runs/connection` 取回状态，操作通过同路径 POST。详见[通用保活](connection_keepalive.md)。

Wave 4 的 41 条新增路由见双语协议 §8.7。Wave 5 增加 21 条后为 132 条。当前独立工作台含提供者刷新接口，内置插件全开时默认 133 条，CDP 复用、JRP 事件流保活各增加两条，单开 135 条，同时开启 137 条。布防和 JRP 见 §8.8，CDP 复用见 §8.9，前端分组见 §9。

`/manifest.json` 的 `schema_version=1` 是外部前端描述符；
`/api/ui/manifest` 的 `version` 是包版本。插件应探测 `api_routes`、active 插件与 popouts，
不可把包版本当作路由版本。
Mystes JP-9 管理整个外置前端，本插件机制扩展自在法工作台内部插槽。
独立集成通过回环 Bearer API，详见根目录 `PROTOCOL.md` 与 `PROTOCOL_ZH.md`。

## Wave 5 能力扩展

沿用原插件 owner 与前端模块，不增加面板、主题或 ctx API。Trainer 增加 JRP 直连、
Watch/Unwatch/rules、watch_diff、commit、JCT 全参及显式 read_write；Scan Lab 补齐
unknown/utf8/utf16le 与 heap-find，挂载须 admin + `confirm=mount_heap`。CT 全参仍转交
trainer 原写路由，不能绕过 Arm/Audit/WAL。Launcher 读写启动需 launch 和
enable_read_write 两次确认，凭据服务端生成。

Vision 令牌绑定 HWND，60 秒单次使用；连招/盯防须 confirm，停机只回收本端作业身份。
Automation 的 skill/macro/candidate 操作使用 skills 作用域，默认隔离至 Approval；
七域 act 保留单步、目标绑定、宏拒绝和策略门控。Observe 使用独立 uia-act/com-probe
单次作用域。Signal collect-a/b/c 共用双作业上限及语料目录互斥，B 下载必须再次确认。
Runs 的 profile 命令来自 home 内既有配置，远程 watch 只做有界回环拉取。

核心目标管理在裸模式仍可用；`POST /api/targets/register|close` 需要 admin，close
还需目标确认。新增 `targets` SSE 主题，载荷为 `target_id, kind=registered|closed`；
收到事件后刷新快照，不能从事件推断完整注册表。现有主题、存储键及插件禁用语义不变。
全部受限写接口对 read_only_token 返回 403；条件式只读接口在写分支单独核验 admin。
