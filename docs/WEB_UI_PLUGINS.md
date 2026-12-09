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
| `registerPanel(id, spec)` | `title, icon?, order?, mount` |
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
| `openPopout(id, params?)` | 打开 manifest 声明的弹窗，token 由壳管理 |
| `manifest` | 能力与插件状态快照，先探测能力再调用 |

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

`/manifest.json` 的 `schema_version=1` 是外部前端描述符；
`/api/ui/manifest` 的 `version` 是包版本。插件应探测 `api_routes`、active 插件与 popouts，
不可把包版本当作路由版本。
Mystes JP-9 管理整个外置前端，本插件机制扩展自在法工作台内部插槽。
独立集成通过回环 Bearer API，详见根目录 `PROTOCOL.md` 与 `PROTOCOL_ZH.md`。
