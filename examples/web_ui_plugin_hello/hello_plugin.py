"""jizai ui 最小插件样例（后端）。

外部插件目录（``jizai-ui-plugin.json`` + ``hello.js``）只能提供静态面板；
API 路由、SSE 事件与停机钩子须由宿主进程在 Python 侧注册，入口有两种：

1. 宿主拿到 ``JizaiWebWorkbench`` 实例后直接调用 ``register_hello_plugin(workbench)``；
2. 作为引擎插件订阅 ``workbench.init`` 钩子（``web_ui.py`` 在加载完外部目录后
   ``engine.kernel.hooks.emit("workbench.init", workbench=self)``），在回调中调用本函数。
   钩子注册签名见 ``jizaihou/core/kernel.py`` ``HookBus.register``，T04 合入时以实测为准。
"""

import threading
import time

from jizaihou.bridges.web_ui import HttpJsonError, read_json_body

PLUGIN_NAME = "hello"
VERSION = "0.1.0"


def register_hello_plugin(workbench, *, plugin_name=PLUGIN_NAME):
    """注册 /api/hello/* 路由与停机钩子；不注册面板（面板由外部目录声明）。"""
    lock = threading.Lock()
    state = {"echo_count": 0, "closed": False}

    def ping(request):
        return {"message": "pong", "version": VERSION, "plugin": plugin_name}

    def echo(request):
        body = read_json_body(request, max_bytes=4096)
        if body.keys() - {"text"}:
            raise HttpJsonError(400, "unknown_field")
        text = body.get("text", "")
        if not isinstance(text, str) or len(text) > 200:
            raise HttpJsonError(400, "invalid_text")
        with lock:
            if state["closed"]:
                raise HttpJsonError(503, "hello_stopped")
            state["echo_count"] += 1
            count = state["echo_count"]
        frame = {"kind": "echo", "text": text, "count": count, "ts": int(time.time() * 1000)}
        # 没有订阅者时不做无谓序列化/广播。
        if workbench.has_subscribers("hello"):
            workbench.publish_event("hello", frame)
        return frame

    def stop():
        with lock:
            state["closed"] = True

    workbench.register_api_route("GET", "/api/hello/ping", ping, plugin_name=plugin_name)
    workbench.register_api_route("POST", "/api/hello/echo", echo, plugin_name=plugin_name)
    workbench.register_stop_hook(stop, plugin_name=plugin_name)


def on_workbench_init(workbench, **_):
    """``workbench.init`` 钩子回调：抛错时宿主会 unregister_plugin 并在 manifest 记 failed。"""
    register_hello_plugin(workbench)
