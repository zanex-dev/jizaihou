# 通用连接保活

自在法目前接通了两种长连接。宿主只管理调用方主动交给它的连接。每种协议自己判断怎样探测、什么响应有效，决策过程无需正则匹配或模型调用。

| 使用场景 | 如何启用 | 有效响应 |
| --- | --- | --- |
| 浏览器调试 | 用 `--cdp-reuse` 启动工作台或完整 MCP，本人确认连接后选择保活时长 | 原 WebSocket 返回载荷匹配的 Pong |
| 本机运行事件流 | 运行卡片点「连接并保活」，或在 `run watch` 中使用 `--hold-s` | 同一条 TCP 连接上收到对应编号的 `jrp.handshake` 响应，声明 JRP 和订阅能力 |

## 开始使用

先检查宿主是否提供所需入口。JRP 看 `jizai run watch --help` 中的 `--hold-s`，浏览器看 `jizai ui --help` 中的 `--cdp-reuse`。两项都需要新版宿主，v0.10.0 标签尚未包含这些入口。

可从[公开插件仓](https://github.com/zanex-dev/jizai-addons/blob/main/README_ZH.md)获取已发布的保活 wheel，或使用本地构建的包。下面以 0.2.0 为例，在文件所在目录使用运行自在法的 Python 3.15+ 环境安装，文件名以实际版本为准。

```bash
python -m pip install --no-deps ./jizai_keepalive-0.2.0-py3-none-any.whl
```

重启使用该环境的宿主。0.2.0 起随包提供[浏览器子技能](launcher_cdp_session_reuse.md#同时读取浏览器子技能与保活状态)。完整 MCP 在支持 `include_skill` 时可通过 `jizai_cdp_targets(status_only=true, include_skill=true)` 一次查看操作方法和当前任务的保活状态。安装插件后仍需显式发起连接。Chrome、Edge 和其他兼容浏览器的授权、自定义目录及停用方法见[浏览器操作指南](launcher_cdp_session_reuse.md)。

对于已启动并支持 JRP 运行事件的本机服务，把下面的示例端口和任务名改为实际值。服务要求鉴权时，命令行沿用原有的 `JIZAIHOU_JRP_TOKEN` 环境变量。

```powershell
python -m jizaihou.cli run watch --endpoint 127.0.0.1:9000 --run-id demo --hold-s 3600 --json
```

- 不传 `--hold-s` 时仍走原有监听流程。显式传入保活时长却未加载插件时，命令会在连接前报错。
- 工作台用 `python -m jizaihou.cli ui` 启动。在「运行卡片」的「远程运行 Watch 事件流」填端口、任务 ID 和可选的凭据，设置分钟数，点击「连接并保活」。只使用 JRP 时无需浏览器开关。
- 连接成功后面板展示最近响应、往返耗时和剩余时间。切换面板只暂停前端查询。再次进入时可查看已有订阅。关闭保活恢复普通空闲回收，立即断开只停止观察，不取消任务。
- 只读角色保留原有的手动拉取和短轮询。每个工作台的管理员单独持有一条运行订阅。浏览器任务和事件订阅分别管理，互相断开没有影响。
- 将 `connection_keepalive` 加入 `JIZAIHOU_DISABLED_PLUGINS` 的逗号分隔列表并重启宿主，即可回到原来的运行事件短拉取和普通监听。使用过程中卸载策略会停止主动探测，原有截止时间仍然有效。

## 定时与断线

[连接管理器](../jizaihou/connections.py)只向 `connection.keepalive.plan` 传入空闲秒数、忙碌标记和连续超时次数。可选插件决定何时等待、探测或结束，宿主负责调度和关闭。

空闲满 30 秒才探测。业务正忙时让出连接。5 秒未收到有效响应则进入 `suspect`，暂停新操作。等待 5 秒后复核一次。第二次超时、EOF 或明确断线都会释放连接。保活到用户指定的固定截止时间，状态查询和心跳不会延长该期限。普通连接的空闲期限为 300 秒。

[JRP 适配器](../jizaihou/protocol/jrp_subscription.py)在一个接收线程里按请求编号区分响应和运行事件。迟到的响应无法确认新的心跳。未读通知超过 128 条时会明确要求重新同步，用原连接取最新快照。已溢出的历史事件可能无法逐条恢复。同步超时会保留重试标记，快照已经覆盖的迟到通知不会让游标倒退。

切走面板后，若来源已退出，返回面板时会自动取回原订阅收到的未读通知。每次最多取 100 条，每条只能取一次。开启新订阅会替换旧队列。恢复监听时，如果同一轮次的快照已经确认任务结束，即使其他任务推进了全局游标，也会直接展示结果。连接关闭后不会自动重拨或重放任务。

## 接入第三种协议

宿主在原协议完成身份校验和连接后，将实现了 `ConnectionTransport` 的对象交给 `engine.connections.attach`。每条连接都由宿主在内存中创建独立的 `ConnectionOwner`。不要从工具参数或 HTTP 请求中恢复这个对象。

| 适配器方法 | 契约 |
| --- | --- |
| `poll_open()` | 非阻塞检查当前连接。不得拨号或发送探测 |
| `probe(timeout_s)` | 在原连接内探测，返回 `ok`、`busy`、`timeout` 或 `closed`。遵守传入的总时间预算，复用协议已有的收包入口 |
| `close()` | 中断在途 I/O，释放资源，可重复调用 |
| `last_response`（可选） | 每次收到合法业务响应或推送时更新的单调时间戳，供宿主在空闲时推迟探测 |

```python
from jizaihou.connections import ConnectionOwner

owner = ConnectionOwner()
manager = engine.connections
# transport 已由协议层建立。若 attach 失败，调用方仍负责关闭。
try:
    state = manager.attach(owner, transport, hold_s=3600)
except Exception:
    transport.close()
    raise

try:
    with manager.use(owner, state["connection_id"]) as channel:
        consume(channel)  # 使用协议自己的业务接口
finally:
    manager.release(owner)
```

管理器不会给任意 TCP 连接发送通用探测字节。其他 WebSocket、数据库和 SSH 都需要各自的适配器。工作台 SSE 已有独立的单向心跳，未纳入双向探测。连接健康也不保证网页登录态、业务会话或远端作业仍有效。

## 验证记录

- [管理器测试](../tests/test_connections.py)验证独立注入、卸载、忙碌让位、期限和故障隔离。
- [JRP 协议测试](../tests/test_jrp_keepalive.py)和[命令行及工作台测试](../tests/test_run_keepalive_controls.py)覆盖交错事件、超时、重同步、终态回收和只读边界。[前端测试](../tests/test_run_keepalive_ui.py)通过 Node 模拟面板交互。
- 临时构建的 0.1.0 wheel 在真实计时下同时服务两条本机 JRP 订阅和一条回环模拟浏览器连接。约 30.6 秒后各收到一次探测，浏览器累计一次握手。断开浏览器后，两端仍收到 JRP 任务完成消息，最终活跃连接数为零。模拟浏览器等待时间设为 65 秒，覆盖首个 30 秒探测周期。
- 用独立临时配置启动本机 Chrome 159，实际操作工作台的连接、挂载、保活、关闭保活和断开按钮。设置保活 7 分钟，空闲 310 秒后，Chrome 与本机 JRP 各完成 10 次心跳，原连接和页面仍可用。主动断开 Chrome 后，JRP 还能收到任务结果。另一次在其他面板等待任务结束，切回时按顺序显示运行中和已完成，最终活跃连接为零。
- 在日常 Chrome 里，连接请求发出 26.6 秒后获准。通过同一任务的同一条连接读了三次浏览器版本，第二次与第三次之间间隔 30.7 秒，心跳往返 0.3 毫秒。期间只发起一次连接，随后主动释放。未读取日常标签页。
- 独立启动 `mcp --cdp-reuse` 和 `run watch --hold-s` 进程，连接临时 Chrome 与本机 JRP。MCP 首次心跳后仍可读原页面，45 秒期限到达后约 0.5 秒观察到状态为 `closed`，原因为 `expired`。命令行收到任务完成通知后正常退出。
