# Read a local app with JRP/1.1

<p align="center">
  <a href="#zh">中文上手</a> · <a href="../README.md">Jizaihou</a> · <a href="JRP_SPEC.md#最小只读接入">Wire format</a> · <a href="../LICENSE">License</a>
</p>

> By [zanex-dev](https://github.com/zanex-dev) · [Source repository](https://github.com/zanex-dev/jizaihou) · Copyright (c) 2026 zanex-dev. This protocol document is available under [MIT](https://spdx.org/licenses/MIT.html). Keep the copyright and permission notice with copies. The Jizaihou runtime uses [PolyForm-Noncommercial-1.0.0](../LICENSE).

If your app already has a snapshot, you can let a local client read it with **two methods**. The host decides which data to share. This example publishes the time and the number of bait items. It runs without Jizaihou, a game installation, or third-party packages.

| Request | Host response |
| --- | --- |
| `jrp.handshake` | Identity, revision, permissions and supported methods |
| `jrp.inspect` with `{"path":"."}` | The published snapshot in `result.value`, alongside `path` and `rev` |

Use UTF-8 JSON-RPC 2.0 over loopback TCP. End each message with one LF. The client may open a fresh connection per request. The other 21 methods are optional.

## Run the C# sample

Copy the block below into `FarmJrp.cs`. In PowerShell 7 run `Add-Type -Path ./FarmJrp.cs` followed by `[FarmJrp]::Main()`. Alternatively, use it as `Program.cs` in a .NET 8 or newer console project and run `dotnet run`.

This small test server accepts one request per connection. It shares a fixed, public test fixture with local clients. Keep private data out of the example.

```csharp
using System;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;

public static class FarmJrp
{
    static readonly object Snapshot = new { time = 740, stock = new { bait = 13 } };
    const int Rev = 1;

    static bool RootOnly(JsonElement request)
    {
        if (!request.TryGetProperty("params", out var args)) return true;
        if (args.ValueKind != JsonValueKind.Object) return false;
        return !args.TryGetProperty("path", out var path)
            || (path.ValueKind == JsonValueKind.String && path.GetString() == ".");
    }

    static object Reply(JsonElement request)
    {
        const string jsonrpc = "2.0";
        if (request.ValueKind != JsonValueKind.Object || !request.TryGetProperty("id", out var id)
            || !request.TryGetProperty("method", out var method) || method.ValueKind != JsonValueKind.String)
            return new { jsonrpc, id = (object)null, error = new { code = -32600, message = "Invalid request" } };
        switch (method.GetString())
        {
            case "jrp.handshake":
                return new { jsonrpc, id, result = new {
                    protocol = "JRP", version = "1.1", slot_id = "farm", app_name = "Farm",
                    rev = Rev, access_mode = "inspect_only", inspect_only = true, auth_required = false,
                    methods = new[] { "jrp.handshake", "jrp.inspect" },
                    capabilities = new { root_kind = "snapshot", path_mode = "root", rev_scope = "publish" }
                } };
            case "jrp.inspect":
                if (!RootOnly(request))
                    return new { jsonrpc, id, error = new { code = -32602, message = "Use path ." } };
                return new { jsonrpc, id, result = new { path = ".", rev = Rev, value = Snapshot } };
            default:
                return new { jsonrpc, id, error = new { code = -32601, message = "Method not found" } };
        }
    }

    public static void Main()
    {
        var server = new TcpListener(IPAddress.Loopback, 0);
        server.Start();
        Console.WriteLine("JRP/1.1 listening on " + server.LocalEndpoint);
        while (true)
        {
            using var client = server.AcceptTcpClient();
            client.ReceiveTimeout = 2000;
            using var stream = client.GetStream();
            using var reader = new StreamReader(stream, Encoding.UTF8);
            using var writer = new StreamWriter(stream, new UTF8Encoding(false)) { NewLine = "\n" };
            try
            {
                var line = reader.ReadLine();
                if (line == null) continue;
                using var doc = JsonDocument.Parse(line);
                writer.WriteLine(JsonSerializer.Serialize(Reply(doc.RootElement)));
            }
            catch (JsonException)
            {
                writer.WriteLine(JsonSerializer.Serialize(new { jsonrpc = "2.0", id = (object)null,
                    error = new { code = -32700, message = "Parse error" } }));
            }
            catch (IOException) { /* The client disconnected or timed out. */ }
        }
    }
}
```

## Verify the first read

Open another terminal at the repository root. Replace `8771` with the port printed by the sample. The [checker](../tools/check_jrp.py) uses the Python standard library.

```sh
python tools/check_jrp.py 8771 --stable
```

Expect `PASS JRP/1.1 handshake + root inspect_only root` and `PASS repeated reads match`. The sample responds to a root read with the following data.

```json
{"jsonrpc":"2.0","id":2,"result":{"path":".","rev":1,"value":{"time":740,"stock":{"bait":13}}}}
```

For a live app, publish the snapshot and its revision together. A game can build the snapshot on its main thread and give the listener an immutable copy. Increment `rev` on publication. Run the checker without `--stable` while values are changing.

## Watch two fields from the same publication

The sample already publishes everything needed for a watch. In the Jizaihou workbench, attach its endpoint as a read-only JRP target. Enter `time` and `stock.bait` on separate lines in the watch panel. For the whole snapshot, enter `.`.

With Jizaihou installed on the client, you can also call the MCP tool `jizai_state_watch_diff` with these arguments. Replace the sample port first.

```json
{"target":"farm","endpoint":"127.0.0.1:8771","paths":["time","stock.bait"],"baseline":{"time":740,"stock.bait":10}}
```

The fixture stays fixed. The difference of +3 comes from comparing the published bait count of 13 with the supplied baseline of 10. Both values come from the same root read at revision 1. A missing key gets a per-path error. A real JSON `null` remains a value.

Tier 0 uses this local lookup when the host advertises `root_kind: "snapshot"`, `path_mode: "root"` and `jrp.inspect`. The workbench can watch public dotted keys and nonnegative array indices. The host still only receives `jrp.inspect` with path `.` for the data. A direct wire request for a subpath continues to return `-32602`. This feature does not grant any write capability.

## Add only what the app needs

- A root-only host can stop here. A client can read `stock.bait` locally from the returned object.
- For direct path reads, advertise `path_mode` as `dotted` or `indexed`. A missing path returns `-32003`. An existing empty value returns JSON `null`. If a response is partial, set `truncated: true` on the result.
- For a static snapshot with path support, run the checker with `--stable --path items[0].price` using a field present in your snapshot. It compares the snapshot field, the direct read and the batch read when available.
- The generated Node adapter skips accessors in snapshots and marks the response as partial. To include a pure getter on the explicit root, set `globalThis.__JIZAIHOU_SNAPSHOT_GETTERS__ = ["totalCents"]` before importing the adapter. Nested objects keep the default behavior.
- Writers should read `rev` and pass it as `expected_rev`. A host can require it with `expected_rev_required: true`. A revision conflict returns `-32002`. Read the state again before deciding what to do.
- When `commit_mode` is `none`, the host has no commit hook. An `ack` acknowledges live state. A `hook` runs host code. Only the app can say whether a hook saved data to disk.
- Python editors can bind an existing field to native undo and redo via `history_hooks={"body": apply_history}`. The callback receives the root object and either `"undo"` or `"redo"`. Check the pending edit belongs to the host operation, then return `True` on success or `False` if declining without changes. The slot checks the field before and after the call.

See the [wire examples and capability definitions](JRP_SPEC.md#最小只读接入) and the [license boundary](JRP_SPEC.md#0-协议规范与引擎代码的双许可声明dual-license-separation).

<a id="zh"></a>

## 从零接入一个只读 C# 程序

如果你的程序能提供一份状态快照，只需处理 `jrp.handshake` 和 `jrp.inspect`。示例用本机回环 TCP，每行发送一个 UTF-8 JSON 对象。服务端只发布示例数据，不依赖自在法。可以先用两个终端验证接入，再选择是否安装工作台。

1. 把[上方完整示例](#run-the-c-sample)保存为 `FarmJrp.cs`。在该目录的 PowerShell 7 中用下面两行启动，保留此窗口。也可以将示例作为 .NET 8 或更新版本控制台项目的 `Program.cs`，执行 `dotnet run`。

   ```powershell
   Add-Type -Path ./FarmJrp.cs
   [FarmJrp]::Main()
   ```

2. 在另一个终端进入自在法仓库根目录，把下方的 `8771` 换成第一个窗口打印的端口。

   ```bash
   python tools/check_jrp.py 8771 --stable
   ```

   第一个 `PASS` 表示握手和根快照读取成功，第二个表示重复读取结果一致。接到实时变化的应用后，去掉 `--stable`。应用应同时发布快照和版本号，更新时递增 `rev`。

3. 若已安装自在法，运行 `jizai ui`，在「修改器 → 切换 / 附着进程 → JRP 外部端点直连」选择 JRP。填入示例打印的地址和目标名 `farm`，保持只读并确认附着。实际操作需要能添加目标的工作台会话。
4. 在「多路径基线差分」中分两行填 `time` 和 `stock.bait`，基线填 `{"time":740,"stock.bait":10}`，执行差分。这个固定示例始终返回 13，差值 +3 来自你填入的基线。想看应用自己更新数据，可在仓库根目录运行 `python -m jizaihou.cli trainer demo`。

结束后关闭示例服务。接入其他语言时，可以直接对照[两组最小报文](JRP_SPEC.md#最小只读接入)和[字段监视示例](#watch-two-fields-from-the-same-publication)。
