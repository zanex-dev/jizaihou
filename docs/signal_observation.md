# Process exits and log timestamps · 进程退出与日志时间

[中文说明](#zh) · [CLI guide](wave5_cli.md) · [Template benchmark history](signal_v2_validation.md)

## Read a live observation

A live session keeps the time of the first confirmed exit, even when a log reader keeps draining output. A stale prompt cannot keep an exited process waiting for input. Missing process identity or an unavailable exit code leaves completion unconfirmed. Look at `capabilities` and `vitals` before taking action.

For a controlled CLI run, use the run's `state` and the current `pending` decision. A successful review process can still leave the run waiting for approval. A timeout and a user cancellation both end in `cancelled` after the process stops. The snapshot distinguishes them with `stop_reason` set to `timeout` or `cancel`. The process exit code alone cannot authorize the next step.

## Replay an existing log

Use a **new** episode ID for each import. Supply the observed outcome and omit `--exit-code` if the process result is unknown. This example assumes the export finished successfully. The CLI prints the imported sample, so keep its output local.

```bash
jizai signal ingest ./export.log --corpus ./sample-corpus --episode-id export-a --track logs --software demo --log-format text --expected-phase SETTLED_DONE --exit-code 0
jizai signal audit --corpus ./sample-corpus
jizai signal bench --corpus ./sample-corpus
```

Read `truth.key_variables.time_basis` in the imported sample or `episode.time_basis` in the workbench. The first valid event starts at 0 ms. The importer requires the same clock and nondecreasing time on every imported line. It keeps the original order and imports up to 2,000 lines by default.

| Value | Accepted input |
| --- | --- |
| `iso8601` | A date and time with a UTC offset or `Z`, at the start of a line or in the JSON `timestamp` field |
| `iso8601_local` | A date and time without a timezone, such as `2026-12-21 12:34:56.123` |
| `ts_ms` | A nonnegative integer in the JSON `ts_ms` field |
| `ordinal` | At least one line lacks a supported timestamp, clocks differ, time goes backwards, or the input is empty |

Ordinal values preserve ordering only. Exclude those samples from elapsed-time claims. The existing benchmark still scores them using the stored positions. New imports leave previous recordings unchanged. The benchmark strips labels and the supplied exit code before prediction. A log import creates no synthetic process samples.

<a id="zh"></a>

## 如何判断一项任务真的结束了

- 实时监视会保留第一次确认退出的时间。后续轮询仍可读取剩余日志。进程身份或退出码缺失时，完成状态未确认，可查看 `capabilities` 和 `vitals`。
- 托管命令的进程退出后，上一条交互提示会失效。评审进程成功退出后，任务仍可能等待用户确认。以任务的 `state` 和 `pending` 为准。
- 超时和主动取消在确认退出后都显示为 `cancelled`。查看快照中的 `stop_reason`，`timeout` 表示超时，`cancel` 表示收到取消请求。两种情况都不会因为退出码为零而自动批准下一步。

## 怎样导入已有日志

在工作台的「信号实验室 → 明文日志导入」中选择工作区内的日志，填写新的样本 ID 和实际结束状态。知道实测退出码时再填写，未知时留空。也可以使用上方的命令行示例。命令会打印导入内容，分享前先检查隐私信息。

导入器默认最多读取 2,000 行，按第一条时间计算相对毫秒，支持行首日期时间、JSON 的 `timestamp` 和整数 `ts_ms`。时间倒退、时区标注混用或部分行缺少时间时，整组退回行序并标为 `ordinal`。这类样本仍参与现有基准评分，行号只表示先后，不能用来评估真实耗时。已有语料不会被自动改写。

手填退出码仅供评分核对，不会生成进程采样或改变算法看到的输入。请将仅有日志的样本与有进程采样的样本分开评估。
