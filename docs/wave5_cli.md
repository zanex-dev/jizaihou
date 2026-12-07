# 受控 CLI 闭环与跨窗口 JRP/1.1 审批指南

本指南说明如何使用 `jizai run` 在本地受控运行「实现 → 冻结评审 → 跨窗口确定性审批」闭环。全程仅依赖 Python `3.15+` 标准库（冻结 Git 整树补丁需要本机 `git`），**无需第三方包、零模型轮询**。

---

## 1. 30 秒本地演练（固定双靶，不改当前仓库）

在仓库根目录执行：

```powershell
python -m jizaihou.cli --home .jizai-demo run demo --answer accept
python -m jizaihou.cli --home .jizai-demo run card
python -m jizaihou.cli --home .jizai-demo run snapshot
```

- 每次演练自动分配独立 `run_id` 与空工作目录，不改动当前工作区，通常数秒内完成；
- 首行输出包含 `run_id` 与回环 `endpoint` 的 JSON；结束后打印 5 行只读运行卡；
- `run card` / `run snapshot` 可指定 `--run-id`（默认取最近一次运行），通过只读 SQLite 连接读取缓存快照，绝不触发新采样或拉起引擎。

### 跨窗口人工审批演练

1. 在两个终端窗口设置相同的随机环境变量 `JIZAIHOU_JRP_TOKEN`（密钥仅由环境透传，终端永不回显）；
2. 窗口 A 启动演练并省略 `--answer`：
   ```powershell
   python -m jizaihou.cli --home .jizai-demo run demo --wait-sec 15
   ```
3. 窗口 B 查看待决快照并回传确定性选择：
   ```powershell
   python -m jizaihou.cli --home .jizai-demo run snapshot
   python -m jizaihou.cli run respond --endpoint 127.0.0.1:<port> --run-id <id> --decision-id <id> --expected-revision <n> --answer accept
   ```

---

## 2. 接入真实 Git 仓库（`run exec` 与 `run watch`）

由宿主在仓库外准备静态 JSON profile（将占位符替换为本机可执行文件与脚本绝对路径）：

```json
{
  "name": "repo-check",
  "impl_argv": ["<python-executable>", "-B", "<implementation-script>"],
  "review_argv": ["<python-executable>", "-B", "<review-script>"],
  "env_allowlist": ["PATH"],
  "review_choices": ["accept", "reject"],
  "timeout_sec": 60
}
```

启动受控执行与跨窗口监听：

```powershell
# 主窗口执行（不传 --answer 则在评审阶段暂停等待审批）
python -m jizaihou.cli --home ../run-state run exec --cwd . --profile-file ../profile.json --answer accept --wait-sec 90

# 另一窗口实时订阅运行事件与 5 行状态卡
python -m jizaihou.cli run watch --endpoint 127.0.0.1:<port> --run-id <id> --json
```

- `run watch` 在待决时展示 5 行状态卡及 `run respond` 命令并保持订阅，仅在到达终态时按成功/失败退出码返回；
- 断线重连可成对传入 `--after-epoch <e> --after-seq <n>`，游标过期自动拉取最新快照重同步。

---

## 3. 安全红线与诚实运行边界

1. **无 Shell、无 Stdin 注入**：`run exec` 仅接受宿主静态 JSON profile，固定 `shell=False` 与 `stdin=DEVNULL`，绝不从日志或协议动态拼装命令；日志中出现的 `[y/N]` 等提示文本绝不会产生自动同意。
2. **严格环境变量白名单**：默认仅保留系统最小变量（`SYSTEMROOT`/`WINDIR`/`TEMP`/`TMP`）；实现阶段按 `env_allowlist` 透传，且强制过滤变量名含 `TOKEN`/`SECRET`/`KEY`/`PASSWORD`/`CREDENTIAL`/`AUTH` 的敏感项；评审阶段仅接收安全基线及 `JIZAI_FROZEN_DIR`、`JIZAI_RUN_ID`、`JIZAI_BASE_COMMIT`、`JIZAI_HEAD_COMMIT`。
3. **整树冻结边界**：`runner` 不会提交或重置用户仓库；实现成功后在 `.git/jizai-review/<run_id>/`（或 `start_profile(..., frozen_root=...)` 指定目录）写出 `change.patch`、`status.txt` 与 `snapshot.json`。注意：未跟踪文件仅记录文件名（不进 Git 二进制补丁），且只读文件标记并非操作系统级沙箱，评审脚本需由宿主保证只读且运行期间应避免并发写入原工作树。
4. **信号脱水仅作展示**：唯一观察线程将增量日志与进程状态喂入 `JointSignalDetector`，在快照中提供脱敏后的 `signal_phase` 与 ≤512 字节 `signal_sketch`；**终态仅以真实子进程退出码为准**。
5. **停止与重启诚实语义**：取消操作仅终止当前 runner 持有的 `Popen` 句柄，未确认退出保持 `cancelling`；宿主重启后失去原退出句柄时一律标记为 `unknown`，不猜测成功、不自动重拉。

---

## 4. 验证入口

```powershell
$env:JIZAIHOU_DISABLE_PLUGINS = "1"; python -B -W error::ResourceWarning -m unittest discover -s tests -p "test_wave5*.py" -v
$env:JIZAIHOU_DISABLE_PLUGINS = "1"; python -B -W error::ResourceWarning -m unittest discover -s tests -p "test_wave6*.py" -v
```
