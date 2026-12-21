function node(tag, text = '') { const el = document.createElement(tag); el.textContent = text; return el; }
export function activate(ctx) {
  ctx.registerPanel('signal_lab', {title: '信号实验室', order: 22, icon: 'SL', mount(ctx, host) {
    if (!document.getElementById('jz-signal-lab-css')) {
      const link = node('link'); link.id = 'jz-signal-lab-css'; link.rel = 'stylesheet'; link.href = '/plugins/signal_lab.css'; document.head.append(link);
    }
    host.classList.add('jz-signal-lab');
    const admin = ctx.manifest.auth_role === 'admin' && !ctx.manifest.read_only;
    const controller = new AbortController(), error = node('p'); error.setAttribute('role', 'alert'); host.append(error);
    let disposed = false, activeJobs = false;
    const api = (path, body) => ctx.api('/api/' + path, {signal: controller.signal, method: body ? 'POST' : 'GET',
      headers: {'Content-Type': 'application/json'}, ...(body ? {body: JSON.stringify(body)} : {})});
    const run = async fn => { try { error.textContent = ''; await fn(); } catch (e) { if (!disposed && e.name !== 'AbortError') error.textContent = e.message; } };
    const section = title => { const el = node('section'); el.className = 'jz-card'; el.append(node('h2', title)); host.append(el); return el; };
    const field = (parent, title, value = '') => { const label = node('label', title), input = node('input'); input.value = value; label.append(input); parent.append(label); return input; };
    const button = (parent, title, fn) => { const el = node('button', title); el.onclick = () => run(fn); parent.append(el); return el; };
    const extract = section('模板槽位单条提取（extract）'), text = field(extract, '日志文本', 'task=42 finished');
    const template = field(extract, '模板（<*> 为变量）', 'task=<*> finished'), slots = node('pre'); text.maxLength = 8192; template.maxLength = 4096; extract.append(slots);
    button(extract, '提取槽位', async () => {
      const result = await api('signal-lab/extract', {text: text.value, template: template.value});
      if (!disposed) slots.textContent = JSON.stringify(result, null, 2);
    });
    const audit = section('语料体检与基准跑分'), corpus = field(audit, '语料目录（相对工作区）', 'signal_lab_corpus');
    const tolerance = field(audit, '收敛容差 ms 50–2000', '200'), budget = field(audit, '预算 ms 200–10000', '2000'), report = node('div'); audit.append(report);
    button(audit, '体检', async () => {
      const result = await api('signal-lab/audit', {corpus_dir: corpus.value}); if (disposed) return;
      report.replaceChildren(...['ok', 'schema_valid', 'clean_room_valid'].map(k => ctx.kit.badge(k + ': ' + result[k])), ctx.kit.tree('体检报告', result));
    });
    button(audit, '基准跑分', async () => {
      const result = await api('signal-lab/bench', {corpus_dir: corpus.value, settle_tolerance_ms: Number(tolerance.value), budget_ms: Number(budget.value)}); if (disposed) return;
      report.replaceChildren(ctx.kit.badge('预算达标: ' + result.report.within_budget), ctx.kit.badge('耗时 ms: ' + result.report.elapsed_ms),
        ctx.kit.table(['指标', '值'], Object.entries(result.report).map(([k, v]) => [k, JSON.stringify(v)])),
        ctx.kit.table(['样本序号', '预测阶段', '收敛 ms', '模板数', '摘要字节'], result.episodes.map(e => [e.index, e.phase, e.settled_at_ms, e.template_count, e.sketch_bytes])));
    });
    const jobs = section('录制与采集作业'), jobList = node('div'); jobs.append(jobList);
    const refresh = async () => {
      const result = await api('signal-lab/jobs'); if (disposed) return; jobList.replaceChildren();
      activeJobs = result.jobs.some(job => ['running', 'cancelling'].includes(job.status));
      for (const job of result.jobs) {
        const row = node('div'); row.append(ctx.kit.badge(job.status), ctx.kit.tree(job.kind + ' · ' + job.episode_id + ' · 已保存 ' + job.completed + ' · ' + job.elapsed_ms + ' ms', job)); jobList.append(row);
        if (admin && ['running', 'cancelling'].includes(job.status)) button(row, '取消作业', async () => { await api('signal-lab/jobs/cancel', {job_id: job.job_id}); await refresh(); });
      }
    };
    button(jobs, '刷新作业', refresh);
    if (admin) {
      const collect = section('语料分级采集（collect-a/b/c）'), tier = node('select'); tier.setAttribute('aria-label', '采集梯队');
      for (const name of ['a', 'b', 'c']) { const option = node('option', 'collect-' + name); option.value = name; tier.append(option); }
      tier.value = 'c'; collect.append(tier);
      const destination = field(collect, '输出语料目录（相对工作区）', 'signal_lab_corpus'), source = field(collect, 'B：本地 Loghub 目录（可空）');
      const datasets = field(collect, 'B：数据集（JSON 数组）', '["Windows"]'), specs = field(collect, 'A：ingest_specs（JSON 数组，空数组使用固定命令白名单）', '[]');
      const fast = field(collect, '快速模式'); fast.type = 'checkbox';
      const download = field(collect, 'B：允许从官方 Loghub 下载缺失文件'); download.type = 'checkbox';
      const downloadConfirm = field(collect, '再次确认启用公网下载'); downloadConfirm.type = 'checkbox';
      const collectConfirm = field(collect, '手输 collect-a / collect-b / collect-c 确认'), collected = node('pre'); collect.append(collected);
      tier.onchange = () => { collectConfirm.value = ''; download.checked = false; downloadConfirm.checked = false; };
      button(collect, '提交分级采集作业', async () => {
        if (collectConfirm.value !== 'collect-' + tier.value) throw new Error('确认内容必须为 collect-' + tier.value);
        const options = tier.value === 'b' ? {datasets: JSON.parse(datasets.value), ...(source.value ? {source_dir: source.value} : {}), download: download.checked, confirm_download: downloadConfirm.checked}
          : tier.value === 'a' ? {ingest_specs: JSON.parse(specs.value)} : {};
        const result = await api('signal-lab/collect', {tier: tier.value, corpus_dir: destination.value, fast: fast.checked, confirm: collectConfirm.value, ...options});
        if (!disposed) { collected.textContent = JSON.stringify(result, null, 2); await refresh(); }
      });
      collect.append(node('p', 'A 使用固定命令或显式日志；B 默认仅本地文件；C 使用内置目标。采集共用双作业上限，同一语料目录互斥。'));
      const ingest = section('明文日志导入'), path = field(ingest, '日志路径（工作区内）');
      const metadata = parent => {
        const fields = {};
        for (const [key, label, value] of [['episode_id', '样本 ID', ''], ['tier', '梯队 A / B / C', 'A'], ['track', '轨道', 'logs'], ['software', '软件', 'app'], ['log_format', '日志格式', 'plain'], ['expected_phase', '预期阶段', 'SETTLED_DONE']]) fields[key] = field(parent, label, value);
        return () => Object.fromEntries(Object.entries(fields).map(([k, input]) => [k, input.value]));
      };
      const ingestMeta = metadata(ingest), max = field(ingest, '最大行数 1–2000', '2000'), long = field(ingest, '长期运行日志'); long.type = 'checkbox';
      const exit = field(ingest, '实测退出码（未知时留空）'); exit.type = 'number';
      const imported = node('pre'); ingest.append(imported);
      button(ingest, '导入隔离语料库', async () => {
        const data = {...ingestMeta(), log_path: path.value, max_lines: Number(max.value), long_lived: long.checked};
        if (exit.value !== '') data.exit_code = Number(exit.value);
        const result = await api('signal-lab/ingest', data);
        if (disposed) return;
        const notice = result.episode.time_basis === 'ordinal' ? '时间戳缺失或不一致，按行序回放。时间间隔仅作占位。\n' : '';
        imported.textContent = notice + JSON.stringify(result, null, 2);
      });
      const record = section('异步受控录制'), argv = field(record, 'argv（JSON 数组，1–16 项）', '[]'), recordMeta = metadata(record);
      const timeout = field(record, '超时秒数 1–30', '10'), interval = field(record, '采样间隔 ms 50–1000', '100'), confirm = field(record, '手输 record 确认执行');
      button(record, '提交录制任务', async () => {
        await api('signal-lab/record', {...recordMeta(), argv: JSON.parse(argv.value), timeout_sec: Number(timeout.value), sample_interval_ms: Number(interval.value), confirm: confirm.value});
        if (!disposed) await refresh();
      });
      record.append(node('p', '最多同时录制 2 项；结果写入工作区 signal_lab_corpus，停止工作台会取消并回收作业。'));
    }
    const timer = setInterval(() => { if (!document.hidden && activeJobs) run(refresh); }, 2000);
    run(refresh);
    return () => { disposed = true; clearInterval(timer); controller.abort(); host.classList.remove('jz-signal-lab'); host.replaceChildren(); };
  }});
}
