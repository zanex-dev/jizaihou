function node(tag, text = '', className = '') {
  const el = document.createElement(tag);
  el.textContent = text;
  el.className = className;
  return el;
}
function button(host, text, action) {
  const el = node('button', text, 'jz-btn');
  el.onclick = action;
  host.append(el);
  return el;
}
function field(host, title, type = 'text', value = '') {
  const label = node('label', title), input = node('input');
  input.type = type;
  if (type === 'checkbox') input.checked = value === true;
  else input.value = value;
  label.append(input);
  host.append(label);
  return input;
}
const post = (ctx, path, body) => ctx.api('/api/signal/' + path, {
  method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(body)
});
function fillSessions(select, sessions, selected = '', all = false) {
  select.replaceChildren();
  const entries = [['', all ? '全部会话' : '选择会话'],
    ...sessions.map(s => [s.session_id, `${s.session_id} · ${s.target_id || s.pid || 'LOG'} · ${s.poll_count} polls`])];
  if (selected && !sessions.some(s => s.session_id === selected)) entries.push([selected, `${selected} · 已关闭`]);
  for (const [id, title] of entries) {
    const option = node('option', title);
    option.value = id;
    select.append(option);
  }
  select.value = selected;
}
function diagnostics(host) {
  const card = node('section', '', 'jz-card'), phase = node('span', '等待采样', 'jz-badge');
  const metrics = node('div', '', 'jz-controls'), sketch = node('pre'), caps = node('div', '', 'jz-controls');
  const table = node('table', '', 'jz-table'), head = node('tr'), body = node('tbody');
  for (const text of ['模板', '次数', '最近时间 ms', '样本槽']) head.append(node('th', text));
  const thead = node('thead');
  thead.append(head);
  table.append(thead, body);
  card.append(node('h2', '信号诊断舱'), phase, metrics, sketch, table, caps);
  host.append(card);
  return fact => {
    phase.textContent = fact.phase || '等待采样';
    phase.className = 'jz-badge' + (fact.spike || fact.prompt_detected ? ' jz-danger' : '');
    metrics.replaceChildren(...['quiet_ms', 'net_waiting', 'prompt_detected', 'spike'].map(key =>
      node('span', `${key}: ${fact[key] ?? '—'}`, key === 'spike' && fact.spike ? 'jz-danger' : '')));
    sketch.textContent = fact.sketch || '';
    body.replaceChildren(...(fact.top_templates || []).map(item => {
      const row = node('tr');
      for (const value of [item.template, item.count, item.last_ts_ms, JSON.stringify(item.sample_slots || {})]) row.append(node('td', String(value)));
      return row;
    }));
    caps.replaceChildren(...Object.entries(fact.capabilities || {}).flatMap(([tier, sources]) =>
      Object.entries(sources).map(([source, status]) => node('span', `${tier} / ${source}: ${JSON.stringify(status)}`, 'jz-badge'))));
  };
}

export function activate(ctx) {
  ctx.registerPanel('signal', {title: 'Signal', order: 20, icon: 'signal', mount(ctx, host, prefill) {
    const config = node('section', '', 'jz-card jz-stack'), controls = node('div', '', 'jz-controls');
    config.append(node('h2', '只读观测源'), controls);
    const pid = field(controls, 'PID', 'number'), target = field(controls, '目标 ID', 'text', prefill ? '' : ctx.target.get());
    pid.min = '1';
    const interval = field(controls, '轮询间隔 ms', 'number', '500');
    interval.min = '250'; interval.max = '5000';
    const region = node('div');
    let confirmRegion;
    if (prefill) {
      const {roi_hwnd, roi, roi_lang} = prefill;
      region.append(node('p', `视觉选区 · HWND ${roi_hwnd} · x / y / 宽 / 高：${roi.join(' / ')} · OCR：${roi_lang || '默认'}`));
      confirmRegion = field(region, '确认使用以上选区进行快照或启动会话', 'checkbox');
      config.append(region);
    }
    const pathsLabel = node('label', '明文日志路径（每行一个，最多 4 个）'), paths = node('textarea');
    paths.rows = 3;
    pathsLabel.append(paths);
    const actions = node('div', '', 'jz-controls'), error = node('p', '', 'jz-danger');
    error.setAttribute('role', 'alert');
    config.append(pathsLabel, actions, error);
    const active = node('section', '', 'jz-card'), sessionControls = node('div', '', 'jz-controls'), select = node('select');
    select.setAttribute('aria-label', '活跃会话');
    sessionControls.append(select);
    active.append(node('h2', '活跃会话'), sessionControls);
    host.append(config, active);
    const render = diagnostics(host);
    let disposed = false;
    const run = async task => {
      error.textContent = '';
      try { await task(); } catch (e) { if (!disposed) error.textContent = e.message; }
    };
    const source = () => {
      if (prefill && !confirmRegion.checked) throw new Error('请先确认视觉选区');
      return {pid: pid.value ? Number(pid.value) : null, target_id: target.value || null,
        log_paths: paths.value.split(/\r?\n/).map(p => p.trim()).filter(Boolean),
        ...(prefill ? {roi_hwnd: prefill.roi_hwnd, roi: prefill.roi, roi_lang: prefill.roi_lang} : {})};
    };
    const sessionId = () => {
      if (!select.value) throw new Error('请先选择会话');
      return select.value;
    };
    const refresh = async (id = select.value) => {
      const data = await ctx.api('/api/signal/sessions');
      if (disposed) return;
      fillSessions(select, data.sessions, id);
      const current = data.sessions.find(s => s.session_id === id);
      if (current?.last_fact) render(current.last_fact);
    };
    button(actions, '一次性快照', () => run(async () => {
      const fact = await post(ctx, 'snapshot', source());
      if (!disposed) { select.value = ''; render(fact); }
    }));
    button(actions, '启动会话', () => run(async () => {
      const session = await post(ctx, 'sessions', {...source(), poll_interval_ms: Number(interval.value)});
      if (!disposed) await refresh(session.session_id);
    }));
    button(sessionControls, '刷新会话', () => run(() => refresh()));
    button(sessionControls, '立即采样', () => run(async () => {
      const result = await post(ctx, 'sessions/poll', {session_id: sessionId()});
      if (!disposed) { render(result.fact); await refresh(); }
    }));
    button(sessionControls, '弹出日志流窗 ↗', () => run(() => ctx.openPopout('signal-stream', {session: sessionId()})));
    button(sessionControls, '关闭会话', () => run(async () => {
      await post(ctx, 'sessions/close', {session_id: sessionId()});
      if (!disposed) await refresh('');
    }));
    select.onchange = () => run(() => refresh());
    const clearRegion = () => {
      if (!prefill) return;
      prefill = null;
      region.replaceChildren(node('p', '目标已更改，已清除视觉选区。'));
    };
    const offTarget = ctx.target.onChange(value => { clearRegion(); target.value = value; });
    target.oninput = clearRegion;
    target.onchange = () => { clearRegion(); ctx.target.set(target.value); };
    const offStream = ctx.subscribeSSE('signal', (event, type) => {
      if (disposed) return;
      if (type === 'error') error.textContent = event.error;
      if (event.kind === 'fact' && event.session_id === select.value) render(event.fact);
      if (event.kind === 'session_closed') run(() => refresh(event.session_id === select.value ? '' : select.value));
    });
    run(async () => {
      await refresh();
      const data = await ctx.api('/api/targets');
      if (disposed) return;
      for (const [input, id, values] of [[pid, 'jz-signal-pids', data.targets.map(t => t.pid).filter(Boolean)],
        [target, 'jz-signal-targets', data.targets.map(t => t.target_id)]]) {
        const list = node('datalist'); list.id = id; input.setAttribute('list', id);
        for (const value of new Set(values)) { const option = node('option'); option.value = String(value); list.append(option); }
        config.append(list);
      }
    });
    return () => { disposed = true; offStream(); offTarget(); };
  }});

  ctx.registerPopout('signal-stream', {title: 'Signal Log Stream', mount(ctx, host) {
    const locked = new URLSearchParams(location.search).get('session') || '';
    const controls = node('div', '', 'jz-controls'), select = node('select'), badge = node('span', '等待采样', 'jz-badge');
    select.setAttribute('aria-label', '日志流会话');
    select.disabled = Boolean(locked);
    controls.append(select);
    let paused = false, disposed = false, offStream = () => {};
    button(controls, '暂停', event => {
      paused = !paused;
      event.currentTarget.textContent = paused ? '继续' : '暂停';
    });
    const stream = node('div', '', 'jz-log-stream'), error = node('p', '', 'jz-danger');
    stream.setAttribute('role', 'log');
    error.setAttribute('role', 'alert');
    button(controls, '清屏', () => stream.replaceChildren());
    const filter = field(controls, '关键字过滤'), abnormal = field(controls, '仅看异常帧', 'checkbox');
    const follow = field(controls, '自动滚底', 'checkbox', true);
    controls.append(badge);
    host.append(controls, error, stream);
    fillSessions(select, [], locked, true);
    const applyFilter = () => {
      for (const row of stream.children) row.hidden =
        !row.textContent.toLowerCase().includes(filter.value.toLowerCase()) || (abnormal.checked && row.dataset.anomaly !== 'true');
    };
    filter.oninput = applyFilter;
    abnormal.onchange = applyFilter;
    const append = event => {
      if (disposed || paused || (select.value && event.session_id !== select.value)) return;
      let text;
      const fact = event.fact;
      if (event.kind === 'fact') {
        badge.textContent = fact.phase;
        text = `FACT ${fact.phase} quiet_ms=${fact.quiet_ms} net_waiting=${fact.net_waiting} prompt_detected=${fact.prompt_detected} spike=${fact.spike} ${fact.sketch || ''}`;
      } else if (event.kind === 'log') text = `LOG [${event.line.level}] ${event.line.source}: ${event.line.text}`;
      else if (event.kind === 'session_closed') { text = 'CLOSED 会话已关闭'; badge.textContent = '已关闭'; }
      else return;
      const row = node('div', `${event.ts} / ${event.session_id} / ${text}`);
      row.dataset.anomaly = String(Boolean(fact?.spike || fact?.prompt_detected));
      if (row.dataset.anomaly === 'true') row.className = 'jz-danger';
      stream.append(row);
      while (stream.children.length > 400) stream.firstElementChild.remove();
      applyFilter();
      if (follow.checked) stream.scrollTop = stream.scrollHeight;
    };
    const refill = async () => {
      const id = select.value;
      error.textContent = '';
      try {
        const data = await ctx.api('/api/signal/sessions');
        if (disposed || select.value !== id) return;
        fillSessions(select, data.sessions, id, true);
        const ids = id ? [id] : data.sessions.map(s => s.session_id);
        const history = await Promise.all(ids.map(sid => ctx.api('/api/signal/sessions?id=' + encodeURIComponent(sid) + '&include_logs=1')));
        if (disposed || select.value !== id) return;
        stream.replaceChildren();
        const frames = history.flatMap(s => [...s.recent_facts,
          ...s.recent_logs.map(line => ({kind: 'log', session_id: s.session_id, ts: line.ts, line}))]);
        frames.sort((a, b) => a.ts - b.ts).forEach(append);
      } catch (e) { if (!disposed) error.textContent = e.message; }
    };
    select.onchange = refill;
    refill().then(() => {
      if (!disposed) offStream = ctx.subscribeSSE('signal', (event, type) => {
        if (type === 'error') error.textContent = event.error;
        else append(event);
      });
    });
    return () => { disposed = true; offStream(); };
  }});
}
