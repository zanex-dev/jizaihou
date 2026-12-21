function node(tag, text = '') { const el = document.createElement(tag); el.textContent = text; return el; }
export function activate(ctx) {
  ctx.registerPanel('runs', {title: '运行卡片', order: 15, icon: 'R', mount(ctx, host) {
    if (!document.getElementById('jz-runs-css')) {
      const link = node('link'); link.id = 'jz-runs-css'; link.rel = 'stylesheet'; link.href = '/plugins/runs.css'; document.head.append(link);
    }
    host.classList.add('jz-runs');
    const admin = ctx.manifest.auth_role === 'admin' && !ctx.manifest.read_only;
    const controller = new AbortController(), error = node('p'); error.setAttribute('role', 'alert'); host.append(error);
    let disposed = false, selected = '', selection = 0, watchTimer = null, watching = false, pulling = false, watchVersion = 0;
    const api = (path, body) => ctx.api('/api/' + path, {signal: controller.signal, method: body ? 'POST' : 'GET',
      headers: {'Content-Type': 'application/json'}, ...(body ? {body: JSON.stringify(body)} : {})});
    const run = async fn => { try { error.textContent = ''; await fn(); } catch (e) { if (!disposed && e.name !== 'AbortError') error.textContent = e.message; } };
    const field = (parent, title, value = '') => { const label = node('label', title), input = node('input'); input.value = value; label.append(input); parent.append(label); return input; };
    const button = (parent, title, fn) => { const el = node('button', title); el.onclick = () => run(fn); parent.append(el); return el; };
    const toolbar = node('section'), filter = field(toolbar, '只看待决策'); filter.type = 'checkbox'; host.append(toolbar);
    const columns = node('div'); columns.className = 'jz-runs-columns';
    const cards = node('section'), detail = node('section'); cards.setAttribute('aria-label', '运行列表'); detail.setAttribute('aria-label', '运行详情'); columns.append(cards, detail); host.append(columns);
    detail.append(ctx.kit.emptyState('尚未选择运行', '在运行列表中选择卡片查看详情。'));
    const progressText = item => {
      const reason = item.stop_reason === 'timeout' ? '运行超时' : item.stop_reason === 'cancel' ? '取消运行' : '';
      return [reason, item.progress].filter(Boolean).join(' · ');
    };
    const show = async id => {
      selected = id; const version = ++selection;
      const result = await api('runs/detail?' + new URLSearchParams({run_id: id})); if (disposed || version !== selection) return;
      const item = result.run; detail.replaceChildren(node('h2', item.run_id), ctx.kit.badge(item.state), node('p', progressText(item)), node('p', item.waiting_reason),
        ctx.kit.tree('信号摘要', item.signal_sketch), ctx.kit.tree('日志尾部', item.log_tail), ctx.kit.tree('结果', item.result), ctx.kit.tree('最近响应', item.last_response),
        ctx.kit.table(['交接阶段', '结果版本'], result.handoffs.map(h => [h.stage, h.result_revision])));
      if (admin && item.needs_user && item.pending) {
        detail.append(node('p', item.pending.prompt)); const answer = node('select'); answer.setAttribute('aria-label', '决策选择');
        answer.append(...item.pending.choices.map(c => new Option(c, c))); detail.append(answer);
        button(detail, '提交当前版本决策', async () => {
          await api('runs/respond', {run_id: id, decision_id: item.pending.decision_id, expected_revision: item.revision, answer: answer.value});
          if (!disposed && selected === id) { await show(id); await refresh(); }
        });
      }
      if (admin) button(detail, '取消托管运行', async () => { await api('runs/cancel', {run_id: id}); if (!disposed && selected === id) { await show(id); await refresh(); } });
    };
    const refresh = async () => {
      const result = await api('runs/list?limit=200'); if (disposed) return; cards.replaceChildren();
      for (const item of result.runs.filter(r => !filter.checked || r.needs_user)) {
        const card = node('article'); card.className = item.needs_user ? 'jz-card jz-runs-pending' : 'jz-card';
        card.append(node('h3', item.run_id), ...[item.state, item.stage, item.signal_phase, item.needs_user ? '等待决策' : '无需操作'].filter(Boolean).map(v => ctx.kit.badge(v)), node('p', progressText(item)));
        button(card, '查看详情', () => show(item.run_id)); cards.append(card);
      }
      if (!cards.children.length) cards.append(ctx.kit.emptyState('暂无运行卡片', filter.checked ? '当前没有待决策运行。' : '运行启动后，进度与交接信息会显示在这里。'));
    };
    button(toolbar, '刷新列表', refresh); filter.onchange = () => run(refresh);
    if (admin) {
      const profile = node('details'); profile.append(node('summary', '受控 Profile 启动')); toolbar.append(profile);
      const profileCwd = field(profile, '工作区内 Git 目录', '.'), profileFile = field(profile, '工作区内 profile_file'),
        profileId = field(profile, '运行 ID（可选）'), frozen = field(profile, '工作区内 frozen_root', 'run-reviews'), armed = field(profile, '手输 start_profile 布防确认');
      const launch = button(profile, '确认并启动 Profile', async () => {
        launch.disabled = true;
        try {
          const result = await api('runs/start-profile', {cwd: profileCwd.value, profile_file: profileFile.value,
            frozen_root: frozen.value, confirm: armed.value, ...(profileId.value ? {run_id: profileId.value} : {})});
          armed.value = ''; if (!disposed) { await refresh(); await show(result.run_id); }
        } finally { launch.disabled = false; }
      });
      const start = node('details'); start.append(node('summary', '启动受控 Demo')); toolbar.append(start);
      const cwd = field(start, '空工作目录（可选）'), rid = field(start, '运行 ID（可选）'), confirm = field(start, '手输 start_demo 确认');
      button(start, '启动 Demo', async () => {
        const result = await api('runs/start-demo', {confirm: confirm.value, ...(cwd.value ? {cwd: cwd.value} : {}), ...(rid.value ? {run_id: rid.value} : {})});
        if (!disposed) { await refresh(); await show(result.run_id); }
      });
    }
    const watch = node('section'); watch.className = 'jz-runs-watch'; watch.append(node('h2', '远程运行 Watch 事件流')); host.append(watch);
    const endpoint = field(watch, 'loopback endpoint', '127.0.0.1:9000'), watchId = field(watch, '远程 run_id'), auth = field(watch, 'auth_token');
    auth.type = 'password'; auth.autocomplete = 'off';
    const epoch = field(watch, 'after_epoch'), seq = field(watch, 'after_seq', '0'); seq.type = 'number'; seq.min = '0';
    const log = node('pre'); log.setAttribute('aria-label', '增量事件日志');
    const stopWatch = () => { watching = false; if (watchTimer !== null) clearTimeout(watchTimer); watchTimer = null; poll.textContent = '开始轮询'; };
    const pull = async () => {
      if (pulling || disposed) return;
      if (watchTimer !== null) clearTimeout(watchTimer); watchTimer = null;
      pulling = true; const version = watchVersion;
      try {
        const result = await api('runs/watch', {endpoint: endpoint.value, run_id: watchId.value,
          ...(auth.value ? {auth_token: auth.value} : {}), ...(epoch.value ? {after_epoch: epoch.value} : {}), after_seq: Number(seq.value), max_events: 100});
        if (disposed || version !== watchVersion) return;
        epoch.value = result.epoch; seq.value = String(result.seq);
        log.textContent = (log.textContent + result.events.map(event => JSON.stringify(event) + '\n').join('')).slice(-65536);
      } catch (e) { stopWatch(); throw e; }
      finally { pulling = false; if (watching && !disposed) watchTimer = setTimeout(() => run(pull), 2000); }
    };
    const manual = button(watch, '手动拉取', pull);
    const poll = button(watch, '开始轮询', async () => { if (watching) stopWatch(); else { watching = true; poll.textContent = '停止轮询'; await pull(); } });
    for (const input of [endpoint, watchId, auth]) input.oninput = () => { watchVersion++; stopWatch(); epoch.value = ''; seq.value = '0'; log.textContent = ''; };
    for (const input of [epoch, seq]) input.oninput = () => { watchVersion++; stopWatch(); };
    let streamTimer;
    const supportsStream = ['GET', 'POST'].every(method =>
      ctx.manifest.api_routes?.some(r => r.method === method && r.path === '/api/runs/connection'));
    if (admin && supportsStream) {
      const bar = node('div'), status = node('p');
      bar.className = 'jz-run-connection'; status.setAttribute('role', 'status');
      bar.append(status); watch.append(bar);
      const minutes = field(bar, '保活时长（分钟）', '60');
      minutes.type = 'number'; minutes.min = '1';
      let state = {}, busy = false, version = 0;
      const render = () => {
        const active = !!state.connection_id, left = state.remaining_s;
        const reasons = {expired: '连接已到期', disconnected: '已断开', probe_timeout: '心跳超时', released: '任务已结束'};
        const last = state.events?.at(-1), outcome = last?.snapshot?.state ?? last?.state;
        const result = {finished: '任务已完成', failed: '任务失败', cancelled: '任务已取消', unknown: '任务结果未知'};
        const label = state.state === 'suspect' ? '等待复核' : active ? '事件流已连接' :
          Object.hasOwn(result, outcome) ? result[outcome] : reasons[state.reason] || '事件流未连接';
        status.textContent = [label, state.last_response_age_s == null ? '' : '最近响应 ' + state.last_response_age_s + ' 秒前',
          state.rtt_ms == null ? '' : '往返 ' + state.rtt_ms + ' ms',
          left == null ? '' : '保活剩余 ' + Math.floor(left / 60) + ' 分 ' + left % 60 + ' 秒',
          state.keepalive_available === false ? '保活插件已停用' : ''].filter(Boolean).join(' · ');
        for (const item of [manual, poll, endpoint, auth, watchId, epoch, seq]) item.disabled = active || busy;
        start.hidden = active;
        keep.hidden = !active || left != null;
        release.hidden = !active || left == null;
        disconnect.hidden = !active;
        minutes.disabled = start.disabled = keep.disabled = busy || !state.keepalive_available || left != null || state.state === 'suspect';
        release.disabled = busy || state.state === 'suspect';
        disconnect.disabled = busy;
      };
      const apply = result => {
        if (result.run_id) watchId.value = result.run_id;
        const events = result.events || [];
        if (events.length) {
          const cursor = events.at(-1).cursor;
          epoch.value = cursor.epoch; seq.value = String(cursor.seq);
          log.textContent = (log.textContent + events.map(e => JSON.stringify(e) + '\n').join('')).slice(-65536);
        }
        state = result;
        render();
      };
      const schedule = (onMount = false) => {
        clearTimeout(streamTimer);
        if (disposed) return;
        if (onMount && state.pending_connection_id && !document.hidden) run(readStream);
        else if (state.connection_id || state.pending_connection_id) streamTimer = setTimeout(() => run(readStream), 2000);
      };
      const readStream = async () => {
        if (disposed || busy) return;
        if (document.hidden) { schedule(); return; }
        const current = version;
        try {
          const result = await api('runs/connection', {action: 'events', connection_id: state.connection_id || state.pending_connection_id});
          if (!disposed && current === version) apply(result);
        } catch (e) {
          if (!disposed && current === version) {
            const result = await api('runs/connection');
            if (!disposed && current === version) apply(result);
            if (!disposed && current === version && result.connection_id) throw e;
          }
        } finally {
          if (!disposed && current === version) schedule();
        }
      };
      const change = async body => {
        if (busy || disposed) return;
        busy = true; version++; clearTimeout(streamTimer);
        if (body?.action === 'connect') { watchVersion++; stopWatch(); auth.value = ''; log.textContent = ''; }
        render();
        try {
          const result = await api('runs/connection', body);
          if (!disposed) apply(result);
        } finally {
          busy = false;
          if (!disposed) { render(); schedule(!body); }
        }
      };
      const seconds = () => {
        const value = Number(minutes.value);
        if (!Number.isInteger(value) || value <= 0 || value * 60 > 2147483647) throw new Error('请输入有效的正整数分钟数');
        return value * 60;
      };
      const start = button(bar, '连接并保活', () => change({action: 'connect', endpoint: endpoint.value, run_id: watchId.value,
        ...(auth.value ? {auth_token: auth.value} : {}), ...(epoch.value ? {after_epoch: epoch.value} : {}),
        after_seq: Number(seq.value), hold_s: seconds()}));
      const hold = hold_s => change({action: 'keepalive', connection_id: state.connection_id, hold_s});
      const keep = button(bar, '保持连接', () => hold(seconds()));
      const release = button(bar, '关闭保活', () => hold(0));
      const disconnect = button(bar, '立即断开', () => change({action: 'disconnect', connection_id: state.connection_id}));
      run(() => change());
    }
    watch.append(log);
    run(refresh);
    return () => { disposed = true; selection++; stopWatch(); clearTimeout(streamTimer); auth.value = ''; controller.abort(); host.classList.remove('jz-runs'); host.replaceChildren(); };
  }});
}
