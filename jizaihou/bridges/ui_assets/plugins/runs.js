function node(tag, text = '') { const el = document.createElement(tag); el.textContent = text; return el; }
export function activate(ctx) {
  ctx.registerPanel('runs', {title: '运行卡片', order: 15, icon: 'R', mount(ctx, host) {
    if (!document.getElementById('jz-runs-css')) {
      const link = node('link'); link.id = 'jz-runs-css'; link.rel = 'stylesheet'; link.href = '/plugins/runs.css'; document.head.append(link);
    }
    host.classList.add('jz-runs');
    const admin = ctx.manifest.auth_role === 'admin' && !ctx.manifest.read_only;
    const controller = new AbortController(), error = node('p'); error.setAttribute('role', 'alert'); host.append(error);
    let disposed = false, selected = '', selection = 0;
    const api = (path, body) => ctx.api('/api/' + path, {signal: controller.signal, method: body ? 'POST' : 'GET',
      headers: {'Content-Type': 'application/json'}, ...(body ? {body: JSON.stringify(body)} : {})});
    const run = async fn => { try { error.textContent = ''; await fn(); } catch (e) { if (!disposed && e.name !== 'AbortError') error.textContent = e.message; } };
    const field = (parent, title, value = '') => { const label = node('label', title), input = node('input'); input.value = value; label.append(input); parent.append(label); return input; };
    const button = (parent, title, fn) => { const el = node('button', title); el.onclick = () => run(fn); parent.append(el); return el; };
    const toolbar = node('section'), filter = field(toolbar, '只看待决策'); filter.type = 'checkbox'; host.append(toolbar);
    const columns = node('div'); columns.className = 'jz-runs-columns';
    const cards = node('section'), detail = node('section'); cards.setAttribute('aria-label', '运行列表'); detail.setAttribute('aria-label', '运行详情'); columns.append(cards, detail); host.append(columns);
    const show = async id => {
      selected = id; const version = ++selection;
      const result = await api('runs/detail?' + new URLSearchParams({run_id: id})); if (disposed || version !== selection) return;
      const item = result.run; detail.replaceChildren(node('h2', item.run_id), ctx.kit.badge(item.state), node('p', item.progress), node('p', item.waiting_reason),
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
        card.append(node('h3', item.run_id), ...[item.state, item.stage, item.signal_phase, item.needs_user ? '等待决策' : '无需操作'].map(v => ctx.kit.badge(v)), node('p', item.progress));
        button(card, '查看详情', () => show(item.run_id)); cards.append(card);
      }
    };
    button(toolbar, '刷新列表', refresh); filter.onchange = () => run(refresh);
    if (admin) {
      const start = node('details'); start.append(node('summary', '启动受控 Demo')); toolbar.append(start);
      const cwd = field(start, '空工作目录（可选）'), rid = field(start, '运行 ID（可选）'), confirm = field(start, '手输 start_demo 确认');
      button(start, '启动 Demo', async () => {
        const result = await api('runs/start-demo', {confirm: confirm.value, ...(cwd.value ? {cwd: cwd.value} : {}), ...(rid.value ? {run_id: rid.value} : {})});
        if (!disposed) { await refresh(); await show(result.run_id); }
      });
    }
    run(refresh);
    return () => { disposed = true; selection++; controller.abort(); host.classList.remove('jz-runs'); host.replaceChildren(); };
  }});
}
