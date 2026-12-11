function node(tag, text = '') { const el = document.createElement(tag); el.textContent = text; return el; }
export function activate(ctx) {
  ctx.registerPanel('approval', {title: '审批台', order: 45, icon: '审', mount(ctx, host) {
    let disposed = false, armToken = '', armTarget = '';
    const controller = new AbortController(), error = node('p'), board = node('div'), rules = node('div'), loops = node('div');
    error.setAttribute('role', 'alert'); board.className = 'jz-approval-board';
    const admin = ctx.manifest.auth_role === 'admin' && !ctx.manifest.read_only;
    const reason = node('input'); reason.placeholder = '决定原因（必填 ≤500）'; reason.maxLength = 500;
    const ruleCard = node('section'), loopCard = node('section'); ruleCard.className = loopCard.className = 'jz-card';
    ruleCard.append(node('h2', '信号规则'), rules); loopCard.append(node('h2', 'OODA 循环'), loops);
    host.append(error); if (admin) host.append(reason); host.append(board, ruleCard, loopCard);
    const run = async fn => { try { error.textContent = ''; await fn(); } catch (e) { if (!disposed && e.name !== 'AbortError') error.textContent = e.message; } };
    const request = (path, body, method = 'POST') => ctx.api('/api/approval/' + path, {method, signal: controller.signal,
      headers: {'Content-Type': 'application/json', 'X-Jizai-Arm': armTarget === ctx.target.get() ? armToken : ''}, body: JSON.stringify(body)});
    const button = (parent, title, fn) => { const el = node('button', title); el.onclick = () => run(fn); parent.append(el); return el; };
    if (admin) button(host, '布防当前目标 60s', async () => {
      const selected = ctx.target.get();
      const data = await ctx.api('/api/trainer/write/arm', {method: 'POST', headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({target: selected}), signal: controller.signal});
      if (!disposed && selected === ctx.target.get()) { armToken = data.arm_token; armTarget = selected; error.textContent = '已布防当前目标 60s'; }
    });
    const refresh = async () => {
      const [candidates, ruleData, ooda] = await Promise.all(['/candidates', '/rules', '/ooda'].map(path => ctx.api('/api/approval' + path, {signal: controller.signal})));
      if (disposed) return;
      board.replaceChildren();
      const columns = ['待审', '隔离', '已决'].map(title => { const column = node('section'); column.className = 'jz-card'; column.append(node('h2', title)); board.append(column); return column; });
      for (const item of candidates.candidates) {
        const card = node('details'), summary = node('summary', item.candidate_id + ' · ' + item.status);
        card.append(summary, node('pre', JSON.stringify({payload: item.payload, payload_diff: item.payload_diff, validation: item.validation, diagnostics: item.diagnostics}, null, 2)));
        columns[item.status === 'quarantined' ? 1 : ['promoted', 'rejected'].includes(item.status) ? 2 : 0].append(card);
        if (admin && !['promoted', 'rejected'].includes(item.status)) {
          button(card, '验证', async () => { await request('candidates/validate', {candidate_id: item.candidate_id}); await refresh(); });
          for (const action of ['promote', 'reject']) button(card, action === 'promote' ? '晋升' : '拒绝', async () => {
            if (!reason.value.trim()) throw new Error('请填写决定原因');
            if (!window.confirm('确认 ' + action + ' 此候选？')) return;
            await request('candidates/' + action, {candidate_id: item.candidate_id, reason: reason.value, target: ctx.target.get()}); await refresh();
          });
        }
      }
      for (const column of columns) if (column.children.length === 1) column.append(ctx.kit.emptyState('暂无候选项', '录制或编译的候选项将在此进入审批。'));
      rules.replaceChildren();
      if (!ruleData.rules.length) rules.append(ctx.kit.emptyState('暂无信号规则', '管理员可展开高级设置添加声明式规则。'));
      for (const item of ruleData.rules) {
        const details = node('details'); details.append(node('summary', item.rule_id + (item.breaker_blocked ? ' · outcome_unknown 熔断，只读' : '')), node('pre', JSON.stringify(item, null, 2)));
        rules.append(details);
        if (admin && !item.breaker_blocked) {
          button(details, item.enabled ? '停用规则' : '启用规则', async () => {
            await request('rules', {rule_id: item.rule_id, enabled: !item.enabled}); await refresh();
          });
          button(details, '删除规则', async () => {
            if (window.confirm('确认删除规则？')) { await request('rules', {rule_id: item.rule_id}, 'DELETE'); await refresh(); }
          });
        }
      }
      loops.replaceChildren();
      if (!ooda.loops.length) loops.append(ctx.kit.emptyState('暂无 OODA 循环', '在自动化面板启动受控观察循环后查看状态。'));
      for (const item of ooda.loops) {
        const row = node('p', item.loop_id + ' · ' + item.status); loops.append(row);
        if (admin) button(row, '停止循环', async () => { await request('ooda/stop', {loop_id: item.loop_id}); await refresh(); });
      }
    };
    if (admin) {
      const details = node('details'), input = node('textarea'); input.setAttribute('aria-label', '规则 JSON');
      details.append(node('summary', '新增声明式规则（高级）'), input); host.append(details);
      button(details, '保存规则', async () => { await request('rules', {rule: JSON.parse(input.value)}); await refresh(); });
    }
    button(host, '刷新审批状态', refresh);
    const offTarget = ctx.target.onChange(() => { armToken = ''; armTarget = ''; });
    run(refresh);
    return () => { disposed = true; offTarget(); controller.abort(); host.replaceChildren(); };
  }});
}
