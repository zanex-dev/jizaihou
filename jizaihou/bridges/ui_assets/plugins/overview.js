function element(tag, text, className) {
  const node = document.createElement(tag); node.textContent = text; if (className) node.className = className; return node;
}
export function activate(ctx) {
  ctx.registerPanel('overview', {title: '总览', icon: '◈', order: 0, async mount(ctx, host) {
    host.innerHTML = `<div class="jz-intro"><small>LOCAL CONTROL / 01</small><h1>自在法工作台</h1><p class="jz-muted">只读观察，独立扩展。所有能力从插槽进入。</p></div>
      <div class="jz-split"><section class="jz-card chamfer-md"><h2>引擎脉冲</h2><div class="jz-metrics"></div><p class="jz-muted" data-status></p><button class="jz-btn" data-popout>弹出实时诊断 ↗</button></section>
      <section class="jz-card"><h2>当前目标</h2><div class="jz-stack" data-target></div></section></div>
      <section class="jz-card"><h2>皮肤与预设</h2><div class="jz-controls" data-theme></div></section>
      <section class="jz-card"><h2>插件插槽</h2><table class="jz-table"><thead><tr><th>插件</th><th>类型</th><th>状态</th></tr></thead><tbody></tbody></table></section>`;
    const renderStatus = snapshot => {
      const state = snapshot.status || {};
      host.querySelector('.jz-metrics').replaceChildren(...[
        ['挂载槽', snapshot.slots?.length || 0], ['目标', state.targets || 0], ['审计记录', state.audit_entries || 0]
      ].map(([title, value]) => { const node = element('div', title, 'jz-muted'); node.prepend(element('strong', String(value))); return node; }));
      host.querySelector('[data-status]').textContent = `${state.audit_ok ? '审计链完整' : '审计待检查'} · ${ctx.manifest.plugins_disabled ? '裸核模式' : '插件模式'}`;
    };
    const [snapshot, targets] = await Promise.all([ctx.api('/api/status'), ctx.api('/api/targets')]);
    renderStatus(snapshot);
    const select = document.createElement('select');
    for (const [id, title] of [['', '未选择目标'], ...targets.targets.map(t => [t.target_id, t.app_name || t.target_id])]) {
      const option = element('option', title); option.value = id; select.append(option);
    }
    select.value = ctx.target.get(); select.onchange = () => ctx.target.set(select.value);
    const targetText = element('code', ctx.target.get() || '等待选择目标', 'jz-muted');
    host.querySelector('[data-target]').append(select, targetText);
    const offTarget = ctx.target.onChange(value => { select.value = value; targetText.textContent = value || '等待选择目标'; });
    host.querySelector('[data-popout]').onclick = () => ctx.openPopout('live-pulse');
    const themeSelect = document.createElement('select'), presetSelect = document.createElement('select');
    const renderTheme = () => {
      const current = ctx.theme.get();
      themeSelect.replaceChildren(...ctx.theme.list().map(t => { const option = element('option', t.title); option.value = t.id; return option; }));
      themeSelect.value = current.id;
      presetSelect.replaceChildren(...(ctx.theme.list().find(t => t.id === current.id)?.presets || []).map(p => { const option = element('option', p); option.value = p; return option; }));
      presetSelect.value = current.preset;
    };
    renderTheme();
    themeSelect.onchange = () => ctx.theme.set({...ctx.theme.get(), id: themeSelect.value});
    presetSelect.onchange = () => ctx.theme.set({...ctx.theme.get(), preset: presetSelect.value});
    host.querySelector('[data-theme]').append(themeSelect, presetSelect);
    const offTheme = ctx.theme.onChange(renderTheme);
    for (const p of ctx.manifest.plugins) {
      const row = document.createElement('tr');
      row.append(element('td', p.title || p.id), element('td', p.kind || 'extension'), element('td', p.status));
      host.querySelector('tbody').append(row);
    }
    const offStream = ctx.subscribeSSE('system', (payload, event) => { if (event === 'hello' || payload.status) renderStatus(payload); });
    const timer = setInterval(() => ctx.api('/api/status').then(renderStatus).catch(error => {
      host.querySelector('[data-status]').textContent = error.message;
    }), 5000);
    return () => { offTarget(); offTheme(); offStream(); clearInterval(timer); };
  }});
  ctx.registerTopbarWidget('safety', {mount(ctx, host) {
    host.append(element('span', ctx.manifest.plugins_disabled ? 'READ ONLY / BARE' : 'READ ONLY / LOCAL', 'jz-badge'));
  }});
  ctx.registerPopout('live-pulse', {title: '实时诊断', mount(ctx, host) {
    host.innerHTML = '<div class="jz-controls"><h2>系统诊断流</h2><span class="jz-badge"></span><button class="jz-btn">暂停</button></div><pre class="jz-log-stream" aria-live="polite"></pre>';
    const stream = host.querySelector('pre'), button = host.querySelector('button'), badge = host.querySelector('.jz-badge');
    const updateTarget = value => { badge.textContent = value || '未选择目标'; };
    updateTarget(ctx.target.get());
    const offTarget = ctx.target.onChange(updateTarget);
    let paused = false; const lines = [];
    button.onclick = () => { paused = !paused; button.textContent = paused ? '恢复' : '暂停'; };
    const offStream = ctx.subscribeSSE('system', (payload, event) => {
      if (paused) return;
      lines.push(`${new Date().toLocaleTimeString()} / ${event}\n${JSON.stringify(payload, null, 2)}`);
      if (lines.length > 100) lines.shift();
      stream.textContent = lines.join('\n\n'); stream.scrollTop = stream.scrollHeight;
    });
    return () => { offStream(); offTarget(); };
  }});
}
