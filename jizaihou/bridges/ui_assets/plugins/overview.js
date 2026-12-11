function element(tag, text = '', className) {
  const node = document.createElement(tag); node.textContent = text; if (className) node.className = className; return node;
}
export function activate(ctx) {
  ctx.registerPanel('overview', {title: '总览', icon: '◈', order: 0, async mount(ctx, host) {
    const intro = element('div', '', 'jz-intro'), split = element('div', '', 'jz-split');
    intro.append(element('small', 'LOCAL CONTROL / 01'), element('h1', '自在法工作台'),
      element('p', '只读观察，独立扩展。所有能力从插槽进入。', 'jz-muted'));
    const pulse = element('section', '', 'jz-card chamfer-md'), targetCard = element('section', '', 'jz-card');
    const status = element('p', '', 'jz-muted'), popout = element('button', '弹出实时诊断 ↗', 'jz-btn');
    status.dataset.status = ''; popout.dataset.popout = '';
    pulse.append(element('h2', '引擎脉冲'), element('div', '', 'jz-metrics'), status, popout);
    const targetHost = element('div', '', 'jz-stack'); targetHost.dataset.target = '';
    targetCard.append(element('h2', '当前目标'), targetHost); split.append(pulse, targetCard);
    const themeCard = element('section', '', 'jz-card'), themeHost = element('div', '', 'jz-controls'); themeHost.dataset.theme = '';
    themeCard.append(element('h2', '皮肤与预设'), themeHost);
    const pluginCard = element('section', '', 'jz-card');
    pluginCard.append(element('h2', '插件插槽'), ctx.kit.table(['插件', '类型', '状态'],
      ctx.manifest.plugins.map(p => [p.title || p.id, p.kind || 'extension', p.status])));
    const driverCard = element('section', '', 'jz-card'), drivers = element('div');
    driverCard.append(element('h2', '四级驱动状态（Tier 0–3）'), drivers);
    if (ctx.manifest.auth_role === 'admin' && !ctx.manifest.read_only) {
      const refresh = element('button', '刷新 Provider', 'jz-btn');
      refresh.onclick = async () => {
        refresh.disabled = true;
        try { renderStatus(await ctx.api('/api/providers/refresh', {method: 'POST', headers: {'Content-Type': 'application/json'}, body: '{}'})); }
        catch (error) { status.textContent = error.message; }
        finally { refresh.disabled = false; }
      };
      driverCard.append(refresh);
    }
    host.append(intro, split, driverCard, themeCard, pluginCard);
    const renderStatus = snapshot => {
      const state = snapshot.status || {};
      host.querySelector('.jz-metrics').replaceChildren(...[
        ['挂载槽', snapshot.slots?.length || 0], ['目标', state.targets || 0], ['审计记录', state.audit_entries || 0]
      ].map(([title, value]) => { const node = element('div', title, 'jz-muted'); node.prepend(element('strong', String(value))); return node; }));
      host.querySelector('[data-status]').textContent = `${state.audit_ok ? '审计链完整' : '审计待检查'} · ${ctx.manifest.plugins_disabled ? '裸核模式' : '插件模式'}`;
      drivers.replaceChildren(ctx.kit.table(['层级', '已注册驱动'], [0, 1, 2, 3].map(tier => [
        'Tier ' + tier, (state.drivers || []).filter(driver => driver.tier === 'tier' + tier).map(driver => driver.name).join('、') || '未注册'
      ])));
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
    const controls = element('div', '', 'jz-controls'), log = element('pre', '', 'jz-log-stream');
    controls.append(element('h2', '系统诊断流'), element('span', '', 'jz-badge'), element('button', '暂停', 'jz-btn'));
    log.setAttribute('aria-live', 'polite'); host.append(controls, log);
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
