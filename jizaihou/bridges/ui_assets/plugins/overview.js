function element(tag, text = '', className) {
  const node = document.createElement(tag); node.textContent = text; if (className) node.className = className; return node;
}
export function activate(ctx) {
  ctx.registerPanel('overview', {title: '总览', icon: '◈', order: 0, async mount(ctx, host) {
    const {plugins, plugins_disabled, engine_mode, version} = ctx.manifest;
    const windows = element('div', '', 'jz-windows'), bridge = element('div', '', 'jz-bridge');
    const line = element('div'), connection = element('span');
    bridge.append(line, connection);
    const left = element('section', '', 'jz-card'), right = element('section', '', 'jz-card');
    const app = element('h2'), identity = element('code'), slot = element('p', '', 'jz-muted');
    const status = element('p', '', 'jz-muted'), popout = element('button', '实时诊断 ↗');
    popout.onclick = () => ctx.openPopout('live-pulse');
    left.append(element('h3', '当前目标软件'), app, identity, slot);
    right.append(element('h3', '自在法引擎'), element('h2', 'JIZAIHOU'), element('code', 'v' + version), status);
    windows.append(left, bridge, right);
    const shortcuts = element('div', '', 'jz-shortcuts');
    for (const [id, title] of [['observe', '窗口观测'], ['signal', '查看信号'], ['trainer', '状态检查']]) {
      if (!ctx.hasPanel?.(id)) continue;
      const button = element('button', title);
      button.onclick = () => ctx.navigate(id).catch(error => { status.textContent = error.message; });
      shortcuts.append(button);
    }
    const intro = element('div', '', 'jz-between-title');
    intro.append(element('h1', '两个窗口之间'), popout);
    const metrics = element('div', '', 'jz-metrics');
    const driverCard = element('details', '', 'jz-card'), drivers = element('div');
    driverCard.append(element('summary', '驱动与能力（Tier 0–3）'), drivers);
    const pluginCard = element('details', '', 'jz-card');
    pluginCard.open = plugins.some(p => p.status === 'failed');
    pluginCard.append(element('summary', '插件与运行环境'),
      element('p', '引擎模式 · ' + engine_mode + ' / ' + (plugins_disabled ? '裸核模式' : '插件模式')),
      ctx.kit.table(['插件', '类型', '状态'], plugins.map(p => [p.title || p.id, p.kind || 'extension', p.status])));
    if (ctx.manifest.suite_configured) {
      const companion = element('button', '检查伴随端');
      companion.onclick = async () => {
        companion.disabled = true;
        try {
          const result = await ctx.api('/api/mystes/pulse');
          companion.textContent = result.connected === true ? '伴随端已连接 · 刷新' : '伴随端未连接 · 重试';
        } catch (error) { companion.textContent = '伴随端查询失败 · ' + error.message; }
        finally { companion.disabled = false; }
      };
      intro.append(companion);
      companion.onclick();
    }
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
    host.className = 'jz-overview';
    host.append(intro, windows, shortcuts, metrics, driverCard, pluginCard);
    let mounted = [], selected;
    const renderTarget = () => {
      const id = ctx.target.get(), sid = selected?.slot_id || id;
      const attached = id && mounted.some(item => item.slot_id === sid);
      app.textContent = selected?.app_name || id || '尚未选择目标';
      identity.textContent = id ? [id, selected?.pid && 'PID ' + selected.pid].filter(Boolean).join(' · ') : '从顶栏选择或注册目标';
      slot.textContent = attached ? '槽位 · ' + sid : id ? '未挂载槽位' : '';
      bridge.dataset.state = attached ? 'mounted' : id ? 'linked' : 'idle';
      connection.textContent = attached ? '槽位已挂载' : id ? '已关联' : '等待选择';
    };
    const renderStatus = snapshot => {
      const state = snapshot.status;
      mounted = snapshot.slots;
      renderTarget();
      metrics.replaceChildren(...[
        ['挂载槽位', mounted.length], ['已注册目标', state.targets], ['审计记录', state.audit_entries]
      ].map(([title, value]) => {
        const node = element('section', title, 'jz-card');
        node.append(element('strong', String(value))); return node;
      }));
      status.textContent = state.audit_ok ? '审计链完整' : '审计待检查';
      status.className = state.audit_ok ? 'jz-muted' : 'jz-danger';
      drivers.replaceChildren(ctx.kit.table(['层级', '已注册驱动'], [0, 1, 2, 3].map(tier => [
        'Tier ' + tier, (state.drivers || []).filter(driver => driver.tier === 'tier' + tier).map(driver => driver.name).join('、') || '未注册'
      ])));
      if (bridge.dataset.state === 'mounted') line.replaceChildren(element('i'));
    };
    const loadTarget = async id => {
      selected = undefined;
      renderTarget();
      if (!id) return;
      const data = await ctx.api('/api/targets');
      if (id !== ctx.target.get()) return;
      selected = data.targets.find(t => t.target_id === id);
      mounted = data.slots;
      renderTarget();
    };
    const showError = error => { status.textContent = error.message; };
    const offTarget = ctx.target.onChange(id => loadTarget(id).catch(showError));
    const offStream = ctx.subscribeSSE('system', payload => { if (payload.status) renderStatus(payload); });
    const refresh = () => ctx.api('/api/status').then(renderStatus).catch(showError);
    loadTarget(ctx.target.get()).catch(showError);
    await refresh();
    const timer = setInterval(refresh, 5000);
    return () => { offTarget(); offStream(); clearInterval(timer); };
  }});
  ctx.registerTopbarWidget('safety', {mount(ctx, host) {
    host.append(element('span', ctx.manifest.plugins_disabled ? '裸核模式' : '插件模式', 'jz-badge'));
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
