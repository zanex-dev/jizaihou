export function activate(ctx) {
  ctx.registerTopbarWidget('engine-mode', {mount(ctx, host) {
    let disposed = false;
    const badge = document.createElement('strong'), note = document.createElement('span');
    badge.className = 'jz-badge'; note.setAttribute('role', 'status'); host.append(badge, note);
    const controller = new AbortController();
    const refresh = async () => {
      try {
        const status = await ctx.api('/api/daemon/status', {signal: controller.signal});
        if (disposed) return;
        badge.textContent = ({standalone: '内嵌', with_mcp: 'With-MCP', daemon_host: 'Daemon', attached_daemon: '远端附着'})[status.mode];
        badge.title = '槽位 ' + status.slot_count + ' · MCP ' + status.mcp_attached;
      } catch (error) { if (!disposed && error.name !== 'AbortError') note.textContent = error.message; }
    };
    const off = ctx.subscribeSSE('daemon', async (event, type) => {
      if (disposed) return;
      if (type === 'error' || event.kind === 'connection_error') { note.textContent = '共享引擎连接中断'; return; }
      try {
        if (event.kind === 'slot_attached' || event.kind === 'slot_detached' || event.kind === 'target_registered') {
          const result = await ctx.api('/api/targets', {signal: controller.signal});
          if (disposed) return;
          const select = document.getElementById('target'), selected = ctx.target.get();
          const items = [{target_id: '', app_name: '未选择目标'}, ...result.targets];
          select.replaceChildren(...items.map(item => {
            const option = document.createElement('option'); option.value = item.target_id; option.textContent = item.app_name || item.target_id; return option;
          }));
          if (!items.some(item => item.target_id === selected)) ctx.target.set('');
          else select.value = selected;
          note.textContent = '外部客户端更新了槽位，请刷新观测数据';
          await refresh();
        }
        if (event.kind === 'rev_conflict' || (event.kind === 'rev_bumped' && event.conflict_source !== 'workbench'))
          note.textContent = '版本冲突提示：槽位已被外部进程/MCP 修改，请刷新后重试';
      } catch (error) { if (!disposed && error.name !== 'AbortError') note.textContent = error.message; }
    });
    refresh();
    return () => { disposed = true; off(); controller.abort(); host.replaceChildren(); };
  }});
}
