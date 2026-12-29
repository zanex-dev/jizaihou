function node(tag, text = '') { const el = document.createElement(tag); el.textContent = text; return el; }
export function activate(ctx) {
  ctx.registerPanel('launcher', {title: '启动与挂载', order: 28, icon: 'L', mount(ctx, host) {
    if (!document.getElementById('jz-launcher-css')) {
      const link = node('link'); link.id = 'jz-launcher-css'; link.rel = 'stylesheet'; link.href = '/plugins/launcher.css'; document.head.append(link);
    }
    host.classList.add('jz-launcher');
    const admin = ctx.manifest.auth_role === 'admin' && !ctx.manifest.read_only;
    const controller = new AbortController(), error = node('p'), notice = node('p'); error.setAttribute('role', 'alert'); host.append(error, notice);
    let disposed = false, arm = '', armedTarget = '', armedUntil = 0;
    const run = async fn => { try { error.textContent = ''; await fn(); } catch (e) { if (!disposed && e.name !== 'AbortError') error.textContent = e.message; } };
    const api = (path, body, armed = false) => {
      if (armed && (!arm || armedTarget !== ctx.target.get() || Date.now() >= armedUntil)) throw new Error('请先布防当前目标');
      return ctx.api('/api/' + path, {signal: controller.signal, method: body ? 'POST' : 'GET',
        headers: {'Content-Type': 'application/json', 'X-Jizai-Arm': armed ? arm : ''}, ...(body ? {body: JSON.stringify(body)} : {})});
    };
    const section = title => { const el = node('section'); el.className = 'jz-card'; el.append(node('h2', title)); host.append(el); return el; };
    const field = (parent, title, value = '', tag = 'input') => { const label = node('label', title), input = node(tag); input.value = value; label.append(input); parent.append(label); return input; };
    const button = (parent, title, fn) => { const el = node('button', title); el.onclick = () => run(fn); parent.append(el); return el; };
    const cdp = section('CDP 发现与挂载'), ports = field(cdp, '本地端口（逗号分隔）', '9222,9229'), targets = node('div'); cdp.append(targets);
    let startStatus;
    const pageButtons = [];
    const supports = (method, path) => ctx.manifest.api_routes?.some(r => r.method === method && r.path === '/api/launcher/cdp/' + path);
    const reuse = supports('GET', 'status') && supports('POST', 'connection');
    let connection = {}, changing = false, pollVersion = 0, timer, revision = 0, scanVersion = 0;
    let mounted = '', mountedRef = '', scan, advanced, output, confirmSlot, managePage;
    const reset = () => {
      revision++; arm = ''; armedTarget = ''; armedUntil = 0;
      if (output) output.textContent = '';
      if (confirmSlot) confirmSlot.value = '';
    };
    const paused = () => changing || ['pending', 'suspect'].includes(connection.state);
    if (reuse) {
      const bar = node('div'), status = node('p'), info = node('p'), pages = node('div');
      bar.className = 'jz-connection'; status.setAttribute('role', 'status');
      cdp.append(status, info, bar);
      const labels = {closed: '未连接', pending: '请在目标浏览器中确认', connected: '已连接', suspect: '等待复核，页面操作已暂停'};
      const reasons = {connection_refused: '连接被拒绝或已断开', consent_timeout: '确认超时', disconnected: '连接已断开',
        expired: '连接已到期', probe_timeout: '心跳超时', released: '任务已结束', host_closed: '宿主已停止'};
      const render = () => {
        const {state, last_response_age_s: age, rtt_ms: rtt, remaining_s: left, reason} = connection;
        status.textContent = [labels[state] || '正在读取连接状态', reasons[reason]].filter(Boolean).join(' · ');
        if (!admin) return;
        info.textContent = [age == null ? '暂无响应记录' : '最近响应 ' + age + ' 秒前',
          rtt == null ? '' : '往返 ' + rtt + ' ms',
          left == null ? '' : '保活剩余 ' + Math.floor(left / 60) + ' 分 ' + left % 60 + ' 秒',
          state === 'connected' && !connection.keepalive_available ? '保活插件未启用' : ''].filter(Boolean).join(' · ');
        connect.hidden = portLabel.hidden = state !== 'closed';
        stop.hidden = !state || state === 'closed';
        stop.textContent = state === 'pending' ? '取消' : '立即断开';
        hold.hidden = durationLabel.hidden = state !== 'connected' || left != null;
        release.hidden = left == null || state !== 'connected';
        connect.disabled = stop.disabled = release.disabled = changing;
        duration.disabled = hold.disabled = changing || !connection.keepalive_available;
        pages.hidden = state !== 'connected';
        scan.disabled = paused();
        advanced.disabled = paused();
        for (const action of pageButtons) action.disabled = paused();
      };
      const apply = next => {
        if (connection.connection_id !== next.connection_id || connection.state !== next.state) {
          reset(); scanVersion++; targets.replaceChildren(); notice.textContent = '';
          if (mounted && connection.connection_id !== next.connection_id) {
            if (ctx.target.get() === mounted) ctx.target.set('');
            mounted = mountedRef = '';
          }
        }
        connection = next;
        render();
      };
      const change = async body => {
        if (changing || disposed) return;
        changing = true; pollVersion++; render();
        try {
          const next = await api('launcher/cdp/connection', body);
          if (!disposed) apply(next);
        } finally {
          changing = false;
          if (!disposed) render();
        }
      };
      let connect, stop, hold, release, duration, portLabel, durationLabel;
      if (admin) {
        portLabel = node('label', '连接端口');
        const port = node('input'); port.type = 'number'; port.min = 1; port.max = 65535; port.value = '9222';
        portLabel.append(port); bar.append(portLabel);
        connect = button(bar, '连接浏览器', () => {
          if (!Number.isInteger(+port.value) || +port.value < 1 || +port.value > 65535) throw new Error('请输入有效的本地端口');
          return change({action: 'connect', port: +port.value});
        });
        connect.title = '支持 Chrome、Edge 及兼容 CDP 的浏览器，需先开启本机调试';
        durationLabel = node('label', '保活时长（分钟）');
        duration = node('input'); duration.type = 'number'; duration.min = 1; duration.value = '60';
        durationLabel.append(duration); bar.append(durationLabel);
        const keep = seconds => change({action: 'keepalive', connection_id: connection.connection_id, hold_s: seconds});
        hold = button(bar, '保持连接', () => {
          if (!Number.isInteger(+duration.value) || +duration.value < 1) throw new Error('请输入正整数分钟数');
          return keep(+duration.value * 60);
        });
        release = button(bar, '关闭保活', () => keep(0));
        stop = button(bar, '立即断开', () => change({action: 'disconnect', connection_id: connection.connection_id}));
        if (supports('POST', 'page')) {
          cdp.append(pages);
          const url = field(pages, '新页面地址', 'about:blank');
          const background = field(pages, '后台打开'); background.type = 'checkbox'; background.checked = true;
          managePage = async (action, options) => {
            if (disposed || paused() || connection.state !== 'connected') return;
            changing = true; pollVersion++; render();
            try {
              const result = await api('launcher/cdp/page', {action, connection_id: connection.connection_id, ...options});
              if (disposed) return;
              if (!result.ok) throw new Error('操作结果未知，请先核对浏览器中的页面');
              if (action === 'cdp_close' && options.target_ref === mountedRef) {
                if (ctx.target.get() === mounted) ctx.target.set('');
                mounted = mountedRef = '';
              }
              reset();
              notice.textContent = action === 'cdp_close' ? '已关闭标签页' :
                action === 'cdp_activate' ? '已切换到指定页面' : '已打开新页面，可从列表挂载';
            } finally {
              changing = false;
              if (!disposed) render();
            }
            scan.click();
          };
          const open = new_window => managePage('cdp_open', {url: url.value.trim() || 'about:blank',
            new_window, background: background.checked});
          pageButtons.push(button(pages, '新建标签页', () => open(false)), button(pages, '新建窗口', () => open(true)));
        }
      }
      const poll = async () => {
        if (disposed) return;
        try {
          if (!document.hidden && !changing) {
            const version = pollVersion, next = await api('launcher/cdp/status');
            if (!disposed && version === pollVersion) apply(next);
          }
        } catch (e) {
          if (!disposed && e.name !== 'AbortError') status.textContent = '暂时无法读取连接状态';
        } finally {
          if (!disposed) timer = setTimeout(poll, connection.state === 'pending' ? 1000 : 3000);
        }
      };
      startStatus = () => { render(); poll(); };
    }
    const slotId = admin ? field(cdp, '新槽位 ID', 'browser') : null;
    scan = button(cdp, '扫描本地 CDP', async () => {
      if (paused()) return;
      const version = ++scanVersion;
      const result = await api('launcher/cdp/targets?' + new URLSearchParams({ports: ports.value, timeout: '0.5'}));
      if (disposed || version !== scanVersion || (result.connection_id && result.connection_id !== connection.connection_id)) return;
      targets.replaceChildren();
      for (const item of result.diagnostics || []) targets.append(node('p', item.reason_code + ' · ' + item.host_hint));
      for (const item of result.targets) {
        const row = node('p', (item.title || 'CDP') + (item.ws_url ? ' · ' + item.ws_url : '')); targets.append(row);
        if (admin) button(row, '挂为虚拟槽位', async () => {
          if (paused() || version !== scanVersion) return;
          const before = revision;
          const page = item.target_ref ? {connection_id: result.connection_id, target_ref: item.target_ref} : {ws_url: item.ws_url};
          const bound = await api('launcher/cdp/mount', {slot_id: slotId.value, ...page});
          if (disposed || version !== scanVersion || before !== revision) return;
          mounted = item.target_ref ? bound.slot_id : '';
          mountedRef = item.target_ref || '';
          ctx.target.set(bound.slot_id);
          notice.textContent = mounted ? '已挂载 ' + mounted + '，求值前请布防并确认槽位' : '已挂载，请切换至 Trainer / Trace';
        });
        if (managePage && item.target_ref) {
          const select = action => {
            if (paused() || version !== scanVersion || result.connection_id !== connection.connection_id) return;
            if (action === 'cdp_close' && !window.confirm('关闭浏览器里的这个标签页？未保存的内容可能丢失。\n' + (item.title || '无标题'))) return;
            return managePage(action, {target_ref: item.target_ref});
          };
          button(row, '切换到此页', () => select('cdp_activate'));
          button(row, '关闭此页', () => select('cdp_close'));
        }
      }
      if (!result.targets.length) targets.append(node('p', '未发现可用的本地目标'));
    });
    if (admin) {
      advanced = node('details'); advanced.append(node('summary', '受控 JS 求值')); cdp.append(advanced);
      const expression = field(advanced, '表达式（≤4096 字符）', '', 'textarea');
      confirmSlot = field(advanced, '手输槽位 ID 确认'); output = node('pre'); advanced.append(output);
      expression.maxLength = 4096;
      pageButtons.push(button(advanced, '布防当前目标 60s', async () => {
        const before = revision, selected = ctx.target.get(), result = await api('trainer/write/arm', {target: selected});
        if (!disposed && before === revision && selected === ctx.target.get()) {
          arm = result.arm_token; armedTarget = selected; armedUntil = Date.now() + result.expires_in * 1000; notice.textContent = '已布防 60s';
        }
      }));
      pageButtons.push(button(advanced, '确认并求值', async () => {
        const before = revision, selected = ctx.target.get();
        const result = await api('launcher/cdp/eval', {target: selected, expression: expression.value, confirm: confirmSlot.value}, true);
        if (!disposed && before === revision && selected === ctx.target.get()) output.textContent = JSON.stringify(result, null, 2);
      }));
    }
    const python = section('Python 零补丁启动'), list = node('div');
    const refresh = async () => {
      const result = await api('launcher/python/processes'); if (disposed) return; list.replaceChildren();
      for (const item of result.processes) {
        const row = node('p', item.app_name + ' · PID ' + item.pid + ' · ' + item.slot_id + ' · ' + item.access_mode + (item.alive ? ' · 运行中' : ' · 已退出')); list.append(row);
        if (admin) button(row, '停止并回收', async () => { await api('launcher/python/stop', {launch_id: item.launch_id}); await refresh(); });
      }
    };
    if (admin) {
      python.append(node('p', '默认以只读方式启动。脚本和工作目录必须位于引擎工作区内，可填写相对路径。'));
      const mode = node('select'); mode.append(new Option('模块', 'module'), new Option('脚本', 'script')); mode.setAttribute('aria-label', '启动方式'); python.append(mode);
      const entry = field(python, '模块名 / 脚本路径'), args = field(python, '参数（JSON 数组，≤32 项）', '[]');
      const advanced = node('details'); advanced.append(node('summary', '高级启动参数')); python.append(advanced);
      const cwd = field(advanced, '工作目录', '.'), root = field(advanced, '根表达式'), app = field(advanced, '应用名'), timeout = field(advanced, '等待秒数 1–15', '5');
      const confirm = field(python, '手输 launch 确认启动');
      const mutable = field(python, '读写模式 read_write（高危）'); mutable.type = 'checkbox';
      const readWriteConfirm = field(python, '手输 enable_read_write 二次确认');
      button(python, '确认启动（默认只读）', async () => {
        const result = await api('launcher/python/start', {[mode.value]: entry.value, args: JSON.parse(args.value), cwd: cwd.value,
          root_expr: root.value, ...(app.value ? {app_name: app.value} : {}), wait_timeout: Number(timeout.value), confirm: confirm.value,
          ...(mutable.checked ? {access_mode: 'mutable', allow_read_write: true, read_write_confirm: readWriteConfirm.value} : {})});
        if (!disposed) { notice.textContent = '已以 ' + result.access_mode + ' 启动：' + result.slot_id; await refresh(); }
      });
    }
    button(python, '刷新托管列表', refresh); python.append(list);
    const trace = section('追踪结果蒸馏至 CT');
    if (admin) {
      const path = field(trace, '调用路径'), name = field(trace, '命令别名'), app = field(trace, 'CT 应用名（可选）');
      button(trace, '布防当前目标 60s', async () => {
        const selected = ctx.target.get(), result = await api('trainer/write/arm', {target: selected});
        if (!disposed && selected === ctx.target.get()) { arm = result.arm_token; armedTarget = selected; armedUntil = Date.now() + result.expires_in * 1000; notice.textContent = '已布防 60s'; }
      });
      button(trace, '一键蒸馏保存', async () => {
        const result = await api('launcher/trace/distill', {target: ctx.target.get(), call_path: path.value, name: name.value, ...(app.value ? {app_name: app.value} : {})}, true);
        if (!disposed) notice.textContent = '已保存至 CT：' + result.app_name;
      });
    } else trace.append(node('p', '蒸馏、启动和求值需要管理员权限'));
    const offTarget = ctx.target.onChange(() => { reset(); notice.textContent = '目标已切换，请重新布防'; });
    startStatus?.();
    run(refresh);
    return () => { disposed = true; arm = ''; clearTimeout(timer); controller.abort(); offTarget(); host.classList.remove('jz-launcher'); host.replaceChildren(); };
  }});
}
