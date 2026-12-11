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
    const slotId = admin ? field(cdp, '新槽位 ID', 'browser') : null;
    button(cdp, '扫描本地 CDP', async () => {
      const result = await api('launcher/cdp/targets?' + new URLSearchParams({ports: ports.value, timeout: '0.5'})); if (disposed) return;
      targets.replaceChildren();
      for (const item of result.diagnostics || []) targets.append(node('p', item.reason_code + ' · ' + item.host_hint));
      for (const item of result.targets) {
        const row = node('p', (item.title || 'CDP') + ' · ' + item.ws_url); targets.append(row);
        if (admin) button(row, '挂为虚拟槽位', async () => {
          const result = await api('launcher/cdp/mount', {slot_id: slotId.value, ws_url: item.ws_url});
          if (!disposed) { ctx.target.set(result.slot_id); notice.textContent = '已挂载，请切换至 Trainer / Trace'; }
        });
      }
      if (!result.targets.length) targets.append(node('p', '未发现可用的本地目标'));
    });
    if (admin) {
      const advanced = node('details'); advanced.append(node('summary', '受控 JS 求值')); cdp.append(advanced);
      const expression = field(advanced, '表达式（≤4096 字符）', '', 'textarea'), confirm = field(advanced, '手输槽位 ID 确认'), output = node('pre'); advanced.append(output);
      expression.maxLength = 4096;
      button(advanced, '布防当前目标 60s', async () => {
        const selected = ctx.target.get(), result = await api('trainer/write/arm', {target: selected});
        if (!disposed && selected === ctx.target.get()) { arm = result.arm_token; armedTarget = selected; armedUntil = Date.now() + result.expires_in * 1000; notice.textContent = '已布防 60s'; }
      });
      button(advanced, '确认并求值', async () => {
        const selected = ctx.target.get(), result = await api('launcher/cdp/eval', {target: selected, expression: expression.value, confirm: confirm.value}, true);
        if (!disposed && selected === ctx.target.get()) output.textContent = JSON.stringify(result, null, 2);
      });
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
    const offTarget = ctx.target.onChange(() => { arm = ''; armedTarget = ''; armedUntil = 0; notice.textContent = '目标已切换，请重新布防'; });
    run(refresh);
    return () => { disposed = true; arm = ''; controller.abort(); offTarget(); host.classList.remove('jz-launcher'); host.replaceChildren(); };
  }});
}
