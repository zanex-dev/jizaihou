function node(tag, text = '') { const el = document.createElement(tag); el.textContent = text; return el; }
export function activate(ctx) {
  ctx.registerPanel('analyzer', {title: '源码与适配器', order: 38, icon: 'A', mount(ctx, host) {
    if (!document.getElementById('jz-analyzer-css')) {
      const link = node('link'); link.id = 'jz-analyzer-css'; link.rel = 'stylesheet'; link.href = '/plugins/analyzer.css'; document.head.append(link);
    }
    host.classList.add('jz-analyzer');
    const admin = ctx.manifest.auth_role === 'admin' && !ctx.manifest.read_only;
    const controller = new AbortController(), error = node('p'); error.setAttribute('role', 'alert'); host.append(error);
    let disposed = false;
    const api = (path, body) => ctx.api('/api/' + path, {signal: controller.signal, method: body ? 'POST' : 'GET',
      headers: {'Content-Type': 'application/json'}, ...(body ? {body: JSON.stringify(body)} : {})});
    const run = async fn => { try { error.textContent = ''; await fn(); } catch (e) { if (!disposed && e.name !== 'AbortError') error.textContent = e.message; } };
    const section = title => { const el = node('section'); el.className = 'jz-card'; el.append(node('h2', title)); host.append(el); return el; };
    const field = (parent, title, value = '') => { const label = node('label', title), input = node('input'); input.value = value; label.append(input); parent.append(label); return input; };
    const button = (parent, title, fn) => { const el = node('button', title); el.onclick = () => run(fn); parent.append(el); return el; };
    const scan = section('源码快速扫表'), repo = field(scan, '项目目录'), max = field(scan, '最大文件数 1–150', '150'), app = field(scan, '应用名（可选）');
    const save = field(scan, '扫描并保存至 .CT'); save.type = 'checkbox'; save.disabled = !admin;
    const force = field(scan, '强制重新扫描'); force.type = 'checkbox'; force.disabled = !admin;
    const table = node('div'); scan.append(table);
    button(scan, '静态扫描', async () => {
      const result = await api('analyzer/scan', {repo_root: repo.value, max_files: Number(max.value), save_to_ct: admin && save.checked,
        force_rescan: force.checked, ...(app.value ? {app_name: app.value} : {})});
      if (!disposed) table.replaceChildren(ctx.kit.tree('表摘要', result.summary), ctx.kit.table(['符号 / 地址', '类型', '文件', '行号', '摘要'],
        result.entries.map(e => [e.address || e.call_path || e.name, e.kind || e.category, e.source_file, e.lineno, e.summary])));
    });
    const dig = section('目标语义深挖'), goal = field(dig, '目标描述'), top = field(dig, 'Top K 1–10', '5'), slices = node('div'); goal.maxLength = 500; dig.append(slices);
    button(dig, '查找相关代码', async () => {
      const result = await api('analyzer/dig', {repo_root: repo.value, goal: goal.value, top_k: Number(top.value), max_files: Number(max.value)});
      if (disposed) return; slices.replaceChildren();
      for (const item of result.slices) {
        const detail = node('details'); detail.append(node('summary', `${item.symbol} · ${item.source_file}:${item.start_line}–${item.end_line} · ${item.score}`), node('p', item.reason), node('pre', item.snippet)); slices.append(detail);
      }
    });
    const adapters = section('多语言 JRP 适配器工坊'), select = node('select'); select.setAttribute('aria-label', '适配器种类'); adapters.append(select);
    const names = {node_preload: 'Node', blender_addon: 'Blender', godot_autoload: 'Godot', python_embed: 'Python'};
    const name = field(adapters, 'app_name', 'app'), port = field(adapters, '端口 0–65535', '0'), output = node('pre'), files = node('p'); adapters.append(files, output);
    name.disabled = port.disabled = select.disabled = !admin;
    const refresh = async () => { const result = await api('analyzer/adapters'); if (disposed) return;
      select.replaceChildren(...result.adapters.map(e => new Option(names[e.kind], e.kind))); files.textContent = '已生成：' + (result.files.join(', ') || '无'); };
    const emit = button(adapters, '生成单文件适配器', async () => {
      const result = await api('analyzer/adapters/emit', {kind: select.value, app_name: name.value, port: Number(port.value)});
      if (!disposed) { output.textContent = result.filename + '\n' + result.integration + '\n\n' + result.preview; await refresh(); }
    }); emit.disabled = !admin;
    if (!admin) adapters.append(node('p', '只读角色可以扫描与深挖；保存和生成需要管理员权限。'));
    run(refresh);
    return () => { disposed = true; controller.abort(); host.classList.remove('jz-analyzer'); host.replaceChildren(); };
  }});
}
