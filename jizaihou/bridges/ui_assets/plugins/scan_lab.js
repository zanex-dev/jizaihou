function node(tag, text = '') {
  const el = document.createElement(tag); el.textContent = text; return el;
}
export function activate(ctx) {
  ctx.registerPanel('scan_lab', {title: '扫描实验室', order: 35, icon: '扫', mount(ctx, host) {
    let disposed = false, generation = 0;
    const filters = [];
    const controller = new AbortController(), error = node('p'), output = node('p'), rows = node('tbody');
    error.setAttribute('role', 'alert');
    const controls = node('section'); controls.className = 'jz-card jz-controls';
    host.append(error, controls, output);
    const field = (title, value = '', parent = controls) => {
      const label = node('label', title), input = node('input'); input.value = value; label.append(input); parent.append(label); return input;
    };
    const mode = node('select');
    for (const id of ['unknown', 'exact', 'range', 'utf8', 'utf16le', 'aob']) {
      const option = node('option', id); option.value = id; mode.append(option);
    }
    controls.append(mode);
    const value = field('数值 / 字符串 / AOB'), low = field('最小值'), high = field('最大值');
    const table = node('table'), head = node('thead'), headings = node('tr'), scroll = node('div');
    table.className = 'jz-table jz-memory-table'; scroll.className = 'jz-memory-scroll';
    for (const title of ['路径 / 条目', '当前值 / 地址', '模块 / 来源', '偏移', '状态', '原因', '操作']) headings.append(node('th', title));
    head.append(headings); table.append(head, rows); scroll.append(table); host.append(scroll);
    const run = async task => { try { error.textContent = ''; await task(); } catch (e) { if (!disposed && e.name !== 'AbortError') error.textContent = e.message; } };
    const post = async (path, body) => {
      const selected = ctx.target.get(), current = generation;
      const result = await ctx.api('/api/scan/' + path, {method: 'POST', signal: controller.signal,
        headers: {'Content-Type': 'application/json'}, body: JSON.stringify({target: selected, ...body})});
      return !disposed && current === generation && selected === ctx.target.get() ? {...result, target: selected} : null;
    };
    const render = result => {
      if (disposed || !result) return;
      output.textContent = '候选 ' + (result.candidate_count ?? '') + (result.truncated ? ' · 已截断' : '');
      rows.replaceChildren();
      for (const item of result.candidates || result.chains || result.entries || []) {
        const row = node('tr');
        for (const v of [item.path || item.entry_id, item.value ?? item.value_preview ?? item.new_address,
          item.module || item.source, item.offsets, item.status, item.reason]) row.append(node('td', typeof v === 'object' ? JSON.stringify(v) : String(v ?? '')));
        if (item.path) {
          const cell = node('td'), watch = node('button', '加入监视'); cell.append(watch); row.append(cell);
          watch.onclick = () => run(async () => {
            if (result.target !== ctx.target.get()) throw new Error('目标已切换，请重新扫描');
            if (!ctx.manifest.plugins.some(p => p.id === 'trainer' && p.status === 'active')) throw new Error('请启用 Trainer；可复制路径 ' + item.path);
            await ctx.api('/api/trainer/watches', {method: 'POST', headers: {'Content-Type': 'application/json'},
              body: JSON.stringify({target: result.target, path: item.path})});
            output.textContent = '已加入 Trainer 监视';
          });
        }
        rows.append(row);
      }
    };
    const button = (title, task, parent = controls) => { const el = node('button', title); el.onclick = () => run(task); parent.append(el); return el; };
    const args = () => mode.value === 'range' ? {min_value: low.value ? Number(low.value) : null, max_value: high.value ? Number(high.value) : null}
      : mode.value === 'aob' ? {pattern: value.value} : mode.value === 'unknown' ? {} : {value: mode.value.startsWith('utf') ? value.value : Number(value.value)};
    button('首次扫描', async () => {
      const result = await post('session', {mode: mode.value, ...args(), max_results: 200});
      render(result); if (result) filters.forEach(el => { el.disabled = false; });
    });
    for (const [title, id] of [['变大', 'increased'], ['变小', 'decreased'], ['未变', 'unchanged'], ['已变', 'changed']])
      filters.push(button(title, async () => render(await post('filter', {mode: id}))));
    filters.forEach(el => { el.disabled = true; });
    button('重置', async () => { render(await post('filter', {action: 'reset'})); filters.forEach(el => { el.disabled = true; }); });
    const advanced = node('details'), advancedControls = node('div'); advanced.className = 'jz-card'; advancedControls.className = 'jz-controls';
    advanced.append(node('summary', '高级 · 指针链 / .jct 重绑定'), advancedControls); host.append(advanced);
    const address = field('指针目标地址', '0x1000', advancedControls), depth = field('深度 1–5', '3', advancedControls);
    button('发现指针链', async () => render(await post('pointer-chains', {target_address: Number(address.value), max_depth: Number(depth.value)})), advancedControls);
    const files = node('select'); files.setAttribute('aria-label', '.jct 重绑定文件'); advancedControls.append(files);
    button('刷新 .jct 文件', async () => {
      const result = await ctx.api('/api/scan/jct/files', {signal: controller.signal});
      if (!disposed) files.replaceChildren(...result.files.map(name => { const option = node('option', name); option.value = name; return option; }));
    }, advancedControls);
    button('重绑定预览', async () => render(await post('jct/rebind-preview', {filename: files.value})), advancedControls);
    const offTarget = ctx.target.onChange(() => {
      generation++; rows.replaceChildren(); output.textContent = ''; filters.forEach(el => { el.disabled = true; });
    });
    return () => { disposed = true; offTarget(); controller.abort(); host.replaceChildren(); };
  }});
}
