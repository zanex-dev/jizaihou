function node(tag, text = '') { const el = document.createElement(tag); el.textContent = text; return el; }
export function activate(ctx) {
  ctx.registerPanel('ct_table', {title: 'CT 地址表', order: 32, icon: 'CT', mount(ctx, host) {
    if (!document.getElementById('jz-ct-css')) {
      const link = node('link'); link.id = 'jz-ct-css'; link.rel = 'stylesheet'; link.href = '/plugins/ct_table.css'; document.head.append(link);
    }
    host.classList.add('jz-ct');
    const admin = ctx.manifest.auth_role === 'admin' && !ctx.manifest.read_only;
    const controller = new AbortController(), controls = node('section'), rows = node('section'), error = node('p'), notice = node('p'), preview = node('pre');
    controls.className = 'jz-card jz-controls'; error.setAttribute('role', 'alert'); host.append(error, notice, controls, preview, rows);
    let disposed = false, generation = 0, entries = [], groups = [], values = [], rules = [], arm = '', armedTarget = '', armedUntil = 0;
    const run = async fn => { try { error.textContent = ''; await fn(); } catch (e) { if (!disposed && e.name !== 'AbortError') error.textContent = e.message; } };
    const api = (path, body, method) => ctx.api('/api/' + path, {signal: controller.signal, method: method || (body ? 'POST' : 'GET'),
      headers: {'Content-Type': 'application/json', 'X-Jizai-Arm': armedTarget === ctx.target.get() && Date.now() < armedUntil ? arm : ''},
      ...(body ? {body: JSON.stringify(body)} : {})});
    const button = (parent, title, fn, kind = '') => { const el = node('button', title); el.className = kind; el.onclick = () => run(fn); parent.append(el); return el; };
    const field = (parent, title, value = '') => { const label = node('label', title), input = node('input'); input.value = value; label.append(input); parent.append(label); return input; };
    const selector = node('select'), filter = node('select'); selector.setAttribute('aria-label', 'CT 表'); filter.setAttribute('aria-label', '分组筛选'); controls.append(selector, filter);
    const name = field(controls, '表名');
    name.readOnly = !admin;
    const render = () => {
      rows.replaceChildren();
      if (!entries.length) rows.append(ctx.kit.emptyState('暂无 CT 条目', admin ? '新建表并添加路径，或从分析器保存地址表。' : '选择已保存的 CT 表后查看条目。'));
      for (const group of [...new Set(entries.map(item => item.group || '未分组'))]) {
        if (filter.value && group !== filter.value) continue;
        const detail = node('details'), table = node('table'), head = node('tr'); detail.open = true;
        detail.append(node('summary', group)); rows.append(detail); detail.append(table);
        for (const text of ['冻结', '别名', '路径 / 地址', '类型', '当前值', '新值 / 操作']) head.append(node('th', text)); table.append(head);
        entries.forEach((item, index) => {
          if ((item.group || '未分组') !== group) return;
          const row = node('tr'), frozen = node('input'), freezeCell = node('td'); frozen.type = 'checkbox';
          const rule = rules.find(rule => rule.path === item.path); frozen.checked = Boolean(rule); frozen.disabled = !admin;
          frozen.setAttribute('aria-label', '冻结 ' + (item.alias || item.path)); freezeCell.append(frozen); row.append(freezeCell);
          row.append(node('td', item.alias || item.entry_id), node('td', item.path), node('td', item.value_type || '自动'));
          const current = values.find(value => value.entry_id === item.entry_id); row.append(node('td', current ? current.resolved ? JSON.stringify(current.value) : '未解析' : '尚未绑定'));
          const actions = node('td'); row.append(actions); table.append(row);
          if (admin) {
            const tools = node('div'), more = node('details');
            tools.className = 'jz-ct-tools'; more.className = 'jz-ct-more';
            more.append(node('summary', '⋯ 详细')); actions.append(tools);
            const input = field(tools, 'JSON 值', current?.resolved ? JSON.stringify(current.value) : '0');
            const valueType = node('select'); valueType.setAttribute('aria-label', 'value_type');
            for (const id of ['', 'i8', 'u8', 'i16', 'u16', 'i32', 'u32', 'i64', 'u64', 'f32', 'f64', 'ruby_fixnum', 'v8_smi']) valueType.append(new Option(id || '自动类型', id));
            valueType.value = [...valueType.children].some(n => n.value === item.value_type) ? item.value_type : ''; more.append(valueType);
            const interval = field(more, 'interval_ms', '500'), ruleId = field(more, 'rule_id'); interval.type = 'number';
            const dryRun = field(more, 'dry_run 预演'); dryRun.type = 'checkbox';
            const expectedRev = field(more, 'expected_rev（可选）'); expectedRev.type = 'number';
            button(tools, '改值', async () => {
              await apply({action: 'mutate', path: item.path, value: JSON.parse(input.value), dry_run: dryRun.checked,
                ...(valueType.value ? {value_type: valueType.value} : {}), ...(expectedRev.value ? {expected_rev: Number(expectedRev.value)} : {})});
              if (!dryRun.checked) await bind();
            }, 'jz-btn');
            tools.append(more);
            frozen.onchange = () => run(async () => {
              try { await apply(rule ? {action: 'unfreeze', rule_id: rule.rule_id} : {action: 'freeze', path: item.path, value: JSON.parse(input.value),
                interval_ms: Number(interval.value), ...(ruleId.value ? {rule_id: ruleId.value} : {})}); await bind(); }
              finally { if (!disposed) render(); }
            });
            button(more, '编辑', () => { editor.open = true; alias.focus(); editing = index; alias.value = item.alias || ''; path.value = item.path; type.value = item.value_type || ''; entryGroup.value = item.group || ''; });
            button(more, '删除条目', () => { entries.splice(index, 1); values = []; editing = -1; render(); }, 'jz-danger');
          }
        });
      }
    };
    const refreshGroups = () => {
      const selected = filter.value; filter.replaceChildren(new Option('全部分组', ''));
      for (const group of [...new Set(entries.map(item => item.group || '未分组'))]) filter.append(new Option(group, group));
      filter.value = selected; if (filter.selectedIndex < 0) filter.value = '';
    };
    const load = async () => {
      const selected = selector.value, stamp = ++generation;
      if (!selected) { entries = []; groups = []; values = []; rules = []; render(); return; }
      const result = await api('ct/table?' + new URLSearchParams({app_name: selected}));
      if (disposed || generation !== stamp) return;
      name.value = selected; entries = result.table.entries; groups = result.table.groups; values = []; rules = []; editing = -1; refreshGroups(); render();
    };
    const list = async () => {
      const selected = selector.value, result = await api('ct/tables?limit=200'); if (disposed) return;
      selector.replaceChildren(); for (const table of result.tables) selector.append(new Option(table.app_name, table.app_name));
      if (result.tables.some(item => item.app_name === selected)) selector.value = selected;
      await load();
    };
    const bind = async () => {
      const selected = ctx.target.get(), stamp = generation;
      if (!selected || !selector.value) throw new Error('请先选择目标和 CT 表');
      const [result, active] = await Promise.all([api('ct/bind', {target: selected, app_name: selector.value}), api('trainer/write/rules?' + new URLSearchParams({target: selected}))]);
      if (disposed || generation !== stamp || ctx.target.get() !== selected) return;
      values = result.entries; rules = active.rules; render(); notice.textContent = '当前值已刷新';
    };
    const apply = async body => {
      if (armedTarget !== ctx.target.get() || Date.now() >= armedUntil) throw new Error('请先布防当前目标');
      const selected = ctx.target.get(), result = await api('ct/apply-entry', {target: selected, ...body});
      if (!disposed && selected === ctx.target.get()) {
        preview.className = body.dry_run ? '' : 'jz-receipt';
        preview.textContent = (body.dry_run ? 'dry_run 预演：\n' : '执行回执：\n') + JSON.stringify(result, null, 2);
      }
      return result;
    };
    selector.onchange = () => run(load); filter.onchange = render;
    button(controls, '刷新表列表', list); button(controls, '绑定并刷新当前目标值', bind, 'jz-btn');
    let editing = -1, editor, alias, path, type, entryGroup;
    if (admin) {
      button(controls, '新建表', () => { generation++; selector.value = ''; name.value = ''; entries = []; groups = []; values = []; rules = []; editing = -1; refreshGroups(); render(); name.focus(); });
      button(controls, '保存 CT', async () => { const saved = name.value; await api('ct/tables', {app_name: saved, entries, groups}); await list(); selector.value = saved; await load(); });
      button(controls, '删除 CT', async () => { if (selector.value && window.confirm('确认删除 ' + selector.value + '？')) { await api('ct/tables', {app_name: selector.value}, 'DELETE'); await list(); } }, 'jz-danger');
      button(controls, '布防当前目标 60s', async () => {
        const selected = ctx.target.get(), result = await api('trainer/write/arm', {target: selected});
        if (!disposed && selected === ctx.target.get()) { arm = result.arm_token; armedTarget = selected; armedUntil = Date.now() + result.expires_in * 1000; notice.textContent = '已布防 60s'; }
      });
      editor = node('details'); const fields = node('section'); fields.className = 'jz-controls'; editor.append(node('summary', '新增 / 编辑条目'), fields); host.append(editor);
      alias = field(fields, '别名'); path = field(fields, '路径 / 地址'); type = field(fields, '类型'); entryGroup = field(fields, '分组');
      button(fields, '应用条目编辑', () => {
        if (!path.value.trim()) throw new Error('路径不能为空');
        const item = {entry_id: editing >= 0 ? entries[editing].entry_id : crypto.randomUUID(), alias: alias.value, path: path.value, value_type: type.value, group: entryGroup.value};
        if (editing >= 0) entries[editing] = item; else entries.push(item);
        editing = -1; values = []; groups = [...new Set(entries.map(item => item.group).filter(Boolean))]; refreshGroups(); render();
      });
    }
    const offTarget = ctx.target.onChange(() => { generation++; arm = ''; armedTarget = ''; armedUntil = 0; values = []; rules = []; preview.textContent = ''; render(); });
    const commands = [ctx.registerCommand('ct:table', {title: '选择 CT 表', group: 'CT', run: () => selector.focus()}),
      ctx.registerCommand('ct:refresh', {title: '刷新 CT 绑定值', group: 'CT', run: () => run(bind)})];
    run(list);
    return () => { disposed = true; generation++; controller.abort(); offTarget(); commands.forEach(off => off()); host.classList.remove('jz-ct'); host.replaceChildren(); };
  }});
}
