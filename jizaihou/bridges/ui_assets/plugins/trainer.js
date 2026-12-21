function node(tag, text = '', className = '') {
  const el = document.createElement(tag);
  el.textContent = text;
  el.className = className;
  return el;
}
function button(host, title, action, kind = '') {
  const el = node('button', title, kind);
  el.onclick = action;
  host.append(el);
  return el;
}
function field(host, title, type = 'text', value = '') {
  const label = node('label', title), el = node('input');
  el.type = type;
  if (type === 'checkbox') el.checked = value === true;
  else el.value = value;
  label.append(el); host.append(label);
  return el;
}
function options(select, entries, selected) {
  select.replaceChildren(...entries.map(([id, title]) => {
    const el = node('option', title); el.value = id; return el;
  }));
  select.value = selected;
}
function table(host, titles) {
  const el = node('table', '', 'jz-table jz-memory-table'), head = node('thead'), row = node('tr'), body = node('tbody');
  titles.forEach(title => row.append(node('th', title)));
  head.append(row); el.append(head, body);
  const scroll = node('div', '', 'jz-memory-scroll'); scroll.append(el); host.append(scroll);
  return body;
}
const post = (ctx, path, body) => ctx.api('/api/trainer/' + path, {
  method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(body)
});
const display = value => value === undefined ? '—' : JSON.stringify(value);
function changeRow(change) {
  const row = node('tr');
  for (const value of [change.path, display(change.after), display(change.before), display(change.delta)]) row.append(node('td', value));
  const status = node('td'); status.append(node('span', change.error || change.status, 'jz-badge'));
  row.append(status);
  return row;
}
function fillWatches(select, records, selected) {
  const entries = [['', '选择监视组'], ...records.map(r => [r.watch_id, `${r.label || r.watch_id} · ${r.target}`])];
  if (selected && !records.some(r => r.watch_id === selected)) entries.push([selected, `${selected} · 已关闭`]);
  options(select, entries, selected);
}

export function activate(ctx) {
  const readOnly = ctx.manifest?.auth_role === 'read_only' || ctx.manifest?.read_only;
  const writeEnabled = ctx.manifest?.plugins?.some(p => p.id === 'trainer_write' && p.status === 'active')
    && !readOnly;
  const walEnabled = ctx.manifest?.plugins?.some(p => p.id === 'wal' && p.status === 'active');
  if (writeEnabled) ctx.registerTopbarWidget('trainer-panic', {mount(ctx, host) {
    const panic = button(host, 'PANIC', async () => {
      try { await post(ctx, 'write/panic', {}); }
      catch (err) { panic.hidden = err.code === 'readonly_token'; panic.textContent = err.message; panic.disabled = true; }
    });
    panic.className = 'jz-btn jz-danger';
  }});
  ctx.registerPanel('trainer', {title: '修改器', order: 30, icon: '改', mount(ctx, host) {
    host.className = 'jz-trainer';
    if (!writeEnabled) host.append(node('p', 'READ-ONLY (inspect_only)' + (readOnly ? ' · 当前为只读令牌，写操作已锁定' : ''), 'jz-badge'));
    const error = node('p', '', 'jz-danger'); error.setAttribute('role', 'alert'); host.append(error);
    let disposed = false, paused = false, writesEnabled = writeEnabled, armToken = '', armTarget = '', armUntil = 0;
    let activeRules = [];
    let walPreviewTarget = '', walPreviewIds = [];
    const run = async task => {
      if (disposed) return;
      error.textContent = '';
      try { await task(); } catch (e) {
        if (disposed) return;
        if (e.code === 'readonly_token') {
          writesEnabled = false; armToken = ''; writeBar.hidden = true;
          host.querySelectorAll('[data-write]').forEach(el => { el.hidden = true; });
          error.textContent = '当前为只读令牌，写操作已锁定';
        } else if (e.code === 'rev_conflict') {
          error.textContent = '版本冲突：请刷新后重试';
          if (watchSelect.value) post(ctx, 'watches/poll', {watch_id: watchSelect.value}).then(renderTick)
            .catch(next => { if (!disposed) error.textContent = next.message; });
        } else error.textContent = e.message;
      }
    };
    const source = node('section', '', 'jz-card jz-stack jz-memory-source'), sourceControls = node('div', '', 'jz-controls');
    const processes = node('details'), processControls = node('div', '', 'jz-controls');
    processes.append(node('summary', '切换 / 附着进程'), processControls);
    sourceControls.append(node('h2', 'Step 1 · 目标槽位'));
    const connection = node('details'); connection.hidden = true;
    source.append(sourceControls, processes, connection); host.append(source);
    const slot = node('select'); slot.setAttribute('aria-label', '槽位'); sourceControls.append(slot);
    const query = field(processControls, '进程名 / PID / 窗口标题');
    const processRows = table(processes, ['PID', '进程', '窗口', '状态', '操作']);
    const stage = node('div', '', 'jz-trainer-stage');
    const scan = node('section', '', 'jz-card jz-stack'), scanControls = node('div', '', 'jz-controls');
    scan.append(node('h2', 'Step 2 · 搜值 / 变化筛选'), scanControls); stage.append(scan);
    const type = node('select'), mode = node('select');
    type.setAttribute('aria-label', '值类型'); mode.setAttribute('aria-label', '扫描方式');
    options(type, ['i32', 'u32', 'i64', 'u64', 'f32', 'f64', 'ruby_fixnum', 'v8_smi', 'bytes', 'utf8', 'utf16le'].map(v => [v, v]), 'i32');
    options(mode, [['exact', '精确值'], ['range', '范围'], ['aob', 'AOB 字节模式'], ['unknown', '未知初值'], ['utf8', 'UTF-8 文本'], ['utf16le', 'UTF-16LE 文本']], 'exact');
    scanControls.append(type, mode);
    const valueField = node('div'), rangeFields = node('div', '', 'jz-controls');
    scanControls.append(valueField, rangeFields);
    const value = field(valueField, '数值 / 字节数组 / AOB'), low = field(rangeFields, '最小值'), high = field(rangeFields, '最大值');
    const advanced = node('details'), advancedFields = node('div', '', 'jz-controls');
    advanced.append(node('summary', '高级扫描选项'), advancedFields);
    const caseSensitive = field(advancedFields, '区分大小写', 'checkbox', true), alignment = field(advancedFields, '对齐（留空自动）', 'number');
    const writableOnly = field(advancedFields, '仅可写区域', 'checkbox', true);
    const limit = field(advancedFields, '首扫候选上限（1–200）', 'number', '200');
    limit.min = '1'; limit.max = '200';
    const tolerance = field(advancedFields, '浮点容差（留空用默认值）', 'number');
    tolerance.min = '0'; tolerance.step = 'any';
    advanced.append(node('p', '原生槽位仅复扫使用浮点容差。调整候选上限后需重新首扫。', 'jz-muted'));
    const scanStatus = node('p', '', 'jz-muted');
    let firstLimit, limited = false, currentSlot, targetVersion = 0;
    const scanButtons = new Map();
    const supports = name => !currentSlot?.jrp?.methods || currentSlot.jrp.methods.includes('jrp.' + name);
    const rootSnapshot = () => currentSlot?.jrp?.capabilities?.path_mode === 'root'
      && currentSlot.jrp.capabilities.root_kind === 'snapshot' && supports('inspect');
    const canCommit = () => supports('commit') && (currentSlot?.jrp?.capabilities?.commit_mode ?? currentSlot?.commit_mode) !== 'none';
    const revision = rev => {
      if (!currentSlot?.jrp?.capabilities?.expected_rev_required) return {};
      if (!Number.isSafeInteger(rev)) throw new Error('请先读取当前版本');
      return {expected_rev: rev};
    };
    const supportsEdit = () => {
      const flags = currentSlot?.jrp?.capabilities;
      return supports('mutate') && flags?.dry_run !== false && flags?.strict_expected_rev !== false;
    };
    const canWrite = () => writesEnabled && !currentSlot?.inspect_only
      && currentSlot?.jrp?.access_mode !== 'inspect_only';
    const scanActions = node('div', '', 'jz-controls jz-rescan'); scan.append(advanced, scanActions);
    mode.onchange = () => {
      rangeFields.hidden = mode.value !== 'range';
      valueField.hidden = mode.value === 'range' || mode.value === 'unknown';
    };
    mode.onchange();
    scan.append(scanStatus);
    const scanRows = table(scan, ['路径 / 地址', '当前值', '上次值', '操作']);
    const watch = node('section', '', 'jz-card jz-stack'), watchControls = node('div', '', 'jz-controls');
    watch.append(node('h2', 'Step 3 · 实时监视'), watchControls); stage.append(watch);
    const watchSelect = node('select'); watchSelect.setAttribute('aria-label', '监视组'); watchControls.append(watchSelect);
    const interval = field(watchControls, '间隔 ms', 'number', '500'), label = field(watchControls, '标签');
    interval.min = '250'; interval.max = '5000';
    const pathLabel = node('label', '监视路径（每行一个）'), paths = node('textarea'); paths.rows = 2;
    pathLabel.append(paths); watch.append(pathLabel);
    const watchActions = node('div', '', 'jz-controls'); watch.append(watchActions);
    const readout = node('section'); readout.hidden = true;
    readout.append(node('h3', '一次性读取'));
    const readRows = table(readout, ['路径 / 地址', '值', '版本', '错误']);
    watch.append(readout);
    const watchRows = table(watch, ['路径 / 地址', '当前值', 'Δ 趋势', ...(writeEnabled ? ['操作'] : [])]);
    const details = node('details', '', 'jz-card'), detailControls = node('div', '', 'jz-controls'), raw = node('pre'), tree = node('div');
    details.append(node('summary', '底层细节 · 路径树 / entries / JRP / CDP'), detailControls, tree, raw);
    const detailPath = field(detailControls, '路径', 'text', '.');
    const target = () => { if (!slot.value) throw new Error('请先选择槽位'); return slot.value; };
    const watchId = () => { if (!watchSelect.value) throw new Error('请先选择监视组'); return watchSelect.value; };
    const writeBar = node('section', '', 'jz-card jz-safety'), safety = node('div', '', 'jz-controls'),
      drawer = node('details'), writeControls = node('div', '', 'jz-controls'), armStatus = node('strong', '未布防', 'jz-badge');
    const updateArm = () => {
      if (!writeEnabled || disposed) return;
      const seconds = Math.max(0, Math.ceil((armUntil - Date.now()) / 1000));
      const armed = canWrite() && armToken && seconds && armTarget === slot.value;
      armStatus.textContent = armed ? `已布防 ${seconds}s` : '未布防';
      host.querySelectorAll('[data-armed]').forEach(el => {
        el.disabled = !armed || (el.dataset.walPreview === 'true' && walPreviewTarget !== slot.value);
      });
    };
    const writeCall = (action, body) => ctx.api('/api/trainer/write/' + action, {
      method: 'POST', headers: {'Content-Type': 'application/json', 'X-Jizai-Arm': armToken}, body: JSON.stringify(body)
    });
    const historyAction = async (action, sid, rev) => {
      await writeCall(action, {target: sid, ...revision(rev)});
      if (watchSelect.value) renderTick(await post(ctx, 'watches/poll', {watch_id: watchId()}));
      await refreshWal(sid);
    };
    const watchRow = (change, sid, rev, truncated) => {
      const row = node('tr'), trend = node('td');
      const delta = typeof change.delta === 'number' ? (change.delta > 0 ? '+' : '') + change.delta : change.status;
      trend.append(node('span', change.error || (truncated ? '结果已截断，请缩小读取范围' : delta), 'jz-badge'));
      row.append(node('td', change.path), node('td', display(change.after)), trend);
      row.children[1].title = '上次值 ' + display(change.before);
      if (truncated || change.error || !canWrite() || sid !== slot.value) return row;
      const valueCell = row.children[1], controls = node('td');
      controls.dataset.write = 'true';
      if (supportsEdit()) valueCell.ondblclick = () => run(async () => {
        if (!armToken || armTarget !== target() || Date.now() >= armUntil) throw new Error('请先布防');
        const input = node('input'), previewText = node('span'); input.value = display(change.after); input.dataset.write = 'true';
        let preview = null;
        input.oninput = () => { preview = null; previewText.textContent = ''; };
        input.onkeydown = event => {
          if (input.readOnly || event.isComposing || event.key !== 'Enter') return;
          event.preventDefault();
          return run(async () => {
            if (disposed || !writesEnabled || slot.value !== sid || armTarget !== sid || Date.now() >= armUntil) {
              throw new Error('目标或布防状态已改变，请重新读取');
            }
            input.readOnly = true;
            try {
              const body = {target: sid, path: change.path, value: JSON.parse(input.value)};
              if (!preview) {
                preview = await writeCall('mutate', {...body, ...revision(rev), dry_run: true});
                if (disposed || slot.value !== sid) return;
                previewText.textContent = `${display(preview.before)} → ${display(preview.after)}；再次回车确认`;
              } else {
                const result = await writeCall('mutate', {...body, expected_rev: preview.rev});
                valueCell.textContent = display(result.after);
                await refreshWal(sid);
              }
            } finally { input.readOnly = false; }
          });
        };
        valueCell.replaceChildren(input, previewText); input.focus();
      });
      const frozen = activeRules.find(rule => rule.path === change.path);
      for (const [title, method, action] of [[frozen ? '解冻' : '冻结', frozen ? 'unfreeze' : 'freeze', async () => {
        await writeCall(frozen ? 'unfreeze' : 'freeze', frozen ? {target: sid, rule_id: frozen.rule_id}
          : {target: sid, path: change.path, value: change.after, interval_ms: 500});
        activeRules = (await ctx.api('/api/trainer/write/rules?' + new URLSearchParams({target: sid}))).rules;
        if (watchSelect.value) renderTick(await post(ctx, 'watches/poll', {watch_id: watchId()}));
      }], ['撤销', 'undo', () => historyAction('undo', sid, rev)], ['重做', 'redo', () => historyAction('redo', sid, rev)]]) {
        if (!supports(method) || (method.endsWith('freeze') && (!supports('rules') || !supports('unfreeze')))) continue;
        const control = button(controls, title, () => run(action)); control.dataset.armed = 'true';
        if (title === '冻结' || title === '解冻') control.setAttribute('aria-pressed', String(Boolean(frozen)));
      }
      row.append(controls); return row;
    };
    let updateWriteControls;
    if (writeEnabled) {
      drawer.append(node('summary', '详细写控 · 权限 / .jct / Watch 规则'), writeControls);
      safety.append(armStatus); writeBar.append(safety, drawer); host.append(writeBar);
      button(safety, '布防 60s', () => run(async () => {
        const sid = target(), result = await writeCall('arm', {target: sid});
        if (disposed || sid !== slot.value) return;
        armToken = result.arm_token; armTarget = sid; armUntil = Date.now() + result.expires_in * 1000; updateArm();
      }), 'jz-btn');
      button(safety, '撤销布防', () => run(async () => { await writeCall('disarm', {target: target()}); armToken = ''; updateArm(); }));
      const confirmation = node('div'); writeControls.append(confirmation);
      const confirm = field(confirmation, '手输 slot_id 确认可写切换');
      const lock = button(safety, '锁回只读', () => run(async () => {
        const sid = target();
        await writeCall('toggle-writable', {target: sid, writable: false, confirm: sid});
        await refreshSlots();
      }));
      const unlock = button(writeControls, '只读 → 可写', () => run(async () => {
        await writeCall('toggle-writable', {target: target(), writable: true, confirm: confirm.value});
        await refreshSlots();
      }), 'jz-danger');
      const app = field(writeControls, '应用名'), filename = field(writeControls, '导出文件名', 'text', 'trainer.jct.json');
      const author = field(writeControls, '作者'), notes = field(writeControls, '备注'), receipt = node('pre'); drawer.append(receipt);
      const commit = button(writeControls, '提交事务', () => run(async () => {
        const result = await writeCall('commit', {target: target(), ...revision(currentSlot?.rev)});
        if (!disposed) receipt.textContent = JSON.stringify(result, null, 2);
      }));
      commit.dataset.armed = 'true'; commit.disabled = true;
      button(writeControls, '导出 .jct', () => run(async () => {
        const result = await writeCall('jct/export', {app_name: app.value, filename: filename.value, author: author.value, notes: notes.value});
        if (!disposed) receipt.textContent = JSON.stringify(result, null, 2);
      }));
      const files = node('select'); files.setAttribute('aria-label', '.jct 导入文件'); writeControls.append(files);
      button(writeControls, '刷新导出文件', () => run(async () => {
        const result = await ctx.api('/api/trainer/write/jct/files');
        if (!disposed) options(files, result.files.map(name => [name, name]), files.value);
      }));
      const rebindRepo = field(writeControls, '重绑定仓库（工作区内）'), rebindSlot = field(writeControls, '重绑定槽位（与仓库二选一）');
      const confidence = field(writeControls, '最低置信度 0–1', 'number', '0.65'), save = field(writeControls, '保存导入表', 'checkbox', true);
      confidence.min = '0'; confidence.max = '1'; confidence.step = '0.01';
      button(writeControls, '导入 .jct', () => run(async () => {
        const result = await writeCall('jct/import', {filename: files.value, ...(app.value ? {app_name: app.value} : {}),
          ...(rebindRepo.value ? {rebind_repo: rebindRepo.value} : {}), ...(rebindSlot.value ? {rebind_slot: rebindSlot.value} : {}),
          min_confidence: Number(confidence.value), save: save.checked});
        if (!disposed) receipt.textContent = JSON.stringify(result, null, 2);
      }));
      const watchEditor = node('section'), watchFields = node('div', '', 'jz-controls'), ruleRows = table(watchEditor, ['类型', '规则', '操作']);
      watchEditor.prepend(node('h3', '条件触发 Watch 规则'), watchFields); drawer.append(watchEditor);
      const watchPath = field(watchFields, 'watch_path'), op = node('select');
      options(op, ['eq', 'ne', 'lt', 'le', 'gt', 'ge'].map(v => [v, v]), 'lt'); watchFields.append(op);
      const threshold = field(watchFields, 'threshold JSON', 'text', '0'), actionPath = field(watchFields, 'action_path');
      const actionValue = field(watchFields, 'action_value JSON（留空省略）'), command = field(watchFields, 'action_command');
      const args = field(watchFields, 'action_args JSON', 'text', '{}'), watchInterval = field(watchFields, 'interval_ms', 'number', '500');
      const cooldown = field(watchFields, 'cooldown_sec', 'number', '0'), maximum = field(watchFields, 'max_triggers（可选）', 'number');
      const ruleId = field(watchFields, 'rule_id（可选）');
      const refreshRules = async () => {
        const sid = target(), result = await ctx.api('/api/trainer/write/rules?' + new URLSearchParams({target: sid}));
        if (disposed || slot.value !== sid) return;
        activeRules = result.freezes || result.rules;
        ruleRows.replaceChildren();
        for (const [kind, rules] of [['freeze', activeRules], ['watch', result.watches || []]]) for (const rule of rules) {
          const row = node('tr'), actions = node('td'); row.append(node('td', kind), node('td', JSON.stringify(rule)), actions); ruleRows.append(row);
          const remove = button(actions, '撤销规则', () => run(async () => {
            if (target() !== sid) throw new Error('目标已切换，请刷新规则');
            await writeCall(kind === 'watch' ? 'unwatch' : 'unfreeze', {target: sid, rule_id: rule.rule_id}); await refreshRules();
          })); remove.dataset.armed = 'true';
        }
        updateArm();
      };
      button(watchFields, '刷新规则', () => run(refreshRules));
      const addWatch = button(watchFields, '新增 Watch', () => run(async () => {
        await writeCall('watch', {target: target(), watch_path: watchPath.value, op: op.value, threshold: JSON.parse(threshold.value),
          action_path: actionPath.value, ...(actionValue.value ? {action_value: JSON.parse(actionValue.value)} : {}),
          action_command: command.value, action_args: JSON.parse(args.value), interval_ms: Number(watchInterval.value),
          cooldown_sec: Number(cooldown.value), ...(maximum.value ? {max_triggers: Number(maximum.value)} : {}), rule_id: ruleId.value});
        await refreshRules();
      })); addWatch.dataset.armed = 'true'; addWatch.disabled = true;
      updateWriteControls = (remote, native) => {
        writeBar.hidden = !writesEnabled || (remote && !canWrite());
        lock.hidden = unlock.hidden = confirmation.hidden = remote;
        lock.disabled = unlock.disabled = confirm.disabled = !!currentSlot && !native;
        commit.hidden = !canCommit();
        watchEditor.hidden = !supports('rules');
        addWatch.hidden = !supports('watch') || !supports('unwatch');
        ruleRows.replaceChildren();
      };
    }
    host.append(stage, details);
    const armTimer = writeEnabled ? setInterval(updateArm, 1000) : null;
    const renderTick = tick => {
      if (!disposed && !paused && tick.watch_id === watchSelect.value) {
        if (document.activeElement?.dataset.write === 'true') return;
        if (currentSlot?.slot_id === tick.target) currentSlot.rev = tick.rev;
        watchRows.replaceChildren(...tick.changes.map(change => watchRow(change, tick.target, tick.rev, tick.truncated)));
        updateArm();
      }
    };
    const walInfo = node('section', '', 'jz-card jz-stack'), walNotice = node('p'), walResult = node('div'), historyRows = node('div');
    const recoveryRows = walEnabled ? table(walResult, ['路径', '原值', '写入值', '来源', '状态', '可恢复', '拒绝原因']) : null;
    const renderRecovery = result => {
      recoveryRows.replaceChildren(...result.results.map(item => {
        const line = node('tr');
        for (const value of [item.path, display(item.before), display(item.after), item.source, item.status, item.eligible ? '是' : '否', item.reason]) line.append(node('td', value));
        return line;
      }));
    };
    if (walEnabled) {
      walInfo.append(node('h2', 'WAL · 未恢复写入'), walNotice, walResult, node('h3', '撤销栈来源'), historyRows);
      host.append(walInfo);
      button(walInfo, '查看 WAL 记录 / 刷新来源', () => run(() => refreshWal(slot.value)));
      if (writeEnabled) {
        const preview = button(walInfo, '恢复预览', () => run(async () => {
          const sid = target(), result = await writeCall('recover', {target: sid, dry_run: true});
          if (disposed || slot.value !== sid) return;
          walPreviewTarget = sid; walPreviewIds = result.results.map(item => item.wal_id); renderRecovery(result); updateArm();
        }));
        preview.dataset.write = 'true';
        const recover = button(walInfo, '执行恢复', () => run(async () => {
          if (walPreviewTarget !== target() || !walPreviewIds.length) throw new Error('请先预览当前槽位的待恢复记录');
          if (!window.confirm('确认恢复当前槽位可安全回滚的原值？')) return;
          const sid = target(), result = await writeCall('recover', {target: sid, wal_ids: walPreviewIds, dry_run: false});
          if (disposed || slot.value !== sid) return;
          renderRecovery(result); walPreviewTarget = ''; updateArm(); await refreshWal(sid);
        }));
        recover.className = 'jz-danger'; recover.dataset.write = 'true'; recover.dataset.armed = 'true'; recover.dataset.walPreview = 'true'; recover.disabled = true;
      }
    }
    const refreshWal = async selected => {
      if (!walEnabled) return;
      const query = new URLSearchParams({pending_only: '1', limit: '20'});
      if (selected) query.set('target', selected);
      const result = await ctx.api('/api/trainer/wal?' + query);
      if (disposed || selected !== slot.value) return;
      walNotice.textContent = `发现 ${result.pending_count} 条未恢复写入${result.window_full ? '（最近 1000 条窗口）' : ''}`;
      if (selected && ctx.manifest.plugins.some(p => p.id === 'trainer_write' && p.status === 'active')) {
        const history = await ctx.api('/api/trainer/write/history?' + new URLSearchParams({target: selected}));
        if (disposed || selected !== slot.value) return;
        historyRows.replaceChildren(...history.undo.map(item => {
          const line = node('p', item.path + ' '); line.append(node('span', item.source === 'freeze' ? 'freeze' : 'mutate', 'jz-badge')); return line;
        }));
      }
    };
    const refreshWatches = async (selected = watchSelect.value) => {
      const data = await ctx.api('/api/trainer/watches');
      if (!disposed) fillWatches(watchSelect, data.watches, selected);
    };
    const refreshSlots = async (selected = ctx.target.get()) => {
      const data = await ctx.api('/api/trainer/slots');
      if (disposed || selected !== ctx.target.get()) return;
      const entries = [['', '选择槽位'], ...data.slots.map(s => [s.slot_id,
        [s.app_name || s.slot_id, s.slot_type, s.inspect_only || s.jrp?.access_mode === 'inspect_only'
          ? '只读' : s.inspect_only === false ? '读写' : ''].filter(Boolean).join(' · ')])];
      let sid = selected;
      if (selected && !data.slots.some(s => s.slot_id === selected)) {
        const targets = await ctx.api('/api/targets');
        if (disposed || selected !== ctx.target.get()) return;
        sid = targets.targets.find(t => t.target_id === selected)?.slot_id;
        if (!data.slots.some(s => s.slot_id === sid)) sid = '';
      }
      options(slot, entries, sid);
      currentSlot = data.slots.find(s => s.slot_id === sid);
      processes.open = !sid;
      const peer = currentSlot?.jrp;
      const remote = !!peer || currentSlot?.slot_type === 'jrp';
      const native = currentSlot?.slot_type === 'native';
      const supportsTree = currentSlot?.capabilities?.includes('describe_path') ?? !remote;
      describeButton.disabled = !supportsTree;
      detailPath.disabled = !supportsTree;
      describeButton.title = supportsTree ? '' : '当前槽位不支持路径树，请在监视区按路径读取';
      for (const option of mode.children) option.disabled = !!sid && !native && !['exact', 'range'].includes(option.value);
      for (const option of type.children) option.disabled = !!sid && !native && ['ruby_fixnum', 'v8_smi', 'bytes', 'utf8', 'utf16le'].includes(option.value);
      if (sid && !native) {
        if (!['exact', 'range'].includes(mode.value)) mode.value = 'exact';
        if (['ruby_fixnum', 'v8_smi', 'bytes', 'utf8', 'utf16le'].includes(type.value)) type.value = 'i32';
        mode.onchange();
      }
      const available = name => !remote || (peer?.methods ? currentSlot.capabilities.includes(name)
        : peer?.capabilities?.[name] !== false);
      const rootOnly = peer?.capabilities?.path_mode === 'root';
      const project = rootSnapshot();
      pathLabel.hidden = rootOnly && !project;
      paths.placeholder = project ? '留空读取整份快照，或输入 stock.bait 等路径' : '';
      inspect.textContent = pathLabel.hidden ? '读取根值 (.)' : '读取当前值';
      inspect.disabled = !available('inspect');
      startWatch.disabled = diffButton.disabled = !available('inspect_batch') && !project;
      for (const [control, name] of scanButtons) control.disabled = !available(name);
      connection.hidden = !remote;
      if (remote) {
        const labels = {inspect: project ? '从根快照读取字段、监视与差分' : rootOnly ? '仅读取根路径 (.)' : '按路径读取', inspect_batch: '监视与差分', scan_first: '精确值或范围首扫',
          scan_next: '复扫', scan_reset: '重置'};
        const access = {inspect_only: '只读', mutable: '读写'}[peer?.access_mode] || '模式未知';
        const flags = Object.entries(peer?.capabilities || {}).map(([k, v]) =>
          typeof v === 'boolean' ? k + (v ? ' ✓' : ' ×') : k + '=' + v);
        const reads = peer?.methods ? currentSlot.capabilities.map(k => labels[k]).join('、') || '无' : '未确认';
        const writes = [];
        if (canWrite() && peer?.methods) {
          if (available('inspect_batch') && supportsEdit()) writes.push('预演改值');
          if (available('inspect_batch') && supports('undo')) writes.push('撤销');
          if (available('inspect_batch') && supports('redo')) writes.push('重做');
          if (available('inspect_batch') && supports('rules') && supports('freeze') && supports('unfreeze')) writes.push('冻结');
          if (supports('rules') && supports('watch') && supports('unwatch')) writes.push('Watch 规则');
          if (canCommit()) writes.push('提交事务');
        }
        connection.replaceChildren(
          node('summary', 'JRP' + (peer?.version ? '/' + peer.version : ' 版本未知') + ' · 对端' + access
            + (canWrite() ? ' · 写入须布防并通过对端校验' : ' · 当前只读')),
          node('p', '对端声明的已知方法 · ' + (peer?.methods ? peer.methods.join('、') || '无' : '未提供')),
          node('p', '对端能力标记 · ' + (flags.join('、') || '未提供')),
          node('p', '工作台支持 · ' + Object.values(labels).join('、') + '。远程槽位不支持路径树。'),
          node('p', '当前可用的读取功能 · ' + reads),
          node('p', '布防后可申请 · ' + (canWrite() && !peer?.methods ? '未确认' : writes.join('、') || '无')));
      }
      updateWriteControls?.(remote, native);
      if (writesEnabled && sid && (!remote || (canWrite() && peer?.methods && supports('rules')))) {
        const result = await ctx.api('/api/trainer/write/rules?' + new URLSearchParams({target: sid}));
        if (!disposed && slot.value === sid) activeRules = result.rules;
      }
      await refreshWal(sid);
    };
    const refreshProcesses = async () => {
      const data = await ctx.api('/api/trainer/processes?' + new URLSearchParams({q: query.value, limit: '50'}));
      if (disposed) return;
      if (data.hint) error.textContent = data.hint;
      processRows.replaceChildren(...data.processes.map(p => {
        const row = node('tr');
        [p.pid, p.name, p.titles.join(' / '), p.attached ? '已附加' : '未附加'].forEach(v => row.append(node('td', String(v))));
        const action = node('td');
        button(action, '只读附加', () => run(async () => {
          const attached = await post(ctx, 'attach', {mode: 'native', pid: p.pid, app_name: p.name, inspect_only: true});
          if (disposed) return;
          ctx.target.set(attached.slot_id); await refreshSlots(attached.slot_id); await refreshProcesses();
        }));
        if (writesEnabled) button(action, '读写附加（需二次确认）', () => run(async () => {
          if (!readWrite.checked || readWriteConfirm.value !== 'enable_read_write') throw new Error('请勾选读写模式并完成二次确认');
          const attached = await post(ctx, 'attach', {mode: 'native', pid: p.pid, app_name: p.name,
            inspect_only: false, allow_read_write: true, confirm: readWriteConfirm.value});
          if (!disposed) { ctx.target.set(attached.slot_id); await refreshSlots(attached.slot_id); await refreshProcesses(); }
        }), 'jz-danger');
        row.append(action); return row;
      }));
    };
    button(processControls, '刷新 / 筛选进程', () => run(refreshProcesses));
    query.onchange = () => run(refreshProcesses);
    button(sourceControls, '刷新槽位', () => run(() => refreshSlots()));
    const attachForm = node('details'), attachFields = node('div'); attachForm.append(node('summary', 'JRP 外部端点直连 / Python PID 附着'), attachFields); processes.append(attachForm);
    const attachMode = node('select'); options(attachMode, [['jrp', 'JRP'], ['python', 'Python PID']], 'jrp'); attachFields.append(attachMode);
    const endpoint = field(attachFields, 'endpoint', 'text', '127.0.0.1:32100'), authToken = field(attachFields, 'auth_token', 'password');
    const appName = field(attachFields, 'app_name'), targetId = field(attachFields, 'target_id'), pythonPid = field(attachFields, 'Python PID', 'number');
    const readWrite = field(attachFields, '读写模式 read_write（高危）', 'checkbox'), readWriteConfirm = field(attachFields, '手输 enable_read_write 二次确认');
    attachForm.hidden = !!readOnly;
    button(attachFields, '确认附着', () => run(async () => {
      const body = {mode: attachMode.value, app_name: appName.value, ...(readWrite.checked
        ? {inspect_only: false, allow_read_write: true, confirm: readWriteConfirm.value} : {})};
      if (attachMode.value === 'jrp') Object.assign(body, {endpoint: endpoint.value, auth_token: authToken.value, target_id: targetId.value});
      else body.pid = Number(pythonPid.value);
      try {
        const result = await post(ctx, 'attach', body);
        if (!disposed) { ctx.target.set(result.slot_id); await refreshSlots(result.slot_id); }
      } finally { authToken.value = ''; }
    }));
    button(sourceControls, '卸载', () => run(async () => {
      const sid = target(); await post(ctx, 'detach', {slot_id: sid});
      if (disposed) return;
      ctx.target.set(''); await refreshSlots(''); await refreshWatches(''); await refreshProcesses();
    }), 'jz-danger');
    slot.onchange = () => ctx.target.set(slot.value);
    const numeric = input => {
      if (!input.value.trim()) throw new Error('请输入数值');
      const n = Number(input.value);
      if (!Number.isFinite(n) || (!type.value.startsWith('f') && !Number.isSafeInteger(n))) throw new Error('数值无效或超出浏览器精确整数范围');
      return n;
    };
    const scanRequest = async (action, scanMode) => {
      const version = targetVersion;
      const sid = target(), textType = mode.value.startsWith('utf') ? mode.value : type.value;
      const maxResults = action === 'first' ? Number(limit.value) : 200;
      if (!Number.isInteger(maxResults) || maxResults < 1 || maxResults > 200) throw new Error('首扫候选上限须为 1–200 的整数');
      const body = {target: sid, action, mode: scanMode, value_type: textType, max_results: maxResults,
        case_sensitive: caseSensitive.checked, writable_only: writableOnly.checked, ...(alignment.value ? {alignment: Number(alignment.value)} : {})};
      if (action !== 'reset') {
        if (textType.startsWith('f') && (action === 'next' || currentSlot?.slot_type !== 'native') && scanMode !== 'aob') {
          if (tolerance.validity?.badInput || Number(tolerance.value) < 0) throw new Error('浮点容差须为非负数');
          if (tolerance.value !== '') body.tolerance = numeric(tolerance);
        }
        if (scanMode === 'aob') body.pattern = value.value;
        if (scanMode === 'exact' || scanMode.startsWith('utf')) body.value = textType.startsWith('utf') ? value.value : type.value === 'bytes' ? JSON.parse(value.value) : numeric(value);
        if (scanMode === 'range') {
          if (low.value.trim()) body.min_value = numeric(low);
          if (high.value.trim()) body.max_value = numeric(high);
        }
      }
      const result = await post(ctx, 'scan', body);
      if (disposed || slot.value !== sid || version !== targetVersion) return;
      const candidates = result.candidates || [];
      if (action === 'first') {
        firstLimit = maxResults;
        limited = result.truncated ?? (candidates.length >= firstLimit);
      }
      const count = result.total_matches ?? result.count ?? candidates.length;
      limited ||= result.truncated || count > candidates.length;
      if (action === 'reset') { firstLimit = undefined; limited = false; }
      scanStatus.textContent = action === 'reset' ? '' : `匹配 ${count} · 显示 ${candidates.length}`
        + (firstLimit ? ` · 首扫上限 ${firstLimit}` : '')
        + (limited ? ' · 候选可能已截断，复扫只筛选已保留项' : '');
      scanRows.replaceChildren(...candidates.map(item => {
        const row = node('tr');
        const previous = action === 'next' ? item.previous ?? item.last_value ?? undefined : undefined;
        for (const v of [item.path, display(item.value), display(previous)]) row.append(node('td', v));
        const actionCell = node('td');
        button(actionCell, '加入监视', () => { paths.value = [...new Set([...paths.value.split(/\r?\n/).filter(Boolean), item.path])].join('\n'); });
        row.append(actionCell); return row;
      }));
    };
    for (const [title, action, scanMode] of [['首次扫描', 'first', null], ['精确复扫', 'next', 'exact'],
      ['已变化', 'next', 'changed'], ['未变化', 'next', 'unchanged'], ['增加了', 'next', 'increased'],
      ['减少了', 'next', 'decreased'], ['重置', 'reset', 'exact']]) {
      const control = button(action === 'first' ? scanControls : scanActions, title, () => run(() => scanRequest(action, scanMode || mode.value)),
        action === 'first' ? 'jz-btn' : '');
      scanButtons.set(control, 'scan_' + action);
    }
    const pathList = () => {
      if (pathLabel.hidden || (rootSnapshot() && !paths.value.trim())) return ['.'];
      return [...new Set(paths.value.split(/\r?\n/).map(p => p.trim()).filter(Boolean))];
    };
    const inspect = button(watchActions, '读取当前值', () => run(async () => {
      const sid = target(), version = targetVersion, requested = pathList();
      if (!requested.length || requested.length > 32) throw new Error('一次读取需要 1–32 条路径');
      readout.hidden = true;
      inspect.disabled = true;
      try {
        const {results, errors} = await post(ctx, 'inspect', {target: sid, paths: requested});
        if (disposed || version !== targetVersion || slot.value !== sid) return;
        readRows.replaceChildren(...requested.map(path => {
          const row = node('tr'), result = Object.hasOwn(results, path) ? results[path] : null;
          if (currentSlot && result) currentSlot.rev = result.rev;
          row.append(node('td', path), node('td', display(result?.value)), node('td', result?.rev ?? '—'),
            node('td', Object.hasOwn(errors, path) ? errors[path] : result?.truncated ? '结果已截断，请缩小读取范围' : '', 'jz-danger'));
          return row;
        }));
        readout.hidden = false;
      } finally { if (version === targetVersion) inspect.disabled = false; }
    }));
    const startWatch = button(watchActions, '启动后台监视', () => run(async () => {
      const record = await post(ctx, 'watches', {target: target(), paths: pathList(),
        label: label.value, poll_interval_ms: Number(interval.value)});
      if (!disposed) await refreshWatches(record.watch_id);
    }), 'jz-btn');
    button(watchActions, '暂停显示', event => {
      paused = !paused; event.currentTarget.textContent = paused ? '继续显示' : '暂停显示';
    });
    button(watchActions, '立即采样', () => run(async () => renderTick(await post(ctx, 'watches/poll', {watch_id: watchId()}))));
    button(watchActions, '弹出监控窗 ↗', () => run(async () => {
      const data = await ctx.api('/api/trainer/watches?id=' + encodeURIComponent(watchId()));
      if (!disposed) ctx.openPopout('memory-watch', {watch: data.watch_id, target: data.target});
    }));
    button(watchActions, '关闭监视', () => run(async () => {
      await post(ctx, 'watches/close', {watch_id: watchId()});
      if (!disposed) { watchRows.replaceChildren(); await refreshWatches(''); }
    }), 'jz-danger');
    button(watchControls, '刷新监视组', () => run(() => refreshWatches()));
    const diffPanel = node('section', '', 'jz-card'), diffControls = node('div'); diffPanel.append(node('h2', '多路径基线差分 watch_diff'), diffControls); host.append(diffPanel);
    const diffPaths = node('textarea'); diffPaths.setAttribute('aria-label', '差分路径（每行一个）'); diffPanel.append(diffPaths);
    const delay = field(diffControls, '采样延迟 0–10 秒', 'number', '0'), baseline = field(diffControls, '可选 baseline JSON');
    const diffRows = table(diffPanel, ['path', 'after', 'before', 'delta', 'status']); let diffCurrent = null, diffTarget = '';
    const diffButton = button(diffControls, '执行差分', () => run(async () => {
      const sid = target(), result = await post(ctx, 'watch-diff', {target: sid, paths: diffPaths.value.split(/\r?\n/).map(p => p.trim()).filter(Boolean),
        sample_delay_sec: Number(delay.value), ...(baseline.value ? {baseline: JSON.parse(baseline.value)} : {})});
      if (!disposed && slot.value === sid) {
        if (result.truncated) {
          diffCurrent = null;
          diffRows.replaceChildren();
          throw new Error('差分数据已截断，请缩小读取范围');
        }
        diffCurrent = result.current; diffTarget = sid; diffRows.replaceChildren(...result.changes.map(changeRow));
      }
    }));
    button(diffControls, '将 current 设为新基线', () => run(() => {
      if (!diffCurrent || diffTarget !== target()) throw new Error('请先采样当前目标');
      baseline.value = JSON.stringify(diffCurrent);
    }));
    watchSelect.onchange = () => run(async () => {
      watchRows.replaceChildren();
      if (!watchSelect.value) return;
      const id = watchSelect.value, data = await ctx.api('/api/trainer/watches?id=' + encodeURIComponent(id) + '&include_history=1');
      if (disposed || watchSelect.value !== id) return;
      paths.value = data.paths.join('\n'); ctx.target.set(data.target);
      if (data.history.length) renderTick(data.history.at(-1));
    });
    const describe = async () => {
      const version = targetVersion;
      const data = await ctx.api('/api/trainer/describe?' + new URLSearchParams({target: target(), path: detailPath.value}));
      if (disposed || version !== targetVersion) return;
      raw.textContent = JSON.stringify(data, null, 2); tree.replaceChildren();
      for (const child of data.children || []) button(tree, child.name || child.path, () => run(async () => { detailPath.value = child.path; await describe(); }));
    };
    const describeButton = button(detailControls, '读取路径树', () => run(describe));
    button(detailControls, '发现 JRP / CDP', () => run(async () => {
      const data = await ctx.api('/api/trainer/slots?discover=1');
      if (!disposed) raw.textContent = JSON.stringify(data, null, 2);
    }));
    const offTarget = ctx.target.onChange(value => {
      targetVersion++; readout.hidden = true; readRows.replaceChildren();
      slot.value = ''; currentSlot = undefined;
      connection.hidden = true; tree.replaceChildren(); raw.textContent = '';
      scanRows.replaceChildren(); scanStatus.textContent = ''; limited = false; firstLimit = undefined;
      armToken = ''; activeRules = []; walPreviewTarget = ''; updateArm();
      if (!disposed) run(() => refreshSlots(value));
    });
    const offStream = ctx.subscribeSSE('trainer', (event, type) => {
      if (disposed) return;
      if (type === 'error' || event.kind === 'watch_error') error.textContent = event.error;
      if (event.kind === 'watch_tick') renderTick(event);
      if (event.kind === 'panic') { armToken = ''; activeRules = []; walPreviewTarget = ''; updateArm(); }
      if (event.kind === 'wal_recovered') run(() => refreshWal(slot.value));
      if (event.kind === 'watch_closed') {
        if (event.watch_id === watchSelect.value) { watchSelect.value = ''; watchRows.replaceChildren(); }
        run(() => refreshWatches());
      }
      if (event.kind === 'slot_detached') {
        if (event.slot_id === slot.value) ctx.target.set('');
        run(() => refreshSlots());
      }
    });
    run(async () => { await refreshSlots(); if (!disposed) await refreshWatches(); if (!disposed) await refreshProcesses(); });
    return () => { disposed = true; if (armTimer !== null) clearInterval(armTimer); offStream(); offTarget(); };
  }});

  ctx.registerPopout('memory-watch', {title: 'Memory Watch', mount(ctx, host) {
    const params = new URLSearchParams(location.search), locked = params.get('watch') || '', lockedTarget = params.get('target') || '';
    const controls = node('div', '', 'jz-controls'), select = node('select'), error = node('p', '', 'jz-danger');
    select.setAttribute('aria-label', '监视组'); select.disabled = Boolean(locked); controls.append(select);
    let disposed = false, paused = false, loading = true, generation = 0, pending = [];
    button(controls, '暂停', event => { paused = !paused; event.currentTarget.textContent = paused ? '继续' : '暂停'; });
    const changed = field(controls, '仅看变化项', 'checkbox'), follow = field(controls, '自动滚底', 'checkbox', true);
    const stream = node('div', '', 'jz-memory-scroll jz-memory-stream'); stream.setAttribute('role', 'log');
    const rows = table(stream, ['时间 / 监视组', '路径 / 地址', '当前值', '上次值', 'delta', '趋势']);
    const status = node('span', 'READ-ONLY (inspect_only)', 'jz-badge');
    button(controls, '清屏', () => { rows.replaceChildren(); pending = []; });
    controls.append(status); host.append(controls, error, stream);
    fillWatches(select, [], locked);
    const applyFilter = () => { for (const row of rows.children) row.hidden = changed.checked && row.dataset.changed !== 'true'; };
    changed.onchange = applyFilter;
    const append = event => {
      if (disposed || paused || (select.value && event.watch_id !== select.value && event.kind !== 'slot_detached')
          || (lockedTarget && event.target && event.target !== lockedTarget)) return;
      if (event.kind === 'watch_closed' || (event.kind === 'slot_detached' && (!lockedTarget || event.slot_id === lockedTarget))) {
        status.textContent = '已关闭 · READ-ONLY'; return;
      }
      if (event.kind !== 'watch_tick') return;
      status.textContent = `${event.changed_count} changed · READ-ONLY`;
      for (let index = 0; index < event.changes.length; index++) {
        const change = event.changes[index], key = `${event.watch_id}/${event.sequence}/${index}`;
        if ([...rows.children].some(row => row.dataset.key === key)) continue;
        const row = changeRow(change);
        const stamp = node('td', `${event.ts} / ${event.watch_id}`); row.prepend(stamp);
        row.dataset.key = key; row.dataset.changed = String(change.status !== 'unchanged'); rows.append(row);
        while (rows.children.length > 200) rows.firstElementChild.remove();
      }
      applyFilter();
      if (follow.checked) stream.scrollTop = stream.scrollHeight;
    };
    // Subscribe before history requests; sequence numbers deduplicate their overlap.
    const offStream = ctx.subscribeSSE('trainer', (event, type) => {
      if (disposed) return;
      if (type === 'error') { error.textContent = event.error; return; }
      if (loading) { pending.push(event); if (pending.length > 200) pending.shift(); }
      else append(event);
    });
    const refill = async () => {
      const version = ++generation, id = select.value;
      loading = true; rows.replaceChildren(); error.textContent = '';
      try {
        const data = await ctx.api('/api/trainer/watches');
        if (disposed || version !== generation) return;
        fillWatches(select, data.watches, id);
        const ids = id ? [id] : data.watches.map(r => r.watch_id);
        const histories = await Promise.all(ids.map(wid => ctx.api('/api/trainer/watches?id=' + encodeURIComponent(wid) + '&include_history=1')));
        if (disposed || version !== generation) return;
        histories.flatMap(r => r.history).sort((a, b) => a.ts - b.ts).forEach(append);
        pending.forEach(append);
      } catch (e) { if (!disposed && version === generation) { error.textContent = e.message; pending.forEach(append); } }
      finally { if (!disposed && version === generation) { loading = false; pending = []; } }
    };
    select.onchange = refill;
    refill();
    return () => { disposed = true; pending = []; offStream(); };
  }});
}
