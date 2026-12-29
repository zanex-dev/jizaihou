function node(tag, text = '', className = '') {
  const el = document.createElement(tag);
  el.textContent = String(text); el.className = className;
  return el;
}
function button(host, text, action) {
  const el = node('button', text); el.type = 'button'; el.onclick = action; host.append(el); return el;
}
function field(host, title, values) {
  const label = node('label', title), input = node(values ? 'select' : 'input');
  if (values) for (const [value, text] of values) {
    const option = node('option', text); option.value = value; input.append(option);
  }
  label.append(input); host.append(label); return input;
}
function table(host, headers) {
  const el = node('table', '', 'jz-table'), head = node('thead'), row = node('tr'), body = node('tbody');
  for (const title of headers) row.append(node('th', title));
  const scroll = node('div', '', 'jz-audit-scroll');
  head.append(row); el.append(head, body); scroll.append(el); host.append(scroll); return body;
}
function hash(value, run) {
  const host = node('span', '', 'jz-audit-hash');
  host.append(node('code', value ? value.slice(0, 12) : '—'));
  if (value) button(host, '复制', () => run(() => navigator.clipboard.writeText(value)));
  return host;
}
function rawDetails(value, run) {
  const details = node('details'), hashes = new Map();
  const json = JSON.stringify(value, (key, val) => {
    if (typeof val !== 'string') return val;
    if (val && /(?:hash|hmac|sha256)$/.test(key)) { hashes.set(val, key); return val.slice(0, 12); }
    return val.replace(/\b[a-fA-F0-9]{64}\b/g, digest => {
      hashes.set(digest, key); return digest.slice(0, 12);
    });
  }, 2);
  details.append(node('summary', '原始 JSON（参数已脱敏）'), node('pre', json));
  for (const [digest, key] of hashes) {
    const line = node('div', key + ': '); line.append(hash(digest, run)); details.append(line);
  }
  return details;
}
function row(body, values, className = '') {
  const el = node('tr', '', className);
  for (const value of values) {
    const cell = node('td');
    cell.append(value && typeof value === 'object' ? value : node('span', value ?? '—'));
    el.append(cell);
  }
  body.append(el); return el;
}

export function activate(ctx) {
  if (!document.getElementById('jz-audit-css')) {
    const link = document.createElement('link'); link.id = 'jz-audit-css'; link.rel = 'stylesheet';
    link.href = '/plugins/audit.css'; document.head.append(link);
  }
  ctx.registerPanel('audit', {title: 'Audit', order: 40, icon: 'audit', mount(ctx, host) {
    const controller = new AbortController(), options = {signal: controller.signal};
    let disposed = false, brokenAt = null, recordsRequest = 0, receiptsRequest = 0;
    const tabs = node('div', '', 'jz-controls'), error = node('p', '', 'jz-danger');
    error.setAttribute('role', 'alert'); host.append(tabs, error);
    const walEnabled = ctx.manifest?.plugins?.some(p => p.id === 'wal' && p.status === 'active');
    const titles = ['审计链', '技能', '候选与规则', ...(walEnabled ? ['WAL 记录'] : []), '自动备份'];
    const sections = titles.map(title => {
      const section = node('section', '', 'jz-card jz-stack jz-audit-section'); section.setAttribute('aria-label', title);
      host.append(section); return section;
    });
    const tabButtons = sections.map((section, i) => button(tabs, titles[i], () => {
      sections.forEach((s, j) => { s.hidden = i !== j; tabButtons[j].setAttribute('aria-pressed', String(i === j)); });
    }));
    tabButtons[0].onclick();
    const run = async task => {
      if (disposed) return;
      error.textContent = '';
      try { await task(); } catch (e) {
        if (!disposed && e.name !== 'AbortError') {
          error.textContent = e.code === 'readonly_token' ? '当前为只读令牌，写入与恢复操作已锁定' : e.message;
          if (e.code === 'readonly_token') host.querySelectorAll?.('[data-wal-write], [data-backup-write]')?.forEach(el => { el.hidden = true; });
        }
      }
    };
    const chain = sections[0], controls = node('div', '', 'jz-controls'), badge = node('strong', '等待校验', 'jz-badge');
    const verification = node('div'), filters = node('div', '', 'jz-controls');
    chain.append(controls, verification, filters); controls.append(badge);
    const domain = field(filters, '域'), operation = field(filters, '操作');
    const ok = field(filters, '成败', [['', '全部'], ['1', '成功'], ['0', '失败']]);
    const recordBody = table(chain, ['序号 / 时间', '域 / 目标', '操作', '成败', '哈希 / 前序', '详情']);
    const paging = node('div', '', 'jz-controls'), windowNote = node('p', '', 'jz-muted'); chain.append(paging, windowNote);
    const recordPages = [], receiptPages = [];
    const highlight = () => {
      for (const el of recordBody.children) el.classList.toggle('jz-audit-broken', Number(el.dataset.seq) === brokenAt);
    };
    const check = async () => {
      const data = await ctx.api('/api/audit/verify', options);
      if (disposed) return;
      brokenAt = data.broken_at;
      badge.textContent = data.ok ? '🟢 审计链完整' : brokenAt ? `🔴 断于 #${brokenAt}` : '🔴 审计封印不匹配';
      badge.className = 'jz-badge ' + (data.ok ? 'jz-audit-ok' : 'jz-danger');
      verification.replaceChildren(node('p', `${data.reason} · ${data.checked_at}`), rawDetails(data, run));
      highlight();
    };
    button(controls, '立即校验', () => run(check));
    button(controls, '弹出审计流 ↗', () => ctx.openPopout('audit-tail'));
    const loadRecords = async () => {
      const request = ++recordsRequest;
      const query = new URLSearchParams({limit: '50', domain: domain.value, operation: operation.value, ok: ok.value});
      if (!ok.value) query.delete('ok');
      if (recordPages.length) query.set('before', recordPages.at(-1));
      const data = await ctx.api('/api/audit/records?' + query, options);
      if (disposed || request !== recordsRequest) return;
      recordBody.replaceChildren();
      for (const r of data.records) {
        const hashes = node('div'); hashes.append(hash(r.hash, run), hash(r.prev_hash, run));
        const el = row(recordBody, [`#${r.seq} / ${r.ts}`, `${r.domain} / ${r.target}`, r.operation,
          r.ok === null ? '未知' : r.ok ? '成功' : '失败', hashes, rawDetails(r.raw, run)], r.ok === false ? 'jz-danger' : '');
        el.dataset.seq = String(r.seq);
      }
      highlight();
      paging.replaceChildren();
      button(paging, '较新', () => { recordPages.pop(); run(loadRecords); }).disabled = !recordPages.length;
      button(paging, '较旧', () => { recordPages.push(data.next_before); run(loadRecords); }).disabled = !data.has_more;
      windowNote.textContent = `仅对最新 ${data.window_limit} 条做筛选与游标翻页；${data.window_full ? '窗口已满，更早记录不可见' : '已覆盖当前记录'}。`;
    };
    const reset = () => { recordPages.length = 0; run(loadRecords); };
    for (const input of [domain, operation, ok]) input.onchange = reset;
    button(filters, '筛选 / 刷新', reset);
    chain.append(node('h2', '动作回执'));
    const receiptBody = table(chain, ['意图', '域 / 操作', '通道', '结果', '耗时 ms', '错误']);
    const receiptPaging = node('div', '', 'jz-controls'); chain.append(receiptPaging);
    const loadReceipts = async () => {
      const request = ++receiptsRequest;
      const query = new URLSearchParams({limit: '50'});
      if (receiptPages.length) query.set('before', receiptPages.at(-1));
      const data = await ctx.api('/api/audit/receipts?' + query, options);
      if (disposed || request !== receiptsRequest) return;
      receiptBody.replaceChildren(); receiptPaging.replaceChildren();
      if (!data.supported) { receiptPaging.append(node('p', '当前引擎不支持回执读取')); return; }
      for (const r of data.receipts) row(receiptBody, [r.intent_id, `${r.domain} / ${r.operation}`, r.tier,
        r.ok ? '成功' : '失败', r.duration_ms, r.error], r.ok ? '' : 'jz-danger');
      button(receiptPaging, '较新回执', () => { receiptPages.pop(); run(loadReceipts); }).disabled = !receiptPages.length;
      button(receiptPaging, '较旧回执', () => { receiptPages.push(data.next_before); run(loadReceipts); }).disabled = !data.has_more;
      button(receiptPaging, '刷新回执', () => { receiptPages.length = 0; run(loadReceipts); });
      receiptPaging.append(node('span', '仅覆盖最新 500 条回执', 'jz-muted'));
    };
    const skillControls = node('div', '', 'jz-controls'), skillHost = node('div'); sections[1].append(skillControls, skillHost);
    const view = field(skillControls, '视图', [['cards', '卡片'], ['table', '表格']]);
    let skillItems = [];
    const renderSkills = () => {
      skillHost.replaceChildren(); skillHost.className = view.value === 'cards' ? 'jz-audit-cards' : '';
      const body = view.value === 'table' ? table(skillHost, ['名称', '域', '触发式', '启用', '签名', '来源', '编译时间']) : null;
      for (const skill of skillItems) {
        const enabled = node('input'); enabled.type = 'checkbox'; enabled.checked = skill.enabled; enabled.disabled = true;
        enabled.title = '只读：Wave 3E 开放'; enabled.setAttribute('aria-label', '技能启用状态'); enabled.setAttribute('role', 'switch');
        const signature = node('div', skill.signature_valid ? '有效 ' : '无效 ', skill.signature_valid ? '' : 'jz-danger');
        signature.append(hash(skill.seal_hmac, run));
        const values = [skill.name, skill.domain, skill.trigger_pattern, enabled, signature, skill.source, skill.compiled_at || '未知'];
        if (body) row(body, values, skill.signature_valid ? '' : 'jz-audit-broken');
        else {
          const card = node('article', '', 'jz-card' + (skill.signature_valid ? '' : ' jz-audit-broken'));
          card.append(node('h3', skill.name), node('p', `${skill.domain} / ${skill.trigger_pattern}`), enabled, signature,
            node('p', `来源：${skill.source} · 编译时间：${skill.compiled_at || '未知'}`)); skillHost.append(card);
        }
      }
      if (!skillItems.length) skillHost.append(node('p', '暂无技能'));
    };
    view.onchange = renderSkills;
    const loadSkills = async () => {
      const data = await ctx.api('/api/skills/list', options);
      if (disposed) return;
      skillItems = data.skills; renderSkills();
      if (!data.supported) skillHost.append(node('p', '当前编译器不可用'));
    };
    button(skillControls, '刷新技能', () => run(loadSkills));
    const overview = node('div'); sections[2].append(overview);
    const loadOverview = async () => {
      const data = await ctx.api('/api/audit/overview', options);
      if (disposed) return;
      overview.replaceChildren(node('p', `技能 ${data.skill_count} · 规则 ${data.signal_rule_count} · OODA ${data.ooda_loop_count} · 审计 ${data.audit.count} / ${data.audit.ok ? '完整' : '损坏'}`));
      overview.append(node('p', Object.entries(data.candidate_counts).map(([k, v]) => `${k}: ${v}`).join(' · ')));
      overview.append(node('p', `候选计数范围：最新 ${data.candidate_window_limit} 条${data.candidates_window_full ? '（窗口已满）' : ''}；pending_review / validated 计入 staged。`, 'jz-muted'));
      for (const [title, items, keys] of [
        ['候选', data.candidates, ['candidate_id', 'kind', 'status', 'source_kind', 'target_id']],
        ['信号规则', data.signal_rules, ['rule_id', 'domain', 'operation', 'target', 'enabled']],
        ['OODA 循环', data.ooda_loops, ['loop_id', 'session_id', 'target_id']]
      ]) {
        overview.append(node('h2', title)); const body = table(overview, [...keys, '详情']);
        for (const item of items) row(body, [...keys.map(k => item[k]), rawDetails(item, run)]);
      }
    };
    button(sections[2], '刷新候选与规则', () => run(loadOverview));
    let offWalTarget;
    if (walEnabled) {
      const wal = sections[3], controls = node('div', '', 'jz-controls'), note = node('p'); wal.append(controls, note);
      const walTarget = field(controls, '槽位（留空查询全部）'); walTarget.value = ctx.target.get();
      const status = field(controls, '状态', [['all', '全部'], ['pending', 'pending'], ['applied', 'applied'], ['rolled_back', 'rolled_back'], ['rejected', 'rejected']]);
      const records = table(wal, ['路径 / 地址', '原值', '写入值', '来源', '状态', '拒绝原因']);
      const previewRows = table(wal, ['WAL', '路径', '可恢复', '状态', '拒绝原因']);
      let armToken = '', armedTarget = '', expires = 0, previewTarget = '', previewIds = [];
      const loadWal = async () => {
        const selected = walTarget.value, query = new URLSearchParams({status: status.value, limit: '200'});
        if (selected) query.set('target', selected);
        const result = await ctx.api('/api/trainer/wal?' + query, options);
        if (disposed || walTarget.value !== selected) return;
        note.textContent = `未恢复写入 ${result.pending_count} · 查询最近 ${result.window_limit} 条${result.window_full ? '（窗口已满）' : ''}`;
        records.replaceChildren();
        for (const item of result.records) row(records, [item.path, JSON.stringify(item.before), JSON.stringify(item.after), item.source, item.status, item.rejected_reason]);
      };
      button(controls, '查询 WAL', () => run(loadWal));
      if (ctx.manifest.auth_role !== 'read_only' && !ctx.manifest.read_only
          && ctx.manifest.plugins.some(p => p.id === 'trainer_write' && p.status === 'active')) {
        const recovery = node('div', '', 'jz-controls'); recovery.dataset.walWrite = 'true'; wal.append(recovery);
        const postRecovery = body => ctx.api('/api/trainer/write/recover', {method: 'POST',
          headers: {'Content-Type': 'application/json', 'X-Jizai-Arm': armToken}, body: JSON.stringify(body)});
        const renderPreview = result => {
          previewRows.replaceChildren();
          for (const item of result.results) row(previewRows, [item.wal_id, item.path, item.eligible, item.status, item.reason]);
        };
        button(recovery, '预览恢复', () => run(async () => {
          const selected = walTarget.value;
          const result = await postRecovery({target: selected, dry_run: true});
          if (disposed || walTarget.value !== selected) return;
          previewTarget = selected; previewIds = result.results.map(item => item.wal_id); renderPreview(result);
        }));
        button(recovery, '布防恢复 60s', () => run(async () => {
          const selected = walTarget.value;
          const result = await ctx.api('/api/trainer/write/arm', {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({target: selected})});
          if (disposed || walTarget.value !== selected) return;
          armToken = result.arm_token; armedTarget = selected; expires = Date.now() + result.expires_in * 1000;
          note.textContent = '当前槽位已布防恢复 60s；请先预览再执行';
        }));
        button(recovery, '执行恢复', () => run(async () => {
          const selected = walTarget.value;
          if (!armToken || armedTarget !== selected || Date.now() >= expires || previewTarget !== selected || !previewIds.length) throw new Error('请先对当前槽位预览并布防');
          if (!window.confirm('确认按预览恢复当前槽位原值？')) return;
          const result = await postRecovery({target: selected, wal_ids: previewIds, dry_run: false});
          if (disposed || walTarget.value !== selected) return;
          renderPreview(result); previewTarget = ''; await loadWal();
        }));
      }
      offWalTarget = ctx.target.onChange(selected => {
        armToken = ''; previewTarget = ''; walTarget.value = selected; run(loadWal);
      });
      walTarget.onchange = () => { armToken = ''; previewTarget = ''; run(loadWal); };
      run(loadWal);
    }
    const backup = sections.at(-1);
    const canWriteBackup = ctx.manifest?.auth_role !== 'read_only' && !ctx.manifest?.read_only;
    const healthBar = node('div', '', 'jz-audit-health-bar');
    const healthBadge = node('strong', '⚪ 自健康指标等待加载', 'jz-badge jz-audit-health-badge');
    const healthMetrics = node('span', '', 'jz-muted jz-audit-health-metrics');
    const healthWarnings = node('p', '', 'jz-danger jz-audit-backup-note');
    healthWarnings.hidden = true;
    healthBar.append(healthBadge, healthMetrics, healthWarnings);
    const backupHeader = node('div', '', 'jz-controls');
    const backupBadge = node('strong', '⚪ 自动备份已关闭（默认）', 'jz-badge');
    backupHeader.append(backupBadge);
    const backupSummary = node('p', '', 'jz-muted jz-audit-backup-note');
    const backupForm = node('div', '', 'jz-controls jz-audit-backup-form');
    const backupEnabled = field(backupForm, '启用自动备份');
    backupEnabled.type = 'checkbox'; backupEnabled.setAttribute('role', 'switch');
    const backupCorpus = field(backupForm, '包含脱敏信号语料');
    backupCorpus.type = 'checkbox'; backupCorpus.setAttribute('role', 'switch');
    const backupOnClose = field(backupForm, '关闭时自动备份');
    backupOnClose.type = 'checkbox'; backupOnClose.checked = true; backupOnClose.setAttribute('role', 'switch');
    const backupMaxSnaps = field(backupForm, '保留份数');
    backupMaxSnaps.type = 'number'; backupMaxSnaps.value = '10';
    const backupMaxMb = field(backupForm, '最大占用 MB');
    backupMaxMb.type = 'number'; backupMaxMb.value = '128';
    const backupMinInterval = field(backupForm, '最小间隔秒');
    backupMinInterval.type = 'number'; backupMinInterval.value = '1800';
    const backupAuditDelta = field(backupForm, '审计增量阈值');
    backupAuditDelta.type = 'number'; backupAuditDelta.value = '20';
    const backupInputs = [backupEnabled, backupCorpus, backupOnClose, backupMaxSnaps, backupMaxMb, backupMinInterval, backupAuditDelta];
    if (!canWriteBackup) backupInputs.forEach(input => { input.disabled = true; });
    const backupVerifyOut = node('div');
    const backupNote = node('p', '', 'jz-muted jz-audit-backup-note');
    backup.append(healthBar, backupHeader, backupSummary, backupForm, backupNote, backupVerifyOut);
    const backupBody = table(backup, ['快照 ID / 时间', '触发原因', '大小', '审计条目', '语料', 'DB SHA-256', '操作']);
    const formatBytes = bytes => {
      const n = Number(bytes || 0);
      if (n >= 1024 * 1024) return (n / (1024 * 1024)).toFixed(2) + ' MB';
      if (n >= 1024) return (n / 1024).toFixed(1) + ' KB';
      return n + ' B';
    };
    const renderHealth = health => {
      if (!health || typeof health !== 'object') {
        healthBadge.textContent = '⚪ 自健康指标暂不可用';
        healthBadge.className = 'jz-badge jz-audit-health-badge';
        healthMetrics.textContent = '';
        healthWarnings.hidden = true;
        healthWarnings.textContent = '';
        return;
      }
      const warnList = Array.isArray(health.warnings) ? health.warnings : [];
      const hasWarn = Boolean(health.wal_warning) || warnList.length > 0 || health.status === 'warn';
      healthBadge.textContent = hasWarn ? '🟠 运行健康告警' : '🟢 运行健康';
      healthBadge.className = 'jz-badge jz-audit-health-badge ' + (hasWarn ? 'jz-danger' : 'jz-audit-ok');
      const rssText = health.rss_bytes != null ? formatBytes(health.rss_bytes) : '不可用';
      const walText = formatBytes(health.wal_bytes) + (health.wal_warning ? '（建议 checkpoint）' : '');
      const sessionsText = typeof health.active_sessions === 'number'
        ? String(health.active_sessions)
        : (health.active_sessions && typeof health.active_sessions === 'object'
          ? JSON.stringify(health.active_sessions) : '0');
      healthMetrics.textContent = `PID ${health.pid ?? '—'} · 内存 ${rssText} · 线程 ${health.thread_count ?? '—'} · DB ${formatBytes(health.db_bytes)} · WAL ${walText} · 会话 ${sessionsText}`;
      healthMetrics.className = health.wal_warning ? 'jz-danger jz-audit-health-metrics' : 'jz-muted jz-audit-health-metrics';
      healthWarnings.hidden = !warnList.length;
      healthWarnings.textContent = warnList.length ? '告警：' + warnList.join('；') : '';
    };
    const parseIntInput = (input, label, minVal) => {
      const raw = String(input.value).trim();
      if (!/^[0-9]+$/.test(raw)) throw new Error(`${label} 必须为整数`);
      const num = Number.parseInt(raw, 10);
      if (!Number.isSafeInteger(num) || num < minVal) throw new Error(`${label} 不能小于 ${minVal}`);
      return num;
    };
    const parseFloatInput = (input, label, minVal) => {
      const raw = String(input.value).trim();
      const num = Number(raw);
      if (!raw || !Number.isFinite(num) || num < minVal) throw new Error(`${label} 不能小于 ${minVal}`);
      return num;
    };
    const verifySnapshot = async snapshotId => {
      const report = await ctx.api('/api/audit/backup/verify', {
        ...options,
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({snapshot_id: snapshotId}),
      });
      if (disposed) return;
      const badgeEl = node('strong', report.ok ? `🟢 快照完整 · ${report.snapshot_id}` : `🔴 快照校验失败 · ${report.snapshot_id}`,
        'jz-badge ' + (report.ok ? 'jz-audit-ok' : 'jz-danger'));
      const summaryText = report.ok
        ? `DB SHA-256 与审计链（${report.audit_count} 条）校验通过${report.corpus_included ? ` · 语料 ${report.corpus_file_count} 份` : ''}`
        : `异常：${(report.errors || [report.audit_detail || '校验未通过']).join('；')}`;
      backupVerifyOut.replaceChildren(badgeEl, node('p', summaryText), rawDetails(report, run));
    };
    const applyRestoreSnapshot = async snapshotId => {
      if (typeof window !== 'undefined' && typeof window.confirm === 'function'
          && !window.confirm(`确认将快照 ${snapshotId} 覆盖还原到当前活库？（系统将先自动生成 pre_restore 留底快照）`)) {
        return;
      }
      backupNote.textContent = `正在留底并还原快照 ${snapshotId}...`;
      const res = await ctx.api('/api/audit/backup/restore', {
        ...options,
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({snapshot_id: snapshotId, dry_run: false}),
      });
      if (disposed) return;
      const badgeEl = node('strong', `🟢 还原完成 · ${res.snapshot_id}`, 'jz-badge jz-audit-ok');
      const preText = res.pre_restore_snapshot_id ? `已自动留底 ${res.pre_restore_snapshot_id}` : (res.pre_restore_warning || '无留底快照');
      backupVerifyOut.replaceChildren(
        badgeEl,
        node('p', `活库已替换并完成审计链复验（${res.post_verify_ok ? '通过' : '失败'}）· ${preText}`),
        rawDetails(res, run),
      );
      if (res && res.status) renderBackup({...res.status, snapshots: res.snapshots || [], self_health: res.self_health});
      backupNote.textContent = `快照 ${res.snapshot_id} 还原完成并记录审计事件`;
      await Promise.all([check(), loadRecords()]);
    };
    const preflightRestoreSnapshot = async snapshotId => {
      const plan = await ctx.api('/api/audit/backup/restore', {
        ...options,
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({snapshot_id: snapshotId, dry_run: true}),
      });
      if (disposed) return;
      const badgeEl = node('strong', `🟢 预检还原通过（零写盘）· ${plan.snapshot_id}`, 'jz-badge jz-audit-ok');
      const src = plan.source_snapshot || {};
      const detailText = `目标库：${plan.target_db_path || '—'} · 源审计 ${src.audit_count ?? 0} 条 · `
        + `${plan.will_create_pre_restore_snapshot ? '实还前自动生成 pre_restore 留底快照' : '当前活库已关闭不生成留底'}`;
      const controlsBar = node('div', '', 'jz-controls');
      if (canWriteBackup) {
        const applyBtn = button(controlsBar, '确认执行还原', () => run(() => applyRestoreSnapshot(snapshotId)));
        applyBtn.dataset.backupWrite = 'true';
      }
      backupVerifyOut.replaceChildren(badgeEl, node('p', detailText), controlsBar, rawDetails(plan, run));
    };
    const renderBackup = data => {
      if (data && Object.prototype.hasOwnProperty.call(data, 'self_health')) {
        renderHealth(data.self_health);
      } else {
        renderHealth(null);
      }
      const policy = data && typeof data.policy === 'object' && data.policy ? data.policy : {};
      const enabled = Boolean(data?.enabled ?? policy.enabled);
      const snapshots = Array.isArray(data?.snapshots) ? data.snapshots : [];
      backupBadge.textContent = enabled ? '🟢 自动备份已启用' : '⚪ 自动备份已关闭（默认）';
      backupBadge.className = 'jz-badge ' + (enabled ? 'jz-audit-ok' : '');
      backupEnabled.checked = enabled;
      backupCorpus.checked = Boolean(policy.include_signal_corpus);
      backupOnClose.checked = policy.backup_on_close !== false;
      backupMaxSnaps.value = String(policy.max_snapshots ?? 10);
      backupMaxMb.value = String(policy.max_total_mb ?? 128);
      backupMinInterval.value = String(policy.min_interval_sec ?? 1800);
      backupAuditDelta.value = String(policy.audit_delta_threshold ?? 20);
      const count = Number(data?.snapshot_count ?? snapshots.length);
      const totalMb = Number(data?.total_mb ?? 0);
      const lastInfo = data?.last_backup_at ? `${data.last_backup_at}${data.last_reason ? ' (' + data.last_reason + ')' : ''}` : '暂无';
      backupSummary.textContent = `快照 ${count} 份 · 总占用 ${totalMb.toFixed(2)} MB · 最近备份：${lastInfo}${data?.last_error ? ' · 最近异常：' + data.last_error : ''}`;
      if (!canWriteBackup) backupNote.textContent = '只读令牌模式：仅支持查看备份状态、健康指标与一键验链。';
      backupBody.replaceChildren();
      if (!snapshots.length) {
        row(backupBody, ['暂无备份快照', '默认关闭不主动写盘', '0 B', '0', '不含', '—', '—']);
        return;
      }
      for (const snap of snapshots) {
        const actionCell = node('div', '', 'jz-controls');
        button(actionCell, '一键验链', () => run(() => verifySnapshot(snap.snapshot_id)));
        if (canWriteBackup) {
          const restoreBtn = button(actionCell, '预检还原', () => run(() => preflightRestoreSnapshot(snap.snapshot_id)));
          restoreBtn.dataset.backupWrite = 'true';
        }
        row(backupBody, [
          `${snap.snapshot_id} / ${snap.created_at || '—'}`,
          snap.reason || 'unknown',
          formatBytes(snap.size_bytes),
          `${snap.audit_count ?? 0} (${snap.audit_verified ? '已验链' : '未验'})`,
          snap.corpus_included ? `含 ${snap.corpus_file_count ?? 0} 份` : '不含',
          hash(snap.db_sha256, run),
          actionCell,
        ], snap.manifest_valid === false ? 'jz-audit-broken' : '');
      }
    };
    const loadBackup = async () => {
      const data = await ctx.api('/api/audit/backup/status', options);
      if (disposed) return;
      renderBackup(data);
    };
    button(backupHeader, '刷新备份状态', () => run(loadBackup));
    if (canWriteBackup) {
      const runNowBtn = button(backupHeader, '立即备份', () => run(async () => {
        backupNote.textContent = '正在创建原子热快照并验链...';
        const res = await ctx.api('/api/audit/backup/run', {
          ...options,
          method: 'POST',
          headers: {'Content-Type': 'application/json'},
          body: JSON.stringify({reason: 'manual_ui', verify_audit: true}),
        });
        if (disposed) return;
        const merged = res && res.status ? {...res.status, snapshots: res.snapshots || [], self_health: res.self_health} : res;
        renderBackup(merged);
        backupNote.textContent = `已完成快照 ${res?.snapshot?.snapshot_id || ''}（审计链已验证）`;
      }));
      runNowBtn.dataset.backupWrite = 'true';
      const saveBtn = button(backupForm, '保存备份配置', () => run(async () => {
        const payload = {
          enabled: Boolean(backupEnabled.checked),
          include_signal_corpus: Boolean(backupCorpus.checked),
          backup_on_close: Boolean(backupOnClose.checked),
          max_snapshots: parseIntInput(backupMaxSnaps, '保留份数', 1),
          max_total_mb: parseIntInput(backupMaxMb, '最大占用 MB', 1),
          min_interval_sec: parseFloatInput(backupMinInterval, '最小间隔秒', 0),
          audit_delta_threshold: parseIntInput(backupAuditDelta, '审计增量阈值', 1),
        };
        const res = await ctx.api('/api/audit/backup/config', {
          ...options,
          method: 'POST',
          headers: {'Content-Type': 'application/json'},
          body: JSON.stringify(payload),
        });
        if (disposed) return;
        renderBackup(res);
        backupNote.textContent = payload.enabled ? '自动备份配置已保存并启用' : '自动备份配置已保存（当前关闭）';
      }));
      saveBtn.dataset.backupWrite = 'true';
    }
    run(check); run(loadRecords); run(loadReceipts); run(loadSkills); run(loadOverview); run(loadBackup);
    return () => { disposed = true; offWalTarget?.(); controller.abort(); host.replaceChildren(); };
  }});

  ctx.registerPopout('audit-tail', {title: 'Audit Tail', mount(ctx, host) {
    const controller = new AbortController();
    let disposed = false, paused = false, busy = false, after = null, generation = 0;
    const controls = node('div', '', 'jz-controls'), error = node('p', '', 'jz-danger'), stream = node('div', '', 'jz-log-stream');
    error.setAttribute('role', 'alert'); stream.setAttribute('role', 'log'); host.append(controls, error, stream);
    button(controls, '暂停', event => { paused = !paused; event.currentTarget.textContent = paused ? '继续' : '暂停'; });
    button(controls, '清屏', () => { generation++; stream.replaceChildren(); });
    const failures = field(controls, '仅看失败'); failures.type = 'checkbox';
    const filter = () => { for (const el of stream.children) el.hidden = failures.checked && el.dataset.failed !== 'true'; };
    failures.onchange = filter;
    const run = async task => {
      try { await task(); } catch (e) { if (!disposed && e.name !== 'AbortError') error.textContent = e.message; }
    };
    const poll = async () => {
      if (disposed || paused || busy || document.hidden) return;
      busy = true;
      const current = generation;
      try {
        const query = new URLSearchParams({limit: '200'});
        if (after !== null) query.set('after', String(after));
        const data = await ctx.api('/api/audit/records?' + query, {signal: controller.signal});
        if (disposed || paused || document.hidden) return;
        after = data.next_after ?? after;
        if (current !== generation) return;
        error.textContent = data.gap ? '超过最新 500 条读取窗口，部分记录不可见。' : '';
        for (const r of [...data.records].reverse()) {
          const el = node('div', `#${r.seq} / ${r.ts} / ${r.domain} / ${r.operation} / ${r.ok === null ? '未知' : r.ok ? '成功' : '失败'} `,
            r.ok === false ? 'jz-danger' : '');
          el.dataset.failed = String(r.ok === false); el.append(hash(r.hash, run)); stream.append(el);
        }
        while (stream.children.length > 200) stream.firstElementChild.remove();
        filter(); stream.scrollTop = stream.scrollHeight;
      } finally { busy = false; }
    };
    run(poll);
    const timer = setInterval(() => run(poll), 2000);
    return () => { disposed = true; controller.abort(); clearInterval(timer); host.replaceChildren(); };
  }});
}
