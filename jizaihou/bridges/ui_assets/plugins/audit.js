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
    const titles = ['审计链', '技能', '候选与规则', ...(walEnabled ? ['WAL 记录'] : [])];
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
          error.textContent = e.code === 'readonly_token' ? '当前为只读令牌，恢复操作已锁定' : e.message;
          if (e.code === 'readonly_token') host.querySelectorAll('[data-wal-write]').forEach(el => { el.hidden = true; });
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
    run(check); run(loadRecords); run(loadReceipts); run(loadSkills); run(loadOverview);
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
