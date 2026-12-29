function node(tag, text = '', className = '') {
  const el = document.createElement(tag);
  el.textContent = text;
  el.className = className;
  return el;
}
function button(host, text, action) {
  const el = node('button', text);
  el.onclick = action;
  host.append(el);
  return el;
}
function field(host, title, type = 'text', value = '') {
  const label = node('label', title), input = node('input');
  input.type = type;
  if (type === 'checkbox') input.checked = value === true;
  else input.value = value;
  label.append(input);
  host.append(label);
  return input;
}
function stylesheet() {
  if (document.getElementById('jz-observe-css')) return;
  const link = document.createElement('link');
  link.id = 'jz-observe-css';
  link.rel = 'stylesheet';
  link.href = '/plugins/observe.css';
  document.head.append(link);
}
const snapshot = (ctx, hwnd, query = '') => ctx.api('/api/observe/snapshot', {
  method: 'POST', headers: {'Content-Type': 'application/json'},
  body: JSON.stringify({hwnd, query, max_nodes: 2000})
});
const roots = fact => Array.isArray(fact.tree) ? fact.tree : fact.tree ? [fact.tree] : fact.nodes || [];
const keyFor = (item, path) => `${path.split('/').slice(0, -1).join('/')}/${item.node_id ?? item.automation_id ?? item.AutomationId ?? path}`;
const toggleLabels = {on: '开', off: '关', indeterminate: '不确定'};
const labelFor = item => [item.role ?? item.ControlType ?? '—', item.name ?? item.Name ?? '',
  ...(item.toggle_state ? [toggleLabels[item.toggle_state]] : []),
  item.automation_id ?? item.AutomationId ?? '—', JSON.stringify(item.rect ?? item.BoundingRectangle ?? [])].join(' · ');

function renderTree(host, fact, {query = '', hitsOnly = false, changes = new Map(), onlyChanges = false, actions = null} = {}) {
  host.replaceChildren();
  if (!fact.ok) { host.append(node('p', fact.error || '暂无快照', 'jz-danger')); return; }
  if (fact.truncated) {
    const reasons = {collection_max_depth: '采集深度达到上限', collection_max_nodes: '采集节点数达到上限',
      collection_timeout: '采集超时', max_nodes: '返回节点数达到上限', web_max_depth: '显示层数达到上限'};
    host.append(node('p', (reasons[fact.truncation_reason] || '上游采集不完整') + '，这里只显示部分快照。', 'jz-muted'));
  }
  if (query.trim() && query === fact.snapshotQuery && Number.isInteger(fact.matched_count)) {
    host.append(node('p', `采集结果中命中 ${fact.matched_count} 个节点。`, 'jz-muted'));
  }
  if (!fact.tree) host.append(node('small', '引擎返回扁平节点，未提供父子关系。'));
  const q = query.trim().toLowerCase();
  const tokens = q.split(/\s+/);
  function branch(item, path) {
    const key = keyFor(item, path), label = labelFor(item);
    const children = (item.children || []).map((child, i) => branch(child, `${path}/${i}`));
    const fields = [item.name ?? item.Name, item.role ?? item.ControlType, item.node_id, item.value];
    const hit = !q || children.some(child => child.hit) || fields.some(field =>
      typeof field === 'string' && tokens.some(word => field.toLowerCase().includes(word))) ||
      (fact.tree && label.toLowerCase().includes(q));
    const changed = changes.has(key) || children.some(child => child.changed);
    const details = node('details', '', 'observe-node ' + (changes.get(key) || ''));
    details.append(node('summary', label));
    if (actions) { const row = actions(item); if (row) details.append(row); }
    for (const child of children) if (child.el) details.append(child.el);
    details.open = hitsOnly ? Boolean(q && hit) : true;
    return {el: (q && !hit) || (onlyChanges && !changed) ? null : details, hit, changed};
  }
  roots(fact).forEach((item, i) => {
    const result = branch(item, String(i));
    if (result.el) host.append(result.el);
  });
}
function flatten(fact) {
  const result = new Map();
  function visit(items, path = '') {
    items.forEach((item, i) => {
      const position = `${path}/${i}`;
      result.set(keyFor(item, position.slice(1)), labelFor(item));
      visit(item.children || [], position);
    });
  }
  visit(roots(fact));
  return result;
}

export function activate(ctx) {
  ctx.registerPanel('observe', {title: 'Observe', order: 25, icon: '察', mount(ctx, host) {
    stylesheet();
    host.className = 'observe';
    const controls = node('div', '', 'jz-controls');
    const search = field(controls, '搜索窗口 / 进程 / PID'), visible = field(controls, '仅可见', 'checkbox', true);
    const auto = field(controls, '自动刷新（3s）', 'checkbox', true);
    const error = node('p', '', 'jz-danger'), focus = node('p', '前台窗口：等待刷新', 'jz-muted');
    const split = node('div', '', 'observe-split'), list = node('div', '', 'observe-windows jz-card');
    const inspector = node('section', '', 'jz-card'), tools = node('div', '', 'jz-controls');
    const query = field(tools, 'UIA query'), hitsOnly = field(tools, '仅展开命中路径', 'checkbox', true);
    const title = node('h2', '选择窗口'), tree = node('div', '', 'observe-tree');
    const extra = node('details'), cdpTools = node('div', '', 'jz-controls');
    const ports = field(cdpTools, 'CDP 端口', 'text', '9222,9229');
    const table = node('table', '', 'jz-table'), head = node('tr'), body = node('tbody');
    for (const value of ['ID', '类型', '标题', 'URL', '回环调试端点']) head.append(node('th', value));
    const thead = node('thead');
    thead.append(head);
    table.append(thead, body);
    const rawDetails = node('details'), raw = node('pre');
    rawDetails.append(node('summary', '原始 JSON（已脱敏）'), raw);
    const diagnostics = node('p', '', 'jz-danger'); diagnostics.setAttribute('role', 'status');
    extra.append(node('summary', 'CDP 目标与 JSON'), cdpTools, diagnostics, table, rawDetails);
    inspector.append(title, tools, tree);
    split.append(list, inspector);
    host.append(controls, error, focus, split, extra);
    let closed = false, busy = false, cdpBusy = false, selected = null, current = null, version = 0;
    const admin = ctx.manifest?.auth_role === 'admin' && !ctx.manifest.read_only;
    let armToken = '', armScope = '', expires = 0;
    const actionResult = node('pre'), armStatus = node('p', '未布防');
    const armed = scope => admin && armToken && armScope === scope && Date.now() < expires;
    const draw = () => { if (current) renderTree(tree, current, {query: query.value, hitsOnly: hitsOnly.checked, actions: nodeActions}); };
    const clearArm = () => { armToken = ''; armScope = ''; expires = 0; armStatus.textContent = '未布防'; draw(); };
    const run = async fn => { try { error.textContent = ''; await fn(); } catch (err) { if (!closed) error.textContent = err.message; } };
    const write = async (action, body) => {
      if (!armed(action)) throw new Error('请先布防对应操作（60 秒内单次有效）');
      const token = armToken; clearArm();
      const result = await ctx.api('/api/observe/' + action, {method: 'POST', headers: {'Content-Type': 'application/json', 'X-Jizai-Arm': token}, body: JSON.stringify(body)});
      if (!closed) actionResult.textContent = JSON.stringify(result, null, 2);
      if (action === 'uia-act' && typeof body.value === 'boolean' && selected === body.hwnd) await inspect();
    };
    function nodeActions(item) {
      if (!armed('uia-act') || item.is_password || item.toggle_state === 'indeterminate' || !(item.node_id || item.name)) return null;
      const toggle = item.toggle_state === 'on' || item.toggle_state === 'off';
      const row = node('details', '', 'observe-actions'); row.append(node('summary', toggle ? '设置开关' : 'Invoke / Set Value'));
      const operation = node('select'); operation.setAttribute('aria-label', 'UIA 操作');
      const choices = toggle ? ['on', 'off'] : ['invoke', 'set_value'];
      for (const key of choices) {
        const option = node('option', toggle ? '设为' + toggleLabels[key] : key);
        option.value = key; operation.append(option);
      }
      operation.value = toggle ? item.toggle_state : 'invoke'; row.append(operation);
      const value = toggle ? null : field(row, 'Value（Set Value）'), confirm = field(row, '手输 uia:操作:HWND 确认');
      const action = () => toggle ? 'set_value' : operation.value;
      button(row, '填入 UIA 确认内容', () => { confirm.value = `uia:${action()}:${selected}`; });
      operation.onchange = () => { confirm.value = ''; };
      button(row, '执行 UIA 单步', () => run(() => {
        const op = action(), expected = `uia:${op}:${selected}`;
        if (confirm.value !== expected) throw new Error('确认内容必须为：' + expected);
        const body = {hwnd: selected, operation: op, confirm: confirm.value,
          ...(item.node_id ? {node_id: item.node_id} : {query: item.name})};
        if (op === 'set_value') body.value = toggle ? operation.value === 'on' : value.value;
        return write('uia-act', body);
      }));
      return row;
    }
    if (admin) {
      const arming = node('section', '', 'jz-card'); arming.append(node('h2', '观察面板操作布防'), armStatus);
      for (const scope of ['uia-act', 'com-probe']) button(arming, scope + ' 布防 60 秒', () => run(async () => {
        clearArm();
        const result = await ctx.api('/api/observe/arm', {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({scope_key: scope})});
        if (closed) return;
        armToken = result.arm_token; armScope = scope; expires = Date.now() + result.expires_in * 1000;
        armStatus.textContent = scope + ' 已布防（单次）'; auto.checked = false; draw();
      }));
      button(arming, '撤防', () => run(async () => { clearArm(); await ctx.api('/api/observe/arm', {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({scope_key: 'disarm'})}); }));
      const com = node('section', '', 'jz-card'); com.append(node('h2', 'COM 对象探测（COM Probe）'), node('p', 'get / describe / inspect 读取指定属性；invoke / set 执行动作。对象仍受 COM 白名单约束。'));
      const prog = field(com, 'ProgID', 'text', 'Excel.Application'), member = field(com, 'Member', 'text', 'Version'), action = node('select');
      action.setAttribute('aria-label', 'COM 动作');
      for (const verb of ['get', 'describe', 'inspect', 'invoke', 'set']) { const option = node('option', verb); option.value = verb; action.append(option); }
      action.value = 'get'; com.append(action);
      const args = field(com, 'Args（JSON 数组）', 'text', '[]'), value = field(com, 'Value（JSON）', 'text', 'null');
      const confirm = field(com, '手输 com:动作:ProgID:Member 确认');
      const reset = () => { confirm.value = ''; }; action.onchange = reset; prog.oninput = reset; member.oninput = reset;
      button(com, '填入 COM 确认内容', () => { confirm.value = `com:${action.value}:${prog.value}:${member.value}`; });
      button(com, '执行 COM 探测', () => run(() => {
        const expected = `com:${action.value}:${prog.value}:${member.value}`;
        if (confirm.value !== expected) throw new Error('确认内容必须为：' + expected);
        return write('com-probe', {prog_id: prog.value, member: member.value, action: action.value, args: JSON.parse(args.value), value: JSON.parse(value.value), confirm: confirm.value});
      }));
      host.append(arming, com, actionResult);
    }
    async function inspect() {
      if (closed || document.hidden || selected === null) return;
      const request = ++version, hwnd = selected, q = query.value;
      try {
        const fact = await snapshot(ctx, hwnd, q);
        if (closed || document.hidden || request !== version || hwnd !== selected || q !== query.value) return;
        current = {...fact, snapshotQuery: q};
        raw.textContent = JSON.stringify(fact, null, 2);
        error.textContent = '';
        draw();
      } catch (err) { if (!closed && request === version) error.textContent = err.message; }
    }
    async function refresh() {
      if (closed || document.hidden || busy) return;
      busy = true;
      const params = new URLSearchParams({q: search.value, limit: '300', visible_only: visible.checked ? '1' : '0'});
      try {
        const [fact, foreground] = await Promise.all([ctx.api('/api/observe/windows?' + params), ctx.api('/api/observe/focus')]);
        if (closed || document.hidden || params.get('q') !== search.value || params.get('visible_only') !== (visible.checked ? '1' : '0')) return;
        error.textContent = '';
        focus.textContent = foreground.supported ? `前台窗口：${foreground.window?.title || '无'} · ${foreground.window?.hwnd || ''}` : '前台窗口：不支持';
        list.replaceChildren();
        if (!fact.platform_supported) list.append(node('p', '当前平台不支持窗口观察。'));
        else if (!fact.windows.length) list.append(node('p', '没有匹配窗口。'));
        for (const item of fact.windows) {
          const hung = item.hung || item.is_hung || item.responsive === false || item.is_responsive === false || item.advisory?.hung;
          const state = hung ? 'hung' : item.is_foreground ? 'foreground' : 'normal';
          const entry = button(list, '', () => {
            clearArm();
            selected = item.hwnd;
            current = null;
            title.textContent = `${item.title} · HWND ${selected}`;
            for (const row of list.children) row.setAttribute('aria-pressed', String(row === entry));
            tree.replaceChildren();
            inspect();
          });
          entry.className = 'observe-window';
          entry.append(node('span', hung ? '无响应' : item.is_foreground ? '前台' : '正常', 'observe-health observe-' + state),
            node('span', `${item.title} · ${item.process_name || ''} · PID ${item.pid} · HWND ${item.hwnd}`));
          entry.setAttribute('aria-pressed', String(item.hwnd === selected));
        }
        if (selected !== null && !fact.windows.some(item => item.hwnd === selected)) {
          selected = null; current = null; version++;
          title.textContent = '所选窗口已不在列表中'; tree.replaceChildren(); raw.textContent = '';
        }
        await inspect();
      } catch (err) { if (!closed) error.textContent = err.message; }
      finally { busy = false; }
    }
    button(controls, '刷新', refresh);
    button(tools, '读取 UIA', inspect);
    button(tools, '弹出 Window Inspector ↗', () => { if (selected !== null) ctx.openPopout('window-inspector', {hwnd: selected}); });
    button(cdpTools, '发现 CDP 目标', async () => {
      if (closed || document.hidden || cdpBusy) return;
      cdpBusy = true;
      try {
        const fact = await ctx.api('/api/observe/cdp?' + new URLSearchParams({ports: ports.value, timeout: '0.5'}));
        if (closed || document.hidden) return;
        body.replaceChildren();
        for (const item of fact.targets) {
          const row = node('tr');
          for (const value of [item.id, item.type, item.title, item.url, (item.has_websocket_debugger_url ? '有' : '无') + (item.discovery ? ' · ' + item.discovery : '')]) row.append(node('td', value));
          body.append(row);
        }
        raw.textContent = JSON.stringify(fact, null, 2);
        diagnostics.textContent = (fact.diagnostics || []).map(item => `${item.reason_code || ''} · ${item.host_hint || ''}`).join('\n');
        error.textContent = '';
      } catch (err) { if (!closed) error.textContent = err.message; }
      finally { cdpBusy = false; }
    });
    search.oninput = refresh; visible.onchange = refresh;
    query.maxLength = search.maxLength = 200;
    query.oninput = draw; hitsOnly.onchange = draw;
    const timer = setInterval(() => { if (armToken && Date.now() >= expires) clearArm(); if (auto.checked) refresh(); }, 3000);
    refresh();
    return () => { closed = true; version++; clearInterval(timer); armToken = ''; armScope = ''; expires = 0; };
  }});

  ctx.registerPopout('window-inspector', {title: 'Window Inspector', mount(ctx, host) {
    stylesheet();
    host.className = 'observe';
    const params = new URLSearchParams(location.search), hwnd = Number(params.get('hwnd'));
    const controls = node('div', '', 'jz-controls'), interval = node('select');
    interval.setAttribute('aria-label', '刷新间隔');
    for (const seconds of [1, 2, 5]) {
      const option = node('option', `${seconds}s`);
      option.value = String(seconds * 1000); interval.append(option);
    }
    interval.value = '2000';
    controls.append(node('strong', `HWND ${hwnd}`), interval);
    const onlyChanges = field(controls, '仅看变化', 'checkbox');
    const error = node('p', '', 'jz-danger'), tree = node('div', '', 'observe-tree');
    const stream = node('div', '', 'observe-history');
    host.append(controls, error, tree, node('h2', '变化记录（最多 200 条）'), stream);
    let closed = false, paused = false, busy = false, previous = null, current = null, changes = new Map(), epoch = 0;
    const draw = () => { if (current) renderTree(tree, current, {changes, onlyChanges: onlyChanges.checked}); };
    async function refresh() {
      if (closed || paused || busy || document.hidden) return;
      if (!Number.isSafeInteger(hwnd) || hwnd <= 0) { error.textContent = '无效 HWND'; return; }
      busy = true;
      const request = epoch;
      try {
        const fact = await snapshot(ctx, hwnd);
        if (closed || paused || document.hidden || request !== epoch) return;
        current = fact; changes = new Map();
        if (fact.ok) {
          const next = flatten(fact);
          const record = (kind, text) => {
            stream.append(node('div', `${new Date().toLocaleTimeString()} · ${text}`, kind));
            while (stream.children.length > 200) stream.firstElementChild.remove();
          };
          if (previous) {
            for (const [key, label] of next) {
              if (!previous.has(key)) { changes.set(key, 'observe-added'); record('observe-added', `新增 · ${label}`); }
              else if (previous.get(key) !== label) { changes.set(key, 'observe-changed'); record('observe-changed', `改名 / 属性变化 · ${previous.get(key)} → ${label}`); }
            }
            // A truncated sample cannot establish that a previously seen node disappeared.
            if (!fact.truncated) for (const [key, label] of previous) {
              if (!next.has(key)) record('observe-removed', `消失 · ${label}`);
            }
          }
          if (!fact.truncated) previous = next;
        }
        error.textContent = fact.error || '';
        draw();
      } catch (err) { if (!closed && request === epoch) error.textContent = err.message; }
      finally { busy = false; }
    }
    const pause = button(controls, '暂停', () => { paused = !paused; epoch++; pause.textContent = paused ? '继续' : '暂停'; if (!paused) refresh(); });
    button(controls, '刷新', refresh);
    onlyChanges.onchange = draw;
    let timer = setInterval(refresh, 2000);
    interval.onchange = () => {
      if (closed) return;
      clearInterval(timer);
      timer = setInterval(refresh, Math.max(1000, Number(interval.value) || 2000));
    };
    refresh();
    return () => { closed = true; epoch++; clearInterval(timer); };
  }});
}
