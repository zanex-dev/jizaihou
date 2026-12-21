import * as kit from './ui_kit.js';
const hash = new URLSearchParams(location.hash.slice(1));
const initialPanel = (hash.get('panel') || '').trim();
if (hash.has('token')) sessionStorage.setItem('jizai_token', hash.get('token'));
history.replaceState(null, '', location.pathname + location.search);
const token = sessionStorage.getItem('jizai_token') || '';
const $ = id => document.getElementById(id);
const panels = new Map(), popouts = new Map(), themes = new Map(), widgets = new Map();
const disposers = new Set(), targetListeners = new Set(), themeListeners = new Set();
const channel = new BroadcastChannel('jizai_workbench_v1');
const popoutId = new URLSearchParams(location.search).get('popout');
const keys = {id: 'jizai_workbench_theme', preset: 'shinobu_studio_preset', quiet: 'shinobu_studio_quiet'};
let currentTarget = '', themeState = {}, manifest, viewCleanup, closed = false, ready = false;
if (popoutId) document.documentElement.dataset.popout = popoutId;

function report(error) {
  console.error(error);
  $('notice').textContent = error.message || String(error);
}
function assetURL(path) {
  const url = new URL(path, location.origin);
  if (url.origin !== location.origin) throw new Error('Plugin assets must be same-origin');
  return url.href;
}
function register(map, id, spec) {
  if (!id || map.has(id)) throw new Error(`Duplicate or empty slot ID: ${id}`);
  map.set(id, spec);
}
export function registerPanel(id, spec) {
  register(panels, id, spec);
}
export function registerPopout(id, spec) {
  register(popouts, id, spec);
}
export function registerTheme(id, spec) {
  if (!Array.isArray(spec.presets) || !spec.presets.length) throw new Error('Theme presets required');
  register(themes, id, {...spec, css_url: assetURL(spec.css_url)});
}
export function registerTopbarWidget(id, spec) {
  register(widgets, id, spec);
}

async function api(path, options = {}) {
  const url = new URL(path, location.origin);
  if (url.origin !== location.origin || !url.pathname.startsWith('/api/')) throw new Error('API path must be local /api/');
  const headers = new Headers(options.headers);
  headers.set('Authorization', `Bearer ${token}`);
  const response = await fetch(url, {...options, headers});
  if (!response.ok) {
    const payload = await response.json();
    const err = new Error(payload.error || `API ${response.status}: ${url.pathname}`);
    err.status = response.status; err.code = payload.error; err.receipt = payload.receipt;
    throw err;
  }
  return response.json();
}

function subscribeSSE(topic, onEvent) {
  const controller = new AbortController();
  let timer = null, delay = 500, lastError = '';
  const dispose = () => {
    controller.abort();
    if (timer !== null) clearTimeout(timer);
    timer = null;
    disposers.delete(dispose);
  };
  disposers.add(dispose);
  const connect = async () => {
    timer = null;
    if (closed || controller.signal.aborted) { dispose(); return; }
    try {
      const response = await fetch('/api/events' + (topic ? '?' + new URLSearchParams({topic}) : ''), {
        headers: {Authorization: `Bearer ${token}`}, signal: controller.signal
      });
      if (closed || controller.signal.aborted) return;
      if (response.status === 401 || response.status === 403) {
        dispose();
        onEvent({error: `Stream ${response.status}`}, 'error');
        $('notice').textContent = `Stream ${response.status}`;
        return;
      }
      if (!response.ok) throw new Error(`Stream ${response.status}`);
      delay = 500;
      if ($('notice').textContent === lastError) $('notice').textContent = '';
      const reader = response.body.getReader(), decoder = new TextDecoder();
      let buffer = '';
      try {
        while (!controller.signal.aborted) {
          const {value, done} = await reader.read();
          if (controller.signal.aborted) break;
          if (done) throw new Error('Stream disconnected; reconnecting');
          buffer += decoder.decode(value, {stream: true}).replace(/\r/g, '');
          let boundary;
          while ((boundary = buffer.indexOf('\n\n')) !== -1) {
            const frame = buffer.slice(0, boundary);
            buffer = buffer.slice(boundary + 2);
            let event = 'message';
            const data = [];
            for (const line of frame.split('\n')) {
              if (line.startsWith('event:')) event = line.slice(6).trim();
              if (line.startsWith('data:')) data.push(line.slice(5).trimStart());
            }
            if (data.length) onEvent(JSON.parse(data.join('\n')), event);
          }
        }
      } finally {
        reader.releaseLock();
      }
    } catch (error) {
      if (!controller.signal.aborted) {
        lastError = error.message;
        $('notice').textContent = lastError;
        onEvent({error: error.message}, 'error');
      }
    } finally {
      if (!closed && !controller.signal.aborted) {
        timer = setTimeout(connect, delay);
        delay = Math.min(delay * 2, 5000);
      }
    }
  };
  connect();
  return dispose;
}

const target = {
  get: () => currentTarget,
  set(value, broadcast = true) {
    if (typeof value !== 'string' || currentTarget === value) return;
    currentTarget = value;
    $('target').value = value;
    if (value && $('target').value !== value) refreshTargets(undefined, true).catch(report);
    targetListeners.forEach(listener => listener(value));
    if (broadcast) channel.postMessage({type: 'target', value});
  },
  onChange(listener) {
    targetListeners.add(listener);
    return () => targetListeners.delete(listener);
  }
};
const theme = {
  get: () => ({...themeState}),
  list: () => [...themes].map(([id, spec]) => ({...spec, id})),
  set(value, broadcast = true) {
    const id = themes.has(value.id) ? value.id : (manifest?.default_theme || themes.keys().next().value);
    const spec = themes.get(id);
    if (!spec) return;
    const preset = spec.presets.includes(value.preset) ? value.preset : spec.presets[0];
    const next = {id, preset, quiet: value.quiet === true || value.quiet === 'true'};
    if (JSON.stringify(next) === JSON.stringify(themeState)) return;
    themeState = next;
    $('jizai-theme-css').href = spec.css_url;
    Object.assign(document.documentElement.dataset, {theme: id, preset, quiet: String(next.quiet)});
    for (const [key, storageKey] of Object.entries(keys)) {
      if (localStorage.getItem(storageKey) !== String(next[key])) localStorage.setItem(storageKey, String(next[key]));
    }
    updateThemeControls();
    themeListeners.forEach(listener => listener(theme.get()));
    if (broadcast) channel.postMessage({type: 'theme', value: next});
  },
  onChange(listener) {
    themeListeners.add(listener);
    return () => themeListeners.delete(listener);
  }
};

function openPopout(id, params = {}) {
  if (!popouts.has(id)) throw new Error(`Unknown popout: ${id}`);
  const url = new URL('/', location.origin);
  for (const [key, value] of Object.entries(params)) {
    if (key.toLowerCase() !== 'token') url.searchParams.set(key, value);
  }
  url.searchParams.set('popout', id);
  url.hash = new URLSearchParams({token, theme: themeState.id, preset: themeState.preset, quiet: themeState.quiet});
  return window.open(url.href, `jizai-${id}`, 'popup=yes,width=720,height=820');
}
function hasPanel(id) {
  return !popoutId && typeof id === 'string' && panels.has(id);
}
async function navigate(id, prefill) {
  if (!hasPanel(id)) throw new Error('Unavailable panel: ' + id);
  await showView(id, false, prefill);
}
const ctx = {navigate, hasPanel, api, subscribeSSE, target, theme, openPopout, registerPanel, registerPopout, registerCommand, kit,
  registerTheme, registerTopbarWidget, get manifest() { return manifest; }};

channel.onmessage = ({data}) => {
  if (data.type === 'target') target.set(data.value, false);
  if (data.type === 'theme') theme.set(data.value, false);
  if (data.type === 'sync-request' && ready) {
    channel.postMessage({type: 'sync', target: currentTarget, theme: theme.get()});
  }
  if (data.type === 'sync') {
    target.set(data.target, false);
    theme.set(data.theme, false);
  }
};
window.addEventListener('storage', event => {
  if (Object.values(keys).includes(event.key)) theme.set({
    id: localStorage.getItem(keys.id), preset: localStorage.getItem(keys.preset), quiet: localStorage.getItem(keys.quiet)
  }, false);
});
window.addEventListener('pagehide', () => {
  closed = true;
  if (typeof viewCleanup === 'function') viewCleanup();
  disposers.forEach(dispose => dispose());
  commands.clear(); hotkeys.clear();
  channel.close();
});

function options(select, entries, value) {
  select.replaceChildren(...entries.map(([id, title]) => {
    const option = document.createElement('option');
    option.value = id;
    option.textContent = title;
    return option;
  }));
  select.value = value;
}
const presetNames = new Map([
  ['bare', '工程裸皮'], ['moss-tactical', '苔绿 · 战术'], ['endfield-paper', '终末地 · 纸白'],
  ['monet-linen', '莫奈 · 亚麻'], ['phantom-crimson', '幻影 · 绯红'],
  ['between-light', '映界 · 白昼'], ['between-night', '映界 · 曜夜']
]);
function updateThemeControls() {
  options($('theme'), [...themes].map(([id, spec]) => [id, spec.title]), themeState.id);
  options($('preset'), (themes.get(themeState.id)?.presets || []).map(id => [id, presetNames.get(id) || id]), themeState.preset);
  $('quiet').checked = themeState.quiet;
}
$('appearance').onclick = () => $('appearance-dialog').showModal();
$('spotlight').onclick = openPalette;
$('theme').onchange = event => theme.set({...theme.get(), id: event.target.value});
$('preset').onchange = event => theme.set({...theme.get(), preset: event.target.value});
$('quiet').onchange = event => theme.set({...theme.get(), quiet: event.target.checked});
$('target').onchange = event => target.set(event.target.value);

async function showView(id, isPopout = false, prefill) {
  const spec = (isPopout ? popouts : panels).get(id);
  if (!spec) throw new Error(`Unavailable ${isPopout ? 'popout' : 'panel'}: ${id}`);
  if (typeof viewCleanup === 'function') viewCleanup();
  viewCleanup = null;
  const container = document.createElement('div');
  $('main').replaceChildren(container);
  $('main').scrollTop = 0;
  $('view-title').textContent = spec.title;
  document.title = `${spec.title} · 自在法`;
  for (const button of $('panels').querySelectorAll('button[data-panel]')) {
    if (button.dataset.panel === id) button.setAttribute('aria-current', 'page');
    else button.removeAttribute('aria-current');
    if (button.dataset.panel === id) button.closest('details').open = true;
  }
  const cleanup = await spec.mount(ctx, container, prefill);
  if (!closed && $('main').firstElementChild === container) viewCleanup = cleanup;
  else if (typeof cleanup === 'function') cleanup();
}

async function boot() {
  manifest = await api('/api/ui/manifest');
  document.documentElement.dataset.readOnly = String(manifest.read_only || manifest.auth_role === 'read_only');
  registerTopbarWidget('token-role', {mount(ctx, host) {
    const badge = document.createElement('strong'); badge.className = 'jz-badge';
    badge.textContent = ctx.manifest.auth_role === 'read_only' || ctx.manifest.read_only ? 'READ-ONLY' : 'ADMIN';
    host.append(badge);
  }});
  for (const spec of manifest.themes) registerTheme(spec.id, spec);
  for (const plugin of manifest.plugins.filter(p => p.status === 'active' && p.module_url)) {
    const slots = [panels, popouts, themes, widgets, commands];
    const before = slots.map(slot => new Set(slot.keys()));
    try {
      const module = await import(assetURL(plugin.module_url));
      const cleanup = await module.activate(ctx);
      if (typeof cleanup === "function") disposers.add(cleanup);
    } catch (error) {
      slots.forEach((slot, index) => {
        for (const id of slot.keys()) if (!before[index].has(id)) {
          if (slot === commands) slot.get(id).dispose(); else slot.delete(id);
        }
      });
      plugin.status = 'failed';
      report(new Error(`${plugin.id}: ${error.message}`));
    }
  }
  theme.set({id: hash.get('theme') || localStorage.getItem(keys.id) || manifest.default_theme,
    preset: hash.get('preset') || localStorage.getItem(keys.preset) || manifest.default_preset,
    quiet: hash.get('quiet') ?? localStorage.getItem(keys.quiet) ?? 'false'});
  registerBuiltinCommands();
  if (canManageTargets()) mountTargetControls();
  await refreshTargets();
  subscribeSSE('targets', () => refreshTargets().catch(report));
  const groups = [
    ['核心观测', ['overview', 'signal', 'signal_lab', 'observe']],
    ['修改与逆向', ['trainer', 'ct_table', 'scan_lab', 'trainer_trace', 'analyzer']],
    ['视觉与运行', ['runs', 'vision', 'launcher']],
    ['审计与自动化', ['audit', 'approval', 'automation']],
    ['扩展面板', []]
  ];
  const sortedPanels = [...panels].sort((a, b) => (a[1].order ?? 100) - (b[1].order ?? 100));
  const defaultPanel = (initialPanel && panels.has(initialPanel)) ? initialPanel : (sortedPanels[0]?.[0] || '');
  const shortNames = ['观测', '修改', '运行', '审计', '扩展'];
  const navIcons = $('nav-icons')?.content;
  const svgNs = navIcons?.firstElementChild?.namespaceURI || '';
  for (const [index, [title, ids]] of groups.entries()) {
    const entries = sortedPanels.filter(([id]) => ids.includes(id) ||
      (title === '扩展面板' && !groups.some(([, members]) => members.includes(id))));
    if (!entries.length) continue;
    const group = document.createElement('details'), summary = document.createElement('summary');
    const items = document.createElement('div');
    group.className = 'jz-nav-group'; group.open = !popoutId && entries.some(([id]) => id === defaultPanel);
    const name = document.createElement('span'), short = document.createElement('span'), count = document.createElement('span');
    name.textContent = title; short.textContent = shortNames[index]; count.textContent = String(entries.length);
    summary.title = title; summary.append(name, short, count); items.className = 'jz-nav-items';
    group.append(summary, items); $('panels').append(group);
    for (const [id, spec] of entries) {
      const button = document.createElement('button');
      const icon = document.createElement('span'), label = document.createElement('span');
      icon.className = 'jz-nav-icon'; icon.setAttribute('aria-hidden', 'true');
      const glyph = navIcons?.getElementById?.('nav-' + id);
      if (glyph) icon.append(glyph);
      else if (svgNs && typeof document.createElementNS === 'function'
               && typeof spec.iconPath === 'string' && /^[MmLlHhVvCcSsQqTtAaZz0-9.,+\-\s]{1,1024}$/.test(spec.iconPath)) {
        const svg = document.createElementNS(svgNs, 'svg');
        svg.setAttribute('viewBox', '0 0 24 24');
        const path = document.createElementNS(svgNs, 'path');
        path.setAttribute('d', spec.iconPath);
        svg.append(path);
        icon.append(svg);
      }
      else icon.textContent = spec.icon?.length === 1 ? spec.icon : spec.title.slice(0, 1);
      label.textContent = spec.title; button.append(icon, label);
      button.title = spec.title;
      button.setAttribute('aria-label', spec.title);
      button.dataset.panel = id;
      button.onclick = () => navigate(id).catch(report);
      items.append(button);
    }
  }
  for (const [id, spec] of widgets) {
    const host = document.createElement('span');
    host.dataset.widget = id;
    $('widgets').append(host);
    try {
      const cleanup = await spec.mount(ctx, host);
      if (typeof cleanup === 'function') disposers.add(cleanup);
    } catch (error) {
      report(error);
    }
  }
  if (popoutId) await showView(popoutId, true);
  else if (defaultPanel) await showView(defaultPanel);
  else $('main').textContent = '当前没有启用的面板。';
  ready = true;
  channel.postMessage({type: 'sync-request'});
}
const commands = new Map(), hotkeys = new Map();
const paletteDialog = document.createElement('dialog'), paletteInput = document.createElement('input');
const paletteList = document.createElement('div');
paletteDialog.className = 'jz-palette'; paletteDialog.setAttribute('aria-label', '命令面板');
paletteInput.placeholder = '搜索命令、面板或目标';
paletteInput.setAttribute('aria-label', '搜索命令'); paletteList.setAttribute('role', 'listbox');
paletteDialog.append(paletteInput, paletteList); document.body.append(paletteDialog);
let paletteIndex = 0, previousFocus = null, pendingCommand = '';

export function registerCommand(id, spec) {
  if (typeof id !== 'string' || !id || typeof spec.title !== 'string' || typeof spec.group !== 'string'
      || typeof spec.run !== 'function' || (spec.when && typeof spec.when !== 'function')) throw new Error('Invalid command');
  if (commands.has(id)) throw new Error('Duplicate command: ' + id);
  const key = spec.hotkey?.toLowerCase().replace(/\s/g, '');
  if (key && hotkeys.has(key)) console.warn('Hotkey conflict: ' + key);
  else if (key) hotkeys.set(key, id);
  const remove = () => {
    commands.delete(id);
    if (key && hotkeys.get(key) === id) hotkeys.delete(key);
    disposers.delete(remove);
  };
  register(commands, id, {...spec, dispose: remove});
  disposers.add(remove); return remove;
}
function matchingCommands(query) {
  query = query.trim().toLowerCase();
  return [...commands].filter(([, spec]) => !spec.when || spec.when(ctx)).map(([id, spec]) => {
    const title = (spec.title + ' ' + spec.group + ' ' + id).toLowerCase();
    let index = 0;
    for (const char of title) if (char === query[index]) index++;
    return [id, spec, title.includes(query) ? 0 : 1, index === query.length];
  }).filter(item => item[3]).sort((a, b) => a[2] - b[2] || a[1].title.localeCompare(b[1].title)).slice(0, 100);
}
function renderPalette() {
  const matches = matchingCommands(paletteInput.value);
  paletteIndex = Math.max(0, Math.min(paletteIndex, matches.length - 1));
  paletteList.replaceChildren(...matches.slice(0, 100).map(([id, spec], index) => {
    const button = document.createElement('button'); button.type = 'button';
    const group = document.createElement('span');
    group.textContent = spec.group;
    button.textContent = (pendingCommand === id ? '再次回车确认 · ' : '') + spec.title;
    button.append(group);
    button.setAttribute('role', 'option'); button.setAttribute('aria-selected', String(index === paletteIndex));
    button.onclick = () => executeCommand(id); return button;
  }));
  if (!matches.length) {
    const empty = document.createElement('p');
    empty.textContent = '没有匹配的命令，试试其他关键词';
    paletteList.append(empty);
  } else if (paletteDialog.open) {
    paletteList.children[paletteIndex].scrollIntoView?.({block: 'nearest'});
  }
}
function openPalette() {
  previousFocus = document.activeElement; paletteInput.value = ''; paletteIndex = 0; pendingCommand = '';
  if (!paletteDialog.open) paletteDialog.showModal();
  renderPalette(); paletteInput.focus();
}
function closePalette() {
  paletteDialog.close(); pendingCommand = ''; previousFocus?.focus();
}
async function executeCommand(id) {
  const spec = commands.get(id);
  if (!spec || (spec.when && !spec.when(ctx))) return;
  if (spec.confirm && pendingCommand !== id) { pendingCommand = id; renderPalette(); return; }
  closePalette();
  try { await spec.run(ctx); } catch (error) { report(error); }
}
paletteInput.addEventListener('input', () => { paletteIndex = 0; pendingCommand = ''; renderPalette(); });
paletteInput.addEventListener('keydown', event => {
  if (event.isComposing) return;
  if (event.key === 'Escape') { event.preventDefault(); closePalette(); }
  if (event.key === 'ArrowDown' || event.key === 'ArrowUp') {
    event.preventDefault(); pendingCommand = ''; paletteIndex += event.key === 'ArrowDown' ? 1 : -1; renderPalette();
  }
  if (event.key === 'Enter') {
    event.preventDefault(); return executeCommand(matchingCommands(paletteInput.value)[paletteIndex]?.[0]);
  }
});
paletteDialog.addEventListener('cancel', event => { event.preventDefault(); closePalette(); });
window.addEventListener('keydown', event => {
  if (event.defaultPrevented || event.isComposing || event.target?.isContentEditable
      || /^(INPUT|TEXTAREA|SELECT)$/.test(event.target?.tagName)) return;
  const key = [event.ctrlKey ? 'ctrl' : '', event.metaKey ? 'meta' : '', event.altKey ? 'alt' : '', event.shiftKey ? 'shift' : '', event.key.toLowerCase()].filter(Boolean).join('+');
  if (key === 'ctrl+k' || key === 'ctrl+p') { event.preventDefault(); openPalette(); return; }
  const id = hotkeys.get(key), spec = commands.get(id);
  if (spec && (!spec.when || spec.when(ctx))) { event.preventDefault(); executeCommand(id); }
});

function registerBuiltinCommands() {
  for (const [id, spec] of panels) registerCommand('panel:' + id, {title: spec.title, group: '面板', when: () => hasPanel(id), run: () => navigate(id)});
  for (const [id, spec] of popouts) registerCommand('popout:' + id, {title: spec.title, group: '弹窗', run: () => openPopout(id)});
  for (const [id, spec] of themes) for (const preset of spec.presets)
    registerCommand('preset:' + id + ':' + preset, {title: presetNames.get(preset) || preset, group: '主题预设', run: () => theme.set({...theme.get(), id, preset})});
  registerCommand('theme:quiet', {title: '切换安静模式', group: '显示', run: () => theme.set({...theme.get(), quiet: !theme.get().quiet})});
  const active = id => manifest.plugins.some(p => p.id === id && p.status === 'active');
  const admin = () => manifest.auth_role === 'admin' && !manifest.read_only && active('trainer_write');
  registerCommand('targets:register', {title: '+ 注册目标', group: '目标管理', when: canManageTargets, run: () => openTargetDialog(false)});
  registerCommand('targets:close', {title: '× 关闭当前目标', group: '目标管理', when: () => canManageTargets() && Boolean(target.get()), run: () => openTargetDialog(true)});
  registerCommand('trainer:recover', {title: '查看 WAL 恢复预览', group: '运维',
    when: () => admin() && active('wal') && hasPanel('audit'), run: () => navigate('audit')});
  registerCommand('trainer:panic', {title: 'PANIC 停止冻结并撤防', group: '运维', confirm: true, when: admin,
    run: () => api('/api/trainer/write/panic', {method: 'POST', headers: {'Content-Type': 'application/json'}, body: '{}'})});
  registerCommand('trainer:lock-readonly', {title: '当前槽位切回只读', group: '运维', when: () => admin() && Boolean(target.get()),
    run: async () => {
      const selected = target.get(), targets = await api('/api/targets');
      const sid = targets.targets.find(item => item.target_id === selected)?.slot_id || selected;
      if (selected !== target.get()) throw new Error('目标已切换');
      return api('/api/trainer/write/toggle-writable', {method: 'POST', headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({target: selected, writable: false, confirm: sid})});
    }});

}

function canManageTargets() { return manifest?.auth_role === 'admin' && !manifest.read_only; }
let targetRefresh = 0;
async function refreshTargets(preferred, keepUnknown = false) {
  const version = ++targetRefresh;
  const result = await api('/api/targets');
  if (closed || version !== targetRefresh) return;
  for (const [id, spec] of commands) if (id.startsWith('target:')) spec.dispose();
  for (const item of result.targets) registerCommand('target:' + item.target_id, {
    title: item.app_name || item.target_id, group: '目标', run: () => target.set(item.target_id)});
  const wanted = preferred ?? target.get();
  const selected = result.targets.some(item => item.target_id === wanted) ? wanted : '';
  options($('target'), [['', '未选择目标'], ...result.targets.map(t => [t.target_id, t.app_name || t.target_id])], selected);
  if (selected || !keepUnknown) target.set(selected);
}
let targetDialog, targetFields, targetConfirm, targetError, closingTarget;
function openTargetDialog(closing) {
  if (!canManageTargets()) return;
  closingTarget = closing ? target.get() : '';
  if (closing && !closingTarget) throw new Error('请先选择目标');
  targetDialog.dataset.action = closing ? 'close' : 'register';
  targetFields.hidden = closing; targetConfirm.parentElement.hidden = !closing;
  targetConfirm.value = ''; targetConfirm.placeholder = closingTarget;
  targetError.textContent = closing ? '关闭目标：' + closingTarget + '；请输入目标 ID 确认' : '注册本机目标';
  targetDialog.showModal();
}
function mountTargetControls() {
  const controls = document.createElement('span'); controls.className = 'jz-target-controls';
  for (const closing of [false, true]) {
    const button = document.createElement('button'); button.textContent = closing ? '×' : '＋';
    button.title = closing ? '关闭当前目标' : '注册目标';
    button.setAttribute('aria-label', button.title);
    if (closing) {
      button.className = 'jz-danger';
      button.disabled = !target.get();
      disposers.add(target.onChange(value => { button.disabled = !value; }));
    }
    button.onclick = () => { try { openTargetDialog(closing); } catch (error) { report(error); } }; controls.append(button);
  }
  $('target').parentElement.after(controls);
  targetDialog = document.createElement('dialog'); targetDialog.className = 'jz-target-dialog'; targetDialog.setAttribute('aria-label', '管理目标');
  targetFields = document.createElement('section'); const inputs = {};
  for (const [key, title] of Object.entries({target_id: '目标 ID（可选）', kind: '类型', app_name: '应用名', slot_id: '槽位 ID',
    pid: 'PID', hwnd: 'HWND', endpoint: 'JRP loopback 端点', ws_url: 'CDP WebSocket URL', signal_session_id: '信号会话 ID'})) {
    const label = document.createElement('label'), input = document.createElement('input');
    label.textContent = title; input.name = key; if (key === 'kind') input.value = 'composite';
    inputs[key] = input; label.append(input); targetFields.append(label);
  }
  const confirmLabel = document.createElement('label'); confirmLabel.textContent = '手输当前目标 ID';
  targetConfirm = document.createElement('input'); confirmLabel.append(targetConfirm);
  targetError = document.createElement('p'); targetError.setAttribute('role', 'status');
  const submit = document.createElement('button'), cancel = document.createElement('button'); submit.textContent = '确认提交'; cancel.textContent = '取消';
  cancel.onclick = () => targetDialog.close();
  submit.onclick = async () => {
    submit.disabled = true;
    try {
      const action = targetDialog.dataset.action, body = {};
      if (action === 'close') { body.target_id = closingTarget; body.confirm = targetConfirm.value; }
      else for (const [key, input] of Object.entries(inputs)) if (input.value) body[key] = ['pid', 'hwnd'].includes(key) ? Number(input.value) : input.value;
      const result = await api('/api/targets/' + action, {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(body)});
      await refreshTargets(action === 'register' ? result.target.target_id : ''); targetDialog.close();
    } catch (error) { targetError.textContent = error.message; }
    finally { submit.disabled = false; }
  };
  targetDialog.append(targetError, targetFields, confirmLabel, submit, cancel); document.body.append(targetDialog);
}

boot().catch(report);
