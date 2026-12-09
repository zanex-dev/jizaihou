const hash = new URLSearchParams(location.hash.slice(1));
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
    err.status = response.status; err.code = payload.error;
    throw err;
  }
  return response.json();
}

function subscribeSSE(topic, onEvent) {
  const controller = new AbortController();
  const dispose = () => {
    controller.abort();
    disposers.delete(dispose);
  };
  disposers.add(dispose);
  (async () => {
    const response = await fetch('/api/events' + (topic ? '?' + new URLSearchParams({topic}) : ''), {
      headers: {Authorization: `Bearer ${token}`}, signal: controller.signal
    });
    if (!response.ok) throw new Error(`Stream ${response.status}`);
    const reader = response.body.getReader(), decoder = new TextDecoder();
    let buffer = '';
    try {
      while (true) {
        const {value, done} = await reader.read();
        if (done) break;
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
  })().catch(error => {
    if (error.name !== 'AbortError') {
      report(error);
      onEvent({error: error.message}, 'error');
    }
  }).finally(() => disposers.delete(dispose));
  return dispose;
}

const target = {
  get: () => currentTarget,
  set(value, broadcast = true) {
    if (typeof value !== 'string' || currentTarget === value) return;
    currentTarget = value;
    $('target').value = value;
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
const ctx = {api, subscribeSSE, target, theme, openPopout, registerPanel, registerPopout,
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
function updateThemeControls() {
  options($('theme'), [...themes].map(([id, spec]) => [id, spec.title]), themeState.id);
  options($('preset'), (themes.get(themeState.id)?.presets || []).map(id => [id, id]), themeState.preset);
  $('quiet').checked = themeState.quiet;
}
$('theme').onchange = event => theme.set({...theme.get(), id: event.target.value});
$('preset').onchange = event => theme.set({...theme.get(), preset: event.target.value});
$('quiet').onchange = event => theme.set({...theme.get(), quiet: event.target.checked});
$('target').onchange = event => target.set(event.target.value);

async function showView(id, isPopout = false) {
  const spec = (isPopout ? popouts : panels).get(id);
  if (!spec) throw new Error(`Unavailable ${isPopout ? 'popout' : 'panel'}: ${id}`);
  if (typeof viewCleanup === 'function') viewCleanup();
  viewCleanup = null;
  const container = document.createElement('div');
  $('main').replaceChildren(container);
  $('view-title').textContent = spec.title;
  document.title = `${spec.title} · 自在法`;
  for (const button of $('panels').children) {
    button.setAttribute('aria-current', button.dataset.panel === id ? 'page' : 'false');
  }
  const cleanup = await spec.mount(ctx, container);
  if (!closed && $('main').firstElementChild === container) viewCleanup = cleanup;
  else if (typeof cleanup === 'function') cleanup();
}

async function boot() {
  manifest = await api('/api/ui/manifest');
  registerTopbarWidget('token-role', {mount(ctx, host) {
    const badge = document.createElement('strong'); badge.className = 'jz-badge';
    badge.textContent = ctx.manifest.auth_role === 'read_only' || ctx.manifest.read_only ? 'READ-ONLY' : 'ADMIN';
    host.append(badge);
  }});
  for (const spec of manifest.themes) registerTheme(spec.id, spec);
  for (const plugin of manifest.plugins.filter(p => p.status === 'active' && p.module_url)) {
    const slots = [panels, popouts, themes, widgets];
    const before = slots.map(slot => new Set(slot.keys()));
    try {
      const module = await import(assetURL(plugin.module_url));
      await module.activate(ctx);
    } catch (error) {
      slots.forEach((slot, index) => {
        for (const id of slot.keys()) if (!before[index].has(id)) slot.delete(id);
      });
      plugin.status = 'failed';
      report(new Error(`${plugin.id}: ${error.message}`));
    }
  }
  theme.set({id: hash.get('theme') || localStorage.getItem(keys.id) || manifest.default_theme,
    preset: hash.get('preset') || localStorage.getItem(keys.preset) || manifest.default_preset,
    quiet: hash.get('quiet') ?? localStorage.getItem(keys.quiet) ?? 'false'});
  const targets = await api('/api/targets');
  options($('target'), [['', '未选择目标'], ...targets.targets.map(t => [t.target_id, t.app_name || t.target_id])], currentTarget);
  for (const [id, spec] of [...panels].sort((a, b) => (a[1].order ?? 100) - (b[1].order ?? 100))) {
    const button = document.createElement('button');
    button.textContent = spec.icon || spec.title.slice(0, 1);
    button.title = spec.title;
    button.setAttribute('aria-label', spec.title);
    button.dataset.panel = id;
    button.onclick = () => showView(id).catch(report);
    $('panels').append(button);
  }
  for (const spec of widgets.values()) {
    const host = document.createElement('span');
    $('widgets').append(host);
    try {
      const cleanup = await spec.mount(ctx, host);
      if (typeof cleanup === 'function') disposers.add(cleanup);
    } catch (error) {
      report(error);
    }
  }
  if (popoutId) await showView(popoutId, true);
  else if (panels.size) await showView([...panels].sort((a, b) => (a[1].order ?? 100) - (b[1].order ?? 100))[0][0]);
  else $('main').textContent = '当前没有启用的面板。';
  ready = true;
  channel.postMessage({type: 'sync-request'});
}
boot().catch(report);
