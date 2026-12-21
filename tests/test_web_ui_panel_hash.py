"""Tests for #panel=<id> initial panel deep-linking in web workbench shell.js."""
from __future__ import annotations

from contextlib import closing
import http.client
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

from jizaihou import JizaiEngine
from jizaihou.bridges.web_ui import JizaiWebWorkbench, _CSP


_NODE_HARNESS = r"""
import assert from 'node:assert/strict';
import vm from 'node:vm';
import {readFile} from 'node:fs/promises';
import {pathToFileURL} from 'node:url';

const [root, configJson] = process.argv.slice(2);
const cfg = JSON.parse(configJson);
globalThis.kit = await import(pathToFileURL(root + '/ui_kit.js'));

class E {
  constructor(tag, ns = '') {
    this.tag = tag;
    this.namespaceURI = ns;
    this.children = [];
    this.parentElement = null;
    this.dataset = {};
    this.attrs = {};
    this.value = '';
    this.textContent = '';
    this.open = false;
  }
  append(...nodes) {
    for (const node of nodes) {
      if (node && typeof node === 'object') node.parentElement = this;
      this.children.push(node);
    }
  }
  replaceChildren(...nodes) {
    this.children = [];
    this.append(...nodes);
  }
  get firstElementChild() { return this.children[0]; }
  setAttribute(k, v) { this.attrs[k] = String(v); this[k] = String(v); }
  removeAttribute(k) { delete this.attrs[k]; delete this[k]; }
  addEventListener(k, fn) { this[k] = fn; }
  closest(selector) {
    let cur = this;
    while (cur) {
      if (cur.tag === selector) return cur;
      cur = cur.parentElement;
    }
    return null;
  }
  querySelectorAll(selector) {
    const out = [];
    const visit = node => {
      for (const child of node.children || []) {
        if (!child || typeof child !== 'object') continue;
        if (selector === 'button[data-panel]' && child.tag === 'button' && 'panel' in child.dataset) {
          out.push(child);
        }
        visit(child);
      }
    };
    visit(this);
    return out;
  }
  showModal() { this.open = true; }
  close() { this.open = false; }
}

const elements = {};
const all = e => [e, ...(e.children || []).flatMap(c => (c && typeof c === 'object' ? all(c) : []))];
globalThis.document = {
  title: '',
  documentElement: new E('html'),
  body: new E('body'),
  createElement: t => new E(t),
  createElementNS: (ns, t) => new E(t, ns),
  getElementById: id => (elements[id] ??= new E('div')),
};
document.getElementById('nav-icons').content = {
  firstElementChild: {namespaceURI: 'svg-mock-ns'},
  getElementById: () => null,
};

const sessionStore = new Map();
const localStore = new Map();
let replaceStateCalls = 0;
globalThis.location = {
  origin: 'http://localhost',
  pathname: '/',
  search: cfg.search || '',
  hash: cfg.hash || '',
};
globalThis.window = {addEventListener() {}};
globalThis.history = {
  replaceState(_state, _title, url) {
    replaceStateCalls += 1;
    globalThis.location.hash = '';
    globalThis.location.replacedUrl = url;
  },
};
globalThis.sessionStorage = {
  getItem: k => (sessionStore.has(k) ? sessionStore.get(k) : null),
  setItem: (k, v) => sessionStore.set(k, String(v)),
};
globalThis.localStorage = {
  getItem: k => (localStore.has(k) ? localStore.get(k) : null),
  setItem: (k, v) => localStore.set(k, String(v)),
};
globalThis.BroadcastChannel = class {
  postMessage() {}
  close() {}
};

const manifest = {
  plugins: [],
  themes: [{id: 'pack', title: 'Pack', css_url: '/test.css', presets: ['between-light']}],
  default_theme: 'pack',
  default_preset: 'between-light',
};
globalThis.fetch = async url => {
  if (String(url).startsWith('/api/events')) return new Promise(() => {});
  const data = {
    '/api/ui/manifest': manifest,
    '/api/targets': {targets: [], slots: []},
  }[url.pathname];
  assert(data, `Unexpected fetch: ${url}`);
  return {ok: true, json: async () => data};
};

const src = (await readFile(root + '/shell.js', 'utf8'))
  .replace(/^import .*ui_kit.*;$/m, '')
  .replace(/export /g, '')
  .replace('boot().catch(report);', '');
const {ctx, boot} = vm.runInThisContext(src + ';({ctx, boot})');

const mounted = [];
for (const panel of cfg.panels) {
  ctx.registerPanel(panel.id, {
    title: panel.title,
    order: panel.order,
    mount(_ctx, host) {
      mounted.push(panel.id);
      const marker = document.createElement('p');
      marker.textContent = 'mounted:' + panel.id;
      host.append(marker);
    },
  });
}
for (const popout of cfg.popouts || []) {
  ctx.registerPopout(popout.id, {
    title: popout.title,
    mount(_ctx, host) {
      mounted.push('popout:' + popout.id);
      const marker = document.createElement('p');
      marker.textContent = 'popout:' + popout.id;
      host.append(marker);
    },
  });
}

await boot();

const panelsEl = document.getElementById('panels');
const mainEl = document.getElementById('main');
const viewTitleEl = document.getElementById('view-title');
const noticeEl = document.getElementById('notice');

const groups = panelsEl.children.map(g => ({
  title: g.children[0].children[0].textContent,
  open: Boolean(g.open),
  panels: g.children[1].children.map(btn => ({
    id: btn.dataset.panel,
    ariaCurrent: btn.attrs['aria-current'] || null,
  })),
}));
const renderedText = [
  document.title,
  viewTitleEl.textContent,
  noticeEl.textContent,
  ...all(mainEl).map(n => n.textContent || ''),
  ...all(panelsEl).map(n => n.textContent || ''),
].join('\n');

process.stdout.write(JSON.stringify({
  mounted,
  groups,
  viewTitle: viewTitleEl.textContent,
  documentTitle: document.title,
  notice: noticeEl.textContent,
  mainText: mainEl.textContent,
  token: sessionStore.get('jizai_token') || '',
  hashAfterBoot: globalThis.location.hash,
  replaceStateCalls,
  renderedText,
}));
"""


class WebUiPanelHashTests(unittest.TestCase):
    ASSETS_DIR = Path(__file__).parents[1] / "jizaihou/bridges/ui_assets"
    DEFAULT_PANELS = [
        {"id": "overview", "title": "总览", "order": 0},
        {"id": "trainer", "title": "修改器", "order": 30},
        {"id": "rpg_studio", "title": "RPG 工坊", "order": 60},
    ]

    def _run_shell(self, *, hash_str: str = "", search: str = "", panels=None, popouts=None) -> dict:
        config = {
            "hash": hash_str,
            "search": search,
            "panels": self.DEFAULT_PANELS if panels is None else panels,
            "popouts": popouts or [],
        }
        result = subprocess.run(
            ["node", "--input-type=module", "-", str(self.ASSETS_DIR), json.dumps(config)],
            input=_NODE_HARNESS,
            text=True,
            encoding="utf-8",
            capture_output=True,
            timeout=10,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(result.stdout)

    def test_shell_asset_and_csp_contract(self):
        """Shell extracts initialPanel before replaceState and keeps _CSP unchanged."""
        shell_src = (self.ASSETS_DIR / "shell.js").read_text(encoding="utf-8")
        self.assertIn("initialPanel", shell_src)
        self.assertIn("panels.has(initialPanel)", shell_src)
        self.assertLess(
            shell_src.index("hash.get('panel')"),
            shell_src.index("history.replaceState"),
        )

        home = self.enterContext(tempfile.TemporaryDirectory())
        engine = JizaiEngine(home=home, drivers=[], load_plugins=False)
        self.addCleanup(engine.close)
        ui = JizaiWebWorkbench(engine)
        self.addCleanup(ui.stop)
        ui.start()

        with closing(http.client.HTTPConnection(ui.host, ui.port, timeout=5)) as conn:
            conn.request("GET", "/")
            resp = conn.getresponse()
            resp.read()
            self.assertEqual(resp.status, 200)
            self.assertEqual(resp.getheader("Content-Security-Policy"), _CSP)
        with closing(http.client.HTTPConnection(ui.host, ui.port, timeout=5)) as conn:
            conn.request("GET", "/shell.js")
            resp = conn.getresponse()
            body = resp.read().decode("utf-8")
            self.assertEqual(resp.status, 200)
            self.assertIn("panels.has(initialPanel)", body)

    @unittest.skipUnless(shutil.which("node"), "Node required for DOM runtime probe")
    def test_hash_panel_opens_extension_panel_and_expands_its_group(self):
        state = self._run_shell(hash_str="#token=tok-secret&panel=rpg_studio")
        self.assertEqual(state["token"], "tok-secret")
        self.assertEqual(state["replaceStateCalls"], 1)
        self.assertEqual(state["hashAfterBoot"], "")
        self.assertEqual(state["mounted"], ["rpg_studio"])
        self.assertEqual(state["viewTitle"], "RPG 工坊")
        self.assertEqual(state["documentTitle"], "RPG 工坊 · 自在法")
        self.assertEqual(state["notice"], "")

        group_open = {g["title"]: g["open"] for g in state["groups"]}
        self.assertEqual(
            group_open,
            {"核心观测": False, "修改与逆向": False, "扩展面板": True},
        )
        aria = {
            item["id"]: item["ariaCurrent"]
            for g in state["groups"]
            for item in g["panels"]
        }
        self.assertEqual(aria, {"overview": None, "trainer": None, "rpg_studio": "page"})

    @unittest.skipUnless(shutil.which("node"), "Node required for DOM runtime probe")
    def test_hash_panel_trims_whitespace_for_builtin_group(self):
        state = self._run_shell(hash_str="#panel=%20trainer%20")
        self.assertEqual(state["mounted"], ["trainer"])
        self.assertEqual(state["viewTitle"], "修改器")
        group_open = {g["title"]: g["open"] for g in state["groups"]}
        self.assertEqual(
            group_open,
            {"核心观测": False, "修改与逆向": True, "扩展面板": False},
        )

    @unittest.skipUnless(shutil.which("node"), "Node required for DOM runtime probe")
    def test_missing_empty_unknown_and_untrusted_panel_hash_fallback_to_default(self):
        payloads = [
            "",
            "#token=abc",
            "#panel=",
            "#panel=%20%20",
            "#panel=not_registered",
            "#panel=__proto__",
            "#panel=constructor",
            "#panel=%3Cimg%20src%3Dx%20onerror%3Dalert(1)%3E",
        ]
        for hash_str in payloads:
            with self.subTest(hash_str=hash_str):
                state = self._run_shell(hash_str=hash_str)
                self.assertEqual(state["mounted"], ["overview"])
                self.assertEqual(state["viewTitle"], "总览")
                self.assertEqual(state["notice"], "")
                group_open = {g["title"]: g["open"] for g in state["groups"]}
                self.assertEqual(
                    group_open,
                    {"核心观测": True, "修改与逆向": False, "扩展面板": False},
                )
                self.assertNotIn("onerror", state["renderedText"])
                self.assertNotIn("<img", state["renderedText"])
                self.assertNotIn("not_registered", state["renderedText"])

    @unittest.skipUnless(shutil.which("node"), "Node required for DOM runtime probe")
    def test_popout_takes_precedence_over_panel_hash(self):
        state = self._run_shell(
            search="?popout=live-pulse",
            hash_str="#token=pop-tok&panel=rpg_studio",
            popouts=[{"id": "live-pulse", "title": "实时脉冲"}],
        )
        self.assertEqual(state["token"], "pop-tok")
        self.assertEqual(state["mounted"], ["popout:live-pulse"])
        self.assertEqual(state["viewTitle"], "实时脉冲")
        self.assertTrue(all(not g["open"] for g in state["groups"]))

    @unittest.skipUnless(shutil.which("node"), "Node required for DOM runtime probe")
    def test_empty_panels_with_panel_hash_shows_empty_message(self):
        state = self._run_shell(hash_str="#panel=rpg_studio", panels=[])
        self.assertEqual(state["mounted"], [])
        self.assertEqual(state["mainText"], "当前没有启用的面板。")
        self.assertEqual(state["notice"], "")


if __name__ == "__main__":
    unittest.main()
