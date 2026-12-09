// jizai ui 最小外部插件样例（前端）。
// 由 shell.js 以 `import('/ext/hello/hello.js')` 加载，并调用导出的 activate(ctx)。
// 安全约束：只用 createElement/textContent 构建 DOM，遵守指南 §4.2 禁用清单（本文件需通过 §5 第 7 项静态扫描）。

function el(tag, text) {
  const node = document.createElement(tag);
  if (text !== undefined) node.textContent = text;
  return node;
}

async function mountPanel(ctx, container) {
  const title = el('h2', 'Hello 插件');
  const status = el('p', '加载中…');
  const target = el('p', `当前目标：${ctx.target.get() || '未选择'}`);
  const input = el('input');
  input.type = 'text';
  input.maxLength = 200;
  input.placeholder = '输入一段文字，POST 到 /api/hello/echo';
  const send = el('button', '回显');
  const live = el('button', '打开实时弹窗');
  const output = el('pre');
  container.append(title, status, target, input, send, live, output);

  // 后端路由由宿主侧 hello_plugin.py 注册；未接线时显示降级提示而不是抛错。
  try {
    const pong = await ctx.api('/api/hello/ping');
    status.textContent = `后端在线：${pong.message}（v${pong.version}）`;
  } catch (error) {
    status.textContent = `后端未接线：${error.message}`;
    send.disabled = true;
  }

  send.onclick = async () => {
    try {
      const result = await ctx.api('/api/hello/echo', {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({text: input.value})
      });
      output.textContent = JSON.stringify(result, null, 2);
    } catch (error) {
      output.textContent = error.message;
    }
  };
  live.onclick = () => ctx.openPopout('hello-live');

  // 所有订阅都必须在 cleanup 中释放：切换面板时 shell 只调用 cleanup。
  const offTarget = ctx.target.onChange(value => {
    target.textContent = `当前目标：${value || '未选择'}`;
  });
  return () => {
    offTarget();
    send.onclick = live.onclick = null;
  };
}

async function mountPopout(ctx, container) {
  const list = el('ol');
  container.append(el('h2', 'Hello 实时事件'), list);
  const dispose = ctx.subscribeSSE('hello', (data, event) => {
    const item = el('li', `${event}: ${JSON.stringify(data)}`);
    list.prepend(item);
    while (list.children.length > 50) list.lastElementChild.remove();
  });
  return () => dispose();
}

export function activate(ctx) {
  ctx.registerPanel('hello', {title: 'Hello 样例', icon: 'H', order: 90, mount: mountPanel});
  ctx.registerPopout('hello-live', {title: 'Hello 实时事件', mount: mountPopout});
}
