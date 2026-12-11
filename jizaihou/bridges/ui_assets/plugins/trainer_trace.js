function node(tag, text = '') { const el = document.createElement(tag); el.textContent = text; return el; }
export function activate(ctx) {
  ctx.registerPanel('trainer_trace', {title: '追踪与堆雷达', order: 37, icon: '追', mount(ctx, host) {
    let disposed = false, arm = '', armedTarget = '', sid = '', generation = 0, supported = false;
    const controller = new AbortController(), error = node('p'), notice = node('p'), controls = node('section');
    controls.className = 'jz-card jz-controls'; error.setAttribute('role', 'alert'); host.append(error, notice, controls);
    const admin = ctx.manifest.auth_role === 'admin' && !ctx.manifest.read_only;
    const field = (title, value = '') => { const label = node('label', title), input = node('input'); input.value = value; label.append(input); controls.append(label); return input; };
    const path = field('路径 / CDP 对象', 'x'), hits = field('最多命中 1–500', '200'), duration = field('持续秒数 ≤60', '5'), type = field('堆实例类型', 'Demo');
    const timeline = node('div'), aggregate = node('pre'), radar = node('div'), traceCard = node('section'), radarCard = node('section');
    traceCard.className = radarCard.className = 'jz-card';
    traceCard.append(node('h2', '时间线 · 调用栈帧'), timeline, node('h3', '调用点 Top-N'), aggregate);
    radarCard.append(node('h2', '堆实例'), radar); host.append(traceCard, radarCard);
    timeline.append(ctx.kit.emptyState('暂无追踪命中', '选择 Python/CDP 目标，布防并开始追踪。'));
    radar.append(ctx.kit.emptyState('暂无堆实例', '填写实例类型后查找；发现操作需要管理员布防。'));
    const buttons = [];
    const run = async fn => { try { error.textContent = ''; await fn(); } catch (e) { if (!disposed && e.name !== 'AbortError') error.textContent = e.message; } };
    const post = (action, data) => {
      if (!supported) throw new Error('仅支持 Python/CDP；native 原生槽不支持追踪');
      return ctx.api('/api/trainer/' + action, {method: 'POST', signal: controller.signal,
        headers: {'Content-Type': 'application/json', 'X-Jizai-Arm': armedTarget === ctx.target.get() ? arm : ''},
        body: JSON.stringify({target: ctx.target.get(), ...data})});
    };
    const button = (title, fn, write = false) => {
      const el = node('button', title); el.onclick = () => run(fn); controls.append(el);
      if (write) { buttons.push(el); el.disabled = true; } return el;
    };
    const render = result => {
      timeline.replaceChildren(); const counts = new Map();
      if (!result.events.length) timeline.append(ctx.kit.emptyState('暂无追踪命中', '执行目标动作后刷新追踪命中。'));
      for (const item of result.events) {
        const call = item.call_path || item.command || item.method || '', details = node('details');
        details.append(node('summary', String(item.timestamp ?? item.sequence) + ' → ' + call), node('pre', JSON.stringify(item, null, 2)));
        timeline.append(details); counts.set(call, (counts.get(call) || 0) + 1);
      }
      aggregate.textContent = [...counts].sort((a,b) => b[1]-a[1]).slice(0, 20).map(([call,count]) => call + ' × ' + count).join('\n');
      notice.textContent = result.active ? '追踪中，到期自动停止' : '追踪已停止';
      if (result.error) error.textContent = result.error;
    };
    const refreshHits = async () => {
      const current = generation, selected = ctx.target.get();
      const result = await ctx.api('/api/trainer/trace/hits?' + new URLSearchParams({target: selected, after: '0'}), {signal: controller.signal});
      if (!disposed && current === generation) render(result);
    };
    if (admin) {
      button('布防当前目标 60s', async () => {
        const selected = ctx.target.get();
        const data = await ctx.api('/api/trainer/write/arm', {method: 'POST', signal: controller.signal,
          headers: {'Content-Type': 'application/json'}, body: JSON.stringify({target: selected})});
        if (!disposed && selected === ctx.target.get()) { arm = data.arm_token; armedTarget = selected; notice.textContent = '已布防 60s'; }
      }, true);
      button('开始追踪', async () => { await post('trace/start', {path: path.value, max_hits: Number(hits.value), duration_s: Number(duration.value)}); await refreshHits(); }, true);
      button('停止追踪', async () => { await post('trace/stop', {}); await refreshHits(); }, true);
      button('查找堆实例', async () => {
        const current = generation, result = await post('radar/find', {type_name: type.value, limit: 200});
        if (disposed || current !== generation) return;
        radar.replaceChildren();
        if (!result.matches?.length) radar.append(ctx.kit.emptyState('未发现堆实例', '检查实例类型，或在目标创建实例后重试。'));
        for (const item of result.matches || []) {
          const row = node('details'); row.append(node('summary', item.mount_path || item.class_name || item.type_name || '实例'), node('pre', JSON.stringify(item, null, 2))); radar.append(row);
          const watchPath = item.mount_path;
          if (watchPath) {
            const watch = node('button', '加入监视'), promote = node('button', '晋升为监视地址'); row.append(watch, promote);
            watch.onclick = () => run(async () => { if (current !== generation) throw new Error('目标已切换');
              await ctx.api('/api/trainer/watches', {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({target: ctx.target.get(), path: watchPath})}); });
            promote.onclick = () => run(async () => { if (current !== generation) throw new Error('目标已切换');
              if (window.confirm('确认将该实例加入地址表？')) await post('radar/promote', {path: watchPath, name: watchPath, confirm: sid}); });
          }
        }
      }, true);
    }
    button('刷新追踪命中', refreshHits);
    const refreshSlot = async () => {
      const current = generation, selected = ctx.target.get();
      const [slots, targets] = await Promise.all(['/api/trainer/slots', '/api/targets'].map(path => ctx.api(path, {signal: controller.signal})));
      if (disposed || current !== generation) return;
      sid = targets.targets.find(item => item.target_id === selected)?.slot_id || selected;
      const slot = slots.slots.find(item => item.slot_id === sid);
      supported = Boolean(slot && slot.slot_type !== 'native' && ['live', 'python', 'cdp'].includes(slot.slot_type));
      notice.textContent = supported ? '仅追踪 Python/CDP；需管理员布防' : 'native 原生槽不支持追踪，请选择 Python/CDP';
      buttons.forEach(el => { el.disabled = !supported; });
    };
    const offTarget = ctx.target.onChange(() => { generation++; arm = ''; armedTarget = ''; aggregate.textContent = '';
      timeline.replaceChildren(ctx.kit.emptyState('目标已切换', '开始追踪以查看当前目标的命中。'));
      radar.replaceChildren(ctx.kit.emptyState('暂无堆实例', '重新查找当前目标的实例。')); run(refreshSlot); });
    const off = ctx.subscribeSSE('trainer', event => { if (event.kind === 'trace_stopped' && event.target === sid) run(refreshHits); });
    run(refreshSlot);
    return () => { disposed = true; offTarget(); off(); controller.abort(); host.replaceChildren(); };
  }});
}
