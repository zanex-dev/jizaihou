function node(tag, text = '') { const el = document.createElement(tag); el.textContent = text; return el; }
export function activate(ctx) {
  ctx.registerPanel('automation', {title: '自动化与试探', order: 47, icon: 'X', mount(ctx, host) {
    if (!document.getElementById('jz-automation-css')) {
      const link = node('link'); link.id = 'jz-automation-css'; link.rel = 'stylesheet'; link.href = '/plugins/automation.css'; document.head.append(link);
    }
    host.classList.add('jz-automation');
    const controller = new AbortController(), error = node('p'); error.setAttribute('role', 'alert'); host.append(error);
    const admin = ctx.manifest.auth_role === 'admin' && !ctx.manifest.read_only;
    let disposed = false, token = '', armScope = '', expires = 0;
    const api = (path, body, scope = '') => {
      if (scope && (!token || armScope !== scope || Date.now() >= expires)) throw new Error('请先布防正确的作用域（60 秒内单次有效）');
      const current = scope ? token : ''; if (scope) { token = ''; armScope = ''; expires = 0; }
      return ctx.api('/api/' + path, {signal: controller.signal, method: body ? 'POST' : 'GET',
        headers: {'Content-Type': 'application/json', 'X-Jizai-Arm': current}, ...(body ? {body: JSON.stringify(body)} : {})});
    };
    const run = async fn => { try { error.textContent = ''; await fn(); } catch (e) { if (!disposed && e.name !== 'AbortError') error.textContent = e.message; } };
    if (!admin) { host.append(node('p', '只读锁定：示范、技能启停、OODA 和动作试探均需要管理员权限与布防。'));
      return () => { disposed = true; controller.abort(); host.classList.remove('jz-automation'); host.replaceChildren(); }; }
    const section = (title, folded = false) => {
      const el = node(folded ? 'details' : 'section'); el.className = 'jz-card'; el.append(node(folded ? 'summary' : 'h2', title)); host.append(el); return el;
    };
    const field = (parent, title, value = '', tag = 'input') => { const label = node('label', title), input = node(tag); input.value = value; label.append(input); parent.append(label); return input; };
    const button = (parent, title, fn) => { const el = node('button', title); el.onclick = () => run(fn); parent.append(el); return el; };
    const confirmed = (parent, title, fn) => { const el = ctx.kit.confirm(title, () => run(fn)); el.className = 'jz-btn jz-danger'; parent.append(el); return el; };
    const arming = section('作用域布防'), scope = field(arming, '作用域：demo / skills / ooda / act:目标', 'demo'), status = node('p'); arming.append(status);
    const clear = () => { token = ''; armScope = ''; expires = 0; status.textContent = '未布防'; };
    button(arming, '布防 60 秒（单次）', async () => {
      const selected = scope.value, result = await api('automation/arm', {scope_key: selected});
      if (!disposed && selected === scope.value) { token = result.arm_token; armScope = selected; expires = Date.now() + result.expires_in * 1000; }
    });
    button(arming, '立即撤防', async () => { try { await api('automation/arm', {scope_key: 'disarm'}); } finally { clear(); } });
    scope.oninput = clear;
    const timer = setInterval(() => { if (expires && Date.now() >= expires) clear(); status.textContent = token ? armScope + ' · 剩余 ' + Math.ceil((expires - Date.now()) / 1000) + ' 秒' : '未布防'; }, 1000);
    const demo = section('示范录制与候选编译'), session = field(demo, '示范会话 ID', 'demo'), hwnd = field(demo, '窗口 HWND'), x = field(demo, 'X', '0'), y = field(demo, 'Y', '0');
    const clickButton = node('select'); clickButton.setAttribute('aria-label', '鼠标键'); clickButton.append(...['left', 'right', 'middle'].map(v => new Option(v, v))); demo.append(clickButton);
    const label = field(demo, '样本标签'), demoResult = node('pre'); label.maxLength = 120; demo.append(demoResult);
    button(demo, '录入点击样本（demo 布防）', async () => {
      const result = await api('automation/demo/record-click', {session_id: session.value, hwnd: Number(hwnd.value), x: Number(x.value), y: Number(y.value), button: clickButton.value, label: label.value}, 'demo');
      if (!disposed) demoResult.textContent = JSON.stringify(result, null, 2);
    });
    const name = field(demo, '候选名称'), pattern = field(demo, '触发模式'), prefer = field(demo, '优先使用 UIA Invoke'); prefer.type = 'checkbox';
    button(demo, '编译至 Approval 隔离审批区', async () => {
      const result = await api('automation/demo/compile', {session_id: session.value, name: name.value, trigger_pattern: pattern.value, prefer_uia_invoke: prefer.checked}, 'demo');
      if (!disposed) demoResult.textContent = '候选已隔离，请前往 Approval 面板审批：' + result.candidate_id;
    });
    const skills = section('技能启停'), reason = field(skills, '启停原因（1–500 字）'), list = node('div'); reason.maxLength = 500; skills.append(list);
    const refresh = async () => {
      const [result, state] = await Promise.all([api('skills/list'), api('automation/skills/status')]); if (disposed) return;
      const blocked = new Set(state.skills.filter(s => s.blocked_unknown).map(s => s.skill_id)); list.replaceChildren();
      for (const item of result.skills) {
        const row = node('p', item.name + ' · ' + item.skill_id + ' · ' + (blocked.has(item.skill_id) ? 'outcome_unknown 永久阻断' : item.enabled ? '已启用' : '已停用')); list.append(row);
        const toggle = button(row, item.enabled ? '停用' : '启用', async () => {
          await api('automation/skills/toggle', {skill_id: item.skill_id, enabled: !item.enabled, reason: reason.value}, 'skills'); await refresh();
        }); toggle.disabled = !item.enabled && blocked.has(item.skill_id);
      }
    };
    button(skills, '刷新技能状态', refresh);
    const ooda = section('受控 OODA 观察循环（展开操作）', true), signalSession = field(ooda, '信号会话 ID'), loop = field(ooda, '循环 ID', 'ui-loop');
    const interval = field(ooda, '间隔秒数 1–300', '1'), max = field(ooda, '最多步数 1–50', '10'), oodaResult = node('pre'); ooda.append(oodaResult);
    confirmed(ooda, '确认启动受控观察循环', async () => {
      const result = await api('automation/ooda/start', {loop_id: loop.value, session_id: signalSession.value, interval_sec: Number(interval.value), max_steps: Number(max.value)}, 'ooda');
      if (!disposed) oodaResult.textContent = JSON.stringify(result, null, 2);
    });
    confirmed(ooda, '确认执行观察单步', async () => {
      const result = await api('automation/ooda/step', {session_id: signalSession.value}, 'ooda'); if (!disposed) oodaResult.textContent = JSON.stringify(result, null, 2);
    });
    const act = section('单步受控试探（展开操作）', true), domain = field(act, '域 desktop / uia / visual / cdp', 'uia'), operation = field(act, '操作', 'invoke');
    const target = field(act, '已登记目标', ctx.target.get()), params = field(act, '参数（JSON 对象）', '{}', 'textarea'), tier = field(act, '最高层级 0–3', '3');
    const actReason = field(act, '执行原因（1–500 字）'), confirm = field(act, '手输 域:操作:目标 确认'), receipt = node('div'); actReason.maxLength = 500; act.append(receipt);
    confirmed(act, '确认执行一次动作试探', async () => {
      const expected = `${domain.value}:${operation.value}:${target.value}`;
      if (confirm.value !== expected) throw new Error('确认字符串必须精确匹配：' + expected);
      const result = await api('automation/act', {domain: domain.value, operation: operation.value, target: target.value, params: JSON.parse(params.value), max_tier: Number(tier.value), reason: actReason.value, confirm: confirm.value}, 'act:' + target.value);
      if (!disposed) receipt.replaceChildren(ctx.kit.tree('ActionReceipt', result.receipt));
    });
    const offTarget = ctx.target.onChange(() => { clear(); target.value = ctx.target.get(); });
    run(refresh);
    return () => { disposed = true; clear(); clearInterval(timer); offTarget(); controller.abort(); host.classList.remove('jz-automation'); host.replaceChildren(); };
  }});
}
