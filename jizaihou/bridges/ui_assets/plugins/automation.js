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
    if (!admin) {
      for (const [title, detail] of [['示范与候选', '录入点击样本、编译宏与技能，并提交审批隔离区。'], ['技能与 OODA', '查看技能启停与受控观察循环；操作需要对应作用域布防。'], ['单步受控试探', '支持 desktop、UIA、visual、CDP、trainer、JRP 与 COM 七个域。']]) {
        const card = node('section'); card.className = 'jz-card'; card.append(ctx.kit.emptyState(title, detail + ' 当前只读；执行需要管理员权限。')); host.append(card);
      }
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
    for (const kind of ['macro', 'skill', 'candidates']) {
      const compile = section({macro: '从 Intent 编宏', skill: '从 Receipt 编技能', candidates: '直接暂存候选项'}[kind], true);
      const result = node('pre');
      let collect;
      if (kind === 'candidates') {
        const type = field(compile, '候选类型', '', 'select');
        type.append(...['policy_patch', 'skill'].map(v => new Option(v, v))); type.value = 'policy_patch';
        const payload = field(compile, '候选 payload（JSON）', '{"patch_id":"patch","rule_id":"rule","action":"disable"}', 'textarea');
        const candidateTarget = field(compile, '目标 ID（可空）', ctx.target.get());
        collect = () => ({kind: type.value, payload: JSON.parse(payload.value), target_id: candidateTarget.value});
      } else {
        const compileName = field(compile, '名称'), compileDomain = field(compile, '域', 'uia'), trigger = field(compile, '触发模式');
        const entries = field(compile, kind === 'macro' ? 'Intents（JSON 数组）' : 'Receipts（JSON 数组，使用已存回执 ID）', '[]', 'textarea');
        const schema = field(compile, 'input_schema（JSON 对象）', '{}', 'textarea');
        const override = kind === 'skill' ? field(compile, 'steps_override（JSON 数组或 null）', 'null', 'textarea') : null;
        const staged = field(compile, 'stage_candidate：隔离至审批台'); staged.type = 'checkbox'; staged.checked = true;
        compile.append(node('p', '默认隔离暂存。取消 stage_candidate 将直接保存技能；执行仍受策略与权限约束。'));
        collect = () => ({name: compileName.value, domain: compileDomain.value, trigger_pattern: trigger.value,
          [kind === 'macro' ? 'intents' : 'receipts']: JSON.parse(entries.value), input_schema: JSON.parse(schema.value),
          stage_candidate: staged.checked, ...(override ? {steps_override: JSON.parse(override.value)} : {})});
      }
      const action = kind === 'candidates' ? 'candidates/stage' : kind + '/compile';
      const compileConfirm = field(compile, '手输 ' + action + ' 确认');
      confirmed(compile, '确认提交（skills 布防）', async () => {
        const fact = await api('automation/' + action, {...collect(), confirm: compileConfirm.value}, 'skills');
        if (disposed) return;
        result.textContent = JSON.stringify(fact, null, 2); approval.disabled = !fact.candidate_id;
      });
      const approval = button(compile, '跳转 Approval 审批台', () => {
        const entry = document.querySelector('button[data-panel="approval"]');
        if (!entry) throw new Error('Approval 插件未启用');
        entry.click();
      }); approval.disabled = true;
      compile.append(result);
    }
    const ooda = section('受控 OODA 观察循环（展开操作）', true), signalSession = field(ooda, '信号会话 ID'), loop = field(ooda, '循环 ID', 'ui-loop');
    const interval = field(ooda, '间隔秒数 1–300', '1'), max = field(ooda, '最多步数 1–50', '10'), oodaResult = node('pre'); ooda.append(oodaResult);
    confirmed(ooda, '确认启动受控观察循环', async () => {
      const result = await api('automation/ooda/start', {loop_id: loop.value, session_id: signalSession.value, interval_sec: Number(interval.value), max_steps: Number(max.value)}, 'ooda');
      if (!disposed) oodaResult.textContent = JSON.stringify(result, null, 2);
    });
    confirmed(ooda, '确认执行观察单步', async () => {
      const result = await api('automation/ooda/step', {session_id: signalSession.value}, 'ooda'); if (!disposed) oodaResult.textContent = JSON.stringify(result, null, 2);
    });
    const act = section('单步受控试探（展开操作）', true), domain = field(act, '域', '', 'select'), operation = field(act, '操作', '', 'select');
    const operations = {
      desktop: ['click', 'type_text', 'key_press', 'hotkey', 'window_restore', 'window_focus'],
      uia: ['invoke', 'set_value', 'snapshot'], visual: ['click', 'type_text', 'key_press', 'hotkey'],
      cdp: ['evaluate_js', 'dispatch_click', 'insert_text', 'get_compact_ax_tree'],
      trainer: ['state_table', 'state_inspect', 'state_mutate', 'state_undo', 'state_redo', 'state_commit'],
      jrp: ['state_table', 'state_inspect', 'state_mutate', 'state_undo', 'state_redo', 'state_commit'],
      com: ['com_get_property', 'com_invoke', 'com_set_property']
    };
    domain.append(...Object.keys(operations).map(v => new Option(v, v))); domain.value = 'uia';
    const target = field(act, '已登记目标', ctx.target.get()), params = field(act, '参数（JSON 对象）', '{}', 'textarea'), tier = field(act, '最高层级 0–3', '3');
    const focusWait = field(act, '等待点击目标窗口（毫秒 0–30000）', '0');
    focusWait.type = 'number'; focusWait.min = '0'; focusWait.max = '30000'; focusWait.step = '1';
    const ignoreYield = field(act, '免微动干扰（可能抢鼠标；甩屏幕四角仍可急停）'); ignoreYield.type = 'checkbox';
    const focusHint = node('p'); focusHint.className = 'jz-danger'; focusHint.setAttribute('role', 'alert'); act.append(focusHint);
    const showFocus = result => {
      const detail = result?.post_diff || result?.output?.result || {};
      focusHint.textContent = detail.needs_user_focus ? `请点击目标窗口 HWND ${detail.hwnd} 后重试；已等待 ${Math.round(detail.waited_ms || 0)} ms；阶段 ${detail.phase || 'focus'}` : '';
    };
    const actReason = field(act, '执行原因（1–500 字）'), confirm = field(act, '手输 域:操作:目标 确认'), receipt = node('div'); actReason.maxLength = 500; act.append(receipt);
    const assisted = node('div'), expectedLabel = node('p'); assisted.className = 'automation-params'; act.append(assisted, expectedLabel);
    let paramFields = [];
    const updateExpected = () => { confirm.value = ''; expectedLabel.textContent = `确认内容：${domain.value}:${operation.value}:${target.value}`; };
    const updateParams = () => {
      assisted.replaceChildren();
      const spec = {
        click: ['x:number', 'y:number', 'anchor_id'], dispatch_click: ['x:number', 'y:number'],
        type_text: ['text'], insert_text: ['text'], key_press: ['key'], hotkey: ['keys:json'],
        invoke: ['node_id', 'query'], set_value: ['node_id', 'query', 'value'], snapshot: ['query'],
        evaluate_js: ['expression'], state_table: [], state_inspect: ['path'], state_mutate: ['path', 'value:json'],
        com_get_property: ['prog_id', 'property'], com_set_property: ['prog_id', 'property', 'value:json'], com_invoke: ['prog_id', 'method', 'args:json']
      }[operation.value] || [];
      paramFields = spec.map(item => { const [key, type = 'text'] = item.split(':'); return {key, type, input: field(assisted, key + (type === 'json' ? '（JSON）' : ''))}; });
      updateExpected();
    };
    const updateOperations = () => { operation.replaceChildren(...operations[domain.value].map(v => new Option(v, v))); operation.value = operations[domain.value][0]; updateParams(); };
    domain.onchange = updateOperations; operation.onchange = updateParams; target.oninput = () => { clear(); updateExpected(); };
    button(act, '应用常用参数至高级 JSON', () => {
      const value = JSON.parse(params.value);
      if (!value || Array.isArray(value) || typeof value !== 'object') throw new Error('参数必须是 JSON 对象');
      for (const item of paramFields) if (item.input.value !== '') {
        const parsed = item.type === 'json' ? JSON.parse(item.input.value) : item.type === 'number' ? Number(item.input.value) : item.input.value;
        if (item.type === 'number' && !Number.isFinite(parsed)) throw new Error('坐标必须是有限数值');
        value[item.key] = parsed;
      }
      params.value = JSON.stringify(value, null, 2);
    });
    button(act, '填入当前确认内容', () => { confirm.value = `${domain.value}:${operation.value}:${target.value}`; });
    button(act, '选择当前目标布防作用域', () => { clear(); scope.value = 'act:' + target.value; });
    updateOperations();
    confirmed(act, '确认执行一次动作试探', async () => {
      const expected = `${domain.value}:${operation.value}:${target.value}`;
      if (confirm.value !== expected) throw new Error('确认字符串必须精确匹配：' + expected);
      const actionParams = JSON.parse(params.value);
      if (!actionParams || Array.isArray(actionParams) || typeof actionParams !== 'object') throw new Error('参数必须是 JSON 对象');
      const wait = Number(focusWait.value);
      if (!Number.isInteger(wait) || wait < 0 || wait > 30000) throw new Error('聚焦等待必须为 0–30000 的整数');
      focusHint.textContent = '';
      let result;
      try {
        result = await api('automation/act', {domain: domain.value, operation: operation.value, target: target.value,
          params: {...actionParams, await_user_focus_ms: wait, ignore_human_yield: ignoreYield.checked},
          max_tier: Number(tier.value), reason: actReason.value, confirm: confirm.value}, 'act:' + target.value);
      } catch (err) { if (!disposed) showFocus(err.receipt); throw err; }
      if (!disposed) { receipt.replaceChildren(ctx.kit.tree('ActionReceipt', result.receipt)); showFocus(result.receipt); }
    });
    const offTarget = ctx.target.onChange(() => { clear(); target.value = ctx.target.get(); updateExpected(); });
    run(refresh);
    return () => { disposed = true; clear(); clearInterval(timer); offTarget(); controller.abort(); host.classList.remove('jz-automation'); host.replaceChildren(); };
  }});
}
