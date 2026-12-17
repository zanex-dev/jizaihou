function node(tag, text = '') { const el = document.createElement(tag); el.textContent = text; return el; }
export function activate(ctx) {
  ctx.registerPanel('vision', {title: '视觉与 ROI', order: 27, icon: 'V', mount(ctx, host) {
    if (!document.getElementById('jz-vision-css')) {
      const link = node('link'); link.id = 'jz-vision-css'; link.rel = 'stylesheet'; link.href = '/plugins/vision.css'; document.head.append(link);
    }
    host.classList.add('jz-vision');
    const admin = ctx.manifest.auth_role === 'admin' && !ctx.manifest.read_only;
    const controller = new AbortController(), error = node('p'), notice = node('p', '手动抓取单帧；完整帧仅驻内存，离开面板即清空。');
    const controls = node('section'), canvas = node('canvas'), coordinates = node('section'), tools = node('section'), output = node('pre');
    controls.className = 'jz-card jz-controls'; coordinates.className = 'jz-controls'; tools.className = 'jz-card jz-controls jz-vision-tools'; error.setAttribute('role', 'alert');
    canvas.width = 0; canvas.height = 0; canvas.tabIndex = 0; canvas.setAttribute('aria-label', '窗口预览：拖拽选 ROI，也可用数字输入框调整');
    host.append(error, notice, controls, canvas, coordinates, tools, output);
    let disposed = false, generation = 0, image = null, frame = null, hit = null, drag = null, armed = null, catalog = [];
    const painter = canvas.getContext('2d');
    const run = async fn => { try { error.textContent = ''; await fn(); } catch (e) { if (!disposed && e.name !== 'AbortError') error.textContent = e.message; } };
    const api = (path, body, headers = {}) => ctx.api(path, {signal: controller.signal, method: body ? 'POST' : 'GET',
      headers: {'Content-Type': 'application/json', ...headers}, ...(body ? {body: JSON.stringify(body)} : {})});
    const button = (parent, title, fn) => { const el = node('button', title); el.onclick = () => run(fn); parent.append(el); return el; };
    const field = (parent, title, value = '', type = 'text') => { const label = node('label', title), input = node('input'); input.type = type; input.value = value; label.append(input); parent.append(label); return input; };
    const windows = node('select'), anchors = node('select'); windows.setAttribute('aria-label', '目标窗口'); anchors.setAttribute('aria-label', '锚点');
    windows.append(new Option('暂无窗口', '')); anchors.append(new Option('暂无锚点', ''));
    const windowLabel = node('label', '目标窗口'); windowLabel.append(windows); controls.append(windowLabel);
    const maximum = field(controls, '预览最大边 240–960', '960', 'number'); maximum.min = '240'; maximum.max = '960'; maximum.step = '1';
    const roiInputs = ['x', 'y', 'w', 'h'].map((label, i) => { const input = field(coordinates, label, '0', 'number'); input.min = i < 2 ? '0' : '1'; input.step = '1'; return input; });
    const selection = () => {
      if (!frame || !image || frame.hwnd !== Number(windows.value)) throw new Error('请先手动抓取当前窗口单帧');
      const rect = roiInputs.map(input => Number(input.value));
      if (rect.some((v, i) => !Number.isInteger(v) || v < (i < 2 ? 0 : 1)) || rect[0] + rect[2] > frame.orig_width || rect[1] + rect[3] > frame.orig_height)
        throw new Error('ROI 必须位于窗口内，宽高须为正整数');
      return rect;
    };
    const draw = () => {
      painter.clearRect(0, 0, canvas.width, canvas.height); if (!image || !frame) return;
      painter.putImageData(image, 0, 0);
      const colors = getComputedStyle(host); painter.strokeStyle = colors.getPropertyValue('--accent').trim(); painter.fillStyle = colors.getPropertyValue('--text').trim(); painter.lineWidth = 2;
      const rect = roiInputs.map(input => Number(input.value));
      if (rect.every(Number.isFinite) && rect[2] > 0 && rect[3] > 0) {
        painter.setLineDash([6, 4]); painter.strokeRect(rect[0] / frame.scale_x, rect[1] / frame.scale_y, rect[2] / frame.scale_x, rect[3] / frame.scale_y);
      }
      painter.setLineDash([]);
      if (hit?.found) {
        const x = hit.top_left[0] / frame.scale_x, y = hit.top_left[1] / frame.scale_y;
        painter.strokeRect(x, y, hit.size[0] / frame.scale_x, hit.size[1] / frame.scale_y);
        const cx = hit.x / frame.scale_x, cy = hit.y / frame.scale_y;
        painter.beginPath(); painter.moveTo(cx - 4, cy); painter.lineTo(cx + 4, cy); painter.moveTo(cx, cy - 4); painter.lineTo(cx, cy + 4); painter.stroke();
        painter.fillText('置信度 ' + (hit.score * 100).toFixed(1) + '%', x, Math.max(12, y - 4));
      }
    };
    const clear = () => {
      generation++; armed = null; if (image) image.data.fill(0); image = null; frame = null; hit = null; drag = null;
      painter.clearRect(0, 0, canvas.width, canvas.height); canvas.width = 0; canvas.height = 0;
      roiInputs.forEach(input => { input.value = '0'; }); output.textContent = '';
    };
    const point = event => {
      const bounds = canvas.getBoundingClientRect();
      return [Math.max(0, Math.min(frame.orig_width, Math.floor((event.clientX - bounds.left) * canvas.width / bounds.width * frame.scale_x))),
        Math.max(0, Math.min(frame.orig_height, Math.floor((event.clientY - bounds.top) * canvas.height / bounds.height * frame.scale_y)))];
    };
    const move = event => {
      if (!drag || !frame || event.pointerId !== drag.pointerId) return;
      const [x, y] = point(event), rect = [Math.min(x, drag.x), Math.min(y, drag.y), Math.abs(x - drag.x), Math.abs(y - drag.y)];
      roiInputs.forEach((input, i) => { input.value = String(rect[i]); }); generation++; hit = null; output.textContent = ''; draw();
    };
    canvas.onpointerdown = event => {
      if (!frame || event.button !== 0) return;
      const [x, y] = point(event); drag = {x, y, pointerId: event.pointerId}; canvas.setPointerCapture(event.pointerId); event.preventDefault();
    };
    canvas.onpointermove = move;
    canvas.onpointerup = event => { move(event); if (drag?.pointerId === event.pointerId) { drag = null; canvas.releasePointerCapture(event.pointerId); } };
    canvas.onpointercancel = () => { drag = null; };
    roiInputs.forEach(input => { input.oninput = () => { generation++; hit = null; output.textContent = ''; draw(); }; });
    const anchorInfo = node('p');
    let registration = null;
    const echoAnchor = () => {
      const item = catalog.find(item => item.anchor_id === anchors.value);
      anchorInfo.textContent = item ? item.anchor_id + ' · offset [' + item.offset.join(', ') + ']（定位与连招均使用此登记偏移）' : '请选择已登记锚点';
      if (item && registration) {
        registration.id.value = item.anchor_id; registration.threshold.value = String(item.threshold);
        registration.dx.value = String(item.offset[0]); registration.dy.value = String(item.offset[1]);
      }
    };
    anchors.onchange = () => { generation++; hit = null; output.textContent = ''; echoAnchor(); draw(); };
    windows.onchange = () => { clear(); notice.textContent = '窗口已切换，请手动抓取单帧'; };
    button(controls, '刷新窗口列表', async () => {
      const selected = windows.value, result = await api('/api/observe/windows?limit=300&visible_only=1'); if (disposed) return;
      windows.replaceChildren(); for (const item of result.windows) windows.append(new Option((item.title || '窗口') + ' · ' + item.hwnd, String(item.hwnd)));
      if (!result.windows.length) windows.append(new Option('暂无窗口', ''));
      if (result.windows.some(item => String(item.hwnd) === selected)) windows.value = selected;
      if (windows.value !== selected) clear();
    });
    button(controls, '抓取单帧', async () => {
      const hwnd = Number(windows.value); if (!Number.isSafeInteger(hwnd) || hwnd <= 0) throw new Error('请选择窗口');
      clear(); const stamp = generation;
      const result = await api('/api/vision/frame', {hwnd, max_dim: Number(maximum.value)});
      if (disposed || stamp !== generation || hwnd !== Number(windows.value)) return;
      const binary = atob(result.rgba_base64), pixels = Uint8ClampedArray.from(binary, char => char.charCodeAt(0));
      if (result.encoding !== 'rgba_b64' || pixels.length !== result.width * result.height * 4 || Math.max(result.width, result.height) > 960) throw new Error('预览帧格式错误');
      image = new ImageData(pixels, result.width, result.height);
      frame = {hwnd, orig_width: result.orig_width, orig_height: result.orig_height, scale_x: result.scale_x, scale_y: result.scale_y};
      canvas.width = result.width; canvas.height = result.height; draw(); notice.textContent = result.orig_width + ' × ' + result.orig_height + ' · ' + result.frame_sha256 + ' · 拖拽框选 ROI';
    });
    const lang = field(tools, 'OCR 语言（可选）');
    if (ctx.hasPanel?.('signal')) button(tools, '将选区带到 Signal', () =>
      ctx.navigate('signal', {roi: selection(), roi_hwnd: frame.hwnd, roi_lang: lang.value}));
    tools.append(node('p', 'WinRT OCR 通过内存流识别；预览帧与 OCR 图片不写临时文件。'));
    button(tools, 'OCR 读数', async () => {
      const roi = selection(), stamp = generation;
      const result = await api('/api/vision/roi-text', {hwnd: frame.hwnd, roi, lang: lang.value});
      if (!disposed && stamp === generation) output.textContent = result.text + '\n数值：' + JSON.stringify(result.numbers);
    });
    const anchorLabel = node('label', '锚点'); anchorLabel.append(anchors); tools.append(anchorLabel, anchorInfo);
    const workflow = node('section'), jobs = node('section'), jobList = node('div');
    workflow.className = 'jz-card jz-vision-workflow'; jobs.className = 'jz-card';
    workflow.append(node('h3', '视觉条件连招 & 盯防作业')); jobs.append(node('h3', '盯防作业列表'));
    const requireAnchors = node('select'), forbidAnchors = node('select'), targetAnchor = node('select'), targetInfo = node('p');
    for (const [title, select] of [['前置锚点', requireAnchors], ['禁区锚点', forbidAnchors], ['目标锚点', targetAnchor]]) {
      const label = node('label', title); label.append(select); workflow.append(label);
    }
    requireAnchors.multiple = forbidAnchors.multiple = true;
    const echoTarget = () => {
      const item = catalog.find(item => item.anchor_id === targetAnchor.value);
      targetInfo.textContent = item ? '目标 offset [' + item.offset.join(', ') + ']；修改偏移后请重新登记锚点' : '无目标点击，仅执行热键/文本动作';
    };
    targetAnchor.onchange = echoTarget; workflow.append(targetInfo);
    const refreshAnchors = async () => {
      const selected = anchors.value, result = await api('/api/vision/anchors'); if (disposed) return;
      catalog = result.anchors;
      for (const select of [anchors, requireAnchors, forbidAnchors, targetAnchor]) {
        const selectedIds = Array.from(select.selectedOptions, option => option.value);
        select.replaceChildren();
        if (select === targetAnchor) select.append(new Option('无目标点击', ''));
        else if (!catalog.length) select.append(new Option('暂无锚点', ''));
        for (const item of catalog) {
          const option = new Option(item.anchor_id + ' · ' + item.width + '×' + item.height + ' · offset [' + item.offset.join(', ') + ']', item.anchor_id);
          option.selected = selectedIds.includes(item.anchor_id); select.append(option);
        }
      }
      if (result.anchors.some(item => item.anchor_id === selected)) anchors.value = selected;
      echoAnchor(); echoTarget();
    };
    button(tools, '刷新锚点库', refreshAnchors);
    button(tools, '模板定位', async () => {
      const roi = selection(), stamp = generation;
      const result = await api('/api/vision/locate', {hwnd: frame.hwnd, anchor_id: anchors.value, roi});
      if (disposed || stamp !== generation) return;
      hit = result; draw(); output.textContent = result.found ? '已定位 · 置信度 ' + result.score : '未命中 · 置信度 ' + result.score;
    });
    if (admin) {
      const advanced = node('details'); advanced.append(node('summary', '显式登记锚点裁剪图（会持久化）')); tools.append(advanced);
      const id = field(advanced, '锚点 ID'), threshold = field(advanced, '阈值 0.5–1', '0.88', 'number'); threshold.min = '0.5'; threshold.max = '1'; threshold.step = '0.01';
      const dx = field(advanced, '偏移 dx', '0', 'number'), dy = field(advanced, '偏移 dy', '0', 'number');
      dx.step = dy.step = '1'; registration = {id, threshold, dx, dy};
      button(advanced, '登记为锚点', async () => {
        const roi = selection(), stamp = generation;
        if (roi[2] > 512 || roi[3] > 512) throw new Error('锚点 ROI 不得超过 512×512');
        await api('/api/vision/anchors/register', {hwnd: frame.hwnd, roi, anchor_id: id.value, threshold: Number(threshold.value), offset: [Number(dx.value), Number(dy.value)]});
        if (!disposed && stamp === generation) { await refreshAnchors(); notice.textContent = '显式锚点裁剪图已登记；完整帧未保存'; }
      });
    }
    const refreshJobs = async () => {
      const result = await api('/api/vision/watch'); if (disposed) return;
      jobList.replaceChildren();
      for (const job of result.jobs) {
        const row = node('div'); row.className = 'jz-vision-job';
        row.append(node('span', job.job_id + ' · HWND ' + job.hwnd + ' · ' + job.status + ' · 检查 ' + job.checks + ' / 执行 ' + job.runs));
        if (admin && ['running', 'stopping'].includes(job.status)) button(row, '取消作业', async () => {
          await mutate('watch/cancel', {hwnd: job.hwnd, job_id: job.job_id}); await refreshJobs();
        });
        jobList.append(row);
      }
      if (!result.jobs.length) jobList.append(node('p', '暂无盯防作业'));
    };
    let confirmation = null;
    const mutate = async (action, body) => {
      if (!confirmation?.checked) throw new Error('请勾选确认真实窗口输入');
      if (!armed || armed.hwnd !== body.hwnd || Date.now() >= armed.expires) throw new Error('请先为对应窗口布防（60 秒内单次使用）');
      const token = armed.token; armed = null; confirmation.checked = false;
      const result = await api('/api/vision/' + action, {...body, confirm: true}, {'X-Jizai-Arm': token});
      if (!disposed) output.textContent = JSON.stringify(result, null, 2);
      if (!result.ok) throw new Error(result.error || '视觉动作未执行');
    };
    if (admin) {
      const choice = (title, values) => { const label = node('label', title), select = node('select'); for (const value of values) select.append(new Option(value, value)); label.append(select); workflow.append(label); return select; };
      const mouse = choice('鼠标按钮', ['left', 'right', 'middle']);
      const double = field(workflow, '双击', '', 'checkbox'), foreground = field(workflow, '要求前台窗口', '', 'checkbox'); foreground.checked = true;
      const hotkey = field(workflow, '热键（如 CTRL+A）'), typed = field(workflow, '输入文本');
      const timeout = field(workflow, '等待秒数 0–15（单次）', '0', 'number'), drift = field(workflow, '最大漂移 px', '12', 'number');
      const idle = field(workflow, '最小空闲秒数', '0.35', 'number'), scales = field(workflow, '缩放（逗号分隔）', '1');
      const ignoreYield = field(workflow, '免微动干扰（可能抢鼠标；甩屏幕四角仍可急停）', '', 'checkbox');
      const jobId = field(workflow, '作业 ID'), interval = field(workflow, '轮询间隔秒 0.1–3600', '1', 'number'), maxRuns = field(workflow, '最多触发次数（空为持续）', '1', 'number');
      confirmation = field(workflow, '确认向所选窗口执行真实鼠标/键盘动作', '', 'checkbox');
      button(workflow, '为所选窗口布防 60 秒', async () => {
        const hwnd = Number(windows.value); if (!Number.isSafeInteger(hwnd) || hwnd <= 0) throw new Error('请选择窗口');
        const stamp = generation;
        const result = await api('/api/vision/arm', {hwnd});
        if (disposed || stamp !== generation || hwnd !== Number(windows.value)) return;
        armed = {hwnd, token: result.arm_token, expires: Date.now() + result.expires_in * 1000};
        notice.textContent = 'HWND ' + hwnd + ' 已布防；令牌 60 秒内单次有效';
      });
      const rule = () => ({hwnd: Number(windows.value), require_anchors: Array.from(requireAnchors.selectedOptions, option => option.value),
        forbid_anchors: Array.from(forbidAnchors.selectedOptions, option => option.value), target_anchor: targetAnchor.value || null,
        button: mouse.value, double: double.checked, hotkey: hotkey.value, type_text: typed.value,
        max_drift_px: Number(drift.value), require_foreground: foreground.checked, min_idle_sec: Number(idle.value),
        ignore_human_yield: ignoreYield.checked,
        scales: scales.value.split(',').map(value => Number(value.trim()))});
      button(workflow, '单次执行连招', () => mutate('act', {...rule(), wait_timeout_sec: Number(timeout.value)}));
      button(workflow, '启动循环盯防', async () => {
        await mutate('watch/start', {...rule(), job_id: jobId.value, interval_sec: Number(interval.value), max_runs: maxRuns.value === '' ? null : Number(maxRuns.value)});
        await refreshJobs();
      });
      host.append(workflow);
    }
    button(jobs, '刷新作业列表', refreshJobs); jobs.append(jobList); host.append(jobs);
    const offTheme = ctx.theme.onChange(draw), offTarget = ctx.target.onChange(clear);
    run(async () => { await refreshAnchors(); await refreshJobs(); });
    return () => {
      disposed = true; controller.abort(); offTheme(); offTarget(); clear();
      canvas.onpointerdown = canvas.onpointermove = canvas.onpointerup = canvas.onpointercancel = null;
      host.classList.remove('jz-vision'); host.replaceChildren();
    };
  }});
}
