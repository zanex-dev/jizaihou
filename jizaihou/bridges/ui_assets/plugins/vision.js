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
    controls.className = 'jz-card jz-controls'; coordinates.className = 'jz-controls'; tools.className = 'jz-card'; error.setAttribute('role', 'alert');
    canvas.width = 0; canvas.height = 0; canvas.tabIndex = 0; canvas.setAttribute('aria-label', '窗口预览：拖拽选 ROI，也可用数字输入框调整');
    host.append(error, notice, controls, canvas, coordinates, tools, output);
    let disposed = false, generation = 0, image = null, frame = null, hit = null, drag = null;
    const painter = canvas.getContext('2d');
    const run = async fn => { try { error.textContent = ''; await fn(); } catch (e) { if (!disposed && e.name !== 'AbortError') error.textContent = e.message; } };
    const api = (path, body) => ctx.api(path, {signal: controller.signal, method: body ? 'POST' : 'GET',
      headers: {'Content-Type': 'application/json'}, ...(body ? {body: JSON.stringify(body)} : {})});
    const button = (parent, title, fn) => { const el = node('button', title); el.onclick = () => run(fn); parent.append(el); return el; };
    const field = (parent, title, value = '', type = 'text') => { const label = node('label', title), input = node('input'); input.type = type; input.value = value; label.append(input); parent.append(label); return input; };
    const windows = node('select'), anchors = node('select'); windows.setAttribute('aria-label', '目标窗口'); anchors.setAttribute('aria-label', '锚点'); controls.append(windows);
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
      generation++; if (image) image.data.fill(0); image = null; frame = null; hit = null; drag = null;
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
    anchors.onchange = () => { generation++; hit = null; output.textContent = ''; draw(); };
    windows.onchange = () => { clear(); notice.textContent = '窗口已切换，请手动抓取单帧'; };
    button(controls, '刷新窗口列表', async () => {
      const selected = windows.value, result = await api('/api/observe/windows?limit=300&visible_only=1'); if (disposed) return;
      windows.replaceChildren(); for (const item of result.windows) windows.append(new Option((item.title || '窗口') + ' · ' + item.hwnd, String(item.hwnd)));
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
    tools.append(node('p', 'OCR 需要内存识别后端；使用临时图片的 WinRT 后端会返回 503。'));
    button(tools, 'OCR 读数', async () => {
      const roi = selection(), stamp = generation;
      const result = await api('/api/vision/roi-text', {hwnd: frame.hwnd, roi, lang: lang.value});
      if (!disposed && stamp === generation) output.textContent = result.text + '\n数值：' + JSON.stringify(result.numbers);
    });
    tools.append(anchors);
    const refreshAnchors = async () => {
      const selected = anchors.value, result = await api('/api/vision/anchors'); if (disposed) return;
      anchors.replaceChildren(); for (const item of result.anchors) anchors.append(new Option(item.anchor_id + ' · ' + item.width + '×' + item.height, item.anchor_id));
      if (result.anchors.some(item => item.anchor_id === selected)) anchors.value = selected;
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
      button(advanced, '登记为锚点', async () => {
        const roi = selection(), stamp = generation;
        if (roi[2] > 512 || roi[3] > 512) throw new Error('锚点 ROI 不得超过 512×512');
        await api('/api/vision/anchors/register', {hwnd: frame.hwnd, roi, anchor_id: id.value, threshold: Number(threshold.value), offset: [Number(dx.value), Number(dy.value)]});
        if (!disposed && stamp === generation) { await refreshAnchors(); notice.textContent = '显式锚点裁剪图已登记；完整帧未保存'; }
      });
    }
    const offTheme = ctx.theme.onChange(draw), offTarget = ctx.target.onChange(clear);
    run(refreshAnchors);
    return () => {
      disposed = true; controller.abort(); offTheme(); offTarget(); clear();
      canvas.onpointerdown = canvas.onpointermove = canvas.onpointerup = canvas.onpointercancel = null;
      host.classList.remove('jz-vision'); host.replaceChildren();
    };
  }});
}
