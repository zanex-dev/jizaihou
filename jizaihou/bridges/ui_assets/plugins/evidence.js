export function activate(ctx) {
  ctx.registerTopbarWidget('evidence-export', {mount(ctx, host) {
    const details = document.createElement('details'), title = document.createElement('summary');
    title.textContent = '导出证据'; details.append(title); host.append(details);
    const choices = [];
    for (const name of ['status', 'signal', 'trainer', 'observe', 'audit', 'wal']) {
      const label = document.createElement('label'), input = document.createElement('input');
      input.type = 'checkbox'; input.checked = true; input.value = name; choices.push(input);
      label.append(input, document.createTextNode(name)); details.append(label);
    }
    const note = document.createElement('input'); note.placeholder = '备注（可选）'; note.maxLength = 500; details.append(note);
    const button = document.createElement('button'), status = document.createElement('p');
    button.textContent = '下载 JSON'; status.setAttribute('role', 'status'); details.append(button, status);
    const controller = new AbortController(); let disposed = false;
    button.onclick = async () => {
      button.disabled = true;
      try {
        const packageData = await ctx.api('/api/evidence/export', {method: 'POST', signal: controller.signal,
          headers: {'Content-Type': 'application/json'},
          body: JSON.stringify({sections: choices.filter(input => input.checked).map(input => input.value), note: note.value})});
        if (disposed) return;
        const url = URL.createObjectURL(new Blob([JSON.stringify(packageData, null, 2)], {type: 'application/json'}));
        const link = document.createElement('a'); link.href = url;
        link.download = 'jizai-evidence-' + packageData.created_at.replace(/[^0-9T]/g, '') + '.json';
        try { host.append(link); link.click(); } finally { link.remove(); URL.revokeObjectURL(url); }
        status.textContent = '证据包已导出';
      } catch (error) { if (!disposed && error.name !== 'AbortError') status.textContent = error.message; }
      finally { if (!disposed) button.disabled = false; }
    };
    return () => { disposed = true; controller.abort(); host.replaceChildren(); };
  }});
}
