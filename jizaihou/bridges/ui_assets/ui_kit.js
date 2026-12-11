function node(tag, text = '', className = '') {
  const el = document.createElement(tag); el.textContent = String(text); el.className = className; return el;
}
export function table(headers, rows, limit = 200) {
  if (!Number.isInteger(limit) || limit < 1 || limit > 200) throw new Error('Table limit must be 1..200');
  const result = node('table', '', 'jz-table'), head = node('tr'), thead = node('thead'), body = node('tbody');
  for (const text of headers) { const cell = node('th', text); cell.scope = 'col'; head.append(cell); }
  thead.append(head); result.append(thead, body);
  for (const cells of rows.slice(0, limit)) {
    const row = node('tr'); for (const text of cells) row.append(node('td', text ?? '')); body.append(row);
  }
  return result;
}
export const badge = text => node('span', text, 'jz-badge');
export function tree(title, value) {
  const details = node('details'), summary = node('summary', title), content = node('pre', JSON.stringify(value, null, 2));
  details.append(summary, content); return details;
}
export function notice(text) {
  const result = node('p', text); result.setAttribute('role', 'status'); return result;
}
export function emptyState(title, detail = '') {
  const result = node('div', '', 'jz-empty'); result.setAttribute('role', 'status');
  result.append(node('h3', title), node('p', detail)); return result;
}
export function confirm(text, run) {
  const button = node('button', text);
  button.onclick = () => { if (window.confirm(text)) return run(); };
  return button;
}
export function hash(value) {
  const text = String(value), result = node('span', text.length > 16 ? text.slice(0, 12) + '…' : text);
  const copy = node('button', '复制哈希');
  copy.onclick = async () => {
    try { await navigator.clipboard.writeText(text); copy.textContent = '已复制'; }
    catch (error) { copy.textContent = error.message; }
  };
  result.append(copy); return result;
}
