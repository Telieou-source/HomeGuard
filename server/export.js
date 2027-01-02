'use strict';
// Turns what HomeGuard shows into a file the person saves: a readable report, a spreadsheet, or one JSON record per line.
// Every format is made from the same plain records, and private details are hidden first unless the person turns that off.
const { TITLE } = require('./own-traffic');
const { hider, namesOf } = require('../app/share-text.js');

const PARTS = { alerts: 'Alerts', expected: 'Expected alerts', findings: 'Security check findings', devices: 'Devices on the home network', connections: 'Live connections' };
const FORMATS = { html: { ext: 'html', name: 'Report' }, csv: { ext: 'csv', name: 'Spreadsheet' }, jsonl: { ext: 'jsonl', name: 'JSON lines' } };
const LEVEL = { high: 'High', medium: 'Medium', low: 'Low', info: 'For information' };
const COLS = ['type', 'level', 'title', 'details', 'address', 'count', 'first', 'last', 'note'];
const iso = (t) => { const d = t ? new Date(t) : null; return d && !Number.isNaN(+d) ? d.toISOString() : ''; };
const join = (...x) => x.filter(Boolean).join('. ').replace(/\.\. /g, '. ');

function records({ monitor, home, check, parts }) {
  const out = []; const want = (p) => parts.includes(p); const add = (type, r) => out.push(Object.fromEntries(COLS.map((c) => [c, c === 'type' ? type : r[c] ?? ''])));
  if (want('alerts')) for (const a of monitor.alerts) add('alerts', { level: a.severity, title: a.title, details: a.detail, count: a.count, first: iso(a.first), last: iso(a.last), note: a.about });
  if (want('alerts')) for (const a of monitor.grouped || []) add('alerts', { level: a.severity, title: a.title, details: a.detail, count: a.count, first: iso(a.first), last: iso(a.last), note: TITLE });
  if (want('expected')) for (const m of monitor.expected.items) add('expected', { level: m.severity, title: m.title, details: join(`Hidden: ${m.what}`, m.until && `Until ${iso(m.until)}`), count: m.seen, first: iso(m.added), last: iso(m.last), note: m.note });
  if (want('findings') && check) for (const f of check.findings) add('findings', { level: f.severity, title: f.title, details: f.evidence, last: iso(check.checkedAt), note: f.advice });
  if (want('devices')) for (const d of home.devices) add('devices', { title: d.title, details: join(d.self && 'This computer', d.router && 'Router', d.known ? 'Known' : 'Not marked as known', d.online ? 'Online' : 'Offline', d.maker && `Made by ${d.maker}`, d.mac), address: d.ip, first: iso(d.first), last: iso(d.last) });
  if (want('connections')) for (const c of monitor.live) add('connections', { title: c.process || 'Program not visible', details: join(`${c.incoming ? 'From' : 'To'} ${c.host || c.remote}, port ${c.port}`, c.scope === 'internet' ? 'Internet' : 'Home network', c.signer && `Signed by ${c.signer}`), address: c.remote, first: iso(c.first) });
  return out;
}

// A cell that starts like a formula would run in a spreadsheet, and names here can be chosen by others.
const cell = (v) => { let s = String(v).replace(/\u0000/g, ''); if (typeof v !== 'number' && /^[\s]*[=+\-@|%]|^[\t\r\n]/.test(s)) s = `'${s}`; return /[",\r\n;']/.test(s) ? `"${s.replace(/"/g, '""')}"` : s; };
const csv = (rows) => `\ufeff${[COLS, ...rows.map((r) => COLS.map((c) => r[c]))].map((l) => l.map(cell).join(',')).join('\r\n')}\r\n`;
const jsonl = (rows, meta) => rows.map((r) => `${JSON.stringify({ time: r.last || r.first || iso(meta.at), source: 'HomeGuard', ...Object.fromEntries(Object.entries(r).filter(([, v]) => v !== '')) })}\n`).join('');

const esc = (s) => String(s).replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
function html(rows, meta) {
  const when = (t) => (t ? new Date(t).toLocaleString() : ''); const n = (l) => rows.filter((r) => r.type === 'alerts' && r.level === l).length;
  const section = (p) => {
    const list = rows.filter((r) => r.type === p); const level = list.some((r) => r.level); const addr = list.some((r) => r.address); const count = list.some((r) => r.count !== ''); const first = list.some((r) => r.first); const last = list.some((r) => r.last);
    const head = [level && 'Level', 'What', addr && 'Address', count && 'Times', first && 'First', last && 'Last'].filter(Boolean);
    const none = p === 'findings' && !meta.checked ? 'No security check was run since HomeGuard started.' : 'None.';
    return `<h2>${PARTS[p]} (${list.length})</h2>${list.length ? `<table><thead><tr>${head.map((h) => `<th>${h}</th>`).join('')}</tr></thead><tbody>${list.map((r) => `<tr>${level ? `<td class="s ${esc(r.level)}">${esc(LEVEL[r.level] || '')}</td>` : ''}<td class="w"><b>${esc(r.title)}</b>${r.details ? `<p>${esc(r.details)}</p>` : ''}${r.note ? `<p class="n">${esc(r.note)}</p>` : ''}</td>${addr ? `<td>${esc(r.address)}</td>` : ''}${count ? `<td>${esc(r.count)}</td>` : ''}${first ? `<td class="t">${esc(when(r.first))}</td>` : ''}${last ? `<td class="t">${esc(when(r.last))}</td>` : ''}</tr>`).join('')}</tbody></table>` : `<p>${none}</p>`}`;
  };
  return `<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>HomeGuard report</title><style>
body{font:15px/1.5 system-ui,sans-serif;color:#17211c;background:#fff;max-width:1100px;margin:32px auto;padding:0 20px}h1{margin:0 0 4px}h2{margin:30px 0 8px;font-size:19px}
table{border-collapse:collapse;width:100%;font-size:14px}th,td{text-align:left;vertical-align:top;padding:7px 10px 7px 0;border-bottom:1px solid #d5ddd8}th,.s{white-space:nowrap}.w{width:60%;overflow-wrap:anywhere}.t{min-width:90px}
td p{margin:2px 0;color:#45524b}td .n{color:#17211c}.high{color:#b3261e;font-weight:600}.medium{color:#8a5300;font-weight:600}.low,.info{color:#45524b}tr{break-inside:avoid}thead{display:table-header-group}
</style></head><body><h1>HomeGuard report</h1>
<p>Made ${esc(when(meta.at))} with HomeGuard ${esc(meta.version)}.${meta.parts.includes('alerts') ? ` ${n('high')} high and ${n('medium')} medium alerts.` : ''} ${meta.since ? `Alerts cover the time since ${esc(when(meta.since))}.` : ''}</p>
<p>${meta.hide ? 'Home addresses, device names and account names were replaced with words in [brackets]. Site and program names are still shown.' : 'This report contains home addresses, device names and hardware addresses. Share it with care.'} An alert is a reason to look, not proof of an attack.</p>
${meta.parts.map(section).join('\n')}
</body></html>
`;
}

// home.devices etc. are what the window shows; names are everything that would identify this home.
function build({ monitor, home, check = null, format, parts, hide = true, computer = '', version = '', at = Date.now() }) {
  if (!Object.hasOwn(FORMATS, format)) throw new Error('Choose a file type.');
  const list = Object.keys(PARTS).filter((p) => Array.isArray(parts) && parts.includes(p)); if (!list.length) throw new Error('Choose at least one thing to export.');
  let rows = records({ monitor, home, check, parts: list });
  if (hide) {
    const names = [computer, ...namesOf(home)];
    const clean = hider(names, home.own6 || []); rows = rows.map((r) => ({ ...r, title: clean(r.title), details: clean(r.details), address: clean(r.address), note: clean(r.note) }));
  }
  const meta = { at, version, hide, parts: list, since: list.includes('alerts') ? monitor.started : null, checked: !!check };
  return { text: format === 'html' ? html(rows, meta) : format === 'csv' ? csv(rows) : jsonl(rows, meta), count: rows.length };
}
const fileName = (format, at = new Date()) => `HomeGuard-${format === 'html' ? 'report' : 'export'}-${at.getFullYear()}-${String(at.getMonth() + 1).padStart(2, '0')}-${String(at.getDate()).padStart(2, '0')}.${FORMATS[format].ext}`;
module.exports = { records, build, fileName, FORMATS, PARTS };
