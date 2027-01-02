'use strict';
// Pop-ups for new High alerts. Decides when one is due and what it may say; showing it is up to app/main.js.
// A pop-up can be read on the lock screen, and names in alerts can be chosen by others. So HomeGuard's own alerts are told by their kind only, and
// a detection rule's name is cleaned and cut short. Addresses, sites, and names of devices, accounts and programs are left out.
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { hider } = require('../app/share-text.js');

const DAY = 864e5; const KINDS = { prog: 'A program that went online needs a look', in: 'A program was reached from the internet', port: 'A program made an unusual connection', listen: 'A program opened a port', sweep: 'Possible network scan from this computer', scan: 'Possible port scan from this computer', beacon: 'A program checks in regularly' };

function tidy(t, { names = [], own6 = [] } = {}) {
  let s = hider(names, own6)(String(t || '').normalize('NFKC').slice(0, 1000));
  s = s.replace(/[\p{C}\p{Zl}\p{Zp}<>&]/gu, ' ').replace(/\[[a-z ]+ \d+\]/g, ' ');
  s = s.replace(/\b[a-z][a-z0-9+.-]*:\/\/\S*/gi, ' ').replace(/\b\d{1,3}(?:\.\d{1,3}){3}\b(?::\d+)?/g, ' ').replace(/(?<![\w:])(?:[0-9a-f]{0,4}:){2,}[0-9a-f:.]*/gi, ' ').replace(/\([^()]*\.[^()]*\)/g, ' ').replace(/\S+@\S+/g, ' ');
  s = s.replace(/(?<![\w/.-])(?:[a-z0-9-]+\s?\.\s?)+[a-z]{2,}(?![\w/-])/gi, ' ').replace(/\s+/g, ' ').trim();
  return [...s].length > 80 ? `${[...s].slice(0, 79).join('').trim()}…` : s;
}
// What a pop-up may say about one alert.
function plain(a, hide) {
  const t = a.tune || {}; const away = /^link:/.test(t.device || ''); let s = null;
  if (t.kind === 'own') { const k = String(t.rule).split('|')[0]; s = Object.hasOwn(KINDS, k) ? KINDS[k] : null; } else if (t.kind === 'ids') s = tidy(a.title.replace(/^.*?IDS: /s, ''), hide);
  s ||= 'Something serious was noticed'; return a.linked || away ? `${s.replace(/ from this computer$/, '')} (on another computer or sensor)` : s;
}
const refOf = (a) => a.ref || crypto.createHash('sha256').update(String(a.title)).digest('hex').slice(0, 20);

// read: the High alerts shown now. inFront: is the person looking at HomeGuard? show(title, text, ref): one pop-up; ref is null for several alerts.
function createNotifier({ dir, read, inFront, show, now = Date.now, gap = 60000, settle = 4000 }) {
  const FILE = path.join(dir, 'notify.json'); let on = true; let seen = new Map(); let waiting = new Set(); let since = 0; let lastShown = -Infinity; const born = now(); let firstUse = true; let saved = 0; let dirty = false;
  try { const o = JSON.parse(fs.readFileSync(FILE, 'utf8')); on = o.on !== false; if (Array.isArray(o.seen)) { seen = new Map(o.seen.filter((x) => Array.isArray(x) && typeof x[0] === 'string').map(([r, f, at]) => [r, { first: +f || 0, at: +at || 0 }])); firstUse = false; } } catch { /* first use, or damaged: what is already there counts as old */ }
  const save = () => { dirty = false; saved = now(); fs.mkdirSync(dir, { recursive: true }); fs.writeFileSync(`${FILE}.tmp`, JSON.stringify({ on, seen: [...seen].map(([r, s]) => [r, s.first, s.at]) }), { mode: 0o600 }); fs.renameSync(`${FILE}.tmp`, FILE); };
  return {
    get on() { return on; }, set(v) { on = !!v; waiting.clear(); save(); },
    tick() {
      const t = now(); const list = new Map(read().map((a) => [refOf(a), a])); const quiet = !on || inFront();
      for (const [ref, a] of list) {
        const s = seen.get(ref);
        // The same alert is told once. After a restart or a cleared list it has a new start time, and is then told again only if it was away for a day.
        const fresh = !s || (s.first !== a.first && t - s.at > DAY); const old = firstUse && a.first < born;
        if (fresh) { seen.delete(ref); dirty = true; if (!quiet && !old) { if (!waiting.size) since = t; waiting.add(ref); } }
        if (!s || s.first !== a.first || t - s.at > 3600000) { seen.set(ref, { first: a.first, at: t }); dirty = true; }
      }
      if (quiet) waiting.clear(); for (const r of waiting) if (!list.has(r)) waiting.delete(r); // seen in the window, or marked as expected meanwhile
      while (seen.size > 3000) seen.delete(seen.keys().next().value);
      if (dirty && (t - saved > 2000)) try { save(); } catch { /* told again after a restart at worst */ }
      if (!waiting.size || t - since < settle || t - lastShown < gap) return;
      const refs = [...waiting]; waiting = new Set(); lastShown = t;
      if (refs.length === 1) show('New High alert', list.get(refs[0]).plain, refs[0]); else show(`${refs.length} new High alerts`, 'Open HomeGuard to see what they are.', null);
    },
  };
}

// Whether the system lets HomeGuard show pop-ups. Returns what to tell the person, or ''.
async function blocked({ platform = process.platform, supported = true, appId = '', exec }) {
  if (!supported) return 'This system cannot show notifications.';
  if (platform === 'win32') {
    const reg = path.join(process.env.SystemRoot || 'C:\\Windows', 'System32', 'reg.exe'); const V = 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion'; const off = async (key, name) => { const r = await exec(reg, ['query', key, '/v', name]); return r.ok && /REG_DWORD\s+0x0\b/i.test(r.out); };
    if (await off(`${V}\\PushNotifications`, 'ToastEnabled')) return 'Windows notifications are turned off. Turn them on in Windows under Settings > System > Notifications.';
    if (await off(`${V}\\Notifications\\Settings\\${appId}`, 'Enabled')) return 'Windows notifications are turned off for HomeGuard. Turn them on in Windows under Settings > System > Notifications.';
  }
  if (platform === 'linux') { const r = await exec('gdbus', ['call', '--session', '--dest', 'org.freedesktop.Notifications', '--object-path', '/org/freedesktop/Notifications', '--method', 'org.freedesktop.Notifications.GetServerInformation']); if (!r.ok && r.code !== 'ENOENT') return 'This desktop does not show notifications.'; }
  return '';
}
module.exports = { createNotifier, plain, tidy, blocked };
