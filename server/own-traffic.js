'use strict';
// HomeGuard's private link is normal traffic to HomeGuard, but not to Suricata. These few rules describe it, and are grouped on one line, never
// hidden. Two things must both be true: the rule is one of these, at Low or "For information", and the helper that HomeGuard itself started
// reported that very connection as its own. Other programs, malware included, set off the same rules, so a name or a likely program is not enough.
// Left out on purpose: lookups of Tailscale's names. On Windows the system's own service sends those, so nothing ties them to the helper.
const RULES = new Map([
  [2016149, 'ET INFO Session Traversal Utilities for NAT (STUN Binding Request)'],
  [2016150, 'ET INFO Session Traversal Utilities for NAT (STUN Binding Response)'],
  [2071648, 'ET INFO Tailscale Control Pane in TLS SNI'],
  [2071656, 'ET INFO Tailscale DERP Relay Server in TLS SNI'],
  [2060251, 'ET INFO Go-http-client User-Agent Observed Outbound'],
  [2024897, 'ET USER_AGENTS Go HTTP Client User-Agent'],
]);
const TITLE = "HomeGuard's private link: normal traffic";
const normalRule = (a, severity) => (a.gid || 1) === 1 && RULES.get(a.signature_id) === a.signature && (severity === 'low' || severity === 'info');

// The helper's connections, from its own reports. An address is compared in one form, so "::ffff:1.2.3.4" and "1.2.3.4" are the same.
const bare = (ip) => { const s = String(ip || '').toLowerCase().replace(/%.*$/, ''); const m = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/.exec(s); if (m) return m[1]; if (!s.includes(':')) return s; try { return new URL(`http://[${s}]/`).hostname.slice(1, -1); } catch { return s; } };
function createSockets({ now = Date.now, keep = 5 * 60000, keepUdp = 10000 } = {}) {
  const tcp = new Map(); let udp = new Map(); // id -> { key, closed }, port -> closed
  const port = (p) => Number.isInteger(p) && p > 0 && p < 65536;
  return {
    clear() { tcp.clear(); udp.clear(); },
    hear(s) {
      if (!s || !Number.isInteger(s.id)) return; if (s.closed) { const c = tcp.get(s.id); if (c) c.closed = now(); return; }
      const m = /^(?:\[([0-9a-f:.]+)\]|([\d.]+)):(\d{1,5})$/i.exec(s.remote || ''); if (!m || !port(s.port)) return; tcp.set(s.id, { key: `${s.port}|${bare(m[1] || m[2])}|${+m[3]}`, closed: 0 });
      for (const [k, c] of tcp) if (tcp.size > 5000 || (c.closed && now() - c.closed > keep)) tcp.delete(k);
    },
    ports(list) { const open = new Set((Array.isArray(list) ? list : []).filter(port)); for (const p of open) udp.set(p, 0); for (const [p, closed] of udp) if (!open.has(p)) { if (!closed) udp.set(p, now()); else if (now() - closed > keepUdp) udp.delete(p); } },
    // here: this computer's port. Rules fire while a connection is open or soon after, when Suricata writes its log.
    owns({ proto, here, remote, there }) {
      if (proto === 'UDP') return udp.has(here) && (!udp.get(here) || now() - udp.get(here) <= keepUdp); if (proto !== 'TCP') return false;
      const key = `${here}|${bare(remote)}|${there}`; for (const c of tcp.values()) if (c.key === key && (!c.closed || now() - c.closed <= keep)) return true; return false;
    },
  };
}
// One line that stands for the whole group where there is no room to open it: on the phone and on linked computers.
const summary = (items) => (items.length ? [{ severity: 'info', title: TITLE, about: '', detail: `${items.length} ${items.length === 1 ? 'kind' : 'kinds'} of alert that fit HomeGuard's own link. Open HomeGuard on that computer to see each one.`, first: Math.min(...items.map((a) => a.first)), last: Math.max(...items.map((a) => a.last)), count: items.reduce((n, a) => n + a.count, 0), tune: null }] : []);
module.exports = { RULES, TITLE, normalRule, createSockets, summary };
