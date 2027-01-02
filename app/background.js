'use strict';
// Running without the window: what closing it does, starting at sign-in, and whether this system can show an icon to get it back.
// No Electron in here, so tests/run.js can check it.
const { execFile } = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');

const CHOICES = ['ask', 'background', 'quit'];
const run = (cmd, args) => new Promise((ok) => execFile(cmd, args, { timeout: 8000, windowsHide: true }, (e, out) => ok({ ok: !e, code: e && e.code, out: String(out || '') })));

function createClosing(dir) {
  const FILE = path.join(dir, 'background.json'); let close = 'ask';
  try { const o = JSON.parse(fs.readFileSync(FILE, 'utf8')); if (CHOICES.includes(o.close)) close = o.close; } catch { /* not chosen yet */ }
  return {
    get choice() { return close; },
    choose(v) { if (!CHOICES.includes(v)) throw new Error('Not understood.'); close = v; fs.mkdirSync(dir, { recursive: true }); fs.writeFileSync(`${FILE}.tmp`, JSON.stringify({ close }), { mode: 0o600 }); fs.renameSync(`${FILE}.tmp`, FILE); },
  };
}

// What happens when the person closes the window. "ask" answers "background", "quit" or null (keep the window).
function createCloser({ closing, canHide, ask, hide, quit }) {
  let busy = false;
  return async () => {
    if (busy) return; busy = true;
    try {
      if (!(await canHide())) { quit(); return; } // without an icon the window could not be found again
      let c = closing.choice;
      if (c === 'ask') { c = await ask(); if (c !== 'background' && c !== 'quit') return; try { closing.choose(c); } catch { /* asked again next time */ } }
      if (c === 'quit') quit(); else hide();
    } finally { busy = false; }
  };
}

// Linux desktops show icons through a StatusNotifierWatcher. Some have none, GNOME without its extension for example.
async function hasTray({ platform = process.platform, exec = run } = {}) {
  if (platform !== 'linux') return true;
  const W = 'org.kde.StatusNotifierWatcher'; const O = '/StatusNotifierWatcher'; const P = 'IsStatusNotifierHostRegistered'; const G = 'org.freedesktop.DBus.Properties.Get';
  for (const [c, a] of [['gdbus', ['call', '--session', '--dest', W, '--object-path', O, '--method', G, W, P]], ['dbus-send', ['--session', '--print-reply', `--dest=${W}`, O, G, `string:${W}`, `string:${P}`]], ['busctl', ['--user', 'get-property', W, O, W, P]]]) { const r = await exec(c, a); if (r.ok) return /\btrue\b/.test(r.out); }
  return false;
}

// Starting at sign-in, for this person only and without administrator rights. Windows: the Run list in their part of the registry.
// Linux: a file in their autostart folder, which the desktop ignores once the program is gone. Mac: the system's login items.
function createLogin({ platform = process.platform, exe, app = null, exec = run, config = process.env.XDG_CONFIG_HOME || path.join(os.homedir(), '.config') }) {
  const KEY = 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion'; const V = ['/v', 'HomeGuard'];
  const reg = (...a) => exec(path.join(process.env.SystemRoot || 'C:\\Windows', 'System32', 'reg.exe'), a);
  const FILE = path.join(config, 'autostart', 'homeguard.desktop');
  const entry = () => {
    const q = exe.replace(/["`$\\]/g, '\\$&').replace(/\\/g, '\\\\').replace(/%/g, '%%');
    return `[Desktop Entry]\nType=Application\nName=HomeGuard\nComment=Home security, in the background\nTryExec=${exe.replace(/\\/g, '\\\\')}\nExec="${q}" --background\nIcon=homeguard\nTerminal=false\n`;
  };
  return {
    async on() {
      if (platform === 'win32') {
        const r = await reg('query', `${KEY}\\Run`, ...V); if (!r.ok || !r.out.toLowerCase().includes(`"${exe.toLowerCase()}" --background`)) return false;
        const t = await reg('query', `${KEY}\\Explorer\\StartupApproved\\Run`, ...V); const m = /REG_BINARY\s+([0-9a-f]{2})/i.exec(t.out); return !(t.ok && m && parseInt(m[1], 16) % 2); // turned off in Task Manager
      }
      if (platform === 'darwin') return app.getLoginItemSettings().openAtLogin;
      try { const t = fs.readFileSync(FILE, 'utf8'); return !/^Hidden=true|^X-GNOME-Autostart-enabled=false/m.test(t); } catch { return false; }
    },
    async set(yes) {
      if (platform === 'win32') {
        await reg('delete', `${KEY}\\Explorer\\StartupApproved\\Run`, ...V, '/f');
        if (yes) await reg('add', `${KEY}\\Run`, ...V, '/t', 'REG_SZ', '/d', `"${exe}" --background`, '/f'); else await reg('delete', `${KEY}\\Run`, ...V, '/f');
      } else if (platform === 'darwin') app.setLoginItemSettings({ openAtLogin: !!yes });
      else if (yes) { if (/[\n\r]/.test(exe)) throw new Error('HomeGuard is in a folder whose name does not work for this.'); fs.mkdirSync(path.dirname(FILE), { recursive: true }); fs.writeFileSync(FILE, entry()); } else fs.rmSync(FILE, { force: true });
      if ((await this.on()) !== !!yes) throw new Error(platform === 'darwin' ? 'The Mac did not accept this yet. Look under System Settings > General > Login Items.' : 'The system did not accept this change.');
    },
  };
}

const statusText = ({ monitoring, detection, alerts }) => `Monitoring ${monitoring ? 'on' : 'off'}, detection ${detection === 'on' ? 'on' : detection === 'starting' ? 'starting' : 'off'}, ${alerts || 'no'} high or medium ${alerts === 1 ? 'alert' : 'alerts'}`;

module.exports = { run, createClosing, createCloser, createLogin, hasTray, statusText, CHOICES };
