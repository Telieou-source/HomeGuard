'use strict';
// HomeGuard desktop app. It shows one local page; the page can only call the few actions listed in ACTIONS.
const { app, BrowserWindow, ipcMain, session, shell, safeStorage, clipboard, dialog, Menu, Tray, Notification, powerMonitor } = require('electron');
const fs = require('fs');
const path = require('path');
const { pathToFileURL } = require('url');
const { createCore, stopChecks, redactor, DATA } = require('../server/index.js');
const { createMonitor } = require('../server/monitor.js');
const { createResume } = require('../server/resume.js');
const { createIds, LINKS } = require('../server/ids.js');
const { createHome } = require('../server/home.js');
const { createPhone, tailscale, PORT: PHONE_PORT } = require('../server/phone.js');
const { createTune } = require('../server/tune.js');
const { createNotifier, blocked } = require('../server/notify.js');
const { summary } = require('../server/own-traffic.js');
const { namesOf } = require('./share-text.js');
const { createAway } = require('../server/away.js');
const EX = require('../server/export.js');
const { run, createClosing, createCloser, createLogin, hasTray, statusText } = require('./background.js');

const PAGE = path.join(__dirname, 'index.html');
const PAGE_URL = pathToFileURL(PAGE).href;
const ACTIONS = new Set(['security_check', 'all_details', 'save_baseline', 'whats_changed', 'request_fix', 'fix_status']);
const MONITOR = { monitor_start: 'start', monitor_stop: 'stop', monitor_clear: 'clear', monitor_read: 'read' };
const DETECT = { ids_start: 'start', ids_stop: 'stop', ids_choose: 'choose' }; // remembered for the next sign-in
const IDS = { ids_update: 'update', ids_clear: 'clear', ids_test: 'test', ids_read: 'read' };
const HOME = { home_read: 'read', home_scan: 'scan', home_set: 'setHome', home_label: 'label', home_known: 'known', home_forget: 'forget', link_add: 'add', link_remove: 'remove', share_on: 'shareOn', share_off: 'shareOff' };
const PHONE = { phone_add: 'add', phone_remove: 'remove', phone_off: 'off' };
// The name Windows knows the installed app by. It is the one the installer gives the Start menu entry, which is where notifications get their name and icon.
const APP_ID = 'io.github.telieou-source.homeguard'; if (process.platform === 'win32' && app.isPackaged) app.setAppUserModelId(APP_ID);
let win = null; let tray = null; let quitting = false; let leaving = false; let question = null;
let show = () => {}; // opens the window, set once HomeGuard is ready
const quit = () => { quitting = true; if (question) question.abort(); app.quit(); };
// "--quit" (used by the installer) asks the running HomeGuard to quit and waits for it. "--background" (sign-in) starts without the window.
const ASK = { quit: process.argv.includes('--quit'), background: process.argv.includes('--background') };

// The window never needs the network (only the IDS rule download and test, in server/ids.js, do), so the browser engine is cut off (no lookups, proxy, updates or spell-check downloads).
app.commandLine.appendSwitch('host-resolver-rules', 'MAP * ~NOTFOUND');
app.commandLine.appendSwitch('no-proxy-server');
app.commandLine.appendSwitch('disable-component-update');
app.commandLine.appendSwitch('disable-background-networking');

const first = app.requestSingleInstanceLock(ASK);
if (ASK.quit) {
  const end = Date.now() + 15000; const look = () => { if (first || Date.now() > end || app.requestSingleInstanceLock(ASK)) app.exit(0); else setTimeout(look, 400); };
  app.whenReady().then(look);
} else if (!first) app.quit();
else {
  app.on('second-instance', (_e, _argv, _dir, asked) => { if (asked && asked.quit) quit(); else if (!(asked && asked.background)) show(); });
  app.on('before-quit', () => { quitting = true; if (question) question.abort(); });
  app.whenReady().then(() => {
    // Only this person's account may look into HomeGuard's folder. Windows already sees to that.
    if (process.platform !== 'win32') try { fs.mkdirSync(DATA, { recursive: true }); fs.chmodSync(DATA, 0o700); for (const f of ['away.json']) if (fs.existsSync(path.join(DATA, f))) fs.chmodSync(path.join(DATA, f), 0o600); } catch { /* keep going */ }
    let lastCheck = null; let lastFile = null;
    const exe = `homeguard-link${process.platform === 'win32' ? '.exe' : ''}`; const helper = app.isPackaged ? path.join(process.resourcesPath, 'link', exe) : path.join(__dirname, '..', 'link', 'bin', `${process.platform}-${process.arch}`, exe); const own = app.isPackaged ? helper : null;
    const core = createCore({ source: 'App', waitMs: 300000, own, self: app.isPackaged ? process.env.APPIMAGE || process.execPath : null });
    let monitor = null; let home = null; const tune = createTune({ dataDir: DATA });
    let link = null; const ids = createIds({ link: { get active() { return !!link && link.active; }, owns: (c) => link.owns(c) }, dataDir: DATA, redact: redactor(null), onName: (ip, name) => monitor.learn(ip, name), tune, who: (port, ip) => monitor.who(port, ip), deviceOf: (ip, mac) => home.who(ip, mac) });
    // Pairing keys are kept with the system's own secret store where there is one.
    const seal = (t) => (safeStorage.isEncryptionAvailable() ? `s:${safeStorage.encryptString(t).toString('base64')}` : t);
    const unseal = (t) => (t.startsWith('s:') ? safeStorage.decryptString(Buffer.from(t.slice(2), 'base64')) : t);
    home = createHome({ dataDir: DATA, seal, unseal, version: app.getVersion(), getMonitor: () => monitor.own(), getIds: () => ids.read(), getAlerts: () => { const a = ids.alerts(); return [...monitor.own().alerts, ...a.filter((x) => !x.group), ...summary(a.filter((x) => x.group))]; } });
    monitor = createMonitor({ redact: redactor(null), extra: () => [...ids.alerts(), ...home.alerts()], tune, own, hide: () => { const h = home.read(); return { names: [...namesOf(h), require('os').userInfo().username], own6: h.own6 }; } });
    const detection = createResume({ dir: DATA, ids });
    home.start();
    // The private link is built in. If the Tailscale app already runs on this computer, that one is used and the built-in one stays off.
    const test = process.env.HOMEGUARD_TEST_CONTROL || '';
    link = createAway({ dir: DATA, seal, unseal, port: PHONE_PORT, control: test, bin: helper, name: `homeguard-${require('os').hostname().toLowerCase().replace(/[^a-z0-9]+/g, '-').slice(0, 40)}`, onLogin: (u) => { if (!test) shell.openExternal(u); else console.log(`LOGIN ${u}`); }, onAddress: () => phone.recheck() });
    // The person picks the place in the system's own save window; the page never sees or sets a path.
    const EXPORT = {
      async export_save({ format, parts, hide } = {}) {
        const f = { monitor: monitor.read(Infinity), home: home.read(), check: lastCheck, format, parts, hide: hide !== false, computer: require('os').hostname(), version: app.getVersion() }; const made = EX.build(f); const t = EX.FORMATS[format];
        const to = await dialog.showSaveDialog(win, { title: 'Export from HomeGuard', defaultPath: path.join(app.getPath('documents'), EX.fileName(format)), filters: [{ name: t.name, extensions: [t.ext] }] }); if (to.canceled || !to.filePath) return null;
        await fs.promises.writeFile(to.filePath, made.text, { mode: 0o600 }); lastFile = to.filePath; return { count: made.count, name: path.basename(to.filePath) };
      },
      export_show() { if (lastFile) shell.showItemInFolder(lastFile); },
    };
    const TUNE = { tune_add: 'add', tune_remove: 'remove' };
    const AWAY = { phone_read: () => null, phone_away: async (yes) => { if (!yes) await link.off(); else if (!tailscale()) link.connect(); await phone.away(yes); }, phone_login: () => link.login(), phone_signout: async () => { await link.signout(); await phone.away(false); } };
    const phone = createPhone({ dataDir: DATA, tail: () => (link.on ? link.address() : tailscale()), seal, unseal, address: () => home.address(), data: async () => ({ home: home.read(), monitor: monitor.read(), ids: await ids.read(), name: require('os').hostname(), version: app.getVersion() }) });
    phone.start(); link.start();
    // Everything HomeGuard started ends with it. The private link and Suricata may need a moment to close.
    let stopped = null; const stopAll = () => { stopped ||= (() => { detection.end(); monitor.stop(); ids.stop(); home.stop(); phone.stop(); stopChecks(); if (tray) tray.destroy(); tray = null; return Promise.race([Promise.all([link.stop(), ids.stopped()]), new Promise((r) => setTimeout(r, 6000))]); })(); return stopped; };
    app.on('will-quit', (e) => { const done = stopAll(); if (leaving) return; e.preventDefault(); done.then(() => app.exit(0)); });
    if (process.platform !== 'win32') powerMonitor.on('shutdown', () => { leaving = true; quit(); });
    // Pop-ups for new High alerts. A click opens the window at the alert; the page asks for it with alert_wanted.
    let wanted = null; let popProblem = ''; const pops = new Set();
    const pop = (title, body, ref, alert = false) => {
      if (!Notification.isSupported()) return; const n = new Notification({ title, body, ...(process.platform === 'linux' ? { icon: path.join(__dirname, 'icon.png') } : {}) });
      pops.add(n); if (pops.size > 20) pops.delete(pops.values().next().value); // kept, or a click on an older one would do nothing
      n.on('click', () => { pops.delete(n); if (alert) wanted = { ref }; show(); if (win) win.webContents.send('homeguard-open'); });
      n.on('show', () => { popProblem = ''; }); n.on('failed', (_e, err) => { pops.delete(n); popProblem = `The system did not show the last notification. ${String(err || '').slice(0, 200)}`.trim(); }); n.show();
    };
    const notifier = createNotifier({ dir: DATA, read: () => monitor.read(Infinity).alerts.filter((a) => a.severity === 'high'), inFront: () => !!win && win.isVisible() && !win.isMinimized() && win.isFocused(), show: (title, body, ref) => pop(title, body, ref, true) });
    setInterval(() => { if (quitting) return; try { notifier.tick(); } catch (e) { popProblem = `Notifications have a problem. ${e.message}`; } }, 3000).unref();
    // Settings
    const closing = createClosing(DATA); const login = createLogin({ exe: process.env.APPIMAGE || process.execPath, app });
    const settings = async () => ({ notify: notifier.on, notifyProblem: notifier.on ? (await blocked({ supported: Notification.isSupported(), appId: APP_ID, exec: run })) || popProblem : '', close: closing.choice, tray: await hasTray(), login: app.isPackaged && await login.on(), canLogin: app.isPackaged });
    const SETTINGS = { settings_read: settings, settings_set: async (a) => { if (a && a.close) closing.choose(a.close); if (a && typeof a.notify === 'boolean') notifier.set(a.notify); if (a && typeof a.login === 'boolean' && app.isPackaged) await login.set(a.login); return settings(); }, notify_try: () => { pop('HomeGuard notifications work', 'You will see one like this for a new High alert.', null); }, alert_wanted: () => { const w = wanted; wanted = null; return w; } };
    session.defaultSession.setSpellCheckerEnabled(false);
    // The app itself never uses the network or any device permission.
    session.defaultSession.webRequest.onBeforeRequest((d, cb) => cb({ cancel: !/^(file|devtools):/.test(d.url) }));
    session.defaultSession.setPermissionRequestHandler((_w, _p, cb) => cb(false));
    ipcMain.handle('homeguard', async (e, name, args) => {
      if (!e.senderFrame || e.senderFrame.url.split('#')[0] !== PAGE_URL || !(ACTIONS.has(name) || Object.hasOwn(MONITOR, name) || Object.hasOwn(IDS, name) || Object.hasOwn(DETECT, name) || Object.hasOwn(HOME, name) || Object.hasOwn(PHONE, name) || Object.hasOwn(AWAY, name) || Object.hasOwn(TUNE, name) || Object.hasOwn(EXPORT, name) || Object.hasOwn(SETTINGS, name) || name === 'copy_code' || name === 'copy_text' || name === 'open_link')) throw new Error('Not allowed.');
      if (name === 'open_link') { const to = { ...LINKS, claude: 'https://claude.ai/new' }; if (Object.hasOwn(to, args)) await shell.openExternal(to[args]); return { ok: true }; }
      if (name === 'copy_text') { clipboard.writeText(String(args || '').slice(0, 200000)); return { ok: true }; }
      if (name === 'copy_code') { const c = home.read().share; if (c) clipboard.writeText(c); return { ok: true }; }
      if (Object.hasOwn(EXPORT, name)) { try { return { ok: true, data: await EXPORT[name](args) }; } catch (err) { return { ok: false, error: err.message }; } }
      if (Object.hasOwn(SETTINGS, name)) { try { return { ok: true, data: await SETTINGS[name](args) }; } catch (err) { return { ok: false, error: err.message }; } }
      if (HOME[name]) { try { return { ok: true, data: await home[HOME[name]](args) }; } catch (err) { return { ok: false, error: err.message }; } }
      if (Object.hasOwn(TUNE, name)) { try { tune[TUNE[name]](args); return { ok: true }; } catch (err) { return { ok: false, error: err.message }; } }
      if (Object.hasOwn(AWAY, name)) { try { await AWAY[name](args); return { ok: true, data: { ...phone.read(), link: link.read() } }; } catch (err) { return { ok: false, error: err.message }; } }
      if (PHONE[name]) { try { return { ok: true, data: await phone[PHONE[name]](args) }; } catch (err) { return { ok: false, error: err.message }; } }
      if (Object.hasOwn(DETECT, name)) { try { detection[DETECT[name]](args); return { ok: true }; } catch (err) { return { ok: false, error: err.message }; } }
      if (IDS[name]) { try { return { ok: true, data: await ids[IDS[name]](args) }; } catch (err) { return { ok: false, error: err.message }; } }
      try { const data = MONITOR[name] ? monitor[MONITOR[name]]() : await core.call(name, args); if (name === 'security_check' && data && data.findings) lastCheck = data; return { ok: true, data }; } catch (err) { return { ok: false, error: err.message }; }
    });
    if (process.platform !== 'darwin') Menu.setApplicationMenu(null);
    const closed = createCloser({ closing, canHide: hasTray, quit, hide: () => { if (win) win.hide(); makeTray(); },
      async ask() {
        question = new AbortController(); const near = process.platform === 'win32' ? 'an icon near the clock (Windows may keep it behind the ^ arrow)' : process.platform === 'darwin' ? 'an icon in the menu bar' : 'an icon in the panel';
        try {
          const r = await dialog.showMessageBox(win, { type: 'question', title: 'HomeGuard', message: 'Keep HomeGuard running in the background?', detail: `Everything that is on now, such as monitoring, detection and your phone's access, then keeps working. HomeGuard stays as ${near}.\n\nIf you quit, all of it stops. Your answer is remembered. You can change it under Settings.`, buttons: ['Keep running', 'Quit HomeGuard', 'Cancel'], defaultId: 0, cancelId: 2, noLink: true, signal: question.signal });
          return ['background', 'quit'][r.response] || null;
        } finally { question = null; }
      } });
    const open = () => {
      win = new BrowserWindow({ width: 1280, height: 900, minWidth: 480, minHeight: 480, title: 'HomeGuard', show: false, icon: process.platform === 'linux' ? path.join(__dirname, 'icon.png') : undefined,
        webPreferences: { preload: path.join(__dirname, 'preload.js'), contextIsolation: true, sandbox: true, nodeIntegration: false, spellcheck: false } });
      const w = win;
      w.webContents.on('will-navigate', (e) => e.preventDefault());
      w.webContents.setWindowOpenHandler(() => ({ action: 'deny' }));
      w.webContents.on('render-process-gone', () => { if (!quitting && !w.isDestroyed() && !w.isVisible()) w.destroy(); }); // a page lost while hidden is made again on the next open
      w.once('ready-to-show', () => w.show());
      w.on('close', (e) => { if (quitting) return; e.preventDefault(); if (leaving) quit(); else closed(); });
      w.on('query-session-end', () => { leaving = true; setTimeout(() => { leaving = false; }, 60000).unref(); }); // Windows is signing out or shutting down, unless another program stops it
      w.on('session-end', () => { quitting = true; stopAll(); });
      w.on('closed', () => { if (win === w) win = null; });
      w.loadFile(PAGE);
    };
    // On Linux and a Mac, a new version can be installed while this one runs in the background. Opening HomeGuard then starts the new one.
    const replaced = () => { try { return JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'package.json'), 'utf8')).version !== app.getVersion(); } catch { return false; } };
    show = () => { if (quitting) return; if (!(win && win.isVisible()) && replaced()) { app.relaunch({ args: process.argv.slice(1).filter((a) => a !== '--background') }); quit(); return; } if (!win) { open(); return; } if (win.isMinimized()) win.restore(); win.show(); win.focus(); };

    // The icon that stays when the window is closed
    const status = () => statusText({ monitoring: monitor.running, detection: detection.waiting && ids.state === 'off' ? 'starting' : ids.state, alerts: monitor.read(0).now.alerts });
    const menu = (text) => Menu.buildFromTemplate([{ label: 'Open HomeGuard', click: () => show() }, { type: 'separator' }, { label: text, enabled: false }, { type: 'separator' }, { label: 'Quit HomeGuard', click: quit }]);
    const makeTray = () => {
      if (tray || quitting) return;
      tray = new Tray(path.join(__dirname, 'tray', { win32: 'tray.ico', darwin: 'trayTemplate.png' }[process.platform] || 'tray.png')); let last = '';
      const update = () => { if (!tray) return; const text = status(); if (text === last) return; last = text; tray.setToolTip(`HomeGuard: ${text}`); if (process.platform === 'linux') tray.setContextMenu(menu(text)); };
      tray.on('click', () => show()); if (process.platform !== 'linux') tray.on('right-click', () => tray.popUpContextMenu(menu(status())));
      update(); setInterval(update, 10000).unref();
    };
    hasTray().then((yes) => { if (yes) makeTray(); });

    monitor.start(); // also without the window
    const atLogin = () => { const l = app.getLoginItemSettings(); return l.openAtLogin && l.wasOpenedAtLogin; };
    if (ASK.background || (process.platform === 'darwin' && atLogin())) {
      detection.afterSignIn();
      // At sign-in the desktop may still be starting. If it never offers a place for the icon, the window opens as usual.
      (async () => { for (let i = 0; i < 20 && !quitting; i++) { if (await hasTray()) { makeTray(); return; } await new Promise((r) => setTimeout(r, 2000)); } show(); })();
    } else open();
    app.on('activate', () => show());
  });
  app.on('window-all-closed', () => {}); // HomeGuard ends through quit(), not with its window
}
