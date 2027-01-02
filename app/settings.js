'use strict';
// The Settings window: what closing HomeGuard does, and starting at sign-in.
(() => {
  const dlg = $('settings'); const msg = (t) => { $('setMsg').textContent = t || ''; };
  const draw = (s) => {
    for (const r of $('setForm').elements.close) { r.checked = r.value === s.close; r.disabled = !s.tray; }
    $('setTray').hidden = s.tray; $('setNotify').checked = s.notify; $('setNotifyWhy').textContent = s.notifyProblem; $('setNotifyTry').disabled = !s.notify; $('setLogin').checked = s.login; $('setLogin').disabled = !s.canLogin; $('setLoginWhy').hidden = s.canLogin;
  };
  const change = async (x) => { msg(''); try { draw(await call('settings_set', x)); msg('Saved.'); } catch (e) { draw(await call('settings_read')); msg(e.message); } };
  $('settingsOpen').onclick = async () => { msg(''); try { draw(await call('settings_read')); dlg.showModal(); } catch (e) { say(e.message); } };
  $('setClose').onclick = () => dlg.close();
  $('setForm').onsubmit = (e) => e.preventDefault();
  for (const r of $('setForm').elements.close) r.onchange = () => change({ close: r.value });
  $('setNotify').onchange = () => change({ notify: $('setNotify').checked });
  $('setNotifyTry').onclick = async () => { msg(''); try { await call('notify_try'); await new Promise((r) => setTimeout(r, 1500)); const s = await call('settings_read'); draw(s); msg(s.notifyProblem ? '' : 'Sent. If nothing appeared, look at the notification settings of this computer, and at Do Not Disturb.'); } catch (e) { msg(e.message); } };
  $('setLogin').onchange = () => change({ login: $('setLogin').checked });
})();
