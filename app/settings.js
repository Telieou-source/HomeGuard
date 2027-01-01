'use strict';
// The Settings window: what closing HomeGuard does, and starting at sign-in.
(() => {
  const dlg = $('settings'); const msg = (t) => { $('setMsg').textContent = t || ''; };
  const draw = (s) => {
    for (const r of $('setForm').elements.close) { r.checked = r.value === s.close; r.disabled = !s.tray; }
    $('setTray').hidden = s.tray; $('setLogin').checked = s.login; $('setLogin').disabled = !s.canLogin; $('setLoginWhy').hidden = s.canLogin;
  };
  const change = async (x) => { msg(''); try { draw(await call('settings_set', x)); msg('Saved.'); } catch (e) { draw(await call('settings_read')); msg(e.message); } };
  $('settingsOpen').onclick = async () => { msg(''); try { draw(await call('settings_read')); dlg.showModal(); } catch (e) { say(e.message); } };
  $('setClose').onclick = () => dlg.close();
  $('setForm').onsubmit = (e) => e.preventDefault();
  for (const r of $('setForm').elements.close) r.onchange = () => change({ close: r.value });
  $('setLogin').onchange = () => change({ login: $('setLogin').checked });
})();
