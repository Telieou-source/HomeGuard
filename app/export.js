'use strict';
// The Export window. The file itself is made in server/export.js and saved where the person chooses.
(() => {
  const dlg = $('export'); const msg = (t) => { $('exMsg').textContent = t || ''; };
  $('exportOpen').onclick = () => { msg(''); $('exShow').hidden = true; $('exHide').checked = true; $('exParts').querySelector('[value=connections]').checked = false; dlg.showModal(); };
  $('exClose').onclick = () => dlg.close();
  $('exForm').onsubmit = async (e) => {
    e.preventDefault(); msg(''); $('exShow').hidden = true; $('exSave').disabled = true;
    try {
      const r = await call('export_save', { format: $('exForm').elements.format.value, parts: [...$('exParts').querySelectorAll('input:checked')].map((x) => x.value), hide: $('exHide').checked });
      if (r) { msg(`Saved ${r.count} ${r.count === 1 ? 'entry' : 'entries'} to ${r.name}.`); $('exShow').hidden = false; }
    } catch (x) { msg(x.message); }
    $('exSave').disabled = false;
  };
  $('exShow').onclick = () => call('export_show').catch((x) => msg(x.message));
})();
