'use strict';
// Remembers whether the person wants detection on, and turns it back on after HomeGuard was started at sign-in.
// Only Start detection and Stop detection change the choice. Quitting, signing out, an update or a crash never write it.
const fs = require('fs');
const path = require('path');

function createResume({ dir, ids, now = Date.now, sleep = (ms) => new Promise((r) => setTimeout(r, ms)), every = 5000, keepTrying = 5 * 60000, steady = 15000 }) {
  const FILE = path.join(dir, 'detection.json'); let wanted = false; let turn = 0; let waiting = false;
  try { const o = JSON.parse(fs.readFileSync(FILE, 'utf8')); wanted = o.on === true; if (typeof o.network === 'string' && o.network) ids.choose({ address: o.network }); } catch { /* never turned on */ }
  const save = () => { fs.mkdirSync(dir, { recursive: true }); fs.writeFileSync(`${FILE}.tmp`, JSON.stringify({ on: wanted, network: ids.chosen || '' }), { mode: 0o600 }); fs.renameSync(`${FILE}.tmp`, FILE); };
  const keep = (what) => { try { save(); } catch (e) { throw new Error(`${what}, but HomeGuard could not save that for the next sign-in. ${e.message}`); } };
  const end = () => { turn++; waiting = false; }; // the person decides now, or HomeGuard is quitting
  return {
    get wanted() { return wanted; }, get waiting() { return waiting; }, end,
    start() { end(); wanted = true; ids.start(); keep('Detection is starting'); },
    stop() { end(); wanted = false; ids.stop(); keep('Detection is off'); },
    choose(a) { ids.choose(a); keep('The network was chosen'); },
    // Returns once detection runs steadily, cannot run at all, or time is up.
    async afterSignIn() {
      if (!wanted || ids.state !== 'off') return; const me = ++turn; const mine = () => me === turn; const from = now(); waiting = true;
      const left = () => now() - from < keepTrying; let why = '';
      while (mine()) {
        // Early on, other adapters (of virtual machines, for example) can be ready before the real network. Watching one of those would look fine
        // and see nothing, so the first minute waits for the network the person picked, and after that for the one that leads to the internet.
        await ids.startAndWait({ network: now() - from < 60000 ? 'picked' : 'main' });
        while (mine() && ids.state === 'starting' && left()) await sleep(1000);
        if (mine() && ids.state === 'on') { const t = now(); while (mine() && ids.state === 'on' && now() - t < steady) await sleep(1000); if (mine() && ids.state === 'on') { waiting = false; return; } } // it can still stop right away while the network changes
        if (!mine()) return;
        why = ids.message || 'Suricata took too long to start.';
        if (ids.setupMissing || !left()) break;
        ids.say(`Detection was on before, so HomeGuard is turning it back on. ${why} Trying again.`);
        await sleep(every);
      }
      if (!mine()) return; waiting = false; if (ids.state !== 'off') ids.stop();
      ids.say(`Detection was on before, but could not be turned back on after you signed in, so it is off. ${why}`);
    },
  };
}
module.exports = { createResume };
