'use strict';
// Downloads the current detection rules and checks that the few rules HomeGuard groups still have these numbers and names. Needs the internet.
const fs = require('fs'); const os = require('os'); const path = require('path');
const { createIds } = require('../server/ids.js'); const { RULES } = require('../server/own-traffic.js');
(async () => {
  const d = fs.mkdtempSync(path.join(os.tmpdir(), 'hg-')); const i = createIds({ dataDir: d }); await i.updateAndWait(); console.log(i.message); let bad = 0; const lines = fs.readFileSync(path.join(d, 'ids', 'homeguard.rules'), 'utf8').split('\n');
  for (const [sid, name] of RULES) { const l = lines.find((x) => x.includes(`sid:${sid};`)); const ok = !!l && l.includes(`msg:"${name}"`); if (!ok) bad++; console.log(ok ? 'PASS' : 'FAIL', sid, name, ok ? /signature_severity \w+/.exec(l) : `| that number: ${l ? /msg:"[^"]*"/.exec(l) : 'none'} | that name: ${lines.filter((x) => x.includes(`msg:"${name}"`)).map((x) => /sid:\d+/.exec(x)[0]).join() || 'none'}`); }
  process.exit(bad ? 1 : 0);
})();
