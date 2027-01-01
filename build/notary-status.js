'use strict';
// Shows what Apple says about the Mac apps sent to it. Needs APPLE_API_KEY (the .p8 text), APPLE_API_KEY_ID and APPLE_API_ISSUER.
const crypto = require('crypto');

const { APPLE_API_KEY: key, APPLE_API_KEY_ID: kid, APPLE_API_ISSUER: iss } = process.env;
if (!key || !kid || !iss) { console.error('The three Apple API secrets are needed. See build/mac-signing.md.'); process.exit(1); }
const b = (o) => Buffer.from(JSON.stringify(o)).toString('base64url'); const now = Math.floor(Date.now() / 1000);
const head = `${b({ alg: 'ES256', kid: kid.trim(), typ: 'JWT' })}.${b({ iss: iss.trim(), iat: now, exp: now + 600, aud: 'appstoreconnect-v1' })}`;
const token = `${head}.${crypto.sign('sha256', Buffer.from(head), { key, dsaEncoding: 'ieee-p1363' }).toString('base64url')}`;
(async () => {
  const r = await fetch('https://appstoreconnect.apple.com/notary/v2/submissions', { headers: { Authorization: `Bearer ${token}` } });
  if (!r.ok) throw new Error(`Apple answered with code ${r.status}.`);
  const list = (await r.json()).data || []; if (!list.length) console.log('Nothing has been sent to Apple yet.');
  for (const { id, attributes: a } of list.slice(0, 10)) console.log(`${a.createdDate}  ${String(a.status).padEnd(12)}  ${a.name}  ${id}`);
})().catch((e) => { console.error(e.message); process.exit(1); });
