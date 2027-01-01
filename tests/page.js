'use strict';
// Runs one expression in the window of a HomeGuard started with --remote-debugging-port, and prints the answer. Node 22 or newer.
// node tests/page.js <port> "<expression>"
(async () => {
  const [port, expression] = process.argv.slice(2); let list; const end = Date.now() + 30000;
  for (;;) { try { list = (await (await fetch(`http://127.0.0.1:${port}/json`)).json()).filter((x) => x.type === 'page'); if (list.length) break; } catch { /* not up yet */ } if (Date.now() > end) throw new Error('HomeGuard has no window.'); await new Promise((r) => setTimeout(r, 300)); }
  const s = new WebSocket(list[0].webSocketDebuggerUrl); await new Promise((ok, bad) => { s.onopen = ok; s.onerror = () => bad(new Error('No connection.')); });
  s.onmessage = (m) => { const r = JSON.parse(m.data); if (r.id !== 1) return; const x = r.result && r.result.result; console.log(r.result && r.result.exceptionDetails ? `ERROR ${JSON.stringify(r.result.exceptionDetails)}` : typeof x.value === 'string' ? x.value : JSON.stringify(x.value)); process.exit(0); };
  s.send(JSON.stringify({ id: 1, method: 'Runtime.evaluate', params: { expression, awaitPromise: true, returnByValue: true } }));
})().catch((e) => { console.log(`ERROR ${e.message}`); process.exit(1); });
