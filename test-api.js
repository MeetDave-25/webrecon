'use strict';

// Tests for the serverless layer: SSRF guard + analysis path + handler.
const http = require('node:http');
const { _test } = require('./api/scan');
const { fetchWithRedirects, setSsrfGuard } = require('./fetch');

let failed = 0;
const ok = (c, m) => { if (!c) { console.error('FAIL:', m); failed++; } else console.log('ok  -', m); };

function server() {
  return new Promise((resolve) => {
    const srv = http.createServer((req, res) => {
      res.writeHead(200, { 'content-type': 'text/html', server: 'nginx' });
      res.end('<!DOCTYPE html><html><head><title>T</title><meta name="generator" content="WordPress 6.0"><script src="/wp-includes/x.js"></script></head><body>hi</body></html>');
    });
    srv.listen(0, '127.0.0.1', () => resolve(srv));
  });
}

(async () => {
  console.log('== ssrf guard ==');
  const { ipIsPrivate, assertPublicUrl, runSingle } = _test;
  ok(ipIsPrivate('127.0.0.1'), 'blocks 127.0.0.1');
  ok(ipIsPrivate('10.1.2.3'), 'blocks 10/8');
  ok(ipIsPrivate('192.168.0.5'), 'blocks 192.168/16');
  ok(ipIsPrivate('169.254.169.254'), 'blocks cloud metadata IP');
  ok(ipIsPrivate('::1'), 'blocks ipv6 loopback');
  ok(!ipIsPrivate('93.184.216.34'), 'allows a public IP');

  let threw = false;
  try { await assertPublicUrl('http://localhost/'); } catch (e) { threw = e.status === 403; }
  ok(threw, 'assertPublicUrl refuses localhost');
  threw = false;
  try { await assertPublicUrl('http://127.0.0.1:8080/'); } catch (e) { threw = e.status === 403; }
  ok(threw, 'assertPublicUrl refuses 127.0.0.1 literal');
  threw = false;
  try { await assertPublicUrl('ftp://example.com/'); } catch (e) { threw = e.status === 400; }
  ok(threw, 'assertPublicUrl refuses non-http scheme');

  console.log('\n== analysis path (guard bypassed for loopback fixture) ==');
  const srv = await server();
  const url = `http://127.0.0.1:${srv.address().port}/`;
  const r = await runSingle(new URL(url));
  ok(r.mode === 'single', 'returns single-mode report');
  ok(r.tech.some((t) => t.name === 'WordPress'), 'detects tech via engine');
  ok(r.security && typeof r.security.score === 'number', 'includes security score');
  ok(Array.isArray(r.security.findings) && r.security.findings.length > 0, 'includes findings');

  console.log('\n== ssrf: redirect + connect-time guard ==');
  const { assertHopHost, safeLookup } = _test;
  // assertHopHost (per-hop, synchronous).
  const hopThrows = (urlStr) => { try { assertHopHost(new URL(urlStr)); return false; } catch { return true; } };
  ok(hopThrows('http://localhost/'), 'hop guard refuses localhost');
  ok(hopThrows('http://127.0.0.1:9000/'), 'hop guard refuses private IP literal');
  ok(hopThrows('http://x.internal/'), 'hop guard refuses *.internal');
  ok(hopThrows('file:///etc/passwd'), 'hop guard refuses non-http scheme');
  ok(!hopThrows('https://example.com/'), 'hop guard allows a public host');

  // safeLookup (connect-time) rejects a private resolution, allows a public IP.
  const lk = (ip) => new Promise((r) => safeLookup(ip, {}, (e, a) => r(e ? 'blocked' : 'allowed ' + a)));
  ok((await lk('127.0.0.1')) === 'blocked', 'safeLookup blocks a private resolution (rebinding defence)');
  ok(/^allowed /.test(await lk('93.184.216.34')), 'safeLookup allows a public resolution');

  // A page that 302s into an internal host must not be followed.
  let internalHit = false;
  const internal = http.createServer((_q, s) => { internalHit = true; s.end('SECRET'); });
  await new Promise((r) => internal.listen(0, '127.0.0.1', r));
  const internalPort = internal.address().port;
  const redirector = http.createServer((_q, s) => { s.writeHead(302, { location: `http://127.0.0.1:${internalPort}/` }); s.end(); });
  await new Promise((r) => redirector.listen(0, '127.0.0.1', r));
  const pubPort = redirector.address().port;
  setSsrfGuard({ validateHost: (u) => { if (String(u.port) === String(internalPort)) { const e = new Error('SSRF blocked'); e.status = 403; throw e; } } });
  let blocked = false;
  try { await fetchWithRedirects(`http://127.0.0.1:${pubPort}/`); } catch (e) { blocked = /SSRF/.test(e.message); }
  setSsrfGuard(null);
  internal.close(); redirector.close();
  ok(blocked && !internalHit, 'redirect into an internal host is refused, never connected');

  console.log('\n== handler rejects SSRF over HTTP ==');
  const handler = require('./api/scan');
  const fakeRes = () => { const h = {}; return { statusCode: 200, _b: '', setHeader: (k, v) => (h[k] = v), end(b) { this._b = b; }, headers: h }; };
  const res1 = fakeRes();
  await handler({ url: '/api/scan?url=http://127.0.0.1/', query: { url: 'http://127.0.0.1/' } }, res1);
  ok(res1.statusCode === 403, 'handler returns 403 for loopback target');
  ok(/private|internal/i.test(res1._b), 'handler explains refusal');

  srv.close();
  console.log(`\n${failed === 0 ? 'ALL PASSED' : failed + ' FAILED'}`);
  process.exit(failed ? 1 : 0);
})().catch((e) => { console.error(e); process.exit(1); });
