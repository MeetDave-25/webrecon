'use strict';

// Tests for the serverless layer: SSRF guard + analysis path + handler.
const http = require('node:http');
const { _test } = require('./api/scan');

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
