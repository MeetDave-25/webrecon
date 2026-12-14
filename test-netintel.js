'use strict';

// Tests for netintel: DNS shortcut, live TLS cert extraction (self-signed over
// loopback), SAN parsing, and graceful degradation when crt.sh is unreachable.
const tls = require('node:tls');
const os = require('node:os');
const fs = require('node:fs');
const path = require('node:path');
const { execFileSync } = require('node:child_process');
const { resolveDns, tlsCertificate, crtshSubdomains, gather } = require('./netintel');

let failed = 0;
const ok = (c, m) => { if (!c) { console.error('FAIL:', m); failed++; } else console.log('ok  -', m); };

function makeSelfSigned() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'wr-tls-'));
  const key = path.join(dir, 'k.pem'), crt = path.join(dir, 'c.pem');
  execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes',
    '-keyout', key, '-out', crt, '-days', '2', '-subj', '/CN=test.local',
    '-addext', 'subjectAltName=DNS:test.local,DNS:api.test.local'], { stdio: 'ignore' });
  return { key: fs.readFileSync(key), cert: fs.readFileSync(crt), dir };
}

(async () => {
  console.log('== dns shortcut ==');
  const d = await resolveDns('203.0.113.7');
  ok(d.ip === '203.0.113.7', 'resolveDns short-circuits on a literal IP');

  console.log('\n== tls certificate (self-signed over loopback) ==');
  const { key, cert, dir } = makeSelfSigned();
  const srv = tls.createServer({ key, cert }, (s) => s.end());
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const port = srv.address().port;
  const info = await tlsCertificate('127.0.0.1', port);
  ok(info && info.subject === 'test.local', 'extracts certificate subject CN');
  ok(info && Array.isArray(info.san) && info.san.includes('api.test.local'), 'parses Subject Alternative Names');
  ok(info && typeof info.daysRemaining === 'number' && info.daysRemaining >= 0, 'computes days until expiry');
  ok(info && info.fingerprint256, 'exposes SHA-256 fingerprint');
  srv.close(); fs.rmSync(dir, { recursive: true, force: true });

  console.log('\n== graceful failure ==');
  const dead = await tlsCertificate('127.0.0.1', 1); // nothing listening
  ok(dead === null, 'tlsCertificate returns null on connection failure');
  const crt = await crtshSubdomains('example.com');
  ok(crt && typeof crt.available === 'boolean' && Array.isArray(crt.subdomains), 'crtshSubdomains returns a well-formed object even when unreachable');

  console.log('\n== gather shape ==');
  const g = await gather('203.0.113.7', { subdomains: false });
  ok(g.host === '203.0.113.7' && 'dns' in g && 'tls' in g, 'gather returns {host, dns, tls}');
  ok(!('certTransparency' in g), 'gather omits crt.sh unless requested');

  console.log(`\n${failed === 0 ? 'ALL PASSED' : failed + ' FAILED'}`);
  process.exit(failed ? 1 : 0);
})().catch((e) => { console.error(e); process.exit(1); });
