'use strict';

// Tests for the Build Blueprint generator and the authorized snapshot.
const http = require('node:http');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFile } = require('node:child_process');
const { extractDesignTokens, tokensCss, buildMarkdown } = require('./blueprint');

let failed = 0;
const ok = (c, m) => { if (!c) { console.error('FAIL:', m); failed++; } else console.log('ok  -', m); };
const idx = path.join(__dirname, 'index.js');
function run(args, opts) {
  return new Promise((resolve) => {
    execFile('node', args, opts, (err, stdout, stderr) => resolve({ code: err ? (err.code || 1) : 0, stdout, stderr: stderr || '' }));
  });
}

function testBlueprint() {
  console.log('== blueprint: design tokens ==');
  const css = `
    body{font-family:"Inter",system-ui,sans-serif;color:#1a1a1a;background:#ffffff}
    .btn{background:#3b82f6;border-radius:8px;padding:12px 24px;box-shadow:0 2px 4px rgba(0,0,0,.1);font-weight:600}
    .card{margin:16px;border-radius:12px;display:grid;gap:24px}
    h1{font-size:32px}.p{font-size:16px}
    @media (min-width:768px){.x{display:flex}}
    @media (min-width:1024px){.y{color:#3b82f6}}`;
  const html = '<header></header><nav></nav><main><section></section><section></section><form></form><button>x</button></main><footer></footer>';
  const t = extractDesignTokens([{ html }], [css]);

  ok(t.colors.brand.some((c) => c.value === '#3b82f6'), 'brand palette captures saturated accent');
  ok(t.colors.neutral.some((c) => c.value === '#1a1a1a' || c.value === '#ffffff'), 'neutrals captured');
  ok(t.fonts.some((f) => /Inter/.test(f)), 'font family extracted');
  ok(t.typeScale.includes('32px') && t.typeScale.includes('16px'), 'type scale extracted & sorted');
  ok(t.spacing.includes('16px') && t.spacing.includes('24px'), 'spacing tokens extracted');
  ok(t.radius.includes('8px') && t.radius.includes('12px'), 'radius tokens extracted');
  ok(t.breakpoints.includes(768) && t.breakpoints.includes(1024), 'breakpoints extracted');
  ok(t.layout.header && t.layout.footer && t.layout.main && t.layout.nav, 'layout landmarks detected');
  ok(t.layout.sections === 2 && t.layout.forms === 1 && t.layout.buttons >= 1, 'component counts');
  ok(t.layout.usesGrid && t.layout.usesFlex, 'detects grid + flex usage');

  const cssOut = tokensCss(t);
  ok(/--color-brand-1:\s*#3b82f6/.test(cssOut), 'tokens.css emits brand variable');
  ok(/--font-sans:/.test(cssOut), 'tokens.css emits font variable');
  const md = buildMarkdown({ target: 'https://x', tech: [{ name: 'React' }] }, t);
  ok(/Build blueprint/.test(md) && /Build steps/.test(md) && /Meet Dave/.test(md), 'BUILD.md well-formed + credited');
}

function snapServer() {
  const PNG = Buffer.from('89504e470d0a1a0a', 'hex');
  return new Promise((resolve) => {
    const srv = http.createServer((req, res) => {
      const u = req.url.split('?')[0];
      if (u === '/style.css') { res.writeHead(200, { 'content-type': 'text/css' }); return res.end('body{background:url(/bg.png);color:#111}'); }
      if (u === '/img/logo.png' || u === '/bg.png') { res.writeHead(200, { 'content-type': 'image/png' }); return res.end(PNG); }
      if (u === '/about') { res.writeHead(200, { 'content-type': 'text/html' }); return res.end('<!DOCTYPE html><html><head><title>About</title></head><body><a href="/">home</a></body></html>'); }
      if (u === '/') { res.writeHead(200, { 'content-type': 'text/html' }); return res.end('<!DOCTYPE html><html><head><link rel="stylesheet" href="/style.css"></head><body><img src="/img/logo.png"><a href="/about">about</a></body></html>'); }
      res.writeHead(404); res.end('x');
    });
    srv.listen(0, '127.0.0.1', () => resolve(srv));
  });
}

async function testSnapshot() {
  console.log('\n== snapshot: authorization gate ==');
  const srv = await snapServer();
  const base = `http://127.0.0.1:${srv.address().port}/`;
  const dir1 = fs.mkdtempSync(path.join(os.tmpdir(), 'wr-snap-'));
  const gated = await run([idx, base, '--snapshot', dir1, '--no-color'], { env: process.env });
  ok(gated.code === 3, 'snapshot refused without --i-am-authorized (exit 3)');
  ok(/authorized/i.test(gated.stderr + gated.stdout), 'explains the authorization requirement');
  ok(!fs.existsSync(path.join(dir1, 'index.html')), 'nothing written when refused');

  console.log('\n== snapshot: authorized download ==');
  const dir2 = fs.mkdtempSync(path.join(os.tmpdir(), 'wr-snap-'));
  await run([idx, base, '--snapshot', dir2, '--i-am-authorized', '--no-color'], { env: process.env });
  ok(fs.existsSync(path.join(dir2, 'index.html')), 'writes index.html');
  ok(fs.existsSync(path.join(dir2, 'about.html')), 'writes linked page about.html');
  ok(fs.existsSync(path.join(dir2, 'assets')) && fs.readdirSync(path.join(dir2, 'assets')).length >= 2, 'downloads assets (css + image)');
  ok(fs.existsSync(path.join(dir2, 'SNAPSHOT.txt')), 'writes SNAPSHOT.txt manifest');
  const index = fs.readFileSync(path.join(dir2, 'index.html'), 'utf8');
  ok(index.includes('assets/') && /style/.test(index), 'rewrites asset references to local assets/');
  ok(index.includes('about.html'), 'rewrites internal page link to local file');

  fs.rmSync(dir1, { recursive: true, force: true });
  fs.rmSync(dir2, { recursive: true, force: true });
  srv.close();
}

(async () => {
  testBlueprint();
  await testSnapshot();
  console.log(`\n${failed === 0 ? 'ALL PASSED' : failed + ' FAILED'}`);
  process.exit(failed ? 1 : 0);
})().catch((e) => { console.error(e); process.exit(1); });
