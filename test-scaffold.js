'use strict';

// Tests for the one-click scaffold and the change-watch diff.
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFileSync } = require('node:child_process');
const { generateScaffold } = require('./scaffold');
const { diffReports, renderDiff, renderDiffMarkdown } = require('./diff');
const { buildGraph, renderGraphHtml } = require('./graph');

let failed = 0;
const ok = (c, m) => { if (!c) { console.error('FAIL:', m); failed++; } else console.log('ok  -', m); };

function testScaffold() {
  console.log('== scaffold: blueprint -> runnable project ==');
  const report = {
    target: 'https://acme.com/',
    tech: [{ name: 'React' }],
    blueprint: {
      colors: { brand: [{ value: '#4f46e5', count: 5 }, { value: '#ec4899', count: 2 }], neutral: [{ value: '#ffffff', count: 3 }] },
      fonts: ['Inter,sans-serif'], fontWeights: ['600'], typeScale: ['16px', '32px'], spacing: ['8px', '16px', '24px'],
      radius: ['10px', '16px'], shadows: ['0 1px 2px rgba(0,0,0,.1)'], breakpoints: [768],
      layout: { header: true, nav: true, main: true, footer: true, sections: 3, forms: 1, buttons: 2, usesGrid: true, usesFlex: true, usesCssVars: true, darkMode: true },
    },
  };
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'wr-scaf-'));
  const s = generateScaffold(report, dir);
  ok(s.name === 'Acme', 'derives brand name from hostname');
  for (const f of ['index.html', 'css/tokens.css', 'css/styles.css', 'js/main.js', 'README.md', 'package.json']) {
    ok(fs.existsSync(path.join(dir, f)), `writes ${f}`);
  }
  const html = fs.readFileSync(path.join(dir, 'index.html'), 'utf8');
  ok(html.includes('css/tokens.css') && html.includes('css/styles.css'), 'index.html links the stylesheets');
  ok(/<!DOCTYPE html>/i.test(html) && html.includes('</html>'), 'index.html is well-formed');
  ok((html.match(/class="card"/g) || []).length === 3, 'renders a card per observed section');
  ok(html.includes('<form'), 'includes a form because the site had one');
  const tokens = fs.readFileSync(path.join(dir, 'css/tokens.css'), 'utf8');
  ok(/--color-brand-1:\s*#4f46e5/.test(tokens), 'tokens.css carries the extracted palette');
  const styles = fs.readFileSync(path.join(dir, 'css/styles.css'), 'utf8');
  ok(/var\(--color-brand-1/.test(styles) && /prefers-color-scheme: dark/.test(styles), 'styles.css wires tokens + dark mode');
  const pkg = JSON.parse(fs.readFileSync(path.join(dir, 'package.json'), 'utf8'));
  ok(pkg.scripts && pkg.scripts.dev, 'package.json has a dev script');
  ok(fs.readFileSync(path.join(dir, 'README.md'), 'utf8').includes('meetdave.tech'), 'README credits author');
  fs.rmSync(dir, { recursive: true, force: true });
}

function testDiff() {
  console.log('\n== change-watch: report diff ==');
  const base = {
    target: 'https://acme.com/', analyzedAt: 't1', security: { grade: 'B', score: 82 },
    tech: [{ name: 'nginx', version: '1.0' }, { name: 'jQuery', version: '3.6.0' }],
    endpoints: { paths: ['/api/a'], absolute: [], websockets: [] },
    netintel: { tls: { issuer: 'LE', validTo: '2027', san: ['acme.com'] }, certTransparency: { subdomains: ['a.acme.com'] } },
    rawHeaders: { server: 'nginx', 'x-old': '1' }, exposure: [],
  };
  const now = {
    target: 'https://acme.com/', analyzedAt: 't2', security: { grade: 'C', score: 70 },
    tech: [{ name: 'nginx', version: '1.2' }, { name: 'React', version: null }],
    endpoints: { paths: ['/api/a', '/api/b'], absolute: [], websockets: [] },
    netintel: { tls: { issuer: 'LE', validTo: '2028', san: ['acme.com', 'new.acme.com'] }, certTransparency: { subdomains: ['a.acme.com', 'beta.acme.com'] } },
    rawHeaders: { server: 'nginx', 'x-new': '2' }, exposure: [{ path: '/.git/config', exposed: true }],
  };
  const ch = diffReports(base, now);
  ok(ch.hasChanges, 'detects that something changed');
  ok(ch.security && ch.security.gradeTo === 'C', 'detects security grade drop');
  ok(ch.tech.added.includes('React'), 'detects added tech');
  ok(ch.tech.removed.includes('jQuery'), 'detects removed tech');
  ok(ch.tech.versionChanged.some((t) => t.name === 'nginx' && t.to === '1.2'), 'detects version change');
  ok(ch.endpoints.added.includes('/api/b'), 'detects new endpoint');
  ok(ch.subdomains.added.includes('beta.acme.com'), 'detects new subdomain');
  ok(ch.tls.validTo && ch.tls.san.added.includes('new.acme.com'), 'detects cert expiry + SAN change');
  ok(ch.headers.added.includes('x-new') && ch.headers.removed.includes('x-old'), 'detects header changes');
  ok(ch.newExposures.includes('/.git/config'), 'flags a newly-exposed path');
  const text = renderDiff(ch, false);
  ok(/change-watch/.test(text) && /EXPOSED/.test(text), 'renders a readable diff');

  const same = diffReports(base, base);
  ok(!same.hasChanges, 'identical reports show no changes');
  ok(/No changes/.test(renderDiff(same, false)), 'renders the no-change message');

  const md = renderDiffMarkdown(ch);
  ok(/## webrecon change-watch/.test(md) && /### Technology/.test(md) && /New exposures/.test(md), 'renders issue-ready markdown');
}

function testCiHelper() {
  console.log('\n== ci-diff helper (GitHub Action) ==');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'wr-ci-'));
  const base = { target: 'https://acme.com/', analyzedAt: 't1', tech: [{ name: 'nginx', version: '1.0' }], security: { grade: 'A', score: 95 } };
  const now = { target: 'https://acme.com/', analyzedAt: 't2', tech: [{ name: 'nginx', version: '1.2' }], security: { grade: 'A', score: 95 } };
  const basePath = path.join(dir, 'baseline.json'), newPath = path.join(dir, 'new.json'), mdPath = path.join(dir, 'diff.md');
  fs.writeFileSync(newPath, JSON.stringify(now));
  const ci = path.join(__dirname, 'ci-diff.js');

  // First run: no baseline yet.
  const outFile1 = path.join(dir, 'out1');
  fs.writeFileSync(outFile1, '');
  execFileSync('node', [ci, basePath, newPath, mdPath], { env: { ...process.env, GITHUB_OUTPUT: outFile1 } });
  const o1 = fs.readFileSync(outFile1, 'utf8');
  ok(/first_run=true/.test(o1) && /changed=false/.test(o1), 'first run reports first_run=true, changed=false');

  // Now with a baseline that differs.
  fs.writeFileSync(basePath, JSON.stringify(base));
  const outFile2 = path.join(dir, 'out2');
  fs.writeFileSync(outFile2, '');
  execFileSync('node', [ci, basePath, newPath, mdPath], { env: { ...process.env, GITHUB_OUTPUT: outFile2 } });
  const o2 = fs.readFileSync(outFile2, 'utf8');
  ok(/first_run=false/.test(o2) && /changed=true/.test(o2), 'detects change vs baseline, sets changed=true');
  ok(fs.existsSync(mdPath) && /change-watch/.test(fs.readFileSync(mdPath, 'utf8')), 'writes issue-ready diff.md');

  fs.rmSync(dir, { recursive: true, force: true });
}

function testGraph() {
  console.log('\n== relationship graph ==');
  const report = {
    target: 'https://acme.com/', origin: 'https://acme.com', analyzedAt: '2026-01-01T00:00:00Z',
    crawl: { pages: [{ url: 'https://acme.com/', status: 200, grade: 'B' }, { url: 'https://acme.com/about', status: 200 }] },
    endpoints: { paths: ['/api/users', '/api/orders'], absolute: ['https://api.acme.com/v1'], websockets: [] },
    assets: { thirdPartyHosts: ['www.google-analytics.com', 'js.stripe.com'] },
    netintel: { certTransparency: { subdomains: ['www.acme.com', 'beta.acme.com', 'mail.acme.com'] } },
  };
  const g = buildGraph(report);
  const byType = (t) => g.nodes.filter((n) => n.type === t);
  ok(byType('origin').length === 1, 'has a single origin node');
  ok(byType('page').length === 2, 'adds a node per crawled page');
  ok(byType('endpoint').length === 3, 'adds a node per endpoint (paths + absolute)');
  ok(byType('thirdparty').length === 2, 'adds a node per third-party host');
  ok(byType('subdomain').length === 3, 'adds a node per subdomain');
  ok(byType('hub').length === 4, 'groups each category under a hub');
  // every non-origin node is reachable from origin through the link set
  const adj = new Map(g.nodes.map((n) => [n.id, []]));
  g.links.forEach((l) => { adj.get(l.source).push(l.target); adj.get(l.target).push(l.source); });
  const seen = new Set(['origin']); const stack = ['origin'];
  while (stack.length) { for (const nb of adj.get(stack.pop())) if (!seen.has(nb)) { seen.add(nb); stack.push(nb); } }
  ok(seen.size === g.nodes.length, 'all nodes are connected to the origin');

  const html = renderGraphHtml(report);
  ok(/<!DOCTYPE html>/i.test(html) && html.includes('</html>'), 'renderGraphHtml is well-formed HTML');
  ok(html.includes('<canvas id="c">'), 'embeds the canvas renderer');
  ok(html.includes('meetdave.tech'), 'graph credits the author');
  ok(!/<\/script>.*acme/i.test(html.replace(/\n/g, ' ')) || html.includes('\\u003c'), 'escapes < in embedded JSON');
  const m = /const G = (\{.*?\});\n/s.exec(html);
  ok(m, 'embeds the graph as parseable JSON');
  if (m) { const parsed = JSON.parse(m[1].replace(/\\u003c/g, '<')); ok(parsed.nodes.length === g.nodes.length, 'embedded JSON matches the built graph'); }

  // XSS hardening: untrusted node data must not break out or reach innerHTML raw.
  const evil = {
    target: 'https://evil.test/', origin: '<script>alert(1)</script>', analyzedAt: '2026-01-01T00:00:00Z',
    crawl: { pages: [{ url: 'https://evil.test/', status: 200 }] },
    endpoints: { paths: ['/x"><img src=x onerror=alert(1)>'], absolute: [], websockets: [] },
    assets: { thirdPartyHosts: [] }, netintel: { certTransparency: { subdomains: [] } },
  };
  const eh = renderGraphHtml(evil);
  ok(!eh.includes('<script>alert(1)</script>'), 'malicious origin never appears unescaped in the page');
  ok(!eh.includes('<img'), 'malicious endpoint cannot form an <img> tag (its < is escaped)');
  ok(eh.includes('\\u003cscript'), 'origin < is escaped inside the embedded JSON');
  ok(/function esc\(/.test(eh) && /function tipFor\(/.test(eh), 'ships a client-side escaper used for tooltips');
  ok(/tip\.innerHTML=tipFor\(hover\)/.test(eh), 'tooltip sink goes through tipFor (not raw concatenation)');
}

testScaffold();
testDiff();
testCiHelper();
testGraph();
console.log(`\n${failed === 0 ? 'ALL PASSED' : failed + ' FAILED'}`);
process.exit(failed ? 1 : 0);
