'use strict';

// End-to-end smoke tests against local fixture servers (no external network).
// Covers single-page analysis and full deep-crawl reverse-engineering.

const http = require('node:http');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFile } = require('node:child_process');

let failed = 0;
const ok = (cond, msg) => { if (!cond) { console.error('FAIL:', msg); failed++; } else console.log('ok  -', msg); };

function run(args, opts) {
  return new Promise((resolve, reject) => {
    execFile('node', args, opts, (err, stdout, stderr) =>
      err ? reject(new Error((stderr || '') + err.message)) : resolve(stdout));
  });
}
const idx = path.join(__dirname, 'index.js');

// --------------------------------------------------------------- single page
const SINGLE = `<!DOCTYPE html><html><head>
<meta name="generator" content="WordPress 6.4.2">
<link rel="stylesheet" href="/wp-content/themes/x/style.css">
<script src="/wp-includes/js/jquery/jquery-3.6.0.min.js"></script>
<script src="https://js.stripe.com/v3/"></script>
<!-- TODO: remove debug token before launch: build=staging -->
</head><body class="container"><div class="row"><div class="col-md-6">hi</div></div>
<form method="POST" action="http://insecure.example.com/login"><input name="pw"></form>
<script>const API="/api/v1/users";fetch("/wp-json/wp/v2/posts");//# sourceMappingURL=/static/app.js.map</script>
</body></html>`;

function singleServer() {
  return new Promise((resolve) => {
    const srv = http.createServer((req, res) => {
      res.writeHead(200, { 'content-type': 'text/html', server: 'Apache/2.4.41 (Ubuntu)',
        'x-powered-by': 'PHP/7.4.3', 'set-cookie': 'wordpress_logged_in=abc; path=/',
        'access-control-allow-origin': '*', 'access-control-allow-credentials': 'true' });
      res.end(SINGLE);
    });
    srv.listen(0, '127.0.0.1', () => resolve(srv));
  });
}

async function testSingle() {
  console.log('\n== single-page ==');
  const srv = await singleServer();
  const url = `http://127.0.0.1:${srv.address().port}/`;
  const r = JSON.parse(await run([idx, url, '--json', '-', '--no-color'], { env: process.env }));
  const names = r.tech.map((t) => t.name);
  ok(names.includes('WordPress'), 'detects WordPress');
  ok(names.includes('Apache'), 'detects Apache');
  ok(names.includes('PHP'), 'detects PHP');
  ok(names.includes('jQuery'), 'detects jQuery');
  ok(names.includes('Stripe'), 'detects Stripe');
  ok(r.tech.find((t) => t.name === 'WordPress' && t.version === '6.4.2'), 'extracts WP version');
  ok(r.resources.endpoints.some((e) => e.includes('/api/v1/users')), 'finds inline API endpoint');
  ok(r.resources.sourceMaps.some((s) => s.includes('app.js.map')), 'flags source map pointer');
  ok(r.resources.forms.some((f) => !f.secureAction), 'flags insecure form action');
  ok(r.security.findings.find((f) => f.id === 'csp' && f.status === 'fail'), 'flags missing CSP');
  ok(r.security.findings.find((f) => f.id === 'cors' && f.status === 'fail'), 'flags bad CORS');
  ok(r.security.score < 70, `low posture score (${r.security.score})`);
  ok(r.versionRisks && r.versionRisks.some((v) => v.tech === 'PHP'), 'version risks flag EOL PHP 7.4.3');
  ok(!r.versionRisks.some((v) => v.tech === 'jQuery'), 'jQuery 3.6.0 not flagged (>=3.5.0)');
  ok(r.metadata && typeof r.metadata === 'object', 'includes page metadata object');
  ok(r.favicon && (r.favicon.available === false || typeof r.favicon.mmh3 === 'number'), 'computes favicon fingerprint');
  srv.close();
}

function testUnits() {
  console.log('\n== unit: mmh3 + version compare ==');
  const { mmh3_x86_32, hashFaviconBuffer } = require('./favicon');
  const { assessVersions, cmp } = require('./vulnhints');
  ok(mmh3_x86_32(Buffer.from(''), 0) === 0, 'mmh3 of empty buffer is 0 (known vector)');
  ok(mmh3_x86_32(Buffer.from('abc'), 0) === mmh3_x86_32(Buffer.from('abc'), 0), 'mmh3 is deterministic');
  ok(typeof hashFaviconBuffer(Buffer.from([1, 2, 3, 4, 5])) === 'number', 'favicon hash returns a number');
  ok(cmp('1.2.0', '1.10.0') < 0, 'version compare is numeric, not lexical');
  const risks = assessVersions([{ name: 'jQuery', version: '1.8.0' }, { name: 'Bootstrap', version: '3.0.0' }]);
  ok(risks.some((v) => v.tech === 'jQuery' && v.severity === 'high'), 'old jQuery flagged high');
  ok(risks.some((v) => v.tech === 'Bootstrap'), 'old Bootstrap flagged');
}

// ------------------------------------------------------------------- deep
const MAP = JSON.stringify({
  version: 3, sources: ['webpack://app/src/index.js', 'webpack://app/src/secret-config.js'],
  sourcesContent: ['export const hello = () => "hi";\n', 'export const TOKEN = "do-not-ship";\n'], names: [], mappings: '',
});
const APPJS = `(()=>{const base="/api/v2/orders";fetch("/graphql");const k="AIzaSyA1234567890abcdefghijklmnopqrstuv";console.log(base,k);})();\n//# sourceMappingURL=/app.js.map`;
const PAGES = {
  '/': `<!DOCTYPE html><html><head><title>Home</title>
    <meta name="generator" content="Next.js"><script src="/_next/static/app.js"></script>
    <link rel="manifest" href="/manifest.json"></head>
    <body><a href="/about">About</a> <a href="/contact">Contact</a> <a href="https://external.example/x">ext</a></body></html>`,
  '/about': `<!DOCTYPE html><html><head><title>About</title></head><body><a href="/">Home</a><a href="/team">Team</a></body></html>`,
  '/contact': `<!DOCTYPE html><html><head><title>Contact</title></head><body>contact</body></html>`,
  '/team': `<!DOCTYPE html><html><head><title>Team</title></head><body>team</body></html>`,
};

function deepServer() {
  return new Promise((resolve) => {
    const srv = http.createServer((req, res) => {
      const u = req.url.split('?')[0];
      if (u === '/robots.txt') { res.writeHead(200, { 'content-type': 'text/plain' }); return res.end('User-agent: *\nDisallow: /private/\nSitemap: http://127.0.0.1:' + srv.address().port + '/sitemap.xml\n'); }
      if (u === '/sitemap.xml') { res.writeHead(200, { 'content-type': 'application/xml' }); return res.end(`<urlset><url><loc>http://127.0.0.1:${srv.address().port}/contact</loc></url></urlset>`); }
      if (u === '/_next/static/app.js') { res.writeHead(200, { 'content-type': 'application/javascript' }); return res.end(APPJS); }
      if (u === '/app.js.map') { res.writeHead(200, { 'content-type': 'application/json' }); return res.end(MAP); }
      if (u === '/.git/config') { res.writeHead(200, { 'content-type': 'text/plain' }); return res.end('[core]\n\trepositoryformatversion = 0\n'); }
      if (u === '/manifest.json') { res.writeHead(200, { 'content-type': 'application/json' }); return res.end('{"name":"demo"}'); }
      if (u === '/private/secret') { res.writeHead(200, { 'content-type': 'text/html' }); return res.end('<html>secret</html>'); }
      if (PAGES[u]) { res.writeHead(200, { 'content-type': 'text/html' }); return res.end(PAGES[u]); }
      res.writeHead(404, { 'content-type': 'text/html' }); res.end('<html>404</html>');
    });
    srv.listen(0, '127.0.0.1', () => resolve(srv));
  });
}

async function testDeep() {
  console.log('\n== deep crawl ==');
  const srv = await deepServer();
  const base = `http://127.0.0.1:${srv.address().port}/`;
  const out = fs.mkdtempSync(path.join(os.tmpdir(), 'webrecon-'));
  await run([idx, base, '--deep', '--out', out, '--extract-sources', '--check-exposure', '--no-color'], { env: process.env });
  const r = JSON.parse(fs.readFileSync(path.join(out, 'report.json'), 'utf8'));

  const urls = r.crawl.pages.map((p) => p.url);
  ok(r.crawl.pages.length >= 3, `scans the whole site in one go (${r.crawl.pages.length} pages, not just one)`);
  ok('truncated' in r.crawl && 'timedOut' in r.crawl && 'queued' in r.crawl, 'reports crawl-completeness flags');
  ok(r.crawl.truncated === false, 'a small site is crawled in full (not truncated)');
  ok(urls.some((u) => u.endsWith('/about')), 'crawls linked page /about');
  ok(urls.some((u) => u.endsWith('/team')), 'crawls depth-2 page /team');
  ok(urls.some((u) => u.endsWith('/contact')), 'includes sitemap URL /contact');
  ok(!urls.some((u) => u.includes('external.example')), 'stays on origin (no external)');
  ok(r.tech.map((t) => t.name).includes('Next.js'), 'aggregates tech (Next.js) across crawl');

  ok(r.endpoints.paths.some((e) => e.includes('/api/v2/orders')), 'harvests endpoint from JS bundle');
  ok(r.endpoints.paths.some((e) => e.includes('/graphql')), 'harvests graphql endpoint');
  ok(r.endpoints.secrets.some((s) => /Google API key/.test(s.type)), 'flags Google API key in client code');
  ok(/redacted/.test(JSON.stringify(r.endpoints.secrets)), 'secret value is redacted, not exfiltrated');

  ok(r.sourcemaps.sourcesFound >= 2, `reconstructs source files (${r.sourcemaps.sourcesFound})`);
  ok(fs.existsSync(path.join(out, 'sources', 'app', 'src', 'index.js')), 'writes reconstructed source to disk');

  ok(r.exposure.some((e) => e.path === '/.git/config' && e.exposed), 'exposure check flags served .git/config');
  ok(r.wellKnown.some((w) => w.path === '/robots.txt' && w.status === 200), 'reports robots.txt');
  ok(r.robots.sitemaps.length >= 1, 'parses sitemap reference from robots.txt');

  ok(r.metadata && r.metadata.title === 'Home', 'captures homepage metadata (title)');
  ok(r.favicon && typeof r.favicon === 'object', 'includes favicon result object');
  ok(r.rawHeaders && typeof r.rawHeaders === 'object', 'includes raw response headers');

  ok(fs.existsSync(path.join(out, 'report.html')), 'writes report.html');
  ok(fs.existsSync(path.join(out, 'report.md')), 'writes report.md');
  const html = fs.readFileSync(path.join(out, 'report.html'), 'utf8');
  ok(/<!DOCTYPE html>/i.test(html) && html.includes('Passive analysis'), 'HTML report is well-formed');
  ok(html.includes('Meet Dave') && html.includes('meetdave.tech'), 'report credits author + portfolio');

  fs.rmSync(out, { recursive: true, force: true });
  srv.close();
}

async function testCrawlBudget() {
  console.log('\n== crawl: whole-site + time budget ==');
  const { crawl } = require('./crawler');
  const q = (p) => `<html><head><title>${p}</title></head><body><a href="/a">a</a><a href="/b">b</a><a href="/c">c</a><a href="/d">d</a></body></html>`;
  const srv = http.createServer((req, res) => { res.writeHead(200, { 'content-type': 'text/html' }); res.end(q(req.url)); });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${srv.address().port}/`;

  const full = await crawl({ startUrl: base, maxPages: 50, maxDepth: 5, delayMs: 0 });
  ok(full.pages.length >= 5, `crawls many linked pages in one call (${full.pages.length})`);
  ok(full.truncated === false, 'small site completes without truncation');

  const capped = await crawl({ startUrl: base, maxPages: 3, maxDepth: 5, delayMs: 0 });
  ok(capped.pages.length === 3 && capped.truncated && capped.queued > 0, 'page cap marks the crawl truncated with links still queued');

  const timed = await crawl({ startUrl: base, maxPages: 50, maxDepth: 5, delayMs: 25, maxMillis: 40 });
  ok(timed.timedOut && timed.pages.length < full.pages.length, 'time budget stops the crawl and returns what it has');

  srv.close();
}

(async () => {
  await testSingle();
  testUnits();
  await testDeep();
  await testCrawlBudget();
  console.log(`\n${failed === 0 ? 'ALL PASSED' : failed + ' FAILED'}`);
  process.exit(failed ? 1 : 0);
})().catch((e) => { console.error(e); process.exit(1); });
