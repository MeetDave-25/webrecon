#!/usr/bin/env node
'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { fetchWithRedirects, fetchResource, pool } = require('./fetch');
const { detectTech } = require('./detect');
const { extractResources } = require('./extract');
const { analyzeSecurity, scoreFindings } = require('./security');
const { loadRobots, loadSitemaps } = require('./robots');
const { crawl, sameOrigin } = require('./crawler');
const { reconstructSources } = require('./sourcemaps');
const { harvestEndpoints } = require('./endpoints');
const { fetchWellKnown, checkExposure } = require('./wellknown');
const { assessVersions } = require('./vulnhints');
const { faviconFingerprint } = require('./favicon');
const { gather } = require('./netintel');
const { extractDesignTokens, tokensCss, buildMarkdown } = require('./blueprint');
const { snapshot } = require('./snapshot');
const { generateScaffold } = require('./scaffold');
const { buildGraph, renderGraphHtml } = require('./graph');
const { analyzeIntel } = require('./intel');
const { diffReports, renderDiff } = require('./diff');
const { toMarkdown, toHtml } = require('./report');

// ---------------------------------------------------------------------------
// webrecon — passive website reconnaissance & security-posture analyzer.
//
//   Single-page (default): one URL → stack, source map, security grade.
//   Deep (--deep / --crawl): same-origin crawl → full site reverse-engineering
//     report: every page, aggregated stack, all assets & third parties, API
//     endpoints harvested from JS, reconstructed source from exposed maps,
//     well-known files, optional exposure check, and HTML/MD/JSON reports.
//
// Passive only: GET requests to published resources. NO fuzzing, brute-forcing,
// injection, authenticated probing, or exploitation. Authorised / own-site use.
// ---------------------------------------------------------------------------

const C = { reset: '\x1b[0m', dim: '\x1b[2m', bold: '\x1b[1m', red: '\x1b[31m',
  green: '\x1b[32m', yellow: '\x1b[33m', blue: '\x1b[34m', cyan: '\x1b[36m', gray: '\x1b[90m' };
let COLOR = process.stdout.isTTY || process.env.FORCE_COLOR === '1';
const c = (code, s) => (COLOR ? code + s + C.reset : s);
const log = (s = '') => process.stderr.write(s + '\n');

function parseArgs(argv) {
  const a = { url: null, json: null, deep: false, out: null, maxPages: 50, maxDepth: 3,
    extractSources: false, checkExposure: false, subdomains: false, snapshot: null, authorized: false,
    scaffold: null, diff: null, delay: null, concurrency: 6, help: false };
  for (let i = 0; i < argv.length; i++) {
    const x = argv[i];
    const next = () => argv[++i];
    if (x === '--json') a.json = next() || '-';
    else if (x === '--deep' || x === '--crawl') a.deep = true;
    else if (x === '--out' || x === '-o') { a.out = next(); a.deep = true; }
    else if (x === '--max-pages') a.maxPages = parseInt(next(), 10) || 50;
    else if (x === '--max-depth') a.maxDepth = parseInt(next(), 10) || 3;
    else if (x === '--extract-sources') { a.extractSources = true; a.deep = true; }
    else if (x === '--check-exposure') { a.checkExposure = true; a.deep = true; }
    else if (x === '--subdomains') a.subdomains = true;
    else if (x === '--snapshot') a.snapshot = next();
    else if (x === '--i-am-authorized') a.authorized = true;
    else if (x === '--scaffold') { a.scaffold = next(); a.deep = true; }
    else if (x === '--diff') a.diff = next();
    else if (x === '--delay') a.delay = parseInt(next(), 10);
    else if (x === '--concurrency') a.concurrency = parseInt(next(), 10) || 6;
    else if (x === '--no-color') COLOR = false;
    else if (x === '-h' || x === '--help') a.help = true;
    else if (!x.startsWith('-')) a.url = x;
  }
  return a;
}

function usage() {
  return `webrecon — passive website analyzer & site reverse-engineering

Usage:
  node index.js <url> [options]

Modes:
  (default)              Analyse a single page.
  --deep, --crawl        Crawl the whole origin and build a full report.

Options:
  --out, -o <dir>        Write report.html/.md/.json + graph.html (+ sources) to <dir> (implies --deep).
  --max-pages <n>        Max pages to crawl (default 50).
  --max-depth <n>        Max link depth (default 3).
  --extract-sources      Reconstruct original source from exposed .map files (implies --deep).
  --check-exposure       Probe a small fixed set of common misconfig paths (.git/.env/…).
                         Authorised / own-site use only. OFF by default.
  --subdomains           Enumerate subdomains from crt.sh Certificate Transparency logs.
  --snapshot <dir>       Download an offline copy (pages + assets) to <dir>.
                         Requires --i-am-authorized. Own-site / authorised use only.
  --i-am-authorized      Confirm you own or are permitted to mirror the target.
  --scaffold <dir>       Generate a runnable starter project from the design blueprint.
  --diff <report.json>   Compare this scan against a saved baseline (change-watch).
  --delay <ms>           Delay between requests (default: robots crawl-delay or 150ms).
  --json <file|->        Also write machine-readable JSON (- = stdout).
  --no-color             Disable ANSI colour.
  -h, --help

Examples:
  node index.js https://example.com
  node index.js https://example.com --deep --out ./report
  node index.js https://example.com --deep --extract-sources --check-exposure --out ./report

Passive analysis only — no attacks performed. Run only against sites you own
or are explicitly authorised to assess.

webrecon — made by Meet Dave (https://meetdave.tech)`;
}

function normalizeUrl(input) {
  if (!/^https?:\/\//i.test(input)) input = 'https://' + input;
  return new URL(input).href;
}

function scriptUrlsFromHtml(html, baseUrl) {
  const out = new Set();
  const re = /<script\b[^>]*\bsrc\s*=\s*["']([^"']+)["']/gi;
  let m;
  while ((m = re.exec(html)) !== null) {
    try { out.add(new URL(m[1], baseUrl).href); } catch { /* ignore */ }
  }
  return [...out];
}

// --------------------------------------------------------- single-page render
const sevColor = { high: C.red, medium: C.yellow, low: C.blue, info: C.gray };
const statusIcon = (s) => s === 'pass' ? c(C.green, '✔') : s === 'fail' ? c(C.red, '✘')
  : s === 'warn' ? c(C.yellow, '▲') : c(C.gray, 'ℹ');

function renderSingle(report) {
  const L = [];
  const h = (t) => L.push('\n' + c(C.bold + C.cyan, t));
  const kv = (k, v) => L.push(`  ${c(C.gray, k.padEnd(14))} ${v}`);
  L.push(c(C.bold, `\n╔═ webrecon ${'═'.repeat(48)}`));
  L.push(c(C.bold, `║ ${report.target}`));
  L.push(c(C.bold, `╚${'═'.repeat(58)}`));
  h('Request chain');
  for (const hop of report.hops) {
    const code = hop.status >= 400 ? c(C.red, hop.status) : hop.status >= 300 ? c(C.yellow, hop.status) : c(C.green, hop.status);
    L.push(`  ${code}  ${hop.url}${hop.location ? c(C.gray, '  → ' + hop.location) : ''}`);
  }
  h('Transport (TLS)');
  if (report.tls) { kv('protocol', report.tls.protocol || '—'); kv('cipher', report.tls.cipher ? report.tls.cipher.name : '—');
    kv('issuer', report.tls.issuer ? (report.tls.issuer.O || report.tls.issuer.CN || '—') : '—'); kv('valid to', report.tls.validTo || '—'); }
  else kv('tls', 'not HTTPS');
  h('Technology');
  const byCat = {};
  for (const t of report.tech) (byCat[t.category] ||= []).push(t);
  if (!report.tech.length) L.push(c(C.gray, '  (no signatures matched)'));
  for (const [cat, items] of Object.entries(byCat))
    kv(cat, items.map((t) => `${t.name}${t.version ? ' ' + t.version : ''} ${c(C.gray, `(${t.confidence}%)`)}`).join(', '));
  if (report.versionRisks && report.versionRisks.length) {
    h('Version risks');
    for (const v of report.versionRisks) {
      L.push(`  ${c(sevColor[v.severity], `[${v.severity}]`)} ${c(C.bold, v.tech + (v.version ? ' ' + v.version : ''))}`);
      L.push(`      ${c(C.gray, v.note)}`);
      L.push(`      ${c(C.green, 'advice: ' + v.advice)}`);
    }
  }
  if (report.favicon && report.favicon.available) {
    h('Favicon fingerprint');
    kv('mmh3', String(report.favicon.mmh3));
    kv('shodan', report.favicon.shodan);
  }
  if (report.netintel) {
    const n = report.netintel;
    h('Network & infrastructure');
    if (n.dns && n.dns.records) {
      if (n.dns.records.A && n.dns.records.A.length) kv('A', n.dns.records.A.join(', '));
      if (n.dns.records.AAAA && n.dns.records.AAAA.length) kv('AAAA', n.dns.records.AAAA.join(', '));
      if (n.dns.records.NS && n.dns.records.NS.length) kv('NS', n.dns.records.NS.join(', '));
      if (n.dns.records.MX && n.dns.records.MX.length) kv('MX', n.dns.records.MX.join(', '));
      for (const [ip, ptr] of Object.entries(n.dns.reverse || {})) kv('PTR ' + ip, ptr.join(', '));
    }
    if (n.tls) {
      kv('cert issuer', n.tls.issuer || '—');
      kv('cert expires', `${n.tls.validTo || '—'}${n.tls.daysRemaining != null ? ` (${n.tls.daysRemaining}d)` : ''}`);
      if (n.tls.san && n.tls.san.length) kv('cert SANs', n.tls.san.slice(0, 12).join(', ') + (n.tls.san.length > 12 ? ` …+${n.tls.san.length - 12}` : ''));
    }
    if (n.certTransparency && n.certTransparency.available) {
      L.push(`  ${c(C.gray, 'subdomains'.padEnd(14))} ${c(C.cyan, n.certTransparency.subdomains.length + ' from crt.sh')}`);
      for (const s of n.certTransparency.subdomains.slice(0, 30)) L.push(`    ${c(C.blue, s)}`);
      if (n.certTransparency.subdomains.length > 30) L.push(c(C.gray, `    …and ${n.certTransparency.subdomains.length - 30} more`));
    }
  }
  h('Source & data map');
  kv('scripts', String(report.resources.counts.scripts));
  kv('stylesheets', String(report.resources.stylesheets.length));
  kv('3rd-party', report.resources.thirdPartyHosts.join(', ') || '—');
  if (report.resources.endpoints.length) { L.push(`  ${c(C.gray, 'endpoints'.padEnd(14))}`); for (const e of report.resources.endpoints.slice(0, 25)) L.push(`    ${c(C.blue, e)}`); }
  if (report.resources.sourceMaps.length) { L.push(`  ${c(C.yellow, 'source maps'.padEnd(14))} ${c(C.yellow, 'EXPOSED:')}`); for (const s of report.resources.sourceMaps) L.push(`    ${s}`); }
  h(`Security posture — ${c(C.bold, report.security.grade)} (${report.security.score}/100)`);
  const order = { fail: 0, warn: 1, info: 2, pass: 3 };
  for (const f of [...report.security.findings].sort((x, y) => order[x.status] - order[y.status])) {
    L.push(`  ${statusIcon(f.status)} ${c(sevColor[f.severity], `[${f.severity}]`)} ${c(C.bold, f.title)}`);
    L.push(`      ${c(C.gray, f.detail)}`);
    if (f.fix) L.push(`      ${c(C.green, 'fix: ' + f.fix)}`);
  }
  if (report.intel) L.push(renderIntel(report.intel));
  L.push('\n' + c(C.gray, '  Passive analysis only — no attacks performed. Authorised use only.') + '\n' + c(C.gray, '  webrecon — made by Meet Dave · https://meetdave.tech'));
  return L.join('\n');
}

function analysePage(res) {
  const scriptUrls = scriptUrlsFromHtml(res.text || res.body || '', res.finalUrl || res.url);
  const headers = res.headers || {};
  const body = res.text != null ? res.text : (res.html || '');
  const tech = detectTech({ headers, body, setCookies: res.setCookies || [], scriptUrls });
  const resources = extractResources({ body, baseUrl: res.finalUrl || res.url });
  const findings = analyzeSecurity({ url: new URL(res.finalUrl || res.url), headers, setCookies: res.setCookies || [], body, tls: res.tls });
  const { score, grade } = scoreFindings(findings);
  return { tech, resources, findings, score, grade, scriptUrls };
}

// ------------------------------------------------------------------- modes
async function runSingle(target, args) {
  let res;
  try { res = await fetchWithRedirects(target); }
  catch (err) { log(c(C.red, `error fetching ${target}: ${err.message}`)); process.exit(2); }
  const a = analysePage(res);
  const favicon = await faviconFingerprint(res.text, res.finalUrl);
  const netintel = await gather(new URL(res.finalUrl).hostname, { subdomains: args.subdomains });
  const report = {
    target, analyzedAt: new Date().toISOString(), mode: 'single',
    finalUrl: res.finalUrl, status: res.statusCode, hops: res.hops, tls: res.tls,
    tech: a.tech, versionRisks: assessVersions(a.tech), resources: a.resources,
    metadata: a.resources.metadata, favicon, netintel, rawHeaders: res.headers,
    security: { grade: a.grade, score: a.score, findings: a.findings },
  };
  report.intel = analyzeIntel(report);
  emit(report, args, renderSingle(report));
  await maybeDiff(report, args);
}

async function runDeep(target, args) {
  const origin = new URL(target).origin;
  log(c(C.cyan, `\n▶ Deep recon: ${origin}`));

  log(c(C.gray, '· robots.txt & sitemaps'));
  const robots = await loadRobots(origin);
  const sitemapUrls = robots.parsed.sitemaps.length ? await loadSitemaps(robots.parsed.sitemaps, 500) : [];
  const seed = sitemapUrls.filter((u) => sameOrigin(u, origin)).slice(0, args.maxPages);

  log(c(C.gray, `· crawling (max ${args.maxPages} pages, depth ${args.maxDepth})`));
  const crawlRes = await crawl({
    startUrl: target, seed, rules: robots.rules,
    maxPages: args.maxPages, maxDepth: args.maxDepth,
    delayMs: args.delay, onProgress: (m) => log(c(C.gray, '  ' + m)),
  });

  const htmlPages = crawlRes.pages.filter((p) => p.html);
  // Per-page analysis + aggregation.
  const techMap = new Map();
  const scripts = new Set(); const stylesheets = new Set(); const thirdParty = new Set();
  let primary = null;
  for (const p of htmlPages) {
    const a = analysePage(p);
    p.grade = a.grade; p.score = a.score;
    if (!primary) primary = { findings: a.findings, grade: a.grade, score: a.score, metadata: a.resources.metadata, headers: p.headers, html: p.html, url: p.url };
    for (const t of a.tech) {
      const prev = techMap.get(t.name);
      if (!prev || t.confidence > prev.confidence) techMap.set(t.name, t);
    }
    a.resources.scripts.forEach((s) => scripts.add(s));
    a.resources.stylesheets.forEach((s) => stylesheets.add(s));
    a.resources.thirdPartyHosts.forEach((s) => thirdParty.add(s));
    a.scriptUrls.forEach((s) => scripts.add(s));
  }
  if (!primary) primary = { findings: [], grade: 'F', score: 0 };

  // Fetch unique JS (same-origin first) for endpoint harvest + source maps.
  const jsAll = [...scripts];
  const jsOrdered = [...jsAll.filter((u) => sameOrigin(u, origin)), ...jsAll.filter((u) => !sameOrigin(u, origin))].slice(0, 60);
  log(c(C.gray, `· fetching ${jsOrdered.length} script file(s)`));
  const fetched = await pool(jsOrdered, args.concurrency, args.delay || 60, async (u) => {
    const r = await fetchResource(u, { accept: 'application/javascript,*/*', maxBytes: 6 * 1024 * 1024 });
    return (!r.error && r.statusCode === 200) ? { url: u, text: r.text } : null;
  });
  const jsFiles = fetched.filter(Boolean);

  log(c(C.gray, '· harvesting endpoints from client code'));
  const endpoints = harvestEndpoints(jsFiles, htmlPages.map((p) => ({ url: p.url, html: p.html })));

  let sourcemaps = null;
  if (args.extractSources || args.deep) {
    const outSrc = args.out && args.extractSources ? path.join(args.out, 'sources') : null;
    log(c(C.gray, `· source maps${outSrc ? ' (reconstructing → ' + outSrc + ')' : ''}`));
    sourcemaps = await reconstructSources(jsFiles, outSrc);
  }

  const manifestHref = (htmlPages[0] && (/<link\b[^>]*rel=["']manifest["'][^>]*href=["']([^"']+)["']/i.exec(htmlPages[0].html) || [])[1]) || null;
  log(c(C.gray, '· well-known files'));
  const wellKnown = await fetchWellKnown(origin, { manifestHref });

  let exposure = null;
  if (args.checkExposure) { log(c(C.yellow, '· exposure check (authorised use only)')); exposure = await checkExposure(origin); }

  log(c(C.gray, '· favicon fingerprint'));
  const favicon = await faviconFingerprint(primary.html || '', primary.url || origin);
  log(c(C.gray, `· network intel (DNS, TLS${args.subdomains ? ', crt.sh subdomains' : ''})`));
  const netintel = await gather(new URL(origin).hostname, { subdomains: args.subdomains });
  const tech = [...techMap.values()].sort((x, y) => y.confidence - x.confidence);

  log(c(C.gray, '· build blueprint (design tokens)'));
  const cssList = [...stylesheets].filter((u) => sameOrigin(u, origin)).slice(0, 25);
  const cssFetched = await pool(cssList, args.concurrency, args.delay || 50, async (u) => {
    const r = await fetchResource(u, { accept: 'text/css,*/*', maxBytes: 3 * 1024 * 1024 });
    return (!r.error && r.statusCode === 200) ? r.text : null;
  });
  const cssTexts = cssFetched.filter(Boolean);
  const blueprint = extractDesignTokens(htmlPages.map((p) => ({ html: p.html })), cssTexts);

  const report = {
    target, analyzedAt: new Date().toISOString(), mode: 'deep', origin,
    finalUrl: crawlRes.pages[0] ? crawlRes.pages[0].url : target,
    robots: { present: robots.present, rules: robots.rules, sitemaps: robots.parsed.sitemaps, sitemapUrlCount: sitemapUrls.length },
    crawl: { visited: crawlRes.visited, pages: crawlRes.pages.map(({ html, headers, ...rest }) => rest), skipped: crawlRes.skipped, delayMs: crawlRes.delayMs, truncated: crawlRes.truncated, timedOut: crawlRes.timedOut, queued: crawlRes.queued },
    tech, versionRisks: assessVersions(tech),
    metadata: primary.metadata || null, favicon, netintel, blueprint, rawHeaders: primary.headers || {},
    assets: { scripts: [...scripts].sort(), stylesheets: [...stylesheets].sort(), thirdPartyHosts: [...thirdParty].sort(), counts: { scripts: scripts.size, stylesheets: stylesheets.size } },
    endpoints, sourcemaps, wellKnown, exposure,
    security: { grade: primary.grade, score: primary.score, findings: primary.findings },
  };
  report.intel = analyzeIntel(report);

  // Write artifacts.
  if (args.out) {
    fs.mkdirSync(args.out, { recursive: true });
    fs.writeFileSync(path.join(args.out, 'report.json'), JSON.stringify(report, null, 2));
    fs.writeFileSync(path.join(args.out, 'report.md'), toMarkdown(report));
    fs.writeFileSync(path.join(args.out, 'report.html'), toHtml(report));
    const bpDir = path.join(args.out, 'blueprint');
    fs.mkdirSync(bpDir, { recursive: true });
    fs.writeFileSync(path.join(bpDir, 'tokens.json'), JSON.stringify(blueprint, null, 2));
    fs.writeFileSync(path.join(bpDir, 'tokens.css'), tokensCss(blueprint));
    fs.writeFileSync(path.join(bpDir, 'BUILD.md'), buildMarkdown(report, blueprint));
    fs.writeFileSync(path.join(args.out, 'graph.html'), renderGraphHtml(report));
    fs.writeFileSync(path.join(args.out, 'graph.json'), JSON.stringify(buildGraph(report), null, 2));
    log(c(C.green, `\n✔ Wrote ${path.join(args.out, 'report.html')} (+ .md, .json, graph.html, blueprint/${args.extractSources ? ', sources/' : ''})`));
  }
  if (args.scaffold) {
    const s = generateScaffold(report, args.scaffold);
    log(c(C.green, `✔ Scaffolded "${s.name}" starter → ${path.join(s.outDir, s.entry)} (open it, or: npx serve ${s.outDir})`));
  }
  emit(report, args, renderDeepSummary(report));
  await maybeDiff(report, args);
}

function renderDeepSummary(r) {
  const L = [];
  L.push(c(C.bold, `\n╔═ deep recon ${'═'.repeat(46)}`));
  L.push(c(C.bold, `║ ${r.origin}  —  grade ${r.security.grade} (${r.security.score}/100)`));
  L.push(c(C.bold, `╚${'═'.repeat(58)}`));
  L.push(`  ${c(C.gray, 'pages'.padEnd(16))} ${r.crawl.pages.length} crawled (${r.crawl.visited} visited)`);
  L.push(`  ${c(C.gray, 'technologies'.padEnd(16))} ${r.tech.map((t) => t.name + (t.version ? ' ' + t.version : '')).slice(0, 12).join(', ') || '—'}`);
  L.push(`  ${c(C.gray, 'scripts'.padEnd(16))} ${r.assets.scripts.length}  ${c(C.gray, 'stylesheets')} ${r.assets.stylesheets.length}`);
  L.push(`  ${c(C.gray, '3rd-party'.padEnd(16))} ${r.assets.thirdPartyHosts.slice(0, 10).join(', ') || '—'}`);
  const eps = r.endpoints ? r.endpoints.paths.length + r.endpoints.absolute.length + r.endpoints.websockets.length : 0;
  L.push(`  ${c(C.gray, 'endpoints'.padEnd(16))} ${eps} found in client code`);
  if (r.endpoints && r.endpoints.secrets.length) L.push(`  ${c(C.red, 'secrets'.padEnd(16))} ${c(C.red, r.endpoints.secrets.length + ' possible — review report')}`);
  if (r.versionRisks && r.versionRisks.length) L.push(`  ${c(C.yellow, 'version risks'.padEnd(16))} ${c(C.yellow, r.versionRisks.map((v) => v.tech + (v.version ? ' ' + v.version : '')).join(', '))}`);
  if (r.favicon && r.favicon.available) L.push(`  ${c(C.gray, 'favicon mmh3'.padEnd(16))} ${r.favicon.mmh3}  ${c(C.gray, r.favicon.shodan)}`);
  if (r.netintel && r.netintel.dns && r.netintel.dns.records && r.netintel.dns.records.A && r.netintel.dns.records.A.length) L.push(`  ${c(C.gray, 'ip (A)'.padEnd(16))} ${r.netintel.dns.records.A.join(', ')}`);
  if (r.netintel && r.netintel.tls) L.push(`  ${c(C.gray, 'cert'.padEnd(16))} ${r.netintel.tls.issuer || '—'}${r.netintel.tls.daysRemaining != null ? c(C.gray, ` · ${r.netintel.tls.daysRemaining}d left`) : ''}${r.netintel.tls.san ? c(C.gray, ` · ${r.netintel.tls.san.length} SAN`) : ''}`);
  if (r.netintel && r.netintel.certTransparency && r.netintel.certTransparency.available) L.push(`  ${c(C.gray, 'subdomains'.padEnd(16))} ${c(C.cyan, r.netintel.certTransparency.subdomains.length + ' from crt.sh')}`);
  if (r.blueprint) L.push(`  ${c(C.gray, 'blueprint'.padEnd(16))} ${r.blueprint.colors.brand.length} brand colours, ${r.blueprint.fonts.length} fonts, ${r.blueprint.spacing.length} spacing tokens`);
  if (r.sourcemaps) L.push(`  ${c(C.gray, 'source maps'.padEnd(16))} ${r.sourcemaps.maps.length} map(s), ${r.sourcemaps.sourcesFound} source file(s) recovered`);
  if (r.exposure) { const hits = r.exposure.filter((e) => e.exposed); L.push(`  ${hits.length ? c(C.red, 'exposure'.padEnd(16)) : c(C.gray, 'exposure'.padEnd(16))} ${hits.length ? c(C.red, hits.map((h) => h.path).join(', ')) : 'none'}`); }
  if (r.intel) L.push(renderIntel(r.intel));
  L.push('\n' + c(C.gray, '  Passive analysis only — no attacks performed. Authorised use only.') + '\n' + c(C.gray, '  webrecon — made by Meet Dave · https://meetdave.tech'));
  return L.join('\n');
}

function renderIntel(iq) {
  const L = [];
  const sevC = (s) => (s === 'critical' || s === 'high') ? C.red : (s === 'medium' ? C.yellow : C.gray);
  L.push(c(C.bold, `\n╔═ 🧠 recon intelligence ${'═'.repeat(36)}`));
  L.push(c(C.bold, `║ Exposure Index ${iq.exposureIndex}/100 (${iq.grade})`));
  L.push(c(C.bold, `╚${'═'.repeat(58)}`));
  if (iq.architecture) L.push(`  ${c(C.gray, 'architecture'.padEnd(16))} ${iq.architecture.summary}`);
  if (iq.reconstructability) L.push(`  ${c(C.gray, 'reconstruct.'.padEnd(16))} ${iq.reconstructability.score}/100 — ${iq.reconstructability.verdict}`);
  iq.insights.forEach((i, n) => {
    L.push(`  ${c(sevC(i.severity), `#${n + 1} [${i.severity} ${Math.round(i.confidence * 100)}%]`)} ${i.title}`);
    L.push(`      ${c(C.gray, i.impact)}`);
    if (i.evidence && i.evidence.length) L.push(`      ${c(C.gray, 'evidence:')} ${i.evidence.slice(0, 4).join(' · ')}`);
  });
  return L.join('\n');
}

function emit(report, args, humanText) {
  if (args.json) {
    const out = JSON.stringify(report, null, 2);
    if (args.json === '-') { process.stdout.write(out + '\n'); return; }
    fs.writeFileSync(args.json, out); log(c(C.gray, `JSON written to ${args.json}`));
  }
  console.log(humanText);
}

async function maybeDiff(report, args) {
  if (!args.diff) return;
  let prev;
  try { prev = JSON.parse(fs.readFileSync(args.diff, 'utf8')); }
  catch (e) { log(c(C.yellow, `\n(diff skipped: cannot read ${args.diff}: ${e.message})`)); return; }
  const ch = diffReports(prev, report);
  console.log('\n' + renderDiff(ch, COLOR));
  if (args.out) {
    fs.writeFileSync(path.join(args.out, 'diff.json'), JSON.stringify(ch, null, 2));
  }
}

async function runSnapshot(target, args) {
  if (!args.authorized) {
    log(c(C.red, '\n✘ --snapshot makes a verbatim copy of the site, so it is gated.'));
    log(c(C.yellow, '  Re-run with --i-am-authorized ONLY if you own the site or are permitted to mirror it.'));
    process.exit(3);
  }
  const origin = new URL(target).origin;
  log(c(C.cyan, `\n▶ Snapshot: ${origin} → ${args.snapshot}`));
  const robots = await loadRobots(origin);
  const res = await snapshot({ startUrl: target, outDir: args.snapshot, maxPages: Math.min(args.maxPages, 25),
    rules: robots.rules, delayMs: args.delay, onProgress: (m) => log(c(C.gray, '  ' + m)) });
  log(c(C.green, `\n✔ Saved ${res.pages} page(s) + ${res.assets} asset(s) to ${res.outDir}`));
  log(c(C.gray, `  Open ${path.join(res.outDir, res.entry)} in a browser. Authorised / own-site use only.`));
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  if (args.help || !args.url) { console.log(usage()); process.exit(args.url ? 0 : 1); }
  const target = normalizeUrl(args.url);
  if (args.snapshot) { await runSnapshot(target, args); return; }
  if (args.deep) await runDeep(target, args);
  else await runSingle(target, args);
}

if (require.main === module) main().catch((e) => { log(c(C.red, 'fatal: ' + e.message)); process.exit(1); });
module.exports = { parseArgs, normalizeUrl, analysePage };
