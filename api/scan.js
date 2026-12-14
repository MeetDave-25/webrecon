'use strict';

// Vercel serverless function: GET /api/scan?url=<site>[&deep=1][&subs=1][&format=html|graph]
// Wraps the passive webrecon engine for browser use. Single-page by default;
// a capped deep crawl with ?deep=1 (kept small to fit the function timeout).
//
// Hosted-safety differences from the CLI:
//   • An SSRF guard rejects localhost / private / link-local / metadata hosts,
//     so this public endpoint can't be used to reach internal networks.
//   • The exposure probe (.git/.env/…) is CLI-only and NOT exposed here.
// It remains fully passive: GET requests to published resources, nothing else.

const dns = require('node:dns').promises;
const net = require('node:net');

const { fetchWithRedirects, fetchResource, pool, setSsrfGuard } = require('../fetch');
const { detectTech } = require('../detect');
const { extractResources } = require('../extract');
const { analyzeSecurity, scoreFindings } = require('../security');
const { loadRobots, loadSitemaps } = require('../robots');
const { crawl, sameOrigin } = require('../crawler');
const { reconstructSources } = require('../sourcemaps');
const { harvestEndpoints } = require('../endpoints');
const { fetchWellKnown } = require('../wellknown');
const { assessVersions } = require('../vulnhints');
const { faviconFingerprint } = require('../favicon');
const { gather } = require('../netintel');
const { extractDesignTokens } = require('../blueprint');
const { toHtml } = require('../report');
const { renderGraphHtml } = require('../graph');
const { analyzeIntel } = require('../intel');

// Whole-site crawl, bounded so it returns within the serverless timeout (60s).
// The time budget means big sites return everything gathered so far instead of
// erroring out; small/medium sites get crawled in full.
const DEEP_MAX_PAGES = 40;
const DEEP_MAX_DEPTH = 5;
const DEEP_MAX_MILLIS = 35000;
const JS_CAP = 20;

// ----------------------------------------------------------------- SSRF guard
function ipIsPrivate(ip) {
  if (net.isIPv4(ip)) {
    const [a, b] = ip.split('.').map(Number);
    if (a === 10 || a === 127 || a === 0) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 169 && b === 254) return true;            // link-local + metadata
    if (a === 100 && b >= 64 && b <= 127) return true;  // CGNAT
    return false;
  }
  if (net.isIPv6(ip)) {
    const v = ip.toLowerCase();
    if (v === '::1' || v === '::') return true;
    if (v.startsWith('fe80') || v.startsWith('fc') || v.startsWith('fd')) return true;
    const m = /::ffff:(\d+\.\d+\.\d+\.\d+)/.exec(v); // IPv4-mapped
    if (m) return ipIsPrivate(m[1]);
    return false;
  }
  return true; // unknown format → refuse
}

async function assertPublicUrl(urlStr) {
  let u;
  try { u = new URL(urlStr); } catch { throw httpErr(400, 'Invalid URL.'); }
  if (u.protocol !== 'http:' && u.protocol !== 'https:') throw httpErr(400, 'Only http/https URLs are allowed.');
  const host = u.hostname.toLowerCase();
  if (host === 'localhost' || host.endsWith('.local') || host.endsWith('.internal')) throw httpErr(403, 'Refusing internal host.');
  if (net.isIP(host)) { if (ipIsPrivate(host)) throw httpErr(403, 'Refusing private/internal address.'); return u; }
  let addrs;
  try { addrs = await dns.lookup(host, { all: true }); }
  catch { throw httpErr(400, 'Could not resolve host.'); }
  if (!addrs.length || addrs.some((a) => ipIsPrivate(a.address))) throw httpErr(403, 'Host resolves to a private/internal address.');
  return u;
}

function httpErr(status, message) { const e = new Error(message); e.status = status; return e; }

// Per-hop guard (sync): rejects obvious internal targets before connecting.
// DNS-resolved private addresses are caught by safeLookup at connect time.
function assertHopHost(u) {
  if (u.protocol !== 'http:' && u.protocol !== 'https:') throw httpErr(400, `Refusing non-http(s) scheme: ${u.protocol}`);
  const host = u.hostname.toLowerCase();
  if (host === 'localhost' || host.endsWith('.local') || host.endsWith('.internal')) throw httpErr(403, `Refusing internal host: ${host}`);
  if (net.isIP(host) && ipIsPrivate(host)) throw httpErr(403, `Refusing private/internal address: ${host}`);
}

// Connect-time DNS guard: rejects the socket if the host resolves to a private
// address. Runs on every hop, so it also defeats DNS-rebinding (the name may
// have passed an earlier check, but the address used to connect is re-vetted).
function safeLookup(hostname, options, cb) {
  if (typeof options === 'function') { cb = options; options = {}; }
  // Note: `dns` here is the promises API, so use .then/.catch (a callback arg
  // would be ignored and the connection would hang).
  dns.lookup(hostname, { ...options, all: true }).then((addresses) => {
    const list = Array.isArray(addresses) ? addresses : [addresses];
    for (const a of list) {
      if (ipIsPrivate(a.address)) return cb(httpErr(403, `SSRF blocked: ${hostname} resolves to private ${a.address}`));
    }
    if (options && options.all) return cb(null, list);
    const first = list[0];
    return cb(null, first.address, first.family);
  }).catch((err) => cb(err));
}

// The guard object installed by the HTTP handler (see below). Exposed so the
// handler and the test suite reference exactly the same policy.
const SSRF_GUARD = { validateHost: assertHopHost, lookup: safeLookup };

// ----------------------------------------------------------------- analysis
function scriptUrlsFromHtml(html, baseUrl) {
  const out = new Set();
  const re = /<script\b[^>]*\bsrc\s*=\s*["']([^"']+)["']/gi;
  let m;
  while ((m = re.exec(html)) !== null) { try { out.add(new URL(m[1], baseUrl).href); } catch { /* ignore */ } }
  return [...out];
}

function analysePage(res) {
  const base = res.finalUrl || res.url;
  const body = res.text != null ? res.text : (res.html || '');
  const scriptUrls = scriptUrlsFromHtml(body, base);
  const headers = res.headers || {};
  const tech = detectTech({ headers, body, setCookies: res.setCookies || [], scriptUrls });
  const resources = extractResources({ body, baseUrl: base });
  const findings = analyzeSecurity({ url: new URL(base), headers, setCookies: res.setCookies || [], body, tls: res.tls });
  const { score, grade } = scoreFindings(findings);
  return { tech, resources, findings, score, grade, scriptUrls };
}

async function runSingle(u, opts = {}) {
  const res = await fetchWithRedirects(u.href);
  const a = analysePage(res);
  const favicon = await faviconFingerprint(res.text, res.finalUrl);
  const netintel = await gather(new URL(res.finalUrl).hostname, { subdomains: opts.subdomains });
  const report = {
    target: u.href, analyzedAt: new Date().toISOString(), mode: 'single',
    finalUrl: res.finalUrl, status: res.statusCode, hops: res.hops, tls: res.tls,
    tech: a.tech, versionRisks: assessVersions(a.tech), resources: a.resources,
    metadata: a.resources.metadata, favicon, netintel, rawHeaders: res.headers,
    assets: { scripts: a.resources.scripts, stylesheets: a.resources.stylesheets, thirdPartyHosts: a.resources.thirdPartyHosts, counts: a.resources.counts },
    endpoints: { paths: a.resources.endpoints, absolute: [], websockets: [], secrets: [] },
    security: { grade: a.grade, score: a.score, findings: a.findings },
  };
  report.intel = analyzeIntel(report);
  return report;
}

async function runDeep(u, opts = {}) {
  const origin = u.origin;
  const robots = await loadRobots(origin);
  const sitemapUrls = robots.parsed.sitemaps.length ? await loadSitemaps(robots.parsed.sitemaps, 200) : [];
  const seed = sitemapUrls.filter((s) => sameOrigin(s, origin)).slice(0, DEEP_MAX_PAGES);
  const crawlRes = await crawl({ startUrl: u.href, seed, rules: robots.rules, maxPages: DEEP_MAX_PAGES, maxDepth: DEEP_MAX_DEPTH, delayMs: 0, maxMillis: DEEP_MAX_MILLIS });

  const htmlPages = crawlRes.pages.filter((p) => p.html);
  const techMap = new Map();
  const scripts = new Set(), stylesheets = new Set(), thirdParty = new Set();
  let primary = null;
  for (const p of htmlPages) {
    const a = analysePage(p);
    p.grade = a.grade; p.score = a.score;
    if (!primary) primary = { findings: a.findings, grade: a.grade, score: a.score, metadata: a.resources.metadata, headers: p.headers, html: p.html, url: p.url };
    for (const t of a.tech) { const prev = techMap.get(t.name); if (!prev || t.confidence > prev.confidence) techMap.set(t.name, t); }
    a.resources.scripts.forEach((s) => scripts.add(s));
    a.resources.stylesheets.forEach((s) => stylesheets.add(s));
    a.resources.thirdPartyHosts.forEach((s) => thirdParty.add(s));
    a.scriptUrls.forEach((s) => scripts.add(s));
  }
  if (!primary) primary = { findings: [], grade: 'F', score: 0 };

  const jsAll = [...scripts];
  const jsOrdered = [...jsAll.filter((x) => sameOrigin(x, origin)), ...jsAll.filter((x) => !sameOrigin(x, origin))].slice(0, JS_CAP);
  const fetched = await pool(jsOrdered, 6, 0, async (x) => {
    const r = await fetchResource(x, { accept: 'application/javascript,*/*', maxBytes: 4 * 1024 * 1024 });
    return (!r.error && r.statusCode === 200) ? { url: x, text: r.text } : null;
  });
  const jsFiles = fetched.filter(Boolean);
  const endpoints = harvestEndpoints(jsFiles, htmlPages.map((p) => ({ url: p.url, html: p.html })));
  const sourcemaps = await reconstructSources(jsFiles, null); // in-memory only
  const manifestHref = (htmlPages[0] && (/<link\b[^>]*rel=["']manifest["'][^>]*href=["']([^"']+)["']/i.exec(htmlPages[0].html) || [])[1]) || null;
  const wellKnown = await fetchWellKnown(origin, { manifestHref });
  const favicon = await faviconFingerprint(primary.html || '', primary.url || origin);
  const netintel = await gather(u.hostname, { subdomains: opts.subdomains });
  const cssList = [...stylesheets].filter((x) => sameOrigin(x, origin)).slice(0, 20);
  const cssFetched = await pool(cssList, 6, 0, async (x) => {
    const r = await fetchResource(x, { accept: 'text/css,*/*', maxBytes: 3 * 1024 * 1024 });
    return (!r.error && r.statusCode === 200) ? r.text : null;
  });
  const blueprint = extractDesignTokens(htmlPages.map((p) => ({ html: p.html })), cssFetched.filter(Boolean));
  const tech = [...techMap.values()].sort((x, y) => y.confidence - x.confidence);

  const report = {
    target: u.href, analyzedAt: new Date().toISOString(), mode: 'deep', origin,
    finalUrl: crawlRes.pages[0] ? crawlRes.pages[0].url : u.href,
    robots: { present: robots.present, sitemaps: robots.parsed.sitemaps, sitemapUrlCount: sitemapUrls.length },
    crawl: { visited: crawlRes.visited, pages: crawlRes.pages.map(({ html, headers, ...rest }) => rest), skipped: crawlRes.skipped, truncated: crawlRes.truncated, timedOut: crawlRes.timedOut, queued: crawlRes.queued },
    tech, versionRisks: assessVersions(tech),
    metadata: primary.metadata || null, favicon, netintel, blueprint, rawHeaders: primary.headers || {},
    assets: { scripts: [...scripts].sort(), stylesheets: [...stylesheets].sort(), thirdPartyHosts: [...thirdParty].sort(), counts: { scripts: scripts.size, stylesheets: stylesheets.size } },
    endpoints, sourcemaps, wellKnown, exposure: null,
    security: { grade: primary.grade, score: primary.score, findings: primary.findings },
  };
  report.intel = analyzeIntel(report);
  return report;
}

const handler = async (req, res) => {
  res.setHeader('access-control-allow-origin', '*');
  res.setHeader('cache-control', 'no-store');
  // Force every fetch this request triggers (pages, redirects, scripts, CSS,
  // favicons, source maps, well-known files) through the SSRF guard.
  setSsrfGuard(SSRF_GUARD);
  try {
    const q = req.query || Object.fromEntries(new URL(req.url, 'http://x').searchParams);
    let target = (q.url || '').trim();
    if (!target) throw httpErr(400, 'Pass ?url=<site>.');
    if (!/^https?:\/\//i.test(target)) target = 'https://' + target;
    const u = await assertPublicUrl(target);
    const deep = q.deep === '1' || q.deep === 'true';
    const subdomains = q.subs === '1' || q.subs === 'true';

    const report = deep ? await runDeep(u, { subdomains }) : await runSingle(u, { subdomains });

    if (q.format === 'html') {
      res.setHeader('content-type', 'text/html; charset=utf-8');
      return res.end(toHtml(report));
    }
    if (q.format === 'graph') {
      res.setHeader('content-type', 'text/html; charset=utf-8');
      return res.end(renderGraphHtml(report));
    }
    res.setHeader('content-type', 'application/json; charset=utf-8');
    return res.end(JSON.stringify(report));
  } catch (e) {
    const status = e.status || 500;
    res.statusCode = status;
    res.setHeader('content-type', 'application/json; charset=utf-8');
    return res.end(JSON.stringify({ error: e.message || 'Analysis failed.', status }));
  }
};

module.exports = handler;
// Internal hooks for the test suite (not part of the public HTTP surface).
module.exports._test = { ipIsPrivate, assertPublicUrl, assertHopHost, safeLookup, runSingle, runDeep };
