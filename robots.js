'use strict';

const { fetchResource } = require('./fetch');

// Fetches and parses robots.txt and XML sitemaps. The crawler uses the parsed
// rules to stay polite: it obeys Disallow rules for our user-agent and the
// declared crawl-delay. Sitemaps are a gift of URLs the site itself advertises.

function parseRobots(text) {
  const groups = [];
  let current = null;
  const sitemaps = [];
  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.replace(/#.*$/, '').trim();
    if (!line) continue;
    const idx = line.indexOf(':');
    if (idx === -1) continue;
    const field = line.slice(0, idx).trim().toLowerCase();
    const value = line.slice(idx + 1).trim();
    if (field === 'user-agent') {
      if (current && current._hadRule === false) {
        current.agents.push(value);
      } else {
        current = { agents: [value], allow: [], disallow: [], crawlDelay: null, _hadRule: false };
        groups.push(current);
      }
    } else if (field === 'disallow' && current) { current.disallow.push(value); current._hadRule = true; }
    else if (field === 'allow' && current) { current.allow.push(value); current._hadRule = true; }
    else if (field === 'crawl-delay' && current) { current.crawlDelay = parseFloat(value) || null; current._hadRule = true; }
    else if (field === 'sitemap') { sitemaps.push(value); }
  }
  return { groups, sitemaps };
}

/** Pick the rule group most relevant to our UA token ('webrecon'), else '*'. */
function rulesFor(parsed, token = 'webrecon') {
  const match = parsed.groups.find((g) => g.agents.some((a) => a.toLowerCase() === token));
  const star = parsed.groups.find((g) => g.agents.some((a) => a === '*'));
  const g = match || star;
  return g ? { disallow: g.disallow, allow: g.allow, crawlDelay: g.crawlDelay } : { disallow: [], allow: [], crawlDelay: null };
}

function pathAllowed(rules, pathname) {
  // Longest-match wins between allow and disallow (Google-style).
  const score = (patterns) => patterns.reduce((best, p) => {
    if (p === '') return best;
    const rx = new RegExp('^' + p.replace(/[.+?^${}()|[\]\\]/g, '\\$&').replace(/\\\*/g, '.*').replace(/\\\$$/,'$'));
    return rx.test(pathname) ? Math.max(best, p.length) : best;
  }, -1);
  const d = score(rules.disallow);
  const a = score(rules.allow);
  if (d === -1) return true;
  return a >= d;
}

function parseSitemapXml(xml) {
  const urls = [...xml.matchAll(/<loc>\s*([^<\s]+)\s*<\/loc>/gi)].map((m) => m[1]);
  const isIndex = /<sitemapindex[\s>]/i.test(xml);
  return { urls, isIndex };
}

async function loadRobots(origin) {
  const res = await fetchResource(new URL('/robots.txt', origin).href, { accept: 'text/plain' });
  if (res.error || res.statusCode !== 200 || !/text\/plain|text\//i.test(res.contentType || 'text/plain')) {
    return { present: res.statusCode === 200, raw: res.text || '', parsed: { groups: [], sitemaps: [] }, rules: { disallow: [], allow: [], crawlDelay: null } };
  }
  const parsed = parseRobots(res.text);
  return { present: true, raw: res.text, parsed, rules: rulesFor(parsed) };
}

/** Expand sitemaps (following one level of sitemap-index) into a flat URL list. */
async function loadSitemaps(sitemapUrls, limit = 2000) {
  const found = new Set();
  const queue = [...sitemapUrls];
  const seen = new Set();
  while (queue.length && found.size < limit) {
    const sm = queue.shift();
    if (seen.has(sm)) continue;
    seen.add(sm);
    const res = await fetchResource(sm, { accept: 'application/xml,text/xml' });
    if (res.error || res.statusCode !== 200) continue;
    const { urls, isIndex } = parseSitemapXml(res.text);
    for (const u of urls) {
      if (isIndex) queue.push(u);
      else if (found.size < limit) found.add(u);
    }
  }
  return [...found];
}

module.exports = { parseRobots, rulesFor, pathAllowed, parseSitemapXml, loadRobots, loadSitemaps };
