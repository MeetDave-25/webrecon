'use strict';

const { fetchResource } = require('./fetch');
const { pathAllowed } = require('./robots');

// Breadth-first, same-origin crawler. It only follows links the page itself
// exposes (<a href>), stays on the starting origin, obeys robots.txt rules for
// our user-agent, waits the crawl-delay between requests, and stops at
// maxPages / maxDepth. This mirrors what a search engine does — it reads
// published pages, it does not guess hidden ones.

const HREF = /<a\b[^>]*\bhref\s*=\s*["']([^"'#]+)["']/gi;

function sameOrigin(a, b) {
  try { return new URL(a).origin === new URL(b).origin; } catch { return false; }
}

function extractLinks(html, baseUrl) {
  const out = new Set();
  let m;
  HREF.lastIndex = 0;
  while ((m = HREF.exec(html)) !== null) {
    const href = m[1].trim();
    if (/^(mailto:|tel:|javascript:|data:)/i.test(href)) continue;
    try {
      const abs = new URL(href, baseUrl);
      abs.hash = '';
      out.add(abs.href);
    } catch { /* ignore */ }
  }
  return [...out];
}

function titleOf(html) {
  const m = /<title[^>]*>([\s\S]*?)<\/title>/i.exec(html);
  return m ? m[1].replace(/\s+/g, ' ').trim().slice(0, 200) : null;
}

/**
 * @param {object} opts
 * @param {string} opts.startUrl
 * @param {string[]} [opts.seed]  extra same-origin URLs (e.g. from sitemap)
 * @param {object} [opts.rules]   robots rules { disallow, allow, crawlDelay }
 * @param {number} [opts.maxPages=50]
 * @param {number} [opts.maxDepth=3]
 * @param {number} [opts.delayMs]
 * @param {number} [opts.maxMillis]  overall time budget; crawl returns what it has when hit
 * @param {(msg:string)=>void} [opts.onProgress]
 */
async function crawl(opts) {
  const {
    startUrl, seed = [], rules = { disallow: [], allow: [], crawlDelay: null },
    maxPages = 50, maxDepth = 3, maxMillis = 0, onProgress = () => {},
  } = opts;
  const origin = new URL(startUrl).origin;
  const delayMs = opts.delayMs != null ? opts.delayMs
    : (rules.crawlDelay ? Math.min(rules.crawlDelay * 1000, 5000) : 150);
  const deadline = maxMillis ? Date.now() + maxMillis : Infinity;
  let timedOut = false;

  const queue = [{ url: new URL(startUrl).href, depth: 0 }];
  for (const s of seed) {
    if (sameOrigin(s, startUrl)) queue.push({ url: new URL(s).href, depth: 1 });
  }

  const seen = new Set();
  const pages = [];
  const skipped = [];

  while (queue.length && pages.length < maxPages) {
    if (Date.now() >= deadline) { timedOut = true; break; }
    const { url, depth } = queue.shift();
    if (seen.has(url)) continue;
    seen.add(url);
    if (depth > maxDepth) continue;

    let pathname;
    try { pathname = new URL(url).pathname; } catch { continue; }
    if (!pathAllowed(rules, pathname)) { skipped.push({ url, reason: 'robots-disallow' }); continue; }

    if (delayMs) await new Promise((r) => setTimeout(r, delayMs));
    const res = await fetchResource(url, { accept: 'text/html,application/xhtml+xml' });
    onProgress(`[${pages.length + 1}/${maxPages}] ${res.statusCode || 'ERR'} ${url}`);

    const isHtml = /text\/html|application\/xhtml/i.test(res.contentType || '');
    const page = {
      url: res.finalUrl || url,
      depth,
      status: res.statusCode,
      contentType: res.contentType,
      title: isHtml ? titleOf(res.text) : null,
      bytes: res.bytes || 0,
      html: isHtml ? res.text : '',
      headers: res.headers || {},
      setCookies: res.setCookies || [],
      tls: res.tls || null,
      error: res.error || null,
    };
    pages.push(page);

    if (isHtml && depth < maxDepth && res.statusCode >= 200 && res.statusCode < 300) {
      for (const link of extractLinks(res.text, page.url)) {
        if (sameOrigin(link, origin) && !seen.has(link)) {
          queue.push({ url: link, depth: depth + 1 });
        }
      }
    }
  }

  // If we stopped on the time budget (or page cap) with links still queued,
  // report it so callers/UI can say the crawl was partial.
  const remaining = queue.filter((q) => !seen.has(q.url)).length;
  return { origin, pages, skipped, visited: seen.size, delayMs, timedOut, truncated: timedOut || remaining > 0, queued: remaining };
}

module.exports = { crawl, extractLinks, sameOrigin, titleOf };
