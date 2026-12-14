'use strict';

const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { fetchResource } = require('./fetch');
const { crawl, sameOrigin } = require('./crawler');

// Authorized offline snapshot. Downloads a site's pages and their same-origin
// assets (CSS/JS/images/fonts) and rewrites references so the copy opens
// offline. This produces a VERBATIM copy of the pages, so it is gated behind an
// explicit authorization flag and is intended only for sites you own or are
// permitted to mirror (backup, migration, local archive). Do not use it to
// republish someone else's site. It obeys robots.txt and is polite.

const ASSET_ATTR = /(\b(?:src|href)\s*=\s*)(["'])([^"']+)\2/gi;
const CSS_URL = /url\(\s*(['"]?)([^'")]+)\1\s*\)/gi;

function shortHash(s) { return crypto.createHash('sha1').update(s).digest('hex').slice(0, 8); }

function pageFileName(url) {
  const u = new URL(url);
  let p = u.pathname.replace(/^\/+|\/+$/g, '');
  if (!p) p = 'index';
  p = p.replace(/[^\w.-]+/g, '_');
  if (u.search) p += '_' + shortHash(u.search);
  if (!/\.html?$/i.test(p)) p += '.html';
  return p;
}
function assetFileName(url) {
  const u = new URL(url);
  const base = (u.pathname.split('/').pop() || 'asset').replace(/[^\w.-]+/g, '_') || 'asset';
  return shortHash(u.href) + '_' + base;
}

function assetUrlsIn(html, baseUrl) {
  const out = new Set();
  let m;
  ASSET_ATTR.lastIndex = 0;
  while ((m = ASSET_ATTR.exec(html)) !== null) {
    const ref = m[3];
    if (/^(mailto:|tel:|javascript:|data:|#)/i.test(ref)) continue;
    try { out.add(new URL(ref, baseUrl).href); } catch { /* ignore */ }
  }
  CSS_URL.lastIndex = 0;
  while ((m = CSS_URL.exec(html)) !== null) {
    const ref = m[2];
    if (/^(data:|#)/i.test(ref)) continue;
    try { out.add(new URL(ref, baseUrl).href); } catch { /* ignore */ }
  }
  return [...out];
}

const ASSET_EXT = /\.(css|js|mjs|png|jpe?g|gif|svg|webp|avif|ico|woff2?|ttf|otf|eot|json|map)(\?|$)/i;

function rewrite(html, baseUrl, pageMap, assetMap) {
  const repl = (ref) => {
    let abs; try { abs = new URL(ref, baseUrl).href; } catch { return null; }
    if (assetMap.has(abs)) return 'assets/' + assetMap.get(abs);
    if (pageMap.has(abs)) return pageMap.get(abs);
    const noHash = abs.split('#')[0];
    if (pageMap.has(noHash)) return pageMap.get(noHash);
    return null;
  };
  html = html.replace(ASSET_ATTR, (full, pre, q, ref) => { const r = repl(ref); return r ? `${pre}${q}${r}${q}` : full; });
  html = html.replace(CSS_URL, (full, q, ref) => { const r = repl(ref); return r ? `url(${q}${r}${q})` : full; });
  return html;
}

/**
 * @param {object} o
 * @param {string} o.startUrl
 * @param {string} o.outDir
 * @param {number} [o.maxPages=1]
 * @param {object} [o.rules]
 * @param {number} [o.delayMs]
 * @param {(m:string)=>void} [o.onProgress]
 */
async function snapshot(o) {
  const { startUrl, outDir, maxPages = 1, rules = { disallow: [], allow: [], crawlDelay: null }, onProgress = () => {} } = o;
  const origin = new URL(startUrl).origin;
  fs.mkdirSync(path.join(outDir, 'assets'), { recursive: true });

  onProgress('crawling pages…');
  const { pages } = await crawl({ startUrl, rules, maxPages, maxDepth: o.maxPages > 1 ? 3 : 0, delayMs: o.delayMs });
  const htmlPages = pages.filter((p) => p.html && p.status >= 200 && p.status < 300);

  // Map page URLs → local filenames.
  const pageMap = new Map();
  for (const p of htmlPages) pageMap.set(p.url, pageFileName(p.url));

  // Collect & download same-origin assets referenced by the pages.
  const assetMap = new Map();
  const wanted = new Set();
  for (const p of htmlPages) {
    for (const a of assetUrlsIn(p.html, p.url)) {
      if (sameOrigin(a, origin) && ASSET_EXT.test(a) && !pageMap.has(a)) wanted.add(a);
    }
  }
  let i = 0;
  for (const a of wanted) {
    onProgress(`asset ${++i}/${wanted.size}`);
    const res = await fetchResource(a, { accept: '*/*', maxBytes: 10 * 1024 * 1024 });
    if (res.error || res.statusCode !== 200 || !res.body.length) continue;
    const name = assetFileName(a);
    fs.writeFileSync(path.join(outDir, 'assets', name), res.body);
    assetMap.set(a, name);
  }

  // Write rewritten pages.
  for (const p of htmlPages) {
    const html = rewrite(p.html, p.url, pageMap, assetMap);
    fs.writeFileSync(path.join(outDir, pageMap.get(p.url)), html);
  }

  // A tiny manifest + guard note.
  fs.writeFileSync(path.join(outDir, 'SNAPSHOT.txt'),
    `Offline snapshot of ${origin}\nCreated ${new Date().toISOString()} by webrecon.\n` +
    `Pages: ${htmlPages.length}, assets: ${assetMap.size}.\n` +
    `For authorised / own-site use only. Do not republish content you do not own.\n`);

  return { origin, outDir, pages: htmlPages.length, assets: assetMap.size, entry: pageMap.get(htmlPages[0] && htmlPages[0].url) || 'index.html' };
}

module.exports = { snapshot, pageFileName, assetFileName, assetUrlsIn, rewrite };
