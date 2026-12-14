'use strict';

// Maps where a page's source and data come from, using only the delivered
// markup. It lists subresources (scripts, styles, images, media), third-party
// origins, API/endpoint strings referenced inline, exposed source-map
// pointers, and comments/meta that reveal build tooling. No crawling beyond
// the single page; no requests are made here — the caller decides what, if
// anything, to fetch next.

const ATTR_URL = /(?:src|href|data-src|action)\s*=\s*["']([^"']+)["']/gi;
const SCRIPT_SRC = /<script\b[^>]*\bsrc\s*=\s*["']([^"']+)["']/gi;
const LINK_HREF = /<link\b[^>]*\bhref\s*=\s*["']([^"']+)["']/gi;
const FORM = /<form\b[^>]*>/gi;
const SOURCEMAP = /\/\/[#@]\s*sourceMappingURL\s*=\s*(\S+)/gi;
const META_GEN = /<meta\b[^>]*name\s*=\s*["']generator["'][^>]*content\s*=\s*["']([^"']+)["']/i;
const HTML_COMMENT = /<!--([\s\S]*?)-->/g;
// Heuristic for endpoints referenced inside inline JS / attributes.
const ENDPOINT = /["'`](\/(?:api|graphql|v\d|rest|rpc|auth|oauth|login|admin|upload|wp-json|_next\/data)\/[^"'`\s]*)["'`]/gi;
const ABS_API = /["'`](https?:\/\/[^"'`\s]*\/(?:api|graphql|v\d)\/[^"'`\s]*)["'`]/gi;

function absolutize(ref, base) {
  try { return new URL(ref, base).href; } catch { return null; }
}

// Page metadata: title, description, canonical, lang, viewport, charset, and
// the Open Graph / Twitter-card / structured-data surface — "how the content is
// described and built".
function extractMetadata(html) {
  const metaContent = (nameOrProp) => {
    const re = new RegExp(`<meta\\b[^>]*(?:name|property)\\s*=\\s*["']${nameOrProp}["'][^>]*content\\s*=\\s*["']([^"']*)["']`, 'i');
    const m = re.exec(html);
    return m ? m[1] : null;
  };
  const og = {}, tw = {};
  let m;
  const ogRe = /<meta\b[^>]*property\s*=\s*["'](og:[\w:]+)["'][^>]*content\s*=\s*["']([^"']*)["']/gi;
  while ((m = ogRe.exec(html)) !== null) og[m[1]] = m[2];
  const twRe = /<meta\b[^>]*name\s*=\s*["'](twitter:[\w:]+)["'][^>]*content\s*=\s*["']([^"']*)["']/gi;
  while ((m = twRe.exec(html)) !== null) tw[m[1]] = m[2];

  const structured = new Set();
  const ld = /<script\b[^>]*type\s*=\s*["']application\/ld\+json["'][^>]*>([\s\S]*?)<\/script>/gi;
  while ((m = ld.exec(html)) !== null) {
    const types = m[1].match(/"@type"\s*:\s*"([^"]+)"/g) || [];
    for (const t of types) structured.add('schema.org:' + t.replace(/.*"([^"]+)"$/, '$1'));
  }
  const micro = /itemtype\s*=\s*["']https?:\/\/schema\.org\/([^"']+)["']/gi;
  while ((m = micro.exec(html)) !== null) structured.add('microdata:' + m[1]);

  const canonical = (/<link\b[^>]*rel\s*=\s*["']canonical["'][^>]*href\s*=\s*["']([^"']+)["']/i.exec(html) || [])[1] || null;
  const lang = (/<html\b[^>]*\blang\s*=\s*["']([^"']+)["']/i.exec(html) || [])[1] || null;
  const charset = (/<meta\b[^>]*charset\s*=\s*["']?([\w-]+)/i.exec(html) || [])[1] || null;

  return {
    title: (/<title[^>]*>([\s\S]*?)<\/title>/i.exec(html) || [])[1]?.replace(/\s+/g, ' ').trim() || null,
    description: metaContent('description'),
    canonical, lang, charset,
    viewport: metaContent('viewport'),
    robots: metaContent('robots'),
    themeColor: metaContent('theme-color'),
    openGraph: og,
    twitter: tw,
    structuredData: [...structured],
  };
}

function collect(re, text, idx = 1) {
  const set = new Set();
  let m;
  re.lastIndex = 0;
  while ((m = re.exec(text)) !== null) if (m[idx]) set.add(m[idx]);
  return [...set];
}

/**
 * @param {{ body:string, baseUrl:string }} ctx
 */
function extractResources({ body, baseUrl }) {
  const scripts = collect(SCRIPT_SRC, body).map((u) => absolutize(u, baseUrl)).filter(Boolean);
  const links = collect(LINK_HREF, body).map((u) => absolutize(u, baseUrl)).filter(Boolean);
  const allUrls = collect(ATTR_URL, body).map((u) => absolutize(u, baseUrl)).filter(Boolean);

  const base = new URL(baseUrl);
  const thirdParty = new Set();
  for (const u of allUrls) {
    try {
      const host = new URL(u).host;
      if (host && host !== base.host) thirdParty.add(host);
    } catch { /* ignore */ }
  }

  const endpoints = new Set([
    ...collect(ENDPOINT, body),
    ...collect(ABS_API, body),
  ]);

  const sourceMaps = collect(SOURCEMAP, body).map((u) => absolutize(u, baseUrl)).filter(Boolean);

  const forms = (body.match(FORM) || []).map((tag) => {
    const method = (/method\s*=\s*["']?(\w+)/i.exec(tag) || [])[1] || 'GET';
    const action = (/action\s*=\s*["']([^"']*)["']/i.exec(tag) || [])[1] || '(self)';
    const isSecure = action === '(self)' ? base.protocol === 'https:' : /^https:/i.test(absolutize(action, baseUrl) || '');
    return { method: method.toUpperCase(), action, secureAction: isSecure };
  });

  const generator = (META_GEN.exec(body) || [])[1] || null;

  // Interesting comments (build hints, TODOs, credentials-ish words).
  const comments = [];
  let c;
  HTML_COMMENT.lastIndex = 0;
  while ((c = HTML_COMMENT.exec(body)) !== null) {
    const text = c[1].trim();
    if (/TODO|FIXME|password|secret|key|token|debug|staging|internal|version|build/i.test(text) && text.length < 300) {
      comments.push(text.replace(/\s+/g, ' '));
    }
  }

  return {
    scripts,
    stylesheets: links.filter((u) => /\.css(\?|$)/i.test(u)),
    thirdPartyHosts: [...thirdParty].sort(),
    endpoints: [...endpoints].sort(),
    sourceMaps,
    forms,
    generator,
    metadata: extractMetadata(body),
    interestingComments: comments.slice(0, 20),
    counts: { scripts: scripts.length, links: links.length, urls: allUrls.length },
  };
}

module.exports = { extractResources };
