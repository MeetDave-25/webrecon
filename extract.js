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
    interestingComments: comments.slice(0, 20),
    counts: { scripts: scripts.length, links: links.length, urls: allUrls.length },
  };
}

module.exports = { extractResources };
