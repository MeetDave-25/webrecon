'use strict';

const { fetchResource, pool } = require('./fetch');

// Two things:
//  1) Standardised, meant-to-be-fetched files a site advertises about itself
//     (robots, sitemap, security.txt, manifest, humans.txt, ads.txt, favicon).
//     Fetching these is expected and polite.
//  2) An OPTIONAL exposure check (--check-exposure) for a small, fixed set of
//     commonly-misconfigured sensitive paths (e.g. a world-readable .git/ or
//     .env). This is a defensive audit control — the same check a hosting
//     provider or CI linter runs against your own deploy. It is a plain GET
//     to a standard path, not a wordlist brute-force, and it is OFF by default.
//     Only run it against sites you own or are authorised to test.

const WELL_KNOWN = [
  '/robots.txt',
  '/sitemap.xml',
  '/.well-known/security.txt',
  '/security.txt',
  '/humans.txt',
  '/ads.txt',
  '/.well-known/change-password',
  '/manifest.json',
  '/site.webmanifest',
  '/favicon.ico',
];

// Fixed, well-known misconfiguration paths. Kept short and conventional on
// purpose. A 200 here on your own site is an urgent finding to fix.
const EXPOSURE_PATHS = [
  { path: '/.git/config', note: 'Git repo exposed — full source/history may be downloadable.' },
  { path: '/.git/HEAD', note: 'Git repo exposed.' },
  { path: '/.env', note: 'Environment file exposed — may contain secrets/credentials.' },
  { path: '/.DS_Store', note: 'macOS directory index leaked — reveals file names.' },
  { path: '/.svn/entries', note: 'SVN metadata exposed.' },
  { path: '/.hg/requires', note: 'Mercurial metadata exposed.' },
  { path: '/config.php.bak', note: 'Backup of config served as text.' },
  { path: '/wp-config.php.bak', note: 'WordPress config backup exposed.' },
  { path: '/backup.zip', note: 'Backup archive publicly downloadable.' },
  { path: '/.well-known/openid-configuration', note: 'OIDC discovery (informational).' },
];

function looksPresent(res) {
  if (res.error) return false;
  if (res.statusCode !== 200) return false;
  // Guard against SPA catch-all returning 200 HTML for everything.
  const ct = (res.contentType || '').toLowerCase();
  if (/text\/html/.test(ct)) return { present: true, soft: true };
  return { present: true, soft: false };
}

async function fetchWellKnown(origin, { manifestHref } = {}) {
  const list = [...WELL_KNOWN];
  if (manifestHref) { try { list.push(new URL(manifestHref, origin).pathname); } catch { /* ignore */ } }
  const uniq = [...new Set(list)];
  const results = await pool(uniq, 5, 60, async (p) => {
    const url = new URL(p, origin).href;
    const res = await fetchResource(url, { accept: '*/*', maxBytes: 256 * 1024 });
    const pres = looksPresent(res);
    return {
      path: p, url,
      status: res.statusCode,
      contentType: res.contentType,
      present: !!pres && !pres.soft,
      softPresent: !!pres && pres.soft,
      preview: res.statusCode === 200 ? res.text.slice(0, 500) : '',
    };
  });
  return results.filter((r) => r && (r.present || r.softPresent || [200, 401, 403].includes(r.status)));
}

async function checkExposure(origin) {
  const results = await pool(EXPOSURE_PATHS, 4, 120, async (e) => {
    const url = new URL(e.path, origin).href;
    const res = await fetchResource(url, { accept: '*/*', maxBytes: 64 * 1024 });
    const pres = looksPresent(res);
    const exposed = !!pres && !pres.soft;
    return {
      path: e.path, url, note: e.note,
      status: res.statusCode,
      contentType: res.contentType,
      exposed,
      inconclusive: !!pres && pres.soft, // 200 but HTML — likely SPA catch-all
    };
  });
  return results;
}

module.exports = { fetchWellKnown, checkExposure, WELL_KNOWN, EXPOSURE_PATHS };
