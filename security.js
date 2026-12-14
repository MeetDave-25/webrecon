'use strict';

// Passive security-posture checks. Each check reads a response the server
// already sent and grades the configuration against current best practice.
// These are the same observations securityheaders.com or an auditor makes by
// eye — findings about hardening, not exploitation.

/** @typedef {{ id:string, title:string, severity:'high'|'medium'|'low'|'info',
 *   status:'pass'|'warn'|'fail'|'info', detail:string, fix?:string }} Finding */

const SEVERITY_WEIGHT = { high: 25, medium: 12, low: 5, info: 0 };

/**
 * @param {{ url:URL, headers:Record<string,string>, setCookies:string[],
 *           body:string, tls:any }} ctx
 * @returns {Finding[]}
 */
function analyzeSecurity(ctx) {
  const h = ctx.headers;
  /** @type {Finding[]} */
  const out = [];
  const add = (f) => out.push(f);
  const has = (name) => typeof h[name] === 'string' && h[name].length > 0;

  // ---- Transport ----------------------------------------------------------
  if (ctx.url.protocol === 'https:') {
    if (has('strict-transport-security')) {
      const maxAge = /max-age=(\d+)/i.exec(h['strict-transport-security']);
      const seconds = maxAge ? parseInt(maxAge[1], 10) : 0;
      if (seconds >= 15552000) {
        add({ id: 'hsts', title: 'HSTS', severity: 'medium', status: 'pass',
          detail: `Strict-Transport-Security present (max-age=${seconds}).` });
      } else {
        add({ id: 'hsts', title: 'HSTS max-age too short', severity: 'medium', status: 'warn',
          detail: `max-age=${seconds}s is below the recommended 6 months.`,
          fix: 'Set Strict-Transport-Security: max-age=31536000; includeSubDomains; preload' });
      }
    } else {
      add({ id: 'hsts', title: 'Missing HSTS', severity: 'medium', status: 'fail',
        detail: 'No Strict-Transport-Security header — browsers may fall back to HTTP (downgrade/SSL-strip risk).',
        fix: 'Add Strict-Transport-Security: max-age=31536000; includeSubDomains' });
    }
  } else {
    add({ id: 'https', title: 'Served over plain HTTP', severity: 'high', status: 'fail',
      detail: 'Traffic is unencrypted and tamperable in transit.',
      fix: 'Serve over HTTPS and redirect all HTTP to HTTPS.' });
  }

  // ---- Content Security Policy -------------------------------------------
  if (has('content-security-policy')) {
    const csp = h['content-security-policy'];
    const weak = /unsafe-inline|unsafe-eval|\*(?![\w-])/.test(csp);
    add({ id: 'csp', title: weak ? 'CSP present but permissive' : 'CSP present',
      severity: 'high', status: weak ? 'warn' : 'pass',
      detail: weak
        ? "Policy allows 'unsafe-inline', 'unsafe-eval' or wildcard sources, weakening XSS protection."
        : 'Content-Security-Policy is set.',
      fix: weak ? "Remove 'unsafe-inline'/'unsafe-eval'; prefer nonces/hashes and explicit origins." : undefined });
  } else {
    add({ id: 'csp', title: 'Missing Content-Security-Policy', severity: 'high', status: 'fail',
      detail: 'No CSP — the primary defence-in-depth control against XSS and data injection is absent.',
      fix: "Add a Content-Security-Policy starting from default-src 'self' and tighten per resource type." });
  }

  // ---- Clickjacking -------------------------------------------------------
  const cspFrameAncestors = has('content-security-policy') && /frame-ancestors/i.test(h['content-security-policy']);
  if (has('x-frame-options') || cspFrameAncestors) {
    add({ id: 'xfo', title: 'Clickjacking protection', severity: 'medium', status: 'pass',
      detail: cspFrameAncestors ? 'CSP frame-ancestors restricts framing.' : `X-Frame-Options: ${h['x-frame-options']}` });
  } else {
    add({ id: 'xfo', title: 'No clickjacking protection', severity: 'medium', status: 'fail',
      detail: 'Neither X-Frame-Options nor CSP frame-ancestors is set — page can be framed by other origins.',
      fix: "Add CSP frame-ancestors 'self' (preferred) or X-Frame-Options: DENY." });
  }

  // ---- MIME sniffing ------------------------------------------------------
  if (/nosniff/i.test(h['x-content-type-options'] || '')) {
    add({ id: 'nosniff', title: 'X-Content-Type-Options', severity: 'low', status: 'pass',
      detail: 'nosniff is set.' });
  } else {
    add({ id: 'nosniff', title: 'Missing X-Content-Type-Options', severity: 'low', status: 'fail',
      detail: 'Browsers may MIME-sniff responses, enabling some content-type confusion attacks.',
      fix: 'Add X-Content-Type-Options: nosniff' });
  }

  // ---- Referrer / permissions --------------------------------------------
  if (!has('referrer-policy')) {
    add({ id: 'referrer', title: 'Missing Referrer-Policy', severity: 'low', status: 'warn',
      detail: 'Default referrer behaviour may leak full URLs to third parties.',
      fix: 'Add Referrer-Policy: strict-origin-when-cross-origin' });
  } else {
    add({ id: 'referrer', title: 'Referrer-Policy', severity: 'info', status: 'pass',
      detail: `Referrer-Policy: ${h['referrer-policy']}` });
  }
  if (!has('permissions-policy')) {
    add({ id: 'permissions', title: 'No Permissions-Policy', severity: 'info', status: 'info',
      detail: 'No Permissions-Policy — camera/mic/geolocation etc. are not explicitly restricted.',
      fix: 'Consider Permissions-Policy: geolocation=(), camera=(), microphone=()' });
  }

  // ---- Information disclosure --------------------------------------------
  const leaky = ['server', 'x-powered-by', 'x-aspnet-version', 'x-aspnetmvc-version', 'x-generator'];
  const leaks = leaky.filter((k) => has(k) && /[\d]/.test(h[k]));
  for (const k of leaky.filter((x) => has(x))) {
    const versioned = /[\d]/.test(h[k]);
    add({ id: `leak-${k}`, title: `Header reveals ${k}`, severity: versioned ? 'low' : 'info',
      status: versioned ? 'warn' : 'info',
      detail: `${k}: ${h[k]}${versioned ? ' — exposes exact software/version, easing targeted lookups.' : ''}`,
      fix: versioned ? `Suppress or genericise the ${k} header.` : undefined });
  }
  void leaks;

  // ---- Cookies ------------------------------------------------------------
  for (const raw of ctx.setCookies) {
    const nameMatch = /^([^=]+)=/.exec(raw.trim());
    const cname = nameMatch ? nameMatch[1] : '(cookie)';
    const secure = /;\s*secure/i.test(raw);
    const httpOnly = /;\s*httponly/i.test(raw);
    const sameSite = /;\s*samesite=(\w+)/i.exec(raw);
    const issues = [];
    if (ctx.url.protocol === 'https:' && !secure) issues.push('no Secure');
    if (!httpOnly) issues.push('no HttpOnly');
    if (!sameSite) issues.push('no SameSite');
    if (issues.length) {
      add({ id: `cookie-${cname}`, title: `Cookie "${cname}" weak flags`, severity: 'medium', status: 'warn',
        detail: `${issues.join(', ')}. ${!httpOnly ? 'Readable by JS (XSS can steal it). ' : ''}${!sameSite ? 'May be sent cross-site (CSRF surface).' : ''}`,
        fix: 'Set Secure; HttpOnly; SameSite=Lax (or Strict) on session cookies.' });
    } else {
      add({ id: `cookie-${cname}`, title: `Cookie "${cname}" well-configured`, severity: 'info', status: 'pass',
        detail: 'Secure, HttpOnly and SameSite all present.' });
    }
  }

  // ---- CORS ---------------------------------------------------------------
  if (h['access-control-allow-origin'] === '*' && /true/i.test(h['access-control-allow-credentials'] || '')) {
    add({ id: 'cors', title: 'Over-permissive CORS', severity: 'high', status: 'fail',
      detail: 'Access-Control-Allow-Origin: * together with Allow-Credentials: true is invalid-but-dangerous and can expose authenticated data.',
      fix: 'Echo a specific allow-listed origin instead of * when credentials are allowed.' });
  } else if (h['access-control-allow-origin'] === '*') {
    add({ id: 'cors', title: 'Wildcard CORS', severity: 'low', status: 'info',
      detail: 'Access-Control-Allow-Origin: * — fine for public, read-only resources; review if responses are sensitive.' });
  }

  // ---- Mixed content ------------------------------------------------------
  if (ctx.url.protocol === 'https:') {
    const mixed = (ctx.body.match(/(?:src|href)=["']http:\/\/[^"']+/gi) || [])
      .filter((m) => !/http:\/\/(?:www\.)?w3\.org|localhost/i.test(m));
    if (mixed.length) {
      add({ id: 'mixed', title: 'Mixed content', severity: 'medium', status: 'warn',
        detail: `${mixed.length} resource reference(s) load over http:// on an https:// page.`,
        fix: 'Load all subresources over HTTPS (or protocol-relative/HTTPS absolute URLs).' });
    }
  }

  return out;
}

/** Turn findings into a 0–100 posture score and letter grade. */
function scoreFindings(findings) {
  let penalty = 0;
  for (const f of findings) {
    if (f.status === 'fail') penalty += SEVERITY_WEIGHT[f.severity];
    else if (f.status === 'warn') penalty += Math.round(SEVERITY_WEIGHT[f.severity] / 2);
  }
  const score = Math.max(0, 100 - penalty);
  const grade = score >= 90 ? 'A' : score >= 80 ? 'B' : score >= 65 ? 'C'
    : score >= 50 ? 'D' : score >= 30 ? 'E' : 'F';
  return { score, grade };
}

module.exports = { analyzeSecurity, scoreFindings };
