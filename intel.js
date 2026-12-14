'use strict';

// Recon Intelligence — the reasoning layer.
//
// Every other part of webrecon GATHERS facts. This module THINKS about them: it
// correlates signals that are individually mild into higher-order conclusions,
// the way an analyst does in their head — then ranks them by impact × confidence
// and explains each with an evidence chain. It performs NO network requests and
// NO attacks; it is pure inference over the report already built. That makes it
// deterministic, testable, and fully passive.
//
// Output:
//   { exposureIndex, grade, summary, architecture, insights[], reconstructability }
// Each insight: { id, title, severity, confidence, impact, evidence[], recommendation }

// ---------------------------------------------------------------- small utils
function hostname(u) { try { return new URL(u).hostname; } catch { return (u || '').toString(); } }
function uniq(a) { return [...new Set(a)]; }
function pct(n) { return Math.max(0, Math.min(100, Math.round(n))); }
function gradeFor(score) { return score >= 90 ? 'A' : score >= 80 ? 'B' : score >= 65 ? 'C' : score >= 50 ? 'D' : score >= 30 ? 'E' : 'F'; }
const SEV_WEIGHT = { critical: 26, high: 18, medium: 10, low: 5, info: 0 };

function techNames(report) { return (report.tech || []).map((t) => (t.name || '').toLowerCase()); }
function hasTech(report, name) { return techNames(report).includes(name.toLowerCase()); }
function allEndpoints(report) {
  const e = report.endpoints || {};
  const res = report.resources || {};            // single-page report shape
  return uniq([...(e.paths || []), ...(e.absolute || []), ...(e.websockets || []), ...(res.endpoints || [])]);
}
function thirdPartyScriptHosts(report) {
  const origin = hostname(report.origin || report.target || '');
  const scripts = (report.assets && report.assets.scripts) || (report.resources && report.resources.scripts) || [];
  return uniq(scripts.map(hostname).filter((h) => h && h !== origin));
}
function findingByMatch(report, re) {
  return (report.security && report.security.findings || []).filter((f) => re.test((f.title || '') + ' ' + (f.detail || '')));
}
function isFailing(report, re) {
  return findingByMatch(report, re).some((f) => f.status === 'fail' || f.status === 'warn');
}

// ---------------------------------------------------------------- architecture
function inferArchitecture(report) {
  const t = techNames(report);
  const headers = report.rawHeaders || {};
  const hv = (k) => (headers[k] || '').toString().toLowerCase();
  const eps = allEndpoints(report);
  const bits = [];
  const conf = {};

  // Rendering model / framework.
  const spa = ['react', 'next.js', 'vue.js', 'nuxt.js', 'angular', 'svelte', 'gatsby'].find((f) => t.includes(f));
  if (spa) { bits.push(`${spa[0].toUpperCase() + spa.slice(1)} single-page app`); conf.framework = 0.9; }
  else if (t.includes('wordpress')) { bits.push('WordPress (server-rendered)'); conf.framework = 0.9; }
  else { bits.push('server-rendered / static'); conf.framework = 0.4; }

  // Hosting / CDN / WAF — from headers and signatures.
  const host = [];
  if (hv('x-vercel-id') || t.includes('vercel')) host.push('Vercel');
  if (hv('x-amz-cf-id') || /cloudfront/.test(hv('via'))) host.push('AWS CloudFront');
  if (hv('cf-ray') || t.includes('cloudflare')) host.push('Cloudflare');
  if (/netlify/.test(hv('server')) || t.includes('netlify')) host.push('Netlify');
  if (/nginx/.test(hv('server'))) host.push('nginx');
  if (/apache/.test(hv('server'))) host.push('Apache');
  if (hv('x-served-by') || hv('fastly')) host.push('Fastly');
  if (host.length) bits.push('served via ' + uniq(host).join(' + '));

  // API style.
  const api = [];
  if (eps.some((e) => /\/graphql/i.test(e))) api.push('GraphQL');
  if (eps.some((e) => /\/api\//i.test(e) || /\/wp-json/i.test(e))) api.push('REST');
  if ((report.endpoints && report.endpoints.websockets || []).length) api.push('WebSocket');
  if (api.length) { bits.push(api.join(' + ') + ' API'); conf.api = 0.75; }

  // Data / platform services.
  const svc = [];
  for (const [name, label] of [['supabase', 'Supabase'], ['firebase', 'Firebase'], ['stripe', 'Stripe'], ['shopify', 'Shopify'], ['segment', 'Segment'], ['google analytics', 'Google Analytics'], ['hotjar', 'Hotjar']]) {
    if (t.includes(name)) svc.push(label);
  }
  // Also infer services from third-party hosts.
  const tph = thirdPartyScriptHosts(report);
  for (const [frag, label] of [['stripe', 'Stripe'], ['supabase', 'Supabase'], ['firebaseio', 'Firebase'], ['segment', 'Segment'], ['googletagmanager', 'Google Tag Manager'], ['hotjar', 'Hotjar'], ['intercom', 'Intercom'], ['sentry', 'Sentry']]) {
    if (tph.some((h) => h.includes(frag))) svc.push(label);
  }
  const services = uniq(svc);
  if (services.length) bits.push('integrates ' + services.slice(0, 6).join(', '));

  const avgConf = Object.values(conf).length ? Object.values(conf).reduce((a, b) => a + b, 0) / Object.values(conf).length : 0.4;
  return {
    summary: bits.join('; ') + '.',
    framework: spa || (t.includes('wordpress') ? 'wordpress' : null),
    hosting: uniq(host),
    apiStyles: api,
    services,
    confidence: Math.round(avgConf * 100) / 100,
  };
}

// ---------------------------------------------------------------- insight rules
// Each rule inspects the report and, if it fires, returns an insight object.
const RULES = [
  // 1. Recovered source maps → proprietary client source is reconstructable.
  function sourceMaps(r) {
    const sm = r.sourcemaps; if (!sm || !(sm.sourcesFound > 0)) return null;
    return {
      id: 'reconstructable-source', title: 'Front-end source code is recoverable', severity: 'high', confidence: 0.95,
      impact: 'Original (pre-minified) source — component logic, comments, internal routes and sometimes credentials — can be reconstructed from published source maps. Your proprietary client logic is effectively open source.',
      evidence: [`${sm.sourcesFound} original source file(s) recovered from ${sm.maps ? sm.maps.length : 0} map(s)`,
        ...(sm.maps || []).filter((m) => m.accessible).slice(0, 3).map((m) => `map: ${m.mapUrl || m.js}`)],
      recommendation: 'Stop shipping .map files to production (or restrict them), and treat anything in the bundle as public.',
    };
  },

  // 2. Secrets spotted in client code.
  function secrets(r) {
    const s = (r.endpoints && r.endpoints.secrets) || []; if (!s.length) return null;
    return {
      id: 'client-secrets', title: 'Possible secrets embedded in client code', severity: 'critical', confidence: 0.6,
      impact: 'API keys / tokens shipped to the browser are readable by anyone. Even "public" keys often gate billable or privileged APIs.',
      evidence: uniq(s.map((x) => `${x.type}${x.where ? ' in ' + hostname(x.where) : ''}`)).slice(0, 5),
      recommendation: 'Rotate exposed keys, scope them to the minimum, and move privileged calls behind your own backend.',
    };
  },

  // 3. Private API surface mapped from the client + weak transport/headers.
  function apiSurface(r) {
    const eps = allEndpoints(r).filter((e) => /\/api\/|\/graphql|\/wp-json|\/v\d+\//i.test(e));
    if (eps.length < 3) return null;
    const weak = isFailing(r, /content-security-policy|cors|access-control/i);
    return {
      id: 'mapped-api', title: 'Internal API surface is mapped from client code', severity: weak ? 'high' : 'medium', confidence: 0.8,
      impact: `${eps.length} API routes were harvested straight from the JavaScript, giving a ready-made map of the backend${weak ? ', and CORS/CSP weaknesses widen how that surface can be reached' : ''}.`,
      evidence: eps.slice(0, 6),
      recommendation: 'Assume every client-referenced route is known. Enforce authz on each, add rate limits, and tighten CORS to known origins.',
    };
  },

  // 4. Known-vulnerable / EOL components.
  function eol(r) {
    const vr = (r.versionRisks || []).filter((v) => v.severity === 'high' || v.severity === 'medium');
    if (!vr.length) return null;
    return {
      id: 'eol-components', title: 'Outdated or end-of-life components in use', severity: vr.some((v) => v.severity === 'high') ? 'high' : 'medium', confidence: 0.75,
      impact: 'Old library versions map to public CVEs with ready exploit code — the lowest-effort way in. No scanning of you is needed; the version is advertised.',
      evidence: vr.slice(0, 5).map((v) => `${v.tech}${v.version ? ' ' + v.version : ''} — ${v.note}`),
      recommendation: 'Upgrade the flagged components; pin and monitor versions in CI.',
    };
  },

  // 5. Supply-chain blast radius — third-party scripts with DOM access.
  function supplyChain(r) {
    const tph = thirdPartyScriptHosts(r); if (tph.length < 2) return null;
    const sev = tph.length >= 6 ? 'high' : 'medium';
    return {
      id: 'supply-chain', title: 'Large third-party script blast radius', severity: sev, confidence: 0.7,
      impact: `${tph.length} external host(s) run JavaScript with full access to your pages and users. If any one is compromised (a Magecart-style supply-chain attack), it executes in your users' sessions.`,
      evidence: tph.slice(0, 8),
      recommendation: 'Minimise third-party scripts, add Subresource Integrity (SRI) + a strict CSP, and self-host what you can.',
    };
  },

  // 6. Subdomain sprawl with interesting names (dev/staging/admin).
  function subdomains(r) {
    const subs = (r.netintel && r.netintel.certTransparency && r.netintel.certTransparency.subdomains) || [];
    if (subs.length < 4) return null;
    const juicy = subs.filter((s) => /(^|[.-])(dev|stag|staging|test|uat|qa|admin|internal|api|git|jenkins|vpn|mail|beta|preview)([.-]|$)/i.test(s));
    const sev = juicy.length ? 'medium' : 'low';
    return {
      id: 'subdomain-sprawl', title: 'Wide subdomain footprint from certificate logs', severity: sev, confidence: 0.65,
      impact: `${subs.length} subdomains are publicly discoverable via certificate transparency${juicy.length ? ', including non-production / privileged-looking hosts that are often less hardened' : ''}.`,
      evidence: (juicy.length ? juicy : subs).slice(0, 8),
      recommendation: 'Inventory every subdomain, take down stale ones, and make sure non-prod hosts are not internet-exposed or are access-controlled.',
    };
  },

  // 7. Misconfiguration exposure (.git/.env/…), if the CLI exposure check ran.
  function exposure(r) {
    const hits = (r.exposure || []).filter((e) => e.exposed); if (!hits.length) return null;
    return {
      id: 'exposed-paths', title: 'Sensitive paths are publicly served', severity: 'critical', confidence: 0.9,
      impact: 'Files like .git/config or .env being reachable can leak full source history, credentials and infrastructure detail — a direct, high-value foothold.',
      evidence: hits.map((e) => e.path),
      recommendation: 'Block these paths at the web server/CDN and remove them from the deploy artifact immediately.',
    };
  },

  // 8. Weak security posture across the whole crawl.
  function postureAtScale(r) {
    const pages = (r.crawl && r.crawl.pages) || [];
    const graded = pages.filter((p) => p.grade);
    if (graded.length < 3) {
      // single-page fallback uses the overall grade
      const g = r.security && r.security.grade;
      if (g && 'DEF'.includes(g)) return {
        id: 'weak-posture', title: `Weak security header posture (grade ${g})`, severity: g === 'F' ? 'high' : 'medium', confidence: 0.8,
        impact: 'Missing/!weak security headers (HSTS, CSP, frame/clickjacking, nosniff) make client-side attacks and downgrade attacks easier.',
        evidence: findingByMatch(r, /./).filter((f) => f.status === 'fail').slice(0, 5).map((f) => f.title),
        recommendation: 'Add the missing headers site-wide at the edge; see the Security findings section for the exact set.',
      };
      return null;
    }
    const bad = graded.filter((p) => 'DEF'.includes(p.grade)).length;
    if (bad / graded.length < 0.5) return null;
    return {
      id: 'weak-posture', title: 'Weak security headers across most of the site', severity: 'medium', confidence: 0.8,
      impact: `${bad}/${graded.length} crawled pages grade D or worse — the weakness is systemic, not one page.`,
      evidence: graded.filter((p) => 'DEF'.includes(p.grade)).slice(0, 5).map((p) => `${p.grade} — ${p.url}`),
      recommendation: 'Set security headers globally at the CDN/reverse proxy rather than per route.',
    };
  },

  // 9. Debug/admin/introspection routes referenced in client code.
  function sensitiveRoutes(r) {
    const eps = allEndpoints(r).filter((e) => /\/(admin|debug|internal|staging|graphql|actuator|\.env|\.git|phpinfo|swagger|openapi|metrics|health)\b/i.test(e));
    if (!eps.length) return null;
    return {
      id: 'sensitive-routes', title: 'Admin / debug / introspection routes referenced', severity: 'medium', confidence: 0.6,
      impact: 'Routes like /admin, /graphql (introspection), /actuator or /metrics expose privileged functionality or internal detail if not locked down.',
      evidence: uniq(eps).slice(0, 6),
      recommendation: 'Require authentication on these, disable GraphQL introspection in prod, and keep actuator/metrics internal-only.',
    };
  },
];

function analyzeIntel(report) {
  const insights = [];
  for (const rule of RULES) {
    try { const i = rule(report); if (i) insights.push(i); } catch { /* a rule never breaks the report */ }
  }
  // Rank by impact (severity) × confidence.
  insights.sort((a, b) => (SEV_WEIGHT[b.severity] * b.confidence) - (SEV_WEIGHT[a.severity] * a.confidence));

  // Exposure Index: start at 100, subtract each insight's weighted cost.
  let score = 100;
  for (const i of insights) score -= SEV_WEIGHT[i.severity] * i.confidence;
  // Blend in average page grade when we have a crawl.
  const pages = (report.crawl && report.crawl.pages) || [];
  const graded = pages.filter((p) => p.grade);
  if (graded.length) {
    const map = { A: 95, B: 85, C: 72, D: 58, E: 40, F: 20 };
    const avg = graded.reduce((s, p) => s + (map[p.grade] || 50), 0) / graded.length;
    score = score * 0.6 + avg * 0.4;
  } else if (report.security && typeof report.security.score === 'number') {
    score = score * 0.6 + report.security.score * 0.4;
  }
  const exposureIndex = pct(score);

  const architecture = inferArchitecture(report);
  const reconstructability = assessReconstructability(report);

  const top = insights[0];
  const summary = insights.length
    ? `${insights.length} correlated risk${insights.length > 1 ? 's' : ''} found; the highest-priority is "${top.title}" (${top.severity}). Exposure Index ${exposureIndex}/100 (${gradeFor(exposureIndex)}).`
    : `No correlated risks stood out. Exposure Index ${exposureIndex}/100 (${gradeFor(exposureIndex)}).`;

  return { exposureIndex, grade: gradeFor(exposureIndex), summary, architecture, insights, reconstructability };
}

// ------------------------------------------------- "can I build my own?" score
// How completely could the site be rebuilt from what it leaked — the question
// the user keeps asking. Higher = more of the blueprint is recoverable.
function assessReconstructability(report) {
  const parts = [];
  let score = 0;
  const sm = report.sourcemaps;
  if (sm && sm.sourcesFound > 0) { score += 40; parts.push(`${sm.sourcesFound} original source file(s) recovered`); }
  const bp = report.blueprint;
  if (bp) {
    const tokens = (bp.colors ? (bp.colors.brand || []).length + (bp.colors.neutral || []).length : 0) + (bp.fonts || []).length + (bp.typeScale || []).length;
    if (tokens >= 6) { score += 20; parts.push('full design-token system extracted'); }
    else if (tokens > 0) { score += 10; parts.push('partial design tokens extracted'); }
  }
  const eps = allEndpoints(report);
  if (eps.length >= 5) { score += 20; parts.push(`${eps.length} API routes mapped (contract inferable)`); }
  else if (eps.length) { score += 10; parts.push(`${eps.length} API route(s) mapped`); }
  const md = report.metadata;
  if (md && (md.structuredData || []).length) { score += 10; parts.push('structured data / schema present'); }
  const pages = (report.crawl && report.crawl.pages) || [];
  if (pages.length >= 5) { score += 10; parts.push(`${pages.length} pages of structure mapped`); }

  const s = pct(score);
  const verdict = s >= 70 ? 'Highly reconstructable' : s >= 40 ? 'Partially reconstructable' : 'Mostly opaque';
  return {
    score: s,
    verdict,
    basis: parts,
    note: 'Measures how rebuildable an ORIGINAL site in the same style/architecture is from public artifacts — design system, routes, structure. It is not a license to copy anyone’s content or brand.',
  };
}

module.exports = { analyzeIntel, inferArchitecture, assessReconstructability };
