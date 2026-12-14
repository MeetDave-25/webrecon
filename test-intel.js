'use strict';

// Tests for the Recon Intelligence engine — pure reasoning over a report.
const { analyzeIntel, inferArchitecture, assessReconstructability } = require('./intel');

let failed = 0;
const ok = (c, m) => { if (!c) { console.error('FAIL:', m); failed++; } else console.log('ok  -', m); };

function richReport() {
  return {
    target: 'https://acme.com/', origin: 'https://acme.com', mode: 'deep',
    tech: [{ name: 'Next.js', category: 'framework', version: '13.1', confidence: 95 }, { name: 'Stripe', category: 'payment', confidence: 80 }, { name: 'jQuery', category: 'js', version: '3.3.1', confidence: 70 }],
    versionRisks: [{ tech: 'jQuery', version: '3.3.1', severity: 'high', note: 'XSS < 3.5', advice: 'upgrade' }],
    endpoints: { paths: ['/api/users', '/api/orders', '/api/admin/reset', '/graphql', '/wp-json'], absolute: ['https://api.acme.com/v2/pay'], websockets: ['wss://acme.com/live'], secrets: [{ type: 'Google API key', where: 'https://acme.com/app.js', sample: 'AIza…redacted' }] },
    sourcemaps: { sourcesFound: 42, maps: [{ js: '/app.js', mapUrl: '/app.js.map', accessible: true }] },
    assets: { scripts: ['https://acme.com/a.js', 'https://js.stripe.com/v3', 'https://www.googletagmanager.com/gtm.js', 'https://cdn.segment.com/x.js', 'https://widget.intercom.io/i.js', 'https://browser.sentry-cdn.com/s.js', 'https://connect.facebook.net/f.js'], stylesheets: [], thirdPartyHosts: [], counts: { scripts: 7, stylesheets: 0 } },
    netintel: { certTransparency: { available: true, subdomains: ['www.acme.com', 'api.acme.com', 'staging.acme.com', 'admin.acme.com', 'dev.acme.com', 'mail.acme.com', 'blog.acme.com'] } },
    rawHeaders: { server: 'cloudflare', 'cf-ray': 'abc', 'x-vercel-id': 'iad1::xyz' },
    blueprint: { colors: { brand: [{ value: '#4f46e5' }, { value: '#ec4899' }], neutral: [{ value: '#fff' }] }, fonts: ['Inter'], typeScale: ['16px', '32px'] },
    metadata: { structuredData: ['Organization'] },
    crawl: { pages: [{ url: '/', grade: 'D' }, { url: '/a', grade: 'F' }, { url: '/b', grade: 'C' }, { url: '/c', grade: 'D' }, { url: '/d', grade: 'D' }] },
    security: { grade: 'D', score: 55, findings: [{ status: 'fail', title: 'No CSP', detail: 'content-security-policy missing' }, { status: 'fail', title: 'CORS wildcard', detail: 'access-control-allow-origin *' }] },
  };
}

function testCorrelation() {
  console.log('== intel: correlation + ranking ==');
  const iq = analyzeIntel(richReport());
  ok(typeof iq.exposureIndex === 'number' && iq.exposureIndex >= 0 && iq.exposureIndex <= 100, 'produces a bounded Exposure Index');
  ok('ABCDEF'.includes(iq.grade), 'maps the index to a letter grade');
  const ids = iq.insights.map((i) => i.id);
  for (const id of ['reconstructable-source', 'client-secrets', 'mapped-api', 'eol-components', 'supply-chain', 'subdomain-sprawl', 'weak-posture', 'sensitive-routes']) {
    ok(ids.includes(id), `fires the "${id}" rule`);
  }
  // Ranking: every insight is ordered by severity-weight × confidence, descending.
  const W = { critical: 26, high: 18, medium: 10, low: 5, info: 0 };
  const scores = iq.insights.map((i) => W[i.severity] * i.confidence);
  ok(scores.every((s, n) => n === 0 || scores[n - 1] >= s - 1e-9), 'insights are ranked by impact × confidence');
  ok(iq.insights.every((i) => i.evidence && i.evidence.length && i.recommendation && i.impact), 'every insight has evidence, impact and a recommendation');
  const j = JSON.stringify(iq);
  ok(/Google API key/.test(j) && !j.includes('AIza'), 'surfaces the secret type + host but never the value');
}

function testArchitecture() {
  console.log('\n== intel: architecture inference ==');
  const a = inferArchitecture(richReport());
  ok(/Next\.js/i.test(a.summary), 'names the framework');
  ok(/Vercel/.test(a.summary) && /Cloudflare/.test(a.summary), 'names hosting/CDN from headers');
  ok(/GraphQL/.test(a.summary) && /REST/.test(a.summary) && /WebSocket/.test(a.summary), 'names the API styles');
  ok(/Stripe/.test(a.summary), 'names integrated services');
  ok(a.confidence > 0 && a.confidence <= 1, 'reports a confidence');
}

function testReconstructability() {
  console.log('\n== intel: reconstructability ==');
  const rc = assessReconstructability(richReport());
  ok(rc.score === 100 && rc.verdict === 'Highly reconstructable', 'a leaky site scores highly reconstructable');
  ok(rc.basis.some((b) => /source file/.test(b)) && rc.basis.some((b) => /API routes/.test(b)), 'explains the basis');
  const bare = assessReconstructability({ target: 'https://x.com/', origin: 'https://x.com', endpoints: { paths: [] }, assets: { scripts: [] } });
  ok(bare.score <= 10 && bare.verdict === 'Mostly opaque', 'a clean site is mostly opaque');
}

function testEmpty() {
  console.log('\n== intel: degrades gracefully ==');
  const iq = analyzeIntel({ target: 'https://clean.example/', origin: 'https://clean.example', tech: [], endpoints: { paths: [] }, assets: { scripts: [] }, security: { grade: 'A', score: 95, findings: [] }, crawl: { pages: [{ url: '/', grade: 'A' }] } });
  ok(iq.insights.length === 0, 'no correlated risks on a clean site');
  ok(iq.exposureIndex >= 85, 'a clean site scores a high Exposure Index');
  ok(/No correlated risks/.test(iq.summary), 'summary states nothing stood out');
}

testCorrelation();
testArchitecture();
testReconstructability();
testEmpty();
console.log(`\n${failed === 0 ? 'ALL PASSED' : failed + ' FAILED'}`);
process.exit(failed ? 1 : 0);
