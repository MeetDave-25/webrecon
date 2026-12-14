'use strict';

// Renders an aggregated recon report to Markdown and a self-contained HTML
// file (no external assets, works offline). Everything here is formatting of
// data already gathered passively.

function esc(s) {
  return String(s == null ? '' : s)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function gradeColor(grade) {
  return { A: '#16a34a', B: '#65a30d', C: '#ca8a04', D: '#ea580c', E: '#dc2626', F: '#b91c1c' }[grade] || '#6b7280';
}

const AUTHOR = { name: 'Meet Dave', url: 'https://meetdave.tech' };

// ---------------------------------------------------------------- Markdown
function toMarkdown(r) {
  const L = [];
  L.push(`# Recon report — ${r.target}`);
  L.push(`\n_Generated ${r.analyzedAt} · passive analysis only_\n`);
  L.push(`- **Final URL:** ${r.finalUrl || r.target}`);
  if (r.origin) L.push(`- **Origin:** ${r.origin}`);
  if (r.crawl) L.push(`- **Pages crawled:** ${r.crawl.pages.length} (visited ${r.crawl.visited})`);
  L.push(`- **Security grade:** ${r.security.grade} (${r.security.score}/100)`);

  if (r.intel) {
    const iq = r.intel;
    L.push(`\n## 🧠 Recon Intelligence — Exposure Index ${iq.exposureIndex}/100 (${iq.grade})`);
    L.push(`_${iq.summary}_`);
    if (iq.architecture) L.push(`\n**Architecture (inferred, ${Math.round((iq.architecture.confidence || 0) * 100)}% conf):** ${iq.architecture.summary}`);
    if (iq.reconstructability) L.push(`\n**Reconstructability:** ${iq.reconstructability.score}/100 — ${iq.reconstructability.verdict}${iq.reconstructability.basis.length ? ' (' + iq.reconstructability.basis.join('; ') + ')' : ''}`);
    if (iq.insights.length) {
      L.push(`\n### Weakest links (ranked)`);
      iq.insights.forEach((i, n) => {
        L.push(`${n + 1}. **[${i.severity} · ${Math.round(i.confidence * 100)}%] ${i.title}**`);
        L.push(`   - ${i.impact}`);
        if (i.evidence && i.evidence.length) L.push(`   - _evidence:_ ${i.evidence.join(' · ')}`);
        L.push(`   - _do:_ ${i.recommendation}`);
      });
    }
  }

  L.push(`\n## Technology`);
  if (!r.tech.length) L.push('_No signatures matched._');
  const byCat = {};
  for (const t of r.tech) (byCat[t.category] ||= []).push(t);
  for (const [cat, items] of Object.entries(byCat)) {
    L.push(`- **${cat}:** ` + items.map((t) => `${t.name}${t.version ? ' ' + t.version : ''} (${t.confidence}%)`).join(', '));
  }

  if (r.versionRisks && r.versionRisks.length) {
    L.push(`\n## Version risks`);
    for (const v of r.versionRisks) {
      L.push(`- **[${v.severity}] ${v.tech}${v.version ? ' ' + v.version : ''}** — ${v.note}`);
      L.push(`  - _advice:_ ${v.advice}`);
    }
  }

  if (r.favicon && r.favicon.available) {
    L.push(`\n## Favicon fingerprint`);
    L.push(`- mmh3: \`${r.favicon.mmh3}\` · Shodan: \`${r.favicon.shodan}\``);
    L.push(`- sha256: \`${r.favicon.sha256}\``);
  }

  if (r.metadata) {
    const md = r.metadata;
    L.push(`\n## Page metadata`);
    if (md.description) L.push(`- **Description:** ${md.description}`);
    if (md.lang) L.push(`- **Lang:** ${md.lang}`);
    if (md.canonical) L.push(`- **Canonical:** ${md.canonical}`);
    const ogKeys = Object.keys(md.openGraph || {});
    if (ogKeys.length) L.push(`- **Open Graph:** ${ogKeys.join(', ')}`);
    if (md.structuredData && md.structuredData.length) L.push(`- **Structured data:** ${md.structuredData.join(', ')}`);
  }

  if (r.netintel) {
    const n = r.netintel;
    L.push(`\n## Network & infrastructure`);
    if (n.dns && n.dns.records) {
      for (const [k, v] of Object.entries(n.dns.records)) if (v && v.length) L.push(`- **${k}:** ${v.join(', ')}`);
      for (const [ip, ptr] of Object.entries(n.dns.reverse || {})) L.push(`- **PTR ${ip}:** ${ptr.join(', ')}`);
    }
    if (n.tls) {
      L.push(`\n### TLS certificate`);
      L.push(`- **Issuer:** ${n.tls.issuer || '—'} · **Expires:** ${n.tls.validTo || '—'}${n.tls.daysRemaining != null ? ` (${n.tls.daysRemaining}d)` : ''}`);
      if (n.tls.san && n.tls.san.length) L.push(`- **SANs:** ${n.tls.san.join(', ')}`);
      if (n.tls.fingerprint256) L.push(`- **SHA-256 fp:** \`${n.tls.fingerprint256}\``);
    }
    if (n.certTransparency && n.certTransparency.available) {
      L.push(`\n### Subdomains (crt.sh — ${n.certTransparency.subdomains.length})`);
      for (const s of n.certTransparency.subdomains) L.push(`- ${s}`);
    }
  }

  if (r.blueprint) {
    const b = r.blueprint;
    L.push(`\n## Build blueprint (design tokens)`);
    L.push(`- **Brand colours:** ${b.colors.brand.map((c) => c.value).join(', ') || '—'}`);
    L.push(`- **Neutrals:** ${b.colors.neutral.map((c) => c.value).join(', ') || '—'}`);
    L.push(`- **Fonts:** ${b.fonts.slice(0, 3).join(' | ') || '—'}`);
    if (b.typeScale.length) L.push(`- **Type scale:** ${b.typeScale.join(', ')}`);
    if (b.spacing.length) L.push(`- **Spacing:** ${b.spacing.join(', ')}`);
    if (b.radius.length) L.push(`- **Radius:** ${b.radius.join(', ')}`);
    if (b.breakpoints.length) L.push(`- **Breakpoints:** ${b.breakpoints.map((x) => x + 'px').join(', ')}`);
    L.push(`- **Layout:** ${['header', 'nav', 'main', 'footer'].filter((k) => b.layout[k]).join(' · ')} · ${b.layout.sections} sections · ${b.layout.forms} forms`);
    L.push(`_Full build plan + tokens.css are written to \`blueprint/\` when using \`--out\`._`);
  }

  if (r.crawl) {
    L.push(`\n## Pages`);
    L.push('| # | Status | Grade | Title | URL |');
    L.push('|---|--------|-------|-------|-----|');
    r.crawl.pages.forEach((p, i) => {
      L.push(`| ${i + 1} | ${p.status} | ${p.grade || '-'} | ${(p.title || '').replace(/\|/g, '/').slice(0, 60)} | ${p.url} |`);
    });
    if (r.crawl.skipped.length) L.push(`\n_Skipped ${r.crawl.skipped.length} URL(s) per robots.txt._`);
  }

  L.push(`\n## Source & data map`);
  L.push(`- **Scripts:** ${r.assets.scripts.length}`);
  L.push(`- **Stylesheets:** ${r.assets.stylesheets.length}`);
  L.push(`- **Third-party hosts:** ${r.assets.thirdPartyHosts.join(', ') || '—'}`);

  if (r.endpoints) {
    L.push(`\n## API / endpoints (referenced in client code)`);
    const all = [...r.endpoints.paths, ...r.endpoints.absolute, ...r.endpoints.websockets];
    if (!all.length) L.push('_None found._');
    for (const e of all.slice(0, 200)) L.push(`- \`${e}\``);
    if (r.endpoints.secrets && r.endpoints.secrets.length) {
      L.push(`\n### ⚠ Possible secrets in client code`);
      for (const s of r.endpoints.secrets) L.push(`- **${s.type}** in ${s.where} — \`${s.sample}\``);
    }
  }

  if (r.sourcemaps) {
    L.push(`\n## Source maps`);
    L.push(`- Maps found: ${r.sourcemaps.maps.length}; original source files recovered: ${r.sourcemaps.sourcesFound}${r.sourcemaps.outDir ? ` (written to \`${r.sourcemaps.outDir}\`)` : ''}`);
    for (const m of r.sourcemaps.maps) {
      L.push(`  - ${m.accessible ? '✅' : '❌'} ${m.js} → ${m.mapUrl}${m.withContent != null ? ` (${m.withContent}/${m.sources} with content)` : ''}`);
    }
  }

  if (r.wellKnown && r.wellKnown.length) {
    L.push(`\n## Well-known files`);
    for (const w of r.wellKnown) L.push(`- ${w.status} \`${w.path}\``);
  }

  if (r.exposure) {
    L.push(`\n## Exposure check`);
    const hits = r.exposure.filter((e) => e.exposed);
    if (!hits.length) L.push('_No commonly-misconfigured sensitive paths were publicly served._');
    for (const e of r.exposure) {
      const mark = e.exposed ? '🔴 EXPOSED' : e.inconclusive ? '🟡 inconclusive (200 HTML)' : `${e.status}`;
      L.push(`- ${mark} \`${e.path}\` — ${e.note}`);
    }
  }

  L.push(`\n## Security findings`);
  const order = { fail: 0, warn: 1, info: 2, pass: 3 };
  for (const f of [...r.security.findings].sort((a, b) => order[a.status] - order[b.status])) {
    L.push(`- **[${f.severity}] ${f.title}** (${f.status})`);
    L.push(`  - ${f.detail}`);
    if (f.fix) L.push(`  - _fix:_ ${f.fix}`);
  }

  if (r.rawHeaders && Object.keys(r.rawHeaders).length) {
    L.push(`\n## Response headers`);
    for (const [k, v] of Object.entries(r.rawHeaders)) L.push(`- \`${k}: ${Array.isArray(v) ? v.join(', ') : v}\``);
  }

  L.push(`\n---\n_Passive analysis only — no attacks performed. Authorised use only._`);
  L.push(`\n_webrecon — made by [${AUTHOR.name}](${AUTHOR.url})_`);
  return L.join('\n');
}

// ---------------------------------------------------------------- HTML
function toHtml(r) {
  const sevBadge = (sev) => {
    const col = { high: '#dc2626', medium: '#d97706', low: '#2563eb', info: '#6b7280' }[sev] || '#6b7280';
    return `<span class="badge" style="background:${col}">${sev}</span>`;
  };
  const statusDot = (s) => ({ pass: '🟢', fail: '🔴', warn: '🟡', info: '⚪' }[s] || '⚪');

  const techCards = (() => {
    const byCat = {};
    for (const t of r.tech) (byCat[t.category] ||= []).push(t);
    return Object.entries(byCat).map(([cat, items]) =>
      `<div class="card"><h4>${esc(cat)}</h4><ul>${items.map((t) =>
        `<li>${esc(t.name)}${t.version ? ' <b>' + esc(t.version) + '</b>' : ''} <span class="muted">${t.confidence}%</span></li>`).join('')}</ul></div>`).join('');
  })();

  const pagesRows = r.crawl ? r.crawl.pages.map((p, i) =>
    `<tr><td>${i + 1}</td><td>${p.status}</td><td style="color:${gradeColor(p.grade)}"><b>${p.grade || '-'}</b></td><td>${esc(p.title || '')}</td><td><a href="${esc(p.url)}">${esc(p.url)}</a></td></tr>`).join('') : '';

  const endpointItems = r.endpoints
    ? [...r.endpoints.paths, ...r.endpoints.absolute, ...r.endpoints.websockets].slice(0, 400)
        .map((e) => `<code>${esc(e)}</code>`).join('')
    : '';

  const secretItems = (r.endpoints && r.endpoints.secrets || []).map((s) =>
    `<li>🔑 <b>${esc(s.type)}</b> in ${esc(s.where)} — <code>${esc(s.sample)}</code></li>`).join('');

  const exposureRows = r.exposure ? r.exposure.map((e) =>
    `<tr class="${e.exposed ? 'danger' : ''}"><td>${e.exposed ? '🔴 EXPOSED' : e.inconclusive ? '🟡 ?' : e.status}</td><td><code>${esc(e.path)}</code></td><td>${esc(e.note)}</td></tr>`).join('') : '';

  const order = { fail: 0, warn: 1, info: 2, pass: 3 };
  const findingRows = [...r.security.findings].sort((a, b) => order[a.status] - order[b.status]).map((f) =>
    `<div class="finding ${f.status}"><div>${statusDot(f.status)} ${sevBadge(f.severity)} <b>${esc(f.title)}</b></div>
     <div class="muted">${esc(f.detail)}</div>${f.fix ? `<div class="fix">fix: ${esc(f.fix)}</div>` : ''}</div>`).join('');

  const riskBlock = (r.versionRisks && r.versionRisks.length) ? `<section><h2>Version risks</h2>${
    r.versionRisks.map((v) => `<div class="finding warn"><div>${sevBadge(v.severity)} <b>${esc(v.tech)}${v.version ? ' ' + esc(v.version) : ''}</b></div><div class="muted">${esc(v.note)}</div><div class="fix">advice: ${esc(v.advice)}</div></div>`).join('')
  }</section>` : '';

  const faviconBlock = (r.favicon && r.favicon.available) ? `<section><h2>Favicon fingerprint</h2>
    <p class="muted">A hash of the site's favicon — used by Shodan/Censys to find other hosts running the same stack.</p>
    <div><code>mmh3: ${r.favicon.mmh3}</code><code>${esc(r.favicon.shodan)}</code><code>sha256: ${esc(r.favicon.sha256)}</code></div></section>` : '';

  const metaBlock = r.metadata ? `<section><h2>Page metadata</h2><table>
    ${r.metadata.description ? `<tr><th>Description</th><td>${esc(r.metadata.description)}</td></tr>` : ''}
    ${r.metadata.lang ? `<tr><th>Lang</th><td>${esc(r.metadata.lang)}</td></tr>` : ''}
    ${r.metadata.canonical ? `<tr><th>Canonical</th><td>${esc(r.metadata.canonical)}</td></tr>` : ''}
    ${Object.keys(r.metadata.openGraph || {}).length ? `<tr><th>Open Graph</th><td>${esc(Object.keys(r.metadata.openGraph).join(', '))}</td></tr>` : ''}
    ${(r.metadata.structuredData || []).length ? `<tr><th>Structured data</th><td>${esc(r.metadata.structuredData.join(', '))}</td></tr>` : ''}
    </table></section>` : '';

  const netBlock = r.netintel ? (() => {
    const n = r.netintel;
    const dnsRows = n.dns && n.dns.records ? Object.entries(n.dns.records).filter(([, v]) => v && v.length)
      .map(([k, v]) => `<tr><th>${esc(k)}</th><td><code>${v.map(esc).join('</code><code>')}</code></td></tr>`).join('') : '';
    const ptrRows = n.dns && n.dns.reverse ? Object.entries(n.dns.reverse)
      .map(([ip, ptr]) => `<tr><th>PTR ${esc(ip)}</th><td>${esc(ptr.join(', '))}</td></tr>`).join('') : '';
    const tlsRows = n.tls ? `<tr><th>Issuer</th><td>${esc(n.tls.issuer || '—')}</td></tr>
      <tr><th>Expires</th><td>${esc(n.tls.validTo || '—')}${n.tls.daysRemaining != null ? ` (${n.tls.daysRemaining}d)` : ''}</td></tr>
      ${n.tls.san && n.tls.san.length ? `<tr><th>SANs</th><td>${n.tls.san.map((s) => `<code>${esc(s)}</code>`).join('')}</td></tr>` : ''}
      ${n.tls.fingerprint256 ? `<tr><th>SHA-256</th><td><code>${esc(n.tls.fingerprint256)}</code></td></tr>` : ''}` : '';
    const subs = (n.certTransparency && n.certTransparency.available) ? `<h4 style="margin-top:14px">Subdomains — crt.sh (${n.certTransparency.subdomains.length})</h4><div>${
      n.certTransparency.subdomains.map((s) => `<code>${esc(s)}</code>`).join('')}</div>` : '';
    return `<section><h2>Network &amp; infrastructure</h2>
      <table>${dnsRows}${ptrRows}${tlsRows}</table>${subs}</section>`;
  })() : '';

  const bpBlock = r.blueprint ? (() => {
    const b = r.blueprint;
    const sw = (arr) => arr.map((c) => `<span class="sw" style="background:${esc(c.value)}" title="${esc(c.value)} (${c.count})"></span>`).join('');
    const line = (label, val) => val ? `<tr><th>${label}</th><td>${val}</td></tr>` : '';
    return `<section><h2>Build blueprint — design tokens</h2>
      <p class="muted">A reusable design system distilled from the CSS, so you can build your own original site in this style. Full plan + <code>tokens.css</code> are in <code>blueprint/</code> when exported.</p>
      <div style="margin:6px 0">${sw(b.colors.brand)} ${sw(b.colors.neutral)}</div>
      <table>
        ${line('Brand', b.colors.brand.map((c) => `<code>${esc(c.value)}</code>`).join(''))}
        ${line('Neutrals', b.colors.neutral.map((c) => `<code>${esc(c.value)}</code>`).join(''))}
        ${line('Fonts', b.fonts.slice(0, 3).map((f) => `<code>${esc(f)}</code>`).join(''))}
        ${line('Type scale', b.typeScale.map((s) => `<code>${esc(s)}</code>`).join(''))}
        ${line('Spacing', b.spacing.map((s) => `<code>${esc(s)}</code>`).join(''))}
        ${line('Radius', b.radius.map((s) => `<code>${esc(s)}</code>`).join(''))}
        ${line('Breakpoints', b.breakpoints.map((x) => `<code>${x}px</code>`).join(''))}
        ${line('Layout', esc(['header', 'nav', 'main', 'footer'].filter((k) => b.layout[k]).join(' · ') + ` · ${b.layout.sections} sections · ${b.layout.forms} forms`))}
      </table></section>`;
  })() : '';

  const headersBlock = (r.rawHeaders && Object.keys(r.rawHeaders).length) ? `<section><h2>Response headers</h2><table>${
    Object.entries(r.rawHeaders).map(([k, v]) => `<tr><th>${esc(k)}</th><td><code>${esc(Array.isArray(v) ? v.join(', ') : v)}</code></td></tr>`).join('')
  }</table></section>` : '';

  const intelBlock = r.intel ? (() => {
    const iq = r.intel;
    const sevCol = (s) => ({ critical: '#b91c1c', high: '#dc2626', medium: '#d97706', low: '#2563eb', info: '#6b7280' }[s] || '#6b7280');
    const insights = iq.insights.map((i, n) => `<div class="finding" style="border-left-color:${sevCol(i.severity)}">
      <div><span class="badge" style="background:${sevCol(i.severity)}">${esc(i.severity)} · ${Math.round(i.confidence * 100)}%</span> <b>#${n + 1} ${esc(i.title)}</b></div>
      <div class="muted">${esc(i.impact)}</div>
      ${i.evidence && i.evidence.length ? `<div style="margin-top:4px">${i.evidence.map((e) => `<code>${esc(e)}</code>`).join('')}</div>` : ''}
      <div class="fix">do: ${esc(i.recommendation)}</div></div>`).join('');
    const rc = iq.reconstructability;
    return `<section><h2>🧠 Recon Intelligence</h2>
      <div class="gradeline" style="margin:4px 0 10px">
        <span class="gbox" style="background:${gradeColor(iq.grade)}">${iq.exposureIndex}</span>
        <div><div style="font-size:16px;font-weight:700">Exposure Index ${iq.exposureIndex}/100 · grade ${iq.grade}</div>
        <div class="muted">${esc(iq.summary)}</div></div>
      </div>
      <table>
        ${iq.architecture ? `<tr><th>Architecture</th><td>${esc(iq.architecture.summary)} <span class="muted">(${Math.round((iq.architecture.confidence || 0) * 100)}% conf)</span></td></tr>` : ''}
        ${rc ? `<tr><th>Reconstructability</th><td><b>${rc.score}/100</b> — ${esc(rc.verdict)}${rc.basis.length ? `<div class="muted">${esc(rc.basis.join(' · '))}</div>` : ''}</td></tr>` : ''}
      </table>
      ${insights ? `<h4 style="margin-top:14px">Weakest links (ranked by impact × confidence)</h4>${insights}` : '<p class="muted">No correlated risks stood out.</p>'}
    </section>`;
  })() : '';

  const smBlock = r.sourcemaps ? `<section><h2>Source maps</h2>
    <p>${r.sourcemaps.maps.length} map(s); <b>${r.sourcemaps.sourcesFound}</b> original source file(s) recovered${r.sourcemaps.outDir ? ` → <code>${esc(r.sourcemaps.outDir)}</code>` : ''}.</p>
    <ul>${r.sourcemaps.maps.map((m) => `<li>${m.accessible ? '✅' : '❌'} <code>${esc(m.js)}</code> → <code>${esc(m.mapUrl)}</code>${m.withContent != null ? ` (${m.withContent}/${m.sources})` : ''}</li>`).join('')}</ul></section>` : '';

  return `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Recon — ${esc(r.target)}</title>
<style>
:root{color-scheme:light dark}
*{box-sizing:border-box}
body{font:15px/1.5 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;margin:0;background:#0b0f17;color:#e5e7eb}
header{padding:28px 32px;background:linear-gradient(135deg,#111827,#1f2937);border-bottom:1px solid #263142}
h1{margin:0 0 6px;font-size:22px}
h2{margin:28px 0 12px;font-size:18px;border-bottom:1px solid #263142;padding-bottom:6px}
h4{margin:0 0 8px;font-size:13px;text-transform:uppercase;letter-spacing:.04em;color:#93c5fd}
.wrap{max-width:1100px;margin:0 auto;padding:0 32px 60px}
.grade{display:inline-flex;align-items:center;gap:10px;font-size:15px;margin-top:8px}
.gbox{width:54px;height:54px;border-radius:12px;display:grid;place-items:center;font-size:28px;font-weight:800;color:#fff}
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(210px,1fr));gap:12px}
.card{background:#111827;border:1px solid #263142;border-radius:10px;padding:12px 14px}
.card ul{margin:0;padding-left:16px}
.muted{color:#9ca3af;font-size:13px}
table{width:100%;border-collapse:collapse;font-size:13px;margin-top:8px}
td,th{text-align:left;padding:6px 8px;border-bottom:1px solid #1f2937;vertical-align:top}
th{color:#93c5fd;font-weight:600}
code{background:#0f172a;border:1px solid #1e293b;border-radius:5px;padding:1px 6px;font-size:12px;display:inline-block;margin:2px 4px 2px 0;word-break:break-all}
.badge{color:#fff;border-radius:999px;padding:1px 8px;font-size:11px;text-transform:uppercase;font-weight:700}
.finding{background:#111827;border:1px solid #263142;border-left-width:4px;border-radius:8px;padding:10px 12px;margin:8px 0}
.finding.fail{border-left-color:#dc2626}.finding.warn{border-left-color:#d97706}
.finding.pass{border-left-color:#16a34a}.finding.info{border-left-color:#6b7280}
.fix{color:#86efac;font-size:13px;margin-top:4px}
tr.danger{background:#3f1d1d}
.sw{display:inline-block;width:26px;height:26px;border-radius:6px;margin:2px;border:1px solid #334155;vertical-align:middle}
footer{color:#6b7280;font-size:12px;padding:20px 32px;border-top:1px solid #263142;text-align:center}
a{color:#93c5fd}
</style></head><body>
<header><div class="wrap" style="padding:0">
  <h1>Passive recon report</h1>
  <div class="muted">${esc(r.target)} · generated ${esc(r.analyzedAt)}</div>
  <div class="grade"><span class="gbox" style="background:${gradeColor(r.security.grade)}">${r.security.grade}</span>
    <span>Security posture <b>${r.security.score}/100</b>${r.crawl ? ` · ${r.crawl.pages.length} pages` : ''}</span></div>
</div></header>
<div class="wrap">
  ${intelBlock}
  <section><h2>Technology</h2><div class="grid">${techCards || '<p class="muted">No signatures matched.</p>'}</div></section>
  ${riskBlock}
  ${faviconBlock}
  ${metaBlock}
  ${netBlock}
  ${bpBlock}
  ${r.crawl ? `<section><h2>Pages (${r.crawl.pages.length})</h2><table><tr><th>#</th><th>Status</th><th>Grade</th><th>Title</th><th>URL</th></tr>${pagesRows}</table></section>` : ''}
  <section><h2>Source &amp; data map</h2>
    <p class="muted">${r.assets.scripts.length} scripts · ${r.assets.stylesheets.length} stylesheets · third-party: ${esc(r.assets.thirdPartyHosts.join(', ') || '—')}</p></section>
  ${r.endpoints ? `<section><h2>API / endpoints referenced in client code</h2><div>${endpointItems || '<p class="muted">None found.</p>'}</div>${secretItems ? `<h4 style="margin-top:14px;color:#fca5a5">⚠ Possible secrets</h4><ul>${secretItems}</ul>` : ''}</section>` : ''}
  ${smBlock}
  ${r.exposure ? `<section><h2>Exposure check</h2><table><tr><th>Result</th><th>Path</th><th>Note</th></tr>${exposureRows}</table></section>` : ''}
  <section><h2>Security findings</h2>${findingRows}</section>
  ${headersBlock}
</div>
<footer>Passive analysis only — no attacks performed. Authorised / own-site use only.<br>
webrecon — made by <a href="${AUTHOR.url}" target="_blank" rel="noopener">${AUTHOR.name}</a></footer>
</body></html>`;
}

module.exports = { toMarkdown, toHtml };
