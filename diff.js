'use strict';

// Change-watch: compares two webrecon reports (a saved baseline vs a fresh
// scan) and surfaces what changed — tech, versions, endpoints, subdomains, the
// TLS certificate, security grade, headers and exposures. Run it on a schedule
// (cron / CI) to monitor a site you own for drift, regressions or surprises.

function setDiff(oldArr, newArr) {
  const o = new Set(oldArr || []);
  const n = new Set(newArr || []);
  return {
    added: [...n].filter((x) => !o.has(x)),
    removed: [...o].filter((x) => !n.has(x)),
  };
}

function techMap(r) {
  const m = {};
  for (const t of (r.tech || [])) m[t.name] = t.version || null;
  return m;
}
function allEndpoints(r) {
  const e = r.endpoints || {};
  return [...(e.paths || []), ...(e.absolute || []), ...(e.websockets || [])];
}
function subs(r) {
  return (r.netintel && r.netintel.certTransparency && r.netintel.certTransparency.subdomains) || [];
}

function diffReports(oldR, newR) {
  const changes = { target: newR.target, from: oldR.analyzedAt, to: newR.analyzedAt };

  // Security grade/score
  if (oldR.security && newR.security && (oldR.security.grade !== newR.security.grade || oldR.security.score !== newR.security.score)) {
    changes.security = { gradeFrom: oldR.security.grade, gradeTo: newR.security.grade, scoreFrom: oldR.security.score, scoreTo: newR.security.score };
  }

  // Tech added/removed + version changes
  const om = techMap(oldR), nm = techMap(newR);
  const techAdded = Object.keys(nm).filter((k) => !(k in om));
  const techRemoved = Object.keys(om).filter((k) => !(k in nm));
  const techVersion = Object.keys(nm).filter((k) => k in om && om[k] !== nm[k]).map((k) => ({ name: k, from: om[k], to: nm[k] }));
  if (techAdded.length || techRemoved.length || techVersion.length) changes.tech = { added: techAdded, removed: techRemoved, versionChanged: techVersion };

  // Endpoints
  const ep = setDiff(allEndpoints(oldR), allEndpoints(newR));
  if (ep.added.length || ep.removed.length) changes.endpoints = ep;

  // Subdomains
  const sd = setDiff(subs(oldR), subs(newR));
  if (sd.added.length || sd.removed.length) changes.subdomains = sd;

  // TLS certificate
  const ot = oldR.netintel && oldR.netintel.tls, nt = newR.netintel && newR.netintel.tls;
  if (ot && nt) {
    const tls = {};
    if (ot.issuer !== nt.issuer) tls.issuer = { from: ot.issuer, to: nt.issuer };
    if (ot.validTo !== nt.validTo) tls.validTo = { from: ot.validTo, to: nt.validTo };
    const san = setDiff(ot.san, nt.san);
    if (san.added.length || san.removed.length) tls.san = san;
    if (Object.keys(tls).length) changes.tls = tls;
  }

  // Headers
  const oh = oldR.rawHeaders || {}, nh = newR.rawHeaders || {};
  const hKeys = new Set([...Object.keys(oh), ...Object.keys(nh)]);
  const hAdded = [], hRemoved = [], hChanged = [];
  for (const k of hKeys) {
    const a = Array.isArray(oh[k]) ? oh[k].join(', ') : oh[k];
    const b = Array.isArray(nh[k]) ? nh[k].join(', ') : nh[k];
    if (a == null && b != null) hAdded.push(k);
    else if (a != null && b == null) hRemoved.push(k);
    else if (a !== b) hChanged.push({ name: k, from: a, to: b });
  }
  if (hAdded.length || hRemoved.length || hChanged.length) changes.headers = { added: hAdded, removed: hRemoved, changed: hChanged };

  // Exposure (deep + --check-exposure)
  const oldExp = new Set((oldR.exposure || []).filter((e) => e.exposed).map((e) => e.path));
  const newExp = (newR.exposure || []).filter((e) => e.exposed).map((e) => e.path);
  const expNew = newExp.filter((p) => !oldExp.has(p));
  if (expNew.length) changes.newExposures = expNew;

  changes.hasChanges = Object.keys(changes).some((k) => !['target', 'from', 'to', 'hasChanges'].includes(k));
  return changes;
}

function renderDiff(ch, color) {
  const C = color ? { g: '\x1b[32m', r: '\x1b[31m', y: '\x1b[33m', b: '\x1b[1m', d: '\x1b[90m', x: '\x1b[0m' }
    : { g: '', r: '', y: '', b: '', d: '', x: '' };
  const L = [];
  L.push(`${C.b}╔═ change-watch: ${ch.target}${C.x}`);
  L.push(`${C.d}║ ${ch.from || '?'}  →  ${ch.to || '?'}${C.x}`);
  L.push(`${C.b}╚${'═'.repeat(50)}${C.x}`);
  if (!ch.hasChanges) { L.push(`${C.g}  ✔ No changes detected.${C.x}`); return L.join('\n'); }

  if (ch.security) L.push(`  ${C.y}security${C.x}  grade ${ch.security.gradeFrom}→${ch.security.gradeTo}, score ${ch.security.scoreFrom}→${ch.security.scoreTo}`);
  if (ch.tech) {
    ch.tech.added.forEach((t) => L.push(`  ${C.g}+ tech${C.x}    ${t}`));
    ch.tech.removed.forEach((t) => L.push(`  ${C.r}- tech${C.x}    ${t}`));
    ch.tech.versionChanged.forEach((t) => L.push(`  ${C.y}~ tech${C.x}    ${t.name} ${t.from || '?'}→${t.to || '?'}`));
  }
  if (ch.tls) {
    if (ch.tls.issuer) L.push(`  ${C.y}~ cert${C.x}    issuer ${ch.tls.issuer.from}→${ch.tls.issuer.to}`);
    if (ch.tls.validTo) L.push(`  ${C.y}~ cert${C.x}    expiry ${ch.tls.validTo.from}→${ch.tls.validTo.to}`);
    if (ch.tls.san) { ch.tls.san.added.forEach((s) => L.push(`  ${C.g}+ SAN${C.x}     ${s}`)); ch.tls.san.removed.forEach((s) => L.push(`  ${C.r}- SAN${C.x}     ${s}`)); }
  }
  if (ch.subdomains) { ch.subdomains.added.forEach((s) => L.push(`  ${C.g}+ subdomain${C.x} ${s}`)); ch.subdomains.removed.forEach((s) => L.push(`  ${C.r}- subdomain${C.x} ${s}`)); }
  if (ch.endpoints) { ch.endpoints.added.forEach((e) => L.push(`  ${C.g}+ endpoint${C.x} ${e}`)); ch.endpoints.removed.forEach((e) => L.push(`  ${C.r}- endpoint${C.x} ${e}`)); }
  if (ch.headers) {
    ch.headers.added.forEach((h) => L.push(`  ${C.g}+ header${C.x}  ${h}`));
    ch.headers.removed.forEach((h) => L.push(`  ${C.r}- header${C.x}  ${h}`));
    ch.headers.changed.forEach((h) => L.push(`  ${C.y}~ header${C.x}  ${h.name}: ${String(h.from).slice(0, 40)} → ${String(h.to).slice(0, 40)}`));
  }
  if (ch.newExposures) ch.newExposures.forEach((p) => L.push(`  ${C.r}! EXPOSED${C.x} ${p}`));
  return L.join('\n');
}

function renderDiffMarkdown(ch) {
  const L = [];
  L.push(`## webrecon change-watch — ${ch.target}`);
  L.push(`\n_Baseline \`${ch.from || '?'}\` → scan \`${ch.to || '?'}\`_`);
  if (!ch.hasChanges) { L.push(`\n✅ **No changes detected.**`); return L.join('\n'); }

  if (ch.security) L.push(`\n### Security\n- Grade **${ch.security.gradeFrom} → ${ch.security.gradeTo}** (score ${ch.security.scoreFrom} → ${ch.security.scoreTo})`);
  if (ch.tech) {
    L.push(`\n### Technology`);
    ch.tech.added.forEach((t) => L.push(`- ➕ ${t}`));
    ch.tech.removed.forEach((t) => L.push(`- ➖ ${t}`));
    ch.tech.versionChanged.forEach((t) => L.push(`- 🔁 ${t.name} \`${t.from || '?'}\` → \`${t.to || '?'}\``));
  }
  if (ch.tls) {
    L.push(`\n### TLS certificate`);
    if (ch.tls.issuer) L.push(`- 🔁 issuer ${ch.tls.issuer.from} → ${ch.tls.issuer.to}`);
    if (ch.tls.validTo) L.push(`- 🔁 expiry ${ch.tls.validTo.from} → ${ch.tls.validTo.to}`);
    if (ch.tls.san) { ch.tls.san.added.forEach((s) => L.push(`- ➕ SAN ${s}`)); ch.tls.san.removed.forEach((s) => L.push(`- ➖ SAN ${s}`)); }
  }
  if (ch.subdomains) { L.push(`\n### Subdomains`); ch.subdomains.added.forEach((s) => L.push(`- ➕ ${s}`)); ch.subdomains.removed.forEach((s) => L.push(`- ➖ ${s}`)); }
  if (ch.endpoints) { L.push(`\n### Endpoints`); ch.endpoints.added.forEach((e) => L.push(`- ➕ \`${e}\``)); ch.endpoints.removed.forEach((e) => L.push(`- ➖ \`${e}\``)); }
  if (ch.headers) {
    L.push(`\n### Response headers`);
    ch.headers.added.forEach((h) => L.push(`- ➕ \`${h}\``));
    ch.headers.removed.forEach((h) => L.push(`- ➖ \`${h}\``));
    ch.headers.changed.forEach((h) => L.push(`- 🔁 \`${h.name}\`: ${String(h.from).slice(0, 60)} → ${String(h.to).slice(0, 60)}`));
  }
  if (ch.newExposures) { L.push(`\n### ⚠️ New exposures`); ch.newExposures.forEach((p) => L.push(`- 🔴 \`${p}\``)); }
  L.push(`\n---\n_webrecon — made by Meet Dave (https://meetdave.tech)_`);
  return L.join('\n');
}

module.exports = { diffReports, renderDiff, renderDiffMarkdown, setDiff };
