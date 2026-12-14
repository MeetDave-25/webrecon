'use strict';

// Flags detected technology VERSIONS that are end-of-life or carry well-known,
// widely-documented vulnerabilities. This is an offline heuristic against a
// small curated rule set — it is a *hint to investigate*, not a scan or a proof
// of exploitability. It never probes the target; it only reasons about the
// version string the site already disclosed.

function cmp(a, b) {
  const pa = String(a).split('.').map((n) => parseInt(n, 10) || 0);
  const pb = String(b).split('.').map((n) => parseInt(n, 10) || 0);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const d = (pa[i] || 0) - (pb[i] || 0);
    if (d) return d < 0 ? -1 : 1;
  }
  return 0;
}
const lt = (v, t) => cmp(v, t) < 0;

// Each rule: applies to a tech name; test(version) -> finding or null.
const RULES = {
  jQuery: (v) => lt(v, '3.5.0')
    ? { severity: lt(v, '1.9.0') ? 'high' : 'medium',
        note: `jQuery ${v} predates 3.5.0 — known XSS via htmlPrefilter (CVE-2020-11022/11023)${lt(v, '3.0.0') ? ' and multiple older CVEs' : ''}.`,
        advice: 'Upgrade jQuery to ≥ 3.5.0.' } : null,
  Bootstrap: (v) => lt(v, '4.3.1')
    ? { severity: 'medium', note: `Bootstrap ${v} is affected by XSS in data-* attributes (CVE-2019-8331 and related).`,
        advice: 'Upgrade Bootstrap to ≥ 4.3.1 (or ≥ 3.4.1 on the 3.x line).' } : null,
  Lodash: (v) => lt(v, '4.17.21')
    ? { severity: 'medium', note: `Lodash ${v} is affected by prototype-pollution / ReDoS CVEs fixed in 4.17.21.`,
        advice: 'Upgrade Lodash to ≥ 4.17.21.' } : null,
  Angular: (v) => /^1\./.test(v)
    ? { severity: 'medium', note: `AngularJS ${v} (1.x) is end-of-life (unsupported since Jan 2022) and receives no security fixes.`,
        advice: 'Migrate off AngularJS 1.x.' } : null,
  PHP: (v) => lt(v, '8.1')
    ? { severity: lt(v, '7.4') ? 'high' : 'medium',
        note: `PHP ${v} is past end-of-life (the 7.x line and earlier no longer receive security updates).`,
        advice: 'Upgrade to a supported PHP (≥ 8.1).' } : null,
  WordPress: (v) => lt(v, '6.0')
    ? { severity: 'low', note: `WordPress ${v} is well behind current releases; older cores accumulate known CVEs.`,
        advice: 'Update WordPress core (and plugins/themes) to the latest.' } : null,
  'ASP.NET': () => ({ severity: 'low', note: 'ASP.NET version is exposed via headers; confirm the runtime is a supported, patched release.', advice: 'Keep the .NET runtime patched; suppress version headers.' }),
};

/** @param {Array<{name:string, version:string|null}>} tech */
function assessVersions(tech) {
  const out = [];
  for (const t of tech) {
    const rule = RULES[t.name];
    if (!rule) continue;
    if (t.version == null && t.name !== 'ASP.NET' && t.name !== 'Angular') continue;
    let f;
    try { f = rule(t.version); } catch { f = null; }
    if (f) out.push({ tech: t.name, version: t.version, severity: f.severity, note: f.note, advice: f.advice });
  }
  const rank = { high: 0, medium: 1, low: 2 };
  return out.sort((a, b) => rank[a.severity] - rank[b.severity]);
}

module.exports = { assessVersions, cmp };
