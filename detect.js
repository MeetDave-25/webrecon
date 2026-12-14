'use strict';

const { SIGNATURES } = require('./fingerprints');

// Runs the signature database against the delivered response and returns the
// technologies recognised, with a confidence and (when derivable) a version.
// Matching is additive: a tech can match on several axes, raising confidence.

function matchSignature(sig, ctx) {
  let hits = 0;
  let version = null;
  const evidence = [];

  if (sig.headers) {
    for (const [name, re] of Object.entries(sig.headers)) {
      const val = ctx.headers[name];
      if (typeof val === 'string' && re.test(val)) { hits++; evidence.push(`header ${name}`); }
    }
  }
  if (sig.meta) {
    for (const [, re] of Object.entries(sig.meta)) {
      if (re.test(ctx.body)) { hits++; evidence.push('meta generator'); }
    }
  }
  if (sig.cookies) {
    for (const re of sig.cookies) {
      if (ctx.setCookies.some((c) => re.test(c))) { hits++; evidence.push('cookie'); }
    }
  }
  if (sig.html) {
    for (const re of sig.html) {
      if (re.test(ctx.body)) { hits++; evidence.push('html'); }
    }
  }
  if (sig.script) {
    for (const re of sig.script) {
      if (ctx.scriptUrls.some((u) => re.test(u)) || re.test(ctx.body)) { hits++; evidence.push('script'); }
    }
  }
  if (hits && sig.version) {
    const hay = `${Object.values(ctx.headers).join(' ')} ${ctx.body} ${ctx.scriptUrls.join(' ')}`;
    const m = sig.version.exec(hay);
    if (m && m[1]) version = m[1];
  }

  if (!hits) return null;
  const confidence = Math.min(100, hits * 40 + (version ? 20 : 0));
  return { name: sig.name, category: sig.category, version, confidence, evidence: [...new Set(evidence)] };
}

/**
 * @param {{ headers:Record<string,string>, body:string, setCookies:string[], scriptUrls:string[] }} ctx
 */
function detectTech(ctx) {
  const found = new Map();
  for (const sig of SIGNATURES) {
    const r = matchSignature(sig, ctx);
    if (r) found.set(r.name, r);
  }
  // Apply implications (e.g. Next.js implies React) at low confidence if absent.
  for (const sig of SIGNATURES) {
    if (sig.implies && found.has(sig.name)) {
      for (const dep of sig.implies) {
        if (!found.has(dep)) {
          const depSig = SIGNATURES.find((s) => s.name === dep);
          found.set(dep, {
            name: dep, category: depSig ? depSig.category : 'Inferred', version: null,
            confidence: 30, evidence: [`implied by ${sig.name}`],
          });
        }
      }
    }
  }
  return [...found.values()].sort((a, b) => b.confidence - a.confidence);
}

module.exports = { detectTech };
