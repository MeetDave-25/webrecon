'use strict';

// Build Blueprint generator — the clean-room, build-your-own answer to "how is
// this made?". It reads delivered HTML + CSS and distills a site into a design
// system you can reuse legally: a colour palette, type scale, spacing/radius/
// shadow tokens, breakpoints, and a layout/component inventory — plus a
// step-by-step build plan. It extracts abstract design *facts* (which are not
// themselves copyrightable), not the site's content or assets; use it to build
// your own original, not to clone someone else's page.

// ------------------------------------------------------------- colour helpers
function hexNorm(h) {
  h = h.toLowerCase();
  if (/^#[0-9a-f]{3}$/.test(h)) return '#' + h.slice(1).split('').map((x) => x + x).join('');
  if (/^#[0-9a-f]{4}$/.test(h)) return '#' + h.slice(1, 4).split('').map((x) => x + x).join('');
  if (/^#[0-9a-f]{8}$/.test(h)) return '#' + h.slice(1, 7);
  return h;
}
function hexToHsl(hex) {
  const m = /^#([0-9a-f]{6})$/.exec(hex);
  if (!m) return null;
  const n = parseInt(m[1], 16);
  const r = ((n >> 16) & 255) / 255, g = ((n >> 8) & 255) / 255, b = (n & 255) / 255;
  const max = Math.max(r, g, b), min = Math.min(r, g, b);
  let h = 0, s = 0; const l = (max + min) / 2;
  if (max !== min) {
    const d = max - min;
    s = l > 0.5 ? d / (2 - max - min) : d / (max + min);
    if (max === r) h = (g - b) / d + (g < b ? 6 : 0);
    else if (max === g) h = (b - r) / d + 2; else h = (r - g) / d + 4;
    h /= 6;
  }
  return { h: Math.round(h * 360), s: Math.round(s * 100), l: Math.round(l * 100) };
}

function tally(arr) {
  const m = new Map();
  for (const x of arr) m.set(x, (m.get(x) || 0) + 1);
  return [...m.entries()].sort((a, b) => b[1] - a[1]).map(([value, count]) => ({ value, count }));
}

// ------------------------------------------------------------------ extractors
function extractColors(css) {
  const hex = (css.match(/#[0-9a-fA-F]{3,8}\b/g) || []).map(hexNorm).filter((h) => /^#[0-9a-f]{6}$/.test(h));
  const funcs = css.match(/(?:rgba?|hsla?)\([^)]*\)/gi) || [];
  const ranked = tally([...hex, ...funcs.map((f) => f.replace(/\s+/g, ''))]);
  const brand = [], neutral = [];
  for (const c of ranked) {
    const hsl = c.value.startsWith('#') ? hexToHsl(c.value) : null;
    if (hsl && (hsl.s < 12 || hsl.l < 6 || hsl.l > 96)) neutral.push(c);
    else brand.push(c);
  }
  return { all: ranked.slice(0, 40), brand: brand.slice(0, 12), neutral: neutral.slice(0, 10) };
}

function extractDecl(css, prop) {
  const re = new RegExp(`${prop}\\s*:\\s*([^;{}]+)`, 'gi');
  const out = [];
  let m;
  while ((m = re.exec(css)) !== null) out.push(m[1].trim().replace(/\s*!important/i, ''));
  return out;
}

function sizeTokens(values) {
  const nums = [];
  for (const v of values) {
    const parts = v.match(/-?\d*\.?\d+(?:px|rem|em)/g) || [];
    for (const p of parts) nums.push(p);
  }
  // sort by numeric value
  const uniq = [...new Set(nums)];
  uniq.sort((a, b) => parseFloat(a) - parseFloat(b));
  return uniq;
}

function extractDesignTokens(htmlPages, cssTexts) {
  const css = cssTexts.join('\n');
  const html = htmlPages.map((p) => p.html || '').join('\n');

  const colors = extractColors(css);
  const fonts = tally(extractDecl(css, 'font-family').map((f) => f.replace(/["']/g, '').trim()))
    .slice(0, 8).map((x) => x.value);
  const typeScale = sizeTokens(extractDecl(css, 'font-size')).slice(0, 16);
  const spacing = tally(sizeTokens([...extractDecl(css, 'padding'), ...extractDecl(css, 'margin'), ...extractDecl(css, 'gap')]).map(String))
    .slice(0, 16).map((x) => x.value).sort((a, b) => parseFloat(a) - parseFloat(b));
  const radius = [...new Set(extractDecl(css, 'border-radius').map((v) => v.split(/\s+/)[0]))].slice(0, 10);
  const shadows = [...new Set(extractDecl(css, 'box-shadow'))].filter((s) => s !== 'none').slice(0, 6);
  const fontWeights = [...new Set(extractDecl(css, 'font-weight').filter((w) => /^\d/.test(w)))].sort();
  const breakpoints = [...new Set((css.match(/@media[^{]*\(\s*(?:min|max)-width\s*:\s*(\d+)px/gi) || [])
    .map((m) => (/(\d+)px/.exec(m) || [])[1]).filter(Boolean))].map(Number).sort((a, b) => a - b);

  const has = (tag) => new RegExp(`<${tag}[\\s>]`, 'i').test(html);
  const count = (re) => (html.match(re) || []).length;
  const layout = {
    header: has('header'), nav: has('nav'), footer: has('footer'), main: has('main'), aside: has('aside'),
    sections: count(/<section[\s>]/gi),
    articles: count(/<article[\s>]/gi),
    forms: count(/<form[\s>]/gi),
    buttons: count(/<button[\s>]/gi) + count(/class="[^"]*\bbtn\b/gi),
    usesFlex: /display\s*:\s*flex/i.test(css),
    usesGrid: /display\s*:\s*grid/i.test(css),
    usesCssVars: /--[\w-]+\s*:/.test(css),
    darkMode: /prefers-color-scheme\s*:\s*dark/i.test(css),
  };

  return { colors, fonts, fontWeights, typeScale, spacing, radius, shadows, breakpoints, layout,
    sampleCount: { pages: htmlPages.length, stylesheets: cssTexts.length } };
}

// -------------------------------------------------------------- output renders
function tokensCss(t) {
  const L = [':root {'];
  t.colors.brand.forEach((c, i) => L.push(`  --color-brand-${i + 1}: ${c.value};`));
  t.colors.neutral.forEach((c, i) => L.push(`  --color-neutral-${i + 1}: ${c.value};`));
  (t.fonts[0]) && L.push(`  --font-sans: ${t.fonts[0]};`);
  (t.fonts[1]) && L.push(`  --font-alt: ${t.fonts[1]};`);
  t.spacing.slice(0, 8).forEach((s, i) => L.push(`  --space-${i + 1}: ${s};`));
  t.radius.slice(0, 4).forEach((r, i) => L.push(`  --radius-${i + 1}: ${r};`));
  t.typeScale.slice(0, 8).forEach((s, i) => L.push(`  --text-${i + 1}: ${s};`));
  t.shadows.slice(0, 3).forEach((s, i) => L.push(`  --shadow-${i + 1}: ${s};`));
  L.push('}');
  return L.join('\n');
}

function buildMarkdown(report, t) {
  const stack = (report.tech || []).map((x) => x.name + (x.version ? ' ' + x.version : '')).join(', ') || 'unknown';
  const L = [];
  L.push(`# Build blueprint — ${report.target}`);
  L.push(`\n_A clean-room guide to building your **own** site in this style. Design facts only — not a copy of the original's content or assets._\n`);
  L.push(`## Detected stack (for reference)\n${stack}`);
  L.push(`\n## Recommended modern stack`);
  L.push(`- **Framework:** Next.js (React) or SvelteKit — SSR + fast builds`);
  L.push(`- **Styling:** Tailwind CSS or vanilla CSS with the tokens below`);
  L.push(`- **Hosting:** Vercel / Netlify / Cloudflare Pages`);

  L.push(`\n## Design tokens`);
  L.push(`**Brand / accent colours:** ${t.colors.brand.map((c) => `\`${c.value}\``).join(' ') || '—'}`);
  L.push(`\n**Neutrals:** ${t.colors.neutral.map((c) => `\`${c.value}\``).join(' ') || '—'}`);
  L.push(`\n**Fonts:** ${t.fonts.slice(0, 3).map((f) => `\`${f}\``).join(', ') || '—'}`);
  if (t.fontWeights.length) L.push(`\n**Weights:** ${t.fontWeights.join(', ')}`);
  if (t.typeScale.length) L.push(`\n**Type scale:** ${t.typeScale.join(', ')}`);
  if (t.spacing.length) L.push(`\n**Spacing scale:** ${t.spacing.join(', ')}`);
  if (t.radius.length) L.push(`\n**Radius:** ${t.radius.join(', ')}`);
  if (t.breakpoints.length) L.push(`\n**Breakpoints:** ${t.breakpoints.map((b) => b + 'px').join(', ')}`);
  L.push(`\nDrop \`tokens.css\` into your project and build against the CSS variables.`);

  L.push(`\n## Layout & components observed`);
  const lay = t.layout;
  L.push(`- Structure: ${['header', 'nav', 'main', 'aside', 'footer'].filter((k) => lay[k]).join(' · ') || '—'}`);
  L.push(`- ~${lay.sections} section(s), ${lay.articles} article(s), ${lay.forms} form(s), ${lay.buttons} button(s)`);
  L.push(`- CSS: ${[lay.usesGrid && 'Grid', lay.usesFlex && 'Flexbox', lay.usesCssVars && 'CSS variables', lay.darkMode && 'dark mode'].filter(Boolean).join(', ') || 'basic'}`);

  L.push(`\n## Build steps`);
  L.push(`1. Scaffold the recommended framework and drop in \`tokens.css\`.`);
  L.push(`2. Rebuild the layout shell (${['header', 'nav', 'main', 'footer'].filter((k) => lay[k]).join(' / ') || 'header / main / footer'}) with your **own** markup.`);
  L.push(`3. Recreate the ${lay.sections}+ sections as reusable components, styled with the tokens.`);
  L.push(`4. Wire ${lay.forms} form(s) to your backend; add your own copy, images and brand.`);
  L.push(`5. Match the breakpoints for responsiveness; add dark mode if desired.`);
  L.push(`\n> Write your own content and assets. This blueprint gives you structure and style direction, not the original's intellectual property.`);
  L.push(`\n---\n_Generated by webrecon — made by Meet Dave (https://meetdave.tech)_`);
  return L.join('\n');
}

module.exports = { extractDesignTokens, tokensCss, buildMarkdown, hexToHsl };
