'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { tokensCss } = require('./blueprint');

// One-click scaffold: turns a Build Blueprint into a real, runnable starter
// project — a clean static site (no build step, opens straight in a browser)
// wired to the extracted design tokens and the observed layout skeleton, with
// placeholder content. It is YOUR OWN original project seeded with a design
// direction; it contains none of the analysed site's content, copy or assets.

function esc(s) { return String(s == null ? '' : s).replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c])); }

function brandName(target) {
  try { return new URL(target).hostname.replace(/^www\./, '').split('.')[0].replace(/^\w/, (c) => c.toUpperCase()); }
  catch { return 'Acme'; }
}

function indexHtml(report, bp, name) {
  const sections = Math.max(2, Math.min(bp.layout.sections || 3, 6));
  const navItems = ['Features', 'About', 'Pricing', 'Contact'];
  const featureCards = Array.from({ length: sections }, (_, i) => `
      <article class="card">
        <div class="card-icon">0${i + 1}</div>
        <h3>Feature ${i + 1}</h3>
        <p>Replace this with your own copy. The spacing, radius and shadow come from the extracted design tokens.</p>
      </article>`).join('');
  const form = bp.layout.forms ? `
    <section class="cta" id="contact">
      <h2>Get started</h2>
      <p>Wire this form to your own backend.</p>
      <form onsubmit="return false">
        <input type="email" placeholder="you@example.com" aria-label="Email" required>
        <button type="submit" class="btn">Subscribe</button>
      </form>
    </section>` : '';

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>${esc(name)} — starter</title>
  <meta name="description" content="A starter site scaffolded by webrecon from a design blueprint.">
  <link rel="stylesheet" href="css/tokens.css">
  <link rel="stylesheet" href="css/styles.css">
</head>
<body>
  <header class="site-header">
    <div class="container nav">
      <a class="brand" href="#">${esc(name)}</a>
      <button class="nav-toggle" aria-label="Menu" onclick="document.body.classList.toggle('nav-open')">☰</button>
      <nav class="nav-links">
        ${navItems.map((n) => `<a href="#">${n}</a>`).join('\n        ')}
        <a class="btn btn-sm" href="#contact">Sign up</a>
      </nav>
    </div>
  </header>

  <main>
    <section class="hero container">
      <h1>Build something great with <span class="accent">${esc(name)}</span></h1>
      <p class="lead">This starter was generated from a design blueprint — your own original project, pre-wired with a color palette, type scale and spacing tokens. Make it yours.</p>
      <div class="hero-actions">
        <a class="btn" href="#features">Get started</a>
        <a class="btn btn-ghost" href="#">Learn more</a>
      </div>
    </section>

    <section class="features container" id="features">
      <h2>Features</h2>
      <div class="grid">${featureCards}
      </div>
    </section>
    ${form}
  </main>

  <footer class="site-footer">
    <div class="container">
      <p>© <span id="year"></span> ${esc(name)}. Built with a webrecon blueprint.</p>
    </div>
  </footer>

  <script src="js/main.js"></script>
</body>
</html>
`;
}

function stylesCss(bp) {
  const dark = bp.layout.darkMode;
  return `/* Styles wired to design tokens (css/tokens.css). Safe fallbacks included. */
*,*::before,*::after{box-sizing:border-box}
:root{
  --_brand: var(--color-brand-1, #4f46e5);
  --_accent: var(--color-brand-3, var(--color-brand-2, #ec4899));
  --_bg: var(--color-neutral-1, #ffffff);
  --_fg: #0f172a;
  --_muted:#64748b;
  --_card:#ffffff;
  --_border:#e5e7eb;
  --_font: var(--font-sans, system-ui, -apple-system, Segoe UI, Roboto, sans-serif);
  --_sp: var(--space-3, 16px);
  --_radius: var(--radius-2, var(--radius-1, 12px));
  --_shadow: var(--shadow-1, 0 4px 14px rgba(0,0,0,.08));
}
${dark ? `@media (prefers-color-scheme: dark){:root{--_bg:#0b0f17;--_fg:#e5e7eb;--_muted:#94a3b8;--_card:#111827;--_border:#263142}}` : ''}
html{scroll-behavior:smooth}
body{margin:0;font-family:var(--_font);color:var(--_fg);background:var(--_bg);line-height:1.6}
.container{max-width:1100px;margin:0 auto;padding:0 clamp(16px,4vw,32px)}
a{color:var(--_brand);text-decoration:none}
h1{font-size:var(--text-3, clamp(32px,6vw,56px));line-height:1.1;margin:.2em 0}
h2{font-size:var(--text-2, 28px);margin:0 0 .6em}
h3{margin:.2em 0}
.accent{color:var(--_accent)}
.lead{font-size:var(--text-1, 18px);color:var(--_muted);max-width:60ch}

.btn{display:inline-block;background:var(--_brand);color:#fff;border:0;border-radius:var(--radius-1, 10px);
  padding:12px 22px;font:inherit;font-weight:600;cursor:pointer;box-shadow:var(--_shadow);transition:transform .1s ease,opacity .2s}
.btn:hover{transform:translateY(-1px);opacity:.95}
.btn-ghost{background:transparent;color:var(--_fg);border:1px solid var(--_border);box-shadow:none}
.btn-sm{padding:8px 14px}

.site-header{position:sticky;top:0;background:color-mix(in srgb, var(--_bg) 88%, transparent);backdrop-filter:blur(8px);border-bottom:1px solid var(--_border);z-index:10}
.nav{display:flex;align-items:center;justify-content:space-between;padding:14px 0}
.brand{font-weight:800;font-size:20px;color:var(--_fg)}
.nav-links{display:flex;gap:20px;align-items:center}
.nav-links a{color:var(--_fg)}
.nav-toggle{display:none;background:none;border:0;font-size:22px;color:var(--_fg);cursor:pointer}

.hero{padding:clamp(48px,9vw,110px) 0 clamp(32px,6vw,64px)}
.hero-actions{display:flex;gap:12px;flex-wrap:wrap;margin-top:24px}

.features{padding:40px 0}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:var(--_sp)}
.card{background:var(--_card);border:1px solid var(--_border);border-radius:var(--_radius);padding:24px;box-shadow:var(--_shadow)}
.card-icon{display:inline-grid;place-items:center;width:40px;height:40px;border-radius:10px;background:var(--_brand);color:#fff;font-weight:700;margin-bottom:12px}

.cta{text-align:center;padding:64px 0}
.cta form{display:flex;gap:10px;justify-content:center;flex-wrap:wrap;margin-top:16px}
.cta input{padding:12px 14px;border:1px solid var(--_border);border-radius:10px;min-width:260px;font:inherit;background:var(--_bg);color:var(--_fg)}

.site-footer{border-top:1px solid var(--_border);padding:28px 0;color:var(--_muted);margin-top:40px}

@media (max-width:${(bp.breakpoints && bp.breakpoints[0]) || 760}px){
  .nav-toggle{display:block}
  .nav-links{display:none;position:absolute;top:60px;left:0;right:0;flex-direction:column;background:var(--_bg);padding:16px;border-bottom:1px solid var(--_border)}
  body.nav-open .nav-links{display:flex}
}
`;
}

const MAIN_JS = `// Minimal starter JS.
document.getElementById('year').textContent = new Date().getFullYear();
`;

function readme(report, name) {
  return `# ${name} — starter

Generated by **webrecon** from a design blueprint of \`${report.target}\`.

This is **your own original project**, seeded with a design direction (colors,
type scale, spacing, layout skeleton). It contains none of the analysed site's
content or assets — add your own copy, images and brand.

## Run it

It's a static site — just open \`index.html\` in a browser, or serve it:

\`\`\`bash
npx serve .
# or: python3 -m http.server
\`\`\`

## Structure

- \`index.html\` — layout skeleton (header, hero, features, footer)
- \`css/tokens.css\` — design tokens as CSS variables (edit these to rebrand)
- \`css/styles.css\` — component styles wired to the tokens
- \`js/main.js\` — minimal interactivity

Rebrand by editing \`css/tokens.css\`. Everything keys off those variables.

---
_Scaffolded by webrecon — made by Meet Dave (https://meetdave.tech)_
`;
}

function scaffoldPackageJson(name) {
  return JSON.stringify({
    name: name.toLowerCase().replace(/[^a-z0-9-]/g, '-') + '-starter',
    version: '0.1.0', private: true,
    scripts: { dev: 'npx serve .', start: 'npx serve .' },
  }, null, 2) + '\n';
}

/** @param {object} report full webrecon report (needs .blueprint) */
function generateScaffold(report, outDir) {
  const bp = report.blueprint;
  if (!bp) throw new Error('scaffold needs a blueprint (run with --deep)');
  const name = brandName(report.target);
  fs.mkdirSync(path.join(outDir, 'css'), { recursive: true });
  fs.mkdirSync(path.join(outDir, 'js'), { recursive: true });
  const files = {
    'index.html': indexHtml(report, bp, name),
    'css/tokens.css': tokensCss(bp) + '\n',
    'css/styles.css': stylesCss(bp),
    'js/main.js': MAIN_JS,
    'README.md': readme(report, name),
    'package.json': scaffoldPackageJson(name),
  };
  for (const [rel, content] of Object.entries(files)) fs.writeFileSync(path.join(outDir, rel), content);
  return { outDir, name, files: Object.keys(files), entry: 'index.html' };
}

module.exports = { generateScaffold, brandName, stylesCss, indexHtml };
