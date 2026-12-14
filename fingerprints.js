'use strict';

// Passive fingerprint database. Each entry is matched against the data a
// browser already receives: response headers, cookies, and the HTML/JS body.
// Nothing here probes or attacks — it only recognises patterns in what the
// server volunteered. Keep signatures conservative to avoid false positives.

/** @typedef {{ name:string, category:string,
 *   headers?:Record<string,RegExp>, cookies?:RegExp[],
 *   html?:RegExp[], script?:RegExp[], meta?:Record<string,RegExp>,
 *   version?:RegExp, implies?:string[] }} Signature */

/** @type {Signature[]} */
const SIGNATURES = [
  // ---- Servers / runtimes -------------------------------------------------
  { name: 'nginx', category: 'Web server', headers: { server: /nginx/i }, version: /nginx\/([\d.]+)/i },
  { name: 'Apache', category: 'Web server', headers: { server: /apache/i }, version: /Apache\/([\d.]+)/i },
  { name: 'Microsoft IIS', category: 'Web server', headers: { server: /IIS/i }, version: /IIS\/([\d.]+)/i },
  { name: 'LiteSpeed', category: 'Web server', headers: { server: /litespeed/i } },
  { name: 'Caddy', category: 'Web server', headers: { server: /caddy/i } },
  { name: 'Express', category: 'Backend framework', headers: { 'x-powered-by': /express/i } },
  { name: 'PHP', category: 'Language', headers: { 'x-powered-by': /php/i }, version: /PHP\/([\d.]+)/i },
  { name: 'ASP.NET', category: 'Backend framework', headers: { 'x-powered-by': /asp\.net/i, 'x-aspnet-version': /.+/ } },
  { name: 'Ruby on Rails', category: 'Backend framework', headers: { 'x-powered-by': /phusion passenger|mod_rails/i }, cookies: [/_session_id=/] },
  { name: 'Node.js', category: 'Runtime', headers: { 'x-powered-by': /express|next\.js/i } },

  // ---- CDNs / edge / proxies ---------------------------------------------
  { name: 'Cloudflare', category: 'CDN / edge', headers: { server: /cloudflare/i, 'cf-ray': /.+/ } },
  { name: 'Fastly', category: 'CDN / edge', headers: { 'x-served-by': /cache-.*-fastly|fastly/i, 'x-fastly-request-id': /.+/ } },
  { name: 'Amazon CloudFront', category: 'CDN / edge', headers: { via: /cloudfront/i, 'x-amz-cf-id': /.+/ } },
  { name: 'Akamai', category: 'CDN / edge', headers: { 'x-akamai-transformed': /.+/, server: /akamaighost/i } },
  { name: 'Vercel', category: 'Hosting / edge', headers: { server: /vercel/i, 'x-vercel-id': /.+/ } },
  { name: 'Netlify', category: 'Hosting / edge', headers: { server: /netlify/i, 'x-nf-request-id': /.+/ } },
  { name: 'GitHub Pages', category: 'Hosting', headers: { server: /github\.com|githubpages/i } },

  // ---- CMS ----------------------------------------------------------------
  { name: 'WordPress', category: 'CMS', html: [/\/wp-content\//i, /\/wp-includes\//i], meta: { generator: /WordPress/i }, version: /WordPress ([\d.]+)/i, implies: ['PHP', 'MySQL'] },
  { name: 'Drupal', category: 'CMS', headers: { 'x-generator': /drupal/i }, meta: { generator: /Drupal/i }, html: [/sites\/default\/files/i] },
  { name: 'Joomla', category: 'CMS', meta: { generator: /Joomla/i }, html: [/\/media\/jui\//i] },
  { name: 'Ghost', category: 'CMS', meta: { generator: /Ghost/i } },
  { name: 'Shopify', category: 'E-commerce', headers: { 'x-shopify-stage': /.+/, 'x-sorting-hat-shopid': /.+/ }, html: [/cdn\.shopify\.com/i] },
  { name: 'Wix', category: 'Website builder', headers: { 'x-wix-request-id': /.+/ }, html: [/static\.wixstatic\.com/i] },
  { name: 'Squarespace', category: 'Website builder', html: [/static1\.squarespace\.com/i] },
  { name: 'Webflow', category: 'Website builder', html: [/assets\.website-files\.com|\.webflow\./i], meta: { generator: /Webflow/i } },

  // ---- JS frameworks / build tooling -------------------------------------
  { name: 'React', category: 'JS framework', html: [/data-reactroot|data-reactid/i], script: [/react(?:-dom)?(?:\.production)?(?:\.min)?\.js/i] },
  { name: 'Next.js', category: 'JS framework', html: [/\/_next\/static\//i, /id="__next"/i], headers: { 'x-powered-by': /next\.js/i }, implies: ['React', 'Node.js'] },
  { name: 'Vue.js', category: 'JS framework', html: [/data-v-[0-9a-f]{8}/i, /id="app"[^>]*data-server-rendered/i], script: [/vue(?:\.runtime)?(?:\.global)?(?:\.prod)?(?:\.min)?\.js/i] },
  { name: 'Nuxt', category: 'JS framework', html: [/id="__nuxt"|__NUXT__/], implies: ['Vue.js'] },
  { name: 'Angular', category: 'JS framework', html: [/ng-version="([\d.]+)"/i, /ng-app=/i], version: /ng-version="([\d.]+)"/i },
  { name: 'Svelte / SvelteKit', category: 'JS framework', html: [/svelte-[0-9a-z]{6}/i, /__sveltekit_/i] },
  { name: 'Gatsby', category: 'JS framework', html: [/id="___gatsby"/i], implies: ['React'] },
  { name: 'Astro', category: 'JS framework', meta: { generator: /Astro/i }, html: [/astro-island|astro-slot/i] },
  { name: 'jQuery', category: 'JS library', script: [/jquery[.-]([\d.]+)?(?:\.min)?\.js/i], version: /jquery[.-]([\d.]+)(?:\.min)?\.js/i },
  { name: 'Alpine.js', category: 'JS library', html: [/\sx-data[=\s]/i], script: [/alpine(?:\.min)?\.js/i] },
  { name: 'HTMX', category: 'JS library', html: [/\shx-(get|post|target|swap)[=\s]/i] },
  { name: 'Three.js', category: 'JS library', script: [/three(?:\.module)?(?:\.min)?\.js/i] },
  { name: 'D3.js', category: 'JS library', script: [/d3(?:\.v\d)?(?:\.min)?\.js/i] },

  // ---- CSS / UI -----------------------------------------------------------
  { name: 'Tailwind CSS', category: 'CSS framework', html: [/class="[^"]*\b(?:flex|grid|text-\w+-\d{2,3}|bg-\w+-\d{2,3}|px-\d|py-\d)\b/] },
  { name: 'Bootstrap', category: 'CSS framework', html: [/class="[^"]*\b(?:container|row|col-(?:xs|sm|md|lg|xl)-\d+|navbar-(?:light|dark))\b/], script: [/bootstrap(?:\.bundle)?(?:\.min)?\.js/i] },
  { name: 'Font Awesome', category: 'Icons', html: [/class="[^"]*\bfa[srlbd]?\s+fa-/i, /font-?awesome/i] },
  { name: 'Google Fonts', category: 'Fonts', html: [/fonts\.googleapis\.com/i] },

  // ---- Backend-as-a-service / APIs ---------------------------------------
  { name: 'Supabase', category: 'Backend-as-a-service', html: [/supabase\.co|@supabase\//i], script: [/supabase/i] },
  { name: 'Firebase', category: 'Backend-as-a-service', html: [/firebaseio\.com|firebaseapp\.com|gstatic\.com\/firebasejs/i] },
  { name: 'Contentful', category: 'Headless CMS', html: [/cdn\.contentful\.com|images\.ctfassets\.net/i] },
  { name: 'Sanity', category: 'Headless CMS', html: [/\.sanity\.io|cdn\.sanity\.io/i] },

  // ---- Analytics / tags ---------------------------------------------------
  { name: 'Google Analytics', category: 'Analytics', html: [/google-analytics\.com\/(?:ga|analytics)\.js|gtag\('config'/i] },
  { name: 'Google Tag Manager', category: 'Tag manager', html: [/googletagmanager\.com\/gtm\.js/i] },
  { name: 'Segment', category: 'Analytics', html: [/cdn\.segment\.com\/analytics\.js/i] },
  { name: 'Plausible', category: 'Analytics', html: [/plausible\.io\/js/i] },
  { name: 'Hotjar', category: 'Analytics', html: [/static\.hotjar\.com/i] },
  { name: 'Sentry', category: 'Error tracking', html: [/sentry\.io|@sentry\//i] },

  // ---- Payments -----------------------------------------------------------
  { name: 'Stripe', category: 'Payments', html: [/js\.stripe\.com/i] },
  { name: 'PayPal', category: 'Payments', html: [/paypalobjects\.com|paypal\.com\/sdk/i] },
];

module.exports = { SIGNATURES };
