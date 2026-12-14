'use strict';

// Harvests API/endpoint strings and other high-signal tokens from JavaScript
// the site serves. This is pure text analysis of delivered bundles — it finds
// the URLs the app *refers to*; it does not call them. Useful for mapping a
// site's backend surface and for spotting things that should not be in client
// code (keys, internal hosts).

const PATH_RE = /["'`](\/(?:api|graphql|gql|rest|rpc|v\d+|auth|oauth|login|logout|signup|register|admin|account|user|users|upload|download|payment|checkout|webhook|wp-json|_next\/data|\.netlify\/functions|functions)(?:\/[^"'`\s<>]{0,200})?)["'`]/gi;
const ABS_RE = /["'`](https?:\/\/[a-z0-9.-]+(?::\d+)?\/(?:api|graphql|v\d+|rest|rpc)\/[^"'`\s<>]{0,200})["'`]/gi;
const WS_RE = /["'`](wss?:\/\/[^"'`\s<>]{3,200})["'`]/gi;

// Conservative secret-ish patterns. Flagged for human review; never exfiltrated.
const SECRET_PATTERNS = [
  { name: 'Google API key', re: /AIza[0-9A-Za-z\-_]{35}/g },
  { name: 'AWS access key id', re: /AKIA[0-9A-Z]{16}/g },
  { name: 'Stripe live key', re: /sk_live_[0-9a-zA-Z]{24,}/g },
  { name: 'Stripe publishable key', re: /pk_live_[0-9a-zA-Z]{24,}/g },
  { name: 'Slack token', re: /xox[baprs]-[0-9A-Za-z-]{10,}/g },
  { name: 'GitHub token', re: /gh[pousr]_[0-9A-Za-z]{36,}/g },
  { name: 'JWT', re: /eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/g },
  { name: 'Private key block', re: /-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----/g },
];

function collect(re, text) {
  const set = new Set();
  let m;
  re.lastIndex = 0;
  while ((m = re.exec(text)) !== null) set.add(m[1] || m[0]);
  return set;
}

/**
 * @param {Array<{url:string, text:string}>} jsFiles
 * @param {Array<{url:string, html:string}>} [htmlPages]
 */
function harvestEndpoints(jsFiles, htmlPages = []) {
  const paths = new Set();
  const absolute = new Set();
  const websockets = new Set();
  const secrets = [];

  const scan = (text, origin) => {
    for (const p of collect(PATH_RE, text)) paths.add(p);
    for (const a of collect(ABS_RE, text)) absolute.add(a);
    for (const w of collect(WS_RE, text)) websockets.add(w);
    for (const { name, re } of SECRET_PATTERNS) {
      re.lastIndex = 0;
      let m;
      while ((m = re.exec(text)) !== null) {
        const sample = m[0];
        secrets.push({ type: name, where: origin, sample: sample.slice(0, 12) + '…(redacted)' });
        if (secrets.length > 50) break;
      }
    }
  };

  for (const js of jsFiles) scan(js.text || '', js.url);
  for (const pg of htmlPages) scan(pg.html || '', pg.url);

  return {
    paths: [...paths].sort(),
    absolute: [...absolute].sort(),
    websockets: [...websockets].sort(),
    secrets,
  };
}

module.exports = { harvestEndpoints, SECRET_PATTERNS };
