'use strict';

const http = require('node:http');
const https = require('node:https');

// A deliberately plain HTTP(S) client. One GET per hop, redirects followed up
// to a limit, each hop recorded. Exposes raw headers, Set-Cookie lines, body
// (as Buffer + decoded text), and — for HTTPS — the peer certificate and
// negotiated protocol. It identifies itself honestly, respects a timeout, caps
// body size, keeps certificate validation ON, and never retries, crawls,
// authenticates, or sends anything beyond a standard GET.

const USER_AGENT = 'webrecon/2.0 (+passive site analyzer; GET only)';
const MAX_REDIRECTS = 5;
const DEFAULT_TIMEOUT = 15000;
const DEFAULT_MAX_BYTES = 8 * 1024 * 1024;

// Optional process-wide SSRF guard. The hosted serverless entry installs one so
// that EVERY fetch — pages, redirects, scripts, CSS, favicons, source maps,
// well-known files — is forced through it, without each module having to opt in.
// Left unset for the local CLI, where scanning an internal/own host is allowed.
//   guard.validateHost(urlObj)  -> throw to reject a hop before connecting
//   guard.lookup(host, opts, cb) -> custom DNS that rejects private addresses
let ssrfGuard = null;
function setSsrfGuard(g) { ssrfGuard = g; }

function requestOnce(urlStr, opts = {}) {
  const url = new URL(urlStr);
  const mod = url.protocol === 'https:' ? https : http;
  const timeout = opts.timeout || DEFAULT_TIMEOUT;
  const maxBytes = opts.maxBytes || DEFAULT_MAX_BYTES;
  return new Promise((resolve, reject) => {
    const req = mod.request(
      url,
      {
        method: 'GET',
        headers: {
          'user-agent': USER_AGENT,
          accept: opts.accept || 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
          'accept-language': 'en-US,en;q=0.9',
        },
        timeout,
        // Optional SSRF guard: a custom DNS lookup that rejects the connection
        // at resolve time if the host maps to a private/internal address. This
        // runs for every hop (including redirects), closing DNS-rebinding too.
        ...(() => { const lu = opts.lookup || (ssrfGuard && ssrfGuard.lookup); return lu ? { lookup: lu } : {}; })(),
      },
      (res) => {
        const chunks = [];
        let bytes = 0;
        let truncated = false;
        res.on('data', (d) => {
          bytes += d.length;
          if (bytes <= maxBytes) chunks.push(d);
          else if (!truncated) { truncated = true; res.destroy(); }
        });
        res.on('end', () => finish());
        res.on('close', () => finish());
        let done = false;
        function finish() {
          if (done) return;
          done = true;
          let tls = null;
          const sock = res.socket;
          if (url.protocol === 'https:' && sock && typeof sock.getPeerCertificate === 'function') {
            const cert = sock.getPeerCertificate(false) || {};
            tls = {
              protocol: sock.getProtocol ? sock.getProtocol() : null,
              cipher: sock.getCipher ? sock.getCipher() : null,
              subject: cert.subject || null,
              issuer: cert.issuer || null,
              validFrom: cert.valid_from || null,
              validTo: cert.valid_to || null,
              subjectAltName: cert.subjectaltname || null,
            };
          }
          const body = Buffer.concat(chunks);
          resolve({
            statusCode: res.statusCode,
            headers: res.headers,
            setCookies: res.headers['set-cookie'] || [],
            body,
            text: body.toString('utf8'),
            contentType: res.headers['content-type'] || '',
            bytes,
            truncated,
            tls,
            finalUrl: url.href,
          });
        }
      }
    );
    req.on('timeout', () => req.destroy(new Error(`timeout after ${timeout}ms`)));
    req.on('error', reject);
    req.end();
  });
}

async function fetchWithRedirects(startUrl, opts = {}) {
  const hops = [];
  let current = startUrl;
  const validateHost = opts.validateHost || (ssrfGuard && ssrfGuard.validateHost);
  for (let i = 0; i <= MAX_REDIRECTS; i++) {
    // Re-validate every hop's host. Without this, a public page could 302 the
    // fetcher into localhost / cloud-metadata / a private network (SSRF).
    if (validateHost) await validateHost(new URL(current));
    const res = await requestOnce(current, opts);
    hops.push({ url: current, status: res.statusCode, location: res.headers.location || null });
    if (res.statusCode >= 300 && res.statusCode < 400 && res.headers.location) {
      const next = new URL(res.headers.location, current);
      if (next.protocol !== 'http:' && next.protocol !== 'https:') {
        throw new Error(`refusing redirect to non-http(s) scheme: ${next.protocol}`);
      }
      if (next.href === current) break;
      current = next.href;
      continue;
    }
    return { ...res, hops };
  }
  throw new Error(`too many redirects (>${MAX_REDIRECTS})`);
}

/** Single resource GET (redirects followed). Never throws — returns an error marker. */
async function fetchResource(urlStr, opts = {}) {
  try {
    return await fetchWithRedirects(urlStr, opts);
  } catch (err) {
    return { error: err.message, finalUrl: urlStr, statusCode: 0, headers: {}, setCookies: [], body: Buffer.alloc(0), text: '', contentType: '' };
  }
}

/** Run async task(fn) over items with bounded concurrency and an optional delay between starts. */
async function pool(items, limit, delayMs, worker) {
  const results = new Array(items.length);
  let idx = 0;
  async function run() {
    while (idx < items.length) {
      const i = idx++;
      if (delayMs) await new Promise((r) => setTimeout(r, delayMs));
      try { results[i] = await worker(items[i], i); }
      catch (e) { results[i] = { error: e.message }; }
    }
  }
  await Promise.all(Array.from({ length: Math.min(limit, items.length) }, run));
  return results;
}

module.exports = { fetchWithRedirects, fetchResource, pool, USER_AGENT, setSsrfGuard };
