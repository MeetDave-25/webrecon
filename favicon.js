'use strict';

const crypto = require('node:crypto');
const { fetchResource } = require('./fetch');

// Computes a favicon fingerprint. The MurmurHash3 (x86, 32-bit) of the
// base64-encoded favicon is the de-facto "favicon hash" used by Shodan/Censys
// to cluster hosts by the stack or product that ships that icon — a high-signal
// recon identifier (e.g. default admin-panel / framework favicons). Passive:
// it only fetches the icon the page points to, exactly as a browser would.

function mmh3_x86_32(data, seed = 0) {
  const c1 = 0xcc9e2d51, c2 = 0x1b873593;
  let h1 = seed | 0;
  const blocks = Math.floor(data.length / 4);
  for (let i = 0; i < blocks; i++) {
    let k1 = data.readUInt32LE(i * 4);
    k1 = Math.imul(k1, c1); k1 = (k1 << 15) | (k1 >>> 17); k1 = Math.imul(k1, c2);
    h1 ^= k1; h1 = (h1 << 13) | (h1 >>> 19); h1 = (Math.imul(h1, 5) + 0xe6546b64) | 0;
  }
  let k1 = 0;
  const tail = blocks * 4;
  switch (data.length & 3) {
    case 3: k1 ^= data[tail + 2] << 16; // falls through
    case 2: k1 ^= data[tail + 1] << 8;  // falls through
    case 1: k1 ^= data[tail];
      k1 = Math.imul(k1, c1); k1 = (k1 << 15) | (k1 >>> 17); k1 = Math.imul(k1, c2); h1 ^= k1;
  }
  h1 ^= data.length;
  h1 ^= h1 >>> 16; h1 = Math.imul(h1, 0x85ebca6b);
  h1 ^= h1 >>> 13; h1 = Math.imul(h1, 0xc2b2ae35); h1 ^= h1 >>> 16;
  return h1 | 0; // signed 32-bit, matching python mmh3.hash()
}

// Replicate python base64.encodebytes(): 76-char lines, trailing newline.
function encodeBytesPy(buf) {
  const b64 = buf.toString('base64');
  let out = '';
  for (let i = 0; i < b64.length; i += 76) out += b64.slice(i, i + 76) + '\n';
  return out;
}

function hashFaviconBuffer(buf) {
  const chunked = encodeBytesPy(buf);
  return mmh3_x86_32(Buffer.from(chunked, 'utf8'), 0);
}

function faviconUrlFrom(html, baseUrl) {
  const re = /<link\b[^>]*rel=["'][^"']*\bicon\b[^"']*["'][^>]*>/gi;
  let m, href = null;
  while ((m = re.exec(html)) !== null) {
    const h = /href=["']([^"']+)["']/i.exec(m[0]);
    if (h) { href = h[1]; break; }
  }
  try { return new URL(href || '/favicon.ico', baseUrl).href; } catch { return null; }
}

async function faviconFingerprint(html, baseUrl) {
  const url = faviconUrlFrom(html || '', baseUrl);
  if (!url) return null;
  const res = await fetchResource(url, { accept: 'image/*,*/*', maxBytes: 512 * 1024 });
  if (res.error || res.statusCode !== 200 || !res.body || !res.body.length) {
    return { url, available: false, status: res.statusCode };
  }
  const mmh3 = hashFaviconBuffer(res.body);
  return {
    url, available: true, bytes: res.body.length,
    mmh3,
    sha256: crypto.createHash('sha256').update(res.body).digest('hex'),
    shodan: `http.favicon.hash:${mmh3}`,
  };
}

module.exports = { mmh3_x86_32, hashFaviconBuffer, faviconUrlFrom, faviconFingerprint };
