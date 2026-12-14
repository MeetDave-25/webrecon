'use strict';

const dns = require('node:dns').promises;
const tls = require('node:tls');
const { fetchResource } = require('./fetch');

// Infrastructure intelligence from public records only:
//   • DNS  — A/AAAA/MX/NS/TXT/CNAME + reverse PTR (where the site is hosted).
//   • TLS  — the certificate the server presents: issuer, validity, and the
//            Subject Alternative Names, which often reveal sibling hostnames.
//   • crt.sh — Certificate Transparency logs: a public, append-only record of
//            every cert issued for a domain, which passively enumerates
//            subdomains without ever touching the target's own servers.
// All of this is information the domain already publishes about itself.

async function withTimeout(promise, ms, fallback) {
  let t;
  const timer = new Promise((res) => { t = setTimeout(() => res(fallback), ms); });
  try { return await Promise.race([promise, timer]); }
  finally { clearTimeout(t); }
}

async function safe(fn) { try { return await fn(); } catch { return null; } }

async function resolveDns(hostname) {
  if (require('node:net').isIP(hostname)) return { ip: hostname, records: {}, reverse: {} };
  const [a, aaaa, mx, ns, txt, cname] = await Promise.all([
    safe(() => dns.resolve4(hostname)),
    safe(() => dns.resolve6(hostname)),
    safe(() => dns.resolveMx(hostname)),
    safe(() => dns.resolveNs(hostname)),
    safe(() => dns.resolveTxt(hostname)),
    safe(() => dns.resolveCname(hostname)),
  ]);
  const reverse = {};
  for (const ip of (a || []).slice(0, 4)) {
    const ptr = await safe(() => dns.reverse(ip));
    if (ptr && ptr.length) reverse[ip] = ptr;
  }
  return {
    records: {
      A: a || [], AAAA: aaaa || [],
      MX: (mx || []).map((m) => `${m.priority} ${m.exchange}`),
      NS: ns || [], CNAME: cname || [],
      TXT: (txt || []).map((t) => t.join('')).slice(0, 20),
    },
    reverse,
  };
}

function san(cert) {
  if (!cert || !cert.subjectaltname) return [];
  return cert.subjectaltname.split(',').map((s) => s.trim().replace(/^DNS:/i, '')).filter(Boolean);
}

function tlsCertificate(hostname, port = 443) {
  return new Promise((resolve) => {
    let settled = false;
    const done = (v) => { if (!settled) { settled = true; resolve(v); } };
    const isIp = require('node:net').isIP(hostname) !== 0;
    const socket = tls.connect({ host: hostname, port, servername: isIp ? undefined : hostname, timeout: 8000, rejectUnauthorized: false }, () => {
      const cert = socket.getPeerCertificate(true) || {};
      const authorized = socket.authorized;
      const authError = socket.authorizationError ? String(socket.authorizationError) : null;
      const chain = [];
      let c = cert, guard = 0;
      while (c && c.subject && guard++ < 8) {
        chain.push({ subject: c.subject.CN || null, issuer: c.issuer ? (c.issuer.CN || c.issuer.O || null) : null });
        if (!c.issuerCertificate || c.issuerCertificate === c) break;
        c = c.issuerCertificate;
      }
      const validTo = cert.valid_to ? new Date(cert.valid_to) : null;
      const daysRemaining = validTo ? Math.round((validTo - Date.now()) / 86400000) : null;
      socket.end();
      done({
        authorized, authError,
        protocol: socket.getProtocol ? socket.getProtocol() : null,
        subject: cert.subject ? (cert.subject.CN || null) : null,
        issuer: cert.issuer ? (cert.issuer.O || cert.issuer.CN || null) : null,
        validFrom: cert.valid_from || null,
        validTo: cert.valid_to || null,
        daysRemaining,
        serialNumber: cert.serialNumber || null,
        fingerprint256: cert.fingerprint256 || null,
        san: san(cert),
        chain,
      });
    });
    socket.on('error', () => done(null));
    socket.on('timeout', () => { socket.destroy(); done(null); });
  });
}

// Certificate Transparency subdomain enumeration via crt.sh (public JSON API).
async function crtshSubdomains(domain, limit = 500) {
  const base = domain.replace(/^www\./, '');
  const url = `https://crt.sh/?q=${encodeURIComponent('%.' + base)}&output=json`;
  const res = await withTimeout(fetchResource(url, { accept: 'application/json', maxBytes: 8 * 1024 * 1024 }), 15000, null);
  if (!res || res.error || res.statusCode !== 200 || !res.text) return { available: false, domain: base, subdomains: [] };
  let rows;
  try { rows = JSON.parse(res.text); } catch { return { available: false, domain: base, subdomains: [] }; }
  const set = new Set();
  for (const row of rows) {
    const names = String(row.name_value || '').split(/\n/);
    for (let n of names) {
      n = n.trim().toLowerCase().replace(/^\*\./, '');
      if (n && n.endsWith(base) && !n.includes(' ')) set.add(n);
    }
    if (set.size > limit * 2) break;
  }
  return { available: true, domain: base, subdomains: [...set].sort().slice(0, limit), count: set.size };
}

async function gather(hostname, { subdomains = false } = {}) {
  const [dnsInfo, cert] = await Promise.all([
    withTimeout(resolveDns(hostname), 10000, { records: {}, reverse: {} }),
    withTimeout(tlsCertificate(hostname), 9000, null),
  ]);
  const out = { host: hostname, dns: dnsInfo, tls: cert };
  if (subdomains) out.certTransparency = await crtshSubdomains(hostname);
  return out;
}

module.exports = { resolveDns, tlsCertificate, crtshSubdomains, gather };
