'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { fetchResource } = require('./fetch');

// Recovers original source from source maps the site publishes. Minified JS
// often ships a `//# sourceMappingURL=...` pointer; when that map is publicly
// served and contains `sourcesContent`, the original (pre-build) files can be
// reconstructed verbatim. This is one of the highest-signal passive recon
// findings: it reveals how the app is really built — and, on your own site,
// warns you that you are shipping your source to the world.

const SM_PRAGMA = /\/\/[#@]\s*sourceMappingURL\s*=\s*(\S+)/g;

function findMapPointer(jsText) {
  let last = null;
  let m;
  SM_PRAGMA.lastIndex = 0;
  while ((m = SM_PRAGMA.exec(jsText)) !== null) last = m[1];
  return last; // the last pragma wins
}

function parseInlineMap(pointer) {
  const m = /^data:application\/json[^,]*;base64,(.+)$/i.exec(pointer);
  if (m) { try { return JSON.parse(Buffer.from(m[1], 'base64').toString('utf8')); } catch { return null; } }
  const m2 = /^data:application\/json[^,]*,(.+)$/i.exec(pointer);
  if (m2) { try { return JSON.parse(decodeURIComponent(m2[1])); } catch { return null; } }
  return null;
}

// Turn a source-map "source" name into a safe relative path inside outDir.
function safeRelPath(source) {
  let p = String(source)
    .replace(/^webpack:\/\//, '')
    .replace(/^[a-z]+:\/\//i, '')
    .replace(/^\/+/, '')
    .replace(/[?#].*$/, '');
  const parts = p.split('/').filter((seg) => seg && seg !== '.' && seg !== '..');
  if (!parts.length) parts.push('unnamed');
  // sanitise each segment
  return parts.map((s) => s.replace(/[^\w.@+-]/g, '_')).join(path.sep);
}

/**
 * @param {Array<{url:string, text:string}>} jsFiles  fetched JS (url + body)
 * @param {string|null} outDir  where to write reconstructed sources (null = don't write)
 */
async function reconstructSources(jsFiles, outDir) {
  const report = { maps: [], filesWritten: 0, sourcesFound: 0, outDir };
  if (outDir) fs.mkdirSync(outDir, { recursive: true });

  for (const js of jsFiles) {
    const pointer = findMapPointer(js.text);
    if (!pointer) continue;

    let map = parseInlineMap(pointer);
    let mapUrl = null;
    if (!map) {
      try { mapUrl = new URL(pointer, js.url).href; } catch { continue; }
      const res = await fetchResource(mapUrl, { accept: 'application/json' });
      if (res.error || res.statusCode !== 200) {
        report.maps.push({ js: js.url, mapUrl, accessible: false, status: res.statusCode });
        continue;
      }
      try { map = JSON.parse(res.text); } catch { continue; }
    }

    const sources = Array.isArray(map.sources) ? map.sources : [];
    const contents = Array.isArray(map.sourcesContent) ? map.sourcesContent : [];
    const entry = { js: js.url, mapUrl: mapUrl || '(inline)', accessible: true, sources: sources.length, withContent: 0, files: [] };

    for (let i = 0; i < sources.length; i++) {
      const content = contents[i];
      if (typeof content !== 'string') continue;
      entry.withContent++;
      report.sourcesFound++;
      const rel = safeRelPath(sources[i]);
      entry.files.push(rel);
      if (outDir) {
        const dest = path.join(outDir, rel);
        const destResolved = path.resolve(dest);
        if (!destResolved.startsWith(path.resolve(outDir) + path.sep) && destResolved !== path.resolve(outDir)) continue;
        fs.mkdirSync(path.dirname(dest), { recursive: true });
        fs.writeFileSync(dest, content);
        report.filesWritten++;
      }
    }
    report.maps.push(entry);
  }
  return report;
}

module.exports = { findMapPointer, reconstructSources, safeRelPath };
