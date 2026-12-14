# webrecon

> Made by **[Meet Dave](https://meetdave.tech)** · [meetdave.tech](https://meetdave.tech)

A **passive** website reconnaissance and site-reverse-engineering toolkit. Give
it a URL and it tells you, start to end, how a site is built, where its source
and data live, and where its security gaps are — using only what the server
already sends to a browser. Zero dependencies, Node.js ≥ 18.

```
node index.js https://example.com                         # quick single-page
node index.js https://example.com --deep --out ./report   # full site report
```

## What it finds

**🧠 Recon Intelligence (the reasoning layer)** — the part that sets webrecon
apart. Every other feature *gathers* facts; this one *thinks* about them. It
correlates individually-mild signals into higher-order conclusions the way an
analyst does — then ranks them by **impact × confidence** and explains each with
an **evidence chain** and a fix. It does **no extra requests and no attacks** —
pure inference over what was already gathered, so it's deterministic and
testable. It produces:
- an **Exposure Index (0–100)** and grade — one number for the whole site;
- an **inferred architecture** paragraph (rendering model, framework, hosting,
  CDN/WAF, API style, data/payment services) with a confidence;
- ranked **"weakest links"** — e.g. *recovered source maps + a hardcoded API
  base + weak CORS ⇒ your private API is reconstructable* — each with evidence,
  impact and a recommendation;
- a **Reconstructability score** — how rebuildable an original site in the same
  style/architecture is from the public artifacts (design system, routes,
  structure). *A measure, not a licence to copy anyone's content or brand.*

**How it's built** — web server, language/runtime, CMS, JS frameworks, UI/CSS
libraries, hosting/CDN, analytics, payments — with confidence and versions.

**Where its source & data come from**
- Every script, stylesheet, image and third-party origin across the whole site.
- **API / endpoints** harvested from the actual JS bundles (`/api/...`,
  `/graphql`, websockets, absolute API URLs).
- **Original source reconstruction** from publicly-served source maps
  (`--extract-sources` writes the recovered pre-build tree to disk).
- **Possible secrets** accidentally shipped in client code (API keys, tokens,
  JWTs, private keys) — flagged and **redacted**, never exfiltrated.
- `robots.txt`, XML sitemaps (incl. sitemap-index), and well-known files.

**Security posture** — graded **A–F** from the response: HTTPS/HSTS, CSP,
clickjacking, MIME-sniffing, Referrer/Permissions policy, cookie flags, CORS,
version disclosure, mixed content — each with a concrete fix. In `--deep` mode
every crawled page gets its own grade.

**Version risks** — flags detected tech **versions** that are end-of-life or
carry well-known CVEs (e.g. jQuery < 3.5, Bootstrap < 4.3.1, Lodash < 4.17.21,
AngularJS 1.x, EOL PHP) with upgrade advice. Offline heuristic — a hint to
investigate, not a scan.

**Favicon fingerprint** — the MurmurHash3 (`mmh3`) of the site's favicon, the
same identifier **Shodan/Censys** use to cluster hosts by stack/product. The
report prints a ready-to-use `http.favicon.hash:<n>` pivot.

**Page metadata** — title, description, canonical, lang, viewport, Open Graph,
Twitter cards, and schema.org structured-data types.

**Response headers** — the full raw header set, for manual inspection.

**Network & infrastructure** — DNS records (A/AAAA/MX/NS/TXT/CNAME) + reverse
PTR (where it's hosted), the server's **TLS certificate** (issuer, expiry,
SHA-256 fingerprint, and the **Subject Alternative Names** that reveal sibling
hostnames), and **subdomain discovery** from **crt.sh** Certificate Transparency
logs (`--subdomains`) — a passive map of the target's wider footprint.

**Build Blueprint** — distills the CSS into a reusable **design system**: colour
palette (brand vs neutral), font stacks, type scale, spacing, radius, shadows,
breakpoints, plus a **layout & component inventory**. With `--out` it writes a
`blueprint/` folder: **`tokens.css`** (CSS variables), **`tokens.json`**, and a
step-by-step **`BUILD.md`** — a clean-room recipe to build *your own original*
site in that style (design facts, not the original's content/assets).

**Offline snapshot** (`--snapshot <dir> --i-am-authorized`) — downloads pages +
same-origin assets and rewrites references so the copy opens offline. For
**backups / migration of sites you own or are authorised to mirror** — gated
behind an explicit authorization flag. Not for republishing others' sites.

**One-click scaffold** (`--scaffold <dir>`) — turns the Build Blueprint into a
**real, runnable starter project**: a clean static site (no build step, opens
straight in a browser) wired to the extracted `tokens.css` and the observed
layout skeleton, with placeholder content. Go from recon → a running project you
own in one command. Clean-room: your structure + a design direction, none of the
analysed site's content.

**Relationship graph** — every deep scan also writes an interactive
**`graph.html`**: a self-contained, zero-dependency force-directed map of the
site with the origin at the centre and its **pages, API endpoints, third-party
hosts and subdomains** fanning out under labelled hubs. Drag nodes, scroll to
zoom, pan the canvas, and hover any node for its URL / status / grade. On the
hosted tool it's the **relationship graph 🕸️** button (and `&format=graph` on
the API). See the whole attack/trust surface at a glance.

**Change-watch** (`--diff <baseline.json>`) — compares the current scan against a
saved report and surfaces **what changed**: tech, versions, endpoints,
subdomains, TLS cert (issuer/expiry/SANs), security grade, headers, and new
exposures. Save a baseline with `--json baseline.json`, then diff against it on a
schedule (cron / CI) to monitor your own sites for drift.

**GitHub Action** — a drop-in [`.github/workflows/webrecon.yml`](.github/workflows/webrecon.yml)
runs change-watch on a schedule and **opens/comments a GitHub issue when your
site changes**. Set a repo variable `WEBRECON_TARGET=https://your-site.com`
(Settings → Secrets and variables → Actions → Variables) and it's live: the first
run records a baseline (`.webrecon/baseline.json`), later runs report diffs.
Own-site / authorised use only.

**Exposure check** (`--check-exposure`, off by default) — probes a small, fixed
set of commonly-misconfigured sensitive paths (`/.git/config`, `/.env`,
`/.DS_Store`, backup files, …) and reports any that are publicly served. This is
a defensive audit control — the same check a hosting/CI linter runs against your
own deploy — **authorised / own-site use only**.

## Output

- Terminal summary (always).
- `--json <file|->` machine-readable JSON.
- `--out <dir>` writes a self-contained **`report.html`** (works offline),
  **`report.md`**, **`report.json`**, an interactive **`graph.html`** (+
  **`graph.json`**), a **`blueprint/`** folder, and — with `--extract-sources` —
  a **`sources/`** tree of recovered original files.

## Usage

```
node index.js <url> [options]

  --deep, --crawl        Crawl the whole origin and build a full report.
  --out, -o <dir>        Write report.html/.md/.json + graph.html (+ sources). Implies --deep.
  --max-pages <n>        Max pages to crawl (default 50).
  --max-depth <n>        Max link depth (default 3).
  --extract-sources      Reconstruct original source from exposed .map files.
  --check-exposure       Probe common misconfig paths. Authorised use only.
  --subdomains           Enumerate subdomains from crt.sh Certificate Transparency logs.
  --snapshot <dir>       Download an offline copy (pages + assets). Needs --i-am-authorized.
  --i-am-authorized      Confirm you own / may mirror the target (required for --snapshot).
  --scaffold <dir>       Generate a runnable starter project from the design blueprint.
  --diff <report.json>   Compare this scan against a saved baseline (change-watch).
  --delay <ms>           Delay between requests (default: robots crawl-delay or 150ms).
  --json <file|->        Also emit JSON (- = stdout).
  --no-color             Disable ANSI colour.
  -h, --help
```

```bash
node index.js https://example.com --deep --extract-sources --check-exposure --out ./report
```

## Web version (hosted UI)

Besides the CLI, the repo ships a browser front-end so you can analyze a site
from your phone or laptop with no terminal:

- `index.html` — the UI (type a URL → see the report).
- `api/scan.js` — a serverless function that runs the engine and returns JSON
  (or a full HTML report with `&format=html`).
- `vercel.json` — function config (60s max duration).

**Deploy to Vercel** (zero config): import the repo at
[vercel.com/new](https://vercel.com/new). Vercel serves `index.html` at `/` and
`api/scan.js` at `/api/scan`. No build step, no dependencies.

> webrecon is a **command-line tool first**. Deploying the raw repo without this
> web layer will just show source files — the UI (`index.html` + `api/`) is what
> makes it usable in a browser.

API: `GET /api/scan?url=<site>&deep=1&format=html`

The hosted UI **crawls the whole site by default** (tick *Quick scan* for a
single page). It walks up to ~40 pages within a ~35s time budget and aggregates
tech, endpoints, source maps, design tokens and security across every page; big
sites return everything gathered so far (flagged as partial) instead of timing
out. For an uncapped crawl of a large site, use the CLI
(`node index.js <url> --deep --max-pages 500`).

Hosted-safety notes: the API **refuses internal/private hosts** (SSRF guard) and
**omits the `--check-exposure` probe** (that stays CLI-only). Still fully passive.

The SSRF guard runs on **every hop and every sub-resource**, not just the first
URL: redirects, scripts, CSS, favicons, source maps and well-known files are all
re-validated, and a custom connect-time DNS lookup rejects any name that resolves
to a private address (defeating redirect-bypass and DNS-rebinding). The
interactive `graph.html` escapes all scanned-site data (node labels, URLs,
hostnames) before it reaches the DOM, so a crafted target can't inject markup
into the viewer's page. See [`SECURITY.md`](SECURITY.md) for the audit, PoCs and
regression tests.

## Scope & ethics

webrecon is **read-only and passive**. It issues GET requests to published
resources, follows redirects, honours a timeout and body cap, keeps TLS
verification on, identifies itself in the User-Agent, **obeys `robots.txt`** and
the declared crawl-delay, and stays on the starting origin. It performs **no**
port scanning, directory brute-forcing with wordlists, fuzzing, injection,
authenticated probing, or exploitation.

> Use it only on sites **you own** or are **explicitly authorised** to assess.
> Unauthorised scanning or access of third-party systems may be illegal.

It deliberately stops where "analysis" becomes "attack". To confirm actual
exploitable vulnerabilities (SQLi, XSS, auth bypass), use a dedicated tool such
as OWASP ZAP or Burp Suite **within an authorised engagement**.

### "Can it copy a whole website 1:1?"

webrecon tells you *how* a site is built — stack, structure, assets, endpoints,
and (where source maps are exposed) real source. That's ideal for **auditing or
migrating your own site**, or for **learning techniques to build your own
original site**. It is **not** a tool for cloning someone else's site to
republish as your own: a site's design, copy, images, and code are protected by
copyright/trademark, and reproducing them 1:1 is infringement regardless of the
tool used. Learn from sites; don't duplicate them.

## Architecture

| File | Responsibility |
|------|----------------|
| `fetch.js` | GET with redirects, TLS/cookies/body, concurrency pool. |
| `robots.js` | Parse `robots.txt` + XML sitemaps (with index expansion). |
| `crawler.js` | Same-origin BFS crawl, robots-aware, polite. |
| `fingerprints.js` / `detect.js` | Passive signature DB + matcher. |
| `extract.js` | Per-page source/data map (scripts, endpoints, forms, maps). |
| `sourcemaps.js` | Recover original source from exposed `.map` files. |
| `endpoints.js` | Harvest API endpoints + possible secrets from JS. |
| `vulnhints.js` | Flag EOL / known-vulnerable tech versions. |
| `favicon.js` | Favicon fingerprint (mmh3, Shodan-style). |
| `netintel.js` | DNS/PTR, TLS certificate, crt.sh subdomain discovery. |
| `blueprint.js` | Design-token extraction + BUILD.md / tokens.css generator. |
| `snapshot.js` | Authorized offline site downloader (pages + assets). |
| `scaffold.js` | Blueprint → runnable static starter project. |
| `diff.js` | Change-watch: diff two reports (tech/endpoints/cert/subs/…). |
| `wellknown.js` | Well-known files + optional exposure check. |
| `security.js` | Grade headers/cookies/TLS/CORS into findings + score. |
| `intel.js` | Recon Intelligence: correlate signals → ranked insights, Exposure Index, architecture, reconstructability. |
| `report.js` | Render Markdown + self-contained HTML. |
| `graph.js` | Interactive force-directed relationship graph (self-contained HTML). |
| `index.js` | CLI + orchestration (single / deep). |

Extend detection via `SIGNATURES` in `fingerprints.js`; add checks in
`analyzeSecurity()` in `security.js`.

## Tests

```bash
npm test     # 6 suites, end-to-end against local fixture servers; no external network
```

Covers the engine, the serverless layer (incl. SSRF guard), net intelligence,
the blueprint/scaffold, the graph + change-watch, and the Recon Intelligence
correlation/ranking.

## License

MIT — see `LICENSE`.

---

Made by **[Meet Dave](https://meetdave.tech)** — [meetdave.tech](https://meetdave.tech)
