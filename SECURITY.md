# Security

webrecon is a passive tool, but it still *fetches attacker-influenced URLs* and
*renders attacker-influenced data*, so it has its own attack surface. This file
records a self-audit of that surface, with reproducible proof and the fixes that
landed. Two issues were found and fixed; both have regression tests in the suite.

## Findings

### 1. SSRF via redirect / sub-resource (hosted API) — High — fixed

**Where:** `api/scan.js` + `fetch.js`.

**Problem:** the hosted `/api/scan` endpoint validated only the *first* host
(`assertPublicUrl`). Every fetch after that — HTTP redirects, and the script /
CSS / favicon / source-map / well-known sub-resource fetches — was unchecked. A
public, attacker-controlled page could therefore `302 Location:
http://169.254.169.254/...` (or any internal IP/host) and webrecon would follow
it and return the internal response. DNS-rebinding was also possible: the name
could pass the up-front check and then resolve to a private address at connect
time.

**Proof (before the fix):** a loopback "public" server that redirects to an
"internal" server holding a secret.

```
reached internal service : true
body webrecon got back   : "AWS_SECRET_ACCESS_KEY=super-secret-metadata-token"
redirect chain           : 302 -> 200
VULNERABLE: redirect was followed into the internal network.
```

**Fix:** a single choke point in `fetch.js`. A process-wide guard (installed by
the serverless handler, left off for the local CLI) enforces two layers on
*every* hop and *every* sub-resource:

- **`validateHost`** — re-checks the host of each hop before connecting and
  refuses `localhost`, `*.local`, `*.internal`, literal private IPs and
  non-`http(s)` schemes. Redirects to a different host are re-validated.
- **`safeLookup`** — a custom DNS `lookup` passed into Node's HTTP request that
  rejects the connection if the host resolves to a private address. Because it
  runs at *connect* time on every hop, it also defeats DNS-rebinding.

**Proof (after the fix):**

```
[layer 1] reached internal via redirect: false | blocked: true
[layer 2] safeLookup(127.0.0.1)         : SSRF blocked: 127.0.0.1 resolves to private 127.0.0.1
FIXED: both SSRF layers hold.
```

Regression tests: `test-api.js` → “ssrf: redirect + connect-time guard”.

### 2. DOM XSS in the relationship graph — High (hosted) — fixed

**Where:** `graph.js` (`renderGraphHtml`).

**Problem:** node labels, URLs, endpoints and hostnames come from the scanned
(untrusted) site. The hover tooltip assigned them to `tip.innerHTML` by raw
string concatenation, so a crafted endpoint such as
`/x"><img src=x onerror=...>` was parsed as HTML. On the hosted tool the graph is
served same-origin with the app, making this stored/reflected XSS against anyone
who views a scan of an attacker-controlled site. The page `<title>`/`<h1>` also
interpolated the origin without escaping.

**Proof (before the fix):** rendering the malicious node's tooltip injected a
live `<img>` element into the DOM.

```
injected <img> in DOM: true
VULNERABLE: untrusted node data is parsed as HTML in the tooltip.
```

**Fix:** a client-side `esc()` escaper routes all tooltip content through
`tipFor()`; the embedded graph JSON escapes `<` (and U+2028/U+2029) so no value
can close the `<script>` tag; and the server-side `escHtml()` escapes the origin
used in the page chrome.

**Proof (after the fix):**

```
onerror fired (window.__pwned): false
injected <img> in DOM        : false
safe: tooltip content was escaped.
```

Regression tests: `test-scaffold.js` → “relationship graph” (escaper present,
tooltip routed through `tipFor`, malicious origin/endpoint never emitted as live
markup).

## Design properties (not findings)

- **Passive only.** One GET per hop, TLS verification stays **on**, robots.txt is
  respected, no fuzzing / brute-force / injection / exploitation.
- **Exposure probe is CLI-only.** The `.git`/`.env`/backup-path check never runs
  on the hosted public endpoint.
- **Output is escaped.** `report.js` (`esc`) and `graph.js` (`esc`/`escHtml`)
  escape all scanned-site data before it reaches HTML.
- **Snapshot is gated** behind `--i-am-authorized`; path writes are
  traversal-checked (`safeRelPath`).

## Reporting

Found something? Open an issue describing the steps to reproduce. Please don't
run active tests against hosts you don't own or aren't authorised to test.
