# Mirsad

**A source-available web security auditor that writes the report in Arabic.** Every finding says what it means in plain Arabic, what the real risk is, the exact fix for your stack, and one step to prove the fix worked.

[![ci](https://github.com/engineerahmedmansouri-cell/mirsad/actions/workflows/ci.yml/badge.svg)](https://github.com/engineerahmedmansouri-cell/mirsad/actions/workflows/ci.yml)

- Version 1.4.0, [ISNAD-1.0 licensed](https://github.com/engineerahmedmansouri-cell/isnad-license), zero dependencies, Node 20 or newer
- 130 tests passing, 110 checks (103 built in, 7 shipped as templates)
- See the report before installing anything: https://mirsad-demo-279331076.deed.page/

![A Mirsad report](docs/report.png)

## Known CVEs for the components it finds

When a scan reads a version (nginx 1.18.0, jQuery 3.4.0, WordPress 6.4), Mirsad asks the official NVD
database what it holds for that exact product and version, and the report gains a section listing each
CVE with its CVSS score, the component and version, the official advisory link, and the fix step.

- **NVD API 2.0, no key needed.** The free limit is 5 requests per 30 seconds, so queries are spaced,
  capped per scan, and duplicates are answered from memory.
- **A local cache** (`~/.cache/mirsad/nvd-products.json`) keeps every answer for seven days. A scan reads
  the cache first; if NVD is down or rate limiting, the last answer is used and the report says which date
  it came from. A component with no cached answer is reported as "no data", never as clean.
- **Only the product and version leave the machine.** The target, the host name and anything about the
  site are never sent.
- `--no-cve-live` turns the lookup off; `--cve-max-queries N` lowers the cap.

## The problem it solves

Every scanner produces the same output: a list in English, and every line says a header is missing. The site owner reads the list, does not know what it means or what to do next, and closes the tab.

Mirsad starts where the other tools stop. Each finding carries four things:

1. **What it means**, in Arabic, without jargon.
2. **The risk**, meaning what actually happens if someone uses it.
3. **The fix**, ready to copy, for nginx, Apache, Vercel, Netlify, Cloudflare, or application code.
4. **How to verify**, one command or one browser step.

That fix layer is the reason the tool exists. The check list is the easy part.

## Run it

```bash
git clone https://github.com/engineerahmedmansouri-cell/mirsad && cd mirsad
node bin/mirsad.js scan https://example.com --html report.html
open report.html   # Linux: xdg-open report.html — Windows: start report.html
```

The report is one self-contained HTML file with no JavaScript and no external assets, so it can be emailed to a client as-is.

More commands:

```bash
# HTML and JSON in one run
node bin/mirsad.js scan example.com --html report.html --json report.json

# CI gate: exit code 1 when anything high or above is found
node bin/mirsad.js scan https://example.com --fail-on high --sarif results.sarif

# Spreadsheet for whoever wants one
node bin/mirsad.js scan https://example.com --csv report.csv

# Headers and certificate only
node bin/mirsad.js scan https://example.com --only headers,tls,cookies

# What can this thing check?
node bin/mirsad.js checks
```

## What it checks

| Group | Covered |
| --- | --- |
| `headers` | CSP (policy quality, not just presence, whether in a header or a meta tag), HSTS, framing protection, nosniff, Referrer-Policy, Permissions-Policy, COOP, HTTP to HTTPS redirect |
| `tls` | Certificate validity and expiry, TLS 1.0/1.1, weak cipher suites, protocol posture |
| `cookies` | Secure, HttpOnly, SameSite, long lifetimes |
| `paths` | `.git`, `.env`, `.svn`, backups, source maps, directory listing, phpinfo, debug endpoints, security.txt |
| `discovery` | A built-in path list of more than 200 entries, compared against the site's real 404 page, plus admin-panel hints in public JavaScript |
| `ports` | 21 common ports, one TCP connect each |
| `data` | Anonymous read through the public key the site itself ships: each table is asked for its row count only, no session, no rows downloaded |
| `secrets` | AWS, Google, Stripe, Supabase, OpenAI, Anthropic, GitHub and Slack keys, private keys, and high-entropy strings, all masked in the report |
| `cors` | Origin reflection, `null` origin acceptance, wildcard with credentials |
| `info` | Server and framework versions, verbose error messages |
| `assets` | Mixed content, forms posting over http, third-party scripts without SRI |
| `email` | SPF, DMARC, DKIM, DNSSEC |
| `wordpress` | User enumeration, readme.html, XML-RPC, REST API |
| `cve` | Detected versions matched against a curated CVE library |
| `crawl` | Up to 10 pages, forms and parameters mapped, and the review questions a human has to answer |
| `related` | Related hostnames from certificate transparency and public DNS, passive only, no guessing |
| `active` | Injection detection, off by default, requires explicit authorisation |

## Mapped to the standards, not to a feature list

`docs/owasp-coverage.md` maps all 104 OWASP WSTG v4.2 tests and the ASVS 4.0.3 chapters. Each entry is covered, partially covered with the gap named, not covered with the reason, or out of scope with the reason. Current state: 20 covered, 27 partial, 18 not covered, 39 out of scope.

```bash
node bin/mirsad.js coverage
```

The map is generated from `docs/coverage.json` by `npm run coverage`, and CI fails when a new check is added without being mapped, so the map cannot rot silently. Anything behind a login, anything that modifies data, and anything that needs server access is named in the table with its reason instead of being quietly missing.

## Templates are the point

Checks are not hardcoded. Every check is a JSON file in `templates/`, so adding one is writing a file:

```json
{
  "id": "template.my-check",
  "title": "Exposed configuration file",
  "category": "paths",
  "severity": "medium",
  "request": { "method": "GET", "path": "/config.json" },
  "match": { "status": [200], "bodyContains": ["\"apiKey\""], "bodyNotContains": ["<html"] },
  "explain": "What the problem is, in Arabic.",
  "risk": "What it costs if someone uses it.",
  "fix": { "nginx": "deny all;", "app": "Delete the file." },
  "verify": "How to confirm the fix."
}
```

The engine refuses any template with an absolute URL to another host, `..`, POST, a regular expression, a short explanation, or an unknown key. Templates come from outside the repository, and a regular expression from an outside source is an easy way to hang the tool on an attacker's page. The rules are in `templates/README.md`.

## The CVE library

`cve/library.json` is generated, not typed. `scripts/sync-cve.mjs` pulls every entry from the NVD API v2 (severity, version ranges, references), marks what is in CISA KEV, and merges it with the Arabic explanation in `cve/watchlist.json`.

```bash
node scripts/sync-cve.mjs
NVD_API_KEY=xxx node scripts/sync-cve.mjs    # faster; NVD allows 5 requests per 30s without a key
node bin/mirsad.js cve CVE-2021-41773        # one CVE, directly
```

The library is curated and growing, not an attempt to cover every CVE. It covers what a small site actually runs: WordPress and some plugins, PHP, Apache, nginx, jQuery, Bootstrap, lodash, Moment. A version is only matched when it was actually read from the site. If a site hides its version, nothing is matched, which beats guessing and reporting a vulnerability that is not there.

## Accuracy before coverage

Before release the scanner ran against 16 targets (11 public sites and 5 local copies whose behaviour I know exactly) and every finding was checked by hand. Findings went from 288 to 165, and 47 false positives were removed, all by narrowing checks rather than lowering severities. The current state is **no known false positives across those 16 audited targets**. That is not a general accuracy guarantee: a new target can still surprise it. The full audit and the harness that repeats it are in `docs/false-positive-audit.md` and `scripts/audit-false-positives.mjs`.

## Hardened by design

A security tool gets read by security people, so the code has to hold up:

- The target is validated and normalised before any request: http/https only, no credentials in the URL, no control characters.
- Private and loopback ranges are blocked by default, resolved before the request. `--allow-private` is the override.
- Byte and time caps on every request, so a slow server cannot drown the tool.
- Redirects are followed on the same host only, three hops maximum.
- A request rate limiter (4 per second by default) and a cap on concurrency.
- `robots.txt` is respected for path checks, crawling and templates, and the report says when a path was skipped for that reason.
- Secrets are never written whole: the report shows the first four and last four characters.
- The report contains no JavaScript, every value from the site is escaped before it reaches the HTML, and bidi control characters are stripped.
- No third-party dependencies, so there is no supply chain to compromise.

## The browser demo is not a scanning service

`web/` is a single static page. The first thing on it is a complete pre-generated report for a bundled fixture site, built by `npm run build:demo`, so a first visit shows a real report in a second with no network request. Any live check runs in the visitor's browser after they confirm they own the site: public DNS questions and one HTTPS request. There is no server-side fetching, no storage, no logging, and no transmission of the target or the results. The active module is not built into that page at all.

## What it deliberately leaves to others

Full exploitation and payload libraries (Metasploit, sqlmap), deep port and service fingerprinting (nmap), full interactive dynamic scanning (ZAP, Burp in attack mode), a huge vulnerability database, source code analysis, and anything that hides your traffic. It is a first-pass auditor for people who own the site, not an attack platform.

## Authorised use only

Run it against sites you own or have written permission to test. The tool prints that warning on every run, and the active module refuses to start without `--active --authorized-for <host>` naming the target. Before it does anything it prints what it will do and waits for confirmation, and it never uses UNION, stacked queries, data extraction, writes, or anything that changes state.

## Contributing

Read `CONTRIBUTING.md`. For vulnerabilities in Mirsad itself, read `SECURITY.md`.

[ISNAD-1.0 licensed](https://github.com/engineerahmedmansouri-cell/isnad-license). Use it, change it, ship it, no warranty.

---

## العربية

النسخة العربية الكاملة في [README.ar.md](README.ar.md).
