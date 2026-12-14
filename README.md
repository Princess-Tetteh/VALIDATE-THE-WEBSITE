<div align="center">

# verdikt

**Know if a website is a scam — before you trust it.**

Paste any URL. Verdikt runs 31 checks across TLS, domain age, DNS blocklists, phishing feeds,
page copy, forms, payments and hosting — emitting 60+ weighted signals — then explains what it found and what it could not verify.

Open source · MIT · Next.js 16 · 31 checks · 60+ signals · zero keys required to start

[Quick start](#quick-start) · [API](#api) · [How scoring works](#how-scoring-works) · [API keys](#api-keys) · [Self-host](#self-host)

</div>

---

## What it does

- **Transport & TLS** — certificate validity, issuer, hostname coverage, expiry, self-signed, incomplete chains, HTTPS enforcement, redirect chain downgrades.
- **Domain & registration** — RDAP/WHOIS age, expiry, registry holds, registrar, brand impersonation & typosquatting, high-abuse TLDs, hyphen/digit stuffing, IDN/punycode, raw-IP literals, URL shorteners, DNS providers, CAA, SPF/DMARC.
- **Reputation** — Google Safe Browsing & Web Risk, VirusTotal, URLScan.io, URLhaus, OpenPhish, PhishTank, AbuseIPDB, IPQualityScore, URLVoid, urlquery, ScamAdviser, Spamhaus DBL/ZRD, SURBL, CryptoScamDB, Internet Archive history.
- **Page content** — scam-language patterns (guaranteed profits, prize bait, urgency, seed-phrase requests), credential/payment forms posted off-domain, CVV collection, thin content, placeholders, stale copyright, noindex, free-builder subdomains, contact & legal identity checks.
- **Infrastructure** — security headers (HSTS, CSP, clickjacking, cookie flags), mixed content, abandoned analytics, third-party scripts, hosting ASN/geo, parked-domain fingerprints, response status.
- **Commerce** — crypto wallet addresses (cross-checked in CryptoScamDB), irreversible payment rails, payment gateway detection, refund/terms policy, scarcity pressure, "official outlet" claims on non-official domains.

Every finding is a **signal** with a weight and the raw **evidence** behind it. Nothing is hidden.

## Screens — what you get

| Surface     | What it shows                                                                     |
| ----------- | --------------------------------------------------------------------------------- |
| `/`         | Landing page: live scanner, methodology, the full check catalog, provider status. |
| `/scan`     | Dedicated scanner. Deep-link with `?url=example.com`.                             |
| `/r/[id]`   | Shareable report (requires `DATABASE_URL`; demo ids work without).                |
| `/keys`     | Exactly which API keys unlock what — and what works with none.                    |
| `/docs`     | API reference, self-host guide, scoring math, verdict bands, privacy.             |
| `/api/scan` | `POST`/`GET` JSON scan endpoint.                                                  |

## Quick start

```bash
git clone https://github.com/Princess-Tetteh/VALIDATE-THE-WEBSITE.git
cd VALIDATE-THE-WEBSITE
npm install
cp .env.example .env.local     # optional — everything runs without it
npm run dev                     # http://localhost:3000
```

Production:

```bash
npm run build && npm start
```

Quality gate (all four must pass):

```bash
npm run check    # lint + typecheck + tests
```

CLI scan from the checkout (uses the engine directly via tsx — path aliases included):

```bash
npx tsx --tsconfig tsconfig.json scripts/scan.mjs example.com
npx tsx --tsconfig tsconfig.json scripts/scan.mjs example.com --json
```

## API

One JSON endpoint does everything.

```bash
# GET
curl "http://localhost:3000/api/scan?target=example.com"

# POST
curl -s http://localhost:3000/api/scan \
  -H "content-type: application/json" \
  -d '{"target":"example.com"}'
```

Response (trimmed):

```jsonc
{
  "ok": true,
  "report": {
    "id": "uuid",
    "target": "https://example.com/",
    "verdict": { "grade": "A", "label": "Low risk", "score": 92, "band": "safe" },
    "categories": [
      { "category": "reputation", "score": 96, "weight": 0.3, "checksRun": 9, "risk": 0 },
    ],
    "checks": [
      { "id": "transport.tls.certificate", "status": "ok", "risk": 0, "signals": [/* … */] },
    ],
    "topRisks": [/* highest-weight positive signals with evidence */],
    "highlights": [/* strongest reassuring signals */],
    "intel": { "provider": "virustotal", "available": true, "malicious": 0, "harmless": 60 },
    "meta": { "engineVersion": "1.0.0", "mode": "live", "keys": [/* booleans only */] },
  },
}
```

| Method       | Path              | Purpose                                                                                  |
| ------------ | ----------------- | ---------------------------------------------------------------------------------------- |
| `POST`/`GET` | `/api/scan`       | Run a scan. `demo: true` / `&demo=1` returns a deterministic sample report (no network). |
| `GET`        | `/api/report/:id` | Fetch a stored report (needs `DATABASE_URL`).                                            |
| `GET`        | `/api/history`    | Recent scans (needs `DATABASE_URL`).                                                     |
| `GET`        | `/api/stats`      | Aggregate counts and grade distribution.                                                 |
| `GET`        | `/api/keys`       | Which providers are configured — booleans + env var names, never values.                 |
| `GET`        | `/api/health`     | Liveness: engine version, check count, persistence flag.                                 |

Scans are rate-limited per IP (default 20/min, override with `RATE_LIMIT_PER_MINUTE`). Errors return
`{ ok: false, error, code }` with a 4xx status.

## How scoring works

Each signal contributes a signed weight to its category. Within a category:

```
risk    = Σ positive weights
harm    = 1 − e^(−2.3 × risk / anchor)        # saturating 0..1 curve
score   = 100 × (1 − Σ(weight_i × harm_i) / Σ(weight_i))
```

- Categories with **no evidence** are excluded from the average — an unmeasured category never counts as perfect.
- A single large signal sets a **ceiling**: `score ≤ 100 − 1.6 × largestWeight`.
- With **no reputation source** configured, the best possible score is **90**.
- Negative (clean) signals lower risk, but can never erase a real red flag beyond 40%.

| Grade | Score  | Label        |
| ----- | ------ | ------------ |
| A     | 85–100 | Low risk     |
| B     | 70–84  | Some caution |
| C     | 55–69  | Suspicious   |
| D     | 40–54  | High risk    |
| E     | 0–39   | Likely scam  |

The full model lives in [`src/lib/engine/scoring.ts`](src/lib/engine/scoring.ts) and is covered by unit tests.

## API keys

**You do not need any key to launch.** Ten reputation sources run keyless: DNS/TLS/RDAP, Spamhaus DBL/ZRD,
SURBL, URLhaus, OpenPhish, CryptoScamDB, Google/Cloudflare DNS, Internet Archive (Wayback), URLScan search.

Optional keys simply switch on extra feeds. Add one as an env var and the matching check wakes up — no code change:

| Env var                        | Provider                              | Free tier                     |
| ------------------------------ | ------------------------------------- | ----------------------------- |
| `GOOGLE_SAFE_BROWSING_API_KEY` | Google Safe Browsing v4               | 10k/day                       |
| `GOOGLE_WEBRISK_API_KEY`       | Google Web Risk                       | free tier                     |
| `VIRUSTOTAL_API_KEY`           | VirusTotal                            | 500/day                       |
| `URLSCAN_API_KEY`              | URLScan.io                            | free                          |
| `ABUSEIPDB_API_KEY`            | AbuseIPDB                             | 1k/day                        |
| `IPQUALITYSCORE_API_KEY`       | IPQualityScore                        | 5k/month                      |
| `PHISHTANK_API_KEY`            | PhishTank                             | free                          |
| `OPENPHISH_API_KEY`            | OpenPhish premium feed                | paid (public feed is keyless) |
| `URLVOID_API_KEY`              | URLVoid                               | paid                          |
| `URLQUERY_API_KEY`             | urlquery.net                          | optional                      |
| `SCAMADVISER_API_KEY`          | ScamAdviser                           | paid                          |
| `WHOISXML_API_KEY`             | WHOIS XML API (RDAP fallback)         | free tier                     |
| `DATABASE_URL`                 | Postgres for stored reports & history | Neon/Supabase free            |

Run `npm run env:check` to see what is set. Providers detect keys at runtime via `isConfigured()`.

## Self-host

**Vercel (one click):** import the repo, add any env vars you want, deploy. The scan route runs on the Node
runtime and works within the default function timeout because every check shares one hard time budget.

**Anywhere Node 20.9+ runs:**

```bash
npm ci && npm run build && npm start
```

**Persistence:** set `DATABASE_URL` to enable shareable `/r/[id]` reports, `/api/history` and `/api/stats`.
The schema is created automatically on first write. Without it, Verdikt is fully stateless.

**Adding a reputation provider:** drop a file in `src/lib/intel/` implementing `IntelProvider`
(`id`, `name`, `envKeys`, `isConfigured()`, `run(ctx)` → signals), export it from `src/lib/intel/index.ts`.
It becomes a check automatically via `providerCheck`.

## Privacy & safety

- **SSRF guard** — every target is resolved and checked against private, loopback, link-local, CGNAT,
  documentation and multicast ranges before any request is made. Literal private IPs are rejected immediately.
- **Bounded fetching** — http(s) only, max 6 redirects, 300 KB body cap, strict timeouts, custom user-agent.
- **No secret exposure** — API keys are server-side env vars and are never returned by `/api/keys`.
- **Stateless by default** — no scan is stored unless you opt in with `DATABASE_URL`.

## Project structure

```
src/
  app/                 Next.js App Router pages + API routes
    api/               scan · report · history · stats · keys · health
    r/[id]/            shareable report page
  components/          UI (motion-driven), one job per file
  lib/
    engine/            the scanner: context, budget, scoring, checks/*
    intel/             one file per reputation provider + registry
    net/               DNS and TLS inspectors
    content/           HTML parser → structured snapshot
    url/               target parsing, SSRF guard, RDAP, brand list
    store/             optional Postgres persistence
tests/                 unit + integration tests (vitest)
scripts/               env check, CLI scanner
docs/                  architecture notes
```

## Testing

```bash
npm test          # 52 unit tests; live-network tests auto-skip when offline
npm run typecheck
npm run lint
```

CI runs all of the above plus a production build on every push and PR (`.github/workflows/ci.yml`).

## Contributing

1. Branch from `main`.
2. Keep checks pure where possible — most are testable without network access.
3. Every new finding needs: a signal `id`, weight, severity, and the evidence behind it.
4. `npm run check` must pass.
5. If you add a provider, list its env var on `/keys` and in `.env.example`.

## License

[MIT](LICENSE) © Verdikt contributors.
