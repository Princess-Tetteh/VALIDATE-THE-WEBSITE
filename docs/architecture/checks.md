# Check catalog

Every check is an isolated module in `src/lib/engine/checks/` implementing `VerdictCheck`:
`id`, `category`, `title`, `description`, optional `offline`, and `run(ctx) → CheckResult`.

A **signal** is `{ id, category, title, summary, weight, severity, evidence? }`.
Weights are signed: positive = risk, negative = reassuring. `0` = informational.

| Check id                          | Category       | Runs offline | What it inspects           | Key signals                                                                                                                                     |
| --------------------------------- | -------------- | ------------ | -------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------- |
| `transport.tls.certificate`       | transport      | no           | Certificate on :443        | valid (−8), self-signed (25), hostname mismatch (28), expired (30), incomplete chain (10), brand-new cert (6)                                   |
| `transport.https.enforcement`     | transport      | no           | `http://` → `https://`     | permanent redirect (−4), no redirect (14), plain-HTTP site (18)                                                                                 |
| `transport.redirects.chain`       | transport      | no           | Redirect hops              | HTTPS→HTTP downgrade (16), ≥4 hops (8), ≥3 domains (10)                                                                                         |
| `domain.rdap.age`                 | domain         | yes          | RDAP registration          | ≤7 days (30), ≤30 (22), ≤90 (12), ≤180 (5), ≥5yr (−10), hold status (20), Freenom (14), expiring (8)                                            |
| `domain.brand.impersonation`      | domain         | yes          | Protected-brand tokens     | typosquat (30), brand keyword in domain (18–26)                                                                                                 |
| `domain.name.heuristics`          | domain         | yes          | Hostname shape             | high-abuse TLD (10–18), punycode (16), raw IP (16), ≥3 hyphens (8–14), bait keywords (6–16), deep subdomain (12), shortener (8)                 |
| `domain.nameservers`              | domain         | no           | DNS records                | free/shared DNS (8), no CAA (3), missing SPF/DMARC (6), SPF+DMARC present (−4)                                                                  |
| `content.text.patterns`           | content        | no           | Visible copy + title       | crypto doubling (24), prize bait (16), urgency (10), seed-phrase request (18), too-good-to-be-true (12), ≥2 groups combined (≤30)               |
| `content.forms.credentials`       | content        | no           | `<form>` inputs & `action` | off-domain credential post (34), seed phrase field (40), gov ID (22), CVV direct (16), password on HTTP (18)                                    |
| `content.quality`                 | content        | no           | Size, metadata, subdomain  | thin (<50 words, 12), placeholder text (12), noindex (10), stale copyright (5), free builder subdomain (14), substantial (−5)                   |
| `content.contacts.presence`       | content        | no           | Emails, phones, address    | no contact route (14), free-mail email (6), foreign-domain email (8), contact present (−3)                                                      |
| `reputation.wayback.history`      | reputation     | yes          | Internet Archive           | never archived (12), well-archived (−8), some history (−2)                                                                                      |
| `reputation.dnsbl`                | reputation     | yes          | Spamhaus DBL/ZRD, SURBL    | listed (20–28), clean across ≥2 lists (−4)                                                                                                      |
| `reputation.cryptoscamdb`         | reputation     | yes          | CryptoScamDB domain        | listed (34), clean (−1)                                                                                                                         |
| `reputation.google-safebrowsing`  | reputation     | yes          | Safe Browsing v4           | match (42), clean (−8) — needs key                                                                                                              |
| `reputation.google-webrisk`       | reputation     | yes          | Web Risk v1                | match (40), clean (−6) — needs key                                                                                                              |
| `reputation.virustotal`           | reputation     | yes          | VT URL + domain            | malicious (12–45), suspicious (8–20), clean (−8) — needs key                                                                                    |
| `reputation.urlscan`              | reputation     | yes          | URLScan search + result    | malicious (30), risky category (14), clean (−4) — key optional                                                                                  |
| `reputation.urlhaus`              | reputation     | yes          | URLhaus API                | listed (40), clean (−3) — keyless                                                                                                               |
| `reputation.openphish`            | reputation     | yes          | OpenPhish feed             | listed (38), clean (−5) — keyless                                                                                                               |
| `reputation.phishtank`            | reputation     | yes          | PhishTank checkurl         | verified (38), unverified (22), clean (−4) — needs key                                                                                          |
| `reputation.abuseipdb`            | reputation     | yes          | Hosting IP abuse score     | score ≥50 (14–30), zero reports (−3) — needs key                                                                                                |
| `reputation.ipqualityscore`       | reputation     | yes          | URL fraud score            | unsafe/≥75 (12–35), zero (0–5) — needs key                                                                                                      |
| `reputation.urlvoid`              | reputation     | yes          | Blacklists                 | flagged (14–30), clean (−3) — needs key                                                                                                         |
| `reputation.urlquery`             | reputation     | yes          | Sandbox alerts             | blacklisted (30), alerts (6–18), clean (−3) — needs key                                                                                         |
| `reputation.scamadviser`          | reputation     | yes          | Trust score                | <40 (24), ≥80 (−6) — needs key                                                                                                                  |
| `infrastructure.headers.security` | infrastructure | no           | Response headers           | none (12), no HSTS (5), good set (−5), insecure cookie (8), tech disclosure (1)                                                                 |
| `infrastructure.mixed-content`    | infrastructure | no           | Subresources               | HTTP mixed content (10), abandoned analytics (8), risky third-party (10), ≥10 hosts (6)                                                         |
| `infrastructure.hosting`          | infrastructure | no           | IP, ASN, latency           | abuse-tolerant ASN (24), no A/AAAA (6), slow (>8s, 3)                                                                                           |
| `infrastructure.server.response`  | infrastructure | no           | Status/banners             | 5xx (6), 404 (2), parked domain (8), truncated body (4)                                                                                         |
| `commerce.payments`               | commerce       | no           | Wallet addresses, policies | crypto wallet (16), CryptoScamDB hit (36), irreversible rails (8–24), no policy (14), no gateway (10), scarcity (6), official-outlet claim (14) |

## Adding a check

1. Create the module (or add to an existing category file) exporting a `VerdictCheck`.
2. Give it a stable `id` (`category.noun.detail`) and `category`.
3. Push signals via `signal({...})`, then `return buildResult(META, signals, { data })`.
4. Add it to `allChecks()` in `src/lib/engine/checks/index.ts` and to the docs table above.
5. Unit-test the pure analysis function directly; add a network test only if the check hits the wire.
