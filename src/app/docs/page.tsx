import type { Metadata } from 'next';
import Link from 'next/link';
import { SiteHeader } from '@/components/SiteHeader';
import { SiteFooter } from '@/components/SiteFooter';
import { allChecks } from '@/lib/engine/checks';
import { ENGINE_VERSION, CATEGORY_WEIGHTS } from '@/lib/engine/scoring';

export const metadata: Metadata = {
  title: 'Docs — API & self-hosting',
  description:
    'Run Verdikt yourself, call the scan API, and understand every endpoint and response field.',
};

export const dynamic = 'force-dynamic';

function Code({ children }: { children: React.ReactNode }) {
  return (
    <pre className="scroll-slim mt-3 overflow-x-auto rounded-xl border border-ink-600/50 bg-ink-950/70 p-4 font-mono text-[12.5px] leading-relaxed text-mist-200">
      {children}
    </pre>
  );
}

const ENDPOINTS = [
  {
    method: 'POST',
    path: '/api/scan',
    body: '{ "target": "example.com", "demo": false }',
    desc: 'Run a full scan. Returns { ok, report }. `demo: true` returns a deterministic sample report (no network).',
  },
  {
    method: 'GET',
    path: '/api/scan?target=example.com',
    body: '—',
    desc: 'Same as POST, convenient for curl and links. Add &demo=1 for a sample report.',
  },
  {
    method: 'GET',
    path: '/api/report/:id',
    body: '—',
    desc: 'Fetch a stored report by id (requires DATABASE_URL). Demo ids work without a database.',
  },
  {
    method: 'GET',
    path: '/api/history?limit=12',
    body: '—',
    desc: 'Recent scans (requires DATABASE_URL). Returns { enabled, scans }.',
  },
  {
    method: 'GET',
    path: '/api/stats',
    body: '—',
    desc: 'Aggregate counts and grade distribution (requires DATABASE_URL).',
  },
  {
    method: 'GET',
    path: '/api/keys',
    body: '—',
    desc: 'Which intelligence providers are configured. Never returns key values — only booleans and env var names.',
  },
  {
    method: 'GET',
    path: '/api/health',
    body: '—',
    desc: 'Liveness probe: engine version, check count, persistence flag.',
  },
];

export default function DocsPage() {
  const checkCount = allChecks().length;
  return (
    <div className="relative min-h-screen">
      <SiteHeader />
      <main className="mx-auto max-w-4xl px-4 pb-24 pt-14 sm:px-6">
        <div className="max-w-2xl">
          <p className="text-xs font-medium uppercase tracking-[0.18em] text-signal-500">
            Documentation
          </p>
          <h1 className="text-balance mt-3 text-3xl font-semibold tracking-tight text-mist-100 sm:text-4xl">
            Run it yourself, call it from anywhere.
          </h1>
          <p className="mt-4 text-mist-300">
            Engine v{ENGINE_VERSION} · {checkCount} checks across six weighted categories. MIT
            licensed, no telemetry, no account.
          </p>
        </div>

        {/* Self-host */}
        <section className="mt-12">
          <h2 className="text-xl font-semibold tracking-tight text-mist-100">
            1. Self-host in two minutes
          </h2>
          <p className="mt-3 text-sm text-mist-300">
            Needs Node 20.9+ (or just deploy to Vercel). No database, no keys required to start.
          </p>
          <Code>{`git clone https://github.com/Princess-Tetteh/VALIDATE-THE-WEBSITE.git
cd VALIDATE-THE-WEBSITE
npm install
cp .env.example .env.local   # optional: add keys / DATABASE_URL
npm run dev                  # http://localhost:3000`}</Code>
          <p className="mt-3 text-sm text-mist-300">Production build:</p>
          <Code>{`npm run build && npm start`}</Code>
          <div className="mt-4 grid gap-2 text-sm text-mist-300 sm:grid-cols-2">
            <div className="rounded-xl border border-ink-600/50 bg-ink-850/50 p-4">
              <div className="font-mono text-xs text-signal-400">npm run check</div>
              <div className="mt-1 text-xs text-mist-400">lint + typecheck + unit tests</div>
            </div>
            <div className="rounded-xl border border-ink-600/50 bg-ink-850/50 p-4">
              <div className="font-mono text-xs text-signal-400">npm run env:check</div>
              <div className="mt-1 text-xs text-mist-400">
                prints which env vars are set / missing
              </div>
            </div>
          </div>
        </section>

        {/* API */}
        <section className="mt-14">
          <h2 className="text-xl font-semibold tracking-tight text-mist-100">2. API reference</h2>
          <p className="mt-3 text-sm text-mist-300">
            All endpoints return JSON. Scans are rate-limited per IP (default 20/min, override with{' '}
            <code className="rounded bg-ink-800/70 px-1.5 py-0.5 font-mono text-[13px]">
              RATE_LIMIT_PER_MINUTE
            </code>
            ).
          </p>
          <div className="mt-4 space-y-3">
            {ENDPOINTS.map((e) => (
              <div key={e.path} className="panel rounded-2xl p-4">
                <div className="flex flex-wrap items-center gap-2">
                  <span
                    className={`rounded-md px-2 py-0.5 font-mono text-[11px] font-semibold ${
                      e.method === 'POST'
                        ? 'bg-amber-400/15 text-amber-300'
                        : 'bg-signal-500/15 text-signal-400'
                    }`}
                  >
                    {e.method}
                  </span>
                  <code className="font-mono text-sm text-mist-100">{e.path}</code>
                </div>
                <p className="mt-2 text-sm text-mist-300">{e.desc}</p>
                {e.body !== '—' && (
                  <p className="mt-2 font-mono text-xs text-mist-400">body: {e.body}</p>
                )}
              </div>
            ))}
          </div>

          <h3 className="mt-8 text-base font-semibold text-mist-100">
            Example: scan and read the verdict
          </h3>
          <Code>{`curl -s "https://your-app.vercel.app/api/scan?target=example.com" | jq '{
  grade:   .report.verdict.grade,
  label:   .report.verdict.label,
  score:   .report.verdict.score,
  topRisks: [.report.topRisks[] | {title, weight}]
}'`}</Code>

          <h3 className="mt-8 text-base font-semibold text-mist-100">Report shape</h3>
          <Code>{`{
  "ok": true,
  "report": {
    "id": "uuid",
    "target": "https://example.com/",
    "createdAt": "2026-01-01T00:00:00.000Z",
    "durationMs": 4210,
    "verdict": { "grade": "A", "label": "Low risk", "score": 92, "band": "safe", "summary": "…" },
    "categories": [ { "category": "reputation", "score": 96, "weight": 0.3, "checksRun": 8, "risk": 0 } ],
    "checks": [ { "id": "transport.tls.certificate", "status": "ok", "risk": 0, "signals": [ … ] } ],
    "topRisks": [ { "id": "…", "title": "…", "weight": 24, "severity": "high", "evidence": { … } } ],
    "highlights": [ … ],
    "intel": { "provider": "virustotal", "available": true, "malicious": 0, … },
    "meta": { "engineVersion": "1.0.0", "mode": "live", "keys": [ … ] }
  }
}`}</Code>
        </section>

        {/* Scoring */}
        <section className="mt-14">
          <h2 className="text-xl font-semibold tracking-tight text-mist-100">
            3. How the score is computed
          </h2>
          <p className="mt-3 text-sm leading-relaxed text-mist-300">
            Every signal carries a weight. Within each category, positive weights add up to a{' '}
            <em>risk</em> total, which is turned into a 0–1 <em>harm</em> value by a saturating
            curve:{' '}
            <code className="rounded bg-ink-800/70 px-1.5 py-0.5 font-mono text-[13px]">
              harm = 1 − e^(−2.3 × risk/anchor)
            </code>
            . Category harm is averaged using the weights below, and the final score is{' '}
            <code className="rounded bg-ink-800/70 px-1.5 py-0.5 font-mono text-[13px]">
              100 × (1 − averageHarm)
            </code>
            .
          </p>
          <div className="mt-4 overflow-hidden rounded-2xl border border-ink-600/50">
            <table className="w-full text-sm">
              <thead className="bg-ink-850/70 text-left text-xs uppercase tracking-wide text-mist-400">
                <tr>
                  <th className="px-4 py-2.5">Category</th>
                  <th className="px-4 py-2.5">Weight</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-ink-600/40">
                {Object.entries(CATEGORY_WEIGHTS).map(([cat, w]) => (
                  <tr key={cat}>
                    <td className="px-4 py-2.5 text-mist-200">{cat}</td>
                    <td className="px-4 py-2.5 font-mono text-mist-300">{Math.round(w * 100)}%</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <ul className="mt-4 space-y-2 text-sm text-mist-300">
            <li>
              • Categories with <strong className="text-mist-100">no evidence</strong> are excluded
              from the average — an unmeasured category is never treated as perfect.
            </li>
            <li>
              • A single large finding sets a <strong className="text-mist-100">ceiling</strong> on
              the verdict:{' '}
              <code className="rounded bg-ink-800/70 px-1.5 py-0.5 font-mono text-[13px]">
                score ≤ 100 − 1.6 × largestWeight
              </code>
              .
            </li>
            <li>
              • Without any reputation source configured, the best achievable score is{' '}
              <strong className="text-mist-100">90</strong>.
            </li>
          </ul>
        </section>

        {/* Verdict bands */}
        <section className="mt-14">
          <h2 className="text-xl font-semibold tracking-tight text-mist-100">4. Verdict bands</h2>
          <div className="mt-4 grid gap-2 sm:grid-cols-5">
            {[
              ['A', '85–100', 'Low risk'],
              ['B', '70–84', 'Some caution'],
              ['C', '55–69', 'Suspicious'],
              ['D', '40–54', 'High risk'],
              ['E', '0–39', 'Likely scam'],
            ].map(([g, r, l]) => (
              <div
                key={g}
                className="rounded-xl border border-ink-600/50 bg-ink-850/50 p-4 text-center"
              >
                <div className="text-2xl font-bold text-mist-100">{g}</div>
                <div className="mt-1 font-mono text-xs text-mist-400">{r}</div>
                <div className="mt-1 text-xs text-mist-300">{l}</div>
              </div>
            ))}
          </div>
        </section>

        {/* Privacy */}
        <section className="mt-14">
          <h2 className="text-xl font-semibold tracking-tight text-mist-100">
            5. Privacy & safety
          </h2>
          <ul className="mt-3 space-y-2 text-sm text-mist-300">
            <li>
              • <strong className="text-mist-100">SSRF guard:</strong> every target is resolved and
              checked against private/loopback/link-local/CGNAT ranges before any request is made.
            </li>
            <li>
              • <strong className="text-mist-100">Bounded fetching:</strong> max 6 redirects, 300 KB
              body, strict timeouts, http(s) only.
            </li>
            <li>
              • <strong className="text-mist-100">No stored credentials:</strong> API keys are
              server-side env vars, never sent to the browser and never echoed by{' '}
              <code className="rounded bg-ink-800/70 px-1.5 py-0.5 font-mono text-[13px]">
                /api/keys
              </code>
              .
            </li>
            <li>
              • <strong className="text-mist-100">Stateless by default:</strong> no scan is stored
              unless you set{' '}
              <code className="rounded bg-ink-800/70 px-1.5 py-0.5 font-mono text-[13px]">
                DATABASE_URL
              </code>
              .
            </li>
          </ul>
          <p className="mt-4 text-sm text-mist-400">
            Keys and providers are listed on the{' '}
            <Link href="/keys" className="text-signal-400 underline-offset-4 hover:underline">
              API keys
            </Link>{' '}
            page.
          </p>
        </section>
      </main>
      <SiteFooter />
    </div>
  );
}
