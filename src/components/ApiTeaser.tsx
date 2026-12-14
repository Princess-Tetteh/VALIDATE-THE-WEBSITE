'use client';

import { motion, useInView } from 'motion/react';
import { useRef } from 'react';
import Link from 'next/link';
import { ArrowRight, Terminal } from 'lucide-react';

const TABS = [
  {
    label: 'POST /api/scan',
    code: `curl -s https://your-verdikt.vercel.app/api/scan \\
  -H "content-type: application/json" \\
  -d '{"target":"example.com"}'`,
  },
  {
    label: 'GET /api/scan',
    code: `curl -s "https://your-verdikt.vercel.app/api/scan?target=example.com" | jq '.report.verdict'`,
  },
];

export function ApiTeaser() {
  const ref = useRef<HTMLDivElement>(null);
  const inView = useInView(ref, { once: true, margin: '-80px' });

  return (
    <section className="border-t border-ink-600/30 py-20">
      <div className="mx-auto max-w-6xl px-4 sm:px-6">
        <motion.div
          ref={ref}
          initial={{ opacity: 0, y: 20 }}
          animate={inView ? { opacity: 1, y: 0 } : {}}
          transition={{ duration: 0.55, ease: [0.16, 1, 0.3, 1] }}
          className="panel overflow-hidden rounded-3xl"
        >
          <div className="grid gap-0 lg:grid-cols-2">
            <div className="p-7 sm:p-10">
              <p className="text-xs font-medium uppercase tracking-[0.18em] text-signal-500">
                Developer-first
              </p>
              <h2 className="text-balance mt-3 text-3xl font-semibold tracking-tight text-mist-100">
                A URL in, a structured verdict out.
              </h2>
              <p className="mt-4 text-mist-300">
                Every scan returns one JSON report: verdict, score, per-category breakdown, every
                check and the raw evidence behind each signal. Wire it into a checkout, a support
                inbox, or an onboarding flow.
              </p>
              <ul className="mt-6 space-y-2 text-sm text-mist-300">
                <li className="flex items-center gap-2">
                  <span className="h-1.5 w-1.5 rounded-full bg-signal-500" /> No API key required to
                  call Verdikt itself
                </li>
                <li className="flex items-center gap-2">
                  <span className="h-1.5 w-1.5 rounded-full bg-signal-500" /> Per-IP rate limiting
                  built in
                </li>
                <li className="flex items-center gap-2">
                  <span className="h-1.5 w-1.5 rounded-full bg-signal-500" /> Deterministic demo
                  reports for tests
                </li>
              </ul>
              <div className="mt-8 flex flex-wrap gap-3">
                <Link
                  href="/docs"
                  className="inline-flex items-center gap-2 rounded-xl bg-signal-500 px-4 py-2.5 text-sm font-semibold text-ink-950 transition hover:bg-signal-400"
                >
                  Read the API docs <ArrowRight className="h-4 w-4" />
                </Link>
                <Link
                  href="/scan"
                  className="inline-flex items-center gap-2 rounded-xl border border-ink-600/70 px-4 py-2.5 text-sm text-mist-200 transition hover:border-ink-500"
                >
                  Open the scanner
                </Link>
              </div>
            </div>

            <div className="border-t border-ink-600/40 bg-ink-950/60 p-5 sm:p-7 lg:border-l lg:border-t-0">
              <div className="flex items-center gap-2 text-xs text-mist-400">
                <Terminal className="h-3.5 w-3.5" /> Quick start
              </div>
              <div className="mt-4 space-y-4">
                {TABS.map((t) => (
                  <div key={t.label}>
                    <div className="mb-1.5 font-mono text-[11px] text-signal-400">{t.label}</div>
                    <pre className="scroll-slim overflow-x-auto rounded-xl border border-ink-600/50 bg-ink-900/80 p-4 font-mono text-[12px] leading-relaxed text-mist-200">
                      {t.code}
                    </pre>
                  </div>
                ))}
              </div>
              <div className="mt-4 rounded-xl border border-ink-600/40 bg-ink-900/50 p-4">
                <div className="mb-1.5 font-mono text-[11px] text-mist-400">response.verdict</div>
                <pre className="font-mono text-[12px] leading-relaxed text-mist-200">
                  {`{
  "grade": "C",
  "label": "Suspicious",
  "score": 58,
  "band": "suspicious"
}`}
                </pre>
              </div>
            </div>
          </div>
        </motion.div>
      </div>
    </section>
  );
}
