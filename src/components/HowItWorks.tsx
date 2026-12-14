'use client';

import { motion, useInView } from 'motion/react';
import { useRef } from 'react';
import { Braces, Globe2, KeyRound, Layers, ShieldCheck, Trophy } from 'lucide-react';
import { CATEGORY_META } from '@/lib/format/display';
import type { Category } from '@/lib/types';

const steps = (checkCount: number) => [
  {
    n: '01',
    title: 'Collect the facts',
    body: 'DNS records, TLS certificate, RDAP registration, response headers, HTML, archive history and blocklist answers are pulled in parallel within one time budget.',
  },
  {
    n: '02',
    title: `Run ${checkCount} checks in six categories`,
    body: 'Each check is an isolated module that emits weighted signals with the raw evidence attached — no hidden scoring, no black box.',
  },
  {
    n: '03',
    title: 'Score with a saturating model',
    body: 'Risk per category is turned into harm on a curve so small warnings stay small, critical findings dominate, and a single severe signal caps the verdict.',
  },
  {
    n: '04',
    title: 'Explain the verdict',
    body: 'You get a letter grade, a 0–100 score, the top risks, the positive signals and the checks that were skipped — with the reason.',
  },
];

const CATEGORY_WEIGHT: { category: Category; weight: number }[] = [
  { category: 'reputation', weight: 30 },
  { category: 'content', weight: 20 },
  { category: 'domain', weight: 20 },
  { category: 'transport', weight: 15 },
  { category: 'infrastructure', weight: 8 },
  { category: 'commerce', weight: 7 },
];

const GRADES = [
  { grade: 'A', range: '85–100', label: 'Low risk', color: 'text-signal-400', bg: 'bg-signal-500' },
  { grade: 'B', range: '70–84', label: 'Some caution', color: 'text-lime-400', bg: 'bg-lime-400' },
  { grade: 'C', range: '55–69', label: 'Suspicious', color: 'text-amber-400', bg: 'bg-amber-400' },
  { grade: 'D', range: '40–54', label: 'High risk', color: 'text-orange-400', bg: 'bg-orange-400' },
  {
    grade: 'E',
    range: '0–39',
    label: 'Likely scam',
    color: 'text-danger-400',
    bg: 'bg-danger-500',
  },
];

export function HowItWorks({ checkCount }: { checkCount: number }) {
  const STEPS = steps(checkCount);
  const ref = useRef<HTMLDivElement>(null);
  const inView = useInView(ref, { once: true, margin: '-80px' });

  return (
    <section id="how" className="scroll-mt-20 border-t border-ink-600/30 py-20">
      <div className="mx-auto max-w-6xl px-4 sm:px-6">
        <div className="max-w-2xl">
          <p className="text-xs font-medium uppercase tracking-[0.18em] text-signal-500">
            How it works
          </p>
          <h2 className="text-balance mt-3 text-3xl font-semibold tracking-tight text-mist-100 sm:text-4xl">
            A transparent scoring model you can read in one sitting.
          </h2>
          <p className="mt-4 text-mist-300">
            No magic weights hidden behind an API. The full engine — checks, thresholds and the
            scoring curve — is in{' '}
            <code className="rounded bg-ink-800/70 px-1.5 py-0.5 font-mono text-[13px] text-mist-200">
              src/lib/engine
            </code>
            .
          </p>
        </div>

        <div className="mt-12 grid gap-4 md:grid-cols-2 lg:grid-cols-4">
          {STEPS.map((s, i) => (
            <motion.div
              key={s.n}
              initial={{ opacity: 0, y: 20 }}
              animate={inView ? { opacity: 1, y: 0 } : {}}
              transition={{ duration: 0.5, delay: i * 0.08, ease: [0.16, 1, 0.3, 1] }}
              className="panel relative rounded-2xl p-5"
            >
              <span className="font-mono text-xs text-signal-500">{s.n}</span>
              <h3 className="mt-2 text-base font-semibold text-mist-100">{s.title}</h3>
              <p className="mt-2 text-sm leading-relaxed text-mist-400">{s.body}</p>
            </motion.div>
          ))}
        </div>

        <div className="mt-10 grid gap-5 lg:grid-cols-[1.1fr_1fr]">
          <motion.div
            initial={{ opacity: 0, y: 20 }}
            animate={inView ? { opacity: 1, y: 0 } : {}}
            transition={{ duration: 0.5, delay: 0.2 }}
            className="panel rounded-2xl p-6"
          >
            <div className="flex items-center gap-2">
              <Layers className="h-4 w-4 text-signal-400" />
              <h3 className="text-sm font-semibold text-mist-100">Category weights</h3>
            </div>
            <p className="mt-1 text-xs text-mist-400">
              Each category&rsquo;s harm is weighted before averaging. Categories with no evidence
              are excluded, not counted as perfect.
            </p>
            <div className="mt-5 space-y-3">
              {CATEGORY_WEIGHT.map((c, i) => (
                <div key={c.category}>
                  <div className="flex justify-between text-xs">
                    <span className="text-mist-200">{CATEGORY_META[c.category].label}</span>
                    <span className="font-mono text-mist-400">{c.weight}%</span>
                  </div>
                  <div className="mt-1 h-1.5 overflow-hidden rounded-full bg-ink-700/70">
                    <motion.div
                      className="h-full rounded-full bg-gradient-to-r from-signal-500 to-signal-400"
                      initial={{ width: 0 }}
                      animate={inView ? { width: `${(c.weight / 30) * 100}%` } : {}}
                      transition={{ duration: 0.8, delay: 0.3 + i * 0.07, ease: [0.16, 1, 0.3, 1] }}
                    />
                  </div>
                </div>
              ))}
            </div>
          </motion.div>

          <motion.div
            initial={{ opacity: 0, y: 20 }}
            animate={inView ? { opacity: 1, y: 0 } : {}}
            transition={{ duration: 0.5, delay: 0.28 }}
            className="panel rounded-2xl p-6"
          >
            <div className="flex items-center gap-2">
              <Trophy className="h-4 w-4 text-signal-400" />
              <h3 className="text-sm font-semibold text-mist-100">Verdict bands</h3>
            </div>
            <div className="mt-4 space-y-2">
              {GRADES.map((g) => (
                <div
                  key={g.grade}
                  className="flex items-center justify-between rounded-xl border border-ink-600/40 bg-ink-850/50 px-3 py-2.5"
                >
                  <div className="flex items-center gap-3">
                    <span
                      className={`flex h-8 w-8 items-center justify-center rounded-lg bg-ink-800 text-sm font-bold ${g.color}`}
                    >
                      {g.grade}
                    </span>
                    <span className="text-sm text-mist-200">{g.label}</span>
                  </div>
                  <span className="font-mono text-xs text-mist-400">{g.range}</span>
                </div>
              ))}
            </div>
            <div className="mt-4 flex items-start gap-2 rounded-xl border border-ink-600/40 bg-ink-850/40 px-3 py-2.5 text-[11px] leading-relaxed text-mist-400">
              <KeyRound className="mt-0.5 h-3.5 w-3.5 shrink-0 text-mist-400" />
              Without any reputation source configured, the best possible score is capped at 90 — an
              unproven site is never called perfect.
            </div>
          </motion.div>
        </div>

        <div className="mt-6 grid gap-3 sm:grid-cols-3">
          <Pill
            icon={<Globe2 className="h-4 w-4" />}
            label="Keyless by default"
            sub="DNS, TLS, RDAP, archive, blocklists, URLhaus, OpenPhish"
          />
          <Pill
            icon={<ShieldCheck className="h-4 w-4" />}
            label="Zero data retention by default"
            sub="Stateless unless DATABASE_URL is set"
          />
          <Pill
            icon={<Braces className="h-4 w-4" />}
            label="Machine readable"
            sub="GET /api/scan?target= JSON report"
          />
        </div>
      </div>
    </section>
  );
}

function Pill({ icon, label, sub }: { icon: React.ReactNode; label: string; sub: string }) {
  return (
    <div className="flex items-start gap-3 rounded-xl border border-ink-600/40 bg-ink-850/40 p-4">
      <span className="mt-0.5 text-signal-400">{icon}</span>
      <div>
        <div className="text-sm font-medium text-mist-100">{label}</div>
        <div className="mt-0.5 text-xs leading-relaxed text-mist-400">{sub}</div>
      </div>
    </div>
  );
}
