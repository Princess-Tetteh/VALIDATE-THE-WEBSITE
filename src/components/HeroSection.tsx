'use client';

import { motion } from 'motion/react';
import { ScanExperience } from './ScanExperience';
import { LandingGlow } from './LandingGlow';
import { ArrowDown, Radar, ShieldCheck, Waypoints } from 'lucide-react';

interface DemoOption {
  target: string;
  label: string;
  description: string;
}

const fadeUp = {
  hidden: { opacity: 0, y: 18 },
  show: (i: number) => ({
    opacity: 1,
    y: 0,
    transition: { duration: 0.6, delay: 0.06 * i, ease: [0.16, 1, 0.3, 1] as const },
  }),
};

export function HeroSection({
  demoOptions,
  checkCount,
}: {
  demoOptions: DemoOption[];
  checkCount: number;
}) {
  return (
    <section className="relative overflow-hidden pb-14 pt-14 sm:pt-20">
      <div className="bg-grid pointer-events-none absolute inset-0 -z-10" />
      <LandingGlow />

      <div className="mx-auto max-w-6xl px-4 sm:px-6">
        <motion.div initial="hidden" animate="show" className="mx-auto max-w-3xl text-center">
          <motion.div variants={fadeUp} custom={0}>
            <span className="inline-flex items-center gap-2 rounded-full border border-signal-500/25 bg-signal-500/10 px-3 py-1 text-xs font-medium text-signal-400">
              <span className="pulse-dot h-1.5 w-1.5 rounded-full bg-signal-500" />
              Open source · MIT · {checkCount} live checks
            </span>
          </motion.div>

          <motion.h1
            variants={fadeUp}
            custom={1}
            className="text-balance mt-5 text-4xl font-semibold leading-[1.08] tracking-tight text-mist-100 sm:text-6xl"
          >
            Know if a website is a scam{' '}
            <span className="bg-gradient-to-r from-signal-400 via-signal-500 to-emerald-300 bg-clip-text text-transparent">
              before you trust it.
            </span>
          </motion.h1>

          <motion.p
            variants={fadeUp}
            custom={2}
            className="text-balance mx-auto mt-5 max-w-2xl text-base leading-relaxed text-mist-300 sm:text-lg"
          >
            Paste any address. Verdikt inspects its certificate, domain age, blocklists, phishing
            feeds, page copy, forms, payments and hosting — then explains, in plain English, what it
            found and what it could not verify.
          </motion.p>
        </motion.div>

        <motion.div variants={fadeUp} custom={3} initial="hidden" animate="show" className="mt-9">
          <ScanExperience demoOptions={demoOptions} checkCount={checkCount} />
        </motion.div>

        <motion.div
          variants={fadeUp}
          custom={4}
          initial="hidden"
          animate="show"
          className="mt-14 grid gap-3 sm:grid-cols-3"
        >
          <Feature
            icon={<Radar className="h-4 w-4 text-signal-400" />}
            title="Live evidence, not opinions"
            body="Every finding carries the raw data behind it — certificate fields, DNS answers, response headers, matched copy."
          />
          <Feature
            icon={<Waypoints className="h-4 w-4 text-signal-400" />}
            title="Honest about gaps"
            body="Checks that cannot run say so and name the exact API key or reason. An unverified site never looks verified."
          />
          <Feature
            icon={<ShieldCheck className="h-4 w-4 text-signal-400" />}
            title="Yours to run"
            body="One command to self-host. Stateless by default, Postgres optional, every provider pluggable."
          />
        </motion.div>

        <div className="mt-12 flex justify-center">
          <a
            href="#how"
            className="inline-flex items-center gap-1.5 text-xs text-mist-400 transition hover:text-mist-200"
          >
            How the scoring works <ArrowDown className="h-3.5 w-3.5" />
          </a>
        </div>
      </div>
    </section>
  );
}

function Feature({ icon, title, body }: { icon: React.ReactNode; title: string; body: string }) {
  return (
    <div className="rounded-2xl border border-ink-600/50 bg-ink-850/40 p-4">
      <div className="flex items-center gap-2">
        <span className="flex h-7 w-7 items-center justify-center rounded-lg bg-signal-500/10">
          {icon}
        </span>
        <h3 className="text-sm font-semibold text-mist-100">{title}</h3>
      </div>
      <p className="mt-2 text-xs leading-relaxed text-mist-400">{body}</p>
    </div>
  );
}
