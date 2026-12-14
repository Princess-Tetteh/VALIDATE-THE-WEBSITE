import type { Metadata } from 'next';
import Link from 'next/link';
import { SiteHeader } from '@/components/SiteHeader';
import { SiteFooter } from '@/components/SiteFooter';
import { INTEL_PROVIDERS } from '@/lib/intel';
import { CircleCheck, CircleMinus, ExternalLink, KeyRound, Server } from 'lucide-react';

export const metadata: Metadata = {
  title: 'API keys',
  description:
    'Exactly which API keys Verdikt uses, what each unlocks, where to get it, and what works without any key at all.',
};

export const dynamic = 'force-dynamic';

const OPTIONAL = [
  {
    env: 'DATABASE_URL',
    name: 'Postgres (Neon / Supabase / Vercel Postgres)',
    unlocks: 'Stores every scan so shareable /r/[id] reports and history work across cold starts.',
    where: 'https://neon.tech or https://supabase.com (free tier)',
    tier: 'Strongly recommended',
  },
  {
    env: 'NEXT_PUBLIC_SITE_URL',
    name: 'Public site URL',
    unlocks: 'Canonical URLs for Open Graph metadata.',
    where: 'Your deployment URL, e.g. https://verdikt.vercel.app',
    tier: 'Optional',
  },
  {
    env: 'RATE_LIMIT_PER_MINUTE',
    name: 'Rate limit',
    unlocks: 'Scans allowed per IP per minute (default 20).',
    where: 'Any integer',
    tier: 'Optional',
  },
];

export default function KeysPage() {
  const providers = INTEL_PROVIDERS.map((p) => ({
    id: p.id,
    name: p.name,
    description: p.description,
    envKeys: p.envKeys,
    docsUrl: p.docsUrl,
    configured: p.isConfigured(),
    keyless: p.envKeys.length === 0,
  }));
  const freeCount = providers.filter((p) => p.keyless).length;
  const activeCount = providers.filter((p) => p.keyless || p.configured).length;

  return (
    <div className="relative min-h-screen">
      <SiteHeader />
      <main className="mx-auto max-w-5xl px-4 pb-24 pt-14 sm:px-6">
        <div className="max-w-2xl">
          <span className="inline-flex items-center gap-2 rounded-full border border-signal-500/25 bg-signal-500/10 px-3 py-1 text-xs font-medium text-signal-400">
            <KeyRound className="h-3.5 w-3.5" /> API keys
          </span>
          <h1 className="text-balance mt-4 text-3xl font-semibold tracking-tight text-mist-100 sm:text-4xl">
            What works with no keys, and which keys unlock the rest.
          </h1>
          <p className="mt-4 text-mist-300">
            Verdikt runs {freeCount} reputation sources with{' '}
            <strong className="text-mist-100">no API key at all</strong>. The other sources are
            optional — add a key as an environment variable and that check turns on automatically.
            Nothing is required to get a full, honest scan.
          </p>
          <p className="mt-3 text-sm text-mist-400">
            {activeCount} of {providers.length} sources are active on this deployment right now.
          </p>
        </div>

        <div className="mt-10 rounded-2xl border border-signal-500/25 bg-signal-500/5 p-5">
          <div className="flex items-start gap-3">
            <CircleCheck className="mt-0.5 h-5 w-5 shrink-0 text-signal-400" />
            <div className="text-sm leading-relaxed text-mist-200">
              <strong className="text-mist-100">You do not have to add any key to launch.</strong>{' '}
              Out of the box you get TLS, DNS, RDAP domain age, blocklists (Spamhaus, SURBL),
              URLhaus, OpenPhish, CryptoScamDB, Internet Archive, full page-content and commerce
              analysis. The keys below only add extra third-party reputation feeds.
            </div>
          </div>
        </div>

        <h2 className="mt-14 text-xl font-semibold tracking-tight text-mist-100">
          Intelligence providers
        </h2>
        <div className="mt-4 space-y-3">
          {providers.map((p) => (
            <div key={p.id} className="panel rounded-2xl p-5">
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div className="min-w-0">
                  <div className="flex items-center gap-2">
                    <h3 className="text-base font-semibold text-mist-100">{p.name}</h3>
                    {p.keyless ? (
                      <span className="rounded-full bg-signal-500/15 px-2 py-0.5 text-[11px] font-medium text-signal-400">
                        Free · no key
                      </span>
                    ) : p.configured ? (
                      <span className="rounded-full bg-signal-500/15 px-2 py-0.5 text-[11px] font-medium text-signal-400">
                        Configured
                      </span>
                    ) : (
                      <span className="rounded-full bg-ink-700/60 px-2 py-0.5 text-[11px] font-medium text-mist-400">
                        Needs key
                      </span>
                    )}
                  </div>
                  <p className="mt-1.5 text-sm text-mist-400">{p.description}</p>
                </div>
                <a
                  href={p.docsUrl}
                  target="_blank"
                  rel="noreferrer noopener"
                  className="inline-flex items-center gap-1.5 text-xs text-mist-400 transition hover:text-mist-200"
                >
                  Get it <ExternalLink className="h-3 w-3" />
                </a>
              </div>
              {p.envKeys.length > 0 && (
                <div className="mt-3 flex flex-wrap gap-2">
                  {p.envKeys.map((k) => (
                    <code
                      key={k}
                      className="rounded-lg border border-amber-400/25 bg-amber-400/10 px-2.5 py-1 font-mono text-xs text-amber-300"
                    >
                      {k}
                    </code>
                  ))}
                </div>
              )}
            </div>
          ))}
        </div>

        <h2 className="mt-14 flex items-center gap-2 text-xl font-semibold tracking-tight text-mist-100">
          <Server className="h-5 w-5 text-mist-400" /> Optional platform config
        </h2>
        <div className="mt-4 space-y-3">
          {OPTIONAL.map((o) => (
            <div key={o.env} className="panel rounded-2xl p-5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <code className="rounded-lg border border-mist-400/20 bg-ink-800/70 px-2.5 py-1 font-mono text-sm text-mist-200">
                  {o.env}
                </code>
                <span className="text-[11px] font-medium uppercase tracking-wide text-mist-400">
                  {o.tier}
                </span>
              </div>
              <p className="mt-3 text-sm text-mist-300">{o.unlocks}</p>
              <p className="mt-1 text-xs text-mist-400">Where: {o.where}</p>
            </div>
          ))}
        </div>

        <div className="mt-14 flex items-start gap-3 rounded-2xl border border-ink-600/50 bg-ink-850/50 p-5">
          <CircleMinus className="mt-0.5 h-5 w-5 shrink-0 text-mist-400" />
          <div className="text-sm leading-relaxed text-mist-300">
            <strong className="text-mist-100">How to add a key:</strong> set it as an environment
            variable in your host (Vercel → Project → Settings → Environment Variables), or in a
            local{' '}
            <code className="rounded bg-ink-800/70 px-1.5 py-0.5 font-mono text-[13px]">
              .env.local
            </code>
            . No code change is needed — providers detect their key at runtime. See{' '}
            <Link href="/docs" className="text-signal-400 underline-offset-4 hover:underline">
              the docs
            </Link>{' '}
            for the full self-host walkthrough.
          </div>
        </div>
      </main>
      <SiteFooter />
    </div>
  );
}
