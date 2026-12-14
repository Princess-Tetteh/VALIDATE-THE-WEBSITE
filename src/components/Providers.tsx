'use client';

import { motion, useInView } from 'motion/react';
import { useRef } from 'react';
import { ArrowRight, Check, ExternalLink, KeyRound, Minus } from 'lucide-react';
import Link from 'next/link';

export interface ProviderItem {
  id: string;
  name: string;
  description: string;
  envKeys: string[];
  docsUrl: string;
  configured: boolean;
  keyless: boolean;
}

export function Providers({ providers }: { providers: ProviderItem[] }) {
  const ref = useRef<HTMLDivElement>(null);
  const inView = useInView(ref, { once: true, margin: '-60px' });
  const configured = providers.filter((p) => p.configured || p.keyless).length;

  return (
    <section id="providers" className="scroll-mt-20 border-t border-ink-600/30 py-20">
      <div className="mx-auto max-w-6xl px-4 sm:px-6">
        <div className="flex flex-wrap items-end justify-between gap-4">
          <div className="max-w-2xl">
            <p className="text-xs font-medium uppercase tracking-[0.18em] text-signal-500">
              Intelligence providers
            </p>
            <h2 className="text-balance mt-3 text-3xl font-semibold tracking-tight text-mist-100 sm:text-4xl">
              Plug in every reputation source that matters.
            </h2>
            <p className="mt-4 text-mist-300">
              {configured} of {providers.length} sources are active on this deployment. Add a key as
              an environment variable and the matching check wakes up — nothing else to wire.
            </p>
          </div>
          <Link
            href="/keys"
            className="inline-flex items-center gap-2 rounded-xl border border-signal-500/30 bg-signal-500/10 px-4 py-2.5 text-sm font-medium text-signal-400 transition hover:bg-signal-500/20"
          >
            <KeyRound className="h-4 w-4" /> Which keys do I need?{' '}
            <ArrowRight className="h-4 w-4" />
          </Link>
        </div>

        <div ref={ref} className="mt-10 grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
          {providers.map((p, i) => {
            const active = p.configured || p.keyless;
            return (
              <motion.div
                key={p.id}
                initial={{ opacity: 0, y: 16 }}
                animate={inView ? { opacity: 1, y: 0 } : {}}
                transition={{ duration: 0.45, delay: i * 0.04, ease: [0.16, 1, 0.3, 1] }}
                className="panel flex flex-col rounded-2xl p-5"
              >
                <div className="flex items-start justify-between gap-3">
                  <h3 className="text-sm font-semibold text-mist-100">{p.name}</h3>
                  <span
                    className={`inline-flex shrink-0 items-center gap-1 rounded-full px-2 py-0.5 text-[10px] font-medium ${
                      p.keyless
                        ? 'bg-signal-500/15 text-signal-400'
                        : active
                          ? 'bg-signal-500/15 text-signal-400'
                          : 'bg-ink-700/60 text-mist-400'
                    }`}
                  >
                    {p.keyless ? (
                      <>
                        <Check className="h-2.5 w-2.5" /> Free, no key
                      </>
                    ) : active ? (
                      <>
                        <Check className="h-2.5 w-2.5" /> Active
                      </>
                    ) : (
                      <>
                        <Minus className="h-2.5 w-2.5" /> Needs key
                      </>
                    )}
                  </span>
                </div>
                <p className="mt-2 flex-1 text-xs leading-relaxed text-mist-400">{p.description}</p>
                <div className="mt-4 flex items-center justify-between gap-2">
                  {p.envKeys.length > 0 ? (
                    <code className="truncate rounded bg-ink-800/80 px-1.5 py-0.5 font-mono text-[10px] text-amber-300">
                      {p.envKeys[0]}
                    </code>
                  ) : (
                    <span className="font-mono text-[10px] text-mist-400">keyless</span>
                  )}
                  <a
                    href={p.docsUrl}
                    target="_blank"
                    rel="noreferrer noopener"
                    className="inline-flex items-center gap-1 text-[11px] text-mist-400 transition hover:text-mist-200"
                  >
                    Docs <ExternalLink className="h-3 w-3" />
                  </a>
                </div>
              </motion.div>
            );
          })}
        </div>
      </div>
    </section>
  );
}
