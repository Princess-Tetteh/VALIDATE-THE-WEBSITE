'use client';

import { motion, useInView } from 'motion/react';
import { useRef } from 'react';
import { CATEGORY_META } from '@/lib/format/display';

export interface CatalogItem {
  id: string;
  category: keyof typeof CATEGORY_META;
  title: string;
  description: string;
  needsKey?: string[];
  keyless?: boolean;
}

const GROUP_ORDER: (keyof typeof CATEGORY_META)[] = [
  'transport',
  'domain',
  'reputation',
  'content',
  'infrastructure',
  'commerce',
];

export function CheckCatalog({ items, checkCount }: { items: CatalogItem[]; checkCount: number }) {
  const ref = useRef<HTMLDivElement>(null);
  const inView = useInView(ref, { once: true, margin: '-60px' });

  return (
    <section id="checks" className="scroll-mt-20 border-t border-ink-600/30 py-20">
      <div className="mx-auto max-w-6xl px-4 sm:px-6">
        <div className="flex flex-wrap items-end justify-between gap-4">
          <div className="max-w-2xl">
            <p className="text-xs font-medium uppercase tracking-[0.18em] text-signal-500">
              The check catalog
            </p>
            <h2 className="text-balance mt-3 text-3xl font-semibold tracking-tight text-mist-100 sm:text-4xl">
              Every check has a job. Here is all {checkCount} of them.
            </h2>
          </div>
          <div className="flex items-center gap-3 text-xs text-mist-400">
            <span className="inline-flex items-center gap-1.5">
              <span className="h-2 w-2 rounded-full bg-signal-500" /> Runs without a key
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="h-2 w-2 rounded-full bg-amber-400" /> Needs an API key
            </span>
          </div>
        </div>

        <div ref={ref} className="mt-10 grid gap-4 md:grid-cols-2">
          {GROUP_ORDER.map((cat, gi) => {
            const list = items.filter((i) => i.category === cat);
            if (list.length === 0) return null;
            const meta = CATEGORY_META[cat];
            return (
              <motion.div
                key={cat}
                initial={{ opacity: 0, y: 18 }}
                animate={inView ? { opacity: 1, y: 0 } : {}}
                transition={{ duration: 0.5, delay: gi * 0.06, ease: [0.16, 1, 0.3, 1] }}
                className="panel rounded-2xl p-5"
              >
                <div className="flex items-center justify-between">
                  <h3 className="text-sm font-semibold text-mist-100">{meta.label}</h3>
                  <span className="font-mono text-[11px] text-mist-400">{list.length} checks</span>
                </div>
                <p className="mt-1 text-xs text-mist-400">{meta.blurb}</p>
                <ul className="mt-4 space-y-2.5">
                  {list.map((item) => (
                    <li key={item.id} className="flex items-start gap-2.5">
                      <span
                        className={`mt-1 h-1.5 w-1.5 shrink-0 rounded-full ${
                          item.needsKey && item.needsKey.length > 0
                            ? 'bg-amber-400'
                            : 'bg-signal-500'
                        }`}
                      />
                      <div className="min-w-0">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <span className="text-sm font-medium text-mist-100">{item.title}</span>
                          {item.needsKey && item.needsKey.length > 0 && (
                            <code className="rounded bg-ink-800/80 px-1.5 py-0.5 font-mono text-[10px] text-amber-300">
                              {item.needsKey[0]}
                            </code>
                          )}
                        </div>
                        <p className="mt-0.5 text-xs leading-relaxed text-mist-400">
                          {item.description}
                        </p>
                      </div>
                    </li>
                  ))}
                </ul>
              </motion.div>
            );
          })}
        </div>
      </div>
    </section>
  );
}
