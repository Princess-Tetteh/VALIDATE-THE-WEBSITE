'use client';

import Link from 'next/link';
import { useEffect, useState } from 'react';
import { motion } from 'motion/react';
import { Menu, ShieldCheck, X } from 'lucide-react';
import { GitHubIcon } from './icons';

const NAV = [
  { href: '/#how', label: 'How it works' },
  { href: '/#checks', label: 'Checks' },
  { href: '/#providers', label: 'Intelligence' },
  { href: '/docs', label: 'Docs' },
  { href: '/keys', label: 'API keys' },
];

export function SiteHeader() {
  const [scrolled, setScrolled] = useState(false);
  const [open, setOpen] = useState(false);

  useEffect(() => {
    const onScroll = () => setScrolled(window.scrollY > 12);
    onScroll();
    window.addEventListener('scroll', onScroll, { passive: true });
    return () => window.removeEventListener('scroll', onScroll);
  }, []);

  return (
    <header
      className={`sticky top-0 z-50 transition-all duration-300 ${
        scrolled
          ? 'border-b border-ink-600/50 bg-ink-950/80 backdrop-blur-xl'
          : 'border-b border-transparent'
      }`}
    >
      <div className="mx-auto flex h-16 max-w-6xl items-center justify-between gap-4 px-4 sm:px-6">
        <Link href="/" className="group flex items-center gap-2.5" aria-label="Verdikt home">
          <span className="relative flex h-8 w-8 items-center justify-center rounded-lg bg-signal-500/15 ring-1 ring-signal-500/30">
            <ShieldCheck className="h-4.5 w-4.5 text-signal-400" />
          </span>
          <span className="text-[15px] font-semibold tracking-tight text-mist-100">
            verdikt<span className="text-signal-500">.</span>
          </span>
        </Link>

        <nav className="hidden items-center gap-1 md:flex">
          {NAV.map((item) => (
            <Link
              key={item.href}
              href={item.href}
              className="rounded-lg px-3 py-2 text-sm text-mist-300 transition hover:bg-ink-800/60 hover:text-mist-100"
            >
              {item.label}
            </Link>
          ))}
        </nav>

        <div className="flex items-center gap-2">
          <a
            href="https://github.com/Princess-Tetteh/VALIDATE-THE-WEBSITE"
            target="_blank"
            rel="noreferrer noopener"
            className="hidden items-center gap-2 rounded-lg border border-ink-600/70 px-3 py-2 text-sm text-mist-200 transition hover:border-ink-500 hover:text-mist-100 sm:inline-flex"
          >
            <GitHubIcon className="h-4 w-4" /> Star
          </a>
          <Link
            href="/scan"
            className="hidden rounded-lg bg-signal-500 px-3.5 py-2 text-sm font-semibold text-ink-950 transition hover:bg-signal-400 sm:inline-flex"
          >
            Scan a site
          </Link>
          <button
            type="button"
            onClick={() => setOpen((v) => !v)}
            className="inline-flex h-9 w-9 items-center justify-center rounded-lg border border-ink-600/70 text-mist-200 md:hidden"
            aria-label={open ? 'Close menu' : 'Open menu'}
            aria-expanded={open}
          >
            {open ? <X className="h-4 w-4" /> : <Menu className="h-4 w-4" />}
          </button>
        </div>
      </div>

      {open && (
        <motion.div
          initial={{ opacity: 0, height: 0 }}
          animate={{ opacity: 1, height: 'auto' }}
          className="overflow-hidden border-t border-ink-600/40 bg-ink-950/95 backdrop-blur-xl md:hidden"
        >
          <nav className="mx-auto flex max-w-6xl flex-col gap-1 px-4 py-3">
            {NAV.map((item) => (
              <Link
                key={item.href}
                href={item.href}
                onClick={() => setOpen(false)}
                className="rounded-lg px-3 py-2.5 text-sm text-mist-200 hover:bg-ink-800/60"
              >
                {item.label}
              </Link>
            ))}
            <Link
              href="/scan"
              onClick={() => setOpen(false)}
              className="mt-1 rounded-lg bg-signal-500 px-3 py-2.5 text-center text-sm font-semibold text-ink-950"
            >
              Scan a site
            </Link>
          </nav>
        </motion.div>
      )}
    </header>
  );
}
