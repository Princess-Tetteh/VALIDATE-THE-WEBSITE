import Link from 'next/link';
import { ShieldCheck } from 'lucide-react';
import { GitHubIcon } from './icons';

export function SiteFooter() {
  return (
    <footer className="border-t border-ink-600/40 py-12">
      <div className="mx-auto flex max-w-6xl flex-col gap-8 px-4 sm:px-6 md:flex-row md:items-start md:justify-between">
        <div className="max-w-sm">
          <div className="flex items-center gap-2.5">
            <span className="flex h-8 w-8 items-center justify-center rounded-lg bg-signal-500/15 ring-1 ring-signal-500/30">
              <ShieldCheck className="h-4 w-4 text-signal-400" />
            </span>
            <span className="text-[15px] font-semibold tracking-tight text-mist-100">
              verdikt<span className="text-signal-500">.</span>
            </span>
          </div>
          <p className="mt-3 text-sm leading-relaxed text-mist-400">
            The open-source website trust scanner. Evidence over vibes — and always honest about
            what it could not verify.
          </p>
          <a
            href="https://github.com/Princess-Tetteh/VALIDATE-THE-WEBSITE"
            target="_blank"
            rel="noreferrer noopener"
            className="mt-4 inline-flex items-center gap-2 text-sm text-mist-300 transition hover:text-mist-100"
          >
            <GitHubIcon className="h-4 w-4" /> Princess-Tetteh/VALIDATE-THE-WEBSITE
          </a>
        </div>

        <div className="grid grid-cols-2 gap-10 sm:grid-cols-3">
          <FooterCol
            title="Product"
            links={[
              { href: '/scan', label: 'Scanner' },
              { href: '/#checks', label: 'Check catalog' },
              { href: '/#providers', label: 'Intelligence' },
            ]}
          />
          <FooterCol
            title="Developers"
            links={[
              { href: '/docs', label: 'API & self-host' },
              { href: '/keys', label: 'API keys' },
              { href: '/api/health', label: 'Health check' },
            ]}
          />
          <FooterCol
            title="Project"
            links={[
              {
                href: 'https://github.com/Princess-Tetteh/VALIDATE-THE-WEBSITE',
                label: 'GitHub',
                external: true,
              },
              {
                href: 'https://github.com/Princess-Tetteh/VALIDATE-THE-WEBSITE/blob/main/LICENSE',
                label: 'MIT License',
                external: true,
              },
              {
                href: 'https://github.com/Princess-Tetteh/VALIDATE-THE-WEBSITE/issues',
                label: 'Issues',
                external: true,
              },
            ]}
          />
        </div>
      </div>
      <div className="mx-auto mt-10 max-w-6xl px-4 sm:px-6">
        <div className="flex flex-col gap-2 border-t border-ink-600/40 pt-6 text-xs text-mist-400 sm:flex-row sm:items-center sm:justify-between">
          <span>© {new Date().getFullYear()} Verdikt contributors. MIT licensed.</span>
          <span>Not a guarantee of safety — evidence to help you decide.</span>
        </div>
      </div>
    </footer>
  );
}

function FooterCol({
  title,
  links,
}: {
  title: string;
  links: { href: string; label: string; external?: boolean }[];
}) {
  return (
    <div>
      <h3 className="text-xs font-medium uppercase tracking-[0.16em] text-mist-400">{title}</h3>
      <ul className="mt-3 space-y-2">
        {links.map((l) => (
          <li key={l.href}>
            {l.external ? (
              <a
                href={l.href}
                target="_blank"
                rel="noreferrer noopener"
                className="text-sm text-mist-300 transition hover:text-mist-100"
              >
                {l.label}
              </a>
            ) : (
              <Link href={l.href} className="text-sm text-mist-300 transition hover:text-mist-100">
                {l.label}
              </Link>
            )}
          </li>
        ))}
      </ul>
    </div>
  );
}
