import Link from 'next/link';
import { SiteHeader } from '@/components/SiteHeader';
import { SiteFooter } from '@/components/SiteFooter';

export default function NotFound() {
  return (
    <div className="relative min-h-screen">
      <SiteHeader />
      <main className="mx-auto flex max-w-xl flex-col items-center px-4 py-32 text-center">
        <p className="font-mono text-sm text-signal-500">404</p>
        <h1 className="mt-3 text-3xl font-semibold tracking-tight text-mist-100">
          Nothing lives here.
        </h1>
        <p className="mt-3 text-mist-400">
          The page or report you asked for does not exist — or this deployment is stateless and did
          not store it.
        </p>
        <div className="mt-8 flex gap-3">
          <Link
            href="/"
            className="rounded-xl bg-signal-500 px-4 py-2.5 text-sm font-semibold text-ink-950 transition hover:bg-signal-400"
          >
            Home
          </Link>
          <Link
            href="/scan"
            className="rounded-xl border border-ink-600/70 px-4 py-2.5 text-sm text-mist-200 transition hover:border-ink-500"
          >
            Scan a site
          </Link>
        </div>
      </main>
      <SiteFooter />
    </div>
  );
}
