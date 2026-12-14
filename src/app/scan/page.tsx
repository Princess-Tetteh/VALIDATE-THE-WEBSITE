import type { Metadata } from 'next';
import { SiteHeader } from '@/components/SiteHeader';
import { SiteFooter } from '@/components/SiteFooter';
import { ScanPageClient } from '@/components/ScanPageClient';
import { DEMO_TARGETS } from '@/lib/engine/demo';
import { allChecks } from '@/lib/engine/checks';

export const metadata: Metadata = {
  title: 'Scan a website',
  description: 'Paste any website address and get a complete, evidence-backed trust report.',
};

export const dynamic = 'force-dynamic';

export default async function ScanPage({
  searchParams,
}: {
  searchParams: Promise<{ url?: string; target?: string; demo?: string }>;
}) {
  const params = await searchParams;
  const initialTarget = params.url ?? params.target ?? '';
  const demoOptions = DEMO_TARGETS.map((d) => ({
    target: d.target,
    label: d.label,
    description: d.description,
  }));
  const checkCount = allChecks().length;

  return (
    <div className="relative min-h-screen">
      <SiteHeader />
      <main className="mx-auto max-w-6xl px-4 pb-20 pt-12 sm:px-6">
        <div className="mx-auto mb-8 max-w-2xl text-center">
          <h1 className="text-balance text-3xl font-semibold tracking-tight text-mist-100 sm:text-4xl">
            Scan a website
          </h1>
          <p className="mt-3 text-mist-300">
            One address. {checkCount} live checks. A verdict you can read and evidence you can
            inspect.
          </p>
        </div>
        <ScanPageClient
          demoOptions={demoOptions}
          initialTarget={initialTarget}
          checkCount={checkCount}
        />
      </main>
      <SiteFooter />
    </div>
  );
}
