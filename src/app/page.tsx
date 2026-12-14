import { SiteHeader } from '@/components/SiteHeader';
import { HeroSection } from '@/components/HeroSection';
import { Ticker } from '@/components/Ticker';
import { HowItWorks } from '@/components/HowItWorks';
import { CheckCatalog, type CatalogItem } from '@/components/CheckCatalog';
import { Providers, type ProviderItem } from '@/components/Providers';
import { ApiTeaser } from '@/components/ApiTeaser';
import { SiteFooter } from '@/components/SiteFooter';
import { allChecks } from '@/lib/engine/checks';
import { INTEL_PROVIDERS } from '@/lib/intel';
import { DEMO_TARGETS } from '@/lib/engine/demo';

export const dynamic = 'force-dynamic';

export default function HomePage() {
  const all = allChecks();
  const checks: CatalogItem[] = all.map((c) => {
    const provider = INTEL_PROVIDERS.find((p) => `reputation.${p.id}` === c.id);
    return {
      id: c.id,
      category: c.category,
      title: c.title,
      description: c.description,
      needsKey: provider && provider.envKeys.length > 0 ? provider.envKeys : undefined,
    };
  });

  const providers: ProviderItem[] = INTEL_PROVIDERS.map((p) => ({
    id: p.id,
    name: p.name,
    description: p.description,
    envKeys: p.envKeys,
    docsUrl: p.docsUrl,
    configured: p.isConfigured(),
    keyless: p.envKeys.length === 0,
  }));

  const demoOptions = DEMO_TARGETS.map((d) => ({
    target: d.target,
    label: d.label,
    description: d.description,
  }));

  return (
    <div className="relative min-h-screen">
      <SiteHeader />
      <main>
        <HeroSection demoOptions={demoOptions} checkCount={all.length} />
        <Ticker />
        <HowItWorks checkCount={all.length} />
        <CheckCatalog items={checks} checkCount={all.length} />
        <Providers providers={providers} />
        <ApiTeaser />
      </main>
      <SiteFooter />
    </div>
  );
}
