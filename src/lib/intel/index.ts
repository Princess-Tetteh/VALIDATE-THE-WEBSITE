import type { IntelProvider, IntelProviderResult, ProviderContext } from './types';
import { emptySummary } from './types';
import { virusTotalProvider } from './virustotal';
import { urlscanProvider } from './urlscan';
import { abuseIpDbProvider } from './abuseipdb';
import { urlhausProvider } from './urlhaus';
import { urlVoidProvider } from './urlvoid';
import { ipQualityScoreProvider } from './ipqualityscore';
import { safeBrowsingProvider, webRiskProvider } from './google-safebrowsing';
import { phishtankProvider, openPhishProvider } from './phish-feeds';
import { urlQueryProvider } from './urlquery';
import { scamAdviserProvider } from './scamadviser';

export const INTEL_PROVIDERS: IntelProvider[] = [
  safeBrowsingProvider,
  webRiskProvider,
  virusTotalProvider,
  urlscanProvider,
  urlhausProvider,
  openPhishProvider,
  phishtankProvider,
  abuseIpDbProvider,
  ipQualityScoreProvider,
  urlVoidProvider,
  urlQueryProvider,
  scamAdviserProvider,
];

export interface IntelRunResult {
  results: IntelProviderResult[];
  signals: IntelProviderResult['signals'];
  summary: { provider: string; configured: boolean; available: boolean }[];
}

/**
 * Run every intel provider in parallel. Providers that are not configured
 * short-circuit with `available: false`; configured providers are bounded by the
 * caller-provided AbortSignal so a slow API never sinks the whole scan.
 */
export async function runIntel(ctx: ProviderContext): Promise<IntelRunResult> {
  const results = await Promise.all(
    INTEL_PROVIDERS.map(async (provider) => {
      try {
        return await provider.run(ctx);
      } catch (error) {
        return {
          provider: provider.id,
          available: false,
          skippedReason: `Provider error: ${(error as Error).message}`,
          summary: emptySummary(provider.id, false),
          signals: [],
        } satisfies IntelProviderResult;
      }
    }),
  );

  return {
    results,
    signals: results.flatMap((r) => r.signals),
    summary: INTEL_PROVIDERS.map((p, i) => ({
      provider: p.id,
      configured: p.isConfigured(),
      available: results[i]?.available ?? false,
    })),
  };
}

export function configuredProviders(): {
  id: string;
  name: string;
  configured: boolean;
  envKeys: string[];
  docsUrl: string;
  description: string;
}[] {
  return INTEL_PROVIDERS.map((p) => ({
    id: p.id,
    name: p.name,
    configured: p.isConfigured(),
    envKeys: p.envKeys,
    docsUrl: p.docsUrl,
    description: p.description,
  }));
}

export type { IntelProvider, IntelProviderResult, ProviderContext };
export { emptySummary };
