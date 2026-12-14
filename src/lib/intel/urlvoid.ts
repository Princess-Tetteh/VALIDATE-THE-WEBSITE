import { fetchJson } from '@/lib/engine/http';
import type { IntelProvider, IntelProviderResult, ProviderContext } from './types';
import { emptySummary } from './types';
import type { Signal } from '@/lib/types';

interface UrlVoidDetection {
  engines?: { engine: string; detected: boolean; result?: string }[];
  detection_count?: number;
  scan_date?: string;
  blacklists?: { engine: string; detected: boolean; result?: string }[];
}

interface UrlVoidResponse {
  status?: string;
  detections?: UrlVoidDetection[];
  domain?: { domain?: string; ip?: string; country?: string; age?: string };
}

async function runUrlVoid(ctx: ProviderContext, key: string): Promise<IntelProviderResult> {
  const domain = ctx.registrableDomain ?? ctx.hostname;
  const res = await fetchJson<UrlVoidResponse>(
    `https://api.urlvoid.com/v4/${encodeURIComponent(domain)}/detections?key=${encodeURIComponent(key)}`,
    { timeoutMs: 7_000, signal: ctx.signal },
  );
  if (!res.ok || !res.data) {
    return {
      provider: 'urlvoid',
      available: res.status !== 401 && res.status !== 403 && res.status !== 400,
      skippedReason:
        res.status === 401 || res.status === 403
          ? 'URLVoid rejected the API key.'
          : `URLVoid lookup failed (${res.error ?? 'unknown error'}).`,
      summary: emptySummary('urlvoid', false),
      signals: [],
    };
  }
  const summary = emptySummary('urlvoid', true);
  const signals: Signal[] = [];
  const detection = res.data.detections?.[0];
  const flaggedEngines = (detection?.blacklists ?? detection?.engines ?? []).filter(
    (e) => e.detected,
  );
  const count = detection?.detection_count ?? flaggedEngines.length;

  if (count > 0) {
    signals.push({
      id: 'reputation.urlvoid.flagged',
      category: 'reputation',
      title: `Detected by ${count} URLVoid engine${count === 1 ? '' : 's'}`,
      summary: 'URLVoid reports this domain on one or more security blacklists.',
      weight: Math.min(30, 14 + count * 2),
      severity: count >= 3 ? 'high' : 'medium',
      evidence: { count, engines: flaggedEngines.slice(0, 8), scanDate: detection?.scan_date },
    });
    summary.malicious = count;
  } else {
    signals.push({
      id: 'reputation.urlvoid.clean',
      category: 'reputation',
      title: 'No URLVoid blacklist detections',
      summary: 'URLVoid found no blacklist detections for this domain.',
      weight: -3,
      severity: 'info',
      evidence: { scanDate: detection?.scan_date },
    });
  }
  summary.lastAnalysisDate = detection?.scan_date;
  summary.details = res.data.domain as Record<string, unknown> | undefined;
  return { provider: 'urlvoid', available: true, summary, signals };
}

export const urlVoidProvider: IntelProvider = {
  id: 'urlvoid',
  name: 'URLVoid',
  description: 'Domain reputation across 30+ blacklists.',
  envKeys: ['URLVOID_API_KEY'],
  docsUrl: 'https://www.urlvoid.com/api/',
  isConfigured: () => Boolean(process.env.URLVOID_API_KEY?.trim()),
  async run(ctx) {
    const key = process.env.URLVOID_API_KEY?.trim();
    if (!key) {
      return {
        provider: 'urlvoid',
        available: false,
        skippedReason: 'Add URLVOID_API_KEY to enable blacklist reputation lookups.',
        summary: emptySummary('urlvoid', false),
        signals: [],
      };
    }
    try {
      return await runUrlVoid(ctx, key);
    } catch (error) {
      return {
        provider: 'urlvoid',
        available: false,
        skippedReason: `URLVoid lookup failed: ${(error as Error).message}`,
        summary: emptySummary('urlvoid', false),
        signals: [],
      };
    }
  },
};
