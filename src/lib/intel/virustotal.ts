import { fetchJson } from '@/lib/engine/http';
import type { IntelProvider, IntelProviderResult, ProviderContext } from './types';
import { emptySummary } from './types';
import type { Signal } from '@/lib/types';

const BASE = 'https://www.virustotal.com/api/v3';

interface VtAnalysisStats {
  malicious: number;
  suspicious: number;
  undetected: number;
  harmless: number;
  timeout: number;
  'confirmed-timeout'?: number;
  failure?: number;
  'type-unsupported'?: number;
}

interface VtUrlResponse {
  data?: {
    id: string;
    attributes?: {
      last_analysis_stats?: VtAnalysisStats;
      last_analysis_date?: number;
      reputation?: number;
      categories?: Record<string, string>;
      title?: string;
      last_final_url?: string;
    };
  };
  error?: { code: string; message: string };
}

interface VtDomainResponse {
  data?: {
    id: string;
    attributes?: {
      last_analysis_stats?: VtAnalysisStats;
      last_analysis_date?: number;
      reputation?: number;
      categories?: Record<string, string>;
      registrar?: string;
      creation_date?: number;
      whois?: string;
      tags?: string[];
    };
  };
}

function urlId(url: string): string {
  // VirusTotal v3 expects the base64url (no padding) of the URL, or an sha256.
  const b64 = Buffer.from(url, 'utf8').toString('base64').replace(/\+/g, '-').replace(/\//g, '_');
  return b64.replace(/=+$/, '');
}

async function vtGet<T>(path: string, key: string, signal?: AbortSignal) {
  return fetchJson<T>(`${BASE}${path}`, {
    timeoutMs: 7_000,
    signal,
    headers: { 'x-apikey': key },
  });
}

async function runVirusTotal(ctx: ProviderContext, key: string): Promise<IntelProviderResult> {
  const summary = emptySummary('virustotal', true);
  const signals: Signal[] = [];

  // 1. URL report (fast path, no submission).
  const urlLookup = await vtGet<VtUrlResponse>(`/urls/${urlId(ctx.url)}`, key, ctx.signal);
  let stats: VtAnalysisStats | undefined;
  let reputation: number | undefined;
  let analysisDate: number | undefined;
  let categories: string[] = [];
  let source: 'url' | 'domain' | null = null;

  if (urlLookup.ok && urlLookup.data?.data?.attributes) {
    const attrs = urlLookup.data.data.attributes;
    stats = attrs.last_analysis_stats;
    reputation = attrs.reputation;
    analysisDate = attrs.last_analysis_date;
    categories = Object.values(attrs.categories ?? {});
    source = 'url';
  }

  // 2. Domain report fallback (covers the registrable domain).
  if (!stats && ctx.registrableDomain) {
    const domLookup = await vtGet<VtDomainResponse>(
      `/domains/${ctx.registrableDomain}`,
      key,
      ctx.signal,
    );
    if (domLookup.ok && domLookup.data?.data?.attributes) {
      const attrs = domLookup.data.data.attributes;
      stats = attrs.last_analysis_stats;
      reputation = attrs.reputation;
      analysisDate = attrs.last_analysis_date;
      categories = Object.values(attrs.categories ?? {});
      source = 'domain';
    }
  }

  if (!stats) {
    summary.available = urlLookup.status !== 401 && urlLookup.status !== 403;
    if (urlLookup.status === 401 || urlLookup.status === 403) {
      summary.available = false;
      return {
        provider: 'virustotal',
        available: false,
        skippedReason: 'VirusTotal rejected the API key (401/403).',
        summary,
        signals: [],
      };
    }
    return {
      provider: 'virustotal',
      available: true,
      skippedReason: 'No VirusTotal report exists for this URL or domain yet.',
      summary,
      signals: [],
    };
  }

  const malicious = stats.malicious ?? 0;
  const suspicious = stats.suspicious ?? 0;
  const harmless = stats.harmless ?? 0;
  const undetected = stats.undetected ?? 0;

  summary.malicious = malicious;
  summary.suspicious = suspicious;
  summary.harmless = harmless;
  summary.undetected = undetected;
  summary.reputation = reputation;
  summary.categories = categories;
  summary.lastAnalysisDate = analysisDate ? new Date(analysisDate * 1000).toISOString() : undefined;
  summary.permalink = ctx.registrableDomain
    ? `https://www.virustotal.com/gui/domain/${ctx.registrableDomain}`
    : undefined;
  summary.details = { source, stats };

  const flagged = malicious + suspicious;
  if (malicious > 0) {
    const weight = Math.min(45, 12 + malicious * 3) + (malicious >= 5 ? 8 : 0);
    signals.push({
      id: 'reputation.virustotal.malicious',
      category: 'reputation',
      title: `Flagged by ${malicious} of ${malicious + undetected + harmless + suspicious} security vendors`,
      summary:
        malicious >= 5
          ? 'Multiple independent security vendors mark this site as malicious. Treat with extreme caution.'
          : 'At least one security vendor marks this site as malicious. Verify before sharing data or paying.',
      weight,
      severity: malicious >= 5 ? 'critical' : 'high',
      evidence: { malicious, suspicious, harmless, undetected, source, categories },
    });
  }
  if (suspicious > 0 && malicious === 0) {
    signals.push({
      id: 'reputation.virustotal.suspicious',
      category: 'reputation',
      title: `Flagged as suspicious by ${suspicious} security vendor${suspicious === 1 ? '' : 's'}`,
      summary: 'A security vendor has concerns about this site.',
      weight: Math.min(20, 8 + suspicious * 2),
      severity: 'medium',
      evidence: { suspicious, source, categories },
    });
  }
  if (flagged === 0 && harmless + undetected >= 10) {
    signals.push({
      id: 'reputation.virustotal.clean',
      category: 'reputation',
      title: `Clean across ${harmless + undetected} security vendors`,
      summary: 'VirusTotal has no malicious or suspicious detections for this site.',
      weight: -8,
      severity: 'info',
      evidence: { harmless, undetected, reputation, source },
    });
  }

  if (reputation !== undefined && reputation < -10 && malicious === 0) {
    signals.push({
      id: 'reputation.virustotal.negative',
      category: 'reputation',
      title: 'Negative community reputation score',
      summary: 'VirusTotal users have rated this site negatively.',
      weight: 10,
      severity: 'medium',
      evidence: { reputation },
    });
  }

  return { provider: 'virustotal', available: true, summary, signals };
}

export const virusTotalProvider: IntelProvider = {
  id: 'virustotal',
  name: 'VirusTotal',
  description: 'Aggregated malware and phishing detections from 70+ security vendors.',
  envKeys: ['VIRUSTOTAL_API_KEY'],
  docsUrl: 'https://docs.virustotal.com/reference/overview',
  isConfigured: () =>
    Boolean(process.env.VIRUSTOTAL_API_KEY && process.env.VIRUSTOTAL_API_KEY.trim()),
  async run(ctx) {
    const key = process.env.VIRUSTOTAL_API_KEY?.trim();
    if (!key) {
      return {
        provider: 'virustotal',
        available: false,
        skippedReason: 'Add VIRUSTOTAL_API_KEY to enable vendor detections.',
        summary: emptySummary('virustotal', false),
        signals: [],
      };
    }
    try {
      return await runVirusTotal(ctx, key);
    } catch (error) {
      return {
        provider: 'virustotal',
        available: false,
        skippedReason: `VirusTotal lookup failed: ${(error as Error).message}`,
        summary: emptySummary('virustotal', false),
        signals: [],
      };
    }
  },
};
