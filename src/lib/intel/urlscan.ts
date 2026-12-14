import { fetchJson } from '@/lib/engine/http';
import type { IntelProvider, IntelProviderResult, ProviderContext } from './types';
import { emptySummary } from './types';
import type { Signal } from '@/lib/types';

interface UrlscanSearchResult {
  results?: {
    task?: { url?: string; time?: string; uuid?: string };
    verdicts?: {
      overall?: {
        categories?: string[];
        score?: number;
        malicious?: boolean;
        hasVerdicts?: boolean;
      };
    };
  }[];
  total?: number;
}

interface UrlscanVerdict {
  score: number;
  categories: string[];
  brands: string[];
  malicious: boolean;
  hasVerdicts: boolean;
}

interface UrlscanResultResponse {
  task?: { uuid?: string; url?: string; time?: string; reportURL?: string };
  verdicts?: { overall?: UrlscanVerdict };
}

const BASE = 'https://urlscan.io/api/v1';

async function runUrlscan(
  ctx: ProviderContext,
  key: string | undefined,
): Promise<IntelProviderResult> {
  const summary = emptySummary('urlscan', true);
  const signals: Signal[] = [];
  const headers = key ? { 'api-key': key } : undefined;

  // Search for the most recent public scans of this domain.
  const query = ctx.registrableDomain
    ? `domain:${ctx.registrableDomain}`
    : `page.domain:${ctx.hostname}`;
  const search = await fetchJson<UrlscanSearchResult>(
    `${BASE}/search/?q=${encodeURIComponent(query)}&size=10`,
    { timeoutMs: 7_000, signal: ctx.signal, headers },
  );

  if (!search.ok) {
    return {
      provider: 'urlscan',
      available: search.status !== 401 && search.status !== 403,
      skippedReason:
        search.status === 401 || search.status === 403
          ? 'URLScan rejected the API key.'
          : `URLScan search failed (${search.error ?? 'unknown error'}).`,
      summary: emptySummary('urlscan', false),
      signals: [],
    };
  }

  const results = search.data?.results ?? [];
  if (results.length === 0) {
    summary.lastAnalysisDate = undefined;
    return {
      provider: 'urlscan',
      available: true,
      skippedReason: 'No public URLScan analysis exists for this domain yet.',
      summary,
      signals: [],
    };
  }

  // Inspect the most recent scan's verdict (public; no key needed for reads).
  const latest = results[0]!;
  const uuid = latest.task?.uuid;
  let verdict: UrlscanVerdict | null = null;
  if (uuid) {
    const resultRes = await fetchJson<UrlscanResultResponse>(`${BASE}/result/${uuid}/`, {
      timeoutMs: 6_000,
      signal: ctx.signal,
    });
    if (resultRes.ok) verdict = resultRes.data?.verdicts?.overall ?? null;
  }

  const scanTime = latest.task?.time;
  summary.lastAnalysisDate = scanTime;
  summary.permalink = uuid ? `https://urlscan.io/result/${uuid}/` : undefined;
  summary.details = {
    scansFound: search.data?.total ?? results.length,
    latestUuid: uuid,
    verdict,
  };

  const categories = verdict?.categories ?? latest.verdicts?.overall?.categories ?? [];
  const malicious = verdict?.malicious ?? latest.verdicts?.overall?.malicious ?? false;
  const score = verdict?.score ?? latest.verdicts?.overall?.score ?? 0;
  summary.categories = categories;

  if (malicious) {
    signals.push({
      id: 'reputation.urlscan.malicious',
      category: 'reputation',
      title: 'URLScan verdict: malicious',
      summary: 'URLScan classified a recent scan of this site as malicious.',
      weight: 30,
      severity: 'high',
      evidence: { verdict, uuid, categories },
    });
  } else if (categories.length > 0) {
    const risky = categories.some((c) =>
      /phishing|malware|scam|fraud|gambling|cryptocurrency/i.test(String(c)),
    );
    if (risky) {
      signals.push({
        id: 'reputation.urlscan.categories',
        category: 'reputation',
        title: `URLScan tagged this site: ${categories.join(', ')}`,
        summary: 'URLScan has observed activity consistent with a risky category.',
        weight: 14,
        severity: 'medium',
        evidence: { verdict, uuid, categories },
      });
    }
  }

  if (!malicious && results.length >= 3 && score === 0) {
    signals.push({
      id: 'reputation.urlscan.clean',
      category: 'reputation',
      title: `No public malicious verdict in ${results.length} independent scans`,
      summary: 'URLScan has scanned this domain repeatedly with a clean overall verdict.',
      weight: -4,
      severity: 'info',
      evidence: { scans: results.length, verdict },
    });
  }

  return { provider: 'urlscan', available: true, summary, signals };
}

export const urlscanProvider: IntelProvider = {
  id: 'urlscan',
  name: 'URLScan.io',
  description: 'Independent sandbox scans and verdicts of public web pages.',
  envKeys: ['URLSCAN_API_KEY'],
  docsUrl: 'https://urlscan.io/docs/api/',
  isConfigured: () => Boolean(process.env.URLSCAN_API_KEY?.trim()),
  async run(ctx) {
    try {
      return await runUrlscan(ctx, process.env.URLSCAN_API_KEY?.trim());
    } catch (error) {
      return {
        provider: 'urlscan',
        available: false,
        skippedReason: `URLScan lookup failed: ${(error as Error).message}`,
        summary: emptySummary('urlscan', false),
        signals: [],
      };
    }
  },
};
