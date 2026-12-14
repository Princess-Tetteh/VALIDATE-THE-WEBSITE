import { fetchJson } from '@/lib/engine/http';
import type { IntelProvider, IntelProviderResult, ProviderContext } from './types';
import { emptySummary } from './types';
import type { Signal } from '@/lib/types';

interface ScamAdviserResponse {
  status?: string;
  trust_score?: number;
  domain?: string;
  messages?: { message?: string; severity?: string }[];
  raw?: Record<string, unknown>;
}

/**
 * ScamAdviser pocket API — trust score 1-100 for a domain.
 * Their public API uses `?domain=` and an API key (ScamAdviser Pocket API).
 */
export const scamAdviserProvider: IntelProvider = {
  id: 'scamadviser',
  name: 'ScamAdviser',
  description: 'Independent trust score for online shops and websites.',
  envKeys: ['SCAMADVISER_API_KEY'],
  docsUrl: 'https://www.scamadviser.com/scamadviserapi',
  isConfigured: () => Boolean(process.env.SCAMADVISER_API_KEY?.trim()),
  async run(ctx) {
    const key = process.env.SCAMADVISER_API_KEY?.trim();
    if (!key) {
      return {
        provider: 'scamadviser',
        available: false,
        skippedReason: 'Add SCAMADVISER_API_KEY to include the ScamAdviser trust score.',
        summary: emptySummary('scamadviser', false),
        signals: [],
      };
    }
    const domain = ctx.registrableDomain ?? ctx.hostname;
    const res = await fetchJson<ScamAdviserResponse>(
      `https://www.scamadviser.com/api/v1/pocket/?domain=${encodeURIComponent(domain)}&apikey=${encodeURIComponent(key)}`,
      { timeoutMs: 7_000, signal: ctx.signal },
    );
    if (!res.ok || !res.data) {
      return {
        provider: 'scamadviser',
        available: res.status !== 401 && res.status !== 403,
        skippedReason:
          res.status === 401 || res.status === 403
            ? 'ScamAdviser rejected the API key.'
            : `ScamAdviser lookup failed (${res.error ?? 'unknown error'}).`,
        summary: emptySummary('scamadviser', false),
        signals: [],
      };
    }
    const d = res.data;
    const score = typeof d.trust_score === 'number' ? d.trust_score : null;
    const summary = emptySummary('scamadviser', true);
    summary.reputation = score ?? undefined;
    summary.details = { trustScore: score, status: d.status };
    const signals: Signal[] = [];
    if (score !== null) {
      if (score < 40) {
        signals.push({
          id: 'reputation.scamadviser.low',
          category: 'reputation',
          title: `ScamAdviser trust score: ${score}/100`,
          summary: 'ScamAdviser rates this site as high-risk.',
          weight: 24,
          severity: score < 20 ? 'high' : 'medium',
          evidence: { trustScore: score },
        });
      } else if (score >= 80) {
        signals.push({
          id: 'reputation.scamadviser.high',
          category: 'reputation',
          title: `ScamAdviser trust score: ${score}/100`,
          summary: 'ScamAdviser rates this site as trustworthy.',
          weight: -6,
          severity: 'info',
          evidence: { trustScore: score },
        });
      }
    }
    return { provider: 'scamadviser', available: true, summary, signals };
  },
};

export type { ProviderContext, IntelProviderResult };
