import { fetchJson } from '@/lib/engine/http';
import type { IntelProvider } from './types';
import { emptySummary } from './types';
import type { Signal } from '@/lib/types';

interface UrlQueryResponse {
  err?: boolean;
  msg?: string;
  data?: {
    alerts?: { msg?: string; severity?: string }[];
    url_blacklist?: boolean;
    domain_blacklist?: boolean;
    url_whitelist?: boolean;
    domain_whitelist?: boolean;
    alias?: string;
    ip?: { ip?: string; country?: string; asn?: string; owner?: string; geo?: string };
    domain_age?: number;
  };
}

/**
 * urlquery.net — sandbox/IDS analysis of a URL. Optional API key (X-Api-Key).
 */
export const urlQueryProvider: IntelProvider = {
  id: 'urlquery',
  name: 'urlquery.net',
  description: 'Intrusion-detection sandbox reports for URLs.',
  envKeys: ['URLQUERY_API_KEY'],
  docsUrl: 'https://urlquery.net/api/',
  isConfigured: () => Boolean(process.env.URLQUERY_API_KEY?.trim()),
  async run(ctx) {
    const key = process.env.URLQUERY_API_KEY?.trim();
    if (!key) {
      return {
        provider: 'urlquery',
        available: false,
        skippedReason: 'Add URLQUERY_API_KEY to enable urlquery sandbox reports.',
        summary: emptySummary('urlquery', false),
        signals: [],
      };
    }
    const res = await fetchJson<UrlQueryResponse>(
      `https://urlquery.net/api/v1/url?key=${encodeURIComponent(key)}&url=${encodeURIComponent(ctx.url)}`,
      { timeoutMs: 6_000, signal: ctx.signal },
    );
    if (!res.ok || !res.data || res.data.err) {
      return {
        provider: 'urlquery',
        available: res.status !== 401 && res.status !== 403,
        skippedReason:
          res.status === 401 || res.status === 403
            ? 'urlquery rejected the API key.'
            : `urlquery lookup failed (${res.data?.msg ?? res.error ?? 'unknown error'}).`,
        summary: emptySummary('urlquery', false),
        signals: [],
      };
    }
    const d = res.data.data;
    const summary = emptySummary('urlquery', true);
    summary.details = (d ?? {}) as Record<string, unknown>;
    const signals: Signal[] = [];
    const alerts = d?.alerts ?? [];
    const blacklisted = Boolean(d?.url_blacklist || d?.domain_blacklist);
    if (blacklisted || alerts.length > 0) {
      signals.push({
        id: 'reputation.urlquery.alerts',
        category: 'reputation',
        title: blacklisted
          ? 'Blacklisted by urlquery.net'
          : `${alerts.length} sandbox alert${alerts.length === 1 ? '' : 's'}`,
        summary: 'urlquery.net flagged suspicious behaviour or a blacklist match for this URL.',
        weight: blacklisted ? 30 : Math.min(18, 6 + alerts.length * 2),
        severity: blacklisted ? 'high' : 'medium',
        evidence: {
          alerts: alerts.slice(0, 6),
          urlBlacklist: d?.url_blacklist,
          domainBlacklist: d?.domain_blacklist,
        },
      });
      summary.suspicious = alerts.length;
    } else {
      signals.push({
        id: 'reputation.urlquery.clean',
        category: 'reputation',
        title: 'No urlquery.net sandbox alerts',
        summary: 'urlquery.net reports no alerts or blacklist matches for this URL.',
        weight: -3,
        severity: 'info',
      });
    }
    return { provider: 'urlquery', available: true, summary, signals };
  },
};
