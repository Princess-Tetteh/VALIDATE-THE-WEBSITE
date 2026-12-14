import type { IntelProvider } from './types';
import { emptySummary } from './types';
import type { Signal } from '@/lib/types';

/**
 * URLhaus (abuse.ch) — free, keyless malware URL feed.
 * https://urlhaus-api.abuse.ch/
 */
export const urlhausProvider: IntelProvider = {
  id: 'urlhaus',
  name: 'URLhaus (abuse.ch)',
  description: 'Free malware distribution feed — no API key required.',
  envKeys: [],
  docsUrl: 'https://urlhaus-api.abuse.ch/',
  isConfigured: () => true,
  async run(ctx) {
    const summary = emptySummary('urlhaus', true);
    const signals: Signal[] = [];
    const payload = new URLSearchParams({ url: ctx.url });

    try {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 6_000);
      const res = await fetch('https://urlhaus-api.abuse.ch/v1/url/', {
        method: 'POST',
        headers: {
          'content-type': 'application/x-www-form-urlencoded',
          accept: 'application/json',
        },
        body: payload.toString(),
        signal: ctx.signal ?? controller.signal,
        cache: 'no-store',
      });
      clearTimeout(timer);
      if (!res.ok) {
        return {
          provider: 'urlhaus',
          available: false,
          skippedReason: `URLhaus responded with HTTP ${res.status}.`,
          summary: emptySummary('urlhaus', false),
          signals: [],
        };
      }
      const json = (await res.json()) as {
        query_status?: string;
        url_status?: string;
        threat?: string;
        tags?: string[];
        date_added?: string;
      };

      if (
        json.query_status === 'is_listed' ||
        json.url_status === 'online' ||
        json.url_status === 'offline'
      ) {
        signals.push({
          id: 'reputation.urlhaus.listed',
          category: 'reputation',
          title: 'Listed in URLhaus malware feed',
          summary: 'URLhaus has recorded this URL as a malware distribution endpoint.',
          weight: 40,
          severity: 'critical',
          evidence: {
            status: json.url_status,
            threat: json.threat,
            tags: json.tags,
            added: json.date_added,
          },
        });
        summary.malicious = 1;
        summary.details = json;
      } else {
        signals.push({
          id: 'reputation.urlhaus.clean',
          category: 'reputation',
          title: 'Not listed in the URLhaus malware feed',
          summary: 'URLhaus has no malware distribution record for this URL.',
          weight: -3,
          severity: 'info',
        });
      }
      return { provider: 'urlhaus', available: true, summary, signals };
    } catch (error) {
      return {
        provider: 'urlhaus',
        available: false,
        skippedReason: `URLhaus lookup failed: ${(error as Error).message}`,
        summary: emptySummary('urlhaus', false),
        signals: [],
      };
    }
  },
};
