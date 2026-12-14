import { fetchJson } from '@/lib/engine/http';
import type { IntelProvider } from './types';
import { emptySummary } from './types';
import type { Signal } from '@/lib/types';

const THREAT_TYPES = [
  'MALWARE',
  'SOCIAL_ENGINEERING',
  'UNWANTED_SOFTWARE',
  'POTENTIALLY_HARMFUL_APPLICATION',
] as const;

interface SafeBrowsingResponse {
  matches?: { threatType: string; platformType?: string; threat?: { url?: string } }[];
}

function firstKey(...names: string[]): string | undefined {
  for (const name of names) {
    const value = process.env[name]?.trim();
    if (value) return value;
  }
  return undefined;
}

/** Google Safe Browsing v4 — the classic key-based API. */
export const safeBrowsingProvider: IntelProvider = {
  id: 'google-safebrowsing',
  name: 'Google Safe Browsing',
  description: "Google's phishing and malware list, used by Chrome and Android.",
  envKeys: ['GOOGLE_SAFE_BROWSING_API_KEY', 'SAFE_BROWSING_API_KEY'],
  docsUrl: 'https://developers.google.com/safe-browsing/v4/get-started',
  isConfigured: () => Boolean(firstKey('GOOGLE_SAFE_BROWSING_API_KEY', 'SAFE_BROWSING_API_KEY')),
  async run(ctx) {
    const key = firstKey('GOOGLE_SAFE_BROWSING_API_KEY', 'SAFE_BROWSING_API_KEY');
    if (!key) {
      return {
        provider: 'google-safebrowsing',
        available: false,
        skippedReason: 'Add GOOGLE_SAFE_BROWSING_API_KEY to enable Google threat lists.',
        summary: emptySummary('google-safebrowsing', false),
        signals: [],
      };
    }
    const res = await fetchJson<SafeBrowsingResponse>(
      `https://safebrowsing.googleapis.com/v4/threatMatches:find?key=${encodeURIComponent(key)}`,
      {
        timeoutMs: 7_000,
        signal: ctx.signal,
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          client: { clientId: 'verdikt-scanner', clientVersion: '1.0.0' },
          threatInfo: {
            threatTypes: [...THREAT_TYPES],
            platformTypes: ['ANY_PLATFORM'],
            threatEntryTypes: ['URL'],
            threatEntries: [{ url: ctx.url }],
          },
        }),
      },
    );
    if (!res.ok) {
      return {
        provider: 'google-safebrowsing',
        available: res.status !== 400 && res.status !== 403,
        skippedReason:
          res.status === 400 || res.status === 403
            ? 'Google Safe Browsing rejected the API key or request.'
            : `Safe Browsing lookup failed (${res.error ?? 'unknown error'}).`,
        summary: emptySummary('google-safebrowsing', false),
        signals: [],
      };
    }
    const matches = res.data?.matches ?? [];
    const summary = emptySummary('google-safebrowsing', true);
    const signals: Signal[] = [];
    if (matches.length > 0) {
      const types = [...new Set(matches.map((m) => m.threatType))];
      summary.malicious = matches.length;
      summary.categories = types;
      signals.push({
        id: 'reputation.safebrowsing.match',
        category: 'reputation',
        title: 'Google Safe Browsing flagged this site',
        summary: `Google lists this URL as ${types.join(', ').toLowerCase().replace(/_/g, ' ')}. Chrome will show a warning to visitors.`,
        weight: 42,
        severity: 'critical',
        evidence: { threatTypes: types },
      });
    } else {
      signals.push({
        id: 'reputation.safebrowsing.clean',
        category: 'reputation',
        title: 'Not listed by Google Safe Browsing',
        summary: 'Google Safe Browsing has no phishing or malware listings for this URL.',
        weight: -8,
        severity: 'info',
      });
    }
    return { provider: 'google-safebrowsing', available: true, summary, signals };
  },
};

interface WebRiskResponse {
  threat?: { threatTypes?: string[]; expireTime?: string }[];
}

/** Google Web Risk — the newer lookup API (preferred when both exist). */
export const webRiskProvider: IntelProvider = {
  id: 'google-webrisk',
  name: 'Google Web Risk',
  description: "Google's enterprise phishing/malware lookup API.",
  envKeys: ['GOOGLE_WEBRISK_API_KEY'],
  docsUrl: 'https://cloud.google.com/web-risk/docs',
  isConfigured: () => Boolean(process.env.GOOGLE_WEBRISK_API_KEY?.trim()),
  async run(ctx) {
    const key = process.env.GOOGLE_WEBRISK_API_KEY?.trim();
    if (!key) {
      return {
        provider: 'google-webrisk',
        available: false,
        skippedReason: 'Add GOOGLE_WEBRISK_API_KEY to enable Google Web Risk lookups.',
        summary: emptySummary('google-webrisk', false),
        signals: [],
      };
    }
    const params = new URLSearchParams({
      key,
      uri: ctx.url,
      threatTypes: 'MALWARE',
    });
    params.append('threatTypes', 'SOCIAL_ENGINEERING');
    params.append('threatTypes', 'UNWANTED_SOFTWARE');
    const res = await fetchJson<WebRiskResponse>(
      `https://webrisk.googleapis.com/v1/uris:search?${params.toString()}`,
      { timeoutMs: 7_000, signal: ctx.signal },
    );
    if (!res.ok) {
      return {
        provider: 'google-webrisk',
        available: res.status !== 400 && res.status !== 403,
        skippedReason:
          res.status === 400 || res.status === 403
            ? 'Google Web Risk rejected the API key or request.'
            : `Web Risk lookup failed (${res.error ?? 'unknown error'}).`,
        summary: emptySummary('google-webrisk', false),
        signals: [],
      };
    }
    const types = (res.data?.threat ?? []).flatMap((t) => t.threatTypes ?? []);
    const summary = emptySummary('google-webrisk', true);
    summary.categories = [...new Set(types)];
    const signals: Signal[] = [];
    if (types.length > 0) {
      summary.malicious = types.length;
      signals.push({
        id: 'reputation.webrisk.match',
        category: 'reputation',
        title: 'Google Web Risk flagged this site',
        summary: `Google Web Risk lists this URL as ${[...new Set(types)].join(', ').toLowerCase().replace(/_/g, ' ')}.`,
        weight: 40,
        severity: 'critical',
        evidence: { threatTypes: [...new Set(types)] },
      });
    } else {
      signals.push({
        id: 'reputation.webrisk.clean',
        category: 'reputation',
        title: 'Not listed by Google Web Risk',
        summary: 'Google Web Risk has no threat listings for this URL.',
        weight: -6,
        severity: 'info',
      });
    }
    return { provider: 'google-webrisk', available: true, summary, signals };
  },
};
