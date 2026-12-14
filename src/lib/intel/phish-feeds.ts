import type { IntelProvider, IntelProviderResult, ProviderContext } from './types';
import { emptySummary } from './types';
import type { Signal } from '@/lib/types';

async function timedFetch(url: string, init: RequestInit, ms = 6_000, external?: AbortSignal) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), ms);
  try {
    return await fetch(url, { ...init, signal: external ?? controller.signal, cache: 'no-store' });
  } finally {
    clearTimeout(timer);
  }
}

/**
 * OpenPhish — free community phishing feed. Public JSON feed (no key) plus an
 * optional commercial API key for the full feed.
 */
export const openPhishProvider: IntelProvider = {
  id: 'openphish',
  name: 'OpenPhish',
  description: 'Community phishing feed — the public feed needs no API key.',
  envKeys: ['OPENPHISH_API_KEY'],
  docsUrl: 'https://openphish.com/phishing_feeds.html',
  isConfigured: () => true,
  async run(ctx) {
    const summary = emptySummary('openphish', true);
    const key = process.env.OPENPHISH_API_KEY?.trim();
    const signals: Signal[] = [];
    try {
      const endpoint = key
        ? `https://openphish.com/feed.txt?key=${encodeURIComponent(key)}`
        : 'https://openphish.com/feed.txt';
      const res = await timedFetch(
        endpoint,
        { headers: { accept: 'text/plain' } },
        7_000,
        ctx.signal,
      );
      if (!res.ok) {
        return {
          provider: 'openphish',
          available: false,
          skippedReason: `OpenPhish feed responded with HTTP ${res.status}.`,
          summary: emptySummary('openphish', false),
          signals: [],
        };
      }
      const text = (await res.text()).slice(0, 600_000);
      const lines = text.split(/\r?\n/).filter(Boolean);
      const hostMatches = lines.filter((line) => {
        try {
          const u = new URL(line);
          if (u.hostname === ctx.hostname) return true;
          if (ctx.registrableDomain) {
            return (
              u.hostname === ctx.registrableDomain ||
              u.hostname.endsWith(`.${ctx.registrableDomain}`)
            );
          }
          return false;
        } catch {
          return false;
        }
      });
      const exactMatch = lines.some((line) => line === ctx.url || line.startsWith(`${ctx.url}?`));
      const listed = exactMatch || hostMatches.length > 0;
      summary.details = {
        feedSize: lines.length,
        hostMatches: hostMatches.slice(0, 5),
        exactMatch,
      };
      if (listed) {
        summary.malicious = 1;
        signals.push({
          id: 'reputation.openphish.listed',
          category: 'reputation',
          title: 'Listed in the OpenPhish phishing feed',
          summary: 'OpenPhish currently lists this URL (or its domain) as an active phishing site.',
          weight: 38,
          severity: 'critical',
          evidence: { hostMatches: hostMatches.slice(0, 5), exactMatch },
        });
      } else {
        signals.push({
          id: 'reputation.openphish.clean',
          category: 'reputation',
          title: 'Not listed in the OpenPhish phishing feed',
          summary: `OpenPhish checks against ${lines.length.toLocaleString()} active phishing URLs found no match.`,
          weight: -5,
          severity: 'info',
          evidence: { feedSize: lines.length },
        });
      }
      return { provider: 'openphish', available: true, summary, signals };
    } catch (error) {
      return {
        provider: 'openphish',
        available: false,
        skippedReason: `OpenPhish lookup failed: ${(error as Error).message}`,
        summary: emptySummary('openphish', false),
        signals: [],
      };
    }
  },
};

interface PhishTankResponse {
  results?: {
    in_database: boolean;
    verified?: boolean;
    phish_id?: string;
    phish_detail_page?: string;
  }[];
}

/**
 * PhishTank — verified phishing reports. Needs a free app key.
 */
export const phishtankProvider: IntelProvider = {
  id: 'phishtank',
  name: 'PhishTank',
  description: 'Community-verified phishing reports (free app key required).',
  envKeys: ['PHISHTANK_API_KEY'],
  docsUrl: 'https://phishtank.org/api_info.php',
  isConfigured: () => Boolean(process.env.PHISHTANK_API_KEY?.trim()),
  async run(ctx) {
    const key = process.env.PHISHTANK_API_KEY?.trim();
    if (!key) {
      return {
        provider: 'phishtank',
        available: false,
        skippedReason: 'Add PHISHTANK_API_KEY to check verified phishing reports.',
        summary: emptySummary('phishtank', false),
        signals: [],
      };
    }
    try {
      const body = new URLSearchParams({
        url: ctx.url,
        format: 'json',
        app_key: key,
      });
      const res = await timedFetch(
        'https://checkurl.phishtank.com/checkurl/',
        {
          method: 'POST',
          headers: {
            'content-type': 'application/x-www-form-urlencoded',
            accept: 'application/json',
            'user-agent': 'phishtank/verdikt-scanner',
          },
          body: body.toString(),
        },
        7_000,
        ctx.signal,
      );
      if (!res.ok) {
        return {
          provider: 'phishtank',
          available: false,
          skippedReason: `PhishTank responded with HTTP ${res.status}.`,
          summary: emptySummary('phishtank', false),
          signals: [],
        };
      }
      const json = (await res.json()) as PhishTankResponse;
      const result = json.results?.[0];
      const summary = emptySummary('phishtank', true);
      summary.details = {
        inDatabase: result?.in_database ?? false,
        verified: result?.verified ?? false,
      };
      const signals: Signal[] = [];
      if (result?.in_database) {
        summary.malicious = 1;
        signals.push({
          id: 'reputation.phishtank.listed',
          category: 'reputation',
          title: 'Listed in PhishTank',
          summary: result.verified
            ? 'PhishTank has verified this URL as a phishing site.'
            : 'PhishTank has a pending report classifying this URL as phishing.',
          weight: result.verified ? 38 : 22,
          severity: result.verified ? 'critical' : 'medium',
          evidence: {
            verified: result.verified,
            phishId: result.phish_id,
            detail: result.phish_detail_page,
          },
        });
      } else {
        signals.push({
          id: 'reputation.phishtank.clean',
          category: 'reputation',
          title: 'Not listed in PhishTank',
          summary: 'PhishTank has no phishing reports for this URL.',
          weight: -4,
          severity: 'info',
        });
      }
      return { provider: 'phishtank', available: true, summary, signals };
    } catch (error) {
      return {
        provider: 'phishtank',
        available: false,
        skippedReason: `PhishTank lookup failed: ${(error as Error).message}`,
        summary: emptySummary('phishtank', false),
        signals: [],
      };
    }
  },
};

export type { ProviderContext, IntelProviderResult };
