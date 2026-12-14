import { fetchJson } from '@/lib/engine/http';
import type { IntelProvider } from './types';
import { emptySummary } from './types';
import type { Signal } from '@/lib/types';

interface AbuseResponse {
  data?: {
    ipAddress: string;
    abuseConfidenceScore: number;
    totalReports: number;
    numDistinctUsers: number;
    lastReportedAt?: string;
    usageType?: string;
    isp?: string;
    domain?: string;
    countryCode?: string;
  };
}

export const abuseIpDbProvider: IntelProvider = {
  id: 'abuseipdb',
  name: 'AbuseIPDB',
  description: 'Community abuse reports for the IP address that hosts the site.',
  envKeys: ['ABUSEIPDB_API_KEY'],
  docsUrl: 'https://www.abuseipdb.com/api',
  isConfigured: () => Boolean(process.env.ABUSEIPDB_API_KEY?.trim()),
  async run(ctx) {
    const key = process.env.ABUSEIPDB_API_KEY?.trim();
    if (!key) {
      return {
        provider: 'abuseipdb',
        available: false,
        skippedReason: 'Add ABUSEIPDB_API_KEY to check hosting-IP abuse history.',
        summary: emptySummary('abuseipdb', false),
        signals: [],
      };
    }
    // AbuseIPDB needs an IP; resolve the hostname client-side.
    let ip: string | null = null;
    try {
      const dns = await import('node:dns/promises');
      const res = await dns.lookup(ctx.hostname);
      ip = res.address;
    } catch {
      ip = null;
    }
    if (!ip) {
      return {
        provider: 'abuseipdb',
        available: true,
        skippedReason: 'Could not resolve the host to an IP address.',
        summary: emptySummary('abuseipdb', true),
        signals: [],
      };
    }

    const res = await fetchJson<AbuseResponse>(
      `https://api.abuseipdb.com/api/v2/check?ipAddress=${encodeURIComponent(ip)}&maxAgeInDays=90&verbose=true`,
      {
        timeoutMs: 7_000,
        signal: ctx.signal,
        headers: { Key: key, Accept: 'application/json' },
      },
    );

    if (!res.ok || !res.data?.data) {
      return {
        provider: 'abuseipdb',
        available: res.status !== 401 && res.status !== 403,
        skippedReason:
          res.status === 401 || res.status === 403
            ? 'AbuseIPDB rejected the API key.'
            : `AbuseIPDB lookup failed (${res.error ?? 'unknown error'}).`,
        summary: emptySummary('abuseipdb', false),
        signals: [],
      };
    }

    const d = res.data.data;
    const summary = emptySummary('abuseipdb', true);
    summary.details = {
      ip,
      abuseConfidenceScore: d.abuseConfidenceScore,
      totalReports: d.totalReports,
      isp: d.isp,
      countryCode: d.countryCode,
    };
    const signals: Signal[] = [];

    if (d.abuseConfidenceScore >= 50) {
      signals.push({
        id: 'reputation.abuseipdb.high',
        category: 'reputation',
        title: `Hosting IP has an abuse confidence score of ${d.abuseConfidenceScore}%`,
        summary: 'The server hosting this site has a significant history of abuse reports.',
        weight: Math.min(30, 14 + Math.round(d.abuseConfidenceScore / 5)),
        severity: d.abuseConfidenceScore >= 80 ? 'high' : 'medium',
        evidence: {
          ip,
          abuseConfidenceScore: d.abuseConfidenceScore,
          totalReports: d.totalReports,
          isp: d.isp,
        },
      });
    } else if (d.abuseConfidenceScore === 0 && d.totalReports === 0) {
      signals.push({
        id: 'reputation.abuseipdb.clean',
        category: 'reputation',
        title: 'Hosting IP has no abuse reports',
        summary: `AbuseIPDB has no abuse reports for ${ip} in the last 90 days.`,
        weight: -3,
        severity: 'info',
        evidence: { ip, isp: d.isp, usageType: d.usageType },
      });
    }

    return { provider: 'abuseipdb', available: true, summary, signals };
  },
};
