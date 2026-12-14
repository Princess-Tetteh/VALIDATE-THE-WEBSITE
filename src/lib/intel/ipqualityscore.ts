import { fetchJson } from '@/lib/engine/http';
import type { IntelProvider } from './types';
import { emptySummary } from './types';
import type { Signal } from '@/lib/types';

interface IqsResponse {
  success?: boolean;
  message?: string;
  unsafe?: boolean;
  risk_score?: number;
  domain_age?: { human?: string; timestamp?: number };
  dns_valid?: boolean;
  parking?: boolean;
  spamming?: boolean;
  malware?: boolean;
  phishing?: boolean;
  suspicious?: boolean;
  adult?: boolean;
  category?: string;
  domain_rank?: number;
  redirect_count?: number;
  domain?: string;
  ip_address?: string;
}

export const ipQualityScoreProvider: IntelProvider = {
  id: 'ipqualityscore',
  name: 'IPQualityScore',
  description: 'Fraud scores for URLs: phishing, malware, spam, parking and domain age.',
  envKeys: ['IPQUALITYSCORE_API_KEY'],
  docsUrl: 'https://ipqualityscore.com/documentation/malicious-url-scanner-api/overview',
  isConfigured: () => Boolean(process.env.IPQUALITYSCORE_API_KEY?.trim()),
  async run(ctx) {
    const key = process.env.IPQUALITYSCORE_API_KEY?.trim();
    if (!key) {
      return {
        provider: 'ipqualityscore',
        available: false,
        skippedReason: 'Add IPQUALITYSCORE_API_KEY to enable fraud scoring.',
        summary: emptySummary('ipqualityscore', false),
        signals: [],
      };
    }
    const res = await fetchJson<IqsResponse>(
      `https://ipqualityscore.com/api/json/url/${encodeURIComponent(key)}/${encodeURIComponent(ctx.url)}?strictness=1&fast=true`,
      { timeoutMs: 7_000, signal: ctx.signal },
    );
    if (!res.ok || !res.data || res.data.success === false) {
      return {
        provider: 'ipqualityscore',
        available: res.status !== 401 && res.status !== 403,
        skippedReason:
          res.status === 403
            ? 'IPQualityScore rejected the API key.'
            : `IPQualityScore lookup failed (${res.data?.message ?? res.error ?? 'unknown error'}).`,
        summary: emptySummary('ipqualityscore', false),
        signals: [],
      };
    }
    const d = res.data;
    const summary = emptySummary('ipqualityscore', true);
    summary.reputation = d.risk_score;
    summary.categories = d.category ? [d.category] : [];
    summary.details = d as Record<string, unknown>;
    const signals: Signal[] = [];

    const risk = d.risk_score ?? 0;
    if (d.unsafe || risk >= 75) {
      signals.push({
        id: 'reputation.ipqualityscore.unsafe',
        category: 'reputation',
        title: `IPQualityScore risk score ${risk}/100 — unsafe`,
        summary: 'IPQualityScore has flagged this URL pattern as fraudulent or malicious.',
        weight: Math.min(35, 12 + Math.round(risk / 4)),
        severity: risk >= 85 ? 'high' : 'medium',
        evidence: {
          risk,
          phishing: d.phishing,
          malware: d.malware,
          spamming: d.spamming,
          suspicious: d.suspicious,
          category: d.category,
        },
      });
    } else if (risk > 0) {
      signals.push({
        id: 'reputation.ipqualityscore.risk',
        category: 'reputation',
        title: `IPQualityScore risk score ${risk}/100`,
        summary: 'IPQualityScore sees moderate risk signals on this URL.',
        weight: Math.min(14, Math.round(risk / 8)),
        severity: 'low',
        evidence: { risk, phishing: d.phishing, malware: d.malware, category: d.category },
      });
    } else {
      signals.push({
        id: 'reputation.ipqualityscore.clean',
        category: 'reputation',
        title: 'IPQualityScore risk score 0/100',
        summary: 'IPQualityScore sees no fraud indicators on this URL.',
        weight: -5,
        severity: 'info',
        evidence: { domainAge: d.domain_age?.human, domainRank: d.domain_rank },
      });
    }
    if (d.domain_age?.human)
      summary.details = { ...summary.details, domainAgeHuman: d.domain_age.human };
    return { provider: 'ipqualityscore', available: true, summary, signals };
  },
};
