import { INTEL_PROVIDERS } from '@/lib/intel';
import { queryDnsbl, dnsblSignals } from '@/lib/intel/dnsbl';
import { checkCryptoScamDomain } from '@/lib/intel/cryptoscamdb';
import type { IntelProviderResult } from '@/lib/intel/types';
import { buildResult, skippedCheck, signal, type VerdictCheck } from '../registry';
import type { Signal } from '@/lib/types';

const HISTORY_META = {
  id: 'reputation.wayback.history',
  category: 'reputation' as const,
  title: 'Web archive history',
  description:
    'Checks the Internet Archive for how long the domain has been publicly visible and whether its content changed abruptly.',
};

export const waybackHistoryCheck: VerdictCheck = {
  ...HISTORY_META,
  offline: true,
  async run(ctx) {
    const wb = await ctx.wayback();
    if (!wb.available) {
      return skippedCheck(HISTORY_META, wb.error ?? 'The Internet Archive did not respond.');
    }
    const signals: Signal[] = [];
    if (!wb.archived) {
      signals.push(
        signal({
          id: 'reputation.wayback.never-archived',
          category: 'reputation',
          title: 'Never archived by the Internet Archive',
          summary:
            'Popular or long-lived sites are almost always archived. Never having been captured is common for brand-new scam domains.',
          weight: 12,
          severity: 'medium',
          evidence: { snapshotCount: wb.snapshotCount },
        }),
      );
    } else if (wb.snapshotCount >= 40) {
      const firstYear = wb.firstSeen ? wb.firstSeen.slice(0, 4) : null;
      signals.push(
        signal({
          id: 'reputation.wayback.well-archived',
          category: 'reputation',
          title: `Archived ${wb.snapshotCount}+ times${firstYear ? ` since ${firstYear}` : ''}`,
          summary:
            'A long, continuous archive history is a strong indicator of an established website.',
          weight: -8,
          severity: 'info',
          evidence: {
            firstSeen: wb.firstSeen,
            lastSeen: wb.lastSeen,
            snapshotCount: wb.snapshotCount,
          },
        }),
      );
    } else {
      signals.push(
        signal({
          id: 'reputation.wayback.some-history',
          category: 'reputation',
          title: `Archived ${wb.snapshotCount} time${wb.snapshotCount === 1 ? '' : 's'}`,
          summary: wb.firstSeen
            ? `The Internet Archive first captured this domain in ${wb.firstSeen.slice(0, 4)}.`
            : 'The domain has a small archive history.',
          weight: -2,
          severity: 'info',
          evidence: {
            firstSeen: wb.firstSeen,
            lastSeen: wb.lastSeen,
            snapshotCount: wb.snapshotCount,
          },
        }),
      );
    }
    return buildResult(HISTORY_META, signals, { data: { ...wb } });
  },
};

/**
 * Wrap one external intel provider as a Verdikt check.
 * Providers that are not configured report a skipped check that names the
 * exact env var needed — the UI and docs both surface this.
 */
export function providerCheck(provider: (typeof INTEL_PROVIDERS)[number]): VerdictCheck {
  const meta = {
    id: `reputation.${provider.id}`,
    category: 'reputation' as const,
    title: provider.name,
    description: provider.description,
  };
  return {
    ...meta,
    offline: true,
    async run(ctx) {
      if (!provider.isConfigured() && provider.envKeys.length > 0) {
        return skippedCheck(meta, `Requires ${provider.envKeys[0]}. ${provider.description}`);
      }
      const result: IntelProviderResult = await provider.run({
        target: ctx.target.target,
        hostname: ctx.target.hostname,
        registrableDomain: ctx.target.registrableDomain,
        url: ctx.target.url,
        signal: ctx.budget.signal(),
      });
      if (!result.available) {
        return skippedCheck(meta, result.skippedReason ?? 'The provider did not respond.');
      }
      if (result.signals.length === 0 && result.skippedReason) {
        return skippedCheck(meta, result.skippedReason);
      }
      return buildResult(meta, result.signals, {
        data: { summary: result.summary, raw: result.raw },
      });
    },
  };
}

const DNSBL_META = {
  id: 'reputation.dnsbl',
  category: 'reputation' as const,
  title: 'DNS blocklists',
  description: 'Keyless lookups against Spamhaus DBL/ZRD and SURBL.',
};

/** Keyless DNS blocklist membership (Spamhaus DBL, ZRD, SURBL). */
export const dnsblCheck: VerdictCheck = {
  ...DNSBL_META,
  offline: true,
  async run(ctx) {
    if (ctx.target.isIp) {
      return skippedCheck(DNSBL_META, 'IP addresses are not covered by domain blocklists.');
    }
    const domain = ctx.target.registrableDomain ?? ctx.target.hostname;
    const outcome = await queryDnsbl(ctx.target.registrableDomain, ctx.target.hostname);
    const signals = dnsblSignals(outcome, domain);
    if (signals.length === 0) {
      return skippedCheck(
        DNSBL_META,
        'Blocklist queries were refused (public resolvers are blocked by Spamhaus) or timed out.',
      );
    }
    return buildResult(DNSBL_META, signals, { data: { results: outcome.results } });
  },
};

const SCAMDB_META = {
  id: 'reputation.cryptoscamdb',
  category: 'reputation' as const,
  title: 'CryptoScamDB',
  description: 'Keyless database of crypto scam domains and addresses.',
};

export const cryptoScamDbCheck: VerdictCheck = {
  ...SCAMDB_META,
  offline: true,
  async run(ctx) {
    if (ctx.target.isIp) return skippedCheck(SCAMDB_META, 'IP addresses are not covered.');
    const domain = ctx.target.registrableDomain ?? ctx.target.hostname;
    const signals = await checkCryptoScamDomain(domain, ctx.budget.signal());
    if (signals.length === 0) {
      return buildResult(SCAMDB_META, [
        signal({
          id: 'reputation.cryptoscamdb.clean',
          category: 'reputation',
          title: 'No CryptoScamDB entry',
          summary: 'CryptoScamDB has no scam report for this domain.',
          weight: -1,
          severity: 'info',
        }),
      ]);
    }
    return buildResult(SCAMDB_META, signals);
  },
};

export function reputationProviderChecks(): VerdictCheck[] {
  return [
    waybackHistoryCheck,
    dnsblCheck,
    cryptoScamDbCheck,
    ...INTEL_PROVIDERS.map(providerCheck),
  ];
}
