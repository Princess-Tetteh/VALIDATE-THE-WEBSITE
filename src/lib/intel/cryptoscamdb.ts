import { fetchJson } from '@/lib/engine/http';
import type { Signal } from '@/lib/types';

/**
 * CryptoScamDB — a keyless, community-maintained database of scam addresses
 * and domains. https://cryptoscamdb.org  (API: https://api.cryptoscamdb.org)
 */
interface CryptoScamCheck {
  success?: boolean;
  result?: {
    type?: 'address' | 'domain' | 'ip';
    entry?: {
      id?: string;
      name?: string;
      url?: string;
      category?: string;
      description?: string;
      addresses?: { address: string; type?: string }[];
      reports?: unknown[];
    };
  };
}

export async function checkCryptoScamAddresses(
  addresses: string[],
  signal?: AbortSignal,
): Promise<Signal[]> {
  if (addresses.length === 0) return [];
  const signals: Signal[] = [];
  const unique = [...new Set(addresses)].slice(0, 5);

  const hits = await Promise.all(
    unique.map(async (address) => {
      const res = await fetchJson<CryptoScamCheck>(
        `https://api.cryptoscamdb.org/v1/check/${encodeURIComponent(address)}`,
        { timeoutMs: 5_000, signal },
      );
      return { address, res };
    }),
  );

  for (const { address, res } of hits) {
    if (res.ok && res.data?.success && res.data.result?.entry) {
      const entry = res.data.result.entry;
      signals.push({
        id: 'reputation.cryptoscamdb.address',
        category: 'reputation',
        title: 'Wallet address is listed in CryptoScamDB',
        summary: `The page publishes wallet ${address.slice(0, 10)}…, which CryptoScamDB records as a scam address${entry.name ? ` ("${entry.name}")` : ''}.`,
        weight: 36,
        severity: 'critical',
        evidence: {
          address,
          name: entry.name ?? null,
          category: entry.category ?? null,
          description: entry.description ?? null,
        },
      });
    }
  }

  return signals;
}

export async function checkCryptoScamDomain(
  domain: string,
  signal?: AbortSignal,
): Promise<Signal[]> {
  const res = await fetchJson<CryptoScamCheck>(
    `https://api.cryptoscamdb.org/v1/check/${encodeURIComponent(domain)}`,
    { timeoutMs: 5_000, signal },
  ).catch(() => ({ ok: false as const, status: 0, data: null }));
  if (res.ok && res.data?.success && res.data.result?.entry) {
    const entry = res.data.result.entry;
    return [
      {
        id: 'reputation.cryptoscamdb.domain',
        category: 'reputation',
        title: 'Domain is listed in CryptoScamDB',
        summary: `CryptoScamDB has a scam entry for ${domain}${entry.category ? ` (${entry.category})` : ''}.`,
        weight: 34,
        severity: 'critical',
        evidence: { domain, name: entry.name ?? null, category: entry.category ?? null },
      },
    ];
  }
  return [];
}
