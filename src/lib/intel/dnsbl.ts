import dns from 'node:dns/promises';
import type { Signal } from '@/lib/types';

/**
 * Keyless DNS blocklists.
 *
 *  - Spamhaus DBL  <zone>.dbl.spamhaus.org  → domains seen in spam/malware
 *  - Spamhaus ZRD  <zone>.zrd.spamhaus.org  → domains in active malware/abuse
 *  - SURBL         <zone>.multi.surbl.org   → URIs in spam
 *  - URIBL         <zone>.black.uribl.com   → URIs in spam (optional)
 *
 * Public resolvers (8.8.8.8, 1.1.1.1) are blocked by Spamhaus and return
 * 127.255.255.254 ("query refused - public resolver"). We treat that as
 * "unknown", never as clean.
 */

const BLOCKLISTS: { id: string; name: string; zone: string; codes: Record<string, string> }[] = [
  {
    id: 'spamhaus-dbl',
    name: 'Spamhaus DBL',
    zone: 'dbl.spamhaus.org',
    codes: {
      '127.0.1.2': 'spam domain',
      '127.0.1.4': 'phishing domain',
      '127.0.1.5': 'malware domain',
      '127.0.1.6': 'botnet command & control',
      '127.0.1.102': 'abused legitimate domain',
      '127.0.1.103': 'domain used in abusive redirect',
    },
  },
  {
    id: 'spamhaus-zrd',
    name: 'Spamhaus ZRD',
    zone: 'zrd.spamhaus.org',
    codes: {
      '127.0.0.2': 'spam',
      '127.0.0.4': 'phishing',
      '127.0.0.6': 'botnet C&C',
      '127.0.0.102': 'compromised/abused host',
      '127.0.0.104': 'malware host',
    },
  },
  {
    id: 'surbl',
    name: 'SURBL',
    zone: 'multi.surbl.org',
    codes: {
      '127.0.0.2': 'spam URI',
      '127.0.0.4': 'phishing URI',
      '127.0.0.8': 'malware URI',
    },
  },
];

interface LookupResult {
  listId: string;
  listName: string;
  listed: boolean;
  reason?: string;
  unknown: boolean;
  code?: string;
  detail?: string;
}

async function queryZone(host: string): Promise<string[]> {
  const resolver = new dns.Resolver();
  resolver.setServers(['8.8.8.8', '1.1.1.1']);
  try {
    return await resolver.resolve4(host);
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code;
    if (code === 'ENOTFOUND' || code === 'ENODATA') return [];
    return ['ERROR'];
  }
}

function interpret(list: (typeof BLOCKLISTS)[number], answers: string[]): LookupResult {
  const base = { listId: list.id, listName: list.name };
  if (answers.includes('ERROR') && answers.length === 1) {
    return { ...base, listed: false, unknown: true, detail: 'resolver error' };
  }
  const refused = answers.find(
    (a) => a === '127.255.255.254' || a === '127.255.255.252' || a === '127.255.255.255',
  );
  if (refused) {
    return {
      ...base,
      listed: false,
      unknown: true,
      code: refused,
      detail: 'blocked by list operator (public resolver)',
    };
  }
  const hit = answers.find((a) => a !== '127.0.0.1');
  if (hit) {
    // SURBL encodes the category as the last octet bitmask (2,4,8,16,...)
    let reason = list.codes[hit];
    if (!reason && list.id === 'surbl') {
      const last = Number(hit.split('.').pop());
      if (last & 2) reason = 'spam URI';
      if (last & 4) reason = 'phishing URI';
      if (last & 8) reason = 'malware URI';
    }
    return { ...base, listed: true, unknown: false, code: hit, reason: reason ?? 'listed' };
  }
  return { ...base, listed: false, unknown: false };
}

export interface DnsblOutcome {
  results: LookupResult[];
  unknown: boolean;
  listed: boolean;
}

export async function queryDnsbl(
  registrableDomain: string | null,
  hostname: string,
): Promise<DnsblOutcome> {
  const domain = registrableDomain ?? hostname;
  const queries = await Promise.all(
    BLOCKLISTS.map(async (list) => {
      const answers = await queryZone(`${domain}.${list.zone}`);
      return interpret(list, answers);
    }),
  );
  return {
    results: queries,
    listed: queries.some((q) => q.listed),
    unknown: queries.every((q) => q.unknown),
  };
}

export function dnsblSignals(outcome: DnsblOutcome, domain: string): Signal[] {
  const signals: Signal[] = [];

  for (const hit of outcome.results.filter((r) => r.listed)) {
    const weight = hit.listId === 'spamhaus-dbl' || hit.listId === 'spamhaus-zrd' ? 28 : 20;
    signals.push({
      id: `reputation.dnsbl.${hit.listId}`,
      category: 'reputation',
      title: `Listed on ${hit.listName} (${hit.reason})`,
      summary: `${domain} appears on the ${hit.listName} blocklist as "${hit.reason}". Mail providers and browsers use these lists to block traffic.`,
      weight,
      severity: 'high',
      evidence: { list: hit.listName, code: hit.code, reason: hit.reason, domain },
    });
  }

  const checked = outcome.results.filter((r) => !r.unknown);
  if (!outcome.listed && checked.length >= 2) {
    signals.push({
      id: 'reputation.dnsbl.clean',
      category: 'reputation',
      title: `Not listed on ${checked.length} DNS blocklists`,
      summary: `${domain} is absent from Spamhaus DBL/ZRD and SURBL.`,
      weight: -4,
      severity: 'info',
      evidence: { checked: checked.map((c) => c.listName) },
    });
  }

  return signals;
}
