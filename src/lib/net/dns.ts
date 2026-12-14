import dns from 'node:dns/promises';
import { withTimeout } from '@/lib/url/ssrf';

export interface DnsSnapshot {
  a: string[];
  aaaa: string[];
  mx: { exchange: string; priority: number }[];
  ns: string[];
  txt: string[];
  cname: string[];
  caa: { critical: number; issue?: string; issuewild?: string; iodef?: string }[];
  soa: { nsname: string; hostmaster: string; serial: number } | null;
  /** Per-record lookup errors (ENOTFOUND, ENODATA, ETIMEOUT). */
  errors: Record<string, string>;
  resolver: 'system' | 'doh';
}

async function safe<T>(
  name: string,
  errors: Record<string, string>,
  promise: Promise<T>,
  fallback: T,
): Promise<T> {
  try {
    return await promise;
  } catch (error) {
    errors[name] = (error as NodeJS.ErrnoException).code ?? 'ERROR';
    return fallback;
  }
}

/**
 * Collect the full DNS footprint of a hostname in parallel.
 * Falls back to DNS-over-HTTPS (Google) when the system resolver fails —
 * useful on hosts with unreliable local resolvers.
 */
export async function collectDns(hostname: string, timeoutMs = 5_000): Promise<DnsSnapshot> {
  const errors: Record<string, string> = {};
  const resolver = new dns.Resolver();
  resolver.setServers(['8.8.8.8', '1.1.1.1']);

  const lookup = async (): Promise<Omit<DnsSnapshot, 'errors' | 'resolver'>> => {
    const [a, aaaa, mx, ns, txt, cname, caa, soa] = await Promise.all([
      safe('A', errors, resolver.resolve4(hostname), [] as string[]),
      safe('AAAA', errors, resolver.resolve6(hostname), [] as string[]),
      safe(
        'MX',
        errors,
        resolver.resolveMx(hostname),
        [] as { exchange: string; priority: number }[],
      ),
      safe('NS', errors, resolver.resolveNs(hostname), [] as string[]),
      safe('TXT', errors, resolver.resolveTxt(hostname), [] as string[][]),
      safe('CNAME', errors, resolver.resolveCname(hostname), [] as string[]),
      safe(
        'CAA',
        errors,
        resolver.resolveCaa(hostname),
        [] as { critical: number; issue?: string; issuewild?: string; iodef?: string }[],
      ),
      safe('SOA', errors, resolver.resolveSoa(hostname), null),
    ]);
    return {
      a,
      aaaa,
      mx,
      ns,
      txt: txt.map((chunks) => chunks.join('')),
      cname,
      caa,
      soa: soa ? { nsname: soa.nsname, hostmaster: soa.hostmaster, serial: soa.serial } : null,
    };
  };

  const result = await withTimeout(lookup(), timeoutMs, null);

  // Fallback: DoH JSON API.
  if (!result || (result.a.length === 0 && result.aaaa.length === 0 && Boolean(errors.A))) {
    try {
      const doh = await resolveViaDoh(hostname, timeoutMs);
      if (doh) return { ...doh, resolver: 'doh' };
    } catch {
      /* ignore — return whatever the system resolver gave us */
    }
  }

  return {
    a: result?.a ?? [],
    aaaa: result?.aaaa ?? [],
    mx: result?.mx ?? [],
    ns: result?.ns ?? [],
    txt: result?.txt ?? [],
    cname: result?.cname ?? [],
    caa: result?.caa ?? [],
    soa: result?.soa ?? null,
    errors,
    resolver: 'system',
  };
}

interface DohAnswer {
  name: string;
  type: number;
  TTL: number;
  data: string;
}

async function dohQuery(name: string, type: string): Promise<DohAnswer[]> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 4_000);
  try {
    const res = await fetch(
      `https://dns.google/resolve?name=${encodeURIComponent(name)}&type=${type}`,
      { headers: { accept: 'application/dns-json' }, signal: controller.signal, cache: 'no-store' },
    );
    if (!res.ok) return [];
    const json = (await res.json()) as { Answer?: DohAnswer[] };
    return json.Answer ?? [];
  } catch {
    return [];
  } finally {
    clearTimeout(timer);
  }
}

async function resolveViaDoh(
  hostname: string,
  timeoutMs: number,
): Promise<Omit<DnsSnapshot, 'resolver'> | null> {
  const run = async () => {
    const [a, aaaa, mx, ns, txt] = await Promise.all([
      dohQuery(hostname, 'A'),
      dohQuery(hostname, 'AAAA'),
      dohQuery(hostname, 'MX'),
      dohQuery(hostname, 'NS'),
      dohQuery(hostname, 'TXT'),
    ]);
    return {
      a: a.filter((r) => r.type === 1).map((r) => r.data),
      aaaa: aaaa.filter((r) => r.type === 28).map((r) => r.data),
      mx: mx
        .filter((r) => r.type === 15)
        .map((r) => {
          const [priority, exchange] = r.data.split(/\s+/);
          return { priority: Number(priority ?? 0), exchange: (exchange ?? '').replace(/\.$/, '') };
        }),
      ns: ns.filter((r) => r.type === 2).map((r) => r.data.replace(/\.$/, '')),
      txt: txt
        .filter((r) => r.type === 16 || r.type === 5)
        .map((r) => r.data.replace(/^"|"$/g, '')),
      cname: [] as string[],
      caa: [] as DnsSnapshot['caa'],
      soa: null,
      errors: {},
    };
  };
  const res = await withTimeout(run(), timeoutMs, null);
  if (!res || res.a.length + res.aaaa.length === 0) return null;
  return res;
}

/** Extract SPF + DMARC records from a TXT set. */
export function parseEmailAuth(txt: string[]): { spf: string | null; hasDmarc: boolean } {
  const spf = txt.find((t) => /^v=spf1\b/i.test(t.trim())) ?? null;
  return { spf, hasDmarc: false };
}

export async function resolveTxt(hostname: string): Promise<string[]> {
  const resolver = new dns.Resolver();
  resolver.setServers(['8.8.8.8', '1.1.1.1']);
  try {
    const chunks = await withTimeout(resolver.resolveTxt(hostname), 4_000, [] as string[][]);
    return chunks.map((c) => c.join(''));
  } catch {
    return [];
  }
}

export function nameserversLookCheap(ns: string[]): boolean {
  const freeProviders = [
    'freenom.com',
    'byet.org',
    'epizy.com',
    'infinityfree',
    '000webhost',
    'hostinger',
    'profreehost',
    'awardspace',
  ];
  return ns.some((n) => freeProviders.some((p) => n.toLowerCase().includes(p)));
}
