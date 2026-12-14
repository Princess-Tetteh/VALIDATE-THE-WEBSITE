import net from 'node:net';
import dns from 'node:dns/promises';

/**
 * SSRF protection.
 *
 * A public scanner is a proxy into the internet from inside our network. If we
 * blindly fetch whatever the user types, an attacker can make us hit internal
 * services or cloud metadata endpoints. Every outbound target therefore has to
 * pass `assertPublicHost` first.
 */

export interface PrivateRange {
  readonly family: 4 | 6;
  readonly cidr: string;
  readonly reason: string;
}

export const PRIVATE_RANGES: readonly PrivateRange[] = [
  { family: 4, cidr: '0.0.0.0/8', reason: 'unspecified' },
  { family: 4, cidr: '10.0.0.0/8', reason: 'private' },
  { family: 4, cidr: '100.64.0.0/10', reason: 'carrier-grade NAT' },
  { family: 4, cidr: '127.0.0.0/8', reason: 'loopback' },
  { family: 4, cidr: '169.254.0.0/16', reason: 'link-local / cloud metadata' },
  { family: 4, cidr: '172.16.0.0/12', reason: 'private' },
  { family: 4, cidr: '192.0.0.0/24', reason: 'IETF protocol assignments' },
  { family: 4, cidr: '192.0.2.0/24', reason: 'documentation' },
  { family: 4, cidr: '192.168.0.0/16', reason: 'private' },
  { family: 4, cidr: '198.18.0.0/15', reason: 'benchmarking' },
  { family: 4, cidr: '198.51.100.0/24', reason: 'documentation' },
  { family: 4, cidr: '203.0.113.0/24', reason: 'documentation' },
  { family: 4, cidr: '224.0.0.0/4', reason: 'multicast' },
  { family: 4, cidr: '240.0.0.0/4', reason: 'reserved' },
  { family: 6, cidr: '::/128', reason: 'unspecified' },
  { family: 6, cidr: '::1/128', reason: 'loopback' },
  { family: 6, cidr: 'fc00::/7', reason: 'unique local' },
  { family: 6, cidr: 'fe80::/10', reason: 'link-local' },
  { family: 6, cidr: 'ff00::/8', reason: 'multicast' },
];

function ipv4ToInt(ip: string): number | null {
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  let out = 0;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    const n = Number(part);
    if (n > 255) return null;
    out = (out << 8) | n;
  }
  return out >>> 0;
}

function ipv6ToBigInt(ip: string): bigint | null {
  let address = ip.toLowerCase();
  if (address.startsWith('[') && address.endsWith(']')) address = address.slice(1, -1);
  // Strip zone index (fe80::1%eth0)
  const zone = address.indexOf('%');
  if (zone >= 0) address = address.slice(0, zone);
  // Embedded IPv4 tail, e.g. ::ffff:127.0.0.1
  const v4Match = address.match(/(\d+\.\d+\.\d+\.\d+)$/);
  if (v4Match && v4Match[1]) {
    const v4 = ipv4ToInt(v4Match[1]);
    if (v4 === null) return null;
    const hi = ((v4 >>> 16) & 0xffff).toString(16);
    const lo = (v4 & 0xffff).toString(16);
    address = address.replace(v4Match[1], `${hi}:${lo}`);
  }
  const halves = address.split('::');
  if (halves.length > 2) return null;
  const head = halves[0] ? halves[0].split(':').filter(Boolean) : [];
  const tail = halves.length === 2 && halves[1] ? halves[1].split(':').filter(Boolean) : [];
  if (halves.length === 1 && head.length !== 8) return null;
  const fill = 8 - head.length - tail.length;
  if (fill < 0) return null;
  const groups = [...head, ...Array<string>(halves.length === 2 ? fill : 0).fill('0'), ...tail];
  if (groups.length !== 8) return null;
  let out = 0n;
  for (const g of groups) {
    if (!/^[0-9a-f]{1,4}$/i.test(g)) return null;
    out = (out << 16n) | BigInt(parseInt(g, 16));
  }
  return out;
}

function v4InCidr(ipInt: number, cidr: string): boolean {
  const [base, bitsRaw] = cidr.split('/');
  if (!base || !bitsRaw) return false;
  const baseInt = ipv4ToInt(base);
  if (baseInt === null) return false;
  const bits = Number(bitsRaw);
  if (bits <= 0) return true;
  const mask = bits >= 32 ? 0xffffffff : (~((1 << (32 - bits)) - 1) >>> 0) & 0xffffffff;
  return (ipInt & mask) >>> 0 === (baseInt & mask) >>> 0;
}

function v6InCidr(ipInt: bigint, cidr: string): boolean {
  const [base, bitsRaw] = cidr.split('/');
  if (!base || !bitsRaw) return false;
  const baseInt = ipv6ToBigInt(base);
  if (baseInt === null) return false;
  const bits = Number(bitsRaw);
  const shift = BigInt(128 - bits);
  return ipInt >> shift === baseInt >> shift;
}

export interface IpClassification {
  isPrivate: boolean;
  reason?: string;
  family: 4 | 6 | null;
}

/** Classify a literal IP address as public or internal. */
export function classifyIp(ip: string): IpClassification {
  const family = net.isIP(ip);
  if (family === 4) {
    const ipInt = ipv4ToInt(ip);
    if (ipInt === null) return { isPrivate: false, family: null };
    for (const range of PRIVATE_RANGES) {
      if (range.family === 4 && v4InCidr(ipInt, range.cidr)) {
        return { isPrivate: true, reason: range.reason, family: 4 };
      }
    }
    return { isPrivate: false, family: 4 };
  }
  if (family === 6) {
    const ipInt = ipv6ToBigInt(ip);
    if (ipInt === null) return { isPrivate: false, family: null };
    for (const range of PRIVATE_RANGES) {
      if (range.family === 6 && v6InCidr(ipInt, range.cidr)) {
        return { isPrivate: true, reason: range.reason, family: 6 };
      }
    }
    // IPv4-mapped addresses (::ffff:a.b.c.d) need the v4 check too.
    const mappedPrefix = 0xffffn << 32n;
    if (ipInt >> 32n === mappedPrefix >> 32n) {
      const low = Number(ipInt & 0xffffffffn);
      const v4 = [low >>> 24, (low >>> 16) & 0xff, (low >>> 8) & 0xff, low & 0xff].join('.');
      const nested = classifyIp(v4);
      if (nested.isPrivate) return { isPrivate: true, reason: nested.reason, family: 6 };
    }
    return { isPrivate: false, family: 6 };
  }
  return { isPrivate: false, family: null };
}

export type HostSafety =
  { ok: true; addresses: string[] } | { ok: false; error: string; addresses: string[] };

/**
 * Resolve a hostname and verify *every* address is public.
 * Returns the resolved addresses so callers can reuse them.
 */
export async function assertPublicHost(
  hostname: string,
  options: { allowUnresolved?: boolean; timeoutMs?: number } = {},
): Promise<HostSafety> {
  const host = hostname.replace(/^\[|\]$/g, '').toLowerCase();

  if (host === 'localhost' || host.endsWith('.localhost') || host.endsWith('.local')) {
    return { ok: false, error: 'Local and internal hostnames cannot be scanned.', addresses: [] };
  }

  const literal = classifyIp(host);
  if (literal.family !== null) {
    if (literal.isPrivate) {
      return {
        ok: false,
        error: `That address is ${literal.reason ?? 'private'} and cannot be scanned.`,
        addresses: [host],
      };
    }
    return { ok: true, addresses: [host] };
  }

  const timeoutMs = options.timeoutMs ?? 4_000;
  try {
    const results = await withTimeout(
      dns.lookup(host, { all: true, verbatim: true }),
      timeoutMs,
      [] as { address: string; family: number }[],
    );
    const addresses = results.map((r) => r.address);
    if (addresses.length === 0) {
      return options.allowUnresolved
        ? { ok: true, addresses: [] }
        : { ok: false, error: 'That domain does not resolve to any address.', addresses: [] };
    }
    for (const address of addresses) {
      const c = classifyIp(address);
      if (c.isPrivate) {
        return {
          ok: false,
          error: `That domain resolves to a ${c.reason ?? 'private'} address and cannot be scanned.`,
          addresses,
        };
      }
    }
    return { ok: true, addresses };
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ETIMEOUT') {
      return { ok: false, error: 'DNS lookup for that domain timed out.', addresses: [] };
    }
    return options.allowUnresolved
      ? { ok: true, addresses: [] }
      : { ok: false, error: 'That domain does not resolve to any address.', addresses: [] };
  }
}

export function withTimeout<T>(promise: Promise<T>, ms: number, fallback: T): Promise<T> {
  return new Promise((resolve) => {
    const timer = setTimeout(() => resolve(fallback), ms);
    promise
      .then((value) => {
        clearTimeout(timer);
        resolve(value);
      })
      .catch(() => {
        clearTimeout(timer);
        resolve(fallback);
      });
  });
}
