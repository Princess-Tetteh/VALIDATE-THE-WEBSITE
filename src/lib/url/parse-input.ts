import { parse as parseDomain } from 'tldts';

export interface NormalizedTarget {
  /** The canonical URL we will scan, e.g. `https://example.com/`. */
  url: string;
  /** Full input after normalisation, e.g. `https://example.com/path`. */
  target: string;
  hostname: string;
  /** eTLD+1 via the Public Suffix List, or `null` for IPs / unknown suffixes. */
  registrableDomain: string | null;
  publicSuffix: string | null;
  subdomain: string | null;
  isIp: boolean;
  isIpv4: boolean;
  isIpv6: boolean;
  scheme: 'http' | 'https';
  port: number | null;
  path: string;
  query: string;
  fragment: string;
  /** True when the user typed a scheme explicitly. */
  hadScheme: boolean;
  /** Hostname as typed (lowercased, punycoded for DNS). */
  asciiHostname: string;
  /** Unicode hostname for display, if it contains non-ASCII characters. */
  unicodeHostname: string | null;
  /** True when the hostname is an IDN and may be a homograph attack. */
  isInternationalized: boolean;
}

export type ParseTargetResult =
  { ok: true; target: NormalizedTarget } | { ok: false; error: string };

const MAX_INPUT_LENGTH = 2048;
const HOSTNAME_RE = /^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))*\.?$/i;

function looksLikeScheme(part: string): boolean {
  return /^[a-z][a-z0-9+.-]*:\/\//i.test(part);
}

function isIpv4Literal(host: string): boolean {
  const parts = host.split('.');
  if (parts.length !== 4) return false;
  return parts.every((p) => /^\d{1,3}$/.test(p) && Number(p) <= 255);
}

function isIpv6Literal(host: string): boolean {
  return /^\[?[0-9a-f:.]+\]?$/i.test(host) && host.includes(':');
}

const SUSPICIOUS_TLDS = new Set([
  'zip',
  'mov',
  'tk',
  'ml',
  'ga',
  'cf',
  'gq',
  'top',
  'xyz',
  'club',
  'buzz',
  'icu',
  'cam',
  'rest',
  'monster',
  'sbs',
  'cfd',
  'quest',
  'click',
  'link',
  'live',
  'loan',
  'work',
  'men',
  'date',
  'stream',
  'download',
  'racing',
  'win',
  'bid',
  'review',
  'country',
  'kim',
  'science',
  'party',
  'gdn',
  'pw',
  'su',
  'cc',
  'ws',
  'info',
  'site',
  'online',
  'website',
  'space',
  'store',
  'shop',
  'fun',
  'pro',
  'vip',
  'cyou',
  'hair',
  'beauty',
  'skin',
  'makeup',
]);

/**
 * Normalise arbitrary user input into a scannable http(s) URL.
 *
 * Accepts `example.com`, `example.com/login`, `https://example.com`, and
 * `user@junk?` style pasted text (we take the first token). Rejects anything
 * that is not an http(s) URL, non-ASCII hostnames are punycoded through the
 * WHATWG URL parser which implements IDNA.
 */
export function parseTarget(rawInput: string): ParseTargetResult {
  const cleaned = rawInput.trim().replace(/^[<("']+|[>)"',]+$/g, '');
  if (!cleaned) return { ok: false, error: 'Enter a website address to scan.' };
  if (cleaned.length > MAX_INPUT_LENGTH) {
    return { ok: false, error: 'That address is too long to scan.' };
  }
  if (/\s/.test(cleaned)) {
    return { ok: false, error: 'Website addresses cannot contain spaces.' };
  }

  const hadScheme = looksLikeScheme(cleaned);
  const candidate = hadScheme ? cleaned : `https://${cleaned}`;

  let url: URL;
  try {
    url = new URL(candidate);
  } catch {
    return { ok: false, error: 'That does not look like a website address.' };
  }

  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    return { ok: false, error: 'Only http and https websites can be scanned.' };
  }
  if (url.username || url.password) {
    return { ok: false, error: 'Remove the username and password from the address.' };
  }

  // WHATWG URL keeps the hostname punycoded (IDNA) which is what DNS needs.
  const asciiHostname = url.hostname.toLowerCase().replace(/\.$/, '');
  if (!asciiHostname) return { ok: false, error: 'The address is missing a hostname.' };

  const bare = asciiHostname.replace(/^\[|\]$/g, '');
  const isIpv4 = isIpv4Literal(bare);
  const isIpv6 = !isIpv4 && isIpv6Literal(bare);
  const isIp = isIpv4 || isIpv6;

  if (!isIp && !HOSTNAME_RE.test(asciiHostname)) {
    return { ok: false, error: 'That hostname is not a valid domain name.' };
  }
  if (!isIp && !asciiHostname.includes('.')) {
    return { ok: false, error: 'Enter a full domain, like example.com.' };
  }

  const parsed = parseDomain(asciiHostname, { detectIp: true });
  const registrableDomain = isIp ? null : (parsed.domain ?? null);
  const publicSuffix = isIp ? null : (parsed.publicSuffix ?? null);
  const subdomain = isIp ? null : (parsed.subdomain ?? null);

  let unicodeHostname: string | null = null;
  try {
    const decoded = decodeURIComponent(
      new URL(`http://${asciiHostname}`).hostname.replace(/^xn--/, '').replace(/\.xn--/g, '.'),
    );
    if (decoded !== asciiHostname) unicodeHostname = decoded;
  } catch {
    unicodeHostname = null;
  }

  const isInternationalized =
    asciiHostname.includes('xn--') ||
    (unicodeHostname !== null && /[^\x00-\x7f]/.test(unicodeHostname));

  const target = url.toString();
  return {
    ok: true,
    target: {
      url: target,
      target,
      hostname: asciiHostname,
      asciiHostname,
      unicodeHostname,
      isInternationalized,
      registrableDomain,
      publicSuffix,
      subdomain,
      isIp,
      isIpv4,
      isIpv6,
      scheme: url.protocol === 'http:' ? 'http' : 'https',
      port: url.port ? Number(url.port) : null,
      path: url.pathname || '/',
      query: url.search,
      fragment: url.hash,
      hadScheme,
    },
  };
}

export function isSuspiciousTld(tld: string | null | undefined): boolean {
  if (!tld) return false;
  return SUSPICIOUS_TLDS.has(tld.toLowerCase());
}

export function getEffectiveTld(hostname: string): string {
  const labels = hostname.split('.');
  return labels[labels.length - 1] ?? '';
}
