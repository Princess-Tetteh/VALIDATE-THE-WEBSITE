import type { NormalizedTarget } from '@/lib/url/parse-input';
import type { ScanBudget } from './budget';
import { fetchPage, fetchJson, type HttpResult } from './http';
import { collectDns, resolveTxt, type DnsSnapshot } from '@/lib/net/dns';
import { inspectTls, type TlsInspection } from '@/lib/net/tls';
import { parsePageHtml, type ParsedPage } from '@/lib/content/parse-page';
import { lookupDomainIntel, type DomainIntel } from '@/lib/url/rdap';

export interface WaybackInfo {
  available: boolean;
  archived: boolean;
  closestUrl: string | null;
  closestTimestamp: string | null;
  /** CDX index: total snapshots and first/last seen. */
  firstSeen: string | null;
  lastSeen: string | null;
  snapshotCount: number;
  error?: string;
}

/**
 * Everything a check might need, lazily collected and memoized per scan.
 * All network work is bounded by the scan budget.
 */
export class ScanContext {
  readonly target: NormalizedTarget;
  readonly budget: ScanBudget;

  private dnsPromise?: Promise<DnsSnapshot>;
  private tlsPromise?: Promise<TlsInspection>;
  private tlsStarted?: Promise<TlsInspection>;
  private pagePromise?: Promise<HttpResult | null>;
  private pageReliable?: boolean;
  private httpProbePromise?: Promise<HttpResult | null>;
  private rdapPromise?: Promise<DomainIntel>;
  private txtPromise?: Promise<Record<string, string[][]>>;
  private waybackPromise?: Promise<WaybackInfo>;
  private parsedPages = new Map<string, ParsedPage>();
  private ipInfoPromise?: Promise<IpInfo | null>;
  private networkPromise?: Promise<boolean>;
  /** Addresses that passed the SSRF guard for this scan (may be empty for IPs offline). */
  readonly resolvedAddresses: string[];

  constructor(target: NormalizedTarget, budget: ScanBudget, resolvedAddresses: string[] = []) {
    this.target = target;
    this.budget = budget;
    this.resolvedAddresses = resolvedAddresses;
  }

  /** DNS footprint of the hostname (and optionally the registrable domain). */
  dns(): Promise<DnsSnapshot> {
    if (!this.dnsPromise) {
      this.dnsPromise = this.safe(() => collectDns(this.target.hostname, 4_500), emptyDns());
    }
    return this.dnsPromise;
  }

  /** DNS for the registrable domain (useful when the host is a subdomain). */
  async domainDns(): Promise<DnsSnapshot> {
    const reg = this.target.registrableDomain;
    if (!reg || reg === this.target.hostname) return this.dns();
    return this.safe(() => collectDns(reg, 4_500), emptyDns());
  }

  /** TLS certificate inspection for the host (port 443 unless overridden). */
  tls(): Promise<TlsInspection> {
    if (!this.tlsPromise) {
      const port = this.target.port ?? 443;
      this.tlsPromise = this.budget.has(250)
        ? inspectTls(
            this.target.asciiHostname,
            port,
            Math.min(5_500, Math.max(1_200, this.budget.remainingMs - 500)),
          )
        : Promise.resolve({
            ok: false,
            error: { code: 'BUDGET_EXHAUSTED', message: 'Not enough scan time left.' },
            durationMs: 0,
          });
    }
    return this.tlsPromise;
  }

  /** The main page fetch (https, falling back to http). Null when unreachable. */
  page(): Promise<HttpResult | null> {
    if (!this.pagePromise) {
      this.pagePromise = (async () => {
        const httpsUrl =
          this.target.scheme === 'https' ? this.target.url : buildUrl('https', this.target);
        const timeout = Math.min(8_000, Math.max(1_000, this.budget.remainingMs - 800));
        const res = await this.stage(timeout, (signal) =>
          fetchPage(httpsUrl, { timeoutMs: timeout, signal }),
        );
        if (res.ok && res.body) {
          this.pageReliable = true;
          return res;
        }
        // HTTPS failed — try HTTP as a fallback so a site without TLS still gets content checks.
        const httpUrl = buildUrl('http', this.target);
        if (httpUrl !== httpsUrl) {
          const httpRes = await this.stage(
            Math.max(1_000, Math.min(5_000, this.budget.remainingMs - 500)),
            (signal) => fetchPage(httpUrl, { timeoutMs: 5_000, signal }),
          );
          if (httpRes.ok || (httpRes.status >= 300 && httpRes.status < 500 && httpRes.body)) {
            if (httpRes.body) return httpRes;
          }
        }
        return res.status > 0 ? res : null;
      })();
    }
    return this.pagePromise;
  }

  /** Raw http:// probe (to check whether HTTP redirects to HTTPS). */
  httpProbe(): Promise<HttpResult | null> {
    if (!this.httpProbePromise) {
      const httpUrl = buildUrl('http', this.target);
      this.httpProbePromise = this.stage(
        Math.max(1_000, Math.min(5_000, this.budget.remainingMs - 400)),
        (signal) => fetchPage(httpUrl, { timeoutMs: 4_500, signal }),
      );
    }
    return this.httpProbePromise;
  }

  /** Parsed snapshot of a fetched page (memoized by URL). */
  parse(res: HttpResult | null): ParsedPage | null {
    if (!res || !res.body) return null;
    const key = res.finalUrl;
    const cached = this.parsedPages.get(key);
    if (cached) return cached;
    const contentType = res.headers.get('content-type') ?? '';
    if (contentType && !/html|xml/i.test(contentType)) return null;
    const parsed = parsePageHtml(res.body, this.target);
    this.parsedPages.set(key, parsed);
    return parsed;
  }

  /** RDAP/WHOIS registration intel for the registrable domain. */
  rdap(): Promise<DomainIntel> {
    if (!this.rdapPromise) {
      if (!this.target.registrableDomain) {
        this.rdapPromise = Promise.resolve({
          available: false,
          source: null,
          domain: this.target.hostname,
          registeredAt: null,
          expiresAt: null,
          updatedAt: null,
          ageDays: null,
          registrar: null,
          registrarUrl: null,
          registrantCountry: null,
          registrantName: null,
          statuses: [],
          nameservers: [],
          dnssec: null,
          privacyProtected: false,
          error: 'IP addresses have no registration record.',
        });
      } else {
        this.rdapPromise = this.safe(
          () => lookupDomainIntel(this.target.registrableDomain!, this.budget.signal()),
          {
            available: false,
            source: null,
            domain: this.target.registrableDomain,
            registeredAt: null,
            expiresAt: null,
            updatedAt: null,
            ageDays: null,
            registrar: null,
            registrarUrl: null,
            registrantCountry: null,
            registrantName: null,
            statuses: [],
            nameservers: [],
            dnssec: null,
            privacyProtected: false,
            error: 'RDAP lookup failed.',
          },
        );
      }
    }
    return this.rdapPromise;
  }

  /** TXT records for SPF/DMARC verification of the registrable domain. */
  emailAuthTxt(): Promise<Record<string, string[][]>> {
    if (!this.txtPromise) {
      const reg = this.target.registrableDomain ?? this.target.hostname;
      this.txtPromise = (async () => {
        const [spf, dmarc] = await Promise.all([
          this.safe(() => resolveTxt(reg), [] as string[]),
          this.safe(() => resolveTxt(`_dmarc.${reg}`), [] as string[]),
        ]);
        return { spf: [spf], dmarc: [dmarc] };
      })();
    }
    return this.txtPromise;
  }

  /** Wayback Machine availability + CDX history (keyless). */
  wayback(): Promise<WaybackInfo> {
    if (!this.waybackPromise) {
      const domain = this.target.registrableDomain ?? this.target.hostname;
      this.waybackPromise = (async (): Promise<WaybackInfo> => {
        const base: WaybackInfo = {
          available: false,
          archived: false,
          closestUrl: null,
          closestTimestamp: null,
          firstSeen: null,
          lastSeen: null,
          snapshotCount: 0,
        };
        if (!this.budget.has(300)) return { ...base, error: 'No scan time left.' };
        try {
          const [avail, cdx] = await Promise.all([
            fetchJson<{
              archived_snapshots?: {
                closest?: { available?: boolean; url?: string; timestamp?: string };
              };
            }>(`https://archive.org/wayback/available?url=${encodeURIComponent(domain)}`, {
              timeoutMs: 4_500,
              signal: this.budget.signal(),
            }),
            fetchJson<string[][]>(
              `https://web.archive.org/cdx/search/cdx?url=${encodeURIComponent(domain)}&output=json&fl=timestamp&filter=statuscode:200&collapse=timestamp:6&limit=500`,
              { timeoutMs: 5_500, signal: this.budget.signal() },
            ),
          ]);
          const closest = avail.data?.archived_snapshots?.closest;
          const rows = Array.isArray(cdx.data) ? cdx.data.slice(1) : [];
          const timestamps = rows.map((r) => r[0]).filter((t): t is string => Boolean(t));
          const out: WaybackInfo = {
            available: avail.ok || cdx.ok,
            archived: Boolean(closest?.available) || timestamps.length > 0,
            closestUrl: closest?.url ?? null,
            closestTimestamp: closest?.timestamp ?? null,
            firstSeen: timestamps[0] ?? null,
            lastSeen: timestamps[timestamps.length - 1] ?? null,
            snapshotCount: timestamps.length,
          };
          return out;
        } catch (error) {
          return { ...base, error: (error as Error).message };
        }
      })();
    }
    return this.waybackPromise;
  }

  /**
   * Whether the target site is reachable at all (DNS answer or HTTP response).
   * Used to short-circuit live checks on hosts that do not resolve.
   */
  hasNetwork(): Promise<boolean> {
    if (!this.networkPromise) {
      // The pre-flight SSRF resolution already told us whether the host is
      // reachable. Never bypass that verdict by fetching an unresolved host.
      if (this.resolvedAddresses.length > 0) {
        this.networkPromise = Promise.resolve(true);
      } else {
        this.networkPromise = Promise.resolve(false);
      }
    }
    return this.networkPromise;
  }

  /** Hosting info for the first A record (RDAP for IPs is keyless). */
  ipInfo(): Promise<IpInfo | null> {
    if (!this.ipInfoPromise) {
      this.ipInfoPromise = (async () => {
        const dns = await this.dns();
        const ip = dns.a[0];
        if (!ip) return null;
        const res = await fetchJson<{
          country?: string;
          asn?: string;
          as_name?: string;
          org?: string;
          city?: string;
          isp?: string;
        }>(`https://ipwho.is/${encodeURIComponent(ip)}`, {
          timeoutMs: 4_000,
          signal: this.budget.signal(),
        });
        if (res.ok && res.data && (res.data as { success?: boolean }).success !== false) {
          return {
            ip,
            country: res.data.country ?? null,
            asn: res.data.asn ?? null,
            organization: res.data.org ?? res.data.as_name ?? null,
            city: res.data.city ?? null,
          };
        }
        return { ip, country: null, asn: null, organization: null, city: null };
      })();
    }
    return this.ipInfoPromise;
  }

  private async stage<T>(timeoutMs: number, fn: (signal: AbortSignal) => Promise<T>): Promise<T> {
    const controller = new AbortController();
    const timer = setTimeout(
      () => controller.abort(new Error('Stage timeout')),
      Math.max(500, timeoutMs),
    );
    const merged = AbortSignal.any([controller.signal, this.budget.signal()]);
    try {
      return await fn(merged);
    } finally {
      clearTimeout(timer);
    }
  }

  private async safe<T>(fn: () => Promise<T>, fallback: T): Promise<T> {
    try {
      return await fn();
    } catch {
      return fallback;
    }
  }
}

export interface IpInfo {
  ip: string;
  country: string | null;
  asn: string | null;
  organization: string | null;
  city: string | null;
}

function buildUrl(scheme: 'http' | 'https', target: NormalizedTarget): string {
  const host = target.port ? `${target.hostname}:${target.port}` : target.hostname;
  return `${scheme}://${host}${target.path}${target.query}`;
}

function emptyDns(): DnsSnapshot {
  return {
    a: [],
    aaaa: [],
    mx: [],
    ns: [],
    txt: [],
    cname: [],
    caa: [],
    soa: null,
    errors: {},
    resolver: 'system',
  };
}
