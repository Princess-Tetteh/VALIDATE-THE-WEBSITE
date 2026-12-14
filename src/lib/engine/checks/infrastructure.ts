import { headerList, type HttpResult } from '../http';
import { buildResult, skippedCheck, signal, type VerdictCheck } from '../registry';
import type { Signal } from '@/lib/types';
import type { ParsedPage } from '@/lib/content/parse-page';

const HEADERS_META = {
  id: 'infrastructure.headers.security',
  category: 'infrastructure' as const,
  title: 'Security headers',
  description: 'Checks HSTS, Content-Security-Policy, clickjacking protection and cookie flags.',
};

export function headerSignals(page: HttpResult, isHttps: boolean): Signal[] {
  const signals: Signal[] = [];
  const headers = headerList(page.headers);
  const hsts = headers['strict-transport-security'];
  const csp = headers['content-security-policy'];
  const xfo = headers['x-frame-options'];
  const frameAncestors = csp?.includes('frame-ancestors') ?? false;
  const server = headers['server'];
  const poweredBy = headers['x-powered-by'];
  const cookies = headers['set-cookie'] ?? '';
  const insecureCookies =
    /set-cookie/i.test(cookies) &&
    /(?<!;\s*secure)(set-cookie)/i.test(cookies) &&
    !/;\s*secure/i.test(cookies);

  const present: string[] = [];
  if (hsts) present.push('Strict-Transport-Security');
  if (csp) present.push('Content-Security-Policy');
  if (xfo || frameAncestors) present.push(xfo ? 'X-Frame-Options' : 'frame-ancestors');
  if (headers['x-content-type-options']) present.push('X-Content-Type-Options');
  if (headers['referrer-policy']) present.push('Referrer-Policy');
  if (headers['permissions-policy']) present.push('Permissions-Policy');

  const isCloudflare = (server ?? '').toLowerCase().includes('cloudflare');

  if (isHttps && !hsts) {
    signals.push(
      signal({
        id: 'infrastructure.headers.no-hsts',
        category: 'infrastructure',
        title: 'No HSTS header',
        summary:
          'Without Strict-Transport-Security, a first visit over http:// can be silently downgraded.',
        weight: 5,
        severity: 'low',
      }),
    );
  }

  if (present.length === 0) {
    signals.push(
      signal({
        id: 'infrastructure.headers.none',
        category: 'infrastructure',
        title: 'No modern security headers at all',
        summary:
          'The server sends none of HSTS, CSP, clickjacking or content-type protection. Typical of a quick throwaway page.',
        weight: 12,
        severity: 'medium',
        evidence: { server: server ?? null, poweredBy: poweredBy ?? null },
      }),
    );
  } else if (present.length >= 3) {
    signals.push(
      signal({
        id: 'infrastructure.headers.good',
        category: 'infrastructure',
        title: `${present.length} security headers configured`,
        summary: `The server sets ${present.slice(0, 4).join(', ')}.`,
        weight: -5,
        severity: 'info',
        evidence: { present, server: server ?? null },
      }),
    );
  }

  if (insecureCookies) {
    signals.push(
      signal({
        id: 'infrastructure.cookies.insecure',
        category: 'infrastructure',
        title: 'Cookie set without the Secure flag',
        summary: 'A cookie can be sent over plain HTTP, where it can be intercepted.',
        weight: 8,
        severity: 'medium',
      }),
    );
  }

  if (poweredBy) {
    signals.push(
      signal({
        id: 'infrastructure.headers.tech-disclosure',
        category: 'infrastructure',
        title: `Server discloses stack (${poweredBy})`,
        summary: `The X-Powered-By header reveals "${poweredBy}". Minor, but unnecessary disclosure.`,
        weight: 1,
        severity: 'info',
        evidence: { poweredBy, server: server ?? null },
      }),
    );
  }

  if (isCloudflare && present.length >= 3) {
    signals.push(
      signal({
        id: 'infrastructure.cdn.cloudflare',
        category: 'infrastructure',
        title: 'Fronted by Cloudflare with security headers',
        summary:
          'Cloudflare is serving the site — no judgement either way, scammers use it too, but it shows an operator who set things up.',
        weight: 0,
        severity: 'info',
      }),
    );
  }

  return signals;
}

export const securityHeadersCheck: VerdictCheck = {
  ...HEADERS_META,
  async run(ctx) {
    const page = await ctx.page();
    if (!page || page.status === 0) {
      return skippedCheck(
        HEADERS_META,
        'The site did not respond, so response headers could not be inspected.',
      );
    }
    const signals = headerSignals(page, page.finalUrl.startsWith('https://'));
    return buildResult(HEADERS_META, signals, { data: { headers: headerList(page.headers) } });
  },
};

const MIXED_META = {
  id: 'infrastructure.mixed-content',
  category: 'infrastructure' as const,
  title: 'Mixed content & third-party resources',
  description:
    'Finds insecure subresources, abandoned trackers/pixels and scripts loaded from unrelated domains.',
};

const ABANDONED_ANALYTICS = [
  'google-analytics.com/ga.js',
  'google-analytics.com/analytics.js',
  'stats.g.doubleclick.net',
  'universal-analytics',
  'piwik',
  'clicky',
  'statcounter',
  'histats',
  'shinystat',
  'getclicky',
];

const GAMBLING_AND_ADULT = /(casino|gambling|betting|porn|xxx|adult|escort|viagra|cialis)/i;

export function mixedContentSignals(
  parsed: ParsedPage,
  page: HttpResult,
  isHttps: boolean,
): Signal[] {
  const signals: Signal[] = [];
  if (!isHttps) return signals;

  const insecureResources = [
    ...parsed.scripts.filter((s) => s.src?.startsWith('http://')).map((s) => s.src),
    ...parsed.stylesheets.filter((s) => s.startsWith('http://')),
    ...parsed.images.filter((i) => i.src.startsWith('http://')).map((i) => i.src),
  ].filter((v): v is string => Boolean(v));

  if (insecureResources.length > 0) {
    signals.push(
      signal({
        id: 'infrastructure.mixed-content.present',
        category: 'infrastructure',
        title: `Page loads ${insecureResources.length} resource${insecureResources.length === 1 ? '' : 's'} over plain HTTP`,
        summary:
          'Mixed content lets an attacker tamper with those resources even on an HTTPS page — or simply signals a sloppy clone.',
        weight: 10,
        severity: 'medium',
        evidence: { resources: insecureResources.slice(0, 5) },
      }),
    );
  }

  const abandoned = ABANDONED_ANALYTICS.filter((a) => page.body.includes(a));
  if (abandoned.length > 0) {
    signals.push(
      signal({
        id: 'infrastructure.analytics.abandoned',
        category: 'infrastructure',
        title: 'Loads analytics that no longer exist',
        summary: `The page references ${abandoned.slice(0, 2).join(', ')} — long-retired scripts left behind in cloned templates.`,
        weight: 8,
        severity: 'low',
        evidence: { abandoned },
      }),
    );
  }

  const externalHosts = new Set<string>();
  for (const s of parsed.scripts) if (s.hostname) externalHosts.add(s.hostname);
  for (const i of parsed.iframes) {
    try {
      if (i.src) externalHosts.add(new URL(i.src).hostname);
    } catch {
      /* ignore */
    }
  }
  const riskyHosts = [...externalHosts].filter((h) => GAMBLING_AND_ADULT.test(h));
  if (riskyHosts.length > 0) {
    signals.push(
      signal({
        id: 'infrastructure.third-party.risky',
        category: 'infrastructure',
        title: 'Loads scripts from gambling/adult/ad networks',
        summary: `Third-party hosts include ${riskyHosts.slice(0, 2).join(', ')}.`,
        weight: 10,
        severity: 'medium',
        evidence: { hosts: riskyHosts },
      }),
    );
  }

  const manyHosts = [...externalHosts].filter((h) => !GAMBLING_AND_ADULT.test(h));
  if (manyHosts.length >= 10) {
    signals.push(
      signal({
        id: 'infrastructure.third-party.many',
        category: 'infrastructure',
        title: `Page pulls code from ${manyHosts.length} external domains`,
        summary:
          'A long list of third-party scripts from unknown domains is common in hijacked or kit-built pages.',
        weight: 6,
        severity: 'low',
        evidence: { hosts: manyHosts.slice(0, 10) },
      }),
    );
  }

  return signals;
}

export const mixedContentCheck: VerdictCheck = {
  ...MIXED_META,
  async run(ctx) {
    const page = await ctx.page();
    const parsed = ctx.parse(page);
    if (!page || !parsed) {
      return skippedCheck(MIXED_META, 'No HTML page could be retrieved to inspect subresources.');
    }
    const isHttps = page.finalUrl.startsWith('https://');
    const signals = mixedContentSignals(parsed, page, isHttps);
    return buildResult(MIXED_META, signals, {
      data: { scriptCount: parsed.scripts.length, iframeCount: parsed.iframes.length },
    });
  },
};

const HOSTING_META = {
  id: 'infrastructure.hosting',
  category: 'infrastructure' as const,
  title: 'Hosting footprint',
  description:
    'Where the site is hosted: IP geolocation, ASN, reverse-proxy presence, response latency.',
};

const BULLETPROOF_ASNS = [
  'as44477',
  'as49505',
  'as9009',
  'as210644',
  'as197695',
  'as204601',
  'as43350',
  'as394711',
  'as53755',
];

export const hostingCheck: VerdictCheck = {
  ...HOSTING_META,
  async run(ctx) {
    const [dns, ip, page] = await Promise.all([ctx.dns(), ctx.ipInfo(), ctx.page()]);
    if (ip === null && dns.a.length === 0 && dns.aaaa.length === 0 && page === null) {
      return skippedCheck(HOSTING_META, 'The domain did not resolve to any address.');
    }
    const signals: Signal[] = [];

    if (dns.a.length === 0 && dns.aaaa.length === 0) {
      signals.push(
        signal({
          id: 'infrastructure.dns.no-address',
          category: 'infrastructure',
          title: 'No A/AAAA records found',
          summary: 'The hostname does not resolve — either the site is down or parked.',
          weight: 6,
          severity: 'low',
          evidence: { errors: dns.errors },
        }),
      );
    }

    if (ip?.asn && BULLETPROOF_ASNS.includes(ip.asn.toLowerCase())) {
      signals.push(
        signal({
          id: 'infrastructure.hosting.bulletproof',
          category: 'infrastructure',
          title: `Hosted on ${ip.asn} — a known abuse-tolerant network`,
          summary: 'This network is frequently associated with scam and phishing infrastructure.',
          weight: 24,
          severity: 'high',
          evidence: { ip: ip.ip, asn: ip.asn, org: ip.organization, country: ip.country },
        }),
      );
    }

    const latency = page?.timings.totalMs ?? 0;
    if (latency > 8_000) {
      signals.push(
        signal({
          id: 'infrastructure.timing.slow',
          category: 'infrastructure',
          title: `Slow response (${(latency / 1000).toFixed(1)}s)`,
          summary:
            'Very slow servers can be overloaded — or intentionally throttled to frustrate automated checks.',
          weight: 3,
          severity: 'low',
          evidence: { totalMs: latency },
        }),
      );
    }

    return buildResult(HOSTING_META, signals, {
      data: {
        ip: ip?.ip ?? null,
        asn: ip?.asn ?? null,
        organization: ip?.organization ?? null,
        country: ip?.country ?? null,
        city: ip?.city ?? null,
        a: dns.a.slice(0, 6),
        aaaa: dns.aaaa.slice(0, 4),
        resolver: dns.resolver,
        latencyMs: latency,
        sizeBytes: page?.sizeBytes ?? null,
      },
    });
  },
};

const SERVER_META = {
  id: 'infrastructure.server.response',
  category: 'infrastructure' as const,
  title: 'Server response',
  description: 'Status codes, server banners, parked-domain fingerprints and error-page hosts.',
};

const PARKED_MARKERS = [
  /domain\s+(is\s+for\s+sale|for\s+sale|parked)/i,
  /this\s+domain\s+(name\s+)?(is\s+)?(for\s+sale|parked)/i,
  /buy\s+this\s+domain/i,
  /sedoparking\.com/i,
  /parkingcrew\.net/i,
  /afternic/i,
  /dan\.com/i,
  /hugedomains/i,
  /godaddy\s+parked/i,
];

export const serverResponseCheck: VerdictCheck = {
  ...SERVER_META,
  async run(ctx) {
    const page = await ctx.page();
    if (!page || page.status === 0) {
      return skippedCheck(SERVER_META, 'The site did not respond at all.');
    }
    const signals: Signal[] = [];

    if (page.status >= 500) {
      signals.push(
        signal({
          id: 'infrastructure.status.server-error',
          category: 'infrastructure',
          title: `Server error (HTTP ${page.status})`,
          summary:
            'The server returned an error. A broken site can be a sign of an abandoned or hastily-taken-down scam.',
          weight: 6,
          severity: 'low',
          evidence: { status: page.status, statusText: page.statusText },
        }),
      );
    }

    if (page.status === 404 || page.status === 410) {
      signals.push(
        signal({
          id: 'infrastructure.status.gone',
          category: 'infrastructure',
          title: `Page not found (HTTP ${page.status})`,
          summary: 'The scanned URL returned "not found" — the page may have been removed.',
          weight: 2,
          severity: 'low',
          evidence: { status: page.status },
        }),
      );
    }

    if (PARKED_MARKERS.some((re) => re.test(page.body) || re.test(page.finalUrl))) {
      signals.push(
        signal({
          id: 'infrastructure.parked',
          category: 'infrastructure',
          title: 'Domain appears to be parked / for sale',
          summary: 'The page looks like a parked-domain placeholder rather than a business.',
          weight: 8,
          severity: 'low',
          evidence: { finalUrl: page.finalUrl },
        }),
      );
    }

    if (page.truncated) {
      signals.push(
        signal({
          id: 'infrastructure.size.large',
          category: 'infrastructure',
          title: 'Page exceeds the analysis limit (300 KB)',
          summary:
            'Only the first 300 KB were analysed. Oversized pages can be used to hide content from scanners.',
          weight: 4,
          severity: 'low',
          evidence: { truncated: true },
        }),
      );
    }

    return buildResult(SERVER_META, signals, {
      data: {
        status: page.status,
        statusText: page.statusText,
        finalUrl: page.finalUrl,
        ttfbMs: page.timings.ttfbMs,
        totalMs: page.timings.totalMs,
        sizeBytes: page.sizeBytes,
        truncated: page.truncated,
      },
    });
  },
};
