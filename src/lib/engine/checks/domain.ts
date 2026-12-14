import { getEffectiveTld, isSuspiciousTld } from '@/lib/url/parse-input';
import { detectBrandImpersonation, URL_SHORTENERS } from '@/lib/url/brands';
import { nameserversLookCheap } from '@/lib/net/dns';
import { KNOWN_REGISTRARS } from '@/lib/url/rdap';
import { buildResult, skippedCheck, signal, type VerdictCheck } from '../registry';
import type { Signal } from '@/lib/types';

const RDAP_META = {
  id: 'domain.rdap.age',
  category: 'domain' as const,
  title: 'Domain registration age',
  description: 'Reads the registration date, registrar and status from RDAP.',
};

/** Domain age and registration status from RDAP — the strongest domain signal. */
export const domainAgeCheck: VerdictCheck = {
  ...RDAP_META,
  offline: true,
  async run(ctx) {
    if (ctx.target.isIp) {
      return skippedCheck(RDAP_META, 'IP addresses have no registration record.');
    }
    const rdap = await ctx.rdap();
    if (!rdap.available) {
      return skippedCheck(
        RDAP_META,
        rdap.error ?? 'The registry did not return registration data for this domain.',
      );
    }

    const signals: Signal[] = [];
    const evidence = {
      domain: rdap.domain,
      registeredAt: rdap.registeredAt,
      expiresAt: rdap.expiresAt,
      updatedAt: rdap.updatedAt,
      ageDays: rdap.ageDays,
      registrar: rdap.registrar,
      statuses: rdap.statuses,
      nameservers: rdap.nameservers,
      privacyProtected: rdap.privacyProtected,
      source: rdap.source,
    };

    const age = rdap.ageDays;

    if (age !== null) {
      if (age <= 7) {
        signals.push(
          signal({
            id: 'domain.age.under-week',
            category: 'domain',
            title: 'Domain registered less than a week ago',
            summary:
              'Scam sites are typically days old. A week-old domain handling money or logins is a major red flag.',
            weight: 30,
            severity: 'high',
            evidence,
          }),
        );
      } else if (age <= 30) {
        signals.push(
          signal({
            id: 'domain.age.under-month',
            category: 'domain',
            title: 'Domain registered less than a month ago',
            summary:
              'Very new domains carry elevated risk — legitimate businesses rarely launch with no history.',
            weight: 22,
            severity: 'high',
            evidence,
          }),
        );
      } else if (age <= 90) {
        signals.push(
          signal({
            id: 'domain.age.under-quarter',
            category: 'domain',
            title: 'Domain registered less than three months ago',
            summary:
              'A young domain — not damning on its own, but worth weighing with other signals.',
            weight: 12,
            severity: 'medium',
            evidence,
          }),
        );
      } else if (age <= 180) {
        signals.push(
          signal({
            id: 'domain.age.under-half-year',
            category: 'domain',
            title: 'Domain registered less than six months ago',
            summary: 'A relatively new domain with limited history.',
            weight: 5,
            severity: 'low',
            evidence,
          }),
        );
      } else if (age >= 365 * 5) {
        signals.push(
          signal({
            id: 'domain.age.over-five-years',
            category: 'domain',
            title: `Domain has existed for ${Math.floor(age / 365)} years`,
            summary: 'A long-standing registration is a meaningful sign of permanence.',
            weight: -10,
            severity: 'info',
            evidence,
          }),
        );
      } else if (age >= 365 * 2) {
        signals.push(
          signal({
            id: 'domain.age.over-two-years',
            category: 'domain',
            title: `Domain has existed for ${Math.floor(age / 365)} years`,
            summary: 'A multi-year registration history is a positive trust signal.',
            weight: -5,
            severity: 'info',
            evidence,
          }),
        );
      }
    }

    if (rdap.expiresAt) {
      const daysToExpiry = Math.floor(
        (new Date(rdap.expiresAt).getTime() - Date.now()) / 86_400_000,
      );
      if (daysToExpiry >= 0 && daysToExpiry <= 14) {
        signals.push(
          signal({
            id: 'domain.expiry.imminent',
            category: 'domain',
            title: `Registration expires in ${daysToExpiry} day${daysToExpiry === 1 ? '' : 's'}`,
            summary:
              'Domains near expiry are often abandoned — or abandoned-and-re-registered by someone else.',
            weight: 8,
            severity: 'low',
            evidence: { expiresAt: rdap.expiresAt, daysToExpiry },
          }),
        );
      } else if (daysToExpiry < 0) {
        signals.push(
          signal({
            id: 'domain.expiry.expired',
            category: 'domain',
            title: 'Registration has expired',
            summary: 'The domain registration lapsed — a hijacked or dead domain is a risk.',
            weight: 12,
            severity: 'medium',
            evidence: { expiresAt: rdap.expiresAt },
          }),
        );
      }
    }

    const holdStatuses = rdap.statuses.filter((s) =>
      /clienthold|serverhold|pendingdelete|redemptionperiod|pendingdelete/i.test(s),
    );
    if (holdStatuses.length > 0) {
      signals.push(
        signal({
          id: 'domain.status.hold',
          category: 'domain',
          title: 'Registry has placed the domain on hold',
          summary: `Registry status: ${holdStatuses.join(', ')}. Holding is commonly used to suspend abusive domains.`,
          weight: 20,
          severity: 'high',
          evidence: { statuses: rdap.statuses },
        }),
      );
    }

    const registrarLower = (rdap.registrar ?? '').toLowerCase();
    if (registrarLower.includes('freenom')) {
      signals.push(
        signal({
          id: 'domain.registrar.freenom',
          category: 'domain',
          title: 'Registered through a free-domain registrar',
          summary: 'Free TLD registrars are heavily abused for disposable scam domains.',
          weight: 14,
          severity: 'medium',
          evidence: { registrar: rdap.registrar },
        }),
      );
    } else if (
      rdap.registrar &&
      Object.entries(KNOWN_REGISTRARS).some(([k]) => registrarLower.includes(k))
    ) {
      signals.push(
        signal({
          id: 'domain.registrar.known',
          category: 'domain',
          title: `Registered via ${rdap.registrar}`,
          summary: 'A well-known registrar — neutral on its own.',
          weight: 0,
          severity: 'info',
          evidence: { registrar: rdap.registrar },
        }),
      );
    }

    if (rdap.registrantCountry) {
      signals.push(
        signal({
          id: 'domain.registrant.country',
          category: 'domain',
          title: `Registrant country: ${rdap.registrantCountry}`,
          summary: 'Public registrant country from the registry record.',
          weight: 0,
          severity: 'info',
          evidence: {
            registrantCountry: rdap.registrantCountry,
            registrantName: rdap.registrantName,
          },
        }),
      );
    }

    return buildResult(RDAP_META, signals, { data: evidence });
  },
};

const BRAND_META = {
  id: 'domain.brand.impersonation',
  category: 'domain' as const,
  title: 'Brand impersonation',
  description:
    'Checks whether the domain name imitates a well-known brand (typosquatting, keyword stuffing).',
};

export const brandImpersonationCheck: VerdictCheck = {
  ...BRAND_META,
  offline: true,
  async run(ctx) {
    if (ctx.target.isIp) return skippedCheck(BRAND_META, 'IP addresses have no brand context.');
    const match = detectBrandImpersonation(ctx.target.registrableDomain, ctx.target.hostname);
    if (!match) {
      return buildResult(BRAND_META, [
        signal({
          id: 'domain.brand.clean',
          category: 'domain',
          title: 'No brand impersonation detected',
          summary: 'The domain name does not imitate a major brand or a typo of a popular site.',
          weight: -3,
          severity: 'info',
          evidence: { domain: ctx.target.registrableDomain, hostname: ctx.target.hostname },
        }),
      ]);
    }

    const evidence = {
      brand: match.brand.name,
      token: match.token,
      matchType: match.matchType,
      domain: ctx.target.registrableDomain,
      hostname: ctx.target.hostname,
      distance: match.distance,
      officialDomains: match.brand.official.slice(0, 4),
    };

    if (match.matchType === 'typo') {
      return buildResult(BRAND_META, [
        signal({
          id: 'domain.brand.typosquat',
          category: 'domain',
          title: `Typosquat of ${match.brand.name}`,
          summary: `This domain is one character away from ${match.token}. Typosquats are frequently used to impersonate brands.`,
          weight: 30,
          severity: 'high',
          evidence,
        }),
      ]);
    }

    return buildResult(BRAND_META, [
      signal({
        id: 'domain.brand.keyword',
        category: 'domain',
        title: `Uses the "${match.brand.name}" brand in its domain`,
        summary: `The domain embeds the ${match.brand.name} name but is not one of its official domains. Check carefully before logging in or paying.`,
        weight: match.brand.sector === 'finance' || match.brand.sector === 'crypto' ? 26 : 18,
        severity:
          match.brand.sector === 'finance' || match.brand.sector === 'crypto' ? 'high' : 'medium',
        evidence,
      }),
    ]);
  },
};

const NAME_META = {
  id: 'domain.name.heuristics',
  category: 'domain' as const,
  title: 'Domain name heuristics',
  description: 'TLD reputation, hyphen and homoglyph tricks, punycode, and URL shorteners.',
};

export const domainNameCheck: VerdictCheck = {
  ...NAME_META,
  offline: true,
  async run(ctx) {
    const signals: Signal[] = [];
    const t = ctx.target;
    const tld = getEffectiveTld(t.hostname);
    const label = (t.registrableDomain ?? t.hostname).split('.')[0] ?? '';

    if (isSuspiciousTld(tld)) {
      const weight = ['tk', 'ml', 'ga', 'cf', 'gq'].includes(tld) ? 18 : 10;
      signals.push(
        signal({
          id: 'domain.tld.suspicious',
          category: 'domain',
          title: `High-abuse top-level domain ".${tld}"`,
          summary: `".${tld}" is disproportionately used by scam and spam sites. Many brands never register it.`,
          weight,
          severity: weight >= 18 ? 'high' : 'medium',
          evidence: { tld },
        }),
      );
    }

    if (URL_SHORTENERS.has(t.hostname) || URL_SHORTENERS.has(t.registrableDomain ?? '')) {
      signals.push(
        signal({
          id: 'domain.shortener',
          category: 'domain',
          title: 'Address is a URL shortener',
          summary:
            'Short links hide the real destination. Expand the link before trusting the page behind it.',
          weight: 8,
          severity: 'medium',
          evidence: { hostname: t.hostname },
        }),
      );
    }

    if (t.isInternationalized) {
      signals.push(
        signal({
          id: 'domain.idn.punycode',
          category: 'domain',
          title: 'Internationalized (punycode) domain',
          summary:
            'Non-Latin characters can be used to mimic familiar letters — a technique called a homograph attack.',
          weight: 16,
          severity: 'medium',
          evidence: { asciiHostname: t.asciiHostname, unicodeHostname: t.unicodeHostname },
        }),
      );
    }

    if (t.isIp) {
      signals.push(
        signal({
          id: 'domain.ip-literal',
          category: 'domain',
          title: 'Address is a raw IP address',
          summary:
            'Legitimate consumer sites rarely live on a bare IP; scammers use them to dodge domain takedowns.',
          weight: 16,
          severity: 'medium',
          evidence: { hostname: t.hostname, isIpv6: t.isIpv6 },
        }),
      );
    }

    const hyphenCount = (label.match(/-/g) ?? []).length;
    if (hyphenCount >= 3) {
      signals.push(
        signal({
          id: 'domain.hyphens.many',
          category: 'domain',
          title: `Domain label contains ${hyphenCount} hyphens`,
          summary:
            'Keyword-stuffed domains with many hyphens are a classic scam pattern (e.g. secure-login-verify-account.com).',
          weight: hyphenCount >= 4 ? 14 : 8,
          severity: hyphenCount >= 4 ? 'medium' : 'low',
          evidence: { label, hyphenCount },
        }),
      );
    }

    const digitCount = (label.match(/\d/g) ?? []).length;
    if (digitCount >= 3) {
      signals.push(
        signal({
          id: 'domain.digits.many',
          category: 'domain',
          title: `Domain label contains ${digitCount} digits`,
          summary:
            'Digit-heavy random-looking domains are commonly generated for disposable phishing pages.',
          weight: 8,
          severity: 'low',
          evidence: { label, digitCount },
        }),
      );
    }

    if (label.length > 24) {
      signals.push(
        signal({
          id: 'domain.label.long',
          category: 'domain',
          title: 'Unusually long domain label',
          summary:
            'Long labels are often stuffed with keywords to appear legitimate in search or link previews.',
          weight: 5,
          severity: 'low',
          evidence: { label, length: label.length },
        }),
      );
    }

    const scamWords = [
      'verify',
      'secure',
      'account',
      'update',
      'login',
      'signin',
      'billing',
      'wallet',
      'support',
      'recovery',
      'claim',
      'bonus',
      'giveaway',
      'prize',
      'confirm',
    ];
    const found = scamWords.filter((w) => label.includes(w) || t.hostname.includes(w));
    if (found.length >= 2) {
      signals.push(
        signal({
          id: 'domain.keywords.scam',
          category: 'domain',
          title: 'Multiple bait keywords in the address',
          summary: `The address contains ${found.join(', ')} — words scammers stack to create urgency.`,
          weight: Math.min(16, 6 + found.length * 3),
          severity: 'medium',
          evidence: { keywords: found, hostname: t.hostname },
        }),
      );
    }

    // Deep subdomain nesting (paypal.com.secure-login.xyz)
    const depth = t.hostname.split('.').length - 1;
    if (
      depth >= 3 &&
      ctx.target.registrableDomain &&
      !t.hostname.endsWith(`.${ctx.target.registrableDomain}`)
    ) {
      signals.push(
        signal({
          id: 'domain.subdomain.deep',
          category: 'domain',
          title: 'Deep subdomain on an unrelated domain',
          summary:
            'Subdomains are free — anyone can put "paypal" in theirs. Only the registrable domain matters.',
          weight: 12,
          severity: 'medium',
          evidence: { hostname: t.hostname, registrableDomain: t.registrableDomain, depth },
        }),
      );
    }

    return buildResult(NAME_META, signals);
  },
};

const NAMESERVER_META = {
  id: 'domain.nameservers',
  category: 'domain' as const,
  title: 'DNS providers & mail',
  description:
    'Nameserver reputation, DNSSEC, CAA records and email authentication. Mostly free-host markers.',
};

export const dnsSetupCheck: VerdictCheck = {
  ...NAMESERVER_META,
  async run(ctx) {
    const dns = await ctx.dns();
    const signals: Signal[] = [];

    if (dns.ns.length === 0 && dns.a.length === 0 && dns.aaaa.length === 0) {
      return skippedCheck(NAMESERVER_META, 'No DNS records were returned for this host.');
    }

    if (nameserversLookCheap(dns.ns)) {
      signals.push(
        signal({
          id: 'domain.ns.free-hosting',
          category: 'domain',
          title: 'Hosted on a free/shared budget DNS provider',
          summary: `Nameservers: ${dns.ns.slice(0, 2).join(', ')}. Free hosting is common for throwaway sites.`,
          weight: 8,
          severity: 'medium',
          evidence: { ns: dns.ns },
        }),
      );
    }

    if (dns.caa.length === 0 && !ctx.target.isIp) {
      signals.push(
        signal({
          id: 'domain.caa.missing',
          category: 'domain',
          title: 'No CAA record',
          summary: 'Without CAA, any certificate authority can issue certificates for this domain.',
          weight: 3,
          severity: 'low',
          evidence: { caa: dns.caa },
        }),
      );
    }

    const auth = await ctx.emailAuthTxt();
    const spf = auth.spf?.[0] ?? [];
    const dmarc = auth.dmarc?.[0] ?? [];
    const hasSpf = spf.some((t) => /^v=spf1\b/i.test(t.trim()));
    const hasDmarc = dmarc.some((t) => /^v=DMARC1\b/i.test(t.trim()));

    if (hasSpf && hasDmarc) {
      signals.push(
        signal({
          id: 'domain.email.auth',
          category: 'domain',
          title: 'SPF and DMARC email records are configured',
          summary: 'Proper email authentication makes it harder to spoof mail from this domain.',
          weight: -4,
          severity: 'info',
          evidence: { spf: spf.slice(0, 2), dmarc: dmarc.slice(0, 2) },
        }),
      );
    } else if (!hasSpf && !hasDmarc) {
      signals.push(
        signal({
          id: 'domain.email.no-auth',
          category: 'domain',
          title: 'No SPF or DMARC records',
          summary:
            'Without email authentication, anyone can send mail that appears to come from this domain.',
          weight: 6,
          severity: 'low',
          evidence: { spf: [], dmarc: [] },
        }),
      );
    }

    return buildResult(NAMESERVER_META, signals, {
      data: {
        a: dns.a.slice(0, 8),
        aaaa: dns.aaaa.slice(0, 4),
        ns: dns.ns.slice(0, 8),
        mx: dns.mx.slice(0, 5),
        hasSpf,
        hasDmarc,
      },
    });
  },
};

/** Redirect chain behaviour — hops, downgrades, and cross-domain bounces. */
const REDIRECT_META = {
  id: 'transport.redirects.chain',
  category: 'transport' as const,
  title: 'Redirect behaviour',
  description: 'Follows redirects and flags downgrades, loop-like bounces and cross-domain chains.',
};

export const redirectChainCheck: VerdictCheck = {
  ...REDIRECT_META,
  async run(ctx) {
    const page = await ctx.page();
    if (!page || page.status === 0) {
      return skippedCheck(
        REDIRECT_META,
        'The site did not respond, so redirects could not be inspected.',
      );
    }
    const signals: Signal[] = [];
    const chain = page.redirects;

    if (chain.length === 0) {
      return buildResult(REDIRECT_META, signals);
    }

    const downgrade = chain.some(
      (r) => r.location?.startsWith('http://') && r.url.startsWith('https://'),
    );
    if (downgrade) {
      signals.push(
        signal({
          id: 'transport.redirects.downgrade',
          category: 'transport',
          title: 'Redirect downgrades HTTPS to HTTP',
          summary:
            'A secure page bounced you to an unencrypted one — a classic interception vector.',
          weight: 16,
          severity: 'medium',
          evidence: { chain },
        }),
      );
    }

    if (chain.length >= 4) {
      signals.push(
        signal({
          id: 'transport.redirects.long-chain',
          category: 'transport',
          title: `Redirect chain of ${chain.length} hops`,
          summary:
            'Long redirect chains can hide affiliate tracking, cloaking, or an attempt to exhaust security scanners.',
          weight: 8,
          severity: 'low',
          evidence: { chain },
        }),
      );
    }

    const hosts = new Set(chain.map((r) => new URL(r.url).hostname));
    if (hosts.size >= 3) {
      signals.push(
        signal({
          id: 'transport.redirects.multi-domain',
          category: 'transport',
          title: `Redirects bounce across ${hosts.size} different domains`,
          summary:
            'Scam campaigns often hop domains to dodge blocklists and leave a clean-looking final destination.',
          weight: 10,
          severity: 'medium',
          evidence: { hosts: [...hosts], chain },
        }),
      );
    }

    return buildResult(REDIRECT_META, signals, { data: { chain } });
  },
};
