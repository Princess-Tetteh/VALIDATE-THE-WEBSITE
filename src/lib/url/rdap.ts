import { fetchJson } from '@/lib/engine/http';

/**
 * RDAP — the modern, structured replacement for WHOIS.
 * Keyless. Bootstrap: https://data.icann.org/rdap/ (we try rdap.org first,
 * which redirects to the authoritative registry RDAP server).
 */

export interface RdapEvent {
  eventAction: string;
  eventDate: string;
}

export interface RdapEntity {
  roles?: string[];
  vcardArray?: unknown[];
  entities?: RdapEntity[];
}

export interface RdapDomainData {
  ldhName?: string;
  unicodeName?: string;
  status?: string[];
  events?: RdapEvent[];
  entities?: RdapEntity[];
  nameservers?: { ldhName?: string }[];
  secureDNS?: { delegationSigned?: boolean };
  links?: { rel?: string; href?: string; type?: string }[];
}

export interface DomainIntel {
  available: boolean;
  source: 'rdap' | 'whoisxml' | null;
  domain: string;
  registeredAt: string | null;
  expiresAt: string | null;
  updatedAt: string | null;
  ageDays: number | null;
  registrar: string | null;
  registrarUrl: string | null;
  registrantCountry: string | null;
  registrantName: string | null;
  statuses: string[];
  nameservers: string[];
  dnssec: boolean | null;
  /** True if the registry hides registrant details (privacy proxy). */
  privacyProtected: boolean;
  raw?: Record<string, unknown>;
  error?: string;
}

function emptyIntel(domain: string): DomainIntel {
  return {
    available: false,
    source: null,
    domain,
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
  };
}

function findEvent(events: RdapEvent[] | undefined, actions: string[]): string | null {
  for (const event of events ?? []) {
    if (actions.includes(event.eventAction.toLowerCase())) return event.eventDate;
  }
  return null;
}

function vcardValue(entity: RdapEntity | undefined, key: string): string | null {
  const arr = entity?.vcardArray;
  if (!Array.isArray(arr) || arr.length < 2 || !Array.isArray(arr[1])) return null;
  const lines = arr[1] as unknown[];
  for (const line of lines) {
    if (!Array.isArray(line)) continue;
    if (line[0] === key) {
      const value = line[3];
      if (typeof value === 'string') return value;
      if (Array.isArray(value)) {
        // adr: ["", "", "street", "city", "state", "zip", "country"]
        const country = value[6];
        return typeof country === 'string' && country ? country : value.filter(Boolean).join(', ');
      }
      return null;
    }
  }
  return null;
}

function flattenEntities(entities: RdapEntity[] | undefined): RdapEntity[] {
  const out: RdapEntity[] = [];
  const walk = (list: RdapEntity[] | undefined, depth = 0) => {
    if (!list || depth > 3) return;
    for (const e of list) {
      out.push(e);
      walk(e.entities, depth + 1);
    }
  };
  walk(entities);
  return out;
}

function toRegistrable(domain: string): string {
  return domain.toLowerCase().replace(/^www\./, '');
}

function interpret(
  data: RdapDomainData,
  domain: string,
  source: DomainIntel['source'],
): DomainIntel {
  const events = data.events ?? [];
  const registeredAt = findEvent(events, ['registration', 'registered']) ?? null;
  const expiresAt = findEvent(events, ['expiration', 'expiry']) ?? null;
  const updatedAt =
    findEvent(events, ['last changed', 'last update of rdap database', 'changed']) ?? null;

  const ageDays = registeredAt
    ? Math.floor((Date.now() - new Date(registeredAt).getTime()) / 86_400_000)
    : null;

  const entities = flattenEntities(data.entities);
  const registrarEntity = entities.find((e) => e.roles?.includes('registrar'));
  const registrantEntity = entities.find((e) => e.roles?.includes('registrant'));

  const registrar = vcardValue(registrarEntity, 'fn');
  const registrantName = vcardValue(registrantEntity, 'fn');
  const registrantCountry = vcardValue(registrantEntity, 'adr');
  let registrarUrl: string | null = null;
  {
    const arr = registrarEntity?.vcardArray;
    if (Array.isArray(arr) && arr.length >= 2 && Array.isArray(arr[1])) {
      for (const line of arr[1] as unknown[]) {
        if (Array.isArray(line) && line[0] === 'url' && typeof line[3] === 'string') {
          registrarUrl = line[3];
        }
      }
    }
  }

  const statuses = (data.status ?? []).map((s) => String(s));
  const registrantHidden =
    !registrantName ||
    /privacy|redact|proxy|withheld|gdpr|not disclosed|data protected/i.test(registrantName);
  const privacyProtected =
    registrantHidden ||
    statuses.some((s) => /redacted|privacy|proxy/i.test(s)) ||
    // RDAP spec: registrant data withheld often surfaces as a "REDACTED FOR PRIVACY" vCard.
    vcardValue(registrantEntity, 'fn') === null;

  return {
    available: true,
    source,
    domain,
    registeredAt,
    expiresAt,
    updatedAt,
    ageDays,
    registrar,
    registrarUrl,
    registrantCountry,
    registrantName:
      registrantName && !/redacted|withheld|redact|privacy|proxy/i.test(registrantName)
        ? registrantName
        : null,
    statuses,
    nameservers: (data.nameservers ?? [])
      .map((n) => n.ldhName?.toLowerCase() ?? '')
      .filter(Boolean),
    dnssec: data.secureDNS?.delegationSigned ?? null,
    privacyProtected,
  };
}

async function rdapLookup(url: string, signal?: AbortSignal): Promise<RdapDomainData | null> {
  const res = await fetchJson<RdapDomainData>(url, {
    timeoutMs: 6_000,
    signal,
    headers: { accept: 'application/rdap+json, application/json' },
  });
  if (res.ok && res.data && (res.data.ldhName || res.data.events)) return res.data;
  return null;
}

/**
 * Look up domain registration data. Tries rdap.org (bootstrap redirect) then the
 * Verisign RDAP service for .com/.net, then the WHOIS XML API if a key exists.
 */
export async function lookupDomainIntel(
  registrableDomain: string,
  signal?: AbortSignal,
): Promise<DomainIntel> {
  const domain = toRegistrable(registrableDomain);
  const encoded = encodeURIComponent(domain);

  const candidates = [
    `https://rdap.org/domain/${encoded}`,
    `https://rdap.verisign.com/com/v1/domain/${encoded}`,
    `https://rdap.identitydigital.services/rdap/domain/${encoded}`,
    `https://rdap.centralnic.com/${domain.split('.').pop() ?? 'com'}/domain/${encoded}`,
  ];

  for (const url of candidates) {
    try {
      const data = await rdapLookup(url, signal);
      if (data) return interpret(data, domain, 'rdap');
    } catch {
      /* try next */
    }
  }

  // Fallback: whoisxmlapi.com (free tier key).
  const whoisKey = process.env.WHOISXML_API_KEY?.trim();
  if (whoisKey) {
    try {
      const res = await fetchJson<{ WhoISData?: Record<string, unknown> }>(
        `https://www.whoisxmlapi.com/whoisserver/WhoisService?apiKey=${encodeURIComponent(whoisKey)}&domainName=${encoded}&outputFormat=JSON`,
        { timeoutMs: 6_500, signal },
      );
      const raw = res.data?.WhoISData as
        | {
            createdDate?: string;
            expiresDate?: string;
            updatedDate?: string;
            registrarName?: string;
            registrant?: { country?: string; name?: string };
            status?: string;
            nameServers?: string[];
          }
        | undefined;
      if (res.ok && raw) {
        const base = emptyIntel(domain);
        base.available = true;
        base.source = 'whoisxml';
        base.registeredAt = raw.createdDate ?? null;
        base.expiresAt = raw.expiresDate ?? null;
        base.updatedAt = raw.updatedDate ?? null;
        base.ageDays = raw.createdDate
          ? Math.floor((Date.now() - new Date(raw.createdDate).getTime()) / 86_400_000)
          : null;
        base.registrar = raw.registrarName ?? null;
        base.registrantCountry = raw.registrant?.country ?? null;
        base.registrantName = raw.registrant?.name ?? null;
        base.statuses = raw.status ? [raw.status] : [];
        base.nameservers = raw.nameServers ?? [];
        return base;
      }
    } catch {
      /* ignore */
    }
  }

  const fallback = emptyIntel(domain);
  fallback.error = 'No RDAP record could be retrieved for this domain.';
  return fallback;
}

export const KNOWN_REGISTRARS: Record<string, string> = {
  namecheap: 'Namecheap',
  godaddy: 'GoDaddy',
  cloudflare: 'Cloudflare Registrar',
  google: 'Google Domains',
  tucows: 'Tucows (OpenSRS)',
  enom: 'Enom',
  gandi: 'Gandi',
  hostinger: 'Hostinger',
  porkbun: 'Porkbun',
  dynadot: 'Dynadot',
  namesilo: 'NameSilo',
  ionos: 'IONOS',
  '1&1': 'IONOS',
  alibaba: 'Alibaba Cloud',
  freenom: 'Freenom',
  'key-systems': 'Key-Systems',
  'cps-datensystems': 'CPS-Datensystems',
  spaceship: 'Spaceship',
  sav: 'Sav.com',
};
