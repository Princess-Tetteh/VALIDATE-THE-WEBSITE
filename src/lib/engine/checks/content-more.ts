import type { VerdictCheck } from '../registry';
import { buildResult, skippedCheck, signal } from '../registry';
import type { Signal } from '@/lib/types';
import type { ParsedPage } from '@/lib/content/parse-page';

const QUALITY_META = {
  id: 'content.quality',
  category: 'content' as const,
  title: 'Page quality & polish',
  description:
    'Thin content, unfinished templates, stale copyright years and search-engine hiding.',
};

const PLACEHOLDER_PATTERNS = [
  /lorem\s+ipsum/i,
  /your\s+(company|business|website|site)\s+name\s+here/i,
  /\b(sample|placeholder|dummy)\s+(text|content|page)\s+goes\s+here\b/i,
  /\bunder\s+construction\b/i,
  /\bcoming\s+soon\b/i,
  /\bpaste\s+(your\s+)?(google\s+analytics|adsense|tracking)\s+code\b/i,
  /\[insert\s+[^\]]+\]/i,
  /\bTODO\b/,
];

export function isLoginWall(parsed: ParsedPage): boolean {
  const text = parsed.text.toLowerCase();
  const hasLoginForm = parsed.forms.some((f) => f.hasPassword);
  const fewWords = parsed.wordCount < 80;
  return hasLoginForm && fewWords && /(sign\s+in|log\s+in|login|password)/i.test(text);
}

export function qualitySignals(
  parsed: ParsedPage,
  hostname: string,
): { signals: Signal[]; flags: Record<string, unknown> } {
  const signals: Signal[] = [];
  const flags: Record<string, unknown> = {
    wordCount: parsed.wordCount,
    hasViewport: parsed.hasViewport,
    hasCanonical: Boolean(parsed.canonical),
    hasJsonLd: parsed.hasJsonLd,
    hasNoIndex: parsed.hasNoIndex,
    copyrightYear: parsed.copyrightYear,
    hasOpenGraph: Boolean(parsed.ogTitle || parsed.ogSiteName),
    titleLength: parsed.title.length,
  };

  const loginWall = isLoginWall(parsed);

  if (parsed.wordCount < 50 && !loginWall) {
    signals.push(
      signal({
        id: 'content.quality.thin',
        category: 'content',
        title: `Almost no readable content (${parsed.wordCount} words)`,
        summary:
          'Real businesses explain themselves. Pages with a few lines and a form are built to extract something, not inform.',
        weight: 12,
        severity: 'medium',
        evidence: { wordCount: parsed.wordCount },
      }),
    );
  }

  const placeholders = PLACEHOLDER_PATTERNS.filter(
    (p) => p.test(parsed.text) || p.test(parsed.title),
  ).map((p) => p.source.slice(0, 40));
  if (placeholders.length > 0) {
    signals.push(
      signal({
        id: 'content.quality.placeholder',
        category: 'content',
        title: 'Unfinished template text on the page',
        summary:
          'Placeholder or "under construction" text suggests a hastily cloned template — often a scam kit.',
        weight: 12,
        severity: 'medium',
        evidence: { patterns: placeholders },
      }),
    );
  }

  if (!parsed.hasViewport) {
    signals.push(
      signal({
        id: 'content.quality.no-viewport',
        category: 'content',
        title: 'No mobile viewport tag',
        summary:
          'The page is not set up for phones even though most phishing traffic arrives on mobile.',
        weight: 4,
        severity: 'low',
      }),
    );
  }

  if (parsed.hasNoIndex) {
    signals.push(
      signal({
        id: 'content.quality.noindex',
        category: 'content',
        title: 'Asks search engines not to index it',
        summary:
          'Legitimate businesses want to be found. noindex hides a page from search — common for scam funnels.',
        weight: 10,
        severity: 'medium',
      }),
    );
  }

  if (parsed.copyrightYear !== null) {
    const age = new Date().getFullYear() - parsed.copyrightYear;
    if (age >= 3) {
      signals.push(
        signal({
          id: 'content.quality.stale-copyright',
          category: 'content',
          title: `Copyright notice is ${age} years out of date`,
          summary: `The footer still says ${parsed.copyrightYear}. Cloned templates keep the original owner's stale year.`,
          weight: 5,
          severity: 'low',
          evidence: { copyrightYear: parsed.copyrightYear },
        }),
      );
    }
  }

  if (parsed.title.length === 0) {
    signals.push(
      signal({
        id: 'content.quality.no-title',
        category: 'content',
        title: 'Page has no title',
        summary: 'A missing <title> is a sign of a bare or hastily-created page.',
        weight: 4,
        severity: 'low',
      }),
    );
  }

  if (
    !loginWall &&
    parsed.wordCount >= 400 &&
    parsed.hasViewport &&
    parsed.title.length > 10 &&
    !parsed.hasNoIndex
  ) {
    signals.push(
      signal({
        id: 'content.quality.substantial',
        category: 'content',
        title: 'Substantial, well-formed page',
        summary: `The page has ${parsed.wordCount} words of content, a proper title and a mobile viewport.`,
        weight: -5,
        severity: 'info',
        evidence: { wordCount: parsed.wordCount, hasJsonLd: parsed.hasJsonLd },
      }),
    );
  }

  // Hosted-on-free-builder check lives here because it's visible in the URL.
  const FREE_BUILDERS: [RegExp, string][] = [
    [/\.netlify\.app$/i, 'Netlify'],
    [/\.vercel\.app$/i, 'Vercel'],
    [/\.github\.io$/i, 'GitHub Pages'],
    [/\.blogspot\./i, 'Blogger'],
    [/\.wordpress\.com$/i, 'WordPress.com'],
    [/\.wixsite\.com$/i, 'Wix'],
    [/\.weebly\.com$/i, 'Weebly'],
    [/\.godaddysites\.com$/i, 'GoDaddy Website Builder'],
    [/\.webflow\.io$/i, 'Webflow'],
    [/\.framer\.(website|ai|app|media)$/i, 'Framer'],
    [/\.carrd\.co$/i, 'Carrd'],
    [/\.glitch\.me$/i, 'Glitch'],
    [/\.replit\.(app|dev|co)$/i, 'Replit'],
    [/\.pages\.dev$/i, 'Cloudflare Pages'],
    [/\.firebaseapp\.com$/i, 'Firebase'],
    [/\.appspot\.com$/i, 'Google App Engine'],
    [/\.herokuapp\.com$/i, 'Heroku'],
    [/\.onrender\.com$/i, 'Render'],
    [/\.surge\.sh$/i, 'Surge'],
    [/\.000webhostapp\.com$/i, '000webhost'],
    [/\.byethost\d*\.com$/i, 'ByetHost'],
    [/\.epizy\.com$/i, 'InfinityFree'],
    [/\.rf\.gd$/i, 'FreeHostia'],
    [/\.myftpupload\.com$/i, 'GoDaddy temp host'],
  ];
  const builder = FREE_BUILDERS.find(([re]) => re.test(hostname));
  if (builder) {
    flags.freeBuilder = builder[1];
    signals.push(
      signal({
        id: 'content.hosting.free-builder',
        category: 'content',
        title: `Hosted on a free subdomain (${builder[1]})`,
        summary: `The site runs on a free ${builder[1]} subdomain rather than its own domain. Free hosting is the default choice for throwaway scam pages.`,
        weight: 14,
        severity: 'medium',
        evidence: { platform: builder[1], hostname },
      }),
    );
  }

  return { signals, flags };
}

export const contentQualityCheck: VerdictCheck = {
  ...QUALITY_META,
  async run(ctx) {
    const page = await ctx.page();
    const parsed = ctx.parse(page);
    if (!parsed) {
      return skippedCheck(QUALITY_META, 'No HTML page could be retrieved for quality analysis.');
    }
    const { signals, flags } = qualitySignals(parsed, ctx.target.hostname);
    if (isLoginWall(parsed)) {
      return buildResult(QUALITY_META, signals, {
        data: { ...flags, loginWall: true },
      });
    }
    return buildResult(QUALITY_META, signals, { data: flags });
  },
};

const CONTACT_META = {
  id: 'content.contacts.presence',
  category: 'content' as const,
  title: 'Contact & legal identity',
  description:
    'Looks for ways to reach a real business: contact details, physical address, company identifiers.',
};

const FREE_MAIL =
  /@(gmail|yahoo|hotmail|outlook|live|aol|protonmail|proton\.me|icloud|mail\.ru|yandex|gmx|zoho)\./i;

export function contactSignals(parsed: ParsedPage, hostname: string): Signal[] {
  const signals: Signal[] = [];

  const emails = new Set<string>();
  const mailtos = parsed.links
    .filter((l) => /^mailto:/i.test(l.href))
    .map((l) => l.href.slice(7).split('?')[0]?.toLowerCase() ?? '');
  mailtos.forEach((e) => e && emails.add(e));
  const emailRegex = /[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}/gi;
  (parsed.text.match(emailRegex) ?? []).slice(0, 8).forEach((e) => emails.add(e.toLowerCase()));

  const phones = new Set<string>();
  const telLinks = parsed.links.filter((l) => /^tel:/i.test(l.href)).map((l) => l.href.slice(4));
  telLinks.forEach((p) => phones.add(p));
  const phoneRegex = /\+?\d[\d\s().-]{8,15}\d/g;
  (parsed.text.match(phoneRegex) ?? []).slice(0, 4).forEach((p) => phones.add(p.trim()));

  const hasExternalSocial = parsed.links.some(
    (l) =>
      l.isExternal &&
      /(facebook|instagram|linkedin|twitter|x\.com|tiktok|youtube|whatsapp)\.?/i.test(
        l.hostname ?? '',
      ),
  );
  const hasAddress =
    /\b(street|st\.|road|ave\.?|avenue|suite|floor|building|p\.?o\.?\s*box|accra|lagos|london|new york|nairobi|johannesburg)\b/i.test(
      parsed.text,
    ) && /\b\d{1,5}\b/.test(parsed.text);

  const freeMailEmails = [...emails].filter((e) => FREE_MAIL.test(e));
  if (freeMailEmails.length > 0) {
    signals.push(
      signal({
        id: 'content.contact.free-email',
        category: 'content',
        title: 'Contact email uses a free provider',
        summary: `${freeMailEmails[0]} is a personal mailbox, not a company domain. Plenty of real shops do this — but paired with other signals it suggests a one-person operation.`,
        weight: 6,
        severity: 'low',
        evidence: { emails: freeMailEmails.slice(0, 3) },
      }),
    );
  }

  if (
    emails.size === 0 &&
    phones.size === 0 &&
    !hasAddress &&
    !parsed.forms.some((f) => f.hasEmail)
  ) {
    signals.push(
      signal({
        id: 'content.contact.missing',
        category: 'content',
        title: 'No way to contact a human',
        summary:
          'No email, phone number, physical address or even a contact form. Scam sites avoid being reachable.',
        weight: 14,
        severity: 'medium',
        evidence: { links: parsed.links.length },
      }),
    );
  }

  if (emails.size > 0 || phones.size > 0 || hasAddress) {
    signals.push(
      signal({
        id: 'content.contact.present',
        category: 'content',
        title: 'Contact information is present',
        summary: `Found ${emails.size ? `${emails.size} email${emails.size === 1 ? '' : 's'}` : ''}${phones.size ? `${emails.size ? ', ' : ''}${phones.size} phone number${phones.size === 1 ? '' : 's'}` : ''}${hasAddress ? `${emails.size || phones.size ? ', ' : ''}a physical address` : ''}.`,
        weight: -3,
        severity: 'info',
        evidence: { emails: [...emails].slice(0, 3), phones: [...phones].slice(0, 2), hasAddress },
      }),
    );
  }

  // Contact email on a *different* domain than the site is common in cloned stores.
  if (emails.size > 0) {
    const siteDomain = hostname.replace(/^www\./, '');
    const foreign = [...emails].filter((e) => {
      const d = e.split('@')[1] ?? '';
      return d && d !== siteDomain && !siteDomain.endsWith(`.${d}`) && !FREE_MAIL.test(e);
    });
    if (foreign.length === emails.size && foreign.length > 0) {
      signals.push(
        signal({
          id: 'content.contact.domain-mismatch',
          category: 'content',
          title: 'Contact email is on a different domain',
          summary: `The site lists ${foreign[0]}, not an @${siteDomain} address. Cloned stores often leave the original operator's email.`,
          weight: 8,
          severity: 'low',
          evidence: { emails: foreign.slice(0, 3), siteDomain },
        }),
      );
    }
  }

  if (hasExternalSocial) {
    signals.push(
      signal({
        id: 'content.contact.social',
        category: 'content',
        title: 'Links to social media profiles',
        summary: 'Social links exist on the page.',
        weight: -1,
        severity: 'info',
      }),
    );
  }

  return signals;
}

export const contactCheck: VerdictCheck = {
  ...CONTACT_META,
  async run(ctx) {
    const page = await ctx.page();
    const parsed = ctx.parse(page);
    if (!parsed) {
      return skippedCheck(
        CONTACT_META,
        'No HTML page could be retrieved to inspect contact details.',
      );
    }
    const signals = contactSignals(parsed, ctx.target.hostname);
    return buildResult(CONTACT_META, signals);
  },
};
