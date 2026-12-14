import type { ParsedPage } from '@/lib/content/parse-page';
import type { VerdictCheck } from '../registry';
import { buildResult, skippedCheck, signal } from '../registry';
import type { Signal } from '@/lib/types';

export interface PhraseGroup {
  id: string;
  label: string;
  weight: number;
  severity: Signal['severity'];
  patterns: RegExp[];
  title: string;
  summary: string;
}

export const SCAM_PHRASES: PhraseGroup[] = [
  {
    id: 'crypto-doubling',
    label: 'Crypto doubling / investment bait',
    weight: 24,
    severity: 'high',
    patterns: [
      /\b(double|2x|triple)\s+(your\s+)?(bitcoin|btc|eth|crypto|investment|money)\b/i,
      /\bguaranteed\s+(returns?|profits?|roi)\b/i,
      /\b\d+\s*%\s+(daily|weekly|monthly)\s+(profit|returns?|roi)\b/i,
      /\brisk[\s-]?free\s+(investment|trading|profits?)\b/i,
    ],
    title: 'Guaranteed-profit investment pitch',
    summary:
      'Pages promising guaranteed or multiplied returns are the textbook signature of investment fraud.',
  },
  {
    id: 'prize-bait',
    label: 'Prize / gift / winner bait',
    weight: 16,
    severity: 'medium',
    patterns: [
      /\byou('ve| have) (won|been selected|been chosen)\b/i,
      /\bcongratulations\b.{0,40}\b(winner|won|selected|prize|claim)\b/i,
      /\bclaim\s+(your\s+)?(prize|reward|gift|bonus|fund|winnings?)\b/i,
      /\bfree\s+(iphone|ipad|gift\s*card|laptop|vacation|flight)\b/i,
    ],
    title: 'Prize or giveaway bait',
    summary: 'Unexpected "you won" pages exist to harvest personal details and payment info.',
  },
  {
    id: 'urgency',
    label: 'Urgency / account-threat pressure',
    weight: 10,
    severity: 'medium',
    patterns: [
      /\b(account|profile|card|wallet)\s+(will\s+be|has\s+been|is)\s+(suspended|locked|closed|deactivated|limited)\b/i,
      /\b(verify|confirm|update)\s+(your\s+)?(account|identity|details|information|wallet)\s+(now|immediately|within\s+\d+\s*(hours?|minutes?|days?))\b/i,
      /\bimmediate\s+action\s+(is\s+)?required\b/i,
      /\bfailure\s+to\s+(verify|update|confirm|comply).{0,40}\b(terminated|suspended|closed)\b/i,
    ],
    title: 'Urgent account-threat language',
    summary:
      'Pressure to act fast on an account problem is designed to stop you from thinking or verifying.',
  },
  {
    id: 'crypto-recovery',
    label: 'Crypto wallet / recovery bait',
    weight: 18,
    severity: 'medium',
    patterns: [
      /\b(seed\s+phrase|secret\s+recovery\s+phrase|recovery\s+phrase|mnemonic\s+phrase)\b/i,
      /\b(connect|sync|validate|restore)\s+(your\s+)?(wallet|metamask|trust\s*wallet|ledger|phantom)\b/i,
      /\bairdrop\b.{0,40}\b(claim|eligible|connect|receive)\b/i,
      /\bprivate\s+key\b.{0,30}\b(enter|paste|provide|submit|verify)\b/i,
    ],
    title: 'Crypto wallet / seed-phrase request',
    summary:
      'Any page asking for a seed phrase or to "validate" a wallet is almost certainly a drainer.',
  },
  {
    id: 'too-good-to-be-true',
    label: 'Too-good-to-be-true promises',
    weight: 12,
    severity: 'medium',
    patterns: [
      /\bwork\s+from\s+home\b.{0,60}\$\s?\d[\d,]*\s*(\/|per\s+)(day|week)\b/i,
      /\bearn\s+\$\s?\d[\d,]*\s*(\/|per\s+)(day|week|hour)\b/i,
      /\bno\s+experience\s+(needed|required)\b/i,
      /\bget\s+rich\s+(quick|fast)\b/i,
    ],
    title: 'Earnings promises that are not credible',
    summary: 'High pay for no work is the most common lure in job and task scams.',
  },
];

export function findPhrases(text: string): { group: PhraseGroup; matches: string[] }[] {
  const found: { group: PhraseGroup; matches: string[] }[] = [];
  for (const group of SCAM_PHRASES) {
    const matches: string[] = [];
    for (const pattern of group.patterns) {
      const m = text.match(pattern);
      if (m?.[0]) matches.push(m[0].slice(0, 120));
    }
    if (matches.length > 0) found.push({ group, matches: [...new Set(matches)].slice(0, 4) });
  }
  return found;
}

const LEGITIMATE_CRYPTO =
  /(binance|coinbase|kraken|metamask|trustwallet|ledger|bitfinex|okx|bybit|bitstamp|gemini|paypal|stripe|square)\b/i;

function phraseSignals(
  found: { group: PhraseGroup; matches: string[] }[],
  hostname: string,
): Signal[] {
  const signals: Signal[] = [];
  if (found.length === 0) return signals;
  const legitimate = LEGITIMATE_CRYPTO.test(hostname);
  const total = found.reduce((sum, f) => sum + f.group.weight, 0);

  if (found.length >= 2) {
    signals.push(
      signal({
        id: 'content.phrases.multiple',
        category: 'content',
        title: `${found.length} scam-related phrase patterns found`,
        summary: `${found.map((f) => f.group.title).join('; ')}. The combination is highly abnormal for a legitimate business.`,
        weight: Math.min(30, Math.round(total * 0.7) + found.length * 2),
        severity: found.length >= 3 ? 'high' : 'medium',
        evidence: {
          groups: found.map((f) => ({ id: f.group.id, label: f.group.label, matches: f.matches })),
        },
      }),
    );
  } else {
    const only = found[0]!;
    signals.push(
      signal({
        id: `content.phrases.${only.group.id}`,
        category: 'content',
        title: only.group.title,
        summary: only.group.summary,
        weight: legitimate ? Math.round(only.group.weight * 0.4) : only.group.weight,
        severity: legitimate ? 'low' : only.group.severity,
        evidence: { matches: only.matches },
      }),
    );
  }
  return signals;
}

import type { NormalizedTarget } from '@/lib/url/parse-input';

const TEXT_META = {
  id: 'content.text.patterns',
  category: 'content' as const,
  title: 'Scam language patterns',
  description:
    'Looks for classic scam phrasing: guaranteed profits, prize bait, urgency, seed-phrase requests.',
};

export const contentTextCheck: VerdictCheck = {
  ...TEXT_META,
  async run(ctx) {
    const page = await ctx.page();
    const parsed = ctx.parse(page);
    if (!parsed) {
      return skippedCheck(TEXT_META, 'No HTML page could be retrieved for content analysis.');
    }
    const haystack = [parsed.title, parsed.metaDescription, parsed.h1 ?? '', parsed.text].join(
      '\n',
    );
    const found = findPhrases(haystack);
    return buildResult(TEXT_META, phraseSignals(found, ctx.target.hostname), {
      data: { wordCount: parsed.wordCount, groups: found.map((f) => f.group.id) },
    });
  },
};

const FORM_META = {
  id: 'content.forms.credentials',
  category: 'content' as const,
  title: 'Credential & payment forms',
  description:
    'Inspects forms for credential theft: passwords posted off-domain, seed phrases, SSNs, card data.',
};

export function analyseForms(parsed: ParsedPage, target: NormalizedTarget): Signal[] {
  const signals: Signal[] = [];
  const forms = parsed.forms;
  if (forms.length === 0) return signals;

  const offDomainCredentials = forms.filter(
    (f) => f.externalAction && (f.hasPassword || f.hasEmail || f.hasCardNumber || f.hasCvv),
  );
  if (offDomainCredentials.length > 0) {
    const hosts = [
      ...new Set(
        offDomainCredentials.map((f) => f.actionHostname).filter((h): h is string => Boolean(h)),
      ),
    ];
    signals.push(
      signal({
        id: 'content.forms.off-domain-action',
        category: 'content',
        title: 'Credentials are sent to a different domain',
        summary: `A login or payment form posts your data to ${hosts.slice(0, 2).join(', ')} — not ${target.hostname}. That is the engine of a phishing kit.`,
        weight: 34,
        severity: 'critical',
        evidence: { actionHostnames: hosts, forms: offDomainCredentials.length },
      }),
    );
  }

  const seedForms = forms.filter((f) => f.hasSeedPhrase);
  if (seedForms.length > 0) {
    signals.push(
      signal({
        id: 'content.forms.seed-phrase',
        category: 'content',
        title: 'Form asks for a seed / recovery phrase',
        summary:
          'No legitimate website ever asks for your wallet seed phrase or private key. This is a wallet drainer.',
        weight: 40,
        severity: 'critical',
        evidence: { forms: seedForms.length, inputs: seedForms[0]!.inputs.slice(0, 6) },
      }),
    );
  }

  const ssnForms = forms.filter((f) => f.hasSsn);
  if (
    ssnForms.length > 0 &&
    !/\.gov$/i.test(target.hostname) &&
    !/\.gov\.[a-z]{2}$/i.test(target.hostname)
  ) {
    signals.push(
      signal({
        id: 'content.forms.gov-id',
        category: 'content',
        title: 'Form asks for a government ID number',
        summary:
          'Collecting SSNs / national IDs on a non-government site is a strong identity-theft indicator.',
        weight: 22,
        severity: 'high',
        evidence: { forms: ssnForms.length, inputs: ssnForms[0]!.inputs.slice(0, 6) },
      }),
    );
  }

  const insecureForms = forms.filter(
    (f) => f.hasPassword && target.scheme === 'http' && !/localhost/i.test(f.resolvedAction ?? ''),
  );
  if (insecureForms.length > 0) {
    signals.push(
      signal({
        id: 'content.forms.insecure-post',
        category: 'content',
        title: 'Password form on an unencrypted page',
        summary:
          'A login form served over http:// exposes credentials to anyone on the network path.',
        weight: 18,
        severity: 'high',
        evidence: { forms: insecureForms.length },
      }),
    );
  }

  const cvv = forms.filter((f) => f.hasCvv);
  if (
    cvv.length > 0 &&
    !/stripe|paypal|square|checkout\.com|adyen|braintree/i.test(
      cvv.map((f) => f.resolvedAction ?? '').join(' '),
    )
  ) {
    signals.push(
      signal({
        id: 'content.forms.cvv-direct',
        category: 'content',
        title: 'Card security code (CVV) collected directly',
        summary:
          'Asking for CVV on your own page — outside a PCI-compliant payment gateway — is a major fraud signal.',
        weight: 16,
        severity: 'medium',
        evidence: { forms: cvv.length },
      }),
    );
  }

  return signals;
}

export const formsCheck: VerdictCheck = {
  ...FORM_META,
  async run(ctx) {
    const page = await ctx.page();
    const parsed = ctx.parse(page);
    if (!parsed) {
      return skippedCheck(FORM_META, 'No HTML page could be retrieved to inspect forms.');
    }
    const signals = analyseForms(parsed, ctx.target);
    if (parsed.forms.length === 0) {
      signals.push(
        signal({
          id: 'content.forms.none',
          category: 'content',
          title: 'No forms found on the scanned page',
          summary: 'The page does not contain any input forms.',
          weight: 0,
          severity: 'info',
        }),
      );
    }
    return buildResult(FORM_META, signals, {
      data: { formCount: parsed.forms.length },
    });
  },
};
