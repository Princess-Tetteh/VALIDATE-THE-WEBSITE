import type { ParsedPage } from '@/lib/content/parse-page';
import { buildResult, skippedCheck, signal, type VerdictCheck } from '../registry';
import type { Signal } from '@/lib/types';
import { checkCryptoScamAddresses } from '@/lib/intel/cryptoscamdb';

/** Common crypto wallet address formats (BTC bech32/legacy, ETH/EVM, TRON, LTC, SOL). */
const CRYPTO_WALLET_PATTERNS: { name: string; re: RegExp }[] = [
  { name: 'Bitcoin (bech32)', re: /\bbc1[a-z0-9]{25,62}\b/ },
  { name: 'Bitcoin (legacy)', re: /\b[13][a-km-zA-HJ-NP-Z1-9]{25,34}\b/ },
  { name: 'Ethereum / EVM', re: /\b0x[a-fA-F0-9]{40}\b/ },
  { name: 'Tron', re: /\bT[1-9A-HJ-NP-Za-km-z]{33}\b/ },
  { name: 'Litecoin', re: /\b[LM][a-km-zA-HJ-NP-Z1-9]{26,33}\b/ },
];

const IRREVERSIBLE_PAYMENT_WORDS = [
  'gift card',
  'itunes card',
  'google play card',
  'steam card',
  'western union',
  'moneygram',
  'money gram',
  'zelle',
  'cash app',
  'cashapp',
  'bitcoin atm',
  'wire transfer only',
  'friends and family',
];

const PAYMENT_PROVIDERS =
  /(stripe|paypal|square|adyen|braintree|klarna|afterpay|checkout\.com|shopify payments|razorpay|paystack|flutterwave|2checkout|paddle)/i;
const POLICY_WORDS =
  /(refund|return policy|privacy policy|terms (of|and) (service|conditions|use)|shipping policy)/i;

export interface CommerceSignals {
  signals: Signal[];
  data: Record<string, unknown>;
}

/** Pure commerce analysis, shared by the check and exposed for tests. */
export function analyseCommerce(parsed: ParsedPage, hostname: string): CommerceSignals {
  const signals: Signal[] = [];
  const text = `${parsed.text}\n${parsed.html}`.toLowerCase();
  const data: Record<string, unknown> = {};

  // 1. Crypto wallet addresses embedded in the page.
  const wallets: { name: string; address: string }[] = [];
  for (const { name, re } of CRYPTO_WALLET_PATTERNS) {
    const matches = parsed.text.match(new RegExp(re.source, 'g')) ?? [];
    for (const m of matches.slice(0, 2)) wallets.push({ name, address: m });
  }
  data.wallets = wallets.length;
  if (wallets.length > 0) {
    signals.push(
      signal({
        id: 'commerce.payment.crypto-wallet',
        category: 'commerce',
        title: 'Publishes a crypto wallet address for payments',
        summary:
          'Crypto payments are irreversible. Scam shops frequently demand them because victims cannot charge back.',
        weight: 16,
        severity: 'medium',
        evidence: { wallets: wallets.slice(0, 3) },
      }),
    );
  }

  // 2. Irreversible payment rails.
  const irreversible = IRREVERSIBLE_PAYMENT_WORDS.filter((w) => text.includes(w));
  data.irreversible = irreversible;
  if (irreversible.length >= 2) {
    signals.push(
      signal({
        id: 'commerce.payment.irreversible',
        category: 'commerce',
        title: `Asks for payment via ${irreversible.slice(0, 2).join(' / ')}`,
        summary:
          'Gift cards, money transfers and "friends & family" payments have zero buyer protection. Legitimate shops do not require them.',
        weight: 24,
        severity: 'high',
        evidence: { methods: irreversible },
      }),
    );
  } else if (irreversible.length === 1) {
    signals.push(
      signal({
        id: 'commerce.payment.irreversible-one',
        category: 'commerce',
        title: `Mentions "${irreversible[0]}" as a payment option`,
        summary:
          'That payment method offers little or no buyer protection — weigh it with the rest of the report.',
        weight: 8,
        severity: 'low',
        evidence: { methods: irreversible },
      }),
    );
  }

  const gateway = PAYMENT_PROVIDERS.exec(parsed.html)?.[0] ?? null;
  data.gateway = gateway;
  if (gateway) {
    signals.push(
      signal({
        id: 'commerce.payment.gateway',
        category: 'commerce',
        title: `Uses a recognised payment provider (${gateway})`,
        summary: 'Checkout runs through a mainstream, chargeback-friendly payment processor.',
        weight: -5,
        severity: 'info',
        evidence: { gateway },
      }),
    );
  }

  // 3. Store-like detection: cart / checkout language or price patterns.
  const isStore = /(add to cart|add to bag|checkout|shopping cart|buy now|order now)/i.test(
    parsed.text,
  );
  const priceCount = (
    parsed.text.match(/[$€£₵₦₱₹]\s?\d[\d,.]*|\b\d[\d,.]*\s?(usd|eur|gbp|ghs|ngn)\b/gi) ?? []
  ).length;
  data.isStore = isStore;
  data.priceCount = priceCount;

  if (isStore || priceCount >= 3) {
    if (!POLICY_WORDS.test(text)) {
      signals.push(
        signal({
          id: 'commerce.policy.missing',
          category: 'commerce',
          title: 'Sells products but has no visible refund or terms policy',
          summary:
            'Real shops publish refund, shipping and privacy policies. Their absence is a top predictor of fraudulent stores.',
          weight: 14,
          severity: 'medium',
          evidence: { prices: priceCount, gateway },
        }),
      );
    } else {
      signals.push(
        signal({
          id: 'commerce.policy.present',
          category: 'commerce',
          title: 'Refund / terms / privacy policy language present',
          summary: 'The page (or its HTML) references refund, terms or privacy policy text.',
          weight: -3,
          severity: 'info',
        }),
      );
    }

    if (!gateway) {
      signals.push(
        signal({
          id: 'commerce.payment.unknown',
          category: 'commerce',
          title: 'No recognised payment processor detected',
          summary:
            'A store taking payments does not load Stripe, PayPal, Square or any mainstream gateway — payments may go straight to an individual.',
          weight: 10,
          severity: 'medium',
          evidence: { prices: priceCount },
        }),
      );
    }
  }

  // 4. "Official store"-style claims on non-official domains.
  if (
    /official\s+(store|website|site)\b/i.test(parsed.text) &&
    /(outlet|factory|clearance|discount|sale)/i.test(parsed.text)
  ) {
    signals.push(
      signal({
        id: 'commerce.claims.official-outlet',
        category: 'commerce',
        title: 'Claims to be an "official outlet" with deep discounts',
        summary:
          "Fake outlet stores are one of the highest-volume e-commerce scams. Verify the brand's real domain list before paying.",
        weight: 14,
        severity: 'medium',
        evidence: { hostname },
      }),
    );
  }

  // 5. Countdown / fake scarcity timers (classic scam store pattern).
  if (
    /(limited\s+time\s+offer|hurry|only\s+\d+\s+(left|remaining)|offer\s+ends\s+in|countdown)/i.test(
      parsed.text,
    )
  ) {
    signals.push(
      signal({
        id: 'commerce.pressure.scarcity',
        category: 'commerce',
        title: 'Uses scarcity or countdown pressure',
        summary: 'Artificial urgency is used to stop you comparing prices or checking reviews.',
        weight: 6,
        severity: 'low',
      }),
    );
  }

  return { signals, data };
}

const COMMERCE_META = {
  id: 'commerce.payments',
  category: 'commerce' as const,
  title: 'Payments & store practices',
  description: 'Payment methods, buyer protection, refund policies and store-pressure patterns.',
};

export const commerceCheck: VerdictCheck = {
  ...COMMERCE_META,
  async run(ctx) {
    const page = await ctx.page();
    const parsed = ctx.parse(page);
    if (!parsed) {
      return skippedCheck(COMMERCE_META, 'No HTML page could be retrieved for commerce analysis.');
    }
    const { signals, data } = analyseCommerce(parsed, ctx.target.hostname);

    // Cross-check any wallet addresses published on the page against CryptoScamDB.
    const wallets = (data.wallets as number | undefined) ?? 0;
    if (wallets > 0) {
      const addresses = extractWalletAddresses(parsed.text);
      const scamSignals = await checkCryptoScamAddresses(addresses, ctx.budget.signal());
      if (scamSignals.length > 0) {
        signals.push(...scamSignals);
        data.cryptoscamdbHits = scamSignals.length;
      } else if (addresses.length > 0) {
        signals.push(
          signal({
            id: 'commerce.payment.crypto-not-listed',
            category: 'commerce',
            title: 'Wallet address has no CryptoScamDB report',
            summary:
              'CryptoScamDB has no scam report for the published wallet address (absence is not proof of safety).',
            weight: 0,
            severity: 'info',
            evidence: { checked: addresses.length },
          }),
        );
      }
    }
    return buildResult(COMMERCE_META, signals, { data });
  },
};

function extractWalletAddresses(text: string): string[] {
  const out: string[] = [];
  for (const { re } of CRYPTO_WALLET_PATTERNS) {
    const matches = text.match(new RegExp(re.source, 'g')) ?? [];
    for (const m of matches) out.push(m);
  }
  return [...new Set(out)];
}
