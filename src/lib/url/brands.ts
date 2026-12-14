/**
 * High-value brands whose names are routinely abused in phishing and
 * impersonation domains. `official` lists the registrable domains that are
 * legitimately allowed to use the brand token.
 */
export interface BrandEntry {
  name: string;
  tokens: string[];
  official: string[];
  sector: 'finance' | 'tech' | 'commerce' | 'crypto' | 'social' | 'government' | 'delivery';
}

export const PROTECTED_BRANDS: BrandEntry[] = [
  { name: 'PayPal', tokens: ['paypal'], official: ['paypal.com', 'paypal.me'], sector: 'finance' },
  {
    name: 'Apple',
    tokens: ['apple', 'icloud'],
    official: ['apple.com', 'icloud.com'],
    sector: 'tech',
  },
  {
    name: 'Google',
    tokens: ['google', 'gmail'],
    official: ['google.com', 'gmail.com', 'youtube.com', 'googleusercontent.com'],
    sector: 'tech',
  },
  {
    name: 'Microsoft',
    tokens: ['microsoft', 'outlook', 'office365', 'onedrive'],
    official: ['microsoft.com', 'live.com', 'outlook.com', 'office.com', 'office365.com'],
    sector: 'tech',
  },
  {
    name: 'Amazon',
    tokens: ['amazon'],
    official: ['amazon.com', 'amazon.co.uk', 'amazon.de', 'amazon.ca', 'amazon.in', 'amazon.ae'],
    sector: 'commerce',
  },
  { name: 'Netflix', tokens: ['netflix'], official: ['netflix.com'], sector: 'tech' },
  {
    name: 'Meta / Facebook',
    tokens: ['facebook', 'instagram', 'whatsapp'],
    official: ['facebook.com', 'instagram.com', 'whatsapp.com', 'meta.com', 'fb.com'],
    sector: 'social',
  },
  {
    name: 'X (Twitter)',
    tokens: ['twitter', 'xcorp'],
    official: ['twitter.com', 'x.com'],
    sector: 'social',
  },
  { name: 'WhatsApp', tokens: ['whatsapp'], official: ['whatsapp.com', 'wa.me'], sector: 'social' },
  { name: 'Telegram', tokens: ['telegram'], official: ['telegram.org', 't.me'], sector: 'social' },
  {
    name: 'Binance',
    tokens: ['binance'],
    official: ['binance.com', 'binance.us'],
    sector: 'crypto',
  },
  {
    name: 'Coinbase',
    tokens: ['coinbase'],
    official: ['coinbase.com', 'coinbase.com'],
    sector: 'crypto',
  },
  { name: 'MetaMask', tokens: ['metamask'], official: ['metamask.io'], sector: 'crypto' },
  {
    name: 'Trust Wallet',
    tokens: ['trustwallet'],
    official: ['trustwallet.com'],
    sector: 'crypto',
  },
  { name: 'Kraken', tokens: ['kraken'], official: ['kraken.com'], sector: 'crypto' },
  { name: 'Chase', tokens: ['chase'], official: ['chase.com'], sector: 'finance' },
  {
    name: 'Bank of America',
    tokens: ['bankofamerica'],
    official: ['bankofamerica.com'],
    sector: 'finance',
  },
  { name: 'Wells Fargo', tokens: ['wellsfargo'], official: ['wellsfargo.com'], sector: 'finance' },
  { name: 'HSBC', tokens: ['hsbc'], official: ['hsbc.com', 'hsbc.co.uk'], sector: 'finance' },
  {
    name: 'Barclays',
    tokens: ['barclays'],
    official: ['barclays.co.uk', 'barclays.com'],
    sector: 'finance',
  },
  { name: 'Ecobank', tokens: ['ecobank'], official: ['ecobank.com'], sector: 'finance' },
  { name: 'GTBank', tokens: ['gtbank'], official: ['gtbank.com'], sector: 'finance' },
  {
    name: 'Access Bank',
    tokens: ['accessbank'],
    official: ['accessbankplc.com', 'accessbank.com'],
    sector: 'finance',
  },
  {
    name: 'MTN',
    tokens: ['mtn', 'mtnmomo'],
    official: ['mtn.com', 'mtn.co.ug', 'mtn.gh'],
    sector: 'tech',
  },
  {
    name: 'Vodafone',
    tokens: ['vodafone'],
    official: ['vodafone.com', 'vodafone.co.uk', 'vodafone.com.gh'],
    sector: 'tech',
  },
  { name: 'Airtel', tokens: ['airtel'], official: ['airtel.in', 'airtel.com'], sector: 'tech' },
  { name: 'Visa', tokens: ['visa'], official: ['visa.com'], sector: 'finance' },
  { name: 'Mastercard', tokens: ['mastercard'], official: ['mastercard.com'], sector: 'finance' },
  { name: 'DHL', tokens: ['dhl'], official: ['dhl.com', 'dhl.de'], sector: 'delivery' },
  { name: 'FedEx', tokens: ['fedex'], official: ['fedex.com'], sector: 'delivery' },
  { name: 'UPS', tokens: ['ups'], official: ['ups.com'], sector: 'delivery' },
  { name: 'USPS', tokens: ['usps'], official: ['usps.com'], sector: 'delivery' },
  { name: 'Royal Mail', tokens: ['royalmail'], official: ['royalmail.com'], sector: 'delivery' },
  {
    name: 'Steam',
    tokens: ['steam', 'steampowered'],
    official: ['steampowered.com', 'steamcommunity.com'],
    sector: 'tech',
  },
  {
    name: 'Discord',
    tokens: ['discord'],
    official: ['discord.com', 'discord.gg'],
    sector: 'social',
  },
  { name: 'TikTok', tokens: ['tiktok'], official: ['tiktok.com'], sector: 'social' },
  { name: 'LinkedIn', tokens: ['linkedin'], official: ['linkedin.com'], sector: 'social' },
  { name: 'GitHub', tokens: ['github'], official: ['github.com', 'github.io'], sector: 'tech' },
  { name: 'Dropbox', tokens: ['dropbox'], official: ['dropbox.com'], sector: 'tech' },
  { name: 'Adobe', tokens: ['adobe'], official: ['adobe.com'], sector: 'tech' },
  { name: 'Netflix', tokens: ['netflix'], official: ['netflix.com'], sector: 'tech' },
  { name: 'DHL', tokens: ['dhl'], official: ['dhl.com'], sector: 'delivery' },
  { name: 'IRS', tokens: ['irs'], official: ['irs.gov'], sector: 'government' },
  { name: 'HMRC', tokens: ['hmrc'], official: ['gov.uk'], sector: 'government' },
  { name: 'GRA Ghana', tokens: ['gra'], official: ['gra.gov.gh'], sector: 'government' },
];

/** Domains of the most popular sites — used for typo/lookalike detection. */
export const TOP_DOMAINS: string[] = [
  'google.com',
  'youtube.com',
  'facebook.com',
  'amazon.com',
  'wikipedia.org',
  'twitter.com',
  'instagram.com',
  'linkedin.com',
  'netflix.com',
  'microsoft.com',
  'apple.com',
  'paypal.com',
  'whatsapp.com',
  'tiktok.com',
  'binance.com',
  'coinbase.com',
  'metamask.io',
  'chase.com',
  'wellsfargo.com',
  'bankofamerica.com',
  'dropbox.com',
  'adobe.com',
  'github.com',
  'steamcommunity.com',
  'discord.com',
  'telegram.org',
  'dhl.com',
  'fedex.com',
  'ups.com',
  'usps.com',
  'amazon.co.uk',
  'ebay.com',
  'alibaba.com',
  'aliexpress.com',
  'spotify.com',
  'twitch.tv',
  'reddit.com',
  'snapchat.com',
  'outlook.com',
  'office.com',
  'icloud.com',
  'yahoo.com',
  'gmail.com',
  'protonmail.com',
  'zellepay.com',
  'cash.app',
  'venmo.com',
  'wise.com',
  'revolut.com',
  'kraken.com',
  'trustwallet.com',
];

/** URL shorteners — destinations are hidden behind them. */
export const URL_SHORTENERS = new Set([
  'bit.ly',
  'tinyurl.com',
  't.co',
  'goo.gl',
  'ow.ly',
  'is.gd',
  'buff.ly',
  'rebrand.ly',
  'rb.gy',
  'cutt.ly',
  'shorturl.at',
  'tiny.cc',
  't.ly',
  'bl.ink',
  'lnkd.in',
  's.id',
  'clck.ru',
  'v.gd',
  'qrco.de',
  'rip.tools',
  'shorturl.asia',
  'bit.do',
  'adf.ly',
  'shorte.st',
  'soo.gd',
  'ouo.io',
]);

export function levenshtein(a: string, b: string): number {
  if (a === b) return 0;
  if (a.length === 0) return b.length;
  if (b.length === 0) return a.length;
  const prev = new Array<number>(b.length + 1);
  const curr = new Array<number>(b.length + 1);
  for (let j = 0; j <= b.length; j++) prev[j] = j;
  for (let i = 1; i <= a.length; i++) {
    curr[0] = i;
    for (let j = 1; j <= b.length; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      curr[j] = Math.min((prev[j] ?? 0) + 1, (curr[j - 1] ?? 0) + 1, (prev[j - 1] ?? 0) + cost);
    }
    for (let j = 0; j <= b.length; j++) prev[j] = curr[j] ?? 0;
  }
  return prev[b.length] ?? 0;
}

export interface BrandMatch {
  brand: BrandEntry;
  token: string;
  matchType: 'contains' | 'lookalike' | 'typo';
  distance?: number;
}

/**
 * Does this domain pretend to be a protected brand?
 * Returns null when the domain is the brand's official domain or unrelated.
 */
export function detectBrandImpersonation(
  registrableDomain: string | null,
  hostname: string,
): BrandMatch | null {
  const domain = (registrableDomain ?? hostname).toLowerCase();
  const label = domain.split('.')[0] ?? '';
  const sub = hostname.toLowerCase().split('.').slice(0, -2).join('.');

  for (const brand of PROTECTED_BRANDS) {
    if (brand.official.includes(domain)) return null;
    if (brand.official.some((o) => hostname.endsWith(`.${o}`))) return null;

    for (const token of brand.tokens) {
      if (token.length < 3) continue;
      // 1. Token embedded in the domain label (paypal-verify.com, securepaypal.com)
      if (label.includes(token) && label !== token) {
        return { brand, token, matchType: 'contains' };
      }
      // 2. Token as subdomain of an unrelated domain (paypal.login-secure.com)
      if (sub.includes(token) && !domain.includes(token)) {
        return { brand, token, matchType: 'contains' };
      }
      // 3. Typosquat: edit distance 1 to the token, similar length
      if (token.length >= 5 && Math.abs(label.length - token.length) <= 1) {
        const d = levenshtein(label, token);
        if (d === 1 && label !== token) {
          return { brand, token, matchType: 'typo', distance: d };
        }
      }
    }
  }

  // Typosquats of top domains (e.g. arnazon.com, g00gle.com)
  const topLabel = domain.split('.')[0] ?? '';
  if (topLabel.length >= 5) {
    for (const top of TOP_DOMAINS) {
      const topReg = top.split('.').slice(0, -1).join('.');
      if (domain === top) return null;
      if (topReg.length >= 5 && Math.abs(topLabel.length - topReg.length) <= 1) {
        const d = levenshtein(topLabel, topReg);
        if (d === 1) {
          const brand =
            PROTECTED_BRANDS.find((b) => b.official.includes(top)) ?? PROTECTED_BRANDS[0]!;
          return { brand, token: top, matchType: 'typo', distance: d };
        }
      }
    }
  }

  return null;
}
