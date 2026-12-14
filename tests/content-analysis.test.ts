import { describe, expect, it } from 'vitest';
import { parsePageHtml } from '@/lib/content/parse-page';
import { parseTarget, type NormalizedTarget } from '@/lib/url/parse-input';
import { analyseForms, findPhrases } from '@/lib/engine/checks/content';
import { contactSignals, isLoginWall, qualitySignals } from '@/lib/engine/checks/content-more';
import { analyseCommerce } from '@/lib/engine/checks/commerce';
import { detectBrandImpersonation, levenshtein } from '@/lib/url/brands';

function target(url: string): NormalizedTarget {
  const r = parseTarget(url);
  if (!r.ok) throw new Error(r.error);
  return r.target;
}

const SCAM_HTML = `<!doctype html><html><head><title>Claim your reward</title>
<meta name="robots" content="noindex"></head>
<body><h1>Congratulations! You have won a free iphone</h1>
<p>Double your bitcoin with guaranteed returns. 25% daily profit! Account will be suspended, verify your account now!</p>
<form action="https://harvest.evil.example/collect" method="post">
  <input name="email" type="email"><input name="password" type="password">
  <input name="seed" placeholder="12 word seed phrase">
</form>
<a href="mailto:ceo@gmail.com">Email us</a>
</body></html>`;

const CLEAN_HTML = `<!doctype html><html lang="en"><head><title>Northwind Traders — Wholesale Coffee</title>
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="description" content="Family-run coffee roaster since 1998.">
</head><body><main>
<h1>Wholesale coffee, roasted to order</h1>
<p>${'We supply independent cafes and restaurants across the region with single-origin beans, roasted in small batches each week and delivered on our own vans. '.repeat(12)}</p>
<p>Contact us at hello@northwindtraders.com or +1 555 0100. 42 Market Street, Suite 300.</p>
<a href="https://www.instagram.com/northwind">Instagram</a>
</main><footer>© 2026 Northwind Traders. Refund policy · Privacy policy · Terms of service</footer></body></html>`;

describe('parsePageHtml', () => {
  it('extracts forms, scripts, links and metadata', () => {
    const page = parsePageHtml(SCAM_HTML, target('https://win-prize.example/'));
    expect(page.title).toBe('Claim your reward');
    expect(page.hasNoIndex).toBe(true);
    expect(page.forms).toHaveLength(1);
    const form = page.forms[0]!;
    expect(form.externalAction).toBe(true);
    expect(form.actionHostname).toBe('harvest.evil.example');
    expect(form.hasPassword).toBe(true);
    expect(form.hasSeedPhrase).toBe(true);
    expect(page.links[0]?.href).toBe('mailto:ceo@gmail.com');
  });

  it('strips scripts from visible text', () => {
    const html = `<html><body><p>Hello world</p><script>var secret = 1;</script><style>.x{}</style></body></html>`;
    const page = parsePageHtml(html, target('https://a.example/'));
    expect(page.text).toBe('Hello world');
    expect(page.text).not.toContain('secret');
  });

  it('reads the copyright year', () => {
    const page = parsePageHtml(CLEAN_HTML, target('https://northwindtraders.com/'));
    expect(page.copyrightYear).toBe(2026);
    expect(page.hasViewport).toBe(true);
    expect(page.wordCount).toBeGreaterThan(100);
  });
});

describe('scam phrase detection', () => {
  it('finds multiple groups in scam copy', () => {
    const found = findPhrases(
      'You have won a free iphone! Claim your prize. Double your bitcoin with guaranteed returns.',
    );
    const ids = found.map((f) => f.group.id);
    expect(ids).toContain('prize-bait');
    expect(ids).toContain('crypto-doubling');
  });

  it('finds nothing in clean copy', () => {
    expect(findPhrases('We roast single-origin coffee in small batches each week.')).toHaveLength(
      0,
    );
  });

  it('catches urgency and seed phrase patterns', () => {
    expect(
      findPhrases('Your account will be suspended. Verify your account immediately.').length,
    ).toBeGreaterThan(0);
    expect(
      findPhrases('Enter your secret recovery phrase to restore your wallet.').length,
    ).toBeGreaterThan(0);
  });
});

describe('form analysis', () => {
  it('flags off-domain credential posts and seed phrases as critical', () => {
    const page = parsePageHtml(SCAM_HTML, target('https://win-prize.example/'));
    const signals = analyseForms(page, target('https://win-prize.example/'));
    const ids = signals.map((x) => x.id);
    expect(ids).toContain('content.forms.off-domain-action');
    expect(ids).toContain('content.forms.seed-phrase');
    const seed = signals.find((x) => x.id === 'content.forms.seed-phrase')!;
    expect(seed.severity).toBe('critical');
    expect(seed.weight).toBeGreaterThanOrEqual(40);
  });

  it('does not flag a same-origin form on an HTTPS page', () => {
    const html = `<html><body><form action="/login" method="post"><input name="email"><input name="password" type="password"></form></body></html>`;
    const t = target('https://bank.example/');
    const page = parsePageHtml(html, t);
    expect(analyseForms(page, t)).toHaveLength(0);
  });
});

describe('quality, contacts and login walls', () => {
  it('detects thin content and noindex', () => {
    const page = parsePageHtml(SCAM_HTML, target('https://win-prize.example/'));
    const ids = qualitySignals(page, 'win-prize.example').signals.map((x) => x.id);
    expect(ids).toContain('content.quality.thin');
    expect(ids).toContain('content.quality.noindex');
  });

  it('flags missing contact routes on a tiny page', () => {
    const html = `<html><body><p>Coming soon</p></body></html>`;
    const page = parsePageHtml(html, target('https://ghost.example/'));
    const ids = contactSignals(page, 'ghost.example').map((x) => x.id);
    expect(ids).toContain('content.contact.missing');
  });

  it('detects a bare login wall', () => {
    const html = `<html><body><form><input name="u"><input name="p" type="password"></form><p>Sign in</p></body></html>`;
    const page = parsePageHtml(html, target('https://portal.example/'));
    expect(isLoginWall(page)).toBe(true);
  });

  it('flags free-builder subdomains', () => {
    const page = parsePageHtml(CLEAN_HTML, target('https://x.wixsite.com/'));
    const ids = qualitySignals(page, 'x.wixsite.com').signals.map((x) => x.id);
    expect(ids).toContain('content.hosting.free-builder');
  });
});

describe('commerce analysis', () => {
  it('flags crypto wallets and irreversible payment rails', () => {
    const html = `<html><body>
      <p>Send payment via Western Union or gift card. Or Bitcoin: bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh</p>
    </body></html>`;
    const page = parsePageHtml(html, target('https://shop-deal.example/'));
    const ids = analyseCommerce(page, 'shop-deal.example').signals.map((x) => x.id);
    expect(ids).toContain('commerce.payment.crypto-wallet');
    expect(ids).toContain('commerce.payment.irreversible');
  });

  it('flags a store with no refund policy and no gateway', () => {
    const html = `<html><body><p>Add to cart — only $19.99! Buy now $9.99 $4.99</p></body></html>`;
    const page = parsePageHtml(html, target('https://cheapstore.example/'));
    const ids = analyseCommerce(page, 'cheapstore.example').signals.map((x) => x.id);
    expect(ids).toContain('commerce.policy.missing');
    expect(ids).toContain('commerce.payment.unknown');
  });
});

describe('brand impersonation', () => {
  it('detects keyword stuffing and single-edit typosquats', () => {
    expect(
      detectBrandImpersonation('paypal-secure-login.com', 'paypal-secure-login.com')?.brand.name,
    ).toBe('PayPal');
    expect(detectBrandImpersonation('paypa1.com', 'paypa1.com')?.matchType).toBe('typo');
    expect(detectBrandImpersonation('amaz0n.com', 'amaz0n.com')?.matchType).toBe('typo');
    expect(detectBrandImpersonation('facebok.com', 'facebok.com')?.matchType).toBe('typo');
    // Two edits is intentionally out of scope for the cheap typosquat heuristic.
    expect(detectBrandImpersonation('arnazon.com', 'arnazon.com')).toBeNull();
  });

  it('never flags the official domain', () => {
    expect(detectBrandImpersonation('paypal.com', 'www.paypal.com')).toBeNull();
    expect(detectBrandImpersonation('google.com', 'mail.google.com')).toBeNull();
  });

  it('detects brand tokens as subdomains of unrelated domains', () => {
    expect(
      detectBrandImpersonation('login-secure.xyz', 'paypal.login-secure.xyz')?.brand.name,
    ).toBe('PayPal');
  });

  it('computes edit distance', () => {
    expect(levenshtein('kitten', 'sitting')).toBe(3);
    expect(levenshtein('paypal', 'paypa1')).toBe(1);
  });
});
