import { describe, expect, it } from 'vitest';
import { getEffectiveTld, isSuspiciousTld, parseTarget } from '@/lib/url/parse-input';

describe('parseTarget', () => {
  it('normalises bare domains to https', () => {
    const r = parseTarget('example.com');
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    expect(r.target.url).toBe('https://example.com/');
    expect(r.target.hostname).toBe('example.com');
    expect(r.target.registrableDomain).toBe('example.com');
    expect(r.target.hadScheme).toBe(false);
  });

  it('keeps path, query and port', () => {
    const r = parseTarget('https://shop.example.co.uk:8443/checkout?x=1#top');
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    expect(r.target.registrableDomain).toBe('example.co.uk');
    expect(r.target.publicSuffix).toBe('co.uk');
    expect(r.target.port).toBe(8443);
    expect(r.target.path).toBe('/checkout');
    expect(r.target.query).toBe('?x=1');
  });

  it('lowercases hostnames and strips trailing dots', () => {
    const r = parseTarget('HTTPS://Example.COM./Path');
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    expect(r.target.hostname).toBe('example.com');
  });

  it('detects IPv4 and IPv6 literals', () => {
    const v4 = parseTarget('http://93.184.216.34/');
    expect(v4.ok && v4.target.isIpv4 && v4.target.registrableDomain === null).toBe(true);
    const v6 = parseTarget('http://[2606:2800:220:1:248:1893:25c8:1946]/');
    expect(v6.ok && v6.target.isIpv6 && v6.target.isIp).toBe(true);
  });

  it('punycodes internationalised domains and flags them', () => {
    const r = parseTarget('https://xn--pypal-4ve.com/');
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    expect(r.target.asciiHostname).toBe('xn--pypal-4ve.com');
    expect(r.target.isInternationalized).toBe(true);
  });

  it('rejects non-http schemes, credentials and junk', () => {
    expect(parseTarget('ftp://example.com').ok).toBe(false);
    expect(parseTarget('javascript:alert(1)').ok).toBe(false);
    expect(parseTarget('https://user:pass@example.com').ok).toBe(false);
    expect(parseTarget('not a url').ok).toBe(false);
    expect(parseTarget('http://localhost:3000').ok).toBe(false); // single label
    expect(parseTarget('').ok).toBe(false);
    expect(parseTarget('https://example.com/' + 'a'.repeat(3000)).ok).toBe(false);
  });
});

describe('tld heuristics', () => {
  it('flags known high-abuse TLDs', () => {
    expect(isSuspiciousTld('tk')).toBe(true);
    expect(isSuspiciousTld('xyz')).toBe(true);
    expect(isSuspiciousTld('com')).toBe(false);
    expect(getEffectiveTld('a.b.example.co.uk')).toBe('uk');
  });
});
