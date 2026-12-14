/**
 * Integration tests against the real internet.
 *
 * They are skipped automatically when outbound network access is unavailable
 * (CI sandboxes, offline dev) so `npm test` stays green anywhere. They never
 * touch the target being complained about, only stable public infrastructure:
 * example.com (IANA) and its registry records.
 */
import { describe, expect, it } from 'vitest';
import { collectDns } from '@/lib/net/dns';
import { inspectTls } from '@/lib/net/tls';
import { lookupDomainIntel } from '@/lib/url/rdap';

const online = await canReachInternet();

async function canReachInternet(): Promise<boolean> {
  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 4_000);
    const res = await fetch('https://example.com', { signal: controller.signal });
    clearTimeout(timer);
    return res.ok || res.status < 500;
  } catch {
    return false;
  }
}

describe.skipIf(!online)('live infrastructure', () => {
  it('reads a real TLS certificate for example.com', async () => {
    const tls = await inspectTls('example.com', 443, 8_000);
    expect(tls.certificate).toBeTruthy();
    expect(tls.ok).toBe(true);
    expect(tls.certificate?.daysToExpiry).toBeGreaterThan(0);
    expect(tls.certificate?.dnsNames.length).toBeGreaterThan(0);
  }, 15_000);

  it('collects DNS records for example.com', async () => {
    const dns = await collectDns('example.com', 6_000);
    expect(dns.a.length).toBeGreaterThan(0);
    expect(dns.mx.length).toBeGreaterThan(0);
  }, 15_000);

  it('looks up RDAP registration data for example.com', async () => {
    const rdap = await lookupDomainIntel('example.com');
    expect(rdap.available).toBe(true);
    expect(rdap.registeredAt).toBeTruthy();
    expect(rdap.ageDays).toBeGreaterThan(365);
  }, 15_000);
});

if (!online) {
  describe('live infrastructure (skipped — no outbound network)', () => {
    it('is skipped in this environment', () => {
      expect(true).toBe(true);
    });
  });
}
