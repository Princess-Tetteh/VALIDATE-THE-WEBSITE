import { describe, expect, it } from 'vitest';
import { assertPublicHost, classifyIp } from '@/lib/url/ssrf';

describe('classifyIp', () => {
  it('blocks private, loopback, link-local and CGNAT IPv4', () => {
    for (const ip of [
      '10.0.0.1',
      '172.16.5.4',
      '192.168.1.1',
      '127.0.0.1',
      '169.254.169.254',
      '100.64.0.1',
      '0.0.0.0',
      '224.0.0.1',
      '255.255.255.255',
    ]) {
      expect(classifyIp(ip).isPrivate, ip).toBe(true);
    }
  });

  it('allows public IPv4 addresses', () => {
    expect(classifyIp('93.184.216.34').isPrivate).toBe(false);
    expect(classifyIp('8.8.8.8').isPrivate).toBe(false);
    expect(classifyIp('1.1.1.1').isPrivate).toBe(false);
  });

  it('handles IPv6 loopback, ULA, link-local and IPv4-mapped addresses', () => {
    expect(classifyIp('::1').isPrivate).toBe(true);
    expect(classifyIp('fc00::1').isPrivate).toBe(true);
    expect(classifyIp('fd12:3456::1').isPrivate).toBe(true);
    expect(classifyIp('fe80::1').isPrivate).toBe(true);
    expect(classifyIp('::ffff:127.0.0.1').isPrivate).toBe(true);
    expect(classifyIp('::ffff:10.0.0.5').isPrivate).toBe(true);
    expect(classifyIp('2606:2800:220:1:248:1893:25c8:1946').isPrivate).toBe(false);
  });
});

describe('assertPublicHost', () => {
  it('rejects localhost and .local', async () => {
    expect((await assertPublicHost('localhost')).ok).toBe(false);
    expect((await assertPublicHost('printer.local')).ok).toBe(false);
    expect((await assertPublicHost('app.localhost')).ok).toBe(false);
  });

  it('rejects private IP literals immediately', async () => {
    const r = await assertPublicHost('127.0.0.1');
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.error).toMatch(/loopback/i);
    expect((await assertPublicHost('[::1]')).ok).toBe(false);
    expect((await assertPublicHost('169.254.169.254')).ok).toBe(false);
  });

  it('accepts public IP literals', async () => {
    const r = await assertPublicHost('93.184.216.34');
    expect(r.ok).toBe(true);
    if (r.ok) expect(r.addresses).toEqual(['93.184.216.34']);
  });
});
