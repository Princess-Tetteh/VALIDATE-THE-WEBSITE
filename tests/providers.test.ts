import { describe, expect, it } from 'vitest';
import { INTEL_PROVIDERS, configuredProviders } from '@/lib/intel';

describe('intel providers', () => {
  it('have unique ids and valid metadata', () => {
    const ids = INTEL_PROVIDERS.map((p) => p.id);
    expect(new Set(ids).size).toBe(ids.length);
    for (const p of INTEL_PROVIDERS) {
      expect(p.name.length).toBeGreaterThan(0);
      expect(p.description.length).toBeGreaterThan(10);
      expect(p.docsUrl).toMatch(/^https:\/\//);
      expect(typeof p.run).toBe('function');
    }
  });

  it('return a skipped result with a reason when no key is configured', async () => {
    const saved = process.env.VIRUSTOTAL_API_KEY;
    delete process.env.VIRUSTOTAL_API_KEY;
    try {
      const vt = INTEL_PROVIDERS.find((p) => p.id === 'virustotal')!;
      expect(vt.isConfigured()).toBe(false);
      const res = await vt.run({
        target: 'https://example.com/',
        hostname: 'example.com',
        registrableDomain: 'example.com',
        url: 'https://example.com/',
      });
      expect(res.available).toBe(false);
      expect(res.signals).toHaveLength(0);
      expect(res.skippedReason).toContain('VIRUSTOTAL_API_KEY');
    } finally {
      if (saved !== undefined) process.env.VIRUSTOTAL_API_KEY = saved;
    }
  });

  it('classify keyless providers correctly', () => {
    const list = configuredProviders();
    for (const p of list) {
      if (p.envKeys.length === 0) expect(p.configured).toBe(true);
    }
  });
});
