import { describe, expect, it } from 'vitest';
import { clientKey, rateLimit, resetRateLimits } from '@/lib/api/rate-limit';

describe('rateLimit', () => {
  it('allows up to the limit then blocks', () => {
    resetRateLimits();
    for (let i = 0; i < 3; i++) {
      const r = rateLimit('ip-1', { limit: 3, windowMs: 60_000 });
      expect(r.allowed).toBe(true);
      expect(r.remaining).toBe(2 - i);
    }
    const blocked = rateLimit('ip-1', { limit: 3, windowMs: 60_000 });
    expect(blocked.allowed).toBe(false);
    expect(blocked.remaining).toBe(0);
    expect(blocked.retryAfterSeconds).toBeGreaterThanOrEqual(1);
  });

  it('keys are isolated', () => {
    resetRateLimits();
    rateLimit('a', { limit: 1 });
    expect(rateLimit('a', { limit: 1 }).allowed).toBe(false);
    expect(rateLimit('b', { limit: 1 }).allowed).toBe(true);
  });

  it('resets after the window', async () => {
    resetRateLimits();
    rateLimit('c', { limit: 1, windowMs: 20 });
    expect(rateLimit('c', { limit: 1, windowMs: 20 }).allowed).toBe(false);
    await new Promise((r) => setTimeout(r, 35));
    expect(rateLimit('c', { limit: 1, windowMs: 20 }).allowed).toBe(true);
  });

  it('extracts client ip from forwarded headers', () => {
    const req = new Request('https://x.test/', {
      headers: { 'x-forwarded-for': '203.0.113.5, 10.0.0.1' },
    });
    expect(clientKey(req)).toBe('203.0.113.5');
    expect(clientKey(new Request('https://x.test/'))).toBe('unknown');
  });
});
