/**
 * Tiny fixed-window rate limiter (in-memory, per warm serverless instance).
 *
 * Deliberately simple: no external store required. On multi-instance
 * deployments each instance enforces its own window, which is plenty to stop
 * casual abuse. For strict global limits point RATE_LIMIT_BACKEND at Upstash
 * later — the interface stays the same.
 */

interface Window {
  count: number;
  resetAt: number;
}

const windows = new Map<string, Window>();
const MAX_ENTRIES = 10_000;

export interface RateLimitResult {
  allowed: boolean;
  remaining: number;
  limit: number;
  resetAt: number;
  retryAfterSeconds: number;
}

export function rateLimit(
  key: string,
  options: { limit?: number; windowMs?: number } = {},
): RateLimitResult {
  const limit = options.limit ?? Number(process.env.RATE_LIMIT_PER_MINUTE ?? 20);
  const windowMs = options.windowMs ?? 60_000;
  const now = Date.now();

  if (windows.size > MAX_ENTRIES) {
    // Opportunistic cleanup so a long-lived instance does not leak memory.
    for (const [k, w] of windows) {
      if (w.resetAt < now) windows.delete(k);
    }
    if (windows.size > MAX_ENTRIES) windows.clear();
  }

  let win = windows.get(key);
  if (!win || win.resetAt < now) {
    win = { count: 0, resetAt: now + windowMs };
    windows.set(key, win);
  }
  win.count += 1;

  const remaining = Math.max(0, limit - win.count);
  return {
    allowed: win.count <= limit,
    remaining,
    limit,
    resetAt: win.resetAt,
    retryAfterSeconds: Math.max(1, Math.ceil((win.resetAt - now) / 1000)),
  };
}

export function clientKey(request: Request): string {
  const forwarded = request.headers.get('x-forwarded-for');
  const real = request.headers.get('x-real-ip');
  const ip = forwarded?.split(',')[0]?.trim() || real || 'unknown';
  return ip.slice(0, 64);
}

/** Visible for tests. */
export function resetRateLimits(): void {
  windows.clear();
}
