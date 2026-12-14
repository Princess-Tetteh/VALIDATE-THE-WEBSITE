import { NextResponse } from 'next/server';
import { z } from 'zod';
import { scanTarget } from '@/lib/engine/scan';
import { saveReport } from '@/lib/store/pg';
import { clientKey, rateLimit } from '@/lib/api/rate-limit';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';
export const maxDuration = 30;

const bodySchema = z.object({
  target: z.string().min(1).max(2048),
  demo: z.boolean().optional(),
});

function json(data: unknown, init?: { status?: number; headers?: Record<string, string> }) {
  return NextResponse.json(data, init);
}

async function runScan(input: string, demo: boolean, request: Request) {
  const limit = rateLimit(clientKey(request));
  const headers = {
    'X-RateLimit-Limit': String(limit.limit),
    'X-RateLimit-Remaining': String(limit.remaining),
  };
  if (!limit.allowed) {
    return json(
      {
        ok: false,
        error: `Rate limit reached — try again in ${limit.retryAfterSeconds}s.`,
        code: 'rate_limited',
      },
      { status: 429, headers: { ...headers, 'Retry-After': String(limit.retryAfterSeconds) } },
    );
  }

  const outcome = await scanTarget(input, { demo });
  if (!outcome.ok) {
    const status = outcome.code === 'invalid_target' ? 400 : 422;
    return json({ ok: false, error: outcome.error, code: outcome.code }, { status, headers });
  }

  // Persist live scans (best-effort; demo reports are never stored).
  if (outcome.report.meta.mode === 'live') {
    void saveReport(outcome.report);
  }

  return json({ ok: true, report: outcome.report }, { headers });
}

export async function POST(request: Request) {
  let body: unknown;
  try {
    body = await request.json();
  } catch {
    return json(
      { ok: false, error: 'Send a JSON body: { "target": "example.com" }.', code: 'invalid_json' },
      { status: 400 },
    );
  }
  const parsed = bodySchema.safeParse(body);
  if (!parsed.success) {
    return json(
      { ok: false, error: 'A "target" string is required.', code: 'invalid_target' },
      { status: 400 },
    );
  }
  return runScan(parsed.data.target, parsed.data.demo === true, request);
}

export async function GET(request: Request) {
  const url = new URL(request.url);
  const target = url.searchParams.get('target') ?? url.searchParams.get('url') ?? '';
  const demo = url.searchParams.get('demo') === '1' || url.searchParams.get('demo') === 'true';
  if (!target) {
    return json(
      { ok: false, error: 'Add ?target=example.com to scan a website.', code: 'invalid_target' },
      { status: 400 },
    );
  }
  return runScan(target, demo, request);
}
