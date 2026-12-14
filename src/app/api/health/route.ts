import { NextResponse } from 'next/server';
import { ENGINE_VERSION } from '@/lib/engine/scoring';
import { allChecks } from '@/lib/engine/checks';
import { isPersistenceEnabled } from '@/lib/store/pg';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

export async function GET() {
  return NextResponse.json({
    ok: true,
    service: 'verdikt',
    engineVersion: ENGINE_VERSION,
    checks: allChecks().length,
    persistence: await isPersistenceEnabled(),
    time: new Date().toISOString(),
  });
}
