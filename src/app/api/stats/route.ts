import { NextResponse } from 'next/server';
import { isPersistenceEnabled, stats } from '@/lib/store/pg';
import { ENGINE_VERSION } from '@/lib/engine/scoring';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

export async function GET() {
  const enabled = await isPersistenceEnabled();
  const s = enabled ? await stats() : { total: 0, byGrade: {}, averageScore: null };
  return NextResponse.json({
    ok: true,
    engineVersion: ENGINE_VERSION,
    persistence: enabled,
    ...s,
  });
}
