import { NextResponse } from 'next/server';
import { isPersistenceEnabled, recentScans } from '@/lib/store/pg';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

export async function GET(request: Request) {
  const url = new URL(request.url);
  const limit = Number(url.searchParams.get('limit') ?? 12);
  const persistent = await isPersistenceEnabled();
  if (!persistent) {
    return NextResponse.json({ ok: true, enabled: false, scans: [] });
  }
  const scans = await recentScans(Number.isFinite(limit) ? limit : 12);
  return NextResponse.json({ ok: true, enabled: true, scans });
}
