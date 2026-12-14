import { NextResponse } from 'next/server';
import { getReport, isPersistenceEnabled } from '@/lib/store/pg';
import { createDemoReport, DEMO_TARGETS } from '@/lib/engine/demo';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

export async function GET(_request: Request, context: { params: Promise<{ id: string }> }) {
  const { id } = await context.params;

  // Demo reports are deterministic and computed on demand.
  if (id.startsWith('demo-')) {
    const match = DEMO_TARGETS.find((d) => `demo-${new URL(d.target).hostname}` === id);
    if (match) {
      return NextResponse.json({ ok: true, report: createDemoReport(match.target) });
    }
  }

  const report = await getReport(id);
  if (report) {
    return NextResponse.json({ ok: true, report });
  }

  const persistent = await isPersistenceEnabled();
  return NextResponse.json(
    {
      ok: false,
      error: persistent
        ? 'No report with that id exists. Reports are kept for as long as your database retention allows.'
        : 'This deployment is stateless — reports are not stored. Set DATABASE_URL to keep them.',
      code: 'not_found',
    },
    { status: 404 },
  );
}
