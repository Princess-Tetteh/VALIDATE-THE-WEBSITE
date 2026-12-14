import type { Metadata } from 'next';
import Link from 'next/link';
import { notFound } from 'next/navigation';
import { SiteHeader } from '@/components/SiteHeader';
import { SiteFooter } from '@/components/SiteFooter';
import { getReport } from '@/lib/store/pg';
import { createDemoReport, DEMO_TARGETS } from '@/lib/engine/demo';
import { BAND_STYLES, CATEGORY_META, prettyHost, timeAgo } from '@/lib/format/display';
import { ArrowLeft, Clock, ShieldAlert } from 'lucide-react';

export const dynamic = 'force-dynamic';

export async function generateMetadata({
  params,
}: {
  params: Promise<{ id: string }>;
}): Promise<Metadata> {
  const { id } = await params;
  const report = await loadReport(id);
  if (!report) return { title: 'Report not found' };
  return {
    title: `${report.verdict.grade} · ${report.verdict.label} — ${prettyHost(report.target)}`,
    description: report.verdict.summary,
  };
}

async function loadReport(id: string) {
  if (id.startsWith('demo-')) {
    const match = DEMO_TARGETS.find((d) => `demo-${new URL(d.target).hostname}` === id);
    return match ? createDemoReport(match.target) : null;
  }
  return getReport(id);
}

export default async function ReportPage({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  const report = await loadReport(id);
  if (!report) notFound();

  const band = BAND_STYLES[report.verdict.band];

  return (
    <div className="relative min-h-screen">
      <SiteHeader />
      <main className="mx-auto max-w-4xl px-4 pb-24 pt-12 sm:px-6">
        <Link
          href="/scan"
          className="inline-flex items-center gap-1.5 text-sm text-mist-400 transition hover:text-mist-200"
        >
          <ArrowLeft className="h-4 w-4" /> New scan
        </Link>

        <div className="panel mt-6 overflow-hidden rounded-2xl">
          <div className={`h-1 w-full ${band.bg}`}>
            <div className={`h-full ${band.dot}`} style={{ width: `${report.verdict.score}%` }} />
          </div>
          <div className="p-6 sm:p-8">
            <div className="flex flex-wrap items-start justify-between gap-4">
              <div className="min-w-0">
                <p className="font-mono text-sm text-mist-300">{prettyHost(report.target)}</p>
                <h1 className={`mt-2 text-3xl font-semibold ${band.text}`}>
                  {report.verdict.grade} · {report.verdict.label}
                </h1>
                <p className="mt-1 text-sm text-mist-400">
                  {report.verdict.score}/100 trust score · {timeAgo(report.createdAt)}
                </p>
              </div>
              <div
                className={`flex h-16 w-16 items-center justify-center rounded-2xl text-3xl font-bold ring-1 ${band.bg} ${band.text} ${band.ring}`}
              >
                {report.verdict.grade}
              </div>
            </div>
            <p className="mt-4 max-w-2xl text-sm leading-relaxed text-mist-300">
              {report.verdict.summary}
            </p>
            <div className="mt-4 flex items-center gap-2 text-xs text-mist-400">
              <Clock className="h-3.5 w-3.5" />{' '}
              {report.meta.mode === 'demo' ? 'Sample report' : 'Live scan'} · engine v
              {report.meta.engineVersion}
            </div>
          </div>
        </div>

        <div className="mt-6 grid gap-5 sm:grid-cols-2">
          <div className="panel rounded-2xl p-5">
            <h2 className="text-sm font-semibold text-mist-100">Category scores</h2>
            <div className="mt-4 space-y-3">
              {report.categories.map((c) => (
                <div key={c.category}>
                  <div className="flex justify-between text-xs">
                    <span className="text-mist-200">{CATEGORY_META[c.category].label}</span>
                    <span className="font-mono text-mist-400">
                      {c.checksRun === 0 ? '—' : c.score}
                    </span>
                  </div>
                  <div className="mt-1 h-1.5 overflow-hidden rounded-full bg-ink-700/70">
                    <div
                      className="h-full rounded-full bg-signal-500"
                      style={{ width: `${c.checksRun === 0 ? 0 : c.score}%` }}
                    />
                  </div>
                </div>
              ))}
            </div>
          </div>

          {report.topRisks.length > 0 && (
            <div className="panel rounded-2xl p-5">
              <h2 className="flex items-center gap-2 text-sm font-semibold text-mist-100">
                <ShieldAlert className="h-4 w-4 text-danger-400" /> Top risks
              </h2>
              <ul className="mt-3 space-y-3">
                {report.topRisks.map((s) => (
                  <li key={s.id} className="text-sm">
                    <span className="font-medium text-mist-100">{s.title}</span>
                    <p className="mt-0.5 text-xs leading-relaxed text-mist-400">{s.summary}</p>
                  </li>
                ))}
              </ul>
            </div>
          )}
        </div>

        <div className="mt-8">
          <Link
            href={`/scan?url=${encodeURIComponent(report.target)}`}
            className="inline-flex items-center gap-2 rounded-xl bg-signal-500 px-4 py-2.5 text-sm font-semibold text-ink-950 transition hover:bg-signal-400"
          >
            Run a fresh scan
          </Link>
        </div>
      </main>
      <SiteFooter />
    </div>
  );
}
