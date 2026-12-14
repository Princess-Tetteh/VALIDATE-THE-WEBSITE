'use client';

import { AnimatePresence, motion, useReducedMotion } from 'motion/react';
import { useCallback, useEffect, useMemo, useRef, useState, useSyncExternalStore } from 'react';
import {
  ArrowUpRight,
  Check,
  ChevronDown,
  CircleAlert,
  CircleCheck,
  CircleX,
  Clock,
  Copy,
  Database,
  History,
  Loader2,
  RefreshCw,
  ScanSearch,
  ShieldAlert,
  ShieldCheck,
  ShieldQuestion,
  Sparkles,
} from 'lucide-react';
import type { CategoryScore, CheckResult, Report, Signal } from '@/lib/types';
import {
  BAND_STYLES,
  CATEGORY_META,
  SEVERITY_LABEL,
  SEVERITY_STYLE,
  STATUS_LABEL,
  STATUS_STYLE,
  formatDuration,
  pluralize,
  prettyHost,
  scoreTone,
  signed,
  timeAgo,
} from '@/lib/format/display';

type Phase = 'idle' | 'validating' | 'scanning' | 'done' | 'error';

interface DemoOption {
  target: string;
  label: string;
  description: string;
}

interface HistoryRow {
  id: string;
  target: string;
  hostname: string;
  score: number;
  grade: string;
  label: string;
  verdict_band: string;
  created_at: string;
}

const STAGE_STEPS = [
  { key: 'transport', label: 'TLS & HTTPS', ms: 900 },
  { key: 'domain', label: 'Domain & DNS records', ms: 1200 },
  { key: 'reputation', label: 'Reputation & blocklists', ms: 1700 },
  { key: 'content', label: 'Page content & forms', ms: 1400 },
  { key: 'infrastructure', label: 'Headers & hosting', ms: 800 },
  { key: 'commerce', label: 'Payments & store checks', ms: 700 },
  { key: 'score', label: 'Scoring the evidence', ms: 500 },
];

const STORAGE_KEY = 'verdikt:recent';

const EMPTY_HISTORY: HistoryRow[] = [];
const historyListeners = new Set<() => void>();
let historyCache: { raw: string | null; rows: HistoryRow[] } = {
  raw: undefined as unknown as null,
  rows: [],
};

function notifyHistory() {
  for (const fn of historyListeners) fn();
}

function readHistoryRaw(): string | null {
  try {
    return localStorage.getItem(STORAGE_KEY);
  } catch {
    return null;
  }
}

function parseHistory(raw: string | null): HistoryRow[] {
  if (!raw) return EMPTY_HISTORY;
  try {
    const parsed = JSON.parse(raw) as HistoryRow[];
    return Array.isArray(parsed) ? parsed.slice(0, 8) : EMPTY_HISTORY;
  } catch {
    return EMPTY_HISTORY;
  }
}

function historySnapshot(): HistoryRow[] {
  const raw = readHistoryRaw();
  if (historyCache.raw !== raw) {
    historyCache = { raw, rows: parseHistory(raw) };
  }
  return historyCache.rows;
}

function subscribeHistory(callback: () => void): () => void {
  historyListeners.add(callback);
  const onStorage = (e: StorageEvent) => {
    if (e.key === STORAGE_KEY || e.key === null) callback();
  };
  window.addEventListener('storage', onStorage);
  return () => {
    historyListeners.delete(callback);
    window.removeEventListener('storage', onStorage);
  };
}

function saveLocalHistory(report: Report) {
  if (report.meta.mode !== 'live') return;
  try {
    const rows = historySnapshot();
    const row: HistoryRow = {
      id: report.id,
      target: report.target,
      hostname: new URL(report.target).hostname,
      score: report.verdict.score,
      grade: report.verdict.grade,
      label: report.verdict.label,
      verdict_band: report.verdict.band,
      created_at: report.createdAt,
    };
    const next = [row, ...rows.filter((r) => r.id !== row.id)].slice(0, 8);
    localStorage.setItem(STORAGE_KEY, JSON.stringify(next));
    notifyHistory();
  } catch {
    /* storage unavailable — non-fatal */
  }
}

export function ScanExperience({
  demoOptions,
  initialTarget,
  checkCount,
}: {
  demoOptions: DemoOption[];
  initialTarget?: string;
  checkCount: number;
}) {
  const [input, setInput] = useState(initialTarget ?? '');
  const [phase, setPhase] = useState<Phase>('idle');
  const [report, setReport] = useState<Report | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [stage, setStage] = useState(0);
  const [reportCopied, setReportCopied] = useState(false);
  const resultRef = useRef<HTMLDivElement | null>(null);
  const tickRef = useRef<ReturnType<typeof setInterval> | null>(null);
  const scanSeq = useRef(0);

  const history = useSyncExternalStore(subscribeHistory, historySnapshot, () => EMPTY_HISTORY);

  const stopTicker = useCallback(() => {
    if (tickRef.current) {
      clearInterval(tickRef.current);
      tickRef.current = null;
    }
  }, []);

  useEffect(() => () => stopTicker(), [stopTicker]);

  const runScan = useCallback(
    async (rawTarget: string, demo = false) => {
      const cleaned = rawTarget.trim();
      if (!cleaned && !demo) {
        setError('Enter a website address to scan — e.g. example.com');
        setPhase('error');
        return;
      }
      const seq = ++scanSeq.current;
      stopTicker();
      setError(null);
      setReport(null);
      setPhase('validating');
      setStage(0);
      setInput(cleaned);

      // Advance the visual pipeline while the request is in flight.
      setTimeout(() => {
        if (scanSeq.current !== seq) return;
        setPhase('scanning');
        let i = 0;
        tickRef.current = setInterval(() => {
          i = Math.min(i + 1, STAGE_STEPS.length - 1);
          setStage(i);
        }, 1300);
      }, 450);

      try {
        const res = await fetch('/api/scan', {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ target: demo ? demoOptions[0]?.target : cleaned, demo }),
        });
        const json = (await res.json()) as
          { ok: true; report: Report } | { ok: false; error: string; code?: string };
        if (scanSeq.current !== seq) return;
        stopTicker();
        if (!json.ok) {
          setError(json.error);
          setPhase('error');
          return;
        }
        setStage(STAGE_STEPS.length);
        setReport(json.report);
        setPhase('done');
        saveLocalHistory(json.report);
        // Update the address bar without a round-trip so the report is shareable.
        try {
          const u = new URL(window.location.href);
          if (json.report.meta.mode === 'demo') {
            u.searchParams.set('demo', '1');
            u.searchParams.set('target', json.report.target);
          } else {
            u.searchParams.delete('demo');
            u.searchParams.set('url', json.report.target);
          }
          window.history.replaceState(null, '', u.toString());
        } catch {
          /* ignore */
        }
        requestAnimationFrame(() => {
          resultRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' });
        });
      } catch {
        if (scanSeq.current !== seq) return;
        stopTicker();
        setError('The scan request failed. Check your connection and try again.');
        setPhase('error');
      }
    },
    [demoOptions, stopTicker],
  );

  // Auto-run when arriving from a shared link (/scan?url=…). Deferred to a
  // microtask so the first paint lands before the scan's loading state.
  const autoRan = useRef(false);
  useEffect(() => {
    if (autoRan.current || !initialTarget) return;
    autoRan.current = true;
    const id = window.setTimeout(() => void runScan(initialTarget), 0);
    return () => window.clearTimeout(id);
  }, [initialTarget, runScan]);

  const onSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    void runScan(input, false);
  };

  const copyReport = async () => {
    if (!report) return;
    try {
      await navigator.clipboard.writeText(JSON.stringify(report, null, 2));
      setReportCopied(true);
      setTimeout(() => setReportCopied(false), 1800);
    } catch {
      /* clipboard unavailable */
    }
  };

  return (
    <div className="w-full">
      <ScanForm
        input={input}
        setInput={setInput}
        phase={phase}
        checkCount={checkCount}
        onSubmit={onSubmit}
        onScanDemo={() => void runScan(demoOptions[0]?.target ?? '', true)}
      />

      <AnimatePresence mode="wait">
        {phase === 'error' && error && (
          <motion.div
            key="error"
            initial={{ opacity: 0, y: 8 }}
            animate={{ opacity: 1, y: 0 }}
            exit={{ opacity: 0, y: -8 }}
            className="mx-auto mt-4 flex max-w-2xl items-start gap-3 rounded-xl border border-danger-500/30 bg-danger-500/10 px-4 py-3 text-sm text-danger-400"
            role="alert"
          >
            <CircleAlert className="mt-0.5 h-4 w-4 shrink-0" />
            <span>{error}</span>
          </motion.div>
        )}
      </AnimatePresence>

      <AnimatePresence>
        {(phase === 'validating' || phase === 'scanning') && (
          <ScanningState key="scanning" stage={stage} target={input} />
        )}
      </AnimatePresence>

      <div ref={resultRef} className="scroll-mt-24">
        <AnimatePresence>
          {phase === 'done' && report && (
            <motion.div
              key={report.id}
              initial={{ opacity: 0, y: 24 }}
              animate={{ opacity: 1, y: 0 }}
              exit={{ opacity: 0 }}
              transition={{ duration: 0.45, ease: [0.16, 1, 0.3, 1] }}
              className="mt-10"
            >
              <ReportView
                report={report}
                onRescan={() => void runScan(report.target, false)}
                onCopy={copyReport}
                copied={reportCopied}
              />
            </motion.div>
          )}
        </AnimatePresence>
      </div>

      {history.length > 0 && phase !== 'scanning' && (
        <RecentScans rows={history} onPick={(t) => void runScan(t, false)} />
      )}

      {demoOptions.length > 0 && (
        <div className="mx-auto mt-10 max-w-3xl">
          <p className="mb-3 text-center text-xs font-medium uppercase tracking-[0.18em] text-mist-400">
            Or explore sample reports
          </p>
          <div className="grid gap-3 sm:grid-cols-3">
            {demoOptions.map((d) => (
              <button
                key={d.target}
                type="button"
                onClick={() => void runScan(d.target, true)}
                className="group rounded-xl border border-ink-600/60 bg-ink-850/60 p-4 text-left transition hover:border-signal-500/40 hover:bg-ink-800/70"
              >
                <div className="flex items-center justify-between">
                  <span className="text-sm font-semibold text-mist-100">{d.label}</span>
                  <ArrowUpRight className="h-4 w-4 text-mist-400 transition group-hover:text-signal-400" />
                </div>
                <p className="mt-1 text-xs leading-relaxed text-mist-400">{d.description}</p>
              </button>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}

/* ------------------------------------------------------------------ */
/* Scan form                                                           */
/* ------------------------------------------------------------------ */

function ScanForm({
  input,
  setInput,
  phase,
  checkCount,
  onSubmit,
  onScanDemo,
}: {
  input: string;
  setInput: (v: string) => void;
  phase: Phase;
  checkCount: number;
  onSubmit: (e: React.FormEvent) => void;
  onScanDemo: () => void;
}) {
  const busy = phase === 'validating' || phase === 'scanning';
  return (
    <form onSubmit={onSubmit} className="mx-auto w-full max-w-2xl">
      <div className="group relative">
        <div className="absolute -inset-[1px] rounded-2xl bg-gradient-to-r from-signal-500/30 via-transparent to-danger-500/20 opacity-60 blur-[2px] transition group-focus-within:opacity-100" />
        <div className="relative flex items-center gap-2 rounded-2xl border border-ink-600/70 bg-ink-900/90 p-2 pl-4 shadow-2xl shadow-black/40">
          <ScanSearch className="h-5 w-5 shrink-0 text-mist-400" />
          <input
            type="text"
            inputMode="url"
            autoComplete="off"
            autoCapitalize="off"
            spellCheck={false}
            aria-label="Website address to scan"
            placeholder="example.com or https://shop.example.com/deal"
            value={input}
            onChange={(e) => setInput(e.target.value)}
            className="h-11 min-w-0 flex-1 bg-transparent text-[15px] text-mist-100 placeholder:text-mist-400/70 focus:outline-none"
          />
          <button
            type="submit"
            disabled={busy}
            className="inline-flex h-11 shrink-0 items-center gap-2 rounded-xl bg-signal-500 px-4 text-sm font-semibold text-ink-950 transition hover:bg-signal-400 disabled:cursor-not-allowed disabled:opacity-60"
          >
            {busy ? (
              <Loader2 className="h-4 w-4 animate-spin" />
            ) : (
              <ShieldCheck className="h-4 w-4" />
            )}
            <span className="hidden sm:inline">{busy ? 'Scanning' : 'Scan website'}</span>
          </button>
        </div>
      </div>
      <div className="mt-3 flex flex-wrap items-center justify-center gap-x-4 gap-y-1 text-xs text-mist-400">
        <span className="inline-flex items-center gap-1.5">
          <span className="h-1.5 w-1.5 rounded-full bg-signal-500" />{' '}
          {pluralize(checkCount, 'check')} run against live data
        </span>
        <span className="hidden items-center gap-1.5 sm:inline-flex">
          <Clock className="h-3.5 w-3.5" /> results in a few seconds
        </span>
        <button
          type="button"
          onClick={onScanDemo}
          className="inline-flex items-center gap-1.5 text-mist-300 underline-offset-4 transition hover:text-signal-400 hover:underline"
        >
          <Sparkles className="h-3.5 w-3.5" /> Try a sample report
        </button>
      </div>
    </form>
  );
}

/* ------------------------------------------------------------------ */
/* Scanning state                                                      */
/* ------------------------------------------------------------------ */

function ScanningState({ stage, target }: { stage: number; target: string }) {
  const reduce = useReducedMotion();
  const host = useMemo(
    () => prettyHost(target.startsWith('http') ? target : `https://${target}`),
    [target],
  );
  return (
    <motion.div
      initial={{ opacity: 0, y: 16 }}
      animate={{ opacity: 1, y: 0 }}
      exit={{ opacity: 0, y: -12 }}
      className="mx-auto mt-8 max-w-2xl"
    >
      <div className="relative overflow-hidden rounded-2xl border border-ink-600/60 bg-ink-900/80 p-5">
        {!reduce && (
          <div className="pointer-events-none absolute inset-x-0 top-0 h-16 animate-sweep bg-gradient-to-b from-signal-500/20 to-transparent" />
        )}
        <div className="flex items-center gap-3">
          <div className="pulse-dot h-2.5 w-2.5 rounded-full bg-signal-500" />
          <span className="font-mono text-sm text-mist-200">scanning {host || '…'}</span>
        </div>
        <div className="mt-4 space-y-2">
          {STAGE_STEPS.map((s, i) => {
            const done = i < stage;
            const active = i === stage;
            return (
              <div key={s.key} className="flex items-center gap-2.5 text-sm">
                {done ? (
                  <CircleCheck className="h-4 w-4 text-signal-500" />
                ) : active ? (
                  <Loader2 className="h-4 w-4 animate-spin text-signal-400" />
                ) : (
                  <span className="h-4 w-4 rounded-full border border-ink-500" />
                )}
                <span
                  className={done ? 'text-mist-300' : active ? 'text-mist-100' : 'text-mist-400/60'}
                >
                  {s.label}
                </span>
              </div>
            );
          })}
        </div>
      </div>
    </motion.div>
  );
}

/* ------------------------------------------------------------------ */
/* Report                                                              */
/* ------------------------------------------------------------------ */

function ReportView({
  report,
  onRescan,
  onCopy,
  copied,
}: {
  report: Report;
  onRescan: () => void;
  onCopy: () => void;
  copied: boolean;
}) {
  const band = BAND_STYLES[report.verdict.band];
  const measured = report.categories.filter((c) => c.checksRun > 0);
  const skipped = report.checks.filter((c) => c.status === 'skipped').length;
  const ran = report.checks.length - skipped;

  return (
    <div className="mx-auto w-full max-w-5xl">
      {report.meta.mode === 'demo' && (
        <div className="mb-4 flex items-center gap-2 rounded-xl border border-amber-400/25 bg-amber-400/10 px-4 py-2.5 text-xs text-amber-300">
          <Sparkles className="h-4 w-4 shrink-0" />
          Sample report — generated from the real scoring engine with fixed inputs, not a live scan.
        </div>
      )}

      <div className="grid gap-5 lg:grid-cols-[340px_1fr]">
        {/* Verdict card */}
        <motion.div
          initial={{ opacity: 0, scale: 0.97 }}
          animate={{ opacity: 1, scale: 1 }}
          transition={{ duration: 0.5, ease: [0.16, 1, 0.3, 1] }}
          className="panel relative overflow-hidden rounded-2xl p-6"
        >
          <div className={`absolute inset-x-0 top-0 h-1 ${band.bg}`}>
            <motion.div
              className={`h-full ${band.dot}`}
              initial={{ width: 0 }}
              animate={{ width: `${report.verdict.score}%` }}
              transition={{ duration: 1.1, ease: [0.16, 1, 0.3, 1], delay: 0.15 }}
            />
          </div>
          <div className="flex items-start justify-between gap-4">
            <div className="min-w-0">
              <p className="text-[11px] font-medium uppercase tracking-[0.16em] text-mist-400">
                Verdict
              </p>
              <p className="mt-1 truncate font-mono text-sm text-mist-200" title={report.target}>
                {prettyHost(report.target)}
              </p>
            </div>
            <GradeBadge grade={report.verdict.grade} band={report.verdict.band} />
          </div>

          <div className="mt-5 flex items-end gap-3">
            <ScoreRing score={report.verdict.score} hex={band.hex} />
            <div className="pb-1">
              <div className={`text-xl font-semibold ${band.text}`}>{report.verdict.label}</div>
              <div className="text-sm text-mist-400">{report.verdict.score}/100 trust score</div>
            </div>
          </div>

          <p className="mt-4 text-sm leading-relaxed text-mist-300">{report.verdict.summary}</p>

          <div className="mt-5 grid grid-cols-2 gap-2 text-center">
            <Stat label="Checks run" value={String(ran)} sub={`of ${report.checks.length}`} />
            <Stat
              label="Signals"
              value={String(report.signals.filter((s) => !s.skipped).length)}
              sub="evidence items"
            />
          </div>

          <div className="mt-4 flex items-center justify-between gap-2 text-[11px] text-mist-400">
            <span className="inline-flex items-center gap-1.5">
              <Clock className="h-3.5 w-3.5" /> {formatDuration(report.durationMs)} ·{' '}
              {timeAgo(report.createdAt)}
            </span>
            <span className="font-mono">v{report.meta.engineVersion}</span>
          </div>

          <div className="mt-5 flex gap-2">
            <button
              type="button"
              onClick={onRescan}
              className="inline-flex h-9 flex-1 items-center justify-center gap-2 rounded-lg border border-ink-600/70 bg-ink-800/60 px-3 text-xs font-medium text-mist-200 transition hover:border-signal-500/40 hover:text-mist-100"
            >
              <RefreshCw className="h-3.5 w-3.5" /> Rescan
            </button>
            <button
              type="button"
              onClick={onCopy}
              className="inline-flex h-9 flex-1 items-center justify-center gap-2 rounded-lg border border-ink-600/70 bg-ink-800/60 px-3 text-xs font-medium text-mist-200 transition hover:border-signal-500/40 hover:text-mist-100"
            >
              {copied ? (
                <Check className="h-3.5 w-3.5 text-signal-400" />
              ) : (
                <Copy className="h-3.5 w-3.5" />
              )}
              {copied ? 'Copied JSON' : 'Copy report'}
            </button>
          </div>
        </motion.div>

        {/* Category breakdown + top risks */}
        <div className="space-y-5">
          <motion.div
            initial={{ opacity: 0, y: 12 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.5, delay: 0.08 }}
            className="panel rounded-2xl p-5"
          >
            <h3 className="text-sm font-semibold text-mist-100">Category breakdown</h3>
            <div className="mt-4 space-y-3.5">
              {report.categories.map((c, i) => (
                <CategoryBar key={c.category} c={c} index={i} />
              ))}
            </div>
          </motion.div>

          {(report.topRisks.length > 0 || report.highlights.length > 0) && (
            <motion.div
              initial={{ opacity: 0, y: 12 }}
              animate={{ opacity: 1, y: 0 }}
              transition={{ duration: 0.5, delay: 0.16 }}
              className="grid gap-3 sm:grid-cols-2"
            >
              {report.topRisks.length > 0 && (
                <div className="panel rounded-2xl p-5">
                  <h3 className="flex items-center gap-2 text-sm font-semibold text-mist-100">
                    <ShieldAlert className="h-4 w-4 text-danger-400" /> Top risks
                  </h3>
                  <ul className="mt-3 space-y-3">
                    {report.topRisks.map((s) => (
                      <li key={s.id} className="text-sm">
                        <div className="flex items-start justify-between gap-2">
                          <span className="font-medium text-mist-100">{s.title}</span>
                          <span
                            className={`shrink-0 rounded-md border px-1.5 py-0.5 font-mono text-[10px] ${SEVERITY_STYLE[s.severity]}`}
                          >
                            {signed(s.weight)}
                          </span>
                        </div>
                        <p className="mt-0.5 text-xs leading-relaxed text-mist-400">{s.summary}</p>
                      </li>
                    ))}
                  </ul>
                </div>
              )}
              {report.highlights.length > 0 && (
                <div className="panel rounded-2xl p-5">
                  <h3 className="flex items-center gap-2 text-sm font-semibold text-mist-100">
                    <CircleCheck className="h-4 w-4 text-signal-400" /> Positive signals
                  </h3>
                  <ul className="mt-3 space-y-3">
                    {report.highlights.map((s) => (
                      <li key={s.id} className="text-sm">
                        <span className="font-medium text-mist-100">{s.title}</span>
                        <p className="mt-0.5 text-xs leading-relaxed text-mist-400">{s.summary}</p>
                      </li>
                    ))}
                  </ul>
                </div>
              )}
            </motion.div>
          )}
        </div>
      </div>

      {/* Checks */}
      <div className="mt-6">
        <div className="mb-3 flex items-center justify-between">
          <h3 className="text-sm font-semibold text-mist-100">Every check, in plain English</h3>
          <span className="text-xs text-mist-400">
            {measured.length} categories measured · {skipped} skipped
          </span>
        </div>
        <CheckList checks={report.checks} />
      </div>

      <div className="mt-6 rounded-xl border border-ink-600/50 bg-ink-850/50 px-4 py-3 text-xs leading-relaxed text-mist-400">
        <strong className="text-mist-300">Remember:</strong> a high score is evidence, not a
        guarantee. No scanner can see what happens after you click &ldquo;pay&rdquo;. Never share
        seed phrases, gift-card codes, or one-time codes — and when money is involved, confirm the
        domain through a channel you already trust.
      </div>
    </div>
  );
}

function GradeBadge({ grade, band }: { grade: string; band: Report['verdict']['band'] }) {
  const style = BAND_STYLES[band];
  return (
    <div
      className={`flex h-12 w-12 shrink-0 items-center justify-center rounded-xl text-2xl font-bold ring-1 ${style.bg} ${style.text} ${style.ring}`}
    >
      {grade}
    </div>
  );
}

function ScoreRing({ score, hex }: { score: number; hex: string }) {
  const r = 34;
  const c = 2 * Math.PI * r;
  const offset = c - (score / 100) * c;
  return (
    <div className="relative h-[84px] w-[84px] shrink-0">
      <svg viewBox="0 0 84 84" className="h-full w-full -rotate-90">
        <circle cx="42" cy="42" r={r} fill="none" stroke="rgba(139,150,173,0.16)" strokeWidth="7" />
        <motion.circle
          cx="42"
          cy="42"
          r={r}
          fill="none"
          stroke={hex}
          strokeWidth="7"
          strokeLinecap="round"
          strokeDasharray={c}
          initial={{ strokeDashoffset: c }}
          animate={{ strokeDashoffset: offset }}
          transition={{ duration: 1.1, ease: [0.16, 1, 0.3, 1], delay: 0.2 }}
        />
      </svg>
      <div className="absolute inset-0 flex items-center justify-center text-lg font-bold tabular-nums text-mist-100">
        {score}
      </div>
    </div>
  );
}

function Stat({ label, value, sub }: { label: string; value: string; sub?: string }) {
  return (
    <div className="rounded-lg border border-ink-600/50 bg-ink-850/70 px-2 py-2.5">
      <div className="text-base font-semibold tabular-nums text-mist-100">{value}</div>
      <div className="text-[11px] text-mist-400">{label}</div>
      {sub && <div className="text-[10px] text-mist-400/70">{sub}</div>}
    </div>
  );
}

function CategoryBar({ c, index }: { c: CategoryScore; index: number }) {
  const meta = CATEGORY_META[c.category];
  const unmeasured = c.checksRun === 0;
  const tone = scoreTone(c.score);
  return (
    <div>
      <div className="flex items-baseline justify-between gap-2">
        <span className="text-sm text-mist-200">{meta.label}</span>
        <span
          className={`text-sm font-semibold tabular-nums ${unmeasured ? 'text-mist-400' : tone.text}`}
        >
          {unmeasured ? '—' : c.score}
        </span>
      </div>
      <div className="mt-1.5 h-1.5 overflow-hidden rounded-full bg-ink-700/70">
        {unmeasured ? (
          <div className="h-full w-full bg-[repeating-linear-gradient(45deg,rgba(139,150,173,0.25)_0_4px,transparent_4px_8px)]" />
        ) : (
          <motion.div
            className={`h-full rounded-full ${tone.bar}`}
            initial={{ width: 0 }}
            animate={{ width: `${c.score}%` }}
            transition={{ duration: 0.9, delay: 0.1 + index * 0.06, ease: [0.16, 1, 0.3, 1] }}
          />
        )}
      </div>
      <div className="mt-1 flex justify-between text-[11px] text-mist-400">
        <span>{unmeasured ? 'Not measured on this scan' : meta.blurb}</span>
        {!unmeasured && c.risk > 0 && <span className="font-mono">risk {c.risk}</span>}
      </div>
    </div>
  );
}

function CheckList({ checks }: { checks: CheckResult[] }) {
  const grouped = useMemo(() => {
    const map = new Map<string, CheckResult[]>();
    for (const c of checks) {
      const list = map.get(c.category) ?? [];
      list.push(c);
      map.set(c.category, list);
    }
    return [...map.entries()];
  }, [checks]);
  const [openCat, setOpenCat] = useState<string | null>(grouped[0]?.[0] ?? null);

  return (
    <div className="space-y-3">
      {grouped.map(([category, list]) => {
        const meta = CATEGORY_META[category as keyof typeof CATEGORY_META];
        const open = openCat === category;
        const fails = list.filter((c) => c.status === 'fail' || c.status === 'warn').length;
        return (
          <div
            key={category}
            className="overflow-hidden rounded-2xl border border-ink-600/50 bg-ink-900/50"
          >
            <button
              type="button"
              onClick={() => setOpenCat(open ? null : category)}
              className="flex w-full items-center justify-between gap-3 px-3 py-3 text-left transition hover:bg-ink-800/50 sm:px-4"
              aria-expanded={open}
            >
              <div className="flex min-w-0 items-center gap-3">
                <span className="text-sm font-semibold text-mist-100">{meta.label}</span>
                <span className="hidden text-xs text-mist-400 sm:inline">{list.length} checks</span>
              </div>
              <div className="flex items-center gap-2">
                {fails > 0 && (
                  <span className="rounded-full bg-amber-400/10 px-2 py-0.5 text-[11px] font-medium text-amber-400">
                    {fails} flagged
                  </span>
                )}
                <ChevronDown
                  className={`h-4 w-4 text-mist-400 transition ${open ? 'rotate-180' : ''}`}
                />
              </div>
            </button>
            <AnimatePresence initial={false}>
              {open && (
                <motion.div
                  initial={{ height: 0, opacity: 0 }}
                  animate={{ height: 'auto', opacity: 1 }}
                  exit={{ height: 0, opacity: 0 }}
                  transition={{ duration: 0.25 }}
                  className="overflow-hidden"
                >
                  <div className="space-y-2 border-t border-ink-600/40 p-3 sm:p-4">
                    {list.map((c) => (
                      <CheckRow key={c.id} check={c} />
                    ))}
                  </div>
                </motion.div>
              )}
            </AnimatePresence>
          </div>
        );
      })}
    </div>
  );
}

function statusIcon(status: CheckResult['status']) {
  switch (status) {
    case 'ok':
      return <CircleCheck className="h-4 w-4 text-signal-500" />;
    case 'warn':
      return <CircleAlert className="h-4 w-4 text-amber-400" />;
    case 'fail':
      return <CircleX className="h-4 w-4 text-danger-400" />;
    case 'info':
      return <ShieldQuestion className="h-4 w-4 text-mist-400" />;
    case 'skipped':
      return <span className="h-4 w-4 rounded-full border border-dashed border-ink-500" />;
  }
}

function CheckRow({ check }: { check: CheckResult }) {
  const [open, setOpen] = useState(false);
  const activeSignals = check.signals.filter((s) => !s.skipped);
  return (
    <div className="rounded-xl border border-ink-600/40 bg-ink-850/60">
      <button
        type="button"
        onClick={() => setOpen((v) => !v)}
        className="flex w-full items-start gap-3 p-3 text-left"
        aria-expanded={open}
      >
        <span className="mt-0.5 shrink-0">{statusIcon(check.status)}</span>
        <div className="min-w-0 flex-1">
          <div className="flex items-center justify-between gap-2">
            <span className="text-sm font-medium text-mist-100">{check.title}</span>
            <span
              className={`shrink-0 rounded-md border px-1.5 py-0.5 text-[10px] font-medium ${STATUS_STYLE[check.status]}`}
            >
              {STATUS_LABEL[check.status]}
            </span>
          </div>
          <p className="mt-0.5 text-xs leading-relaxed text-mist-400">{check.description}</p>
        </div>
        {activeSignals.length > 0 && (
          <ChevronDown
            className={`mt-1 h-4 w-4 shrink-0 text-mist-400 transition ${open ? 'rotate-180' : ''}`}
          />
        )}
      </button>
      <AnimatePresence initial={false}>
        {open && (
          <motion.div
            initial={{ height: 0, opacity: 0 }}
            animate={{ height: 'auto', opacity: 1 }}
            exit={{ height: 0, opacity: 0 }}
            transition={{ duration: 0.2 }}
            className="overflow-hidden"
          >
            <div className="space-y-2 border-t border-ink-600/40 px-3 py-3">
              {check.signals.map((s) => (
                <SignalRow key={s.id} signal={s} />
              ))}
              {check.durationMs > 0 && (
                <p className="pt-1 font-mono text-[10px] text-mist-400/70">
                  took {formatDuration(check.durationMs)}
                </p>
              )}
            </div>
          </motion.div>
        )}
      </AnimatePresence>
    </div>
  );
}

function SignalRow({ signal }: { signal: Signal }) {
  const [showEvidence, setShowEvidence] = useState(false);
  return (
    <div
      className={`rounded-lg border px-3 py-2.5 ${signal.skipped ? 'border-ink-600/30 bg-ink-900/40' : 'border-ink-600/40 bg-ink-900/60'}`}
    >
      <div className="flex items-start justify-between gap-2">
        <span
          className={`text-sm font-medium ${signal.skipped ? 'text-mist-300' : 'text-mist-100'}`}
        >
          {signal.title}
        </span>
        {!signal.skipped && signal.weight !== 0 && (
          <span
            className={`shrink-0 rounded-md border px-1.5 py-0.5 font-mono text-[10px] ${SEVERITY_STYLE[signal.severity]}`}
          >
            {SEVERITY_LABEL[signal.severity]} · {signed(signal.weight)}
          </span>
        )}
      </div>
      <p className="mt-1 text-xs leading-relaxed text-mist-400">{signal.summary}</p>
      {signal.evidence && Object.keys(signal.evidence).length > 0 && (
        <div className="mt-2">
          <button
            type="button"
            onClick={() => setShowEvidence((v) => !v)}
            className="inline-flex items-center gap-1 text-[11px] font-medium text-signal-400 transition hover:text-signal-300"
          >
            <Database className="h-3 w-3" /> {showEvidence ? 'Hide evidence' : 'Show evidence'}
          </button>
          <AnimatePresence initial={false}>
            {showEvidence && (
              <motion.pre
                initial={{ height: 0, opacity: 0 }}
                animate={{ height: 'auto', opacity: 1 }}
                exit={{ height: 0, opacity: 0 }}
                className="scroll-slim mt-2 max-h-64 overflow-auto rounded-lg border border-ink-600/40 bg-ink-950/80 p-3 font-mono text-[11px] leading-relaxed text-mist-300"
              >
                {JSON.stringify(signal.evidence, null, 2)}
              </motion.pre>
            )}
          </AnimatePresence>
        </div>
      )}
    </div>
  );
}

/* ------------------------------------------------------------------ */
/* Recent scans                                                        */
/* ------------------------------------------------------------------ */

function RecentScans({ rows, onPick }: { rows: HistoryRow[]; onPick: (target: string) => void }) {
  return (
    <div className="mx-auto mt-10 max-w-3xl">
      <div className="mb-3 flex items-center gap-2 text-xs font-medium uppercase tracking-[0.18em] text-mist-400">
        <History className="h-3.5 w-3.5" /> Recent scans
      </div>
      <div className="grid gap-2 sm:grid-cols-2">
        {rows.map((r) => {
          const band =
            BAND_STYLES[(r.verdict_band as Report['verdict']['band']) ?? 'caution'] ??
            BAND_STYLES.caution;
          return (
            <button
              key={r.id}
              type="button"
              onClick={() => onPick(r.target)}
              className="flex items-center justify-between gap-3 rounded-xl border border-ink-600/50 bg-ink-850/50 px-3 py-2.5 text-left transition hover:border-ink-500"
            >
              <div className="min-w-0">
                <div className="truncate font-mono text-xs text-mist-200">{r.hostname}</div>
                <div className="text-[11px] text-mist-400">{timeAgo(r.created_at)}</div>
              </div>
              <div
                className={`flex h-8 w-8 shrink-0 items-center justify-center rounded-lg text-sm font-bold ${band.bg} ${band.text}`}
              >
                {r.grade}
              </div>
            </button>
          );
        })}
      </div>
    </div>
  );
}
