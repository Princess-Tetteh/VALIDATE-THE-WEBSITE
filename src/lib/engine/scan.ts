import { randomUUID } from 'node:crypto';
import type {
  Category,
  CategoryScore,
  CheckResult,
  IntelSummary,
  Report,
  Signal,
} from '@/lib/types';
import { parseTarget } from '@/lib/url/parse-input';
import { assertPublicHost } from '@/lib/url/ssrf';
import { ScanBudget } from './budget';
import { ScanContext } from './context';
import { allChecks } from './checks';
import { computeScore, ENGINE_VERSION } from './scoring';
import { executeCheck, skippedCheck as skippedResult } from './registry';
import { INTEL_PROVIDERS } from '@/lib/intel';
import { createDemoReport, DEMO_TARGETS } from './demo';

export const DEFAULT_SCAN_BUDGET_MS = 9_500;

export interface ScanOptions {
  /** Override the wall-clock budget (tests use a small one). */
  budgetMs?: number;
  /** Force demo mode (reserved for ?demo=1). */
  demo?: boolean;
  /** Allow-listed hostnames for testing (private targets bypass SSRF guard). */
  allowPrivateForTest?: boolean;
}

export type ScanOutcome =
  | { ok: true; report: Report }
  | { ok: false; error: string; code: 'invalid_target' | 'blocked_target' | 'unresolvable' };

function nowIso(): string {
  return new Date().toISOString();
}

/**
 * Run a complete Verdikt scan.
 *
 *   1. Parse & normalise the target.
 *   2. Refuse anything pointing at private infrastructure (SSRF guard).
 *   3. Execute every check in parallel, bounded by one shared time budget.
 *   4. Score, summarise, and return an immutable Report object.
 */
export async function scanTarget(
  rawInput: string,
  options: ScanOptions = {},
): Promise<ScanOutcome> {
  const parsed = parseTarget(rawInput);
  if (!parsed.ok) {
    return { ok: false, error: parsed.error, code: 'invalid_target' };
  }
  const target = parsed.target;

  // Demo mode is explicit and returns a deterministic sample report.
  if (options.demo) {
    return { ok: true, report: createDemoReport(target.target) };
  }

  const safety = await assertPublicHost(target.hostname, { timeoutMs: 4_000 });
  if (!safety.ok && !options.allowPrivateForTest) {
    const code = /does not resolve|timed out/i.test(safety.error)
      ? 'unresolvable'
      : 'blocked_target';
    return { ok: false, error: safety.error, code };
  }

  const budget = new ScanBudget(options.budgetMs ?? DEFAULT_SCAN_BUDGET_MS);
  const ctx = new ScanContext(target, budget, safety.addresses);
  const checks = allChecks();

  const checkPromises = checks.map(async (check): Promise<CheckResult> => {
    if (!budget.has(120)) {
      return skippedResult(check, 'The scan reached its time budget before this check could run.');
    }
    if (!check.offline && !(await ctx.hasNetwork())) {
      return skippedResult(
        check,
        'The site did not resolve and did not respond — it may be down, or offline for our scanner.',
      );
    }
    return executeCheck(check, ctx);
  });

  const results = await Promise.all(checkPromises);

  const completed = results.filter((c) => c.status !== 'skipped');
  const score = computeScore({ checks: results });

  // Collect intel summaries from the provider checks that ran.
  const intel = collectIntel(results);

  const signals: Signal[] = results.flatMap((c) => c.signals);

  const report: Report = {
    id: randomUUID(),
    target: target.target,
    createdAt: nowIso(),
    durationMs: budget.elapsedMs,
    verdict: score.verdict,
    categories: score.categories,
    checks: results,
    signals,
    topRisks: score.topRisks.filter((s) => s.weight > 0).slice(0, 4),
    highlights: score.highlights.filter((s) => s.weight < 0).slice(0, 4),
    intel,
    meta: {
      engineVersion: ENGINE_VERSION,
      mode: 'live',
      keys: INTEL_PROVIDERS.map((p) => ({ provider: p.name, configured: p.isConfigured() })),
    },
  };

  void completed;
  return { ok: true, report };
}

function collectIntel(checks: CheckResult[]): IntelSummary {
  for (const check of checks) {
    const summary = check.data?.summary as IntelSummary | undefined;
    if (summary && summary.available && (summary.malicious > 0 || summary.suspicious > 0)) {
      return summary;
    }
  }
  const first = checks.find((c) => {
    const summary = c.data?.summary as IntelSummary | undefined;
    return summary?.available === true;
  });
  if (first) {
    const summary = first.data?.summary as IntelSummary;
    return summary;
  }
  return {
    provider: 'none',
    available: false,
    malicious: 0,
    suspicious: 0,
    harmless: 0,
    undetected: 0,
  };
}

export interface CategoryView {
  category: Category;
  score: number;
}

export function sortedCategories(report: Report): CategoryScore[] {
  return [...report.categories].sort((a, b) => b.weight - a.weight);
}

export { DEMO_TARGETS };
