import type { CheckResult, Signal } from '@/lib/types';
import type { ScanContext } from './context';

export interface VerdictCheck {
  id: string;
  category: CheckResult['category'];
  title: string;
  description: string;
  /**
   * When true the check does not depend on the target site being reachable
   * (RDAP, archive, reputation APIs) so it runs even if the host is down.
   */
  offline?: boolean;
  run(ctx: ScanContext): Promise<CheckResult>;
}

/** Helper for building signal arrays without repetition. */
export function signal(input: Signal): Signal {
  return input;
}

/** Helper: measure a check's wall time and guarantee a CheckResult shape. */
export async function executeCheck(check: VerdictCheck, ctx: ScanContext): Promise<CheckResult> {
  const startedAt = Date.now();
  try {
    const result = await check.run(ctx);
    return {
      ...result,
      id: check.id,
      category: check.category,
      title: result.title || check.title,
      description: result.description || check.description,
      durationMs: Date.now() - startedAt,
    };
  } catch (error) {
    return {
      id: check.id,
      category: check.category,
      title: check.title,
      description: check.description,
      status: 'skipped',
      risk: 0,
      signals: [
        {
          id: `${check.id}.error`,
          category: check.category,
          title: `${check.title} could not complete`,
          summary: `The check hit an unexpected error: ${(error as Error).message}`,
          weight: 0,
          severity: 'info',
          skipped: true,
          skipReason: (error as Error).message,
        },
      ],
      durationMs: Date.now() - startedAt,
    };
  }
}

export function statusFor(signals: Signal[]): CheckResult['status'] {
  const active = signals.filter((s) => !s.skipped);
  if (active.length === 0) return 'skipped';
  const worst = Math.max(0, ...active.map((s) => s.weight));
  if (worst >= 25) return 'fail';
  if (worst >= 8) return 'warn';
  return 'ok';
}

export function riskFor(signals: Signal[]): number {
  const sum = signals
    .filter((s) => !s.skipped && s.weight > 0)
    .reduce((acc, s) => acc + s.weight, 0);
  return Math.round(sum * 10) / 10;
}

export function buildResult(
  check: Pick<VerdictCheck, 'id' | 'category' | 'title' | 'description'>,
  signals: Signal[],
  extra: Partial<Omit<CheckResult, 'id' | 'category' | 'title' | 'description' | 'signals'>> = {},
): CheckResult {
  return {
    id: check.id,
    category: check.category,
    title: check.title,
    description: check.description,
    status: extra.status ?? statusFor(signals),
    risk: extra.risk ?? riskFor(signals),
    signals,
    durationMs: extra.durationMs ?? 0,
    ...(extra.data ? { data: extra.data } : {}),
  };
}

export function skippedCheck(
  check: Pick<VerdictCheck, 'id' | 'category' | 'title' | 'description'>,
  reason: string,
): CheckResult {
  return {
    id: check.id,
    category: check.category,
    title: check.title,
    description: check.description,
    status: 'skipped',
    risk: 0,
    signals: [
      {
        id: `${check.id}.skipped`,
        category: check.category,
        title: `${check.title} did not run`,
        summary: reason,
        weight: 0,
        severity: 'info',
        skipped: true,
        skipReason: reason,
      },
    ],
    durationMs: 0,
  };
}
