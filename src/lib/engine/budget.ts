/**
 * A hard wall-clock budget for the whole scan.
 *
 * Serverless functions (Vercel Hobby: 10s, Pro: 60s+) cannot run forever, so
 * every check receives a `Budget` and short-circuits the moment the deadline
 * has passed. A check that runs out of time still returns a `skipped` result —
 * the report never lies about what it could not verify.
 */
export class ScanBudget {
  readonly startedAt: number;
  readonly deadline: number;

  constructor(totalMs: number) {
    this.startedAt = Date.now();
    this.deadline = this.startedAt + totalMs;
  }

  get remainingMs(): number {
    return Math.max(0, this.deadline - Date.now());
  }

  get elapsedMs(): number {
    return Date.now() - this.startedAt;
  }

  /** True when at least `reserveMs` of time is still available. */
  has(reserveMs = 50): boolean {
    return this.remainingMs > reserveMs;
  }

  /** AbortSignal that fires when the overall budget is exhausted. */
  signal(): AbortSignal {
    const controller = new AbortController();
    const timer = setTimeout(
      () => controller.abort(new Error('Scan budget exhausted')),
      this.remainingMs,
    );
    // Do not keep the process alive just for the timer.
    if (typeof timer === 'object' && 'unref' in timer) timer.unref();
    return controller.signal;
  }
}
