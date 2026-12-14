/**
 * Verdikt — shared domain types.
 *
 * Everything the engine produces flows through these shapes so that the API,
 * the UI, the CLI and the tests all speak the same language.
 */

export type Category =
  'transport' | 'domain' | 'reputation' | 'content' | 'infrastructure' | 'commerce';

export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';

/** A single observation produced by a check. Plain JSON — safe to serialise. */
export interface Signal {
  /** Stable machine id, e.g. `transport.tls.valid`. */
  id: string;
  category: Category;
  title: string;
  /** One-sentence explanation written for a non-technical reader. */
  summary: string;
  /** Contribution to the risk score. Negative = safer, positive = riskier. */
  weight: number;
  severity: Severity;
  /** Extra context rendered in the evidence panel. Must be JSON-serialisable. */
  evidence?: Record<string, unknown>;
  /** Set when the check could not run (missing key, network block, etc.). */
  skipped?: boolean;
  skipReason?: string;
}

export type CheckStatus = 'ok' | 'warn' | 'fail' | 'info' | 'skipped';

/** Result of one check module. */
export interface CheckResult {
  id: string;
  category: Category;
  title: string;
  description: string;
  status: CheckStatus;
  /** Composite risk contribution (sum of the signals' weights). */
  risk: number;
  signals: Signal[];
  durationMs: number;
  /** Raw data kept for evidence/debugging; never rendered as HTML. */
  data?: Record<string, unknown>;
}

export interface Verdict {
  grade: 'A' | 'B' | 'C' | 'D' | 'E';
  label: string;
  score: number;
  band: 'safe' | 'caution' | 'suspicious' | 'danger';
  summary: string;
}

export interface CategoryScore {
  category: Category;
  score: number;
  weight: number;
  checksRun: number;
  risk: number;
}

export interface ReportSummary {
  id: string;
  target: string;
  hostname: string;
  registrableDomain: string | null;
  createdAt: string;
  verdict: Verdict;
  topRisks: Signal[];
  categories: CategoryScore[];
}

export interface Report {
  id: string;
  target: string;
  createdAt: string;
  durationMs: number;
  verdict: Verdict;
  categories: CategoryScore[];
  checks: CheckResult[];
  signals: Signal[];
  topRisks: Signal[];
  highlights: Signal[];
  intel: IntelSummary;
  meta: {
    engineVersion: string;
    mode: 'live' | 'demo';
    keys: { provider: string; configured: boolean }[];
  };
}

export interface IntelSummary {
  provider: string;
  available: boolean;
  malicious: number;
  suspicious: number;
  harmless: number;
  undetected: number;
  reputation?: number;
  categories?: string[];
  lastAnalysisDate?: string;
  permalink?: string;
  details?: Record<string, unknown>;
}
