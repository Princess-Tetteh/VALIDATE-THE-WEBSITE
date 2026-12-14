import type { Category, CategoryScore, CheckResult, Signal, Verdict } from '@/lib/types';
import { clamp } from '@/lib/util/strings';

export const ENGINE_VERSION = '1.0.0';

/** Category weights — reputation evidence and page content are the heaviest
 * contributors; transport (TLS) matters but a valid cert proves little about
 * intent, so it is weighted lower. */
export const CATEGORY_WEIGHTS: Record<Category, number> = {
  reputation: 0.3,
  content: 0.2,
  domain: 0.2,
  transport: 0.15,
  infrastructure: 0.08,
  commerce: 0.07,
};

export const CATEGORY_LABELS: Record<Category, string> = {
  transport: 'Transport & TLS',
  domain: 'Domain & Registration',
  reputation: 'Reputation',
  content: 'Page Content & Claims',
  infrastructure: 'Infrastructure & Headers',
  commerce: 'Commerce & Payments',
};

/** Order of precedence in the UI (heaviest first). */
export const CATEGORY_ORDER: Category[] = [
  'reputation',
  'content',
  'domain',
  'transport',
  'infrastructure',
  'commerce',
];

/** Fixed risk anchor per category: the risk total that counts as "fully harmful". */
const CATEGORY_ANCHORS: Record<Category, number> = {
  reputation: 55,
  content: 90,
  domain: 65,
  transport: 55,
  infrastructure: 45,
  commerce: 45,
};

/**
 * How much "harm" a category's risk represents, on 0..1.
 * Saturating exponential curve: small risks barely register, large risks
 * approach 1 quickly. A tiny floor ensures any confirmed risk, however small,
 * is visible in the category score so the UI never shows 100 next to a warning.
 */
export function harmFromRisk(risk: number, maxRisk: number): number {
  if (risk <= 0) return 0;
  const normalized = risk / Math.max(1, maxRisk);
  const harmed = 1 - Math.exp(-2.3 * normalized);
  return clamp(Math.max(harmed, 0.03), 0, 1);
}

export interface ScoreInput {
  checks: CheckResult[];
  /** Extra signals not attached to a check (reserved for offline/API callers). */
  extraSignals?: Signal[];
}

export interface ScoreResult {
  score: number;
  verdict: Verdict;
  categories: CategoryScore[];
  topRisks: Signal[];
  highlights: Signal[];
  totals: { risk: number; positive: number; positiveCount: number; signals: number };
}

export function computeScore(input: ScoreInput): ScoreResult {
  const allSignals = [
    ...input.checks.flatMap((c) => c.signals),
    ...(input.extraSignals ?? []),
  ].filter((s) => !s.skipped);

  const riskByCategory = new Map<Category, number>();
  const upliftByCategory = new Map<Category, number>();
  const activeByCategory = new Map<Category, number>();
  const checksByCategory = new Map<Category, number>();

  for (const signal of allSignals) {
    activeByCategory.set(signal.category, (activeByCategory.get(signal.category) ?? 0) + 1);
    if (signal.weight > 0) {
      riskByCategory.set(
        signal.category,
        (riskByCategory.get(signal.category) ?? 0) + signal.weight,
      );
      // Each positive signal also stretches the category's saturation point so
      // that "many small warnings" can add up to a meaningful harm value.
      upliftByCategory.set(
        signal.category,
        (upliftByCategory.get(signal.category) ?? 0) + Math.max(signal.weight, 12),
      );
    }
  }

  for (const check of input.checks) {
    if (check.status !== 'skipped') {
      checksByCategory.set(check.category, (checksByCategory.get(check.category) ?? 0) + 1);
    }
  }

  const categories: CategoryScore[] = [];
  let weightedHarm = 0;
  let weightSum = 0;
  let maxPositiveWeight = 0;

  for (const category of CATEGORY_ORDER) {
    const risk = riskByCategory.get(category) ?? 0;
    const active = activeByCategory.get(category) ?? 0;
    const maxRisk = Math.max(CATEGORY_ANCHORS[category], upliftByCategory.get(category) ?? 0);
    const harm = harmFromRisk(risk, maxRisk);
    const weight = CATEGORY_WEIGHTS[category];

    for (const signal of allSignals) {
      if (signal.category === category && signal.weight > maxPositiveWeight) {
        maxPositiveWeight = signal.weight;
      }
    }

    // Categories with no evidence at all are *neutral*, not perfect: they are
    // excluded from the weighted average below.
    if (active > 0) {
      weightedHarm += harm * weight;
      weightSum += weight;
    }

    categories.push({
      category,
      // Neutral (no evidence) categories display a dash-worthy 50..99 range;
      // the UI uses `checksRun` to label them "not measured".
      score: active === 0 ? 100 : Math.round((1 - harm) * 100),
      weight,
      checksRun: checksByCategory.get(category) ?? 0,
      risk: Math.round(risk * 10) / 10,
    });
  }

  const averageHarm = weightSum > 0 ? weightedHarm / weightSum : 0;
  let score = Math.round((1 - averageHarm) * 100);

  // A single strong finding places a hard ceiling on the verdict, no matter
  // how many "looks fine" signals surround it.
  if (maxPositiveWeight > 0) {
    const ceiling = Math.round(clamp(100 - 1.6 * maxPositiveWeight, 0, 100));
    score = Math.min(score, ceiling);
  }

  // Without any reputation evidence at all, an unblemished score is unproven:
  // cap it at 90 (best possible is "A - low risk", never a perfect 100).
  const reputationChecked = (activeByCategory.get('reputation') ?? 0) > 0;
  if (!reputationChecked && score > 90) score = 90;

  score = clamp(score, 0, 100);
  const verdict = verdictFor(score);

  const positives = allSignals.filter((s) => s.weight > 0).sort((a, b) => b.weight - a.weight);
  const negatives = allSignals.filter((s) => s.weight < 0).sort((a, b) => a.weight - b.weight);

  return {
    score,
    verdict,
    categories,
    topRisks: positives.slice(0, 4),
    highlights: negatives.slice(0, 4),
    totals: {
      risk: positives.reduce((sum, s) => sum + s.weight, 0),
      positive: negatives.reduce((sum, s) => sum + s.weight, 0),
      positiveCount: negatives.length,
      signals: allSignals.length,
    },
  };
}

export function verdictFor(score: number): Verdict {
  if (score >= 85) {
    return {
      grade: 'A',
      label: 'Low risk',
      score,
      band: 'safe',
      summary: 'Multiple independent signals are consistent with a legitimate website.',
    };
  }
  if (score >= 70) {
    return {
      grade: 'B',
      label: 'Some caution',
      score,
      band: 'caution',
      summary: 'A few things are worth double-checking before you share information or money.',
    };
  }
  if (score >= 55) {
    return {
      grade: 'C',
      label: 'Suspicious',
      score,
      band: 'suspicious',
      summary: 'Several risk signals together suggest this site deserves real scepticism.',
    };
  }
  if (score >= 40) {
    return {
      grade: 'D',
      label: 'High risk',
      score,
      band: 'suspicious',
      summary: 'This site shows patterns commonly seen on scam websites.',
    };
  }
  return {
    grade: 'E',
    label: 'Likely scam',
    score,
    band: 'danger',
    summary: 'Strong evidence links this site to fraud, malware, or credential phishing.',
  };
}

export function gradeColor(grade: Verdict['grade']): string {
  switch (grade) {
    case 'A':
      return '#34d399';
    case 'B':
      return '#a3e635';
    case 'C':
      return '#fbbf24';
    case 'D':
      return '#fb923c';
    case 'E':
      return '#f87171';
  }
}
