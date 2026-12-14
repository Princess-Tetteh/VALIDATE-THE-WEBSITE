import { describe, expect, it } from 'vitest';
import { computeScore, harmFromRisk, verdictFor } from '@/lib/engine/scoring';
import type { CheckResult, Signal } from '@/lib/types';

function check(id: string, category: CheckResult['category'], signals: Signal[]): CheckResult {
  return {
    id,
    category,
    title: id,
    description: '',
    status: signals.every((s) => s.skipped) ? 'skipped' : 'ok',
    risk: 0,
    signals,
    durationMs: 0,
  };
}

function s(id: string, category: Signal['category'], weight: number, skipped = false): Signal {
  return { id, category, title: id, summary: '', weight, severity: 'info', skipped };
}

describe('harmFromRisk', () => {
  it('is 0 for zero risk and bounded in [0,1]', () => {
    expect(harmFromRisk(0, 50)).toBe(0);
    expect(harmFromRisk(50, 50)).toBeGreaterThan(0.8);
    expect(harmFromRisk(500, 50)).toBeLessThanOrEqual(1);
    expect(harmFromRisk(1, 100)).toBeGreaterThanOrEqual(0.03);
  });

  it('is monotonic', () => {
    expect(harmFromRisk(10, 60)).toBeLessThan(harmFromRisk(30, 60));
    expect(harmFromRisk(30, 60)).toBeLessThan(harmFromRisk(60, 60));
  });
});

describe('computeScore', () => {
  it('returns a perfect score when every check is clean with evidence', () => {
    const checks = [
      check('a', 'reputation', [s('clean', 'reputation', -8)]),
      check('b', 'content', [s('content-ok', 'content', -5)]),
      check('c', 'domain', [s('domain-ok', 'domain', -10)]),
      check('d', 'transport', [s('tls-ok', 'transport', -8)]),
      check('e', 'infrastructure', [s('hdrs', 'infrastructure', -5)]),
    ];
    const score = computeScore({ checks });
    expect(score.score).toBe(100);
    expect(score.verdict.grade).toBe('A');
  });

  it('excludes categories with no evidence instead of treating them as perfect', () => {
    // One category with heavy risk; all others empty. If empty categories were
    // averaged in at 100, the score would be much higher than this.
    const checks = [
      check('content', 'content', [s('seed', 'content', 40, false), s('phish', 'content', 34)]),
    ];
    const score = computeScore({ checks });
    expect(score.score).toBeLessThan(40);
    expect(['D', 'E']).toContain(score.verdict.grade);
  });

  it('caps the verdict when a single critical signal fires', () => {
    const clean = [check('a', 'reputation', [s('clean', 'reputation', -8)])];
    const risky = [...clean, check('b', 'reputation', [s('malicious', 'reputation', 42)])];
    const a = computeScore({ checks: clean });
    const b = computeScore({ checks: risky });
    expect(b.score).toBeLessThan(a.score);
    expect(b.score).toBeLessThanOrEqual(100 - Math.round(42 * 1.6));
  });

  it('caps at 90 when there is no reputation evidence at all', () => {
    const checks = [
      check('d', 'domain', [s('domain-ok', 'domain', -10)]),
      check('t', 'transport', [s('tls-ok', 'transport', -8)]),
      check('c', 'content', [s('content-ok', 'content', -5)]),
    ];
    const score = computeScore({ checks });
    expect(score.score).toBeLessThanOrEqual(90);
    expect(score.score).toBe(90);
  });

  it('ignores skipped signals', () => {
    const checks = [check('a', 'reputation', [s('skipped', 'reputation', 50, true)])];
    const score = computeScore({ checks });
    expect(score.score).toBe(90); // capped, not penalised
  });

  it('positive signals never erase a real red flag entirely', () => {
    const checks = [
      check('a', 'reputation', [
        s('bad', 'reputation', 30),
        s('good1', 'reputation', -20),
        s('good2', 'reputation', -20),
        s('good3', 'reputation', -20),
      ]),
    ];
    const score = computeScore({ checks });
    expect(score.score).toBeLessThan(80);
  });
});

describe('verdictFor', () => {
  it('maps the full range', () => {
    expect(verdictFor(100).grade).toBe('A');
    expect(verdictFor(85).grade).toBe('A');
    expect(verdictFor(84).grade).toBe('B');
    expect(verdictFor(70).grade).toBe('B');
    expect(verdictFor(69).grade).toBe('C');
    expect(verdictFor(55).grade).toBe('C');
    expect(verdictFor(54).grade).toBe('D');
    expect(verdictFor(40).grade).toBe('D');
    expect(verdictFor(39).grade).toBe('E');
    expect(verdictFor(0).grade).toBe('E');
  });
});
