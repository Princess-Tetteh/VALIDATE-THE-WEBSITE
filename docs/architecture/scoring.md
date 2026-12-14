# Scoring model

Implemented in `src/lib/engine/scoring.ts`. Pure functions, fully unit-tested.

## Inputs

- `checks`: array of `CheckResult`, each with `signals: Signal[]`.
- Each `Signal` has a `category` and signed `weight`. Skipped signals are ignored.

## Per-category risk

For each of the six categories:

```
risk   = Σ weight for signals with weight > 0
uplift = Σ max(weight, 12) for signals with weight > 0
anchor = max(CATEGORY_ANCHOR[category], uplift)
harm   = 1 − e^(−2.3 × risk / anchor)          # clamped to [0.03..1] when risk>0
```

`CATEGORY_ANCHOR` is the risk total that counts as "fully harmful":

| Category       | Anchor | Weight in final score |
| -------------- | ------ | --------------------- |
| reputation     | 55     | 0.30                  |
| content        | 90     | 0.20                  |
| domain         | 65     | 0.20                  |
| transport      | 55     | 0.15                  |
| infrastructure | 45     | 0.08                  |
| commerce       | 45     | 0.07                  |

## Final score

```
averageHarm = Σ(harm_i × weight_i) / Σ(weight_i)     # only categories with ≥1 active signal
score       = round(100 × (1 − averageHarm))
```

Then three adjustments are applied:

1. **Single-signal ceiling** — `score = min(score, round(100 − 1.6 × maxPositiveWeight))`.
   One 40-weight finding alone caps the verdict near 36.
2. **Unproven ceiling** — if no reputation signal ran at all, `score = min(score, 90)`.
3. Clamp to `0..100`.

## Verdict bands

| Grade | Score  | Band       | Label        |
| ----- | ------ | ---------- | ------------ |
| A     | 85–100 | safe       | Low risk     |
| B     | 70–84  | caution    | Some caution |
| C     | 55–69  | suspicious | Suspicious   |
| D     | 40–54  | suspicious | High risk    |
| E     | 0–39   | danger     | Likely scam  |

## Why it is shaped this way

- **Empty categories are excluded, not scored 100.** A site that hides its content from the scanner must not
  benefit from "no evidence".
- **Saturating harm** means a handful of low-weight warnings stays low; many independent warnings accumulate.
- **A hard ceiling from the largest signal** guarantees one severe finding (e.g. Safe Browsing match, seed-phrase
  form) cannot be averaged away by dozens of neutral metadata signals.
- **Negative signals are capped** at lowering risk by at most 40%, so "looks fine" checkboxes never mask fraud.

## Worked example

A credential-harvesting page on plain HTTP with an off-domain form, seed-phrase field and two scam phrase groups:

```
content signals: 0.9-weight? no — weights 34 + 40 + 30 + 18 = 122
anchor  = max(90, 34+40+30+18) = 122
harm    = 1 − e^(−2.3 × 122/122) ≈ 0.90
content score ≈ 10
```

The largest weight is 40 → ceiling `100 − 64 = 36`. The final score lands in the mid-30s → **grade E, Likely scam**.
