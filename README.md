# Guard Misrouting Reduction Analysis

Deterministic Python script that measures whether task-routing guardrails reduced misrouting after rollout.

## What it does

1. Compares 30 sanitized task-offer outcomes split across a pre-rollout window (15) and a post-rollout window (15)
2. Classifies each outcome into one of six leakage categories or `clean_accepted`
3. Computes per-category rate deltas (post minus pre) — negative means improvement
4. Ranks the top three residual post-rollout leakage patterns by composite score (frequency × avg severity)
5. Generates a proposed generation blocklist and a stateless prompt patch targeting residual patterns
6. Outputs one deterministic JSON object with stable key ordering

## Leakage categories

| Category | Meaning |
|---|---|
| `no_response` | Task offered but no response received |
| `wrong_scope` | Task scope mismatched contributor competencies |
| `duplicate_or_already_done` | Task was a duplicate of completed work |
| `off_grid` | Task fell outside contributor availability |
| `missing_info` | Task description missing required fields |
| `unspecified` | Failure mode unclassifiable |

## Usage

No external dependencies. Requires Python 3.6+.

```bash
python3 analyze.py
```

## Output fields

- `pre_window_count` / `post_window_count` — number of fixtures per window
- `pre_leakage_counts` / `post_leakage_counts` — per-category counts
- `*_delta` — rate change per category (negative = improvement)
- `top_residual_leakage_patterns` — top 3 ranked by severity × frequency
- `proposed_generation_blocklist` — categories to suppress before issuance
- `proposed_prompt_patch` — actionable suppression rules

## Determinism

The output is fully deterministic — no timestamps, no randomness, no external data. Any reviewer can rerun the script and compare output byte-for-byte.

## License

MIT
