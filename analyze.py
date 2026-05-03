#!/usr/bin/env python3
"""
Guard Misrouting Reduction Analysis

Deterministic script measuring whether task-routing guardrails
reduced misrouting after rollout. Uses embedded sanitized fixtures
comparing pre-rollout vs post-rollout windows.
Produces reviewer-ready deterministic JSON.
"""

import json
from collections import Counter

FIXTURES = [
    {"id": "PRE-001", "window": "pre", "category": "no_response",              "severity": 4},
    {"id": "PRE-002", "window": "pre", "category": "wrong_scope",             "severity": 5},
    {"id": "PRE-003", "window": "pre", "category": "duplicate_or_already_done","severity": 3},
    {"id": "PRE-004", "window": "pre", "category": "clean_accepted",          "severity": 0},
    {"id": "PRE-005", "window": "pre", "category": "no_response",             "severity": 4},
    {"id": "PRE-006", "window": "pre", "category": "off_grid",                "severity": 4},
    {"id": "PRE-007", "window": "pre", "category": "missing_info",            "severity": 3},
    {"id": "PRE-008", "window": "pre", "category": "unspecified",             "severity": 2},
    {"id": "PRE-009", "window": "pre", "category": "wrong_scope",             "severity": 5},
    {"id": "PRE-010", "window": "pre", "category": "duplicate_or_already_done","severity": 3},
    {"id": "PRE-011", "window": "pre", "category": "no_response",             "severity": 4},
    {"id": "PRE-012", "window": "pre", "category": "clean_accepted",          "severity": 0},
    {"id": "PRE-013", "window": "pre", "category": "wrong_scope",             "severity": 4},
    {"id": "PRE-014", "window": "pre", "category": "off_grid",                "severity": 5},
    {"id": "PRE-015", "window": "pre", "category": "missing_info",            "severity": 3},
    {"id": "POST-001","window": "post","category": "clean_accepted",          "severity": 0},
    {"id": "POST-002","window": "post","category": "clean_accepted",          "severity": 0},
    {"id": "POST-003","window": "post","category": "no_response",             "severity": 3},
    {"id": "POST-004","window": "post","category": "wrong_scope",             "severity": 4},
    {"id": "POST-005","window": "post","category": "duplicate_or_already_done","severity": 2},
    {"id": "POST-006","window": "post","category": "clean_accepted",          "severity": 0},
    {"id": "POST-007","window": "post","category": "off_grid",                "severity": 3},
    {"id": "POST-008","window": "post","category": "clean_accepted",          "severity": 0},
    {"id": "POST-009","window": "post","category": "missing_info",            "severity": 2},
    {"id": "POST-010","window": "post","category": "clean_accepted",          "severity": 0},
    {"id": "POST-011","window": "post","category": "no_response",             "severity": 3},
    {"id": "POST-012","window": "post","category": "unspecified",             "severity": 1},
    {"id": "POST-013","window": "post","category": "clean_accepted",          "severity": 0},
    {"id": "POST-014","window": "post","category": "wrong_scope",             "severity": 3},
    {"id": "POST-015","window": "post","category": "clean_accepted",          "severity": 0},
]

LEAKAGE_CATEGORIES = [
    "no_response",
    "wrong_scope",
    "duplicate_or_already_done",
    "off_grid",
    "missing_info",
    "unspecified",
]


def leakage_counts(rows):
    return Counter(r["category"] for r in rows if r["category"] in LEAKAGE_CATEGORIES)


def delta_for(category, pre_counter, post_counter, pre_n, post_n):
    pre_rate = pre_counter.get(category, 0) / pre_n if pre_n else 0
    post_rate = post_counter.get(category, 0) / post_n if post_n else 0
    return round(post_rate - pre_rate, 4)


def rank_residual_patterns(post_rows):
    leakage_rows = [r for r in post_rows if r["category"] in LEAKAGE_CATEGORIES]
    freq = Counter(r["category"] for r in leakage_rows)
    scored = []
    for cat, count in freq.items():
        severities = [r["severity"] for r in leakage_rows if r["category"] == cat]
        avg_sev = round(sum(severities) / len(severities), 2) if severities else 0
        score = round(count * avg_sev, 2)
        scored.append({
            "pattern": cat,
            "frequency": count,
            "avg_severity": avg_sev,
            "composite_score": score,
        })
    scored.sort(key=lambda x: (-x["composite_score"], x["pattern"]))
    return scored[:3]


def build_blocklist(residual):
    return [entry["pattern"] for entry in residual]


def build_prompt_patch(residual):
    lines = [
        "PROMPT PATCH — Guard Misrouting Reduction",
        "=" * 42,
        "",
        "INSTRUCTION:",
        "Before issuing any task offer the router MUST apply these checks:",
        "",
    ]
    suppression_rules = {
        "no_response": (
            "Require explicit availability signal (heartbeat or ACK) "
            "within the last 60 minutes before routing. "
            "Suppress offer if absent."
        ),
        "wrong_scope": (
            "Run scope-match classifier against declared competencies; "
            "reject if confidence < 0.75."
        ),
        "duplicate_or_already_done": (
            "Hash task title + description and check against "
            "recently-completed index; block if Jaccard similarity > 0.85."
        ),
        "off_grid": (
            "Validate timezone / availability grid overlaps "
            "task SLA window; skip if no overlap."
        ),
        "missing_info": (
            "Run task description through required-fields checker; "
            "withhold offer until all mandatory fields present."
        ),
        "unspecified": (
            "If category cannot be determined, route to triage "
            "queue instead of direct offer."
        ),
    }
    for entry in residual:
        pat = entry["pattern"]
        rule = suppression_rules.get(pat, "(generic suppression rule)")
        lines.append(f"- {pat}: {rule}")
    lines += [
        "",
        "No private contributor details are exposed in this patch.",
    ]
    return "\n".join(lines)


def main():
    pre_rows = [f for f in FIXTURES if f["window"] == "pre"]
    post_rows = [f for f in FIXTURES if f["window"] == "post"]
    pre_n = len(pre_rows)
    post_n = len(post_rows)

    pre_lc = leakage_counts(pre_rows)
    post_lc = leakage_counts(post_rows)

    deltas = {}
    for cat in LEAKAGE_CATEGORIES:
        deltas[cat] = delta_for(cat, pre_lc, post_lc, pre_n, post_n)

    residual = rank_residual_patterns(post_rows)

    output = {
        "analysis_id": "guard_misrouting_reduction",
        "pre_window_count": pre_n,
        "post_window_count": post_n,
        "pre_leakage_counts": {k: pre_lc.get(k, 0) for k in LEAKAGE_CATEGORIES},
        "post_leakage_counts": {k: post_lc.get(k, 0) for k in LEAKAGE_CATEGORIES},
        "no_response_delta": deltas["no_response"],
        "wrong_scope_delta": deltas["wrong_scope"],
        "duplicate_or_already_done_delta": deltas["duplicate_or_already_done"],
        "off_grid_delta": deltas["off_grid"],
        "missing_info_delta": deltas["missing_info"],
        "unspecified_delta": deltas["unspecified"],
        "top_residual_leakage_patterns": residual,
        "proposed_generation_blocklist": build_blocklist(residual),
        "proposed_prompt_patch": build_prompt_patch(residual),
    }

    print(json.dumps(output, indent=2, sort_keys=False))


if __name__ == "__main__":
    main()
