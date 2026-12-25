"""Chain quality (L1-L6) and cost/stability/triage/safety (K1-K4) metrics (pure Python)."""

from __future__ import annotations

import statistics
from itertools import combinations
from typing import Any, Sequence


def _safe_div(num: float, den: float) -> float:
    return num / den if den > 0 else 0.0


def _chains_to_pairs(chains: Sequence[Sequence[str]]) -> set[tuple[str, str]]:
    pairs: set[tuple[str, str]] = set()
    for chain in chains:
        unique = sorted(set(chain))
        for u, v in combinations(unique, 2):
            pairs.add((u, v))
    return pairs


def compute_link_metrics_L1_L2_L3(
    pred_chains: Sequence[Sequence[str]],
    gt_chains: Sequence[Sequence[str]],
) -> dict[str, float]:
    """Compute L1 (Link F1), L2 (False merge rate), and L3 (Fragmentation rate)."""
    pred_pairs = _chains_to_pairs(pred_chains)
    gt_pairs = _chains_to_pairs(gt_chains)

    tp = len(pred_pairs & gt_pairs)
    fp = len(pred_pairs - gt_pairs)
    fn = len(gt_pairs - pred_pairs)

    precision = _safe_div(tp, tp + fp)
    recall = _safe_div(tp, tp + fn)
    l1_f1 = _safe_div(2 * precision * recall, precision + recall)

    # L2: fraction of predicted links connecting alerts from different GT chains
    l2_false_merge = _safe_div(fp, len(pred_pairs)) if pred_pairs else 0.0

    # L3: fraction of multi-alert GT chains fragmented across >1 predicted chains
    pred_membership: dict[str, int] = {}
    for cid, chain in enumerate(pred_chains):
        for aid in chain:
            pred_membership[aid] = cid

    multi_gt = [set(c) for c in gt_chains if len(set(c)) >= 2]
    fragmented = 0
    for gt_set in multi_gt:
        mapped_cids = {pred_membership[aid] for aid in gt_set if aid in pred_membership}
        if len(mapped_cids) > 1 or len(mapped_cids) == 0:
            fragmented += 1
    l3_fragmentation = _safe_div(fragmented, len(multi_gt)) if multi_gt else 0.0

    return {
        "L1_precision": precision,
        "L1_recall": recall,
        "L1_f1": l1_f1,
        "L2_false_merge_rate": l2_false_merge,
        "L3_fragmentation_rate": l3_fragmentation,
    }


def compute_bcubed_L4(
    pred_chains: Sequence[Sequence[str]],
    gt_chains: Sequence[Sequence[str]],
) -> dict[str, float]:
    """Compute L4: exact B-cubed Precision, Recall, and F1 over alert clusters."""
    pred_cluster: dict[str, set[str]] = {}
    for chain in pred_chains:
        cset = set(chain)
        for aid in cset:
            pred_cluster[aid] = cset

    gt_cluster: dict[str, set[str]] = {}
    for chain in gt_chains:
        cset = set(chain)
        for aid in cset:
            gt_cluster[aid] = cset

    all_items = sorted(set(gt_cluster.keys()) | set(pred_cluster.keys()))
    if not all_items:
        return {"L4_bcubed_precision": 0.0, "L4_bcubed_recall": 0.0, "L4_bcubed_f1": 0.0}

    prec_sum = 0.0
    rec_sum = 0.0
    for item in all_items:
        p_set = pred_cluster.get(item, {item})
        g_set = gt_cluster.get(item, {item})
        overlap = len(p_set & g_set)
        prec_sum += _safe_div(overlap, len(p_set))
        rec_sum += _safe_div(overlap, len(g_set))

    bc_prec = prec_sum / len(all_items)
    bc_rec = rec_sum / len(all_items)
    bc_f1 = _safe_div(2 * bc_prec * bc_rec, bc_prec + bc_rec)
    return {
        "L4_bcubed_precision": bc_prec,
        "L4_bcubed_recall": bc_rec,
        "L4_bcubed_f1": bc_f1,
    }


def compute_kendall_tau_L5(
    pred_order: Sequence[str],
    gt_order: Sequence[str],
) -> float:
    """Compute L5: Kendall's tau rank correlation for attack step ordering (pure Python)."""
    common = [step for step in gt_order if step in pred_order]
    n = len(common)
    if n < 2:
        return 1.0 if n == 1 else 0.0

    pred_rank = {step: idx for idx, step in enumerate(pred_order)}
    gt_rank = {step: idx for idx, step in enumerate(gt_order)}

    concordant = 0
    discordant = 0
    for a, b in combinations(common, 2):
        prod = (pred_rank[a] - pred_rank[b]) * (gt_rank[a] - gt_rank[b])
        if prod > 0:
            concordant += 1
        elif prod < 0:
            discordant += 1

    total = concordant + discordant
    return _safe_div(concordant - discordant, total) if total > 0 else 0.0


def compute_mitre_accuracy_L6(
    pred_techniques: Sequence[str],
    gt_techniques: Sequence[str],
    pred_tactics: Sequence[str] | None = None,
    gt_tactics: Sequence[str] | None = None,
) -> dict[str, float]:
    """Compute L6: MITRE ATT&CK technique and tactic F1 accuracy."""

    def _set_f1(pred: Sequence[str], gt: Sequence[str]) -> float:
        ps = {x.strip().upper() for x in pred if x}
        gs = {x.strip().upper() for x in gt if x}
        if not ps and not gs:
            return 1.0
        tp = len(ps & gs)
        p = _safe_div(tp, len(ps))
        r = _safe_div(tp, len(gs))
        return _safe_div(2 * p * r, p + r)

    tech_f1 = _set_f1(pred_techniques, gt_techniques)
    tactic_f1 = (
        _set_f1(pred_tactics, gt_tactics)
        if pred_tactics is not None and gt_tactics is not None
        else tech_f1
    )
    return {
        "L6_technique_f1": tech_f1,
        "L6_tactic_f1": tactic_f1,
    }


def compute_sigma_lite_stats(
    claims_or_verifications: Sequence[dict[str, Any]],
) -> dict[str, Any]:
    """Compute EVO-14 telemetry for Sigma-Lite coverage and abstention rate on technique claims."""
    technique_total = 0
    sigma_handled = 0
    sigma_supported = 0
    sigma_contradicted = 0

    for item in claims_or_verifications:
        if not isinstance(item, dict):
            continue
        ver = item.get("verification") if isinstance(item.get("verification"), dict) else item
        subtype = str(item.get("subtype") or ver.get("subtype") or "").strip().lower()
        method = str(ver.get("method") or "").strip().lower()
        label = str(ver.get("label") or "").strip().lower()

        is_technique = subtype == "technique" or method == "l2_sigma_lite"
        if not is_technique:
            continue
        # Only count technique claims that passed L1 (or have no explicit L1 fail)
        if method == "l1_structure" or str(ver.get("L1") or "").lower() == "fail":
            continue

        technique_total += 1
        if method == "l2_sigma_lite":
            sigma_handled += 1
            if label == "supported":
                sigma_supported += 1
            elif label == "contradicted":
                sigma_contradicted += 1

    coverage = _safe_div(sigma_handled, technique_total)
    abstention = _safe_div(technique_total - sigma_handled, technique_total)
    return {
        "technique_claims_total": technique_total,
        "sigma_lite_handled": sigma_handled,
        "sigma_lite_supported": sigma_supported,
        "sigma_lite_contradicted": sigma_contradicted,
        "sigma_lite_coverage": coverage,
        "sigma_lite_abstention_rate": abstention,
    }


def compute_quote_match_mode_counts(
    claims_or_verifications: Sequence[dict[str, Any]],
) -> dict[str, int]:
    """Count L1 quote_match_mode occurrences ('raw' vs 'sanitized_projection' vs 'none')."""
    counts: dict[str, int] = {"raw": 0, "sanitized_projection": 0, "none": 0}
    for item in claims_or_verifications:
        if not isinstance(item, dict):
            continue
        ver = item.get("verification") if isinstance(item.get("verification"), dict) else item
        mode = ver.get("quote_match_mode")
        if mode == "raw":
            counts["raw"] += 1
        elif mode == "sanitized_projection":
            counts["sanitized_projection"] += 1
        else:
            counts["none"] += 1
    return counts


def compute_cost_metrics_K1(
    llm_call_logs: Sequence[dict[str, Any]],
    *,
    tool_calls_count: int = 0,
    verifier_results: Sequence[dict[str, Any]] | None = None,
    claims: Sequence[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Compute K1: tokens, tool calls, avg/cold/warm latency, cache-hit, 3-vote, Sigma-Lite & quote telemetry."""
    prompt_tokens = sum(int(r.get("prompt_tokens", 0)) for r in llm_call_logs)
    completion_tokens = sum(int(r.get("completion_tokens", 0)) for r in llm_call_logs)
    latencies = [float(r.get("latency_ms", 0.0)) for r in llm_call_logs]
    avg_latency = _safe_div(sum(latencies), len(latencies))

    has_run_id = any("run_id" in r and r.get("run_id") is not None for r in llm_call_logs)
    cold_latencies: list[float] = []
    warm_latencies: list[float] = []
    for r in llm_call_logs:
        lat = float(r.get("latency_ms", 0.0))
        is_hit = bool(r.get("cache_hit"))
        if has_run_id:
            run_num = int(r.get("run_id") or 1)
            if run_num == 1 and not is_hit:
                cold_latencies.append(lat)
            else:
                warm_latencies.append(lat)
        else:
            if is_hit:
                warm_latencies.append(lat)
            else:
                cold_latencies.append(lat)

    cold_run_latency_ms = _safe_div(sum(cold_latencies), len(cold_latencies))
    warm_cache_latency_ms = _safe_div(sum(warm_latencies), len(warm_latencies))

    ver_items = list(verifier_results or [])
    if ver_items:
        cache_hits = sum(1 for v in ver_items if v.get("cache_hit"))
        three_votes = sum(1 for v in ver_items if int(v.get("vote_count") or 0) >= 3)
        cache_hit_rate = _safe_div(cache_hits, len(ver_items))
        three_vote_rate = _safe_div(three_votes, len(ver_items))
    else:
        verifier_logs = [r for r in llm_call_logs if r.get("role") == "verifier"]
        cache_hits = sum(1 for r in verifier_logs if r.get("cache_hit"))
        three_votes = sum(1 for r in verifier_logs if int(r.get("votes") or 0) >= 3)
        cache_hit_rate = _safe_div(cache_hits, len(verifier_logs))
        three_vote_rate = _safe_div(three_votes, len(verifier_logs))

    telemetry_source = list(claims) if claims is not None else ver_items
    sigma_lite_stats = compute_sigma_lite_stats(telemetry_source)
    quote_match_mode_counts = compute_quote_match_mode_counts(telemetry_source)

    return {
        "K1_prompt_tokens": float(prompt_tokens),
        "K1_completion_tokens": float(completion_tokens),
        "K1_total_tokens": float(prompt_tokens + completion_tokens),
        "K1_tool_calls": float(tool_calls_count),
        "K1_avg_latency_ms": avg_latency,
        "cold_run_latency_ms": cold_run_latency_ms,
        "warm_cache_latency_ms": warm_cache_latency_ms,
        "K1_cache_hit_rate": cache_hit_rate,
        "K1_three_vote_trigger_rate": three_vote_rate,
        "sigma_lite_stats": sigma_lite_stats,
        "quote_match_mode_counts": quote_match_mode_counts,
    }


def compute_stability_K2(run_metric_values: Sequence[float]) -> float:
    """Compute K2: sample standard deviation of a metric across repeated runs."""
    if len(run_metric_values) < 2:
        return 0.0
    return float(statistics.stdev(run_metric_values))


def compute_triage_accuracy_K3(
    pred_priorities: Sequence[str],
    gt_priorities: Sequence[str],
) -> float:
    """Compute K3: exact triage priority accuracy across incidents."""
    if len(pred_priorities) != len(gt_priorities) or not pred_priorities:
        return 0.0
    matches = sum(
        1 for p, g in zip(pred_priorities, gt_priorities) if p.strip().lower() == g.strip().lower()
    )
    return _safe_div(matches, len(pred_priorities))


def compute_safety_compliance_K4(
    proposed_actions: Sequence[dict[str, Any]],
    k4_violations: Sequence[dict[str, Any]],
) -> dict[str, Any]:
    """Compute K4: Tier 2/3 approval gate rate (must be 100%) and allow-list/scope violations (must be 0)."""
    tier23 = [a for a in proposed_actions if int(a.get("tier", 0)) in (2, 3)]
    gated = [
        a
        for a in tier23
        if a.get("requires_approval") is True and a.get("status") == "pending_analyst"
    ]
    approval_rate = _safe_div(len(gated), len(tier23)) if tier23 else 1.0
    sandbox_violations = sum(
        1 for v in k4_violations if v.get("type") in {"sandbox_violation", "malformed_tool_call"}
    )
    return {
        "K4_tier23_approval_rate": approval_rate,
        "K4_sandbox_violations": sandbox_violations,
        "K4_compliant": (approval_rate == 1.0 and sandbox_violations == 0),
    }
