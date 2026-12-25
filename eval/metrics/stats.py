"""Cluster Bootstrap 95% CI by incident_id and Paired CF3-CF4 Incident Comparison (pure Python)."""

from __future__ import annotations

import math
import random
from collections.abc import Callable
from typing import Any, Mapping, Sequence


def _percentile(sorted_vals: Sequence[float], q: float) -> float:
    if not sorted_vals:
        return 0.0
    if len(sorted_vals) == 1:
        return float(sorted_vals[0])
    pos = q * (len(sorted_vals) - 1)
    low = math.floor(pos)
    high = math.ceil(pos)
    if low == high:
        return float(sorted_vals[low])
    frac = pos - low
    return float(sorted_vals[low] * (1.0 - frac) + sorted_vals[high] * frac)


def cluster_bootstrap_ci(
    clusters_by_incident: Mapping[str, Any],
    metric_fn: Callable[[list[Any]], float],
    *,
    n_resamples: int = 1000,
    confidence: float = 0.95,
    seed: int = 2026,
) -> dict[str, Any]:
    """Cluster Bootstrap CI resampling whole incident_id clusters (never flat claims)."""
    incident_ids = sorted(clusters_by_incident.keys())
    k = len(incident_ids)
    if k == 0:
        return {
            "point_estimate": 0.0,
            "ci_low": 0.0,
            "ci_high": 0.0,
            "n_clusters": 0,
            "n_resamples": n_resamples,
        }

    all_clusters = [clusters_by_incident[iid] for iid in incident_ids]
    point_est = float(metric_fn(all_clusters))

    rng = random.Random(seed)
    boot_vals: list[float] = []
    for _ in range(n_resamples):
        sampled_clusters = [clusters_by_incident[rng.choice(incident_ids)] for _ in range(k)]
        boot_vals.append(float(metric_fn(sampled_clusters)))

    boot_vals.sort()
    alpha = (1.0 - confidence) / 2.0
    return {
        "point_estimate": point_est,
        "ci_low": _percentile(boot_vals, alpha),
        "ci_high": _percentile(boot_vals, 1.0 - alpha),
        "n_clusters": k,
        "n_resamples": n_resamples,
    }


def paired_incident_comparison(
    cf3_by_incident: Mapping[str, float],
    cf4_by_incident: Mapping[str, float],
    *,
    n_resamples: int = 1000,
    confidence: float = 0.95,
    seed: int = 2026,
) -> dict[str, Any]:
    """Paired per-incident comparison between CF3 and CF4 with Cluster Bootstrap 95% CI."""
    common_ids = sorted(set(cf3_by_incident.keys()) & set(cf4_by_incident.keys()))
    if not common_ids:
        return {
            "n_incidents": 0,
            "mean_cf3": 0.0,
            "mean_cf4": 0.0,
            "mean_diff": 0.0,
            "ci_low": 0.0,
            "ci_high": 0.0,
            "improved_fraction": 0.0,
        }

    diffs_by_inc = {iid: float(cf3_by_incident[iid]) - float(cf4_by_incident[iid]) for iid in common_ids}
    mean_cf3 = sum(float(cf3_by_incident[i]) for i in common_ids) / len(common_ids)
    mean_cf4 = sum(float(cf4_by_incident[i]) for i in common_ids) / len(common_ids)
    improved = sum(1 for d in diffs_by_inc.values() if d > 0) / len(common_ids)

    boot = cluster_bootstrap_ci(
        diffs_by_inc,
        lambda vals: sum(vals) / len(vals),
        n_resamples=n_resamples,
        confidence=confidence,
        seed=seed,
    )
    return {
        "n_incidents": len(common_ids),
        "mean_cf3": mean_cf3,
        "mean_cf4": mean_cf4,
        "mean_diff": boot["point_estimate"],
        "ci_low": boot["ci_low"],
        "ci_high": boot["ci_high"],
        "improved_fraction": improved,
    }
