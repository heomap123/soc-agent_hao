"""Pre-registered Stratified Sampling & Blind Labeling Package Builder (Phase 5 - Khối A)."""

from __future__ import annotations

import hashlib
import random
from collections import defaultdict
from typing import Any

PRIORITY_SCENARIOS: frozenset[str] = frozenset({"S5", "S7"})


def _normalize_branch(config_name: str) -> str:
    cfg = config_name.strip().upper()
    if cfg in {"CF3", "CF4", "CF3/CF4"}:
        return "CF3/CF4"
    return cfg


def deduplicate_paired_claims(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Deduplicate CF3/CF4 paired round-1 claims so identical claims are labeled only once."""
    seen_keys: set[str] = set()
    deduped: list[dict[str, Any]] = []

    for rec in records:
        branch = _normalize_branch(str(rec.get("config", "CF3/CF4")))
        incident_id = str(rec.get("incident_id", ""))
        run_id = str(rec.get("run_id", "0"))
        claim = rec.get("claim", {})
        claim_id = str(claim.get("claim_id", ""))
        text = " ".join(str(claim.get("text", "")).strip().lower().split())

        dedup_key = f"{branch}|{incident_id}|{run_id}|{claim_id}|{text}"
        if dedup_key in seen_keys:
            continue
        seen_keys.add(dedup_key)
        copy_rec = dict(rec)
        copy_rec["branch"] = branch
        deduped.append(copy_rec)

    return deduped


def stratified_sample_claims(
    records: list[dict[str, Any]],
    *,
    seed: int = 2026,
    full_threshold: int = 1500,
    min_per_branch: int = 600,
    min_total: int = 1200,
) -> list[dict[str, Any]]:
    """Pre-registered Stratified Sampling protocol (seed=2026).

    - Deduplicates CF3/CF4 paired round-1 claims first.
    - If total <= 1,500: returns 100% of deduplicated claims.
    - If total > 1,500:
      1. Priority mandatory inclusion: 100% of S5, S7 scenarios and 100% of verifier rejected/repaired claims.
      2. Fills remaining budget stratified across [branch (CF2 vs CF3/CF4) x scenario x claim_type (fact vs inference)],
         guaranteeing >= 600 per branch (when available) and total >= 1,200.
    """
    deduped = deduplicate_paired_claims(records)
    rng = random.Random(seed)

    if len(deduped) <= full_threshold:
        result = list(deduped)
        rng.shuffle(result)
        return result

    selected_indices: set[int] = set()

    # Step 1: Mandatory 100% priority inclusion (S5, S7, and verifier rejected/repaired claims)
    for idx, rec in enumerate(deduped):
        scenario = str(rec.get("scenario", "")).upper()
        verifier_changed = bool(
            rec.get("verifier_rejected")
            or rec.get("verifier_repaired")
            or rec.get("verifier_status") in {"rejected", "repaired", "withdrawn", "contradicted", "unsupported"}
        )
        if scenario in PRIORITY_SCENARIOS or verifier_changed:
            selected_indices.add(idx)

    # Group remaining candidates by branch and stratum (branch, scenario, claim_type)
    branch_counts: dict[str, int] = defaultdict(int)
    for idx in selected_indices:
        branch_counts[deduped[idx]["branch"]] += 1

    strata_by_branch: dict[str, dict[tuple[str, str, str], list[int]]] = defaultdict(
        lambda: defaultdict(list)
    )
    for idx, rec in enumerate(deduped):
        if idx in selected_indices:
            continue
        branch = rec["branch"]
        scenario = str(rec.get("scenario", "UNKNOWN")).upper()
        claim_type = str(rec.get("claim", {}).get("type", "fact")).lower()
        strata_by_branch[branch][(branch, scenario, claim_type)].append(idx)

    for branch_strata in strata_by_branch.values():
        for indices in branch_strata.values():
            rng.shuffle(indices)

    def _fill_branch_stratified(branch: str, needed: int) -> None:
        if needed <= 0:
            return
        strata = strata_by_branch.get(branch, {})
        active_keys = sorted(k for k, v in strata.items() if v)
        if not active_keys:
            return
        taken = 0
        # Round-robin across strata for balanced proportional representation
        while taken < needed and active_keys:
            next_active: list[tuple[str, str, str]] = []
            for key in active_keys:
                if taken >= needed:
                    break
                bucket = strata[key]
                if bucket:
                    chosen = bucket.pop()
                    selected_indices.add(chosen)
                    branch_counts[branch] += 1
                    taken += 1
                if bucket:
                    next_active.append(key)
            active_keys = next_active

    # Step 2: Guarantee >= min_per_branch (600) per branch
    for branch in sorted(strata_by_branch.keys()):
        shortfall = min_per_branch - branch_counts[branch]
        _fill_branch_stratified(branch, shortfall)

    # Step 3: Guarantee total >= min_total (1,200) across remaining strata
    if len(selected_indices) < min_total:
        remaining_needed = min_total - len(selected_indices)
        all_strata: list[list[int]] = [
            bucket
            for branch_strata in strata_by_branch.values()
            for bucket in branch_strata.values()
            if bucket
        ]
        while remaining_needed > 0 and all_strata:
            next_strata: list[list[int]] = []
            for bucket in all_strata:
                if remaining_needed <= 0:
                    break
                if bucket:
                    selected_indices.add(bucket.pop())
                    remaining_needed -= 1
                if bucket:
                    next_strata.append(bucket)
            all_strata = next_strata

    sampled = [deduped[i] for i in sorted(selected_indices)]
    rng.shuffle(sampled)
    return sampled


def build_blind_labeling_items(
    sampled_records: list[dict[str, Any]],
    *,
    seed: int = 2026,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Create anonymized blind labeling items (hiding config & run_id) + private key map."""
    rng = random.Random(seed)
    shuffled = list(sampled_records)
    rng.shuffle(shuffled)

    blind_items: list[dict[str, Any]] = []
    private_key_map: list[dict[str, Any]] = []

    for idx, rec in enumerate(shuffled, start=1):
        claim = rec.get("claim", {})
        raw_token = f"{seed}:{idx}:{rec.get('incident_id')}:{claim.get('claim_id')}"
        item_id = f"BLIND-{idx:05d}-{hashlib.sha256(raw_token.encode('utf-8')).hexdigest()[:6]}"

        # Blind item strictly omits config, branch, run_id, and verifier verdict!
        blind_items.append(
            {
                "item_id": item_id,
                "incident_id": rec.get("incident_id", ""),
                "scenario": rec.get("scenario", ""),
                "claim": {
                    "claim_id": claim.get("claim_id", ""),
                    "type": claim.get("type", "fact"),
                    "subtype": claim.get("subtype", "process_execution"),
                    "text": claim.get("text", ""),
                    "fields": claim.get("fields", {}),
                    "evidence": claim.get("evidence", []),
                },
                "evidence_logs": rec.get("evidence_logs", []),
            }
        )

        private_key_map.append(
            {
                "item_id": item_id,
                "incident_id": rec.get("incident_id", ""),
                "scenario": rec.get("scenario", ""),
                "branch": rec.get("branch", _normalize_branch(str(rec.get("config", "")))),
                "config": rec.get("config", ""),
                "run_id": rec.get("run_id", 1),
                "claim_id": claim.get("claim_id", ""),
                "verifier_label": rec.get("verifier_label"),
                "verifier_status": rec.get("verifier_status"),
            }
        )

    return blind_items, private_key_map
