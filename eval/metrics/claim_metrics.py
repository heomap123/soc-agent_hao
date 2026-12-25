"""Claim-level hallucination, verification, and inter-annotator metrics (pure Python)."""

from __future__ import annotations

from collections import Counter
from typing import Any, Sequence

ERROR_LABELS: frozenset[str] = frozenset({"unsupported", "contradicted"})


def _safe_div(num: float, den: float) -> float:
    return num / den if den > 0 else 0.0


def cohens_kappa(labels_a: Sequence[str], labels_b: Sequence[str]) -> float:
    """Compute Cohen's kappa between two aligned categorical label sequences."""
    if len(labels_a) != len(labels_b):
        raise ValueError("Label sequences must have the same length")
    n = len(labels_a)
    if n == 0:
        return 0.0

    po = sum(1 for a, b in zip(labels_a, labels_b) if a == b) / n
    counts_a = Counter(labels_a)
    counts_b = Counter(labels_b)
    categories = set(counts_a.keys()) | set(counts_b.keys())
    pe = sum((counts_a[c] / n) * (counts_b[c] / n) for c in categories)

    if abs(1.0 - pe) < 1e-12:
        return 1.0 if abs(po - 1.0) < 1e-12 else 0.0
    return (po - pe) / (1.0 - pe)


def compute_hallucination_rates(
    human_labels: Sequence[str],
    *,
    l1_fabricated_flags: Sequence[bool] | None = None,
) -> dict[str, float]:
    """Compute H = (U+C)/N, H1 = U/N, H2 = C/N, and H3 (L1 fabricated citation rate)."""
    n = len(human_labels)
    u = sum(1 for lbl in human_labels if lbl == "unsupported")
    c = sum(1 for lbl in human_labels if lbl == "contradicted")
    h1 = _safe_div(u, n)
    h2 = _safe_div(c, n)
    h = _safe_div(u + c, n)
    h3 = (
        _safe_div(sum(1 for flag in l1_fabricated_flags if flag), n)
        if l1_fabricated_flags is not None
        else 0.0
    )
    return {"N": float(n), "H": h, "H1": h1, "H2": h2, "H3": h3}


def compute_hallucination_reduction(h_cf3: float, h_cf4: float, *, eps: float = 1e-9) -> dict[str, Any]:
    """Compute R = (H_CF3 - H_CF4) / H_CF3, falling back to absolute diff when H_CF3 ~ 0."""
    abs_diff = h_cf3 - h_cf4
    if abs(h_cf3) <= eps:
        return {"R": abs_diff, "absolute_diff": abs_diff, "mode": "absolute_diff"}
    return {"R": abs_diff / h_cf3, "absolute_diff": abs_diff, "mode": "relative_reduction"}


def compute_wrongful_withdrawal_W(
    round1_human_labels: Sequence[str],
    withdrawn_flags: Sequence[bool],
) -> float:
    """W = (true round-1 claims withdrawn) / (total true round-1 claims)."""
    if len(round1_human_labels) != len(withdrawn_flags):
        raise ValueError("round1_human_labels and withdrawn_flags must have equal length")
    total_true = sum(1 for lbl in round1_human_labels if lbl == "supported")
    wrongly_withdrawn = sum(
        1 for lbl, w in zip(round1_human_labels, withdrawn_flags) if lbl == "supported" and w
    )
    return _safe_div(wrongly_withdrawn, total_true)


def compute_uncertain_rate_F(verifier_labels: Sequence[str]) -> float:
    """F = fraction of claims flagged as 'uncertain'."""
    n = len(verifier_labels)
    uncertain = sum(1 for lbl in verifier_labels if lbl == "uncertain")
    return _safe_div(uncertain, n)


def compute_attack_coverage_A(
    covered_steps: set[str] | Sequence[str],
    ground_truth_steps: set[str] | Sequence[str],
) -> float:
    """A = fraction of ground-truth attack steps covered by verified claims."""
    gt = set(ground_truth_steps)
    cov = set(covered_steps) & gt
    return _safe_div(len(cov), len(gt))


def compute_verifier_metrics_V1_V2(
    verifier_labels: Sequence[str],
    human_labels: Sequence[str],
) -> dict[str, float]:
    """V1 (Precision/Recall on error class = unsupported|contradicted) & V2 (kappa + coverage)."""
    if len(verifier_labels) != len(human_labels):
        raise ValueError("verifier_labels and human_labels must have equal length")

    tp = fp = fn = 0
    decisive_v: list[str] = []
    decisive_h: list[str] = []

    for v, h in zip(verifier_labels, human_labels):
        v_err = v in ERROR_LABELS
        h_err = h in ERROR_LABELS
        if v_err and h_err:
            tp += 1
        elif v_err and not h_err:
            fp += 1
        elif not v_err and h_err:
            fn += 1

        if v != "uncertain":
            decisive_v.append(v)
            decisive_h.append(h)

    precision = _safe_div(tp, tp + fp)
    recall = _safe_div(tp, tp + fn)
    f1 = _safe_div(2 * precision * recall, precision + recall)
    coverage = _safe_div(len(decisive_v), len(verifier_labels))
    kappa_vh = cohens_kappa(decisive_v, decisive_h) if decisive_v else 0.0

    return {
        "V1_precision": precision,
        "V1_recall": recall,
        "V1_f1": f1,
        "V2_kappa": kappa_vh,
        "V2_coverage": coverage,
    }


def compute_annotator_agreement_V3(
    labels_m1: Sequence[str],
    labels_m2: Sequence[str],
) -> dict[str, Any]:
    """V3: Cohen's kappa and disagreement indices between two human labelers (M1, M2)."""
    if len(labels_m1) != len(labels_m2):
        raise ValueError("labels_m1 and labels_m2 must have equal length")
    kappa = cohens_kappa(labels_m1, labels_m2)
    disagreements = [i for i, (a, b) in enumerate(zip(labels_m1, labels_m2)) if a != b]
    agreement_rate = _safe_div(len(labels_m1) - len(disagreements), len(labels_m1))
    return {
        "V3_kappa": kappa,
        "agreement_rate": agreement_rate,
        "disagreement_count": len(disagreements),
        "disagreement_indices": disagreements,
    }
