"""Pure-Python Evaluation Metrics & Cluster Bootstrap package (Phase 5 - Khối B)."""

from eval.metrics.chain_metrics import (
    compute_bcubed_L4,
    compute_cost_metrics_K1,
    compute_kendall_tau_L5,
    compute_link_metrics_L1_L2_L3,
    compute_mitre_accuracy_L6,
    compute_safety_compliance_K4,
    compute_stability_K2,
    compute_triage_accuracy_K3,
)
from eval.metrics.claim_metrics import (
    cohens_kappa,
    compute_annotator_agreement_V3,
    compute_attack_coverage_A,
    compute_hallucination_rates,
    compute_hallucination_reduction,
    compute_uncertain_rate_F,
    compute_verifier_metrics_V1_V2,
    compute_wrongful_withdrawal_W,
)
from eval.metrics.stats import cluster_bootstrap_ci, paired_incident_comparison

__all__ = [
    "cohens_kappa",
    "compute_hallucination_rates",
    "compute_hallucination_reduction",
    "compute_wrongful_withdrawal_W",
    "compute_uncertain_rate_F",
    "compute_attack_coverage_A",
    "compute_verifier_metrics_V1_V2",
    "compute_annotator_agreement_V3",
    "compute_link_metrics_L1_L2_L3",
    "compute_bcubed_L4",
    "compute_kendall_tau_L5",
    "compute_mitre_accuracy_L6",
    "compute_cost_metrics_K1",
    "compute_stability_K2",
    "compute_triage_accuracy_K3",
    "compute_safety_compliance_K4",
    "cluster_bootstrap_ci",
    "paired_incident_comparison",
]
