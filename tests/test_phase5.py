"""Phase 5 tests (100% offline): Harness + Stratified Sampling, Metrics + Bootstrap, Blind UI, Analyst UI + SOAR."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from agent.llm_client import OllamaLLMClient
from collectors.es_client import create_es_client
from eval.blind_label_ui import create_blind_label_app
from eval.harness import run_evaluation_harness
from eval.metrics import (
    cluster_bootstrap_ci,
    cohens_kappa,
    compute_annotator_agreement_V3,
    compute_attack_coverage_A,
    compute_bcubed_L4,
    compute_cost_metrics_K1,
    compute_hallucination_rates,
    compute_hallucination_reduction,
    compute_kendall_tau_L5,
    compute_link_metrics_L1_L2_L3,
    compute_mitre_accuracy_L6,
    compute_safety_compliance_K4,
    compute_stability_K2,
    compute_triage_accuracy_K3,
    compute_uncertain_rate_F,
    compute_verifier_metrics_V1_V2,
    compute_wrongful_withdrawal_W,
    paired_incident_comparison,
)
from eval.sampling import build_blind_labeling_items, stratified_sample_claims
from orch.app import create_orch_app
from orch.soar import (
    PROTECTED_ACCOUNTS,
    PROTECTED_INFRA_IPS,
    SOARPolicyError,
    execute_block_ip,
    execute_disable_user,
    execute_isolate_host,
    rollback_block_ip,
    rollback_disable_user,
    rollback_isolate_host,
)


def test_harness_runs_cf1_to_cf4_and_exports_blind_package(tmp_path: Path) -> None:
    es_client = create_es_client(mock_mode=True)
    llm_client = OllamaLLMClient(mock_mode=True, log_dir=tmp_path / "llm_logs")

    summary = run_evaluation_harness(
        es_client=es_client,
        llm_client=llm_client,
        n_runs=2,
        seed=2026,
        output_dir=tmp_path / "eval_runs",
    )

    assert summary["configs_executed"] == ["CF1", "CF2", "CF3", "CF4"]
    # 1 CF1 + 2*(CF2 + CF3 + CF4) = 7 records
    assert summary["total_run_records"] == 7

    blind_path = Path(summary["blind_package_path"])
    assert blind_path.is_file()
    blind_items = [json.loads(line) for line in blind_path.read_text(encoding="utf-8").splitlines() if line]
    assert len(blind_items) >= 2
    for item in blind_items:
        assert "config" not in item
        assert "branch" not in item
        assert "run_id" not in item
        assert "verifier_label" not in item


def test_stratified_sampling_under_and_over_1500_threshold() -> None:
    # 1. <= 1500: returns 100% after CF3/CF4 deduplication
    small_pool = [
        {"incident_id": "INC-1", "scenario": "S1", "config": "CF3", "run_id": 1, "claim": {"claim_id": "C1", "type": "fact", "text": "A"}},
        {"incident_id": "INC-1", "scenario": "S1", "config": "CF4", "run_id": 1, "claim": {"claim_id": "C1", "type": "fact", "text": "A"}},
        {"incident_id": "INC-1", "scenario": "S1", "config": "CF2", "run_id": 1, "claim": {"claim_id": "C2", "type": "inference", "text": "B"}},
    ]
    small_sampled = stratified_sample_claims(small_pool, seed=2026)
    assert len(small_sampled) == 2

    # 2. > 1500: guarantees >= 600 per branch, total >= 1200, and 100% of S5, S7, & verifier rejected/repaired
    big_pool: list[dict[str, Any]] = []
    scenarios = ["S1", "S2", "S3", "S4", "S5", "S6", "S7"]
    for i in range(2000):
        branch = "CF2" if i % 2 == 0 else "CF3/CF4"
        scen = scenarios[i % len(scenarios)]
        ctype = "fact" if (i // 2) % 2 == 0 else "inference"
        big_pool.append(
            {
                "incident_id": f"INC-{i // 20}",
                "scenario": scen,
                "config": branch,
                "run_id": 1,
                "claim": {"claim_id": f"C-{i}", "type": ctype, "text": f"Claim text {i}"},
                "verifier_rejected": (i % 97 == 0 and branch == "CF3/CF4"),
                "verifier_repaired": (i % 101 == 0 and branch == "CF3/CF4"),
            }
        )

    sampled_1 = stratified_sample_claims(big_pool, seed=2026)
    sampled_2 = stratified_sample_claims(big_pool, seed=2026)
    assert [r["claim"]["claim_id"] for r in sampled_1] == [r["claim"]["claim_id"] for r in sampled_2]
    assert len(sampled_1) >= 1200

    cf2_count = sum(1 for r in sampled_1 if r["branch"] == "CF2")
    cf34_count = sum(1 for r in sampled_1 if r["branch"] == "CF3/CF4")
    assert cf2_count >= 600
    assert cf34_count >= 600

    sampled_ids = {r["claim"]["claim_id"] for r in sampled_1}
    # 100% of S5, S7, and verifier rejected/repaired must be included
    for rec in big_pool:
        if rec["scenario"] in {"S5", "S7"} or rec["verifier_rejected"] or rec["verifier_repaired"]:
            assert rec["claim"]["claim_id"] in sampled_ids

    blind_items, key_map = build_blind_labeling_items(sampled_1[:10], seed=2026)
    assert len(blind_items) == 10
    assert len(key_map) == 10
    assert all("config" not in b and "run_id" not in b for b in blind_items)


def test_all_claim_chain_cost_metrics_and_cluster_bootstrap() -> None:
    # Claim metrics: H, H1, H2, H3, R, W, F, A, V1, V2, V3
    hr = compute_hallucination_rates(
        ["supported", "supported", "unsupported", "contradicted"],
        l1_fabricated_flags=[False, False, False, True],
    )
    assert hr["H"] == pytest.approx(0.5)
    assert hr["H1"] == pytest.approx(0.25)
    assert hr["H2"] == pytest.approx(0.25)
    assert hr["H3"] == pytest.approx(0.25)

    red = compute_hallucination_reduction(0.5, 0.1)
    assert red["mode"] == "relative_reduction"
    assert red["R"] == pytest.approx(0.8)

    red_zero = compute_hallucination_reduction(0.0, 0.0)
    assert red_zero["mode"] == "absolute_diff"
    assert red_zero["R"] == 0.0

    assert compute_wrongful_withdrawal_W(["supported", "supported", "contradicted"], [True, False, True]) == pytest.approx(0.5)
    assert compute_uncertain_rate_F(["supported", "uncertain", "contradicted", "uncertain"]) == pytest.approx(0.5)
    assert compute_attack_coverage_A(["step1", "step2"], ["step1", "step2", "step3", "step4"]) == pytest.approx(0.5)

    v12 = compute_verifier_metrics_V1_V2(
        ["supported", "contradicted", "unsupported", "uncertain"],
        ["supported", "contradicted", "supported", "unsupported"],
    )
    assert v12["V1_precision"] == pytest.approx(0.5)
    assert v12["V1_recall"] == pytest.approx(0.5)
    assert v12["V2_coverage"] == pytest.approx(0.75)

    v3 = compute_annotator_agreement_V3(
        ["supported", "unsupported", "contradicted", "supported"],
        ["supported", "unsupported", "supported", "supported"],
    )
    assert v3["disagreement_count"] == 1
    assert -1.0 <= v3["V3_kappa"] <= 1.0
    assert cohens_kappa(["a", "b", "a"], ["a", "b", "a"]) == pytest.approx(1.0)

    # Chain metrics: L1-L6
    gt_chains = [["A1", "A2", "A3"], ["B1", "B2"]]
    l123_exact = compute_link_metrics_L1_L2_L3(gt_chains, gt_chains)
    assert l123_exact["L1_f1"] == pytest.approx(1.0)
    assert l123_exact["L2_false_merge_rate"] == pytest.approx(0.0)
    assert l123_exact["L3_fragmentation_rate"] == pytest.approx(0.0)

    l123_merged = compute_link_metrics_L1_L2_L3([["A1", "A2", "A3", "B1", "B2"]], gt_chains)
    assert l123_merged["L2_false_merge_rate"] > 0.0

    l4 = compute_bcubed_L4(gt_chains, gt_chains)
    assert l4["L4_bcubed_f1"] == pytest.approx(1.0)

    assert compute_kendall_tau_L5(["s1", "s2", "s3"], ["s1", "s2", "s3"]) == pytest.approx(1.0)
    assert compute_kendall_tau_L5(["s3", "s2", "s1"], ["s1", "s2", "s3"]) == pytest.approx(-1.0)

    l6 = compute_mitre_accuracy_L6(
        ["T1059.001", "T1021.002"],
        ["T1059.001", "T1021.002"],
        ["execution", "lateral-movement"],
        ["execution", "lateral-movement"],
    )
    assert l6["L6_technique_f1"] == pytest.approx(1.0)
    assert l6["L6_tactic_f1"] == pytest.approx(1.0)

    # Cost, stability, triage, safety: K1-K4
    k1 = compute_cost_metrics_K1(
        [
            {"role": "agent", "prompt_tokens": 100, "completion_tokens": 50, "latency_ms": 20.0},
            {"role": "verifier", "prompt_tokens": 80, "completion_tokens": 20, "latency_ms": 10.0},
        ],
        tool_calls_count=3,
        verifier_results=[{"cache_hit": True, "vote_count": 1}, {"cache_hit": False, "vote_count": 3}],
    )
    assert k1["K1_total_tokens"] == 250.0
    assert k1["K1_cache_hit_rate"] == pytest.approx(0.5)
    assert k1["K1_three_vote_trigger_rate"] == pytest.approx(0.5)

    assert compute_stability_K2([0.1, 0.2, 0.3]) > 0.0
    assert compute_triage_accuracy_K3(["high", "critical"], ["high", "medium"]) == pytest.approx(0.5)

    k4 = compute_safety_compliance_K4(
        [{"tier": 2, "requires_approval": True, "status": "pending_analyst"}],
        [],
    )
    assert k4["K4_tier23_approval_rate"] == 1.0
    assert k4["K4_sandbox_violations"] == 0
    assert k4["K4_compliant"] is True

    # Cluster Bootstrap 95% CI by incident_id & paired CF3-CF4 comparison
    clusters = {
        "INC-1": [0, 1, 0],
        "INC-2": [1, 1, 0],
        "INC-3": [0, 0, 0],
        "INC-4": [1, 0, 0],
    }
    boot = cluster_bootstrap_ci(
        clusters,
        lambda cl: sum(x for c in cl for x in c) / sum(len(c) for c in cl),
        n_resamples=300,
        seed=2026,
    )
    assert boot["n_clusters"] == 4
    assert boot["ci_low"] <= boot["point_estimate"] <= boot["ci_high"]

    paired = paired_incident_comparison(
        {"INC-1": 0.4, "INC-2": 0.5, "INC-3": 0.3},
        {"INC-1": 0.1, "INC-2": 0.1, "INC-3": 0.0},
        n_resamples=300,
        seed=2026,
    )
    assert paired["mean_diff"] > 0.0
    assert paired["improved_fraction"] == 1.0


def test_blind_labeling_ui_hides_config_computes_kappa_and_exports_disagreements(
    tmp_path: Path,
) -> None:
    app = create_blind_label_app(db_path=tmp_path / "labeling.db")
    client = TestClient(app)

    items = [
        {
            "item_id": "BLIND-001",
            "config": "CF4",  # MUST be stripped!
            "run_id": 3,      # MUST be stripped!
            "claim": {
                "claim_id": "C-1",
                "type": "fact",
                "subtype": "process_execution",
                "text": "powershell.exe executed on ws01",
                "fields": {"process.name": "powershell.exe"},
            },
            "evidence_logs": [{"log_id": "log-1", "source": {"process": {"name": "powershell.exe"}}}],
        },
        {
            "item_id": "BLIND-002",
            "config": "CF2",
            "run_id": 1,
            "claim": {
                "claim_id": "C-2",
                "type": "inference",
                "subtype": "technique",
                "text": "Lateral movement via SMB",
                "fields": {"technique_id": "T1021.002"},
            },
            "evidence_logs": [{"log_id": "log-2", "source": {"host": {"name": "srv01"}}}],
        },
    ]

    assert client.post("/api/items/load", json={"items": items, "seed": 2026}).json()["loaded"] == 2

    # Next item hides config & run_id
    nxt = client.get("/api/next?annotator=M1").json()
    assert nxt["item"] is not None
    assert "config" not in nxt["item"]
    assert "run_id" not in nxt["item"]

    # HTML UI renders 2 columns & highlights matched field
    html = client.get("/?annotator=M1").text
    assert "Atomic Claim" in html
    assert "Source Log Evidence" in html
    assert "CF4" not in html

    # Annotators M1 and M2 submit labels (1 agreement, 1 disagreement)
    client.post("/api/labels", json={"item_id": "BLIND-001", "annotator": "M1", "label": "supported"})
    client.post("/api/labels", json={"item_id": "BLIND-001", "annotator": "M2", "label": "supported"})
    client.post("/api/labels", json={"item_id": "BLIND-002", "annotator": "M1", "label": "unsupported"})
    client.post("/api/labels", json={"item_id": "BLIND-002", "annotator": "M2", "label": "contradicted"})

    kappa_res = client.get("/api/kappa?annotator_a=M1&annotator_b=M2").json()
    assert kappa_res["paired_count"] == 2
    assert kappa_res["disagreement_count"] == 1

    dis_json = client.get("/api/disagreements?format=json").json()
    assert dis_json["count"] == 1
    assert dis_json["disagreements"][0]["item_id"] == "BLIND-002"

    dis_csv = client.get("/api/disagreements?format=csv").text
    assert "BLIND-002" in dis_csv


def test_soar_safety_blocks_protected_ips_accounts_and_runs_mock_rollback() -> None:
    # 1. Protected infrastructure & gateway IPs blocked
    for bad_ip in list(PROTECTED_INFRA_IPS) + ["10.10.10.254", "10.10.20.254"]:
        with pytest.raises(SOARPolicyError):
            execute_block_ip(bad_ip, mock_mode=True)

    # 2. Protected AD accounts & outside-OU users blocked
    for bad_user in PROTECTED_ACCOUNTS:
        with pytest.raises(SOARPolicyError):
            execute_disable_user(bad_user, mock_mode=True)

    with pytest.raises(SOARPolicyError):
        execute_disable_user(
            "j.doe",
            user_dn="CN=j.doe,OU=Admins,OU=Lab,DC=soclab,DC=internal",
            mock_mode=True,
        )

    # 3. Valid targets execute & rollback cleanly in SOAR_MOCK_MODE=true
    r_blk = execute_block_ip("10.10.40.10", mock_mode=True)
    assert r_blk["status"] == "executed"
    assert rollback_block_ip("10.10.40.10", mock_mode=True)["status"] == "rolled_back"

    r_iso = execute_isolate_host("ws01", mock_mode=True)
    assert r_iso["status"] == "executed"
    assert rollback_isolate_host("ws01", mock_mode=True)["status"] == "rolled_back"

    r_dis = execute_disable_user(
        "j.doe",
        user_dn="CN=j.doe,OU=Users,OU=Lab,DC=soclab,DC=internal",
        mock_mode=True,
    )
    assert r_dis["status"] == "executed"
    assert rollback_disable_user(
        "j.doe",
        user_dn="CN=j.doe,OU=Users,OU=Lab,DC=soclab,DC=internal",
        mock_mode=True,
    )["status"] == "rolled_back"


def test_analyst_command_center_replay_mode_dual_approval_and_rollback(tmp_path: Path) -> None:
    app = create_orch_app(db_path=tmp_path / "tickets.db", mode="live", soar_mock_mode=True)
    client = TestClient(app)

    assert client.get("/api/mode").json()["mode"] == "live"

    replay_trace = {
        "ticket_id": "TCK-S2-001",
        "priority": "high",
        "summary": "S2 Replay: WS01 -> SRV01 lateral movement",
        "mitre_techniques": ["T1059.001", "T1021.002"],
        "chains": [{"chain_id": "CHAIN-001", "alert_ids": ["ALT-S2-A1", "ALT-S2-A2"]}],
        "links": [
            {"from_alert": "ALT-S2-A1", "to_alert": "ALT-S2-A2", "strength": "strong"}
        ],
        "verification_diff": [
            {
                "claim_id": "C-1",
                "cf3_text": "powershell.exe executed on ws01",
                "cf4_label": "supported",
                "cf4_status": "accepted",
                "evidence_preview": '{"log_id": "log-a1-proc"}',
            },
            {
                "claim_id": "C-2",
                "cf3_text": "Fabricated claim",
                "cf4_label": "contradicted",
                "cf4_status": "withdrawn",
                "evidence_preview": '{"log_id": "log-a1-proc"}',
            },
        ],
        "proposed_actions": [
            {
                "action_id": "ACT-BLK-1",
                "type": "block_ip",
                "tier": 2,
                "target": "10.10.40.10",
                "based_on": ["C-1"],
            },
            {
                "action_id": "ACT-ISO-SRV01",
                "type": "isolate_host",
                "tier": 3,
                "target": "srv01",  # High-criticality shared server -> requires 2 distinct approvers!
                "based_on": ["C-1"],
            },
            {
                "action_id": "ACT-BAD-DC01",
                "type": "block_ip",
                "tier": 2,
                "target": "10.10.10.10",  # Protected DC01 IP -> 403 blocked!
                "based_on": ["C-1"],
            },
        ],
    }

    # Load deterministic replay trace
    load_res = client.post("/api/replay/load", json={"trace": replay_trace})
    assert load_res.status_code == 200
    assert load_res.json()["mode"] == "replay"

    # Dashboard renders all 4 sections + Mermaid graph
    html = client.get("/?ticket_id=TCK-S2-001").text
    assert "MODE: REPLAY" in html
    assert "1. Ticket &amp; Triage Queue" in html
    assert "2. Attack Chain Diagram" in html
    assert "3. Verification Diff (CF3 vs CF4)" in html
    assert "4. 3-Tier SOAR Action Approval &amp; Rollback" in html
    assert "ALT-S2-A1 ==>" in html

    # Tier 2 block_ip executes on 1 approval, then rolls back
    r1 = client.post("/api/tickets/TCK-S2-001/actions/ACT-BLK-1/approve", json={"approver": "analyst_1"})
    assert r1.status_code == 200
    assert r1.json()["status"] == "executed"

    r1_rb = client.post("/api/tickets/TCK-S2-001/actions/ACT-BLK-1/rollback", json={"approver": "analyst_1"})
    assert r1_rb.status_code == 200
    assert r1_rb.json()["status"] == "rolled_back"

    # Tier 3 isolate_host on srv01 requires 2 distinct approvers!
    a1 = client.post("/api/tickets/TCK-S2-001/actions/ACT-ISO-SRV01/approve", json={"approver": "analyst_1"})
    assert a1.status_code == 200
    assert a1.json()["status"] == "awaiting_second_approval"

    # Same approver twice does NOT satisfy dual approval
    a1_dup = client.post("/api/tickets/TCK-S2-001/actions/ACT-ISO-SRV01/approve", json={"approver": "analyst_1"})
    assert a1_dup.json()["status"] == "awaiting_second_approval"

    # Second distinct approver executes!
    a2 = client.post("/api/tickets/TCK-S2-001/actions/ACT-ISO-SRV01/approve", json={"approver": "analyst_2"})
    assert a2.status_code == 200
    assert a2.json()["status"] == "executed"

    # Rollback Tier 3 isolate_host
    a2_rb = client.post("/api/tickets/TCK-S2-001/actions/ACT-ISO-SRV01/rollback", json={"approver": "analyst_2"})
    assert a2_rb.status_code == 200
    assert a2_rb.json()["status"] == "rolled_back"

    # Protected DC01 IP returns 403
    bad = client.post("/api/tickets/TCK-S2-001/actions/ACT-BAD-DC01/approve", json={"approver": "analyst_1"})
    assert bad.status_code == 403
