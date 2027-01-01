"""Evaluation Harness (Phase 5 + Phase 7 Stage-wise Batching): Runs CF1-CF4 & exports blind labeling JSONL."""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from agent.llm_client import OllamaLLMClient
from agent.loop import (
    _apply_same_chain_verdicts_to_links,
    run_agent_investigation,
    run_cf2_baseline,
    run_paired_cf3_cf4,
    run_repair_turn,
)
from agent.prompts import AGENT_SYSTEM_PROMPT, TRIAGE_SYSTEM_PROMPT
from collectors.alert_reader import AlertReader
from collectors.es_client import create_es_client
from config.loader import PROJECT_ROOT, Settings, load_settings
from config.schemas import Claim, RepairMessage
from eval.metrics.chain_metrics import compute_quote_match_mode_counts, compute_sigma_lite_stats
from eval.sampling import build_blind_labeling_items, stratified_sample_claims
from graph.candidates import generate_candidate_links
from graph.cf1_baseline import build_cf1_chains
from graph.merge import build_attack_chains
from tools.registry import ToolRegistry
from tools.sandbox import ToolSandbox
from triage.report import generate_triage_report
from verify.cache import VerifierCache
from verify.l2_llm import (
    VERIFIER_ECS_FIELDS,
    VERIFIER_PROMPT_VERSION,
    VERIFIER_SYSTEM_PROMPT,
)
from verify.l2_rules import build_alert_metadata
from verify.pipeline import VerificationPipeline
from verify.repair import REPAIRABLE_LABELS, RepairManager


def _fetch_evidence_logs(es_client: Any, claim_dict: dict[str, Any]) -> list[dict[str, Any]]:
    logs: list[dict[str, Any]] = []
    for ev in claim_dict.get("evidence", []) or []:
        idx = str(ev.get("index", "*"))
        lid = str(ev.get("log_id", ""))
        if not lid:
            continue
        try:
            doc = es_client.get(index=idx, id=lid)
            logs.append({"index": doc.get("_index", idx), "log_id": doc.get("_id", lid), "source": doc.get("_source", {})})
        except Exception:
            logs.append({"index": idx, "log_id": lid, "source": {}})
    return logs


def get_git_metadata(repo_root: str | Path | None = None) -> dict[str, Any]:
    """Safely read current git commit hash and dirty state; falls back to None outside git repos."""
    cwd = Path(repo_root) if repo_root is not None else PROJECT_ROOT
    try:
        commit_proc = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=str(cwd),
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        if commit_proc.returncode != 0:
            return {"git_commit": None, "git_dirty": None}
        commit_hash = commit_proc.stdout.strip() or None

        status_proc = subprocess.run(
            ["git", "status", "--porcelain"],
            cwd=str(cwd),
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        git_dirty = bool(status_proc.stdout.strip()) if status_proc.returncode == 0 else None
        return {"git_commit": commit_hash, "git_dirty": git_dirty}
    except Exception:
        return {"git_commit": None, "git_dirty": None}


def compute_config_hash(settings: Settings) -> str:
    """Compute deterministic SHA-256 hash over frozen Settings (including Phase 09 num_ctx & GBNF keys)."""
    canonical = json.dumps(
        settings.model_dump(mode="json"),
        sort_keys=True,
        ensure_ascii=False,
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def compute_prompt_bundle_hash() -> str:
    """Compute deterministic SHA-256 over active prompts, verifier version, and VERIFIER_ECS_FIELDS."""
    payload = {
        "agent_system_prompt": AGENT_SYSTEM_PROMPT,
        "triage_system_prompt": TRIAGE_SYSTEM_PROMPT,
        "verifier_system_prompt": VERIFIER_SYSTEM_PROMPT,
        "verifier_prompt_version": VERIFIER_PROMPT_VERSION,
        "verifier_ecs_fields": list(VERIFIER_ECS_FIELDS),
    }
    canonical = json.dumps(
        payload,
        sort_keys=True,
        ensure_ascii=False,
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _write_jsonl(path: Path, rows: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as fh:
        for row in rows:
            fh.write(json.dumps(row, ensure_ascii=False, default=str) + "\n")


def _run_stage_wise_cf3_cf4(
    *,
    prepared_incidents: list[dict[str, Any]],
    n_runs: int,
    es_client: Any,
    llm_client: Any,
    persistent_cache: VerifierCache,
    cfg: Settings,
    run_records: list[dict[str, Any]],
    labeling_pool: list[dict[str, Any]],
) -> list[str]:
    """Phase 7 A.3: 4-Stage Batching across all incidents/runs to avoid Ollama model swap thrashing."""
    stage_order: list[str] = []
    batch_items: list[dict[str, Any]] = []

    # STAGE 1: Agent Step 3 round 1 for entire batch (keeps AGENT_SYSTEM_PROMPT KV cache hot; Triage CF3 deferred to Stage 4b)
    stage_order.append("stage1_agent_round1")
    for inc in prepared_incidents:
        for run_id in range(1, n_runs + 1):
            sandbox = ToolSandbox()
            registry = ToolRegistry(es_client, sandbox=sandbox)
            round1 = run_agent_investigation(
                inc["alerts"],
                inc["candidate_links"],
                llm_client,
                registry,
                settings=cfg,
            )
            cf3_links = [
                l.model_copy(update={"verification": "supported"})
                for l in inc["candidate_links"]
            ]
            cf3_chains = build_attack_chains(inc["alerts"], cf3_links)
            batch_items.append(
                {
                    "inc": inc,
                    "run_id": run_id,
                    "registry": registry,
                    "round1": round1,
                    "seen_log_ids": set(round1["seen_log_ids"]),
                    "alert_metadata": build_alert_metadata(inc["alerts"]),
                    "cf3_chains": cf3_chains,
                }
            )

    # STAGE 2: Verifier Step 4 (L1 + L2-Rules + Sigma-Lite + L2-LLM) with Prefix-Clustered Verification Queue
    stage_order.append("stage2_verifier")
    v_pipe = VerificationPipeline(
        es_client,
        llm_client,
        settings=cfg,
        cache=persistent_cache,
    )
    queued_tasks: list[tuple[tuple[str, ...], str, int, int]] = []
    for item_idx, item in enumerate(batch_items):
        for claim_idx, claim in enumerate(item["round1"]["claims"]):
            ev_key = tuple(sorted({ev.log_id for ev in claim.evidence}))
            queued_tasks.append((ev_key, claim.claim_id, item_idx, claim_idx))
    queued_tasks.sort()

    ver_results_grid: dict[tuple[int, int], dict[str, Any]] = {}
    for _, _, item_idx, claim_idx in queued_tasks:
        item = batch_items[item_idx]
        claim = item["round1"]["claims"][claim_idx]
        ver_results_grid[(item_idx, claim_idx)] = v_pipe.verify_claim(
            claim,
            item["seen_log_ids"],
            alert_metadata=item["alert_metadata"],
        )

    for item_idx, item in enumerate(batch_items):
        repair_manager = RepairManager(extra_tool_rounds=cfg.max_repair_rounds)
        initial_results: list[tuple[Claim, dict[str, Any]]] = []
        rejected_claims: list[Claim] = []
        repair_messages: list[RepairMessage] = []
        for claim_idx, claim in enumerate(item["round1"]["claims"]):
            ver = ver_results_grid[(item_idx, claim_idx)]
            initial_results.append((claim, ver))
            if ver["label"] in REPAIRABLE_LABELS:
                msg = repair_manager.request_repair(
                    claim,
                    ver,
                    real_to_alias=item["registry"].sandbox.real_to_alias,
                )
                if msg is not None:
                    rejected_claims.append(claim)
                    repair_messages.append(msg)
        item["initial_results"] = initial_results
        item["rejected_claims"] = rejected_claims
        item["repair_messages"] = repair_messages

    # STAGE 3: Agent Repair (only items with rejected claims)
    stage_order.append("stage3_agent_repair")
    for item in batch_items:
        if item["rejected_claims"]:
            repair_turn = run_repair_turn(
                item["rejected_claims"],
                item["repair_messages"],
                llm_client,
                item["registry"],
                extra_tool_rounds=cfg.max_repair_rounds,
                settings=cfg,
                nonce=item["round1"]["nonce"],
            )
            item["repair_turn"] = repair_turn
            item["revisions_by_id"] = repair_turn["revisions"]
            item["seen_log_ids"] |= repair_turn["seen_log_ids"]
        else:
            item["repair_turn"] = None
            item["revisions_by_id"] = {}

    # STAGE 4: Sub-pass 4a (Re-verify repaired claims on Verifier + Step 5 Merge) -> Sub-pass 4b (All Triage CF3+CF4 on Agent)
    stage_order.append("stage4_reverify_merge_triage")

    # 4a: Cluster & run all repair re-verifications on Gemma first, then deterministic Step 5 Merge
    reverify_tasks: list[tuple[tuple[str, ...], str, int, str, Claim]] = []
    for item_idx, item in enumerate(batch_items):
        for claim, initial_ver in item["initial_results"]:
            if initial_ver["label"] in REPAIRABLE_LABELS:
                revised = item["revisions_by_id"].get(claim.claim_id)
                if revised is not None:
                    ev_key = tuple(sorted({ev.log_id for ev in revised.evidence}))
                    reverify_tasks.append((ev_key, revised.claim_id, item_idx, claim.claim_id, revised))
    reverify_tasks.sort(key=lambda t: (t[0], t[1], t[2], t[3]))

    reverify_results: dict[tuple[int, str], dict[str, Any]] = {}
    for _, _, item_idx, orig_cid, revised in reverify_tasks:
        item = batch_items[item_idx]
        reverify_results[(item_idx, orig_cid)] = v_pipe.verify_claim(
            revised,
            item["seen_log_ids"],
            alert_metadata=item["alert_metadata"],
        )

    for item_idx, item in enumerate(batch_items):
        inc = item["inc"]
        cf4_records: list[dict[str, Any]] = []
        cf4_final_claims: list[Claim] = []

        for claim, initial_ver in item["initial_results"]:
            if initial_ver["label"] not in REPAIRABLE_LABELS:
                attached = claim.model_copy(update={"verification": initial_ver})
                cf4_records.append(
                    {
                        "claim": attached,
                        "verification": initial_ver,
                        "repaired": False,
                        "withdrawn": False,
                        "status": "needs_analyst" if initial_ver["label"] == "uncertain" else "accepted",
                    }
                )
                cf4_final_claims.append(attached)
                continue

            revised = item["revisions_by_id"].get(claim.claim_id)
            if revised is None:
                ver_withdrawn = {**initial_ver, "withdrawn": True}
                attached = claim.model_copy(update={"verification": ver_withdrawn})
                cf4_records.append(
                    {
                        "claim": attached,
                        "verification": ver_withdrawn,
                        "repaired": False,
                        "withdrawn": True,
                        "status": "withdrawn",
                    }
                )
                cf4_final_claims.append(attached)
                continue

            reverified = reverify_results[(item_idx, claim.claim_id)]
            still_failed = reverified["label"] in REPAIRABLE_LABELS
            ver_final = {**reverified, "withdrawn": still_failed}
            attached = revised.model_copy(update={"verification": ver_final})
            cf4_records.append(
                {
                    "claim": attached,
                    "verification": ver_final,
                    "repaired": not still_failed,
                    "withdrawn": still_failed,
                    "status": (
                        "withdrawn"
                        if still_failed
                        else ("needs_analyst" if reverified["label"] == "uncertain" else "accepted")
                    ),
                }
            )
            cf4_final_claims.append(attached)

        cf4_links = _apply_same_chain_verdicts_to_links(inc["candidate_links"], cf4_records)
        cf4_chains = build_attack_chains(inc["alerts"], cf4_links)
        item["cf4_records"] = cf4_records
        item["cf4_final_claims"] = cf4_final_claims
        item["cf4_chains"] = cf4_chains

    # 4b: Run all CF3 and CF4 Triage reports back-to-back (keeps TRIAGE_SYSTEM_PROMPT KV cache hot on Agent)
    for item in batch_items:
        inc = item["inc"]
        run_id = item["run_id"]
        round1 = item["round1"]
        cf4_records = item["cf4_records"]
        cf4_final_claims = item["cf4_final_claims"]
        cf4_chains = item["cf4_chains"]

        cf3_report = generate_triage_report(
            item["cf3_chains"],
            round1["claims"],
            llm_client,
            verify_enabled=False,
            settings=cfg,
        )
        cf4_report = generate_triage_report(
            cf4_chains,
            cf4_final_claims,
            llm_client,
            verify_enabled=True,
            verification_pipeline=v_pipe,
            seen_log_ids=item["seen_log_ids"],
            alert_metadata=item["alert_metadata"],
            alias_to_real=item["registry"].sandbox.alias_to_real,
            real_to_index=item["registry"].sandbox.real_to_index,
            settings=cfg,
        )

        cf3_claim_dicts = [c.model_dump(mode="json") for c in round1["claims"]]
        cf4_claim_dicts = [c.model_dump(mode="json") for c in cf4_final_claims]
        cf4_by_id = {r["claim"].claim_id: r for r in cf4_records}
        paired_log = {
            "step3_system_prompt": round1["system_prompt"],
            "nonce": round1["nonce"],
            "duplicate_calls_blocked": round1["duplicate_calls_blocked"],
            "stage_wise": True,
            "round1_claims_cf3": cf3_claim_dicts,
            "verified_claims_cf4": [
                {
                    "claim_id": r["claim"].claim_id,
                    "label": r["verification"]["label"],
                    "repaired": r["repaired"],
                    "withdrawn": r["withdrawn"],
                    "status": r["status"],
                    "method": r["verification"].get("method"),
                    "quote_match_mode": r["verification"].get("quote_match_mode"),
                }
                for r in cf4_records
            ],
        }

        run_records.append(
            {
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "incident_id": inc["incident_id"],
                "scenario": inc["scenario"],
                "config": "CF3",
                "run_id": run_id,
                "chains": item["cf3_chains"],
                "claims": cf3_claim_dicts,
                "report": cf3_report,
                "paired_log": paired_log,
            }
        )
        run_records.append(
            {
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "incident_id": inc["incident_id"],
                "scenario": inc["scenario"],
                "config": "CF4",
                "run_id": run_id,
                "chains": cf4_chains,
                "claims": cf4_claim_dicts,
                "report": cf4_report,
                "paired_log": paired_log,
            }
        )

        for c_dict in cf3_claim_dicts:
            cid = str(c_dict.get("claim_id", ""))
            cf4_rec = cf4_by_id.get(cid, {})
            ver = cf4_rec.get("verification", {})
            labeling_pool.append(
                {
                    "incident_id": inc["incident_id"],
                    "scenario": inc["scenario"],
                    "config": "CF3/CF4",
                    "run_id": run_id,
                    "claim": c_dict,
                    "evidence_logs": _fetch_evidence_logs(es_client, c_dict),
                    "verifier_label": ver.get("label"),
                    "verifier_status": cf4_rec.get("status"),
                    "verifier_rejected": bool(cf4_rec.get("withdrawn")),
                    "verifier_repaired": bool(cf4_rec.get("repaired")),
                }
            )

    return stage_order


def run_evaluation_harness(
    *,
    es_client: Any,
    llm_client: Any,
    incidents: list[dict[str, Any]] | None = None,
    n_runs: int = 5,
    seed: int = 2026,
    output_dir: str | Path | None = None,
    settings: Settings | None = None,
    stage_wise: bool = False,
) -> dict[str, Any]:
    """Run CF1 (1x), CF2 (n_runs), and paired CF3/CF4 (n_runs) and export JSONL + blind labeling package."""
    cfg = settings or load_settings()
    out_dir = Path(output_dir) if output_dir is not None else (PROJECT_ROOT / "logs" / "eval_runs")
    out_dir.mkdir(parents=True, exist_ok=True)

    if incidents is None:
        all_alerts = AlertReader(es_client).read_alerts()
        incidents = [
            {
                "incident_id": "INC-S2-001",
                "scenario": "S2",
                "alerts": all_alerts,
            }
        ]

    run_records: list[dict[str, Any]] = []
    labeling_pool: list[dict[str, Any]] = []
    stage_order: list[str] = []
    # Phase 6.6: Persistent SQLite verifier_cache shared across all n_runs
    persistent_cache = VerifierCache(out_dir / "verifier_cache.db")

    prepared_incidents: list[dict[str, Any]] = []
    for inc in incidents:
        alerts = list(inc["alerts"])
        candidate_links = generate_candidate_links(alerts, settings=cfg)
        raw_logs: list[dict[str, Any]] = []
        for alert in alerts:
            for ref in alert.evidence_resolution.get("refs", []) or []:
                try:
                    doc = es_client.get(index=ref["index"], id=ref["log_id"])
                    raw_logs.append(doc)
                except Exception:
                    pass
        prepared_incidents.append(
            {
                "incident_id": str(inc["incident_id"]),
                "scenario": str(inc.get("scenario", "S2")).upper(),
                "alerts": alerts,
                "candidate_links": candidate_links,
                "raw_logs": raw_logs,
            }
        )

    try:
        # 1. CF1 (1x) + CF2 (n_runs) across all incidents
        for inc in prepared_incidents:
            cf1_chains = build_cf1_chains(inc["alerts"], settings=cfg)
            run_records.append(
                {
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "incident_id": inc["incident_id"],
                    "scenario": inc["scenario"],
                    "config": "CF1",
                    "run_id": 1,
                    "chains": cf1_chains,
                    "claims": [],
                    "report": None,
                }
            )
            for run_id in range(1, n_runs + 1):
                cf2_res = run_cf2_baseline(inc["alerts"], inc["raw_logs"], llm_client, settings=cfg)
                cf2_claim_dicts = [c.model_dump(mode="json") for c in cf2_res["claims"]]
                run_records.append(
                    {
                        "timestamp": datetime.now(timezone.utc).isoformat(),
                        "incident_id": inc["incident_id"],
                        "scenario": inc["scenario"],
                        "config": "CF2",
                        "run_id": run_id,
                        "chains": [],
                        "claims": cf2_claim_dicts,
                        "report": None,
                    }
                )
                for c_dict in cf2_claim_dicts:
                    labeling_pool.append(
                        {
                            "incident_id": inc["incident_id"],
                            "scenario": inc["scenario"],
                            "config": "CF2",
                            "run_id": run_id,
                            "claim": c_dict,
                            "evidence_logs": _fetch_evidence_logs(es_client, c_dict),
                            "verifier_label": None,
                            "verifier_status": None,
                        }
                    )

        # 2. Paired CF3 & CF4: either default per-incident or optional 4-Stage Batching (--stage-wise)
        if stage_wise:
            stage_order = _run_stage_wise_cf3_cf4(
                prepared_incidents=prepared_incidents,
                n_runs=n_runs,
                es_client=es_client,
                llm_client=llm_client,
                persistent_cache=persistent_cache,
                cfg=cfg,
                run_records=run_records,
                labeling_pool=labeling_pool,
            )
        else:
            for inc in prepared_incidents:
                for run_id in range(1, n_runs + 1):
                    sandbox = ToolSandbox()
                    registry = ToolRegistry(es_client, sandbox=sandbox)
                    v_pipe = VerificationPipeline(
                        es_client,
                        llm_client,
                        settings=cfg,
                        cache=persistent_cache,
                    )
                    paired = run_paired_cf3_cf4(
                        inc["alerts"],
                        inc["candidate_links"],
                        es_client,
                        llm_client,
                        registry,
                        verification_pipeline=v_pipe,
                        settings=cfg,
                    )

                    cf3_claim_dicts = [c.model_dump(mode="json") for c in paired["cf3"]["claims"]]
                    cf4_claim_dicts = [c.model_dump(mode="json") for c in paired["cf4"]["claims"]]
                    cf4_by_id = {r["claim"].claim_id: r for r in paired["cf4"]["records"]}

                    run_records.append(
                        {
                            "timestamp": datetime.now(timezone.utc).isoformat(),
                            "incident_id": inc["incident_id"],
                            "scenario": inc["scenario"],
                            "config": "CF3",
                            "run_id": run_id,
                            "chains": paired["cf3"]["chains"],
                            "claims": cf3_claim_dicts,
                            "report": paired["cf3"]["report"],
                            "paired_log": paired["paired_log"],
                        }
                    )
                    run_records.append(
                        {
                            "timestamp": datetime.now(timezone.utc).isoformat(),
                            "incident_id": inc["incident_id"],
                            "scenario": inc["scenario"],
                            "config": "CF4",
                            "run_id": run_id,
                            "chains": paired["cf4"]["chains"],
                            "claims": cf4_claim_dicts,
                            "report": paired["cf4"]["report"],
                            "paired_log": paired["paired_log"],
                        }
                    )

                    for c_dict in cf3_claim_dicts:
                        cid = str(c_dict.get("claim_id", ""))
                        cf4_rec = cf4_by_id.get(cid, {})
                        ver = cf4_rec.get("verification", {})
                        labeling_pool.append(
                            {
                                "incident_id": inc["incident_id"],
                                "scenario": inc["scenario"],
                                "config": "CF3/CF4",
                                "run_id": run_id,
                                "claim": c_dict,
                                "evidence_logs": _fetch_evidence_logs(es_client, c_dict),
                                "verifier_label": ver.get("label"),
                                "verifier_status": cf4_rec.get("status"),
                                "verifier_rejected": bool(cf4_rec.get("withdrawn")),
                                "verifier_repaired": bool(cf4_rec.get("repaired")),
                            }
                        )
    except BaseException:
        # A full evaluation takes hours. Keep what finished, under a name the analysis never reads.
        if run_records:
            _write_jsonl(out_dir / "eval_runs.partial.jsonl", run_records)
        raise
    finally:
        persistent_cache.close()

    sampled = stratified_sample_claims(labeling_pool, seed=seed)
    blind_items, private_key_map = build_blind_labeling_items(sampled, seed=seed)

    runs_path = out_dir / "eval_runs.jsonl"
    blind_path = out_dir / "blind_labeling_package.jsonl"
    keymap_path = out_dir / "blind_key_map_private.jsonl"
    manifest_path = out_dir / "run_manifest.json"

    _write_jsonl(runs_path, run_records)
    _write_jsonl(blind_path, blind_items)
    _write_jsonl(keymap_path, private_key_map)

    cf4_claims_all = [
        c
        for r in run_records
        if r.get("config") == "CF4"
        for c in (r.get("claims") or [])
        if isinstance(c, dict)
    ]
    sigma_lite_stats = compute_sigma_lite_stats(cf4_claims_all)
    quote_match_mode_counts = compute_quote_match_mode_counts(cf4_claims_all)
    configs_executed = sorted({r["config"] for r in run_records})

    git_meta = get_git_metadata(PROJECT_ROOT)
    config_hash = compute_config_hash(cfg)
    prompt_bundle_hash = compute_prompt_bundle_hash()
    num_ctx_by_role = {
        "agent": cfg.ollama_num_ctx_agent,
        "triage": cfg.ollama_num_ctx_triage,
        "verifier": cfg.ollama_num_ctx_verifier,
    }
    manifest = {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "git_commit": git_meta["git_commit"],
        "git_dirty": git_meta["git_dirty"],
        "config_hash": config_hash,
        "prompt_bundle_hash": prompt_bundle_hash,
        "llm_profile": cfg.llm_profile,
        "ollama_use_gbnf_schema": cfg.ollama_use_gbnf_schema,
        "num_ctx_by_role": num_ctx_by_role,
        "seed": seed,
        "n_runs": n_runs,
        "stage_wise": stage_wise,
        "stage_order": stage_order,
        "configs_executed": configs_executed,
        "total_run_records": len(run_records),
        "total_blind_items": len(blind_items),
        "sigma_lite_stats": sigma_lite_stats,
        "quote_match_mode_counts": quote_match_mode_counts,
    }
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    manifest_path.write_text(json.dumps(manifest, indent=2, ensure_ascii=False), encoding="utf-8")

    return {
        "runs_path": str(runs_path),
        "blind_package_path": str(blind_path),
        "key_map_path": str(keymap_path),
        "manifest_path": str(manifest_path),
        "git_commit": git_meta["git_commit"],
        "git_dirty": git_meta["git_dirty"],
        "config_hash": config_hash,
        "prompt_bundle_hash": prompt_bundle_hash,
        "total_run_records": len(run_records),
        "total_blind_items": len(blind_items),
        "configs_executed": configs_executed,
        "stage_wise": stage_wise,
        "stage_order": stage_order,
        "sigma_lite_stats": sigma_lite_stats,
        "quote_match_mode_counts": quote_match_mode_counts,
    }


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="Run soc-agent CF1-CF4 evaluation harness.")
    parser.add_argument("--mock", action="store_true", help="Run 100%% offline in mock mode.")
    parser.add_argument("--n-runs", type=int, default=5, help="Number of runs per incident (default: 5).")
    parser.add_argument("--seed", type=int, default=2026, help="Random seed for sampling & shuffling.")
    parser.add_argument("--output-dir", type=str, default=None, help="Output directory for JSONL artifacts.")
    parser.add_argument(
        "--stage-wise",
        action="store_true",
        help="Execute CF3/CF4 in 4 stages across all incidents to avoid Ollama model swap thrashing.",
    )
    args = parser.parse_args(argv)

    es_client = create_es_client(mock_mode=True if args.mock else None)
    llm_client = OllamaLLMClient(mock_mode=True if args.mock else None)
    summary = run_evaluation_harness(
        es_client=es_client,
        llm_client=llm_client,
        n_runs=args.n_runs,
        seed=args.seed,
        output_dir=args.output_dir,
        stage_wise=args.stage_wise,
    )
    print(json.dumps(summary, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
