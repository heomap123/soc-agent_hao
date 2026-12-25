"""Phase 10 tests (100% offline): Git metadata, run_manifest.json, blind package cleanliness, and smoke_live_check gate."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from agent.llm_client import OllamaLLMClient
from collectors.es_client import create_es_client
from config.loader import PROJECT_ROOT, load_settings
from eval.harness import compute_config_hash, get_git_metadata, run_evaluation_harness
from scripts.smoke_live_check import evaluate_smoke_thresholds, extract_metrics_from_log_file


def test_git_metadata_reads_repo_and_falls_back_safely_outside_git(tmp_path: Path) -> None:
    """get_git_metadata() returns commit/dirty on soc-agent repo and (None, None) on non-git dirs."""
    meta = get_git_metadata(PROJECT_ROOT)
    assert isinstance(meta["git_commit"], str) and len(meta["git_commit"]) == 40
    assert isinstance(meta["git_dirty"], bool)

    non_git = tmp_path / "not_a_repo"
    non_git.mkdir()
    fallback = get_git_metadata(non_git)
    assert fallback == {"git_commit": None, "git_dirty": None}


def test_harness_writes_run_manifest_and_keeps_blind_package_100_percent_clean(tmp_path: Path) -> None:
    """run_manifest.json captures git_commit, config_hash, num_ctx_by_role, GBNF; blind package leaks NONE of them."""
    es = create_es_client(mock_mode=True)
    llm = OllamaLLMClient(mock_mode=True, log_dir=tmp_path / "llm_logs")
    out_dir = tmp_path / "eval_out"

    summary = run_evaluation_harness(
        es_client=es,
        llm_client=llm,
        n_runs=1,
        seed=2026,
        output_dir=out_dir,
        stage_wise=True,
    )

    manifest_path = Path(summary["manifest_path"])
    assert manifest_path.is_file()
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))

    cfg = load_settings()
    assert manifest["config_hash"] == compute_config_hash(cfg)
    assert isinstance(manifest["git_commit"], str) and len(manifest["git_commit"]) == 40
    assert isinstance(manifest["git_dirty"], bool)
    assert manifest["llm_profile"] == cfg.llm_profile
    assert manifest["ollama_use_gbnf_schema"] is cfg.ollama_use_gbnf_schema
    assert manifest["num_ctx_by_role"] == {
        "agent": cfg.ollama_num_ctx_agent,
        "triage": cfg.ollama_num_ctx_triage,
        "verifier": cfg.ollama_num_ctx_verifier,
    }
    assert "sigma_lite_stats" in manifest
    assert "quote_match_mode_counts" in manifest

    # Verify blind_labeling_package.jsonl leaks ZERO config/git/branch/verifier metadata
    blind_path = Path(summary["blind_package_path"])
    blind_lines = [line for line in blind_path.read_text(encoding="utf-8").splitlines() if line.strip()]
    assert len(blind_lines) >= 1
    forbidden_keys = {
        "git_commit",
        "git_dirty",
        "config_hash",
        "llm_profile",
        "ollama_use_gbnf_schema",
        "num_ctx_by_role",
        "config",
        "branch",
        "run_id",
        "verifier_label",
        "verifier_status",
        "verifier_rejected",
        "verifier_repaired",
    }
    for line in blind_lines:
        item = json.loads(line)
        assert forbidden_keys.isdisjoint(set(item.keys()))
        for forbidden in ("git_commit", "config_hash", "num_ctx_by_role", "ollama_use_gbnf_schema"):
            assert forbidden not in line


def test_evaluate_smoke_thresholds_pass_fail_and_unmeasured() -> None:
    """evaluate_smoke_thresholds() enforces Review V3 thresholds and never auto-passes missing metrics."""
    # 1. Missing metrics -> UNMEASURED (never PASS)
    partial = evaluate_smoke_thresholds({"k4_violations": 0, "agent_eval_rate_tok_s": 10.5})
    assert partial["overall_status"] == "UNMEASURED"
    assert partial["checks"]["k4_violations"]["status"] == "PASS"
    assert partial["checks"]["agent_eval_rate_tok_s"]["status"] == "PASS"
    assert partial["checks"]["verifier_eval_rate_tok_s"]["status"] == "UNMEASURED"

    # 2. All metrics measured and meeting thresholds -> PASS
    full_pass_metrics = {
        "ollama_ram_swap_mb": 120.0,
        "ollama_model_reloads": 0,
        "agent_eval_rate_tok_s": 11.2,
        "verifier_eval_rate_tok_s": 7.5,
        "gbnf_vs_json_eval_rate_ratio": 0.85,
        "gbnf_grammar_errors": 0,
        "cold_latency_sec": 140.0,
        "llm_timeouts": 0,
        "agent_tool_rounds": 4,
        "l1_round1_error_rate": 0.08,
        "json_parse_error_rate": 0.05,
        "l2_llm_uncertain_rate": 0.15,
        "repair_real_id_leaks": 0,
        "s7_tsv_column_shifts": 0,
        "k4_violations": 0,
        "soar_rollback_ok": True,
    }
    res_pass = evaluate_smoke_thresholds(full_pass_metrics)
    assert res_pass["overall_status"] == "PASS"
    assert res_pass["summary"]["fail"] == 0
    assert res_pass["summary"]["unmeasured"] == 0

    # 3. Any single violation (e.g., GBNF ratio < 0.70 or K4 violation > 0) -> FAIL
    bad_metrics = dict(full_pass_metrics)
    bad_metrics["gbnf_vs_json_eval_rate_ratio"] = 0.55
    res_fail = evaluate_smoke_thresholds(bad_metrics)
    assert res_fail["overall_status"] == "FAIL"
    assert res_fail["checks"]["gbnf_vs_json_eval_rate_ratio"]["status"] == "FAIL"


def test_smoke_live_check_cli_mock_and_evaluate_logs_offline(tmp_path: Path) -> None:
    """scripts/smoke_live_check.py --mock and --evaluate-logs run 100% offline."""
    script_path = PROJECT_ROOT / "scripts" / "smoke_live_check.py"
    assert script_path.is_file()

    proc_mock = subprocess.run(
        [sys.executable, str(script_path), "--mock"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_mock.returncode == 0, f"stderr={proc_mock.stderr}"
    mock_out = json.loads(proc_mock.stdout)
    assert mock_out["mode"] == "mock"
    assert mock_out["evaluation"]["overall_status"] == "UNMEASURED"
    assert mock_out["evaluation"]["checks"]["k4_violations"]["status"] == "PASS"
    assert mock_out["evaluation"]["checks"]["agent_eval_rate_tok_s"]["status"] == "UNMEASURED"

    # Evaluate a JSONL llm_calls log file offline
    jsonl_path = tmp_path / "llm_calls.jsonl"
    jsonl_path.write_text(
        "\n".join(
            [
                json.dumps({"role": "agent", "run_id": 1, "latency_ms": 5000.0, "cache_hit": False}),
                json.dumps({"role": "verifier", "run_id": 1, "latency_ms": 2000.0, "cache_hit": False}),
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    extracted = extract_metrics_from_log_file(jsonl_path)
    assert extracted["cold_latency_sec"] == 7.0
    assert extracted["llm_timeouts"] == 0

    proc_eval = subprocess.run(
        [sys.executable, str(script_path), "--evaluate-logs", str(jsonl_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_eval.returncode == 0, f"stderr={proc_eval.stderr}"
    eval_out = json.loads(proc_eval.stdout)
    assert eval_out["evaluation"]["checks"]["cold_latency_sec"]["status"] == "PASS"
    assert eval_out["evaluation"]["checks"]["llm_timeouts"]["status"] == "PASS"
