"""Phase 09 tests (100% offline): Role-based num_ctx + escalation, same-model warning, GBNF toggle, artifact cache invalidation, K1 Cold/Warm + telemetry, bench_ollama_nuc."""

from __future__ import annotations

import json
import logging
import math
import sqlite3
import subprocess
import sys
import warnings
from pathlib import Path
from typing import Any

import httpx
import pytest

from agent.llm_client import OllamaLLMClient, _estimate_tokens
from agent.loop import (
    run_agent_investigation,
    run_cf2_baseline,
    run_repair_turn,
)
from collectors.alert_reader import AlertReader
from collectors.es_client import InMemoryESClient, create_es_client
from config.loader import PROJECT_ROOT, load_settings
from config.schemas import Claim, EvidenceRef, RepairMessage
from eval.metrics.chain_metrics import (
    compute_cost_metrics_K1,
    compute_quote_match_mode_counts,
    compute_sigma_lite_stats,
)
from tools.registry import ToolRegistry
from tools.sandbox import ToolSandbox, ToolSandboxError
from triage.report import generate_triage_report
from verify.cache import VerifierCache, compute_artifact_hash
from verify.l2_llm import VERIFIER_SYSTEM_PROMPT, verify_claim_l2_llm


def test_role_based_num_ctx_and_verifier_auto_escalation_via_mock_transport(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Agent=16384, Triage=16384, Verifier=8192 with conservative auto-escalation 8192 -> 16384 (>7000 est tok) & slow prefill warning (>3500)."""
    seen_payloads: list[dict[str, Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        seen_payloads.append(body)
        return httpx.Response(
            200,
            json={"message": {"content": '{"status": "ok"}'}, "prompt_eval_count": 20, "eval_count": 10},
        )

    monkeypatch.setenv("LLM_MOCK_MODE", "false")
    monkeypatch.setenv("LLM_PROFILE", "local")
    monkeypatch.delenv("OLLAMA_NUM_CTX", raising=False)
    monkeypatch.delenv("OLLAMA_NUM_CTX_AGENT", raising=False)
    monkeypatch.delenv("OLLAMA_NUM_CTX_TRIAGE", raising=False)
    monkeypatch.delenv("OLLAMA_NUM_CTX_VERIFIER", raising=False)

    with caplog.at_level(logging.WARNING, logger="agent.llm_client"):
        with OllamaLLMClient(log_dir=tmp_path / "logs", transport=httpx.MockTransport(handler)) as client:
            assert client.config_warnings == []
            client.chat(messages=[{"role": "user", "content": "agent short"}], role="agent")
            client.chat(messages=[{"role": "user", "content": "triage short"}], role="triage")
            client.chat(messages=[{"role": "user", "content": "verifier short"}], role="verifier")
            # Medium verifier prompt (~4300 est tok > 3500 slow-prefill warn, <= 7000 escalate) -> stays 8192 + warns
            client.chat(messages=[{"role": "user", "content": "x" * 6000}], role="verifier")
            # Large verifier prompt (~8600 est tok > 7000 escalate threshold) -> escalate 8192 -> 16384
            client.chat(messages=[{"role": "user", "content": "y" * 12000}], role="verifier")

    ctx_values = [p["options"]["num_ctx"] for p in seen_payloads]
    assert ctx_values == [16384, 16384, 8192, 8192, 16384]
    # Confirm runtime never injects dynamic options.num_thread
    assert all("num_thread" not in p["options"] for p in seen_payloads)
    assert any("3500" in rec.message for rec in caplog.records)

    logs = [
        json.loads(line)
        for line in (tmp_path / "logs" / "llm_calls.jsonl").read_text(encoding="utf-8").splitlines()
    ]
    assert [entry["num_ctx_used"] for entry in logs] == [16384, 16384, 8192, 8192, 16384]
    assert [entry["num_ctx_escalated"] for entry in logs] == [False, False, False, False, True]
    assert [entry["slow_prefill_warning"] for entry in logs] == [False, False, False, True, True]
    assert all(entry["use_gbnf_schema"] is True for entry in logs)


def test_same_model_triage_agent_num_ctx_mismatch_emits_warning(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Warn if triage shares the same Ollama model as agent but sets a different num_ctx (runner reload risk)."""
    monkeypatch.setenv("LLM_PROFILE", "local")
    monkeypatch.setenv("LOCAL_AGENT_MODEL", "qwen3.6:35b-a3b")
    monkeypatch.setenv("LOCAL_TRIAGE_MODEL", "qwen3.6:35b-a3b")
    monkeypatch.setenv("OLLAMA_NUM_CTX_AGENT", "16384")
    monkeypatch.setenv("OLLAMA_NUM_CTX_TRIAGE", "8192")

    with pytest.warns(UserWarning, match="runner reload"):
        client = OllamaLLMClient(mock_mode=True, log_dir=tmp_path / "logs")
    assert len(client.config_warnings) == 1
    assert "qwen3.6:35b-a3b" in client.config_warnings[0]

    # When aligned (16384 == 16384), no warning is emitted
    monkeypatch.setenv("OLLAMA_NUM_CTX_TRIAGE", "16384")
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        aligned = OllamaLLMClient(mock_mode=True, log_dir=tmp_path / "logs2")
    assert aligned.config_warnings == []
    assert len(caught) == 0


def test_gbnf_schema_toggle_controls_ollama_format_and_k1_log(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """ollama_use_gbnf_schema=False forces format='json' even when json_schema is supplied; True sends inlined schema."""
    captured_formats: list[Any] = []

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        captured_formats.append(body.get("format"))
        return httpx.Response(
            200,
            json={"message": {"content": '{"status": "ok"}'}, "prompt_eval_count": 10, "eval_count": 5},
        )

    monkeypatch.setenv("LLM_MOCK_MODE", "false")
    monkeypatch.setenv("LLM_PROFILE", "local")
    raw_schema = Claim.model_json_schema()

    with OllamaLLMClient(
        log_dir=tmp_path / "logs_on",
        use_gbnf_schema=True,
        transport=httpx.MockTransport(handler),
    ) as c_on:
        c_on.chat(messages=[{"role": "user", "content": "hi"}], json_schema=raw_schema, role="agent")

    with OllamaLLMClient(
        log_dir=tmp_path / "logs_off",
        use_gbnf_schema=False,
        transport=httpx.MockTransport(handler),
    ) as c_off:
        c_off.chat(messages=[{"role": "user", "content": "hi"}], json_schema=raw_schema, role="agent")

    assert isinstance(captured_formats[0], dict)
    assert "$defs" not in json.dumps(captured_formats[0])
    assert captured_formats[1] == "json"

    log_on = json.loads((tmp_path / "logs_on" / "llm_calls.jsonl").read_text(encoding="utf-8").splitlines()[0])
    log_off = json.loads((tmp_path / "logs_off" / "llm_calls.jsonl").read_text(encoding="utf-8").splitlines()[0])
    assert log_on["use_gbnf_schema"] is True
    assert log_off["use_gbnf_schema"] is False


def test_artifact_hashed_cache_scoped_mitre_prompt_provider_model_and_legacy_db_compat(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """F-04/EVO-13a: Editing T1059.001 misses ONLY T1059.001 (T1003.001 stays hit); changing prompt/model/GBNF misses; old DB stays compatible."""
    db_path = tmp_path / "verifier_cache.db"
    # Pre-populate a legacy-format verifier_cache.db row to confirm zero schema migration errors
    conn = sqlite3.connect(db_path)
    with conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS verifier_cache (
                cache_key TEXT PRIMARY KEY,
                result_json TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            "INSERT INTO verifier_cache (cache_key, result_json, created_at) VALUES (?, ?, ?)",
            ("legacy-key-000", '{"label": "supported"}', "2026-12-20T00:00:00Z"),
        )
    conn.close()

    doc_ps = {
        "_index": "winlogbeat-8.19.0",
        "_id": "log-ps-1",
        "_source": {"event": {"code": "1"}, "process": {"name": "powershell.exe"}},
    }
    doc_lsass = {
        "_index": "winlogbeat-8.19.0",
        "_id": "log-lsass-1",
        "_source": {"event": {"code": "10"}, "process": {"name": "lsass.exe"}},
    }
    claim_ps = Claim(
        claim_id="C-PS",
        evidence=[EvidenceRef(index="winlogbeat-8.19.0", log_id="log-ps-1", quotes={"process.name": "powershell.exe"})],
        fields={"technique_id": "T1059.001"},
        type="inference",
        subtype="technique",
        text="PowerShell execution",
    )
    claim_lsass = Claim(
        claim_id="C-LSASS",
        evidence=[EvidenceRef(index="winlogbeat-8.19.0", log_id="log-lsass-1", quotes={"process.name": "lsass.exe"})],
        fields={"technique_id": "T1003.001"},
        type="inference",
        subtype="technique",
        text="LSASS credential access",
    )

    mitre_state = {
        "T1059.001": {
            "found": True,
            "technique_id": "T1059.001",
            "name": "PowerShell",
            "required_observables": ["powershell.exe"],
            "negative_indicators": ["no powershell"],
        },
        "T1003.001": {
            "found": True,
            "technique_id": "T1003.001",
            "name": "LSASS Memory",
            "required_observables": ["lsass.exe"],
            "negative_indicators": ["benign"],
        },
    }
    monkeypatch.setattr("verify.l2_llm.lookup_attack", lambda *, technique_id: dict(mitre_state[technique_id]))

    class CountingLLM:
        def __init__(self, provider: str = "ollama", use_gbnf_schema: bool = True) -> None:
            self.provider = provider
            self.use_gbnf_schema = use_gbnf_schema
            self.calls = 0

        def chat(self, *args: Any, **kwargs: Any) -> dict[str, Any]:
            self.calls += 1
            return {
                "label": "supported",
                "confidence_level": "high",
                "reason": "verified",
                "actual_values": {},
            }

    cache = VerifierCache(db_path)
    try:
        llm = CountingLLM(provider="ollama", use_gbnf_schema=True)
        # Prime both entries
        r_ps_1 = verify_claim_l2_llm(claim_ps, [doc_ps], llm, cache=cache, verifier_model="gemma4:26b")
        r_ls_1 = verify_claim_l2_llm(claim_lsass, [doc_lsass], llm, cache=cache, verifier_model="gemma4:26b")
        assert r_ps_1["cache_hit"] is False and r_ls_1["cache_hit"] is False
        assert llm.calls == 2

        # Modify ONLY T1059.001 checklist -> T1059.001 MUST MISS, T1003.001 MUST HIT!
        mitre_state["T1059.001"]["required_observables"] = ["powershell.exe", "pwsh.exe"]
        r_ps_2 = verify_claim_l2_llm(claim_ps, [doc_ps], llm, cache=cache, verifier_model="gemma4:26b")
        r_ls_2 = verify_claim_l2_llm(claim_lsass, [doc_lsass], llm, cache=cache, verifier_model="gemma4:26b")
        assert r_ps_2["cache_hit"] is False
        assert r_ls_2["cache_hit"] is True
        assert llm.calls == 3

        # Changing model or GBNF toggle or provider invalidates T1003.001 cache
        r_model = verify_claim_l2_llm(claim_lsass, [doc_lsass], llm, cache=cache, verifier_model="gemma4:12b")
        assert r_model["cache_hit"] is False

        llm_no_gbnf = CountingLLM(provider="ollama", use_gbnf_schema=False)
        r_gbnf = verify_claim_l2_llm(claim_lsass, [doc_lsass], llm_no_gbnf, cache=cache, verifier_model="gemma4:26b")
        assert r_gbnf["cache_hit"] is False

        llm_gemini = CountingLLM(provider="gemini", use_gbnf_schema=True)
        r_prov = verify_claim_l2_llm(claim_lsass, [doc_lsass], llm_gemini, cache=cache, verifier_model="gemma4:26b")
        assert r_prov["cache_hit"] is False

        # Direct hash check for prompt content change
        h1 = compute_artifact_hash(
            prompt_ver="v1.0",
            verifier_prompt=VERIFIER_SYSTEM_PROMPT,
            provider="ollama",
            model="gemma4:26b",
            use_gbnf_schema=True,
            mitre_entry=mitre_state["T1003.001"],
        )
        h2 = compute_artifact_hash(
            prompt_ver="v1.0",
            verifier_prompt=VERIFIER_SYSTEM_PROMPT + " extra",
            provider="ollama",
            model="gemma4:26b",
            use_gbnf_schema=True,
            mitre_entry=mitre_state["T1003.001"],
        )
        assert h1 != h2
    finally:
        cache.close()


def test_k1_cold_vs_warm_latency_and_sigma_lite_and_quote_match_mode_telemetry() -> None:
    """K1 separates cold_run_latency_ms vs warm_cache_latency_ms and aggregates sigma_lite_stats & quote_match_mode_counts."""
    llm_logs = [
        {"role": "agent", "run_id": 1, "prompt_tokens": 100, "completion_tokens": 50, "latency_ms": 1000.0, "cache_hit": False},
        {"role": "verifier", "run_id": 1, "prompt_tokens": 80, "completion_tokens": 20, "latency_ms": 600.0, "cache_hit": False},
        {"role": "verifier", "run_id": 2, "prompt_tokens": 80, "completion_tokens": 20, "latency_ms": 10.0, "cache_hit": True},
        {"role": "verifier", "run_id": 3, "prompt_tokens": 80, "completion_tokens": 20, "latency_ms": 20.0, "cache_hit": True},
    ]
    claims = [
        {"subtype": "technique", "verification": {"L1": "pass", "method": "l2_sigma_lite", "label": "supported", "quote_match_mode": "raw"}},
        {"subtype": "technique", "verification": {"L1": "pass", "method": "l2_sigma_lite", "label": "contradicted", "quote_match_mode": "sanitized_projection"}},
        {"subtype": "technique", "verification": {"L1": "pass", "method": "l2_llm", "label": "supported", "quote_match_mode": "raw"}},
        {"subtype": "technique", "verification": {"L1": "fail", "method": "l1_structure", "label": "unsupported", "quote_match_mode": None}},
        {"subtype": "process_execution", "verification": {"L1": "pass", "method": "l2_rules", "label": "supported", "quote_match_mode": "raw"}},
    ]

    k1 = compute_cost_metrics_K1(llm_logs, tool_calls_count=3, claims=claims)
    assert k1["cold_run_latency_ms"] == 800.0
    assert k1["warm_cache_latency_ms"] == 15.0

    sig = k1["sigma_lite_stats"]
    assert sig == compute_sigma_lite_stats(claims)
    assert sig["technique_claims_total"] == 3  # excludes L1 fail
    assert sig["sigma_lite_handled"] == 2
    assert sig["sigma_lite_supported"] == 1
    assert sig["sigma_lite_contradicted"] == 1
    assert abs(sig["sigma_lite_coverage"] - (2 / 3)) < 1e-6
    assert abs(sig["sigma_lite_abstention_rate"] - (1 / 3)) < 1e-6

    qmodes = k1["quote_match_mode_counts"]
    assert qmodes == compute_quote_match_mode_counts(claims)
    assert qmodes == {"raw": 3, "sanitized_projection": 1, "none": 1}


def test_bench_ollama_nuc_reads_settings_defaults_and_supports_threads_and_compare_gbnf() -> None:
    """F-02: bench_ollama_nuc.py --dry-run uses settings.yaml (16384 / 4096) and supports --threads & --compare-gbnf."""
    script_path = PROJECT_ROOT / "scripts" / "bench_ollama_nuc.py"
    proc = subprocess.run(
        [sys.executable, str(script_path), "--dry-run", "--threads", "4,6,8,12", "--compare-gbnf"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"stderr={proc.stderr}"
    data = json.loads(proc.stdout)
    assert data["dry_run"] is True
    assert data["agent_num_ctx"] == 16384
    assert data["verifier_num_ctx"] == 8192
    assert data["num_ctx"] == 16384
    assert data["interleaved"]["agent"]["num_ctx"] == 16384
    assert data["interleaved"]["verifier"]["num_ctx"] == 8192
    assert [row["num_thread"] for row in data["thread_sweep"]] == [4, 6, 8, 12]
    assert data["format_comparison"]["enabled"] is True
    assert data["format_comparison"]["schema_checks"]["has_anyOf"] is True
    assert data["format_comparison"]["schema_checks"]["has_additionalProperties_false"] is True


def test_phase9_settings_contract_preserves_phase1_to_8_defaults() -> None:
    """Confirm new Phase 09 / M05 pre-live settings keys load cleanly while preserving frozen Phase 1-8 values."""
    cfg = load_settings()
    assert cfg.llm_timeout_sec == 600.0
    assert cfg.ollama_num_ctx == 16384
    assert cfg.ollama_num_ctx_agent == 16384
    assert cfg.ollama_num_ctx_triage == 16384
    assert cfg.ollama_num_ctx_verifier == 8192
    assert cfg.ollama_verifier_ctx_escalate_tokens == 7000
    assert cfg.ollama_num_predict_agent == 1536
    assert cfg.ollama_use_gbnf_schema is True


def test_estimate_tokens_uses_ceil_div_1_4_and_returns_int() -> None:
    """_estimate_tokens() must return int via math.ceil(len(text) / 1.4), never float."""
    sample = "a" * 8743
    est = _estimate_tokens(sample)
    assert type(est) is int
    assert est == math.ceil(8743 / 1.4)
    assert est == 6245
    assert type(_estimate_tokens("")) is int
    assert _estimate_tokens("") == 1


def test_llm_client_logs_read_timeout_and_http_400_then_reraises(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """ReadTimeout and HTTPStatusError (400) must be logged to llm_calls.jsonl before re-raising."""
    monkeypatch.setenv("LLM_MOCK_MODE", "false")
    monkeypatch.setenv("LLM_PROFILE", "local")

    def timeout_handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("simulated timeout", request=request)

    def bad_request_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            400,
            json={"error": "the prompt is longer than the context length currently available"},
            request=request,
        )

    log_dir = tmp_path / "err_logs"
    with OllamaLLMClient(log_dir=log_dir, transport=httpx.MockTransport(timeout_handler)) as c_to:
        with pytest.raises(httpx.ReadTimeout):
            c_to.chat(messages=[{"role": "user", "content": "slow prompt"}], role="agent")

    with OllamaLLMClient(log_dir=log_dir, transport=httpx.MockTransport(bad_request_handler)) as c_400:
        with pytest.raises(httpx.HTTPStatusError):
            c_400.chat(messages=[{"role": "user", "content": "too long prompt"}], role="verifier")

    entries = [
        json.loads(line)
        for line in (log_dir / "llm_calls.jsonl").read_text(encoding="utf-8").splitlines()
    ]
    assert len(entries) == 2

    assert entries[0]["status"] == "error"
    assert entries[0]["error_type"] == "ReadTimeout"
    assert entries[0]["completion_tokens"] == 0
    assert entries[0]["estimated_prompt_tokens"] >= 1
    assert entries[0]["latency_ms"] >= 0.0

    assert entries[1]["status"] == "error"
    assert entries[1]["error_type"] == "HTTPStatusError"
    assert entries[1]["http_status"] == 400
    assert "longer than the context length" in entries[1]["error_message"]


def test_runtime_call_sites_wire_inlined_json_schema_and_sandbox_still_blocks_extra_logon_params() -> None:
    """Step 3 Agent, Repair, CF2, L2-LLM Verifier, and Step 6 Triage pass inlined json_schema when ollama_use_gbnf_schema=True."""
    captured_schemas: list[tuple[str, dict[str, Any] | None]] = []

    class SchemaSpyLLM:
        use_gbnf_schema = True

        def chat(
            self,
            model: str | None = None,
            messages: list[dict[str, Any]] | None = None,
            temperature: float = 0.0,
            json_schema: dict[str, Any] | None = None,
            think: bool = False,
            role: str = "agent",
            cache_hit: bool = False,
            votes: int | None = None,
        ) -> dict[str, Any]:
            captured_schemas.append((role, json_schema))
            if role == "verifier":
                return {
                    "label": "supported",
                    "confidence_level": "high",
                    "reason": "ok",
                    "actual_values": {},
                }
            if role == "triage":
                return {"priority": "high", "summary": "ok", "recommended_actions": []}
            return {"status": "final", "claims": [], "revisions": {}, "summary": "ok"}

    es = create_es_client(mock_mode=True)
    alerts = AlertReader(es).read_alerts()
    chain_a = [a for a in alerts if a.alert_id.startswith("ALT-S2-A")]
    spy = SchemaSpyLLM()

    # 1. Step 3 Agent
    run_agent_investigation(chain_a, [], spy, ToolRegistry(es, sandbox=ToolSandbox()))
    # 2. Repair Turn
    dummy_claim = Claim(
        claim_id="C-1",
        evidence=[EvidenceRef(index="winlogbeat-8.19.0", log_id="log-a1-proc", quotes={"process.name": "powershell.exe"})],
        fields={"technique_id": "T1059.001"},
        type="inference",
        subtype="technique",
        text="PowerShell execution",
    )
    run_repair_turn(
        [dummy_claim],
        [RepairMessage(claim_id="C-1", label="unsupported", reason="fix", actual_values={}, allowed=["revise", "withdraw"])],
        spy,
        ToolRegistry(es, sandbox=ToolSandbox()),
    )
    # 3. CF2 Baseline
    run_cf2_baseline(chain_a, [], spy)
    # 4. L2-LLM Verifier
    doc = es.get("winlogbeat-8.19.0", "log-a1-proc")
    verify_claim_l2_llm(dummy_claim, [doc], spy, cache=VerifierCache(":memory:"))
    # 5. Step 6 Triage
    generate_triage_report([], [], spy, verify_enabled=False)

    assert len(captured_schemas) == 5
    for role_name, schema in captured_schemas:
        assert isinstance(schema, dict), f"Expected dict json_schema for {role_name}"
        dumped = json.dumps(schema)
        assert "$defs" not in dumped
        assert "$ref" not in dumped

    # Agent, Repair, CF2 schemas must enforce the 8 valid Claim.subtype values
    for idx in (0, 1, 2):
        dumped = json.dumps(captured_schemas[idx][1])
        assert "process_execution" in dumped
        assert "same_chain" in dumped
        assert "technique" in dumped

    # Verify ToolSandbox still strictly forbids start_utc/end_utc on get_logon_sessions (K4 unchanged)
    sb = ToolSandbox()
    with pytest.raises(ToolSandboxError):
        sb.validate_call(
            "get_logon_sessions",
            {"host": "srv01", "logon_id": "0x9f8e7", "start_utc": "2026-12-24T08:00:00Z"},
        )
