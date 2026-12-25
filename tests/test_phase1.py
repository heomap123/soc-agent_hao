"""Phase 1 unit tests: config, Pydantic v2 schemas, and OllamaLLMClient (100% offline)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx
import pytest
from pydantic import ValidationError

from agent.llm_client import OllamaLLMClient
from config.loader import PROJECT_ROOT, load_dotenv, load_settings
from config.schemas import (
    ActionProposal,
    CandidateLink,
    Claim,
    EvidenceRef,
    NormalizedAlert,
    RepairMessage,
)

FIXTURE_PATH = Path(__file__).parent / "fixtures" / "phase1_samples.json"


@pytest.fixture(scope="module")
def samples() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def test_project_skeleton_and_config_files_exist() -> None:
    expected_dirs = [
        "config",
        "collectors",
        "graph",
        "tools",
        "agent",
        "verify",
        "triage",
        "eval",
        "orch",
        "tests",
    ]
    for dirname in expected_dirs:
        assert (PROJECT_ROOT / dirname).is_dir(), f"Missing directory: {dirname}"

    assert (PROJECT_ROOT / ".env.example").is_file()
    assert (PROJECT_ROOT / "requirements.txt").is_file()
    assert (PROJECT_ROOT / "config" / "settings.yaml").is_file()


def test_settings_yaml_frozen_parameters() -> None:
    settings = load_settings()
    assert settings.t_login_minutes == 5
    assert settings.t_chain_minutes == 60
    assert settings.delta_clock_seconds == 2
    assert settings.max_tool_rounds == 8
    assert settings.max_repair_rounds == 2
    assert settings.max_rows_per_tool == 50
    assert settings.agent_temperature == 0.3
    assert settings.verifier_temp_primary == 0.0
    assert settings.verifier_temp_vote == 0.2
    assert settings.shared_hosts == ["srv01", "dc01"]
    assert settings.protected_accounts == [
        "administrator",
        "adm.it",
        "krbtgt",
        "guest",
        "svc_soar",
        "svc_sql",
        "svc_backup",
    ]


def test_dotenv_loader_does_not_override_existing_env(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    env_file = tmp_path / ".env"
    env_file.write_text(
        "OLLAMA_BASE_URL=http://127.0.0.1:11434\nLLM_MOCK_MODE=true\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("LLM_MOCK_MODE", "false")
    monkeypatch.delenv("OLLAMA_BASE_URL", raising=False)

    loaded = load_dotenv(env_path=env_file, override=False)
    assert loaded["OLLAMA_BASE_URL"] == "http://127.0.0.1:11434"
    assert loaded["LLM_MOCK_MODE"] == "true"
    assert os_getenv("LLM_MOCK_MODE") == "false"
    assert os_getenv("OLLAMA_BASE_URL") == "http://127.0.0.1:11434"


def os_getenv(key: str) -> str | None:
    import os

    return os.getenv(key)


def test_schemas_validate_valid_payloads(samples: dict[str, Any]) -> None:
    ev = EvidenceRef.model_validate(samples["evidence_ref"])
    assert ev.log_id == "evt-2026-0001"

    claim = Claim.model_validate(samples["claim"])
    assert claim.type == "fact"
    assert claim.subtype == "process_execution"
    assert claim.verification == {}

    link = CandidateLink.model_validate(samples["candidate_link"])
    assert link.strength == "strong"
    assert link.verification == "pending"

    alert = NormalizedAlert.model_validate(samples["normalized_alert"])
    assert alert.rule_type == "query"
    assert alert.timestamp_utc.year == 2026

    repair = RepairMessage.model_validate(samples["repair_message"])
    assert repair.extra_tool_rounds == 2

    action = ActionProposal.model_validate(samples["action_proposal"])
    assert action.requires_approval is True
    assert action.status == "pending_analyst"


def test_schemas_reject_invalid_values(samples: dict[str, Any]) -> None:
    bad_claim = dict(samples["claim"], subtype="invalid_subtype")
    with pytest.raises(ValidationError):
        Claim.model_validate(bad_claim)

    bad_link = dict(samples["candidate_link"], strength="critical")
    with pytest.raises(ValidationError):
        CandidateLink.model_validate(bad_link)

    bad_alert = dict(samples["normalized_alert"], rule_type="ml")
    with pytest.raises(ValidationError):
        NormalizedAlert.model_validate(bad_alert)

    bad_action_tier = dict(samples["action_proposal"], tier=1)
    with pytest.raises(ValidationError):
        ActionProposal.model_validate(bad_action_tier)

    bad_action_approval = dict(samples["action_proposal"], requires_approval=False)
    with pytest.raises(ValidationError):
        ActionProposal.model_validate(bad_action_approval)


def test_llm_client_mock_mode_roles_and_jsonl_logging(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("LLM_MOCK_MODE", "true")
    monkeypatch.setenv("OLLAMA_BASE_URL", "http://127.0.0.1:11434")
    monkeypatch.setenv("LLM_TIMEOUT_SEC", "150")
    monkeypatch.setenv("LOG_DIR", str(tmp_path / "logs"))

    client = OllamaLLMClient()
    assert client.mock_mode is True

    agent_resp = client.chat(
        model="qwen3.6:35b-a3b",
        messages=[{"role": "user", "content": "Investigate alert ALT-001"}],
        temperature=0.3,
        think=False,
        role="agent",
    )
    assert "claims" in agent_resp
    Claim.model_validate(agent_resp["claims"][0])

    verifier_resp = client.chat(
        model="gemma4:26b",
        messages=[{"role": "user", "content": "Verify claim C-MOCK-001"}],
        temperature=0.0,
        think=False,
        role="verifier",
    )
    assert verifier_resp["label"] == "supported"

    triage_resp = client.chat(
        model="qwen3.6:35b-a3b",
        messages=[{"role": "user", "content": "Generate triage report"}],
        temperature=0.3,
        think=False,
        role="triage",
    )
    assert "recommended_actions" in triage_resp
    ActionProposal.model_validate(triage_resp["recommended_actions"][0])

    log_file = tmp_path / "logs" / "llm_calls.jsonl"
    assert log_file.is_file()
    lines = [json.loads(line) for line in log_file.read_text(encoding="utf-8").splitlines()]
    assert len(lines) == 3

    required_keys = {
        "timestamp",
        "role",
        "model",
        "temperature",
        "prompt_tokens",
        "completion_tokens",
        "latency_ms",
        "mock_mode",
        "response_preview",
    }
    for entry in lines:
        assert required_keys.issubset(entry.keys())
        assert entry["mock_mode"] is True
        assert entry["prompt_tokens"] >= 1
        assert entry["completion_tokens"] >= 1
        assert entry["latency_ms"] >= 0.0


def test_llm_client_http_payload_contract_offline(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify Ollama HTTP payload format without making any real network call."""
    captured: dict[str, Any] = {}

    class DummyResponse:
        def raise_for_status(self) -> None:
            return None

        def json(self) -> dict[str, Any]:
            return {
                "message": {"content": json.dumps({"label": "supported", "confidence": "high"})},
                "prompt_eval_count": 42,
                "eval_count": 12,
            }

    class DummyClient:
        def __init__(self, timeout: float) -> None:
            captured["timeout"] = timeout

        def __enter__(self) -> DummyClient:
            return self

        def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
            return None

        def post(self, url: str, json: dict[str, Any]) -> DummyResponse:
            captured["url"] = url
            captured["payload"] = json
            return DummyResponse()

    monkeypatch.setattr(httpx, "Client", DummyClient)

    client = OllamaLLMClient(
        base_url="http://127.0.0.1:11434",
        mock_mode=False,
        timeout_sec=120,
        log_dir=tmp_path / "logs",
    )
    schema = {"type": "object", "properties": {"label": {"type": "string"}}}
    resp = client.chat(
        model="gemma4:26b",
        messages=[{"role": "user", "content": "Verify"}],
        temperature=0.0,
        json_schema=schema,
        think=False,
        role="verifier",
    )

    assert resp == {"label": "supported", "confidence": "high"}
    assert captured["url"] == "http://127.0.0.1:11434/api/chat"
    assert captured["timeout"] == 120.0
    assert captured["payload"]["stream"] is False
    assert captured["payload"]["think"] is False
    assert captured["payload"]["format"] == schema
    assert captured["payload"]["options"]["temperature"] == 0.0

    lines = [
        json.loads(line)
        for line in (tmp_path / "logs" / "llm_calls.jsonl").read_text(encoding="utf-8").splitlines()
    ]
    assert len(lines) == 1
    assert lines[0]["mock_mode"] is False
    assert lines[0]["prompt_tokens"] == 42
    assert lines[0]["completion_tokens"] == 12
