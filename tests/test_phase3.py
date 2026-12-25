"""Phase 3 unit & integration tests (100% offline): L1, L2-Rules, SQLite Cache, L2-LLM SC & Repair."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from agent.llm_client import OllamaLLMClient
from agent.repair import ALLOWED_REPAIR_ACTIONS, RepairManager
from collectors.es_client import InMemoryESClient, create_es_client
from config.schemas import Claim, EvidenceRef
from tools.registry import ToolRegistry
from tools.sandbox import ToolSandbox
from verify.cache import VerifierCache
from verify.l1_structure import verify_claim_l1
from verify.l2_llm import build_independent_verifier_messages
from verify.l2_rules import normalize_hex_logon_id
from verify.pipeline import VerificationPipeline


class CountingMockVerifierLLM:
    """Offline mock LLM client returning scripted votes to test 1-vote, 3-vote, and split paths."""

    def __init__(self, scripted_responses: list[dict[str, Any]]) -> None:
        self.scripted_responses = list(scripted_responses)
        self.calls: list[dict[str, Any]] = []

    def chat(
        self,
        model: str,
        messages: list[dict[str, Any]],
        temperature: float = 0.0,
        json_schema: dict[str, Any] | None = None,
        think: bool = False,
        role: str = "verifier",
        cache_hit: bool = False,
        votes: int | None = None,
    ) -> dict[str, Any]:
        idx = len(self.calls)
        self.calls.append(
            {
                "model": model,
                "messages": messages,
                "temperature": temperature,
                "think": think,
                "role": role,
                "votes": votes,
            }
        )
        return self.scripted_responses[min(idx, len(self.scripted_responses) - 1)]


@pytest.fixture(scope="module")
def es_client() -> InMemoryESClient:
    client = create_es_client(mock_mode=True)
    assert isinstance(client, InMemoryESClient)
    return client


@pytest.fixture()
def session_seen_ids(es_client: InMemoryESClient) -> set[str]:
    """Simulate tool calls via ToolRegistry so seen_log_ids is populated through ToolSandbox."""
    sandbox = ToolSandbox()
    registry = ToolRegistry(es_client, sandbox=sandbox)
    registry.execute(
        "query_logs_by_entity",
        entity_type="host",
        value="ws01",
        start_utc="2026-12-24T07:55:00Z",
        end_utc="2026-12-24T08:15:00Z",
    )
    registry.execute(
        "query_logs_by_entity",
        entity_type="host",
        value="srv01",
        start_utc="2026-12-24T07:55:00Z",
        end_utc="2026-12-24T08:15:00Z",
    )
    return sandbox.seen_log_ids


def test_l1_catches_fabricated_log_id_unseen_log_and_fake_quote(
    es_client: InMemoryESClient,
    session_seen_ids: set[str],
) -> None:
    # 1. Fabricated log_id (does not exist in ES, even if artificially placed in seen_log_ids)
    fake_id_claim = Claim(
        claim_id="C-L1-1",
        type="fact",
        subtype="process_execution",
        text="Fabricated log citation",
        fields={"process.name": "powershell.exe"},
        evidence=[
            EvidenceRef(
                index="winlogbeat-8.19.0",
                log_id="log-does-not-exist",
                quotes={"process.name": "powershell.exe"},
            )
        ],
    )
    res_missing = verify_claim_l1(fake_id_claim, es_client, {"log-does-not-exist"})
    assert res_missing["L1"] == "fail"
    assert res_missing["label"] == "unsupported"

    # 2. Existing log_id that was NEVER returned by any tool in the session (not in seen_log_ids)
    unseen_claim = Claim(
        claim_id="C-L1-2",
        type="fact",
        subtype="process_execution",
        text="Cites ws02 log that was never queried",
        fields={"process.name": "cmd.exe"},
        evidence=[
            EvidenceRef(
                index="winlogbeat-8.19.0",
                log_id="log-b2-cmd",
                quotes={"process.name": "cmd.exe"},
            )
        ],
    )
    assert "log-b2-cmd" not in session_seen_ids
    res_unseen = verify_claim_l1(unseen_claim, es_client, session_seen_ids)
    assert res_unseen["L1"] == "fail"
    assert "never returned by any tool" in res_unseen["reason"]

    # 3. Fabricated quoted value (log has powershell.exe, claim quotes mimikatz.exe)
    fake_quote_claim = Claim(
        claim_id="C-L1-3",
        type="fact",
        subtype="process_execution",
        text="Fabricated quote value",
        fields={"process.name": "mimikatz.exe"},
        evidence=[
            EvidenceRef(
                index="winlogbeat-8.19.0",
                log_id="log-a1-proc",
                quotes={"process.name": "mimikatz.exe"},
            )
        ],
    )
    res_quote = verify_claim_l1(fake_quote_claim, es_client, session_seen_ids)
    assert res_quote["L1"] == "fail"
    assert res_quote["label"] == "contradicted"
    assert res_quote["actual_values"]["process.name"] == "powershell.exe"

    # 4. Invalid MITRE technique ID rejected at L1 (and L2-LLM is NEVER called)
    bad_mitre_claim = Claim(
        claim_id="C-L1-4",
        type="inference",
        subtype="technique",
        text="Invalid technique ID",
        fields={"technique_id": "T9999.999"},
        evidence=[
            EvidenceRef(
                index="winlogbeat-8.19.0",
                log_id="log-a1-proc",
                quotes={"process.name": "powershell.exe"},
            )
        ],
    )
    spy_llm = CountingMockVerifierLLM([{"label": "supported", "confidence_level": "high"}])
    pipeline = VerificationPipeline(es_client, spy_llm)
    res_mitre = pipeline.verify_claim(bad_mitre_claim, session_seen_ids)
    assert res_mitre["L1"] == "fail"
    assert len(spy_llm.calls) == 0


def test_l2_rules_catches_wrong_parent_process_and_builds_repair_message(
    es_client: InMemoryESClient,
    session_seen_ids: set[str],
) -> None:
    spy_llm = CountingMockVerifierLLM([{"label": "supported", "confidence_level": "high"}])
    pipeline = VerificationPipeline(es_client, spy_llm)

    # Quote is accurate (L1 passes), but claimed process.parent.name is wrong (cmd.exe vs explorer.exe)
    wrong_parent_claim = Claim(
        claim_id="C-L2-PARENT",
        type="fact",
        subtype="process_execution",
        text="powershell.exe spawned by explorer.exe on ws01",
        fields={
            "host.name": "WS01",
            "user.name": "LAB\\j.doe",
            "lab.logon_id": "0x0001A2B3",
            "process.name": "powershell.exe",
            "process.parent.name": "explorer.exe",
        },
        evidence=[
            EvidenceRef(
                index="winlogbeat-8.19.0",
                log_id="log-a1-proc",
                quotes={"process.name": "powershell.exe", "host.name": "ws01.lab.local"},
            )
        ],
    )

    outcome = pipeline.verify_and_repair(wrong_parent_claim, session_seen_ids)
    ver = outcome["verification"]
    assert ver["L1"] == "pass"
    assert ver["method"] == "l2_rules"
    assert ver["label"] == "contradicted"
    assert ver["tokens_used"] == 0
    assert ver["actual_values"]["process.parent.name"] == "cmd.exe"
    # Absolute priority: L2-LLM must NEVER be invoked for structured subtypes
    assert len(spy_llm.calls) == 0

    # RepairMessage is generated with ground-truth actual_values
    repair_msg = outcome["repair_message"]
    assert repair_msg is not None
    assert repair_msg.claim_id == "C-L2-PARENT"
    assert repair_msg.label == "contradicted"
    assert repair_msg.actual_values["process.parent.name"] == "cmd.exe"
    assert repair_msg.allowed == ALLOWED_REPAIR_ACTIONS
    assert repair_msg.extra_tool_rounds == 2


def test_l2_rules_normalization_time_order_and_same_chain(
    es_client: InMemoryESClient,
    session_seen_ids: set[str],
) -> None:
    assert normalize_hex_logon_id("0x0001A2B3") == "0x1a2b3"
    assert normalize_hex_logon_id("1a2b3") == "0x1a2b3"

    pipeline = VerificationPipeline(es_client)

    # 1. Normalized host/user/hex logon_id passes deterministically
    valid_proc = Claim(
        claim_id="C-L2-OK",
        type="fact",
        subtype="process_execution",
        text="powershell.exe spawned by cmd.exe on ws01",
        fields={
            "host.name": "ws01",
            "user.name": "LAB\\J.DOE",
            "lab.logon_id": "0x0001A2B3",
            "process.name": "powershell.exe",
            "process.parent.name": "cmd.exe",
        },
        evidence=[
            EvidenceRef(
                index="winlogbeat-8.19.0",
                log_id="log-a1-proc",
                quotes={"process.name": "powershell.exe"},
            )
        ],
    )
    res_ok = pipeline.verify_claim(valid_proc, session_seen_ids)
    assert res_ok["label"] == "supported"
    assert res_ok["method"] == "l2_rules"

    # 2. time_order: log-a1-parent (07:59:50Z) before log-a1-proc (08:00:00Z) -> supported
    valid_order = Claim(
        claim_id="C-TIME-OK",
        type="fact",
        subtype="time_order",
        text="Parent process preceded child process",
        fields={"first_log_id": "log-a1-parent", "second_log_id": "log-a1-proc"},
        evidence=[
            EvidenceRef(index="winlogbeat-8.19.0", log_id="log-a1-parent", quotes={"process.name": "cmd.exe"}),
            EvidenceRef(index="winlogbeat-8.19.0", log_id="log-a1-proc", quotes={"process.name": "powershell.exe"}),
        ],
    )
    assert pipeline.verify_claim(valid_order, session_seen_ids)["label"] == "supported"

    # Reversed time_order (10s > 2s tolerance) -> contradicted
    bad_order = valid_order.model_copy(
        update={
            "claim_id": "C-TIME-BAD",
            "fields": {"first_log_id": "log-a1-proc", "second_log_id": "log-a1-parent"},
        }
    )
    assert pipeline.verify_claim(bad_order, session_seen_ids)["label"] == "contradicted"

    # 3. same_chain: process parent-child on ws01 -> supported
    same_chain_claim = Claim(
        claim_id="C-CHAIN-OK",
        type="fact",
        subtype="same_chain",
        text="cmd.exe spawned powershell.exe on ws01",
        fields={"link_basis": "process_parent_child"},
        evidence=[
            EvidenceRef(index="winlogbeat-8.19.0", log_id="log-a1-parent", quotes={"process.entity_id": "guid-ws01-cmd-0"}),
            EvidenceRef(index="winlogbeat-8.19.0", log_id="log-a1-proc", quotes={"process.parent.entity_id": "guid-ws01-cmd-0"}),
        ],
    )
    assert pipeline.verify_claim(same_chain_claim, session_seen_ids)["label"] == "supported"


def test_l2_llm_deterministic_sqlite_cache_hit_and_independence(
    es_client: InMemoryESClient,
    session_seen_ids: set[str],
    tmp_path: Path,
) -> None:
    cache = VerifierCache(tmp_path / "verifier_cache.db")
    mock_llm = OllamaLLMClient(mock_mode=True, log_dir=tmp_path / "logs")
    pipeline = VerificationPipeline(es_client, mock_llm, cache=cache)

    tech_claim = Claim(
        claim_id="C-TECH-1",
        type="inference",
        subtype="technique",
        text="PowerShell encoded command execution matches T1059.001",
        fields={"technique_id": "T1059.001"},
        evidence=[
            EvidenceRef(
                index="winlogbeat-8.19.0",
                log_id="log-a1-proc",
                quotes={"process.name": "powershell.exe"},
            )
        ],
    )

    # First run: cache miss, 1 vote (high confidence, non-critical ws01)
    first = pipeline.verify_claim(tech_claim, session_seen_ids)
    assert first["L1"] == "pass"
    assert first["method"] == "l2_llm"
    assert first["label"] == "supported"
    assert first["cache_hit"] is False
    assert first["vote_count"] == 1
    assert cache.stats() == {"cache_hits": 0, "cache_misses": 1}

    # Second run on identical claim: cache hit, 0 extra LLM calls
    second = pipeline.verify_claim(tech_claim, session_seen_ids)
    assert second["label"] == "supported"
    assert second["cache_hit"] is True
    assert cache.stats() == {"cache_hits": 1, "cache_misses": 1}
    cache.close()

    # Verify independent verifier prompt contains ONLY claim + raw log + MITRE ref (no agent reasoning)
    doc = es_client.get("winlogbeat-8.19.0", "log-a1-proc")
    msgs = build_independent_verifier_messages(
        tech_claim,
        [doc],
        attack_info={"technique_id": "T1059.001", "name": "PowerShell"},
    )
    assert "3-question rubric" in msgs[0]["content"]
    assert "mitre_attack_reference" in msgs[1]["content"]
    assert "agent_reasoning" not in msgs[1]["content"]


def test_l2_llm_controlled_self_consistency_split_votes_returns_uncertain(
    es_client: InMemoryESClient,
    session_seen_ids: set[str],
) -> None:
    tech_claim = Claim(
        claim_id="C-TECH-SPLIT",
        type="inference",
        subtype="technique",
        text="Ambiguous technique mapping",
        fields={"technique_id": "T1059.001"},
        evidence=[
            EvidenceRef(
                index="winlogbeat-8.19.0",
                log_id="log-a1-proc",
                quotes={"process.name": "powershell.exe"},
            )
        ],
    )

    # Vote 1 has medium confidence -> triggers 2 extra votes at temp=0.2 -> 3-way split -> uncertain
    split_llm = CountingMockVerifierLLM(
        [
            {"label": "supported", "confidence_level": "medium", "reason": "v1"},
            {"label": "unsupported", "confidence_level": "medium", "reason": "v2"},
            {"label": "contradicted", "confidence_level": "medium", "reason": "v3"},
        ]
    )
    pipeline = VerificationPipeline(es_client, split_llm, cache=VerifierCache(":memory:"))
    res = pipeline.verify_claim(tech_claim, session_seen_ids)

    assert len(split_llm.calls) == 3
    assert split_llm.calls[0]["temperature"] == 0.0
    assert split_llm.calls[1]["temperature"] == 0.2
    assert split_llm.calls[2]["temperature"] == 0.2
    assert res["label"] == "uncertain"
    assert res["needs_analyst"] is True
    assert res["votes"] == ["supported", "unsupported", "contradicted"]
    assert res["vote_count"] == 3

    # Majority 2/3 case (triggered by critical asset flag even when vote 1 is high confidence)
    maj_llm = CountingMockVerifierLLM(
        [
            {"label": "supported", "confidence_level": "high", "reason": "v1"},
            {"label": "unsupported", "confidence_level": "medium", "reason": "v2"},
            {"label": "supported", "confidence_level": "high", "reason": "v3"},
        ]
    )
    pipeline_crit = VerificationPipeline(es_client, maj_llm, cache=VerifierCache(":memory:"))
    res_maj = pipeline_crit.verify_claim(tech_claim, session_seen_ids, is_critical_asset=True)
    assert len(maj_llm.calls) == 3
    assert res_maj["label"] == "supported"
    assert res_maj["needs_analyst"] is False
    assert res_maj["votes"] == ["supported", "unsupported", "supported"]


def test_single_pass_repair_succeeds_once_and_withdraws_on_persistent_failure(
    es_client: InMemoryESClient,
    session_seen_ids: set[str],
) -> None:
    pipeline = VerificationPipeline(es_client)
    bad_claim = Claim(
        claim_id="C-REPAIR-1",
        type="fact",
        subtype="process_execution",
        text="powershell.exe spawned by explorer.exe",
        fields={
            "host.name": "ws01",
            "process.name": "powershell.exe",
            "process.parent.name": "explorer.exe",
        },
        evidence=[
            EvidenceRef(
                index="winlogbeat-8.19.0",
                log_id="log-a1-proc",
                quotes={"process.name": "powershell.exe"},
            )
        ],
    )

    # Case 1: Agent fixes parent process using actual_values -> re-verified L1+L2 -> accepted
    manager_ok = RepairManager()
    res_fixed = pipeline.verify_and_repair(
        bad_claim,
        session_seen_ids,
        repair_manager=manager_ok,
        repair_fn=lambda msg: bad_claim.model_copy(
            update={
                "fields": {
                    **bad_claim.fields,
                    "process.parent.name": msg.actual_values["process.parent.name"],
                }
            }
        ),
    )
    assert res_fixed["repaired"] is True
    assert res_fixed["withdrawn"] is False
    assert res_fixed["status"] == "accepted"
    assert res_fixed["verification"]["label"] == "supported"
    assert res_fixed["repair_attempts"] == 1
    assert manager_ok.can_repair("C-REPAIR-1") is False

    # Case 2: Agent fails to fix on the 1st repair -> marked withdrawn, NO 2nd repair allowed
    manager_fail = RepairManager()
    repair_calls = 0

    def _bad_repair(_msg: Any) -> Claim:
        nonlocal repair_calls
        repair_calls += 1
        return bad_claim.model_copy(
            update={"fields": {**bad_claim.fields, "process.parent.name": "still_wrong.exe"}}
        )

    res_withdrawn = pipeline.verify_and_repair(
        bad_claim,
        session_seen_ids,
        repair_manager=manager_fail,
        repair_fn=_bad_repair,
    )
    assert repair_calls == 1
    assert res_withdrawn["repaired"] is False
    assert res_withdrawn["withdrawn"] is True
    assert res_withdrawn["status"] == "withdrawn"
    assert res_withdrawn["verification"]["label"] == "contradicted"
    assert manager_fail.can_repair("C-REPAIR-1") is False
