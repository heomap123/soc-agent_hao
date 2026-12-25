"""Phase 7 Advanced CPU-Optimization tests (100% offline): Aliasing, Evidence-First/Inline Schema, Folding/Compact Table, Early-Stopping SC, Sigma-Lite, Shared Prefix, Playbooks & Stage-wise."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx
import pytest

from agent.llm_client import OllamaLLMClient, inline_json_schema
from agent.loop import (
    load_playbooks,
    run_agent_investigation,
    run_cf2_baseline,
    run_paired_cf3_cf4,
    select_micro_playbook,
)
from agent.prompts import AGENT_SYSTEM_PROMPT
from collectors.alert_reader import AlertReader
from collectors.es_client import InMemoryESClient, create_es_client
from config.schemas import Claim, EvidenceRef
from eval.harness import run_evaluation_harness
from graph.candidates import generate_candidate_links
from tools.registry import ToolRegistry
from tools.sandbox import (
    ToolSandbox,
    fold_similar_events,
    format_logs_compact_table,
    project_ecs_records,
    resolve_log_id_aliases,
)
from verify.cache import VerifierCache
from verify.l1_structure import verify_claim_l1
from verify.l2_llm import build_independent_verifier_messages
from verify.l2_rules import verify_technique_sigma_lite
from verify.pipeline import VerificationPipeline


class ScriptedVerifierLLM:
    def __init__(self, responses: list[dict[str, Any]]) -> None:
        self.responses = list(responses)
        self.calls: list[dict[str, Any]] = []

    def chat(
        self,
        model: str | None = None,
        messages: list[dict[str, Any]] | None = None,
        temperature: float = 0.0,
        json_schema: dict[str, Any] | None = None,
        think: bool = False,
        role: str = "verifier",
        cache_hit: bool = False,
        votes: int | None = None,
    ) -> dict[str, Any]:
        idx = len(self.calls)
        self.calls.append({"messages": messages, "temperature": temperature, "votes": votes})
        return self.responses[min(idx, len(self.responses) - 1)]


def test_short_log_id_aliasing_idempotent_resolve_and_reject_l99() -> None:
    es = create_es_client(mock_mode=True)
    sandbox = ToolSandbox()

    a1 = sandbox.register_alias("log-a1-proc")
    a1_again = sandbox.register_alias("log-a1-proc")
    a2 = sandbox.register_alias("log-a2-logon")

    assert a1 == "L01"
    assert a1_again == "L01"
    assert a2 == "L02"
    assert sandbox.alias_to_real == {"L01": "log-a1-proc", "L02": "log-a2-logon"}
    assert {"log-a1-proc", "log-a2-logon"}.issubset(sandbox.seen_log_ids)

    # Valid alias resolves back to real ES _id and passes L1
    aliased_claim = Claim(
        claim_id="C-ALIAS-OK",
        evidence=[
            EvidenceRef(
                index="winlogbeat-8.19.0",
                log_id="L01",
                quotes={"process.name": "powershell.exe"},
            )
        ],
        fields={"process.name": "powershell.exe"},
        type="fact",
        subtype="process_execution",
        text="powershell.exe ran on ws01",
    )
    resolved = resolve_log_id_aliases([aliased_claim], sandbox.alias_to_real)[0]
    assert resolved.evidence[0].log_id == "log-a1-proc"
    assert verify_claim_l1(resolved, es, sandbox.seen_log_ids)["L1"] == "pass"

    # Fabricated alias L99 stays L99 and is rejected by L1
    fake_alias_claim = aliased_claim.model_copy(
        update={
            "claim_id": "C-ALIAS-FAKE",
            "evidence": [
                EvidenceRef(
                    index="winlogbeat-8.19.0",
                    log_id="L99",
                    quotes={"process.name": "powershell.exe"},
                )
            ],
        }
    )
    resolved_fake = resolve_log_id_aliases([fake_alias_claim], sandbox.alias_to_real)[0]
    assert resolved_fake.evidence[0].log_id == "L99"
    l1_fake = verify_claim_l1(resolved_fake, es, sandbox.seen_log_ids)
    assert l1_fake["L1"] == "fail"


def test_evidence_first_claim_schema_and_inline_json_schema(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    raw_schema = Claim.model_json_schema()
    prop_order = list(raw_schema["properties"].keys())
    assert prop_order == [
        "claim_id",
        "evidence",
        "fields",
        "type",
        "subtype",
        "text",
        "verification",
    ]
    assert prop_order.index("evidence") < prop_order.index("text")
    assert "$defs" in raw_schema

    inlined = inline_json_schema(raw_schema)
    serialized = json.dumps(inlined)
    assert "$defs" not in serialized
    assert "$ref" not in serialized
    assert inlined["properties"]["evidence"]["items"]["properties"]["log_id"]["type"] == "string"

    # Verify OllamaLLMClient automatically inlines json_schema in payload["format"]
    captured: dict[str, Any] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["payload"] = json.loads(request.content.decode("utf-8"))
        return httpx.Response(
            200,
            json={"message": {"content": '{"status": "ok"}'}, "prompt_eval_count": 10, "eval_count": 5},
        )

    monkeypatch.setenv("LLM_MOCK_MODE", "false")
    monkeypatch.setenv("LLM_PROFILE", "local")
    with OllamaLLMClient(log_dir=tmp_path / "logs", transport=httpx.MockTransport(handler)) as client:
        client.chat(
            messages=[{"role": "user", "content": "emit claim"}],
            temperature=0.3,
            json_schema=raw_schema,
            role="agent",
        )

    fmt_json = json.dumps(captured["payload"]["format"])
    assert "$defs" not in fmt_json
    assert "$ref" not in fmt_json


def test_compact_table_event_folding_45_brute_force_logs_and_l1_pass() -> None:
    # Build 45 noisy 4625 failed logon logs from 10.10.40.10 -> ws02 (m.smith)
    bf_docs: list[dict[str, Any]] = [
        {
            "_index": "winlogbeat-8.19.0",
            "_id": f"bf-4625-doc-{i:03d}-abcdef1234567890",
            "_source": {
                "@timestamp": f"2026-12-24T08:00:{i:02d}Z",
                "event": {"code": "4625", "action": "logon-failed"},
                "host": {"name": "ws02.soclab.internal"},
                "lab": {"host_key": "ws02", "host_role": "workstation"},
                "user": {"name": "m.smith"},
                "source": {"ip": "10.10.40.10", "port": 51000 + i},
                "destination": {"ip": "10.10.20.12", "port": 3389},
            },
        }
        for i in range(45)
    ]

    sandbox = ToolSandbox()
    folded = fold_similar_events(bf_docs, sandbox.register_alias, seen_log_ids=sandbox.seen_log_ids)
    assert len(folded) == 1
    assert folded[0]["count"] == 45
    assert folded[0]["first_ts"] == "2026-12-24T08:00:00Z"
    assert folded[0]["last_ts"] == "2026-12-24T08:00:44Z"
    assert len(folded[0]["sample_log_ids"]) == 5
    assert folded[0]["sample_log_ids"][0] == "L01"
    assert len(sandbox.seen_log_ids) == 45

    sandbox2 = ToolSandbox()
    table = format_logs_compact_table(
        bf_docs, sandbox2.register_alias, fold=True, seen_log_ids=sandbox2.seen_log_ids
    )
    lines = table.splitlines()
    # Header + 1 folded row + 1 NOTE line = 3 lines total for 45 logs!
    assert len(lines) == 3
    assert "process.command_line" not in lines[0]  # Empty column omitted
    assert "NOTE:" in lines[-1]

    # Measure byte reduction vs 23-field projected JSON
    projected_json_bytes = len(json.dumps(project_ecs_records(bf_docs), ensure_ascii=False))
    compact_bytes = len(table.encode("utf-8"))
    assert compact_bytes < projected_json_bytes * 0.15  # >85% reduction on noisy brute-force batch!

    # Claim citing L01 and verbatim ECS fields from folded table passes L1 after alias resolution
    es = InMemoryESClient(bf_docs)
    claim = Claim(
        claim_id="C-BF-FOLDED",
        evidence=[
            EvidenceRef(
                index="winlogbeat-8.19.0",
                log_id="L01",
                quotes={"source.ip": "10.10.40.10", "event.code": "4625"},
            )
        ],
        fields={"source.ip": "10.10.40.10", "event.code": "4625"},
        type="fact",
        subtype="logon",
        text="Repeated failed logons from 10.10.40.10 targeting m.smith on ws02",
    )
    resolved = resolve_log_id_aliases([claim], sandbox2.alias_to_real)[0]
    assert verify_claim_l1(resolved, es, sandbox2.seen_log_ids)["L1"] == "pass"

    # CF2 also uses Compact Table + Folding
    captured_cf2: list[list[dict[str, Any]]] = []

    class CaptureLLM:
        def chat(self, *args: Any, **kwargs: Any) -> dict[str, Any]:
            captured_cf2.append(kwargs.get("messages") or [])
            return {"status": "final", "claims": [], "summary": "ok"}

    run_cf2_baseline([], bf_docs, CaptureLLM())
    assert "sample_log_ids" in captured_cf2[0][1]["content"]
    assert "45" in captured_cf2[0][1]["content"]


def test_early_stopping_self_consistency_and_shared_log_prefix_caching() -> None:
    es = create_es_client(mock_mode=True)
    seen = {"log-a1-proc", "log-a1-parent"}

    claim_a = Claim(
        claim_id="C-SC-1",
        evidence=[
            EvidenceRef(index="winlogbeat-8.19.0", log_id="log-a1-proc", quotes={"process.name": "powershell.exe"})
        ],
        fields={"technique_id": "T1059.001"},
        type="inference",
        subtype="technique",
        text="Encoded PowerShell execution",
    )

    # Case 1: Vote 1 (medium) and Vote 2 AGREE -> early stop at 2 calls!
    agree_llm = ScriptedVerifierLLM(
        [
            {"label": "supported", "confidence_level": "medium", "reason": "v1"},
            {"label": "supported", "confidence_level": "high", "reason": "v2"},
            {"label": "contradicted", "confidence_level": "high", "reason": "should_never_be_called"},
        ]
    )
    pipe_agree = VerificationPipeline(es, agree_llm, cache=VerifierCache(":memory:"))
    res_early = pipe_agree.verify_claim(claim_a, seen)
    assert len(agree_llm.calls) == 2
    assert res_early["early_stopped"] is True
    assert res_early["vote_count"] == 2
    assert res_early["votes"] == ["supported", "supported"]
    assert res_early["label"] == "supported"

    # Case 2: Vote 1 and Vote 2 DISAGREE -> calls Vote 3!
    disagree_llm = ScriptedVerifierLLM(
        [
            {"label": "supported", "confidence_level": "medium", "reason": "v1"},
            {"label": "unsupported", "confidence_level": "medium", "reason": "v2"},
            {"label": "supported", "confidence_level": "high", "reason": "v3"},
        ]
    )
    pipe_dis = VerificationPipeline(es, disagree_llm, cache=VerifierCache(":memory:"))
    res_full = pipe_dis.verify_claim(claim_a, seen)
    assert len(disagree_llm.calls) == 3
    assert res_full["early_stopped"] is False
    assert res_full["vote_count"] == 3
    assert res_full["label"] == "supported"

    # Case 3: Shared Log Prefix Caching -> 2 different claims citing same logs (in reversed order) share byte-identical prefix
    doc_a = es.get("winlogbeat-8.19.0", "log-a1-proc")
    doc_b = es.get("winlogbeat-8.19.0", "log-a1-parent")
    claim_b = claim_a.model_copy(
        update={"claim_id": "C-SC-2", "text": "Different claim text about the same logs"}
    )

    msgs_1 = build_independent_verifier_messages(claim_a, [doc_a, doc_b])
    msgs_2 = build_independent_verifier_messages(claim_b, [doc_b, doc_a])

    prefix_1 = msgs_1[1]["content"].split("\n\nCLAIM_TO_VERIFY:\n")[0]
    prefix_2 = msgs_2[1]["content"].split("\n\nCLAIM_TO_VERIFY:\n")[0]
    assert prefix_1.startswith("EVIDENCE_LOGS:\n")
    assert prefix_1 == prefix_2


def test_sigma_lite_negative_filter_positive_confirm_and_llm_fallback() -> None:
    sigma_docs = [
        {
            "_index": "winlogbeat-8.19.0",
            "_id": "log-cmd-only",
            "_source": {
                "@timestamp": "2026-12-24T08:00:00Z",
                "event": {"code": "1"},
                "host": {"name": "ws01.soclab.internal"},
                "process": {"name": "cmd.exe", "command_line": "cmd.exe /c whoami"},
            },
        },
        {
            "_index": "winlogbeat-8.19.0",
            "_id": "log-lsass-dump",
            "_source": {
                "@timestamp": "2026-12-24T08:01:00Z",
                "event": {"code": "10"},
                "host": {"name": "ws01.soclab.internal"},
                "winlog": {
                    "event_data": {
                        "TargetImage": "C:\\Windows\\System32\\lsass.exe",
                        "SourceImage": "C:\\Temp\\procdump64.exe",
                        "GrantedAccess": "0x1010",
                    }
                },
            },
        },
        {
            "_index": "winlogbeat-8.19.0",
            "_id": "log-bf-fail",
            "_source": {
                "@timestamp": "2026-12-24T08:02:00Z",
                "event": {"code": "4625"},
                "source": {"ip": "10.10.40.10"},
                "user": {"name": "m.smith"},
            },
        },
        {
            "_index": "winlogbeat-8.19.0",
            "_id": "log-bf-ok",
            "_source": {
                "@timestamp": "2026-12-24T08:02:10Z",
                "event": {"code": "4624"},
                "source": {"ip": "10.10.40.10"},
                "user": {"name": "m.smith"},
            },
        },
        {
            "_index": "winlogbeat-8.19.0",
            "_id": "log-ps-ambig",
            "_source": {
                "@timestamp": "2026-12-24T08:03:00Z",
                "event": {"code": "1"},
                "process": {"name": "powershell.exe", "command_line": "powershell.exe Get-Date"},
            },
        },
    ]
    es = InMemoryESClient(sigma_docs)
    seen = {d["_id"] for d in sigma_docs}
    spy_llm = ScriptedVerifierLLM([{"label": "supported", "confidence_level": "high"}])
    pipeline = VerificationPipeline(es, spy_llm, cache=VerifierCache(":memory:"))

    # 1. Negative Filter: T1059.001 on cmd.exe-only log -> contradicted (0 LLM calls)
    c_neg_ps = Claim(
        claim_id="C-SIG-1",
        evidence=[EvidenceRef(index="winlogbeat-8.19.0", log_id="log-cmd-only", quotes={"process.name": "cmd.exe"})],
        fields={"technique_id": "T1059.001"},
        type="inference",
        subtype="technique",
        text="False PowerShell technique claim",
    )
    r1 = pipeline.verify_claim(c_neg_ps, seen)
    assert r1["label"] == "contradicted"
    assert r1["method"] == "l2_sigma_lite"
    assert r1["tokens_used"] == 0
    assert len(spy_llm.calls) == 0

    # 2. Positive Fast-Confirm: T1003.001 Sysmon EID 10 -> lsass.exe from procdump64.exe -> supported (0 LLM calls)
    c_pos_lsass = Claim(
        claim_id="C-SIG-2",
        evidence=[EvidenceRef(index="winlogbeat-8.19.0", log_id="log-lsass-dump", quotes={"event.code": "10"})],
        fields={"technique_id": "T1003.001"},
        type="inference",
        subtype="technique",
        text="LSASS credential dumping via procdump64.exe",
    )
    r2 = pipeline.verify_claim(c_pos_lsass, seen)
    assert r2["label"] == "supported"
    assert r2["method"] == "l2_sigma_lite"
    assert len(spy_llm.calls) == 0

    # 3. Positive Fast-Confirm: T1110 with 4625 + 4624 same source.ip -> supported (0 LLM calls)
    c_pos_bf = Claim(
        claim_id="C-SIG-3",
        evidence=[
            EvidenceRef(index="winlogbeat-8.19.0", log_id="log-bf-fail", quotes={"event.code": "4625"}),
            EvidenceRef(index="winlogbeat-8.19.0", log_id="log-bf-ok", quotes={"event.code": "4624"}),
        ],
        fields={"technique_id": "T1110.001"},
        type="inference",
        subtype="technique",
        text="Brute force followed by successful logon",
    )
    r3 = pipeline.verify_claim(c_pos_bf, seen)
    assert r3["label"] == "supported"
    assert r3["method"] == "l2_sigma_lite"
    assert len(spy_llm.calls) == 0

    # 4. Ambiguous case (T1059.001 WITH powershell.exe present) -> Sigma-Lite returns None -> delegates to L2-LLM!
    c_ambig = Claim(
        claim_id="C-SIG-4",
        evidence=[EvidenceRef(index="winlogbeat-8.19.0", log_id="log-ps-ambig", quotes={"process.name": "powershell.exe"})],
        fields={"technique_id": "T1059.001"},
        type="inference",
        subtype="technique",
        text="PowerShell execution requires semantic LLM review",
    )
    assert verify_technique_sigma_lite(c_ambig, [sigma_docs[-1]]) is None
    r4 = pipeline.verify_claim(c_ambig, seen)
    assert r4["method"] == "l2_llm"
    assert len(spy_llm.calls) == 1


def test_dynamic_micro_playbook_seed_context_and_cf3_cf4_invariance(tmp_path: Path) -> None:
    playbooks = load_playbooks()
    assert set(playbooks.keys()) == {
        "brute_force",
        "lateral_movement",
        "credential_dumping",
        "encoded_powershell",
        "persistence",
    }

    es = create_es_client(mock_mode=True)
    alerts = AlertReader(es).read_alerts()
    chain_a = [a for a in alerts if a.alert_id.startswith("ALT-S2-A")]
    links = generate_candidate_links(chain_a)

    pb_name, pb_text = select_micro_playbook(chain_a, links) or (None, "")
    assert pb_name in {"lateral_movement", "encoded_powershell"}
    assert "PLAYBOOK" in pb_text

    mock_llm = OllamaLLMClient(mock_mode=True, log_dir=tmp_path / "logs")
    registry = ToolRegistry(es, sandbox=ToolSandbox())
    paired = run_paired_cf3_cf4(chain_a, links, es, mock_llm, registry)

    # Static messages[0] and CF3 == CF4 invariance preserved 100%
    assert paired["round1"]["messages"][0]["content"] == AGENT_SYSTEM_PROMPT
    assert paired["cf3"]["system_prompt"] == paired["cf4"]["system_prompt"] == AGENT_SYSTEM_PROMPT

    # messages[1] includes selected micro-playbook + compact Seed Evidence Logs + aliases registered
    msg1 = paired["round1"]["messages"][1]["content"]
    assert "PLAYBOOK [" in msg1
    assert "SEED EVIDENCE LOGS" in msg1
    assert "L01" in msg1
    assert len(paired["round1"]["seen_log_ids"]) >= 2


def test_harness_stage_wise_batching_offline(tmp_path: Path) -> None:
    es = create_es_client(mock_mode=True)
    llm = OllamaLLMClient(mock_mode=True, log_dir=tmp_path / "llm_logs")

    summary = run_evaluation_harness(
        es_client=es,
        llm_client=llm,
        n_runs=2,
        seed=2026,
        output_dir=tmp_path / "stage_runs",
        stage_wise=True,
    )

    assert summary["stage_wise"] is True
    assert summary["stage_order"] == [
        "stage1_agent_round1",
        "stage2_verifier",
        "stage3_agent_repair",
        "stage4_reverify_merge_triage",
    ]
    assert summary["configs_executed"] == ["CF1", "CF2", "CF3", "CF4"]
    assert summary["total_run_records"] == 7
    assert Path(summary["runs_path"]).is_file()
    assert Path(summary["blind_package_path"]).is_file()
