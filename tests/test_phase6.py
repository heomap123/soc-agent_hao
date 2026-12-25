"""Phase 6 CPU-Optimization tests (100% offline): ECS Projection, KV Cache Prefix, Duplicate Guard, num_predict, Keep-Alive, Persistent Cache."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx
import pytest

from agent.llm_client import OllamaLLMClient
from agent.loop import build_incident_briefing, run_agent_investigation, run_cf2_baseline
from agent.prompts import AGENT_SYSTEM_PROMPT
from collectors.alert_reader import AlertReader
from collectors.es_client import InMemoryESClient, create_es_client
from config.schemas import Claim, EvidenceRef
from graph.candidates import generate_candidate_links
from tools.registry import ToolRegistry
from tools.sandbox import CORE_ECS_FIELDS, ToolSandbox, project_ecs_record, project_ecs_records
from verify.cache import VerifierCache
from verify.l1_structure import verify_claim_l1
from verify.pipeline import VerificationPipeline


class RecordingScriptedLLM:
    """Records exact message snapshots passed to each chat() call."""

    def __init__(self, turns: list[dict[str, Any]]) -> None:
        self.turns = list(turns)
        self.snapshots: list[list[dict[str, Any]]] = []
        self._idx = 0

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
        # Deep copy snapshot so we can prove earlier messages are never mutated
        self.snapshots.append(json.loads(json.dumps(messages or [])))
        resp = self.turns[min(self._idx, len(self.turns) - 1)]
        self._idx += 1
        return resp


def test_ecs_field_projection_drops_bloat_preserves_verbatim_values_and_passes_l1() -> None:
    bloated_doc = {
        "_index": "winlogbeat-8.19.0",
        "_id": "log-bloated-001",
        "_source": {
            "@timestamp": "2026-12-24T08:00:00Z",
            "event": {
                "code": "1",
                "action": "Process Create (rule: ProcessCreate)",
                "kind": "event",
                "module": "sysmon",
                "provider": "Microsoft-Windows-Sysmon",
                "original": "<Event><System><Provider Name='Microsoft-Windows-Sysmon'/></System></Event>",
            },
            "host": {
                "name": "ws01.soclab.internal",
                "mac": ["00:50:56:aa:bb:cc", "00:50:56:dd:ee:ff"],
                "architecture": "x86_64",
                "os": {"full": "Windows 11 Pro 23H2 Build 22631", "kernel": "10.0.22631"},
            },
            "agent": {
                "ephemeral_id": "9f8e7d6c-5b4a-3210-fedc-ba9876543210",
                "id": "11112222-3333-4444-5555-666677778888",
                "version": "8.19.0",
                "type": "winlogbeat",
            },
            "ecs": {"version": "8.11.0"},
            "lab": {"host_key": "ws01", "host_role": "workstation", "logon_id": "0x1a2b3"},
            "user": {"name": "j.doe"},
            "process": {
                "name": "powershell.exe",
                "command_line": "powershell.exe -NoP -NonI -enc SQBFAFgA",
                "entity_id": "guid-ws01-ps-1",
                "parent": {"name": "cmd.exe", "entity_id": "guid-ws01-cmd-0"},
            },
            "winlog": {
                "opcode": "Info",
                "channel": "Microsoft-Windows-Sysmon/Operational",
                "record_id": 994821,
                "provider_guid": "{5770385f-c22a-43e0-bf4c-06f5698ffbd9}",
                "keywords": ["Audit Success", "Classic"],
                "logon": {"type": "Interactive"},
            },
        },
    }

    projected = project_ecs_record(bloated_doc)
    raw_bytes = len(json.dumps(bloated_doc, ensure_ascii=False))
    proj_bytes = len(json.dumps(projected, ensure_ascii=False))
    reduction_pct = (1.0 - proj_bytes / raw_bytes) * 100.0
    assert reduction_pct > 45.0

    src = projected["_source"]
    # Junk fields dropped
    assert "agent.ephemeral_id" not in src
    assert "ecs.version" not in src
    assert "host.mac" not in src
    assert "winlog.opcode" not in src
    assert "event.original" not in src

    # Core fields preserved 100% verbatim
    assert src["lab.logon_id"] == "0x1a2b3"
    assert src["process.command_line"] == "powershell.exe -NoP -NonI -enc SQBFAFgA"
    assert src["process.parent.name"] == "cmd.exe"
    assert src["winlog.logon.type"] == "Interactive"

    # Claim citing the projected fields PASSES L1 against the raw ES document
    es = InMemoryESClient([bloated_doc])
    claim = Claim(
        claim_id="C-PROJ-1",
        type="fact",
        subtype="process_execution",
        text="powershell.exe executed on ws01",
        fields={"process.name": "powershell.exe", "lab.logon_id": "0x1a2b3"},
        evidence=[
            EvidenceRef(
                index="winlogbeat-8.19.0",
                log_id="log-bloated-001",
                quotes={
                    "process.command_line": src["process.command_line"],
                    "lab.logon_id": src["lab.logon_id"],
                },
            )
        ],
    )
    l1 = verify_claim_l1(claim, es, {"log-bloated-001"})
    assert l1["L1"] == "pass"

    # CF2 also receives projected logs (scientific fairness)
    spy_cf2 = RecordingScriptedLLM([{"status": "final", "claims": [], "summary": "ok"}])
    run_cf2_baseline([], [bloated_doc], spy_cf2)
    cf2_user_msg = spy_cf2.snapshots[0][1]["content"]
    assert "agent.ephemeral_id" not in cf2_user_msg
    assert "0x1a2b3" in cf2_user_msg


def test_kv_cache_prefix_static_across_sessions_and_append_only_messages() -> None:
    es_client = create_es_client(mock_mode=True)
    alerts = AlertReader(es_client).read_alerts()[:2]
    links = generate_candidate_links(alerts)

    llm_1 = RecordingScriptedLLM(
        [
            {
                "status": "tool_call",
                "tool_calls": [
                    {
                        "tool": "query_logs_by_entity",
                        "params": {
                            "entity_type": "host",
                            "value": "ws01",
                            "start_utc": "2026-12-24T07:55:00Z",
                            "end_utc": "2026-12-24T08:15:00Z",
                        },
                    }
                ],
            },
            {"status": "final", "claims": [], "summary": "done"},
        ]
    )
    llm_2 = RecordingScriptedLLM([{"status": "final", "claims": [], "summary": "done"}])

    res_1 = run_agent_investigation(
        alerts, links, llm_1, ToolRegistry(es_client, sandbox=ToolSandbox())
    )
    res_2 = run_agent_investigation(
        alerts, links, llm_2, ToolRegistry(es_client, sandbox=ToolSandbox())
    )

    assert res_1["nonce"] != res_2["nonce"]
    # System prompt in messages[0] is 100% static across different sessions & nonces
    sys_1 = llm_1.snapshots[0][0]["content"]
    sys_2 = llm_2.snapshots[0][0]["content"]
    assert sys_1 == sys_2 == AGENT_SYSTEM_PROMPT
    assert res_1["nonce"] not in sys_1
    assert res_2["nonce"] not in sys_2

    # Nonce & Incident Briefing live in messages[1]
    user_1 = llm_1.snapshots[0][1]["content"]
    assert res_1["nonce"] in user_1
    assert "INCIDENT BRIEFING" in user_1
    assert "ALT-S2-A1" in user_1

    # Append-only invariant: messages[0] and messages[1] on turn 2 are byte-identical to turn 1
    assert llm_1.snapshots[1][0] == llm_1.snapshots[0][0]
    assert llm_1.snapshots[1][1] == llm_1.snapshots[0][1]
    assert len(llm_1.snapshots[1]) == len(llm_1.snapshots[0]) + 2


def test_duplicate_call_guard_blocks_repeated_tool_calls() -> None:
    es_client = create_es_client(mock_mode=True)
    alerts = AlertReader(es_client).read_alerts()[:1]
    links = generate_candidate_links(alerts)

    same_call = {
        "tool": "query_logs_by_entity",
        "params": {
            "entity_type": "host",
            "value": "ws01",
            "start_utc": "2026-12-24T07:55:00Z",
            "end_utc": "2026-12-24T08:15:00Z",
        },
    }
    llm = RecordingScriptedLLM(
        [
            {"status": "tool_call", "tool_calls": [same_call]},
            {"status": "tool_call", "tool_calls": [same_call]},
            {"status": "final", "claims": [], "summary": "done"},
        ]
    )

    # Track real executions on registry
    registry = ToolRegistry(es_client, sandbox=ToolSandbox())
    exec_count = 0
    orig_execute = registry.execute

    def counted_execute(tool_name: str, **kwargs: Any) -> dict[str, Any]:
        nonlocal exec_count
        exec_count += 1
        return orig_execute(tool_name, **kwargs)

    registry.execute = counted_execute  # type: ignore[method-assign]

    res = run_agent_investigation(alerts, links, llm, registry)
    assert exec_count == 1
    assert res["duplicate_calls_blocked"] == 1
    assert res["tool_trace"][0]["status"] == "ok"
    assert res["tool_trace"][1]["status"] == "duplicate_blocked"
    # Second tool result message is short duplicate notice, not re-injected logs
    dup_msg = llm.snapshots[2][-1]["content"]
    assert "duplicate_call" in dup_msg
    assert "reuse prior output" in dup_msg


def test_num_predict_role_caps_and_http_keep_alive_client_reuse(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured_options: list[dict[str, Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        captured_options.append(body["options"])
        return httpx.Response(
            200,
            json={"message": {"content": '{"status": "ok"}'}, "prompt_eval_count": 20, "eval_count": 5},
        )

    monkeypatch.setenv("LLM_MOCK_MODE", "false")
    monkeypatch.setenv("LLM_PROFILE", "local")
    monkeypatch.delenv("OLLAMA_NUM_PREDICT_VERIFIER", raising=False)
    monkeypatch.delenv("OLLAMA_NUM_PREDICT_AGENT", raising=False)
    monkeypatch.delenv("OLLAMA_NUM_PREDICT_TRIAGE", raising=False)

    with OllamaLLMClient(
        log_dir=tmp_path / "logs",
        transport=httpx.MockTransport(handler),
    ) as client:
        client.chat(messages=[{"role": "user", "content": "v"}], temperature=0.0, role="verifier")
        http_id_1 = id(client._http_client)

        client.chat(messages=[{"role": "user", "content": "a"}], temperature=0.3, role="agent")
        http_id_2 = id(client._http_client)

        client.chat(messages=[{"role": "user", "content": "t"}], temperature=0.3, role="triage")
        http_id_3 = id(client._http_client)

        client.chat(
            messages=[{"role": "user", "content": "custom"}],
            temperature=0.1,
            role="agent",
            num_predict=512,
        )
        http_id_4 = id(client._http_client)

        # Same persistent httpx.Client reused across all calls (Keep-Alive)
        assert http_id_1 == http_id_2 == http_id_3 == http_id_4

    # Context manager closed client cleanly
    assert client._http_client is None

    # Exact role-based num_predict caps
    assert [opt["num_predict"] for opt in captured_options] == [256, 1536, 1024, 512]

    # num_predict recorded in K1 llm_calls.jsonl
    logs = [
        json.loads(line)
        for line in (tmp_path / "logs" / "llm_calls.jsonl").read_text(encoding="utf-8").splitlines()
    ]
    assert [entry["num_predict"] for entry in logs] == [256, 1536, 1024, 512]


def test_persistent_sqlite_verifier_cache_survives_pipeline_reinstantiation(
    tmp_path: Path,
) -> None:
    es_client = create_es_client(mock_mode=True)
    db_path = tmp_path / "verifier_cache.db"
    tech_claim = Claim(
        claim_id="C-PERSIST-1",
        type="inference",
        subtype="technique",
        text="PowerShell encoded command matches T1059.001",
        fields={"technique_id": "T1059.001"},
        evidence=[
            EvidenceRef(
                index="winlogbeat-8.19.0",
                log_id="log-a1-proc",
                quotes={"process.name": "powershell.exe"},
            )
        ],
    )

    # Run 1: populate persistent SQLite cache
    cache_1 = VerifierCache(db_path)
    llm_1 = OllamaLLMClient(mock_mode=True, log_dir=tmp_path / "logs1")
    pipe_1 = VerificationPipeline(es_client, llm_1, cache=cache_1)
    res_1 = pipe_1.verify_claim(tech_claim, {"log-a1-proc"})
    assert res_1["cache_hit"] is False
    assert res_1["label"] == "supported"
    cache_1.close()

    # Run 2: brand new VerificationPipeline & VerifierCache on same DB file -> cache hit, 0 LLM calls!
    cache_2 = VerifierCache(db_path)

    class FailIfCalledLLM:
        def chat(self, *args: Any, **kwargs: Any) -> dict[str, Any]:
            raise AssertionError("LLM should not be called on persistent SQLite cache hit")

    pipe_2 = VerificationPipeline(es_client, FailIfCalledLLM(), cache=cache_2)
    res_2 = pipe_2.verify_claim(tech_claim, {"log-a1-proc"})
    assert res_2["cache_hit"] is True
    assert res_2["label"] == "supported"
    assert cache_2.stats()["cache_hits"] == 1
    cache_2.close()
