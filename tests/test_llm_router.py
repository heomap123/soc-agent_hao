"""Offline unit tests for 3-Profile LLM Router (local/api/hybrid) & Pre-Deployment Audit fixes."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx
import pytest

from agent.llm_client import LLMRouterClient, OllamaLLMClient, extract_clean_json, parse_llm_json
from collectors.alert_reader import AlertReader
from collectors.es_client import InMemoryESClient
from eval.labeling.blind_label_ui import create_blind_label_app
from fastapi.testclient import TestClient
from graph.candidates import generate_candidate_links
from tools.registry import ToolRegistry
from tools.sandbox import ToolSandbox


def test_extract_clean_json_strips_think_and_markdown_fences() -> None:
    noisy = (
        "<think>Let me analyze {some: 'brace'} carefully before answering.</think>\n"
        "Here is the JSON result:\n"
        "```json\n"
        '{"label": "supported", "confidence_level": "high", "reason": "Matches {log}"}\n'
        "```\n"
        "Hope that helps!"
    )
    cleaned = extract_clean_json(noisy)
    parsed = parse_llm_json(noisy)
    assert cleaned.startswith("{") and cleaned.endswith("}")
    assert parsed == {
        "label": "supported",
        "confidence_level": "high",
        "reason": "Matches {log}",
    }


def test_mock_mode_takes_precedence_over_api_and_hybrid_profiles(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("LLM_MOCK_MODE", "true")
    monkeypatch.setenv("LLM_PROFILE", "api")
    monkeypatch.setenv("API_AGENT_PROVIDER", "openai_compat")
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)

    client = OllamaLLMClient(log_dir=tmp_path / "logs")
    resp = client.chat(
        messages=[{"role": "user", "content": "Investigate alert"}],
        temperature=0.3,
        role="agent",
    )
    assert "claims" in resp
    entries = [
        json.loads(line)
        for line in (tmp_path / "logs" / "llm_calls.jsonl").read_text(encoding="utf-8").splitlines()
    ]
    assert len(entries) == 1
    assert entries[0]["mock_mode"] is True
    assert entries[0]["llm_profile"] == "api"
    assert entries[0]["provider"] == "mock"


def test_router_local_profile_with_mock_transport(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen_requests: list[dict[str, Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        seen_requests.append({"url": str(request.url), "body": body})
        content = '<think>internal reasoning</think>\n```json\n{"status": "ok", "model_echo": "' + body["model"] + '"}\n```'
        return httpx.Response(
            200,
            json={
                "message": {"content": content},
                "prompt_eval_count": 55,
                "eval_count": 15,
            },
        )

    monkeypatch.setenv("LLM_MOCK_MODE", "false")
    monkeypatch.setenv("LLM_PROFILE", "local")
    monkeypatch.setenv("OLLAMA_BASE_URL", "http://127.0.0.1:11434")
    monkeypatch.setenv("OLLAMA_NUM_CTX", "16384")
    monkeypatch.setenv("LOCAL_AGENT_MODEL", "qwen3.6:35b-a3b")
    monkeypatch.setenv("LOCAL_VERIFIER_MODEL", "gemma4:26b")
    monkeypatch.setenv("LOCAL_TRIAGE_MODEL", "qwen3.6:35b-a3b")

    client = OllamaLLMClient(log_dir=tmp_path / "logs", transport=httpx.MockTransport(handler))

    r_agent = client.chat(messages=[{"role": "user", "content": "a"}], temperature=0.3, role="agent")
    r_ver = client.chat(messages=[{"role": "user", "content": "v"}], temperature=0.0, role="verifier")
    r_tri = client.chat(messages=[{"role": "user", "content": "t"}], temperature=0.3, role="triage")

    assert r_agent["model_echo"] == "qwen3.6:35b-a3b"
    assert r_ver["model_echo"] == "gemma4:26b"
    assert r_tri["model_echo"] == "qwen3.6:35b-a3b"
    assert all(req["url"] == "http://127.0.0.1:11434/api/chat" for req in seen_requests)
    assert seen_requests[0]["body"]["think"] is False
    assert seen_requests[0]["body"]["stream"] is False
    assert seen_requests[0]["body"]["options"]["num_ctx"] == 16384

    logs = [
        json.loads(line)
        for line in (tmp_path / "logs" / "llm_calls.jsonl").read_text(encoding="utf-8").splitlines()
    ]
    assert len(logs) == 3
    assert all(entry["llm_profile"] == "local" and entry["provider"] == "ollama" for entry in logs)


def test_router_api_profile_dual_openai_endpoints_and_gemini_with_mock_transport(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen_requests: list[dict[str, Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        seen_requests.append(
            {
                "url": str(request.url),
                "headers": dict(request.headers),
                "body": body,
            }
        )
        if "generateContent" in str(request.url):
            return httpx.Response(
                200,
                json={
                    "candidates": [
                        {
                            "content": {
                                "parts": [
                                    {"text": '```json\n{"label": "supported", "confidence_level": "high"}\n```'}
                                ]
                            }
                        }
                    ],
                    "usageMetadata": {"promptTokenCount": 70, "candidatesTokenCount": 20},
                },
            )
        return httpx.Response(
            200,
            json={
                "choices": [
                    {
                        "message": {
                            "content": '<think>plan</think>{"status": "final", "endpoint": "'
                            + str(request.url)
                            + '"}'
                        }
                    }
                ],
                "usage": {"prompt_tokens": 90, "completion_tokens": 30},
            },
        )

    monkeypatch.setenv("LLM_MOCK_MODE", "false")
    monkeypatch.setenv("LLM_PROFILE", "api")
    # Agent -> OpenRouter (openai_compat #1)
    monkeypatch.setenv("API_AGENT_PROVIDER", "openai_compat")
    monkeypatch.setenv("API_AGENT_MODEL", "qwen/qwen3-32b")
    monkeypatch.setenv("API_AGENT_BASE_URL", "https://openrouter.example/api/v1")
    monkeypatch.setenv("API_AGENT_API_KEY", "or-test-key")
    # Verifier -> Gemini
    monkeypatch.setenv("API_VERIFIER_PROVIDER", "gemini")
    monkeypatch.setenv("API_VERIFIER_MODEL", "gemini-2.5-flash")
    monkeypatch.setenv("GEMINI_BASE_URL", "https://gemini.example/v1beta")
    monkeypatch.setenv("GEMINI_API_KEY", "gem-test-key")
    # Triage -> DeepSeek (openai_compat #2 with distinct URL & key)
    monkeypatch.setenv("API_TRIAGE_PROVIDER", "openai_compat")
    monkeypatch.setenv("API_TRIAGE_MODEL", "deepseek-chat")
    monkeypatch.setenv("API_TRIAGE_BASE_URL", "https://deepseek.example/v1")
    monkeypatch.setenv("API_TRIAGE_API_KEY", "ds-test-key")

    client = LLMRouterClient(log_dir=tmp_path / "logs", transport=httpx.MockTransport(handler))

    res_a = client.chat(messages=[{"role": "user", "content": "agent"}], temperature=0.3, role="agent")
    res_v = client.chat(
        messages=[
            {"role": "system", "content": "You are verifier"},
            {"role": "user", "content": "verify"},
        ],
        temperature=0.0,
        role="verifier",
    )
    res_t = client.chat(messages=[{"role": "user", "content": "triage"}], temperature=0.3, role="triage")

    assert res_a["endpoint"] == "https://openrouter.example/api/v1/chat/completions"
    assert res_v["label"] == "supported"
    assert res_t["endpoint"] == "https://deepseek.example/v1/chat/completions"

    # Verify auth headers & JSON mode flags
    assert seen_requests[0]["headers"]["authorization"] == "Bearer or-test-key"
    assert seen_requests[0]["body"]["response_format"] == {"type": "json_object"}

    assert seen_requests[1]["url"] == "https://gemini.example/v1beta/models/gemini-2.5-flash:generateContent"
    assert seen_requests[1]["headers"]["x-goog-api-key"] == "gem-test-key"
    assert seen_requests[1]["body"]["generationConfig"]["responseMimeType"] == "application/json"

    assert seen_requests[2]["headers"]["authorization"] == "Bearer ds-test-key"

    logs = [
        json.loads(line)
        for line in (tmp_path / "logs" / "llm_calls.jsonl").read_text(encoding="utf-8").splitlines()
    ]
    assert [l["provider"] for l in logs] == ["openai_compat", "gemini", "openai_compat"]
    assert all(l["llm_profile"] == "api" for l in logs)
    assert logs[1]["prompt_tokens"] == 70 and logs[1]["completion_tokens"] == 20


def test_router_hybrid_profile_mixes_ollama_gemini_and_openai_compat(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if url.endswith("/api/chat"):
            return httpx.Response(200, json={"message": {"content": '{"via": "ollama"}'}, "prompt_eval_count": 10, "eval_count": 5})
        if "generateContent" in url:
            return httpx.Response(
                200,
                json={
                    "candidates": [{"content": {"parts": [{"text": '{"via": "gemini"}'}]}}],
                    "usageMetadata": {"promptTokenCount": 12, "candidatesTokenCount": 6},
                },
            )
        return httpx.Response(
            200,
            json={
                "choices": [{"message": {"content": '{"via": "openai_compat"}'}}],
                "usage": {"prompt_tokens": 14, "completion_tokens": 7},
            },
        )

    monkeypatch.setenv("LLM_MOCK_MODE", "false")
    monkeypatch.setenv("LLM_PROFILE", "hybrid")
    monkeypatch.setenv("OLLAMA_BASE_URL", "http://127.0.0.1:11434")
    monkeypatch.setenv("HYBRID_AGENT_PROVIDER", "ollama")
    monkeypatch.setenv("HYBRID_AGENT_MODEL", "qwen3.6:35b-a3b")
    monkeypatch.setenv("HYBRID_VERIFIER_PROVIDER", "gemini")
    monkeypatch.setenv("HYBRID_VERIFIER_MODEL", "gemini-2.5-flash")
    monkeypatch.setenv("GEMINI_API_KEY", "gem-hybrid-key")
    monkeypatch.setenv("HYBRID_TRIAGE_PROVIDER", "openai_compat")
    monkeypatch.setenv("HYBRID_TRIAGE_MODEL", "deepseek-chat")
    monkeypatch.setenv("OPENAI_API_KEY", "oa-hybrid-key")

    client = OllamaLLMClient(log_dir=tmp_path / "logs", transport=httpx.MockTransport(handler))

    assert client.chat(messages=[{"role": "user", "content": "1"}], role="agent")["via"] == "ollama"
    assert client.chat(messages=[{"role": "user", "content": "2"}], role="verifier")["via"] == "gemini"
    assert client.chat(messages=[{"role": "user", "content": "3"}], role="triage")["via"] == "openai_compat"

    logs = [
        json.loads(line)
        for line in (tmp_path / "logs" / "llm_calls.jsonl").read_text(encoding="utf-8").splitlines()
    ]
    assert [l["provider"] for l in logs] == ["ollama", "gemini", "openai_compat"]
    assert all(l["llm_profile"] == "hybrid" for l in logs)


def test_audit_regression_lake01_flat_ecs_list_fields_soclab_fqdn_and_blind_sanitization(
    tmp_path: Path,
) -> None:
    # Real LAKE01 ECS style: flat dotted keys, list-valued fields, .soclab.internal FQDN, leading-zero hex logon_id
    lake01_docs = [
        {
            "_index": ".alerts-security.alerts-default",
            "_id": "ALT-LAKE-1",
            "_source": {
                "@timestamp": "2026-12-24T10:00:00Z",
                "kibana.alert.uuid": "ALT-LAKE-1",
                "kibana.alert.rule.name": "Flat ECS Alert 1",
                "kibana.alert.rule.type": "query",
                "kibana.alert.ancestors": [{"index": "winlogbeat-8.19.0", "id": "doc-parent"}],
                "host.name": ["WS01.soclab.internal"],
                "user.name": ["SOCLAB\\j.doe"],
                "lab.logon_id": ["0x0001A2B3"],
            },
        },
        {
            "_index": ".alerts-security.alerts-default",
            "_id": "ALT-LAKE-2",
            "_source": {
                "@timestamp": "2026-12-24T10:01:00Z",
                "kibana.alert.uuid": "ALT-LAKE-2",
                "kibana.alert.rule.name": "Flat ECS Alert 2",
                "kibana.alert.rule.type": "query",
                "kibana.alert.ancestors": [{"index": "winlogbeat-8.19.0", "id": "doc-child"}],
                "host.name": "ws01.soclab.internal",
                "user.name": "j.doe@soclab.internal",
                "lab.logon_id": "1a2b3",
            },
        },
        {
            "_index": "winlogbeat-8.19.0",
            "_id": "doc-parent",
            "_source": {
                "@timestamp": "2026-12-24T10:00:00Z",
                "host.name": "ws01.soclab.internal",
                "process.entity_id": "guid-flat-parent",
                "process.name": "cmd.exe",
            },
        },
        {
            "_index": "winlogbeat-8.19.0",
            "_id": "doc-child",
            "_source": {
                "@timestamp": "2026-12-24T10:01:00Z",
                "host.name": "ws01.soclab.internal",
                "process.entity_id": "guid-flat-child",
                "process.parent.entity_id": "guid-flat-parent",
                "process.name": "powershell.exe",
            },
        },
    ]

    es = InMemoryESClient(lake01_docs)
    alerts = AlertReader(es).read_alerts()
    assert alerts[0].entities["host"] == "ws01"
    assert alerts[0].entities["user"] == "j.doe"
    assert alerts[0].entities["logon_id"] == "0x1a2b3"
    assert alerts[1].entities["logon_id"] == "0x1a2b3"

    # Candidate link matches normalized hex logon_id + parent-child across flat ECS keys
    links = generate_candidate_links(alerts)
    assert len(links) == 1
    assert links[0].strength == "strong"
    assert "same_logon_id_non_shared_host" in links[0].basis

    # get_process_tree matches .soclab.internal host & flat process.parent.entity_id
    reg = ToolRegistry(es, sandbox=ToolSandbox())
    tree = reg.execute(
        "get_process_tree",
        host="ws01",
        process_guid="guid-flat-child",
        start_utc="2026-12-24T09:55:00Z",
        end_utc="2026-12-24T10:05:00Z",
    )
    assert {r["log_id"] for r in tree["rows"]} == {"doc-parent", "doc-child"}

    # Blind UI strips nested claim.verification and verifier_repaired
    app = create_blind_label_app(db_path=tmp_path / "blind_audit.db")
    client = TestClient(app)
    client.post(
        "/api/items/load",
        json={
            "items": [
                {
                    "item_id": "BLIND-AUD-1",
                    "config": "CF4",
                    "verifier_repaired": True,
                    "claim": {
                        "claim_id": "C-AUD",
                        "type": "fact",
                        "subtype": "process_execution",
                        "text": "test",
                        "fields": {},
                        "verification": {"label": "supported", "method": "l2_rules"},
                    },
                    "evidence_logs": [],
                }
            ]
        },
    )
    nxt = client.get("/api/next?annotator=M1").json()["item"]
    assert "verifier_repaired" not in nxt
    assert "verification" not in nxt["claim"]
