"""Smoke-Test & Benchmark for Ollama on Laptop B / NUC 13 Pro (Agent vs Verifier + GBNF vs JSON).

Usage:
    python scripts/bench_ollama_nuc.py --dry-run
    python scripts/bench_ollama_nuc.py --base-url http://127.0.0.1:11434 \
        --agent-model qwen3.6:35b-a3b --verifier-model gemma4:26b
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path
from typing import Any

import httpx

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from agent.llm_client import DEFAULT_OLLAMA_URL, inline_json_schema  # noqa: E402
from config.schemas import Claim  # noqa: E402


def build_gbnf_test_schema() -> dict[str, Any]:
    """Build an inlined JSON Schema containing both anyOf and additionalProperties: false."""
    claim_schema = Claim.model_json_schema()
    wrapper_schema: dict[str, Any] = {
        "type": "object",
        "additionalProperties": False,
        "properties": {
            "status": {"type": "string", "enum": ["final", "need_tools"]},
            "summary": {"anyOf": [{"type": "string"}, {"type": "null"}]},
            "claims": {
                "type": "array",
                "items": claim_schema,
            },
        },
        "required": ["status", "summary", "claims"],
    }
    if "$defs" in claim_schema:
        wrapper_schema["$defs"] = claim_schema["$defs"]
    return inline_json_schema(wrapper_schema)


def _extract_metrics(data: dict[str, Any], wall_ms: float) -> dict[str, Any]:
    prompt_eval_count = int(data.get("prompt_eval_count") or 0)
    eval_count = int(data.get("eval_count") or 0)
    prompt_eval_ns = int(data.get("prompt_eval_duration") or 0)
    eval_ns = int(data.get("eval_duration") or 0)
    total_ns = int(data.get("total_duration") or 0)

    prompt_eval_ms = round(prompt_eval_ns / 1e6, 2)
    eval_ms = round(eval_ns / 1e6, 2)
    total_ms = round(total_ns / 1e6, 2)
    eval_rate = round(eval_count / (eval_ns / 1e9), 2) if eval_ns > 0 and eval_count > 0 else 0.0
    prompt_rate = (
        round(prompt_eval_count / (prompt_eval_ns / 1e9), 2)
        if prompt_eval_ns > 0 and prompt_eval_count > 0
        else 0.0
    )
    return {
        "prompt_eval_count": prompt_eval_count,
        "eval_count": eval_count,
        "prompt_eval_duration_ms": prompt_eval_ms,
        "eval_duration_ms": eval_ms,
        "total_duration_ms": total_ms,
        "wall_ms": round(wall_ms, 2),
        "prompt_eval_rate_tok_s": prompt_rate,
        "eval_rate_tok_s": eval_rate,
    }


def _call_ollama_chat(
    client: httpx.Client | None,
    *,
    base_url: str,
    payload: dict[str, Any],
    dry_run: bool,
) -> dict[str, Any]:
    if dry_run:
        # Offline synthetic timing for syntax/payload verification without any network I/O
        has_schema = isinstance(payload.get("format"), dict)
        fake_data = {
            "prompt_eval_count": 256,
            "eval_count": 64,
            "prompt_eval_duration": 180_000_000 if has_schema else 150_000_000,
            "eval_duration": 3_200_000_000 if has_schema else 2_800_000_000,
            "total_duration": 3_400_000_000 if has_schema else 2_980_000_000,
            "message": {"content": '{"status":"final","summary":"dry-run","claims":[]}'},
        }
        return _extract_metrics(fake_data, wall_ms=1.0)

    assert client is not None
    t0 = time.perf_counter()
    resp = client.post(f"{base_url.rstrip('/')}/api/chat", json=payload)
    resp.raise_for_status()
    wall_ms = (time.perf_counter() - t0) * 1000.0
    return _extract_metrics(resp.json(), wall_ms=wall_ms)


def run_benchmark(
    *,
    base_url: str,
    agent_model: str,
    verifier_model: str,
    num_ctx: int = 8192,
    timeout_sec: float = 240.0,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Run interleaved Agent+Verifier benchmark and format='json' vs inline_json_schema GBNF test."""
    gbnf_schema = build_gbnf_test_schema()
    serialized_schema = json.dumps(gbnf_schema)
    assert "$defs" not in serialized_schema and "$ref" not in serialized_schema
    assert '"anyOf"' in serialized_schema and '"additionalProperties": false' in serialized_schema

    agent_messages = [
        {
            "role": "system",
            "content": "You are a SOC investigation agent. Return strict JSON with keys status, summary, claims.",
        },
        {
            "role": "user",
            "content": (
                "log_id\t@timestamp\tevent.code\thost.name\tprocess.name\tprocess.command_line\n"
                "L01\t2026-12-24T08:00:00Z\t1\tws01\tpowershell.exe\tpowershell.exe -enc SQBFAFgA\n"
                "Output 1 concise atomic claim in JSON."
            ),
        },
    ]
    verifier_messages = [
        {
            "role": "system",
            "content": (
                "You are an independent SOC Evidence Verifier. "
                "Respond strictly as JSON with keys label, confidence_level, reason, actual_values."
            ),
        },
        {
            "role": "user",
            "content": (
                'EVIDENCE_LOGS:\n[{"log_id":"L01","source":{"event.code":"1","process.name":"powershell.exe"}}]\n\n'
                'CLAIM_TO_VERIFY:\n{"claim_id":"C1","subtype":"technique","fields":{"technique_id":"T1059.001"}}'
            ),
        },
    ]

    def _make_payload(model: str, messages: list[dict[str, str]], fmt: Any, num_predict: int) -> dict[str, Any]:
        return {
            "model": model,
            "messages": messages,
            "stream": False,
            "think": False,
            "format": fmt,
            "options": {
                "temperature": 0.0,
                "num_ctx": num_ctx,
                "num_predict": num_predict,
            },
        }

    client = None if dry_run else httpx.Client(timeout=timeout_sec)
    try:
        # 1. Interleaved Agent -> Verifier smoke test
        interleaved_agent = _call_ollama_chat(
            client,
            base_url=base_url,
            payload=_make_payload(agent_model, agent_messages, "json", 256),
            dry_run=dry_run,
        )
        interleaved_verifier = _call_ollama_chat(
            client,
            base_url=base_url,
            payload=_make_payload(verifier_model, verifier_messages, "json", 128),
            dry_run=dry_run,
        )

        # 2. Format comparison: format="json" vs inline_json_schema(...) on Agent model
        fmt_json_metrics = _call_ollama_chat(
            client,
            base_url=base_url,
            payload=_make_payload(agent_model, agent_messages, "json", 256),
            dry_run=dry_run,
        )
        fmt_gbnf_metrics = _call_ollama_chat(
            client,
            base_url=base_url,
            payload=_make_payload(agent_model, agent_messages, gbnf_schema, 256),
            dry_run=dry_run,
        )
    finally:
        if client is not None:
            client.close()

    json_rate = fmt_json_metrics["eval_rate_tok_s"]
    gbnf_rate = fmt_gbnf_metrics["eval_rate_tok_s"]
    speed_ratio = round(gbnf_rate / json_rate, 3) if json_rate > 0 else 0.0

    return {
        "dry_run": dry_run,
        "base_url": base_url,
        "agent_model": agent_model,
        "verifier_model": verifier_model,
        "num_ctx": num_ctx,
        "interleaved": {
            "agent": interleaved_agent,
            "verifier": interleaved_verifier,
        },
        "format_comparison": {
            "format_json": fmt_json_metrics,
            "inline_json_schema_gbnf": fmt_gbnf_metrics,
            "gbnf_vs_json_eval_rate_ratio": speed_ratio,
            "schema_checks": {
                "has_anyOf": '"anyOf"' in serialized_schema,
                "has_additionalProperties_false": '"additionalProperties": false' in serialized_schema,
                "has_defs_or_ref": ("$defs" in serialized_schema or "$ref" in serialized_schema),
            },
        },
    }


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Ollama Smoke-Test & GBNF Benchmark for Laptop B / NUC 13 Pro."
    )
    parser.add_argument(
        "--base-url",
        default=os.getenv("OLLAMA_BASE_URL", DEFAULT_OLLAMA_URL),
        help="Ollama base URL (default: OLLAMA_BASE_URL or http://127.0.0.1:11434).",
    )
    parser.add_argument(
        "--agent-model",
        default=os.getenv("LOCAL_AGENT_MODEL") or os.getenv("AGENT_MODEL", "qwen3.6:35b-a3b"),
        help="Agent Ollama model name.",
    )
    parser.add_argument(
        "--verifier-model",
        default=os.getenv("LOCAL_VERIFIER_MODEL") or os.getenv("VERIFIER_MODEL", "gemma4:26b"),
        help="Verifier Ollama model name.",
    )
    parser.add_argument(
        "--num-ctx",
        type=int,
        default=int(os.getenv("OLLAMA_NUM_CTX", "8192")),
        help="Context window size (default: 8192).",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=float(os.getenv("LLM_TIMEOUT_SEC", "240")),
        help="HTTP request timeout in seconds.",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Run 100%% offline without contacting Ollama (validates syntax, payloads, and inlined schema).",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    report = run_benchmark(
        base_url=args.base_url,
        agent_model=args.agent_model,
        verifier_model=args.verifier_model,
        num_ctx=args.num_ctx,
        timeout_sec=args.timeout,
        dry_run=args.dry_run,
    )
    print(json.dumps(report, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
