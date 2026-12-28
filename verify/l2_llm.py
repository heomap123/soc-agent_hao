"""Layer 2 Independent LLM Verifier with Deterministic Cache & Controlled Self-Consistency."""

from __future__ import annotations

import json
import os
from collections import Counter
from typing import Any

from agent.llm_client import inline_json_schema
from collectors.es_client import get_nested_field
from config.loader import Settings, load_settings
from config.schemas import Claim
from graph.enrich import lookup_asset
from tools.helper_tools import lookup_attack
from tools.sandbox import CORE_ECS_FIELDS, project_ecs_record
from verify.cache import (
    VerifierCache,
    build_cache_key,
    compute_artifact_hash,
    hash_evidence_docs,
    normalize_claim_for_cache,
)

LLM_VERIFIER_SUBTYPES: frozenset[str] = frozenset({"technique", "intent_severity"})
VERIFIER_PROMPT_VERSION = "v1.1"
VALID_LABELS: frozenset[str] = frozenset({"supported", "unsupported", "contradicted", "uncertain"})

# Phase 11B T3.2: Static Forensic ECS Superset (23 CORE + forensic observables/negative indicators for all 23 MITRE techniques)
_EXTRA_FORENSIC_ECS_FIELDS: tuple[str, ...] = (
    "winlog.event_data.SourceImage",
    "winlog.event_data.ScriptBlockText",
    "powershell.file.script_block_text",
    "process.executable",
    "process.parent.executable",
    "winlog.event_data.TicketEncryptionType",
    "winlog.event_data.ServiceName",
    "winlog.event_data.TicketOptions",
    "winlog.event_data.LogonType",
    "winlog.event_data.Status",
    "winlog.event_data.SubStatus",
    "winlog.event_data.FailureReason",
    "event.outcome",
    "event.dataset",
    "winlog.channel",
    "winlog.event_data.ShareName",
    "winlog.event_data.RelativeTargetName",
    "winlog.event_data.ImagePath",
    "winlog.event_data.ServiceFileName",
    "winlog.event_data.TaskName",
    "winlog.event_data.TargetUserName",
    "winlog.event_data.MemberName",
    "group.name",
    "registry.path",
    "registry.value",
    "registry.data.strings",
    "winlog.event_data.TargetObject",
    "winlog.event_data.Details",
    "file.path",
    "file.name",
    "file.hash.sha256",
    "winlog.event_data.TargetFilename",
    "url.full",
    "url.domain",
    "dns.question.name",
    "network.protocol",
)
VERIFIER_ECS_FIELDS: tuple[str, ...] = tuple(
    dict.fromkeys((*CORE_ECS_FIELDS, *_EXTRA_FORENSIC_ECS_FIELDS))
)
_VERIFIER_ECS_FIELD_SET: frozenset[str] = frozenset(VERIFIER_ECS_FIELDS)


def build_verifier_json_schema() -> dict[str, Any]:
    """Build inlined GBNF-compatible JSON Schema for L2-LLM Verifier verdict output."""
    schema: dict[str, Any] = {
        "type": "object",
        "additionalProperties": False,
        "properties": {
            "label": {
                "type": "string",
                "enum": ["supported", "unsupported", "contradicted", "uncertain"],
            },
            "confidence_level": {
                "type": "string",
                "enum": ["high", "medium", "low"],
            },
            "reason": {"type": "string"},
            "actual_values": {"type": "object"},
        },
        "required": ["label", "confidence_level", "reason", "actual_values"],
    }
    return inline_json_schema(schema)

VERIFIER_SYSTEM_PROMPT = (
    "You are an independent SOC Evidence Verifier. "
    "Evaluate the atomic claim strictly against the provided raw log evidence and MITRE ATT&CK reference. "
    "Apply this 3-question rubric:\n"
    "1. Does the cited log evidence contain all required conditions of the claim?\n"
    "2. Is there any field or value in the log evidence that contradicts the claim?\n"
    "3. Does the claim extrapolate or speculate beyond what the log data proves?\n"
    "For technique claims, also check mitre_behavioral_checklist if present: "
    "required_observables must be evidenced in the logs, and matching negative_indicators contradicts or weakens the claim.\n"
    "Respond strictly as JSON with keys: "
    '"label" ("supported" | "unsupported" | "contradicted" | "uncertain"), '
    '"confidence_level" ("high" | "medium" | "low"), '
    '"reason" (concise string, <= 35 words), and "actual_values" (object).'
)


def _extract_technique_id(fields: dict[str, Any]) -> str | None:
    for key in ("technique_id", "mitre_technique", "threat.technique.id", "technique"):
        val = fields.get(key)
        if val:
            return str(val).strip().upper()
    return None


def _detect_critical_asset(evidence_docs: list[dict[str, Any]]) -> bool:
    for doc in evidence_docs:
        host = get_nested_field(doc.get("_source", {}), "host.name")
        if host:
            asset = lookup_asset(str(host))
            if asset.get("criticality") == "critical":
                return True
    return False


def build_independent_verifier_messages(
    claim: Claim,
    evidence_docs: list[dict[str, Any]],
    *,
    attack_info: dict[str, Any] | None = None,
) -> list[dict[str, str]]:
    """Build verifier prompt with Shared Log Prefix Caching (static forensic ECS projection FIRST, claim LAST)."""
    sorted_docs = sorted(
        evidence_docs,
        key=lambda doc: (str(doc.get("_id", "")), str(doc.get("_index", ""))),
    )
    deduped_docs: list[dict[str, Any]] = []
    seen_doc_keys: set[tuple[str, str]] = set()
    for doc in sorted_docs:
        doc_key = (str(doc.get("_id", "")), str(doc.get("_index", "")))
        if doc_key in seen_doc_keys:
            continue
        seen_doc_keys.add(doc_key)
        deduped_docs.append(doc)

    logs_block = json.dumps(
        [
            {
                "index": doc.get("_index", ""),
                "log_id": doc.get("_id", ""),
                "source": project_ecs_record(
                    doc.get("_source", {}),
                    fields=VERIFIER_ECS_FIELDS,
                ),
            }
            for doc in deduped_docs
        ],
        ensure_ascii=False,
        sort_keys=True,
    )

    claim_payload: dict[str, Any] = {
        "claim": {
            "claim_id": claim.claim_id,
            "type": claim.type,
            "subtype": claim.subtype,
            "text": claim.text,
            "fields": claim.fields,
        },
    }

    # Place any cited fields outside VERIFIER_ECS_FIELDS into CLAIM_TO_VERIFY (never mutating EVIDENCE_LOGS prefix)
    cited_extra_keys: set[str] = {
        str(k) for k in claim.fields.keys() if str(k) not in _VERIFIER_ECS_FIELD_SET
    }
    for ev in claim.evidence:
        for k in ev.quotes.keys():
            sk = str(k)
            if sk not in _VERIFIER_ECS_FIELD_SET:
                cited_extra_keys.add(sk)

    if cited_extra_keys:
        extra_cited_field_values: dict[str, dict[str, Any]] = {}
        for doc in deduped_docs:
            src = doc.get("_source", {})
            doc_id = str(doc.get("_id", ""))
            found_vals: dict[str, Any] = {}
            for key in sorted(cited_extra_keys):
                val = get_nested_field(src, key)
                if val is not None:
                    found_vals[key] = val
            if found_vals:
                extra_cited_field_values[doc_id] = found_vals
        if extra_cited_field_values:
            claim_payload["extra_cited_field_values"] = extra_cited_field_values

    if attack_info is not None:
        # Deduplicate required_observables / negative_indicators out of mitre_attack_reference
        ref_copy = {
            k: v
            for k, v in attack_info.items()
            if k not in {"required_observables", "negative_indicators"}
        }
        claim_payload["mitre_attack_reference"] = ref_copy
        req_obs = attack_info.get("required_observables")
        neg_ind = attack_info.get("negative_indicators")
        if req_obs or neg_ind:
            claim_payload["mitre_behavioral_checklist"] = {
                "required_observables": list(req_obs or []),
                "negative_indicators": list(neg_ind or []),
            }
    claim_block = json.dumps(claim_payload, ensure_ascii=False, sort_keys=True)

    # Shared Log Prefix Caching: identical cited logs yield byte-identical prefix in messages[1]
    user_content = f"EVIDENCE_LOGS:\n{logs_block}\n\nCLAIM_TO_VERIFY:\n{claim_block}"
    return [
        {"role": "system", "content": VERIFIER_SYSTEM_PROMPT},
        {"role": "user", "content": user_content},
    ]


def _normalize_vote_response(raw: dict[str, Any]) -> tuple[str, str, str, dict[str, Any]]:
    label = str(raw.get("label", "uncertain")).strip().lower()
    if label not in VALID_LABELS:
        label = "uncertain"

    conf = str(raw.get("confidence_level") or raw.get("confidence") or "low").strip().lower()
    if conf not in {"high", "medium", "low"}:
        conf = "low"

    reason = str(raw.get("reason") or "")
    actual_values = raw.get("actual_values") if isinstance(raw.get("actual_values"), dict) else {}
    return label, conf, reason, actual_values


def verify_claim_l2_llm(
    claim: Claim,
    evidence_docs: list[dict[str, Any]],
    llm_client: Any,
    *,
    cache: VerifierCache | None = None,
    settings: Settings | None = None,
    verifier_model: str | None = None,
    is_critical_asset: bool | None = None,
    prompt_version: str = VERIFIER_PROMPT_VERSION,
) -> dict[str, Any]:
    """Verify technique/intent_severity claims via independent LLM + SHA-256 Cache + Self-Consistency."""
    if claim.subtype not in LLM_VERIFIER_SUBTYPES:
        raise ValueError(f"L2-LLM only handles {sorted(LLM_VERIFIER_SUBTYPES)}, got '{claim.subtype}'")

    cfg = settings or load_settings()
    model = verifier_model or os.getenv("VERIFIER_MODEL", "gemma4:26b")

    critical = (
        is_critical_asset
        if is_critical_asset is not None
        else _detect_critical_asset(evidence_docs)
    )

    attack_info: dict[str, Any] | None = None
    if claim.subtype == "technique":
        tid = _extract_technique_id(claim.fields)
        if tid:
            attack_info = lookup_attack(technique_id=tid)

    # Resolve verifier artifact metadata for cache invalidation (F-04 / EVO-13a)
    if hasattr(llm_client, "resolve_route") and not getattr(llm_client, "mock_mode", False):
        route = llm_client.resolve_route(role="verifier", model=model)
        resolved_provider = route.provider
        resolved_model = route.model
    elif hasattr(llm_client, "provider"):
        resolved_provider = str(getattr(llm_client, "provider"))
        resolved_model = model
    else:
        resolved_provider = "ollama" if cfg.llm_profile == "local" else cfg.llm_profile
        resolved_model = model

    use_gbnf = bool(getattr(llm_client, "use_gbnf_schema", cfg.ollama_use_gbnf_schema))
    artifact_hash = compute_artifact_hash(
        prompt_ver=prompt_version,
        verifier_prompt=VERIFIER_SYSTEM_PROMPT,
        provider=resolved_provider,
        model=resolved_model,
        use_gbnf_schema=use_gbnf,
        mitre_entry=attack_info,
    )

    # 1. Deterministic Cache lookup
    cache_key = build_cache_key(
        claim_normalized=normalize_claim_for_cache(claim),
        evidence_log_ids=[ev.log_id for ev in claim.evidence],
        evidence_content_hash=hash_evidence_docs(evidence_docs),
        verifier_prompt_version=f"{prompt_version}:crit={int(critical)}",
        artifact_hash=artifact_hash,
    )
    if cache is not None:
        cached = cache.get(cache_key)
        if cached is not None:
            hit_result = dict(cached)
            hit_result["cache_hit"] = True
            return hit_result

    messages = build_independent_verifier_messages(
        claim,
        evidence_docs,
        attack_info=attack_info,
    )

    verifier_schema = build_verifier_json_schema() if use_gbnf else None

    # 2. Primary vote at temp=0.0
    raw_v1 = llm_client.chat(
        model=model,
        messages=messages,
        temperature=cfg.verifier_temp_primary,
        json_schema=verifier_schema,
        think=False,
        role="verifier",
        cache_hit=False,
        votes=1,
    )
    label_1, conf_1, reason_1, actual_1 = _normalize_vote_response(raw_v1)

    # Fast path: clear high-confidence non-critical verdict -> 1 call
    if label_1 != "uncertain" and conf_1 == "high" and not critical:
        result: dict[str, Any] = {
            "label": label_1,
            "confidence_level": conf_1,
            "method": "l2_llm",
            "reason": reason_1 or "Verified with high confidence in single pass.",
            "actual_values": actual_1,
            "cache_hit": False,
            "votes": [label_1],
            "vote_count": 1,
            "early_stopped": False,
            "needs_analyst": False,
            "cache_key": cache_key,
        }
        if cache is not None:
            cache.set(cache_key, result)
        return result

    # 3. Phase 7 A.2: Early-Stopping Controlled Self-Consistency
    # Call vote 2 at temp=0.2 first; if vote 2 agrees with vote 1, STOP immediately (2/3 majority achieved).
    votes = [label_1]
    reasons = [reason_1] if reason_1 else []
    merged_actuals = dict(actual_1)

    raw_v2 = llm_client.chat(
        model=model,
        messages=messages,
        temperature=cfg.verifier_temp_vote,
        json_schema=verifier_schema,
        think=False,
        role="verifier",
        cache_hit=False,
        votes=2,
    )
    label_2, _, reason_2, actual_2 = _normalize_vote_response(raw_v2)
    votes.append(label_2)
    if reason_2:
        reasons.append(reason_2)
    merged_actuals.update(actual_2)

    if label_2 == label_1:
        final_label = label_1
        needs_analyst = final_label == "uncertain"
        result = {
            "label": final_label,
            "confidence_level": conf_1,
            "method": "l2_llm",
            "reason": (
                f"Early-stopping self-consistency agreement (2/2) for '{final_label}'. "
                + (reasons[0] if reasons else "")
            ).strip(),
            "actual_values": merged_actuals,
            "cache_hit": False,
            "votes": votes,
            "vote_count": 2,
            "early_stopped": True,
            "needs_analyst": needs_analyst,
            "cache_key": cache_key,
        }
        if cache is not None:
            cache.set(cache_key, result)
        return result

    # Votes 1 and 2 disagreed -> call tie-breaker vote 3 at temp=0.2
    raw_v3 = llm_client.chat(
        model=model,
        messages=messages,
        temperature=cfg.verifier_temp_vote,
        json_schema=verifier_schema,
        think=False,
        role="verifier",
        cache_hit=False,
        votes=3,
    )
    label_3, _, reason_3, actual_3 = _normalize_vote_response(raw_v3)
    votes.append(label_3)
    if reason_3:
        reasons.append(reason_3)
    merged_actuals.update(actual_3)

    counts = Counter(votes)
    top_label, top_count = counts.most_common(1)[0]

    if top_count >= 2:
        final_label = top_label
        needs_analyst = final_label == "uncertain"
        final_reason = (
            f"Self-consistency majority ({top_count}/3) for '{final_label}'. "
            + (reasons[0] if reasons else "")
        ).strip()
    else:
        final_label = "uncertain"
        needs_analyst = True
        final_reason = (
            f"Self-consistency votes split ({votes}); escalated to analyst as 'uncertain'."
        )

    result = {
        "label": final_label,
        "confidence_level": conf_1,
        "method": "l2_llm",
        "reason": final_reason,
        "actual_values": merged_actuals,
        "cache_hit": False,
        "votes": votes,
        "vote_count": 3,
        "early_stopped": False,
        "needs_analyst": needs_analyst,
        "cache_key": cache_key,
    }
    if cache is not None:
        cache.set(cache_key, result)
    return result
