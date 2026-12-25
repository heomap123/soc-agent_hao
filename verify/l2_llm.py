"""Layer 2 Independent LLM Verifier with Deterministic Cache & Controlled Self-Consistency."""

from __future__ import annotations

import json
import os
from collections import Counter
from typing import Any

from collectors.es_client import get_nested_field
from config.loader import Settings, load_settings
from config.schemas import Claim
from graph.enrich import lookup_asset
from tools.helper_tools import lookup_attack
from verify.cache import (
    VerifierCache,
    build_cache_key,
    compute_artifact_hash,
    hash_evidence_docs,
    normalize_claim_for_cache,
)

LLM_VERIFIER_SUBTYPES: frozenset[str] = frozenset({"technique", "intent_severity"})
VERIFIER_PROMPT_VERSION = "v1.0"
VALID_LABELS: frozenset[str] = frozenset({"supported", "unsupported", "contradicted", "uncertain"})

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
    '"reason" (string), and "actual_values" (object).'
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
    """Build verifier prompt with Shared Log Prefix Caching (sorted logs FIRST, claim LAST; NEVER agent reasoning)."""
    sorted_docs = sorted(
        evidence_docs,
        key=lambda doc: (str(doc.get("_id", "")), str(doc.get("_index", ""))),
    )
    logs_block = json.dumps(
        [
            {
                "index": doc.get("_index", ""),
                "log_id": doc.get("_id", ""),
                "source": doc.get("_source", {}),
            }
            for doc in sorted_docs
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
    if attack_info is not None:
        claim_payload["mitre_attack_reference"] = attack_info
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

    # 2. Primary vote at temp=0.0
    raw_v1 = llm_client.chat(
        model=model,
        messages=messages,
        temperature=cfg.verifier_temp_primary,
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
