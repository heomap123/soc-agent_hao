"""Layer 1 (L1) Structural & Verbatim Citation Verifier (0 LLM tokens, absolute priority)."""

from __future__ import annotations

from typing import Any

from pydantic import ValidationError

from agent.security import sanitize_tsv_cell
from collectors.es_client import get_nested_field
from config.schemas import Claim
from graph.merge import load_attack_offline
from tools.sandbox import resolve_log_id_aliases


def _normalize_quote_text(value: Any) -> str:
    return " ".join(str(value).strip().lower().split())


def _match_scalar_quote(quoted: Any, actual: Any) -> str | None:
    """Match quoted value against raw ES scalar first; fallback to sanitize_tsv_cell ONLY if S(x) != x."""
    if actual is None:
        return None
    norm_quoted = _normalize_quote_text(quoted)
    raw_str = str(actual)
    if norm_quoted == _normalize_quote_text(raw_str):
        return "raw"
    sanitized_str = sanitize_tsv_cell(raw_str)
    if sanitized_str != raw_str and norm_quoted == _normalize_quote_text(sanitized_str):
        return "sanitized_projection"
    return None


def _match_quote_with_mode(quoted: Any, actual: Any) -> str | None:
    if actual is None:
        return None
    if isinstance(actual, list):
        for item in actual:
            if _match_scalar_quote(quoted, item) == "raw":
                return "raw"
        raw_joined = ",".join(str(x) for x in actual if x is not None)
        if _match_scalar_quote(quoted, raw_joined) == "raw":
            return "raw"
        for item in actual:
            if _match_scalar_quote(quoted, item) == "sanitized_projection":
                return "sanitized_projection"
        if _match_scalar_quote(quoted, raw_joined) == "sanitized_projection":
            return "sanitized_projection"
        return None
    return _match_scalar_quote(quoted, actual)


def _quote_matches(quoted: Any, actual: Any) -> bool:
    return _match_quote_with_mode(quoted, actual) is not None


def _fetch_log_doc(es_client: Any, index: str, log_id: str) -> dict[str, Any] | None:
    try:
        doc = es_client.get(index=index, id=log_id)
        if doc and doc.get("_source") is not None:
            return doc
    except Exception:
        pass

    try:
        resp = es_client.search(
            index=index,
            query={"term": {"_id": log_id}},
            size=1,
        )
        hits = resp.get("hits", {}).get("hits", [])
        if hits:
            return hits[0]
    except Exception:
        pass

    return None


def _extract_technique_id(fields: dict[str, Any]) -> str | None:
    for key in ("technique_id", "mitre_technique", "threat.technique.id", "technique"):
        val = fields.get(key)
        if val:
            return str(val).strip().upper()
    return None


def verify_claim_l1(
    claim: Claim | dict[str, Any],
    es_client: Any,
    seen_log_ids: set[str],
    *,
    attack_map: dict[str, dict[str, Any]] | None = None,
    alias_to_real: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Run L1 deterministic structural, existence, seen_log_ids, verbatim quote, and MITRE checks."""
    if alias_to_real:
        claim = resolve_log_id_aliases([claim], alias_to_real)[0]

    # 1. Validate Pydantic v2 Claim schema
    try:
        validated = claim if isinstance(claim, Claim) else Claim.model_validate(claim)
    except ValidationError as exc:
        return {
            "L1": "fail",
            "label": "unsupported",
            "method": "l1_structure",
            "reason": f"Claim schema validation failed: {exc}",
            "actual_values": {},
            "evidence_docs": [],
            "quote_match_mode": None,
            "cache_hit": False,
            "votes": None,
        }

    if not validated.evidence:
        return {
            "L1": "fail",
            "label": "unsupported",
            "method": "l1_structure",
            "reason": "Claim has no evidence references.",
            "actual_values": {},
            "evidence_docs": [],
            "quote_match_mode": None,
            "cache_hit": False,
            "votes": None,
        }

    evidence_docs: list[dict[str, Any]] = []
    actual_values: dict[str, Any] = {}
    quote_match_mode: str | None = None

    # 2, 3, 4. Check seen_log_ids, existence in ES, and verbatim quotes
    for ev in validated.evidence:
        if ev.log_id not in seen_log_ids:
            return {
                "L1": "fail",
                "label": "unsupported",
                "method": "l1_structure",
                "reason": f"Cited log_id '{ev.log_id}' was never returned by any tool in this session.",
                "actual_values": {"seen_log_ids_missing": ev.log_id},
                "evidence_docs": evidence_docs,
                "quote_match_mode": quote_match_mode,
                "cache_hit": False,
                "votes": None,
            }

        doc = _fetch_log_doc(es_client, ev.index, ev.log_id)
        if doc is None:
            return {
                "L1": "fail",
                "label": "unsupported",
                "method": "l1_structure",
                "reason": f"Cited log_id '{ev.log_id}' does not exist in index '{ev.index}'.",
                "actual_values": {"missing_log_id": ev.log_id},
                "evidence_docs": evidence_docs,
                "quote_match_mode": quote_match_mode,
                "cache_hit": False,
                "votes": None,
            }

        evidence_docs.append(doc)
        source = doc.get("_source", {})

        for field_name, quoted_value in ev.quotes.items():
            actual = get_nested_field(source, field_name)
            if actual is None:
                actual_values[field_name] = None
                return {
                    "L1": "fail",
                    "label": "unsupported",
                    "method": "l1_structure",
                    "reason": f"Quoted field '{field_name}' does not exist in log '{ev.log_id}'.",
                    "actual_values": actual_values,
                    "evidence_docs": evidence_docs,
                    "quote_match_mode": quote_match_mode,
                    "cache_hit": False,
                    "votes": None,
                }
            matched_mode = _match_quote_with_mode(quoted_value, actual)
            if matched_mode is None:
                actual_values[field_name] = actual
                return {
                    "L1": "fail",
                    "label": "contradicted",
                    "method": "l1_structure",
                    "reason": (
                        f"Quoted value for '{field_name}' in log '{ev.log_id}' does not match "
                        f"source log (claimed={quoted_value!r}, actual={actual!r})."
                    ),
                    "actual_values": actual_values,
                    "evidence_docs": evidence_docs,
                    "quote_match_mode": quote_match_mode,
                    "cache_hit": False,
                    "votes": None,
                }
            if matched_mode == "sanitized_projection":
                quote_match_mode = "sanitized_projection"
            elif quote_match_mode is None:
                quote_match_mode = "raw"

    # 5. Validate MITRE ATT&CK technique ID offline for technique claims
    if validated.subtype == "technique":
        mitre_db = attack_map if attack_map is not None else load_attack_offline()
        tid = _extract_technique_id(validated.fields)
        if not tid or tid not in mitre_db:
            return {
                "L1": "fail",
                "label": "unsupported",
                "method": "l1_structure",
                "reason": f"Invalid or unknown MITRE ATT&CK technique_id '{tid}' in attack_offline.json.",
                "actual_values": {"technique_id": tid},
                "evidence_docs": evidence_docs,
                "quote_match_mode": quote_match_mode,
                "cache_hit": False,
                "votes": None,
            }

    return {
        "L1": "pass",
        "label": "supported",
        "method": "l1_structure",
        "reason": "All L1 structural, seen_log_ids, verbatim quote, and MITRE checks passed.",
        "actual_values": {},
        "evidence_docs": evidence_docs,
        "quote_match_mode": quote_match_mode,
        "cache_hit": False,
        "votes": None,
    }
