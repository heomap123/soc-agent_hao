"""Step 6: Evidence-Based Triage, 3-Tier Action Policy, and Final Report Re-Verification."""

from __future__ import annotations

import json
import os
from typing import Any

from pydantic import ValidationError

from agent.llm_client import inline_json_schema
from agent.prompts import TRIAGE_SYSTEM_PROMPT
from config.loader import Settings, load_settings
from config.schemas import ActionProposal, Claim
from tools.sandbox import resolve_log_id_aliases


def build_triage_json_schema() -> dict[str, Any]:
    """Build inlined GBNF-compatible JSON Schema for Step 6 Triage report output."""
    action_schema = inline_json_schema(ActionProposal.model_json_schema())
    claim_schema = inline_json_schema(Claim.model_json_schema())
    schema: dict[str, Any] = {
        "type": "object",
        "additionalProperties": False,
        "properties": {
            "priority": {"type": "string", "enum": ["critical", "high", "medium", "low"]},
            "summary": {"type": "string"},
            "recommended_actions": {"type": "array", "items": action_schema},
            "extra_claims": {"type": "array", "items": claim_schema},
        },
        "required": ["priority", "summary", "recommended_actions"],
    }
    return inline_json_schema(schema)

# 3-tier response policy (Tier 2 & Tier 3 always require analyst approval + rollback plan)
ACTION_TYPE_TO_TIER: dict[str, int] = {
    "block_ip": 2,
    "isolate_host": 3,
    "disable_user": 3,
}

VALID_PRIORITIES: frozenset[str] = frozenset({"critical", "high", "medium", "low"})


def _build_rollback_plan(action: ActionProposal) -> str:
    if action.type == "block_ip":
        return f"Remove nftables/firewall block rule for IP '{action.target}' and verify connectivity."
    if action.type == "isolate_host":
        return f"Release network isolation on host '{action.target}' via EDR/VLAN policy and confirm agent heartbeat."
    if action.type == "disable_user":
        return f"Re-enable Active Directory account '{action.target}' and force password/Kerberos TGT reset."
    return f"Revert action '{action.type}' on target '{action.target}'."


def _normalize_priority(raw_value: Any) -> str:
    val = str(raw_value or "medium").strip().lower()
    return val if val in VALID_PRIORITIES else "medium"


def _sanitize_and_enforce_actions(
    raw_actions: list[dict[str, Any]],
    *,
    allowed_claim_ids: set[str],
    verify_enabled: bool,
) -> list[dict[str, Any]]:
    """Validate actions against ActionProposal + 3-tier policy (requires_approval=True, rollback_plan)."""
    enforced: list[dict[str, Any]] = []
    for idx, item in enumerate(raw_actions, start=1):
        if not isinstance(item, dict):
            continue
        action_type = str(item.get("type", "")).strip()
        if action_type not in ACTION_TYPE_TO_TIER:
            continue

        target = str(item.get("target", "")).strip()
        if not target:
            continue

        raw_based_on = item.get("based_on", [])
        if not isinstance(raw_based_on, list):
            raw_based_on = []

        if verify_enabled:
            based_on = [str(cid) for cid in raw_based_on if str(cid) in allowed_claim_ids]
            if not based_on:
                # Never propose a Tier 2/3 action without at least one verified supported claim
                continue
        else:
            based_on = [str(cid) for cid in raw_based_on if str(cid)]

        enforced_tier = ACTION_TYPE_TO_TIER[action_type]
        try:
            proposal = ActionProposal(
                action_id=str(item.get("action_id") or f"ACT-{idx:03d}"),
                type=action_type,  # type: ignore[arg-type]
                tier=enforced_tier,  # type: ignore[arg-type]
                target=target,
                based_on=based_on,
                requires_approval=True,
                status="pending_analyst",
            )
        except ValidationError:
            continue

        action_dict = proposal.model_dump()
        action_dict["rollback_plan"] = str(
            item.get("rollback_plan") or _build_rollback_plan(proposal)
        )
        enforced.append(action_dict)

    return enforced


def _compact_chains_for_triage(chains: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Build compact chains view for Step 6 LLM prompt without mutating original chain objects."""
    compact: list[dict[str, Any]] = []
    for ch in chains:
        if not isinstance(ch, dict):
            continue
        mitre_names: dict[str, str] = {}
        for m in ch.get("mitre_mappings") or []:
            if isinstance(m, dict) and m.get("technique_id"):
                mitre_names[str(m["technique_id"])] = str(m.get("name") or "")
        entry: dict[str, Any] = {
            "chain_id": ch.get("chain_id"),
            "alert_ids": list(ch.get("alert_ids") or []),
            "start_utc": ch.get("start_utc"),
            "end_utc": ch.get("end_utc"),
            "hosts": list(ch.get("hosts") or []),
            "users": list(ch.get("users") or []),
            "mitre_techniques": list(ch.get("mitre_techniques") or []),
        }
        if mitre_names:
            entry["mitre_names"] = mitre_names
        compact.append(entry)
    return compact


def _compact_claims_for_triage(
    claims: list[Claim],
    *,
    verify_enabled: bool,
) -> list[dict[str, Any]]:
    """Build compact claim list for Step 6 LLM prompt, retaining verdict & confidence_level in CF4."""
    compact: list[dict[str, Any]] = []
    for c in claims:
        item: dict[str, Any] = {
            "claim_id": c.claim_id,
            "type": c.type,
            "subtype": c.subtype,
            "text": c.text,
            "fields": dict(c.fields),
        }
        if verify_enabled:
            ver = c.verification or {}
            method = str(ver.get("method") or "")
            conf = ver.get("confidence_level")
            if conf is None and method in {"l2_rules", "l2_sigma_lite"}:
                conf = "deterministic"
            item["verdict"] = ver.get("label")
            item["confidence_level"] = conf
        compact.append(item)
    return compact


def generate_triage_report(
    chains: list[dict[str, Any]],
    claims: list[Claim],
    llm_client: Any,
    *,
    verify_enabled: bool = True,
    verification_pipeline: Any | None = None,
    seen_log_ids: set[str] | None = None,
    alert_metadata: dict[str, Any] | list[dict[str, Any]] | None = None,
    alias_to_real: dict[str, str] | None = None,
    real_to_index: dict[str, str] | None = None,
    settings: Settings | None = None,
    model: str | None = None,
    temperature: float | None = None,
) -> dict[str, Any]:
    """Generate Step 6 JSON triage report, enforcing verified-only basis & optional re-verification."""
    cfg = settings or load_settings()
    resolved_model = model or os.getenv("AGENT_MODEL", "qwen3.6:35b-a3b")
    resolved_temp = cfg.agent_temperature if temperature is None else temperature

    supported_claims: list[Claim] = []
    unverified_flags: list[dict[str, Any]] = []

    if verify_enabled:
        for claim in claims:
            ver = claim.verification or {}
            label = str(ver.get("label", ""))
            is_withdrawn = bool(ver.get("withdrawn", False))
            if label == "supported" and not is_withdrawn:
                supported_claims.append(claim)
            elif label == "uncertain":
                unverified_flags.append(
                    {
                        "claim_id": claim.claim_id,
                        "status": "chưa kiểm chứng",
                        "label": "uncertain",
                        "reason": str(ver.get("reason") or "Uncertain verification verdict."),
                    }
                )
            else:
                unverified_flags.append(
                    {
                        "claim_id": claim.claim_id,
                        "status": "withdrawn_or_rejected",
                        "label": label or "unverified",
                        "reason": str(ver.get("reason") or "Claim did not pass L1/L2 verification."),
                    }
                )
    else:
        # CF3 (unverified branch): pass all round-1 claims directly without verification filtering
        supported_claims = list(claims)

    uncertain_claim_ids = [
        str(f["claim_id"]) for f in unverified_flags if f.get("label") == "uncertain"
    ]
    triage_input: dict[str, Any] = {
        "chains": _compact_chains_for_triage(chains),
        "confirmed_claims": _compact_claims_for_triage(
            supported_claims,
            verify_enabled=verify_enabled,
        ),
    }
    if uncertain_claim_ids:
        triage_input["uncertain_claim_ids"] = uncertain_claim_ids

    messages = [
        {"role": "system", "content": TRIAGE_SYSTEM_PROMPT},
        {"role": "user", "content": json.dumps(triage_input, ensure_ascii=False, sort_keys=True)},
    ]

    triage_schema = build_triage_json_schema() if cfg.ollama_use_gbnf_schema else None
    raw_response = llm_client.chat(
        model=resolved_model,
        messages=messages,
        temperature=resolved_temp,
        json_schema=triage_schema,
        think=False,
        role="triage",
    )

    # Re-verify any newly synthesized factual claims in the triage report (CF4 only)
    report_reverification: list[dict[str, Any]] = []
    raw_extra_claims = raw_response.get("extra_claims") or raw_response.get("report_claims") or []
    verified_extra_claims: list[dict[str, Any]] = []

    if verify_enabled and isinstance(raw_extra_claims, list) and raw_extra_claims:
        effective_seen = set(seen_log_ids or set())
        for raw_claim in raw_extra_claims:
            try:
                parsed_claim = (
                    raw_claim if isinstance(raw_claim, Claim) else Claim.model_validate(raw_claim)
                )
            except ValidationError as exc:
                unverified_flags.append(
                    {
                        "claim_id": str(
                            raw_claim.get("claim_id", "REPORT-CLAIM-INVALID")
                            if isinstance(raw_claim, dict)
                            else "REPORT-CLAIM-INVALID"
                        ),
                        "status": "chưa kiểm chứng",
                        "label": "unsupported",
                        "reason": f"Report re-verification schema error: {exc}",
                    }
                )
                continue

            if verification_pipeline is not None:
                resolved_claim = (
                    resolve_log_id_aliases([parsed_claim], alias_to_real, real_to_index)[0]
                    if alias_to_real
                    else parsed_claim
                )
                ver_res = verification_pipeline.verify_claim(
                    resolved_claim,
                    effective_seen,
                    alert_metadata=alert_metadata,
                )
                report_reverification.append(
                    {"claim_id": resolved_claim.claim_id, "verification": ver_res}
                )
                if ver_res.get("label") == "supported":
                    verified_extra_claims.append(
                        resolved_claim.model_copy(update={"verification": ver_res}).model_dump(
                            mode="json"
                        )
                    )
                else:
                    unverified_flags.append(
                        {
                            "claim_id": resolved_claim.claim_id,
                            "status": "chưa kiểm chứng",
                            "label": str(ver_res.get("label", "unsupported")),
                            "reason": f"Report re-verification failed: {ver_res.get('reason', '')}",
                        }
                    )
            else:
                # Without a verification_pipeline in verify_enabled mode, cannot trust new claims
                unverified_flags.append(
                    {
                        "claim_id": parsed_claim.claim_id,
                        "status": "chưa kiểm chứng",
                        "label": "unverified",
                        "reason": "Report claim skipped because verification_pipeline was not provided.",
                    }
                )

    supported_claim_ids = {c.claim_id for c in supported_claims} | {
        str(c["claim_id"]) for c in verified_extra_claims
    }

    raw_actions = raw_response.get("proposed_actions") or raw_response.get("recommended_actions") or []
    proposed_actions = _sanitize_and_enforce_actions(
        raw_actions if isinstance(raw_actions, list) else [],
        allowed_claim_ids=supported_claim_ids,
        verify_enabled=verify_enabled,
    )

    priority = _normalize_priority(raw_response.get("priority") or raw_response.get("severity"))
    summary = str(raw_response.get("summary") or "Triage completed.")

    report: dict[str, Any] = {
        "priority": priority,
        "summary": summary,
        "chains": chains,
        "supported_claim_ids": sorted(supported_claim_ids),
        "verified_extra_claims": verified_extra_claims,
        "unverified_flags": unverified_flags,
        "proposed_actions": proposed_actions,
        "verify_enabled": verify_enabled,
        "report_reverification": report_reverification,
    }
    if raw_response.get("output_truncated"):
        report["output_truncated"] = True
    return report
