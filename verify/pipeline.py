"""Two-Layer Verification Pipeline orchestrator: L1 -> L2-Rules (0 token) -> L2-LLM + Repair."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from config.loader import Settings, load_settings
from config.schemas import Claim
from verify.cache import VerifierCache
from verify.l1_structure import verify_claim_l1
from verify.l2_llm import LLM_VERIFIER_SUBTYPES, verify_claim_l2_llm
from verify.l2_rules import (
    STRUCTURED_SUBTYPES,
    verify_claim_l2_rules,
    verify_technique_sigma_lite,
)
from verify.repair import REPAIRABLE_LABELS, RepairManager, build_repair_message
from tools.sandbox import resolve_log_id_aliases


class VerificationPipeline:
    """Coordinates L1 structure, L2-Rules (absolute priority), L2-LLM (cache + SC), and 1-pass repair."""

    def __init__(
        self,
        es_client: Any,
        llm_client: Any | None = None,
        *,
        settings: Settings | None = None,
        cache: VerifierCache | None = None,
        verifier_model: str | None = None,
        attack_map: dict[str, dict[str, Any]] | None = None,
    ) -> None:
        self.es_client = es_client
        self.llm_client = llm_client
        self.settings = settings or load_settings()
        self.cache = cache if cache is not None else VerifierCache(":memory:")
        self.verifier_model = verifier_model
        self.attack_map = attack_map

    def verify_claim(
        self,
        claim: Claim | dict[str, Any],
        seen_log_ids: set[str],
        *,
        is_critical_asset: bool | None = None,
        alias_to_real: dict[str, str] | None = None,
        alert_metadata: dict[str, Any] | list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        """Run L1 -> L2-Rules / Sigma-Lite -> L2-LLM with strict rule priority."""
        if alias_to_real:
            claim = resolve_log_id_aliases([claim], alias_to_real)[0]

        l1 = verify_claim_l1(
            claim,
            self.es_client,
            seen_log_ids,
            attack_map=self.attack_map,
        )
        quote_match_mode = l1.get("quote_match_mode")
        if l1["L1"] == "fail":
            return {
                "L1": "fail",
                "label": l1["label"],
                "method": "l1_structure",
                "reason": l1["reason"],
                "actual_values": l1["actual_values"],
                "quote_match_mode": quote_match_mode,
                "cache_hit": False,
                "votes": None,
                "needs_analyst": False,
            }

        validated_claim = claim if isinstance(claim, Claim) else Claim.model_validate(claim)
        evidence_docs = l1["evidence_docs"]

        # Deterministic L2-Rules has absolute priority (0 LLM tokens)
        if validated_claim.subtype in STRUCTURED_SUBTYPES:
            l2r = verify_claim_l2_rules(
                validated_claim,
                evidence_docs,
                settings=self.settings,
            )
            return {
                "L1": "pass",
                "label": l2r["label"],
                "method": "l2_rules",
                "reason": l2r["reason"],
                "actual_values": l2r["actual_values"],
                "quote_match_mode": quote_match_mode,
                "cache_hit": False,
                "votes": None,
                "needs_analyst": False,
                "tokens_used": 0,
            }

        # Phase 7 C.1 / Phase 08 F-01: 0-token Sigma-Lite Pre-Verifier with Scoped Alert-Evidence Binding
        if validated_claim.subtype == "technique":
            sigma_res = verify_technique_sigma_lite(
                validated_claim,
                evidence_docs,
                alert_metadata=alert_metadata,
            )
            if sigma_res is not None:
                return {
                    "L1": "pass",
                    "label": sigma_res["label"],
                    "method": "l2_sigma_lite",
                    "reason": sigma_res["reason"],
                    "actual_values": sigma_res["actual_values"],
                    "quote_match_mode": quote_match_mode,
                    "cache_hit": False,
                    "votes": None,
                    "needs_analyst": False,
                    "tokens_used": 0,
                }

        # Independent L2-LLM Verifier only for technique / intent_severity
        if validated_claim.subtype in LLM_VERIFIER_SUBTYPES:
            if self.llm_client is None:
                raise ValueError("llm_client is required to verify technique/intent_severity claims")
            l2l = verify_claim_l2_llm(
                validated_claim,
                evidence_docs,
                self.llm_client,
                cache=self.cache,
                settings=self.settings,
                verifier_model=self.verifier_model,
                is_critical_asset=is_critical_asset,
            )
            return {
                "L1": "pass",
                "label": l2l["label"],
                "confidence_level": l2l["confidence_level"],
                "method": "l2_llm",
                "reason": l2l["reason"],
                "actual_values": l2l["actual_values"],
                "quote_match_mode": quote_match_mode,
                "cache_hit": l2l["cache_hit"],
                "votes": l2l["votes"],
                "vote_count": l2l["vote_count"],
                "early_stopped": l2l.get("early_stopped", False),
                "needs_analyst": l2l["needs_analyst"],
                "cache_key": l2l["cache_key"],
            }

        raise ValueError(f"Unsupported claim subtype: {validated_claim.subtype}")

    def verify_and_repair(
        self,
        claim: Claim,
        seen_log_ids: set[str],
        *,
        repair_manager: RepairManager | None = None,
        repair_fn: Callable[[Any], Claim | None] | None = None,
        is_critical_asset: bool | None = None,
    ) -> dict[str, Any]:
        """Verify claim and optionally run the strict single-pass repair protocol."""
        initial = self.verify_claim(
            claim,
            seen_log_ids,
            is_critical_asset=is_critical_asset,
        )

        if repair_fn is None:
            repair_msg = (
                build_repair_message(claim, initial)
                if initial["label"] in REPAIRABLE_LABELS
                else None
            )
            return {
                "claim": claim.model_copy(update={"verification": initial}),
                "verification": initial,
                "repair_message": repair_msg,
                "repaired": False,
                "withdrawn": False,
                "status": (
                    "needs_repair"
                    if repair_msg is not None
                    else ("needs_analyst" if initial["label"] == "uncertain" else "accepted")
                ),
                "repair_attempts": 0,
            }

        manager = repair_manager or RepairManager()
        return manager.run_single_repair(
            claim,
            initial,
            repair_fn=repair_fn,
            verify_fn=lambda c: self.verify_claim(
                c,
                seen_log_ids,
                is_critical_asset=is_critical_asset,
            ),
        )
