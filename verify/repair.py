"""Single-pass claim repair protocol (max 1 repair per claim, mandatory L1+L2 re-verification)."""

from __future__ import annotations

import re
from collections.abc import Callable
from typing import Any

from config.schemas import Claim, RepairMessage

ALLOWED_REPAIR_ACTIONS: list[str] = ["revise", "cite_other_log", "withdraw"]
REPAIRABLE_LABELS: frozenset[str] = frozenset({"unsupported", "contradicted"})


def mask_real_ids_with_aliases(value: Any, real_to_alias: dict[str, str]) -> Any:
    """Recursively replace real ES _ids with session short aliases (L01..) via single-pass boundary regex."""
    if not real_to_alias:
        return value

    # Keep only non-empty keys/values and sort descending by key length for longest-first alternation
    cleaned_map: dict[str, str] = {
        str(real_id): str(alias)
        for real_id, alias in real_to_alias.items()
        if str(real_id) and str(alias)
    }
    if not cleaned_map:
        return value

    sorted_ids = sorted(cleaned_map.keys(), key=len, reverse=True)
    pattern = re.compile(
        r"(?<![A-Za-z0-9_-])(?:"
        + "|".join(re.escape(k) for k in sorted_ids)
        + r")(?![A-Za-z0-9_-])"
    )

    def _mask(node: Any) -> Any:
        if isinstance(node, str):
            return pattern.sub(lambda m: cleaned_map[m.group(0)], node)
        if isinstance(node, list):
            return [_mask(item) for item in node]
        if isinstance(node, tuple):
            return tuple(_mask(item) for item in node)
        if isinstance(node, dict):
            return {
                (_mask(k) if isinstance(k, str) else k): _mask(v)
                for k, v in node.items()
            }
        return node

    return _mask(value)


def alias_repair_message(msg: RepairMessage, real_to_alias: dict[str, str]) -> RepairMessage:
    """Return a copy of RepairMessage with all real ES _ids mapped back to short aliases (L01..)."""
    if not real_to_alias:
        return msg
    masked_reason = mask_real_ids_with_aliases(msg.reason, real_to_alias)
    masked_actuals = mask_real_ids_with_aliases(msg.actual_values, real_to_alias)
    return msg.model_copy(
        update={
            "reason": masked_reason,
            "actual_values": masked_actuals if isinstance(masked_actuals, dict) else {},
        }
    )


def alias_claim_log_ids(claim: Claim, real_to_alias: dict[str, str]) -> Claim:
    """Return a copy of Claim with evidence log_ids and embedded IDs mapped back to short aliases (L01..)."""
    if not real_to_alias:
        return claim
    new_ev = [
        ev.model_copy(update={"log_id": real_to_alias.get(ev.log_id, ev.log_id)})
        for ev in claim.evidence
    ]
    masked_fields = mask_real_ids_with_aliases(claim.fields, real_to_alias)
    masked_text = mask_real_ids_with_aliases(claim.text, real_to_alias)
    masked_ver = mask_real_ids_with_aliases(claim.verification, real_to_alias)
    return claim.model_copy(
        update={
            "evidence": new_ev,
            "fields": masked_fields if isinstance(masked_fields, dict) else claim.fields,
            "text": masked_text if isinstance(masked_text, str) else claim.text,
            "verification": masked_ver if isinstance(masked_ver, dict) else claim.verification,
        }
    )


def build_repair_message(
    claim: Claim,
    verification_result: dict[str, Any],
    *,
    extra_tool_rounds: int = 2,
    real_to_alias: dict[str, str] | None = None,
) -> RepairMessage:
    """Create a RepairMessage with ground-truth actual_values from real log records."""
    label = str(verification_result.get("label", "unsupported"))
    reason = str(verification_result.get("reason") or "Verification failed.")
    actual_values = verification_result.get("actual_values")
    if not isinstance(actual_values, dict):
        actual_values = {}

    msg = RepairMessage(
        claim_id=claim.claim_id,
        label=label,  # type: ignore[arg-type]
        reason=reason,
        actual_values=actual_values,
        allowed=list(ALLOWED_REPAIR_ACTIONS),
        extra_tool_rounds=extra_tool_rounds,
    )
    if real_to_alias:
        return alias_repair_message(msg, real_to_alias)
    return msg


class RepairManager:
    """Enforces at most 1 repair attempt per claim_id; withdraws claims that still fail."""

    def __init__(self, *, extra_tool_rounds: int = 2) -> None:
        self.max_repairs_per_claim: int = 1
        self.extra_tool_rounds: int = extra_tool_rounds
        self.repair_attempts: dict[str, int] = {}

    def attempts_for(self, claim_id: str) -> int:
        return self.repair_attempts.get(claim_id, 0)

    def can_repair(self, claim_id: str) -> bool:
        return self.attempts_for(claim_id) < self.max_repairs_per_claim

    def request_repair(
        self,
        claim: Claim,
        verification_result: dict[str, Any],
        *,
        real_to_alias: dict[str, str] | None = None,
    ) -> RepairMessage | None:
        """Issue a RepairMessage if claim failed and has not yet used its single repair attempt."""
        label = str(verification_result.get("label", ""))
        if label not in REPAIRABLE_LABELS:
            return None
        if not self.can_repair(claim.claim_id):
            return None

        self.repair_attempts[claim.claim_id] = self.attempts_for(claim.claim_id) + 1
        return build_repair_message(
            claim,
            verification_result,
            extra_tool_rounds=self.extra_tool_rounds,
            real_to_alias=real_to_alias,
        )

    def run_single_repair(
        self,
        claim: Claim,
        initial_result: dict[str, Any],
        *,
        repair_fn: Callable[[RepairMessage], Claim | None],
        verify_fn: Callable[[Claim], dict[str, Any]],
    ) -> dict[str, Any]:
        """Execute at most 1 repair attempt and re-verify the revised claim through full L1+L2."""
        initial_label = str(initial_result.get("label", ""))
        if initial_label not in REPAIRABLE_LABELS:
            return {
                "claim": claim.model_copy(update={"verification": initial_result}),
                "verification": initial_result,
                "repair_message": None,
                "repaired": False,
                "withdrawn": False,
                "status": "needs_analyst" if initial_label == "uncertain" else "accepted",
                "repair_attempts": self.attempts_for(claim.claim_id),
            }

        repair_msg = self.request_repair(claim, initial_result)
        if repair_msg is None:
            return {
                "claim": claim.model_copy(update={"verification": initial_result}),
                "verification": initial_result,
                "repair_message": None,
                "repaired": False,
                "withdrawn": True,
                "status": "withdrawn",
                "repair_attempts": self.attempts_for(claim.claim_id),
            }

        revised_claim = repair_fn(repair_msg)
        if revised_claim is None:
            return {
                "claim": claim.model_copy(update={"verification": initial_result}),
                "verification": initial_result,
                "repair_message": repair_msg,
                "repaired": False,
                "withdrawn": True,
                "status": "withdrawn",
                "repair_attempts": self.attempts_for(claim.claim_id),
            }

        # Mandatory full re-verification (L1 + L2) on the revised claim
        reverified = verify_fn(revised_claim)
        final_label = str(reverified.get("label", ""))
        still_failed = final_label in REPAIRABLE_LABELS

        return {
            "claim": revised_claim.model_copy(update={"verification": reverified}),
            "verification": reverified,
            "repair_message": repair_msg,
            "repaired": not still_failed,
            "withdrawn": still_failed,
            "status": (
                "withdrawn"
                if still_failed
                else ("needs_analyst" if final_label == "uncertain" else "accepted")
            ),
            "repair_attempts": self.attempts_for(claim.claim_id),
        }
