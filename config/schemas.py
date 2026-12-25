"""Pydantic v2 data schemas for soc-agent (Phase 1 Foundation)."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

ClaimType = Literal["fact", "inference"]
ClaimSubtype = Literal[
    "process_execution",
    "logon",
    "network_connection",
    "file_event",
    "time_order",
    "same_chain",
    "technique",
    "intent_severity",
]
LinkStrength = Literal["strong", "medium", "weak"]
RuleType = Literal["query", "threshold"]
VerificationLabel = Literal["supported", "unsupported", "contradicted", "uncertain"]
ActionType = Literal["block_ip", "isolate_host", "disable_user"]
ActionTier = Literal[2, 3]


class EvidenceRef(BaseModel):
    """Reference to an underlying log document supporting a claim."""

    model_config = ConfigDict(extra="forbid")

    index: str = Field(..., min_length=1)
    log_id: str = Field(..., min_length=1)
    quotes: dict[str, Any] = Field(default_factory=dict)


class Claim(BaseModel):
    """Atomic claim produced by the investigation agent (Evidence-First field ordering)."""

    model_config = ConfigDict(extra="forbid")

    claim_id: str = Field(..., min_length=1)
    evidence: list[EvidenceRef]
    fields: dict[str, Any]
    type: ClaimType
    subtype: ClaimSubtype
    text: str = Field(..., min_length=1)
    verification: dict[str, Any] = Field(default_factory=dict)


class CandidateLink(BaseModel):
    """Candidate correlation link between two alerts produced by the entity graph."""

    model_config = ConfigDict(extra="forbid")

    link_id: str = Field(..., min_length=1)
    from_alert: str = Field(..., min_length=1)
    to_alert: str = Field(..., min_length=1)
    strength: LinkStrength
    basis: list[str]
    adjustments: list[str] = Field(default_factory=list)
    entities: dict[str, Any] = Field(default_factory=dict)
    evidence: list[str] = Field(default_factory=list)
    verification: str = "pending"


class NormalizedAlert(BaseModel):
    """Normalized alert schema supporting Elastic/I4 query and threshold alerts."""

    model_config = ConfigDict(extra="forbid")

    alert_id: str = Field(..., min_length=1)
    rule_name: str = Field(..., min_length=1)
    rule_type: RuleType
    mitre_techniques: list[str] = Field(default_factory=list)
    timestamp_utc: datetime
    entities: dict[str, Any] = Field(default_factory=dict)
    evidence_resolution: dict[str, Any] = Field(default_factory=dict)


class RepairMessage(BaseModel):
    """Feedback message sent back to the agent for single-pass claim repair."""

    model_config = ConfigDict(extra="forbid")

    claim_id: str = Field(..., min_length=1)
    label: VerificationLabel
    reason: str = Field(..., min_length=1)
    actual_values: dict[str, Any] = Field(default_factory=dict)
    allowed: list[str]
    extra_tool_rounds: int = Field(default=2, ge=0)


class ActionProposal(BaseModel):
    """Response action proposal (Tier 2/3 always require analyst approval)."""

    model_config = ConfigDict(extra="forbid")

    action_id: str = Field(..., min_length=1)
    type: ActionType
    tier: ActionTier
    target: str = Field(..., min_length=1)
    based_on: list[str]
    requires_approval: bool = True
    status: str = "pending_analyst"

    @model_validator(mode="after")
    def _enforce_approval_policy(self) -> ActionProposal:
        if self.tier in (2, 3) and not self.requires_approval:
            raise ValueError("Tier 2 and Tier 3 actions must always have requires_approval=True")
        return self
