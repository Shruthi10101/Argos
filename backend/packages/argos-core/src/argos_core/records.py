"""Incidents, hypotheses, response actions, verification results and audit records.

Every record that states a conclusion carries the event IDs supporting it, so the evidence
validator (``argos_core.evidence``) can check that nothing is asserted without evidence.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field

from argos_core.entities import EntityKind, EntityRef
from argos_core.transitions import ActionStatus, IncidentStatus, InvestigationState

RECORD_NAMESPACE = uuid.UUID("c3e1b7a4-6d2f-4e8a-9b15-7f0d2a6c8e94")


def record_id(*parts: str) -> str:
    return str(uuid.uuid5(RECORD_NAMESPACE, "|".join(parts)))


class Incident(BaseModel):
    model_config = ConfigDict(extra="forbid", json_schema_serialization_defaults_required=True)

    incident_id: str
    title: str
    status: IncidentStatus = IncidentStatus.OPEN
    investigation_state: InvestigationState = InvestigationState.OPEN
    detection_ids: list[str] = Field(default_factory=list)
    event_ids: list[str] = Field(default_factory=list)
    entity_keys: list[str] = Field(default_factory=list)
    first_seen: datetime
    last_seen: datetime


class HypothesisKind(StrEnum):
    MALICIOUS = "malicious"
    BENIGN = "benign"


class PredicateResult(BaseModel):
    """One expected-evidence check for a hypothesis, with the events it examined."""

    model_config = ConfigDict(
        frozen=True, extra="forbid", json_schema_serialization_defaults_required=True
    )

    predicate_id: str
    description: str
    weight: float = Field(gt=0)
    passed: bool
    detail: str
    event_ids: tuple[str, ...] = Field(min_length=1)


class Hypothesis(BaseModel):
    model_config = ConfigDict(
        frozen=True, extra="forbid", json_schema_serialization_defaults_required=True
    )

    hypothesis_id: str
    incident_id: str
    template_id: str
    title: str
    kind: HypothesisKind
    prior: float = Field(ge=0.0, le=1.0)
    score: float = Field(ge=0.0, le=1.0)
    rank: int = Field(ge=1)
    predicates: tuple[PredicateResult, ...] = Field(min_length=1)

    @property
    def event_ids(self) -> tuple[str, ...]:
        seen: dict[str, None] = {}
        for predicate in self.predicates:
            for event_id in predicate.event_ids:
                seen.setdefault(event_id, None)
        return tuple(seen)


class ActionType(StrEnum):
    BLOCK_IP = "block_ip"
    DISABLE_ACCOUNT = "disable_account"


class Action(BaseModel):
    """A simulated response action. Status changes only via the approval workflow."""

    model_config = ConfigDict(extra="forbid", json_schema_serialization_defaults_required=True)

    action_id: str
    incident_id: str
    action_type: ActionType
    target: str
    rationale: str
    proposed_by: str
    evidence_event_ids: tuple[str, ...] = Field(min_length=1)
    status: ActionStatus = ActionStatus.PROPOSED
    decided_by: str | None = None
    decision_reason: str | None = None
    executed_at: datetime | None = None

    @property
    def target_entity(self) -> EntityRef:
        kind = EntityKind.IP if self.action_type is ActionType.BLOCK_IP else EntityKind.USER
        return EntityRef(kind=kind, value=self.target)


class VerificationCheck(BaseModel):
    model_config = ConfigDict(
        frozen=True, extra="forbid", json_schema_serialization_defaults_required=True
    )

    check_id: str
    description: str
    passed: bool
    detail: str
    event_ids: tuple[str, ...] = Field(min_length=1)


class VerificationResult(BaseModel):
    model_config = ConfigDict(
        frozen=True, extra="forbid", json_schema_serialization_defaults_required=True
    )

    incident_id: str
    passed: bool
    window_start: datetime
    window_end: datetime
    action_ids: tuple[str, ...]
    checks: tuple[VerificationCheck, ...] = Field(min_length=1)


class AuditRecord(BaseModel):
    model_config = ConfigDict(
        frozen=True, extra="forbid", json_schema_serialization_defaults_required=True
    )

    sequence: int
    time: datetime
    actor: str
    operation: str
    subject_id: str
    incident_id: str | None
    before: str | None
    after: str | None
    detail: str
