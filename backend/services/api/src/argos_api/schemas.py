"""Request and response models for the investigation API (``/api``)."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from argos_core.detections import Detection
from argos_core.events import Event
from argos_core.ports import GraphNode
from argos_core.records import (
    Action,
    ActionType,
    AuditRecord,
    Hypothesis,
    Incident,
    VerificationResult,
)
from argos_core.transitions import IncidentStatus, InvestigationState
from pydantic import BaseModel, ConfigDict, Field

MAX_SEED = 2**31 - 1


class _Request(BaseModel):
    model_config = ConfigDict(extra="forbid")


def _generation_in() -> Any:
    return Field(
        min_length=1,
        max_length=64,
        description="The simulation generation this request was prepared against (generation_id "
        "from the simulation, incident or graph response). A command for a replaced simulation "
        "is refused with 409.",
    )


def _generation_out() -> Any:
    return Field(description="Identifies the simulation run this response belongs to.")


class ScenarioOut(BaseModel):
    scenario_id: str
    title: str
    description: str
    default_seed: int
    duration_minutes: float
    malicious_actors: int = Field(
        description="Number of scripted malicious actors in the scenario definition. "
        "Shown for orientation; detection never sees it."
    )


class SimulationRequest(_Request):
    scenario_id: str = Field(min_length=1, max_length=100)
    seed: int | None = Field(default=None, ge=0, le=MAX_SEED)


class SimulationOut(BaseModel):
    scenario_id: str
    title: str
    description: str
    seed: int
    run_id: str
    generation_id: str = _generation_out()
    start: datetime
    now: datetime
    event_count: int
    incident_ids: list[str]


class IncidentSummary(BaseModel):
    incident_id: str
    title: str
    status: IncidentStatus
    investigation_state: InvestigationState
    verdict: str | None
    top_hypothesis: str | None
    top_score: float | None
    first_seen: datetime
    last_seen: datetime
    detection_count: int
    event_count: int
    pending_actions: int = Field(
        description="Proposed actions still open for a decision; 0 once the investigation no "
        "longer accepts approvals (for example after it is resolved)."
    )


class IncidentDetail(BaseModel):
    generation_id: str = _generation_out()
    incident: Incident
    verdict: str | None
    detections: list[Detection]
    hypotheses: list[Hypothesis]
    actions: list[Action]
    verifications: list[VerificationResult]
    events: list[Event] = Field(description="Every event cited by this incident, in time order.")
    audit: list[AuditRecord]


class GraphEdgeOut(BaseModel):
    id: str
    source: str
    target: str
    kind: str
    event_ids: list[str]
    properties: dict[str, str]


class GraphOut(BaseModel):
    generation_id: str = _generation_out()
    root: str
    consistent: bool = Field(
        default=True,
        description="False while the graph projection is behind the incident's latest change "
        "(distributed deployment: the graph store is eventually consistent). Always true "
        "in-process.",
    )
    nodes: list[GraphNode]
    edges: list[GraphEdgeOut]


class DecisionRequest(_Request):
    approver: str = Field(
        min_length=1,
        max_length=100,
        description="Named human approver. Self-declared, not authenticated (local simulated "
        "MVP); not a production authorisation control.",
    )
    reason: str = Field(default="", max_length=500)
    generation_id: str = _generation_in()


class ActionCreateRequest(_Request):
    action_type: ActionType
    target: str = Field(min_length=1, max_length=200)
    rationale: str = Field(default="", max_length=500)
    analyst: str = Field(min_length=1, max_length=100)
    generation_id: str = _generation_in()


class VerifyRequest(_Request):
    generation_id: str = _generation_in()


class VerifyOut(BaseModel):
    generation_id: str = _generation_out()
    result: VerificationResult
    incident: Incident
