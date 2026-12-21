"""HTTP routes for the investigation workflow.

Domain exceptions map to fixed or client-safe messages: unknown IDs -> 404, lifecycle violations
-> 409, unacceptable approvals or analyst input -> 422.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator
from contextlib import contextmanager

from argos_core.ports import EventStore
from argos_core.records import Action, AuditRecord, Incident
from argos_core.transitions import ActionStatus, InvalidTransitionError, InvestigationState
from argos_ingestion.scenario import BruteForceC2Actor
from argos_investigation.workflow import ApprovalError, Investigator, UnknownRecordError
from fastapi import APIRouter, HTTPException

from argos_api.platform import NoSimulationError, Platform
from argos_api.projection import SUBGRAPH_DEPTH
from argos_api.schemas import (
    ActionCreateRequest,
    DecisionRequest,
    GraphEdgeOut,
    GraphOut,
    IncidentDetail,
    IncidentSummary,
    ScenarioOut,
    SimulationOut,
    SimulationRequest,
    VerifyOut,
)

# States in which proposed actions can still be approved.
_DECIDING = frozenset({InvestigationState.AWAITING_APPROVAL, InvestigationState.EXECUTING})


@contextmanager
def _domain_errors() -> Iterator[None]:
    try:
        yield
    except (UnknownRecordError, NoSimulationError) as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except InvalidTransitionError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except ApprovalError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


def _summary(inv: Investigator, incident: Incident) -> IncidentSummary:
    hypotheses = inv.hypotheses.get(incident.incident_id, [])
    verdict = inv.verdicts.get(incident.incident_id)
    return IncidentSummary(
        incident_id=incident.incident_id,
        title=incident.title,
        status=incident.status,
        investigation_state=incident.investigation_state,
        verdict=verdict.value if verdict else None,
        top_hypothesis=hypotheses[0].title if hypotheses else None,
        top_score=hypotheses[0].score if hypotheses else None,
        first_seen=incident.first_seen,
        last_seen=incident.last_seen,
        detection_count=len(incident.detection_ids),
        event_count=len(incident.event_ids),
        pending_actions=sum(
            a.status is ActionStatus.PROPOSED for a in inv.incident_actions(incident.incident_id)
        )
        if incident.investigation_state in _DECIDING
        else 0,
    )


def _cited_events(inv: Investigator, events: EventStore, incident_id: str) -> list[str]:
    ids: dict[str, None] = {}
    for detection in inv.incident_detections(incident_id):
        ids.update(dict.fromkeys(detection.event_ids))
    for hypothesis in inv.hypotheses.get(incident_id, []):
        ids.update(dict.fromkeys(hypothesis.event_ids))
    for action in inv.incident_actions(incident_id):
        ids.update(dict.fromkeys(action.evidence_event_ids))
    for result in inv.verifications.get(incident_id, []):
        for check in result.checks:
            ids.update(dict.fromkeys(check.event_ids))
    return [i for i in ids if i in events]


def create_router(get_platform: Callable[[], Platform]) -> APIRouter:
    router = APIRouter(prefix="/api", tags=["investigation"])

    @router.get("/scenarios", response_model=list[ScenarioOut])
    def scenarios() -> list[ScenarioOut]:
        return [
            ScenarioOut(
                scenario_id=s.scenario_id,
                title=s.title,
                description=s.description,
                default_seed=s.default_seed,
                duration_minutes=s.duration_minutes,
                malicious_actors=sum(isinstance(a, BruteForceC2Actor) for a in s.actors),
            )
            for s in Platform.scenarios()
        ]

    def _simulation_out(platform: Platform) -> SimulationOut:
        info = platform.info()
        return SimulationOut(**info.__dict__, incident_ids=list(platform.investigator.incidents))

    @router.post("/simulations", response_model=SimulationOut, status_code=201)
    def run_simulation(request: SimulationRequest) -> SimulationOut:
        platform = get_platform()
        with _domain_errors():
            platform.run_scenario(request.scenario_id, request.seed)
            with platform.lock:
                return _simulation_out(platform)

    @router.get("/simulations/current", response_model=SimulationOut)
    def current_simulation() -> SimulationOut:
        platform = get_platform()
        with _domain_errors(), platform.lock:
            return _simulation_out(platform)

    @router.get("/incidents", response_model=list[IncidentSummary])
    def incidents() -> list[IncidentSummary]:
        platform = get_platform()
        with platform.lock:
            inv = platform.investigator
            ordered = sorted(inv.incidents.values(), key=lambda i: (i.first_seen, i.incident_id))
            return [_summary(inv, i) for i in ordered]

    @router.get("/incidents/{incident_id}", response_model=IncidentDetail)
    def incident(incident_id: str) -> IncidentDetail:
        platform = get_platform()
        with _domain_errors(), platform.lock:
            inv = platform.investigator
            found = inv.incident(incident_id)
            verdict = inv.verdicts.get(incident_id)
            cited = [
                platform.events.get(i) for i in _cited_events(inv, platform.events, incident_id)
            ]
            return IncidentDetail(
                incident=found,
                verdict=verdict.value if verdict else None,
                detections=inv.incident_detections(incident_id),
                hypotheses=inv.hypotheses.get(incident_id, []),
                actions=inv.incident_actions(incident_id),
                verifications=inv.verifications.get(incident_id, []),
                events=sorted((e for e in cited if e is not None), key=lambda e: e.time),
                audit=platform.audit.for_incident(incident_id),
            )

    @router.get("/incidents/{incident_id}/graph", response_model=GraphOut)
    def incident_graph(incident_id: str) -> GraphOut:
        platform = get_platform()
        with _domain_errors(), platform.lock:
            platform.investigator.incident(incident_id)
            nodes, edges = platform.graph.subgraph(incident_id, SUBGRAPH_DEPTH)
            return GraphOut(
                root=incident_id,
                nodes=sorted(nodes, key=lambda n: (n.kind.value, n.node_id)),
                edges=[
                    GraphEdgeOut(
                        id=e.edge_id,
                        source=e.source,
                        target=e.target,
                        kind=e.kind,
                        event_ids=list(e.event_ids),
                        properties=e.properties,
                    )
                    for e in sorted(edges, key=lambda e: e.edge_id)
                ],
            )

    @router.post("/incidents/{incident_id}/actions", response_model=Action, status_code=201)
    def create_action(incident_id: str, request: ActionCreateRequest) -> Action:
        platform = get_platform()
        with _domain_errors():
            return platform.create_action(
                incident_id,
                action_type=request.action_type,
                target=request.target,
                rationale=request.rationale,
                analyst=request.analyst,
            )

    @router.post("/actions/{action_id}/approve", response_model=Action)
    def approve(action_id: str, request: DecisionRequest) -> Action:
        platform = get_platform()
        with _domain_errors():
            return platform.approve(action_id, approver=request.approver, reason=request.reason)

    @router.post("/actions/{action_id}/reject", response_model=Action)
    def reject(action_id: str, request: DecisionRequest) -> Action:
        platform = get_platform()
        with _domain_errors():
            return platform.reject(action_id, approver=request.approver, reason=request.reason)

    @router.post("/incidents/{incident_id}/verify", response_model=VerifyOut)
    def verify(incident_id: str) -> VerifyOut:
        platform = get_platform()
        with _domain_errors():
            result = platform.verify(incident_id)
            with platform.lock:
                return VerifyOut(
                    result=result, incident=platform.investigator.incident(incident_id)
                )

    @router.get("/audit", response_model=list[AuditRecord])
    def audit() -> list[AuditRecord]:
        platform = get_platform()
        with platform.lock:
            return list(platform.audit)

    return router
