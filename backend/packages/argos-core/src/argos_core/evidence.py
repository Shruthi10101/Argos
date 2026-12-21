"""Evidence validator: every conclusion must cite events that exist.

Used by tests (as an invariant over whole pipeline runs) and available to services as a guard.
An empty result means every detection, hypothesis predicate, action, verification check and
graph edge references only stored events, and that every edge cites at least one event unless it
records an analyst's decision (``properties["basis"] == "analyst"``), which is a judgement rather
than a claim derived from events.
"""

from __future__ import annotations

from collections.abc import Container, Iterable

from argos_core.detections import Detection
from argos_core.ports import GraphEdge
from argos_core.records import Action, ActionBasis, Hypothesis, VerificationResult

ANALYST_BASIS = ActionBasis.ANALYST.value


def _missing(kind: str, subject: str, ids: Iterable[str], known: Container[str]) -> list[str]:
    missing = [i for i in ids if i not in known]
    return [f"{kind} {subject} cites unknown events: {missing}"] if missing else []


def validate_evidence(
    known_event_ids: Container[str],
    *,
    detections: Iterable[Detection] = (),
    hypotheses: Iterable[Hypothesis] = (),
    actions: Iterable[Action] = (),
    verifications: Iterable[VerificationResult] = (),
    edges: Iterable[GraphEdge] = (),
) -> list[str]:
    problems: list[str] = []
    for detection in detections:
        problems += _missing(
            "detection", detection.detection_id, detection.event_ids, known_event_ids
        )
    for hypothesis in hypotheses:
        for predicate in hypothesis.predicates:
            problems += _missing(
                "hypothesis predicate",
                f"{hypothesis.template_id}/{predicate.predicate_id}",
                predicate.event_ids,
                known_event_ids,
            )
    for action in actions:
        problems += _missing("action", action.action_id, action.evidence_event_ids, known_event_ids)
    for result in verifications:
        for check in result.checks:
            problems += _missing(
                "verification check", check.check_id, check.event_ids, known_event_ids
            )
        for outcome in result.action_outcomes:
            problems += _missing(
                "action outcome", outcome.action_id, outcome.event_ids, known_event_ids
            )
    for edge in edges:
        if not edge.event_ids and edge.properties.get("basis") != ANALYST_BASIS:
            problems.append(f"edge {edge.edge_id} has no supporting events")
        problems += _missing("edge", edge.edge_id, edge.event_ids, known_event_ids)
    return problems
