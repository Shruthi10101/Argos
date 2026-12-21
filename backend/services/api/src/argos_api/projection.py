"""Projects an incident's investigation into the evidence graph.

Reading outward from the incident node:

    incident -HAS_DETECTION-> detection -CITES-> event -<ROLE>-> user | host | ip
    detection -CANDIDATE_TECHNIQUE-> technique
    incident -HAS_HYPOTHESIS-> hypothesis -SUPPORTED_BY-> event   (events behind passed predicates)
    incident -PROPOSED_ACTION-> action -TARGETS-> user | ip

Every edge carries the event IDs it was derived from. Edges of an analyst-specified action carry
``basis=analyst`` and cite only events that involve the action's target, possibly none: the
analyst's judgement is shown as such, never dressed up with unrelated evidence.

Projection is idempotent, so it is simply re-run after every change to an incident.
"""

from __future__ import annotations

from argos_core.entities import HostDirectory, event_entities
from argos_core.events import Event
from argos_core.ports import EventStore, GraphEdge, GraphNode, GraphStore, NodeKind
from argos_investigation.workflow import Investigator

SUBGRAPH_DEPTH = 3


def _event_label(event: Event) -> str:
    return f"{event.class_name.value}/{event.activity} {event.status.value}"


def _event_node(event: Event) -> GraphNode:
    props = {"time": event.time.isoformat(), "original": event.metadata.original or ""}
    return GraphNode(
        node_id=event.event_id, kind=NodeKind.EVENT, label=_event_label(event), properties=props
    )


def project_incident(
    incident_id: str,
    *,
    investigator: Investigator,
    events: EventStore,
    directory: HostDirectory,
    graph: GraphStore,
) -> None:
    incident = investigator.incident(incident_id)
    graph.upsert_node(
        GraphNode(
            node_id=incident_id,
            kind=NodeKind.INCIDENT,
            label=incident.title,
            properties={
                "status": incident.status.value,
                "investigation_state": incident.investigation_state.value,
            },
        )
    )
    graph.remove_outgoing(incident_id, ["HAS_HYPOTHESIS"])

    for detection in investigator.incident_detections(incident_id):
        graph.upsert_node(
            GraphNode(
                node_id=detection.detection_id,
                kind=NodeKind.DETECTION,
                label=detection.title,
                properties={"detector": detection.detector_id, "score": f"{detection.score:.2f}"},
            )
        )
        graph.upsert_edge(
            GraphEdge(
                source=incident_id,
                target=detection.detection_id,
                kind="HAS_DETECTION",
                event_ids=detection.event_ids,
            )
        )
        for event_id in detection.event_ids:
            event = events.get(event_id)
            if event is None:  # pragma: no cover - the evidence validator rules this out
                continue
            graph.upsert_node(_event_node(event))
            graph.upsert_edge(
                GraphEdge(
                    source=detection.detection_id,
                    target=event_id,
                    kind="CITES",
                    event_ids=(event_id,),
                )
            )
            for role, entity in event_entities(event, directory):
                graph.upsert_node(
                    GraphNode(
                        node_id=entity.key, kind=NodeKind(entity.kind.value), label=entity.value
                    )
                )
                graph.upsert_edge(
                    GraphEdge(
                        source=event_id,
                        target=entity.key,
                        kind=role.upper(),
                        event_ids=(event_id,),
                    )
                )
        for technique in detection.techniques:
            node_id = f"technique:{technique.technique_id}"
            graph.upsert_node(
                GraphNode(
                    node_id=node_id,
                    kind=NodeKind.TECHNIQUE,
                    label=f"{technique.technique_id} {technique.name}",
                    properties={"tactic": technique.tactic, "status": "candidate"},
                )
            )
            graph.upsert_edge(
                GraphEdge(
                    source=detection.detection_id,
                    target=node_id,
                    kind="CANDIDATE_TECHNIQUE",
                    event_ids=detection.event_ids,
                )
            )

    for hypothesis in investigator.hypotheses.get(incident_id, []):
        graph.upsert_node(
            GraphNode(
                node_id=hypothesis.hypothesis_id,
                kind=NodeKind.HYPOTHESIS,
                label=hypothesis.title,
                properties={
                    "kind": hypothesis.kind.value,
                    "score": f"{hypothesis.score:.2f}",
                    "rank": str(hypothesis.rank),
                },
            )
        )
        graph.upsert_edge(
            GraphEdge(
                source=incident_id,
                target=hypothesis.hypothesis_id,
                kind="HAS_HYPOTHESIS",
                event_ids=hypothesis.event_ids,
                properties={"rank": str(hypothesis.rank)},
            )
        )
        graph.remove_outgoing(hypothesis.hypothesis_id, ["SUPPORTED_BY"])
        supporting = dict.fromkeys(
            i for p in hypothesis.predicates if p.passed for i in p.event_ids
        )
        for event_id in supporting:
            event = events.get(event_id)
            if event is None:  # pragma: no cover
                continue
            graph.upsert_node(_event_node(event))
            graph.upsert_edge(
                GraphEdge(
                    source=hypothesis.hypothesis_id,
                    target=event_id,
                    kind="SUPPORTED_BY",
                    event_ids=(event_id,),
                )
            )

    for action in investigator.incident_actions(incident_id):
        basis = {"basis": action.basis.value}
        graph.upsert_node(
            GraphNode(
                node_id=action.action_id,
                kind=NodeKind.ACTION,
                label=f"{action.action_type.value} {action.target}",
                properties={"status": action.status.value, "simulated": "true", **basis},
            )
        )
        graph.upsert_edge(
            GraphEdge(
                source=incident_id,
                target=action.action_id,
                kind="PROPOSED_ACTION",
                event_ids=action.evidence_event_ids,
                properties=basis,
            )
        )
        entity = action.target_entity
        resolved = directory.resolve_ip(entity.value) if entity.kind.value == "ip" else entity
        if graph.node(resolved.key) is None:
            graph.upsert_node(
                GraphNode(
                    node_id=resolved.key, kind=NodeKind(resolved.kind.value), label=resolved.value
                )
            )
        graph.upsert_edge(
            GraphEdge(
                source=action.action_id,
                target=resolved.key,
                kind="TARGETS",
                event_ids=action.evidence_event_ids,
                properties=basis,
            )
        )
