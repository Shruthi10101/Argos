import pytest
from argos_core.evidence import validate_evidence
from argos_core.ports import GraphEdge, GraphNode, InMemoryGraphStore, NodeKind


def test_validator_flags_unknown_event_ids(attack):
    inv = attack.investigator
    detection = next(iter(inv.detections.values()))
    forged = detection.model_copy(update={"event_ids": (*detection.event_ids, "made-up-id")})

    problems = validate_evidence(attack.events, detections=[forged])
    assert len(problems) == 1 and "made-up-id" in problems[0]


def test_records_cannot_be_built_without_evidence():
    from pydantic import ValidationError

    with pytest.raises(ValidationError):
        GraphEdge(source="a", target="b", kind="X", event_ids=())


def test_graph_store_contract():
    graph = InMemoryGraphStore()
    graph.upsert_node(GraphNode(node_id="a", kind=NodeKind.INCIDENT, label="a"))
    graph.upsert_node(GraphNode(node_id="b", kind=NodeKind.DETECTION, label="b"))
    graph.upsert_node(GraphNode(node_id="c", kind=NodeKind.EVENT, label="c"))
    graph.upsert_node(GraphNode(node_id="d", kind=NodeKind.USER, label="d"))
    with pytest.raises(KeyError):
        graph.upsert_edge(GraphEdge(source="a", target="missing", kind="X", event_ids=("c",)))
    for source, target in (("a", "b"), ("b", "c"), ("c", "d")):
        graph.upsert_edge(GraphEdge(source=source, target=target, kind="X", event_ids=("c",)))
    graph.upsert_edge(GraphEdge(source="a", target="b", kind="X", event_ids=("c",)))  # idempotent

    assert len(graph.edges()) == 3
    nodes, edges = graph.subgraph("a", 2)
    assert {n.node_id for n in nodes} == {"a", "b", "c"} and len(edges) == 2
    graph.remove_outgoing("a", ["X"])
    assert graph.outgoing("a") == []
    assert graph.subgraph("missing", 3) == ([], [])


def test_incident_graph_links_evidence_to_conclusions(attack):
    [incident_id] = attack.investigator.incidents
    nodes, edges = attack.graph.subgraph(incident_id, 3)
    kinds = {n.kind for n in nodes}
    edge_kinds = {e.kind for e in edges}

    assert kinds >= {
        NodeKind.INCIDENT,
        NodeKind.DETECTION,
        NodeKind.EVENT,
        NodeKind.USER,
        NodeKind.HOST,
        NodeKind.IP,
        NodeKind.TECHNIQUE,
        NodeKind.HYPOTHESIS,
        NodeKind.ACTION,
    }
    assert edge_kinds >= {
        "HAS_DETECTION",
        "CITES",
        "CANDIDATE_TECHNIQUE",
        "HAS_HYPOTHESIS",
        "SUPPORTED_BY",
        "PROPOSED_ACTION",
        "TARGETS",
    }
    assert all(e.event_ids for e in edges)
    assert validate_evidence(attack.events, edges=edges) == []


def test_graph_projection_is_idempotent(attack):
    [incident_id] = attack.investigator.incidents
    before = attack.graph.subgraph(incident_id, 3)
    attack._project(incident_id)
    after = attack.graph.subgraph(incident_id, 3)

    assert sorted(n.node_id for n in before[0]) == sorted(n.node_id for n in after[0])
    assert sorted(e.edge_id for e in before[1]) == sorted(e.edge_id for e in after[1])


def test_replayed_events_change_nothing(attack):
    before = (len(attack.events), len(attack.investigator.detections), len(list(attack.audit)))
    attack._ingest(attack.events.all())
    assert (
        len(attack.events),
        len(attack.investigator.detections),
        len(list(attack.audit)),
    ) == before
