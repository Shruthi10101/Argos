"""One contract suite per port, run against every adapter (ROADMAP Phase 3 acceptance).

EventStore: in-memory, SQL (SQLite offline, PostgreSQL in integration).
Audit log: in-memory, SQL with hash chain.
GraphStore: in-memory, in-memory projection, Neo4j (integration).
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from argos_core.ports import (
    GraphEdge,
    GraphNode,
    InMemoryAuditLog,
    InMemoryEventStore,
    InMemoryGraphStore,
    NodeKind,
)
from argos_ingestion.normalize import parse_line
from argos_pipeline.graphsync import InMemoryProjection, digest
from argos_storage.adapters import SqlAuditLog, SqlEventStore

from tests.storage.conftest import (
    NEO4J_URI,
    integration,
    make_database,
    new_generation,
    sql_params,
)

T0 = datetime(2026, 1, 1, tzinfo=UTC)


def _event(n: int, minutes: int) -> Any:
    ts = (T0 + timedelta(minutes=minutes)).strftime("%Y-%m-%d %H:%M:%S")
    event, _ = parse_line(
        f"{ts} FAILED_LOGIN user=u{n} ip=203.0.113.{n} host=srv-01 dst=10.0.0.5",
        source="contract",
        source_type="v1_keyvalue",
        position=f"contract:{n}",
    )
    assert event is not None
    return event


# ------------------------------------------------------------------ EventStore


@pytest.fixture(params=[pytest.param("memory", id="memory"), *sql_params()])
def event_store(request: pytest.FixtureRequest, tmp_path: Path) -> Iterator[Any]:
    if request.param == "memory":
        yield InMemoryEventStore()
        return
    db = make_database(request.param, tmp_path)
    yield SqlEventStore(db, new_generation(db))
    db.dispose()


def test_event_store_add_is_idempotent(event_store: Any) -> None:
    e = _event(1, 1)
    assert event_store.add(e) is True
    assert event_store.add(e) is False
    assert len(event_store) == 1
    assert e.event_id in event_store
    assert event_store.get(e.event_id) == e
    assert event_store.get("missing") is None
    assert "missing" not in event_store


def test_event_store_keeps_ingestion_order_and_window_bounds(event_store: Any) -> None:
    events = [_event(1, 5), _event(2, 1), _event(3, 10), _event(4, 3)]
    for e in events:
        event_store.add(e)
    assert [e.event_id for e in event_store.all()] == [e.event_id for e in events]
    window = event_store.between(T0 + timedelta(minutes=1), T0 + timedelta(minutes=5))
    # start is exclusive, end inclusive; ingestion order, not time order
    assert [e.event_id for e in window] == [events[0].event_id, events[3].event_id]


# ------------------------------------------------------------------ audit log


@pytest.fixture(params=[pytest.param("memory", id="memory"), *sql_params()])
def audit_log(request: pytest.FixtureRequest, tmp_path: Path) -> Iterator[Any]:
    if request.param == "memory":
        yield InMemoryAuditLog()
        return
    db = make_database(request.param, tmp_path)
    yield SqlAuditLog(db, new_generation(db))
    db.dispose()


def _append(log: Any, n: int, incident: str | None) -> Any:
    return log.append(
        time=T0 + timedelta(seconds=n),
        actor="argos",
        operation="investigation.transition",
        subject_id=f"s{n}",
        incident_id=incident,
        before="open",
        after="assessed",
        detail=f"step {n}",
    )


def test_audit_log_sequences_and_filters(audit_log: Any) -> None:
    records = [_append(audit_log, n, "inc-a" if n % 2 else "inc-b") for n in range(1, 6)]
    assert [r.sequence for r in records] == [1, 2, 3, 4, 5]
    assert list(audit_log) == records
    assert [r.sequence for r in audit_log.for_incident("inc-a")] == [1, 3, 5]


# ------------------------------------------------------------------ GraphStore


def _neo4j_store() -> Any:
    import os

    from argos_storage.neo4j_graph import Neo4jGraphStore, connect, ensure_schema

    driver = connect(
        NEO4J_URI or "",
        os.environ.get("ARGOS_TEST_NEO4J_USER", "neo4j"),
        os.environ.get("ARGOS_TEST_NEO4J_PASSWORD", ""),
    )
    ensure_schema(driver)
    return Neo4jGraphStore(driver, f"contract-{uuid.uuid4().hex[:12]}")


@pytest.fixture(
    params=[
        pytest.param("memory", id="memory"),
        pytest.param("projection", id="projection"),
        pytest.param(
            "neo4j",
            id="neo4j",
            marks=[
                *integration,
                pytest.mark.skipif(not NEO4J_URI, reason="ARGOS_TEST_NEO4J_URI not set"),
            ],
        ),
    ]
)
def graph(request: pytest.FixtureRequest) -> Iterator[Any]:
    if request.param == "memory":
        yield InMemoryGraphStore()
    elif request.param == "projection":
        yield InMemoryProjection()
    else:
        store = _neo4j_store()
        yield store
        store.drop()
        store._driver.close()


def _node(i: str, kind: NodeKind = NodeKind.EVENT, label: str = "x") -> GraphNode:
    return GraphNode(node_id=i, kind=kind, label=label, properties={"p": i})


def _edge(s: str, t: str, kind: str = "CITES", events: tuple[str, ...] = ("e1",)) -> GraphEdge:
    return GraphEdge(source=s, target=t, kind=kind, event_ids=events)


def test_graph_upserts_are_idempotent(graph: Any) -> None:
    graph.upsert_node(_node("a", NodeKind.INCIDENT))
    graph.upsert_node(_node("b"))
    graph.upsert_edge(_edge("a", "b", "HAS_DETECTION"))
    graph.upsert_edge(_edge("a", "b", "HAS_DETECTION"))
    graph.upsert_node(_node("b", label="changed"))
    assert graph.node("b").label == "changed"
    assert len(graph.nodes()) == 2
    assert [e.edge_id for e in graph.edges()] == ["a-[HAS_DETECTION]->b"]
    assert graph.node("missing") is None


def test_graph_edge_needs_existing_endpoints(graph: Any) -> None:
    graph.upsert_node(_node("a"))
    with pytest.raises(KeyError):
        graph.upsert_edge(_edge("a", "missing"))


def test_graph_remove_outgoing_only_drops_named_kinds(graph: Any) -> None:
    for n in "abc":
        graph.upsert_node(_node(n))
    graph.upsert_edge(_edge("a", "b", "HAS_HYPOTHESIS"))
    graph.upsert_edge(_edge("a", "c", "CITES"))
    graph.remove_outgoing("a", ["HAS_HYPOTHESIS"])
    assert [e.kind for e in graph.outgoing("a")] == ["CITES"]


def test_graph_subgraph_follows_outgoing_edges_within_depth(graph: Any) -> None:
    for n in "abcde":
        graph.upsert_node(_node(n))
    graph.upsert_edge(_edge("a", "b"))
    graph.upsert_edge(_edge("b", "c"))
    graph.upsert_edge(_edge("c", "d"))
    graph.upsert_edge(_edge("e", "a"))  # incoming: not followed
    nodes, edges = graph.subgraph("a", 2)
    assert sorted(n.node_id for n in nodes) == ["a", "b", "c"]
    assert sorted(e.edge_id for e in edges) == ["a-[CITES]->b", "b-[CITES]->c"]
    assert graph.subgraph("missing", 3) == ([], [])


def test_graph_edges_keep_event_ids_and_properties(graph: Any) -> None:
    graph.upsert_node(_node("a"))
    graph.upsert_node(_node("b"))
    edge = GraphEdge(
        source="a",
        target="b",
        kind="TARGETS",
        event_ids=("e2", "e1"),
        properties={"basis": "evidence"},
    )
    graph.upsert_edge(edge)
    assert graph.outgoing("a") == [edge]
    assert digest(graph.nodes(), graph.edges())["edges"] == 1


def test_projection_targets_apply_each_revision_once(graph: Any) -> None:
    if not hasattr(graph, "apply_delta"):
        pytest.skip("plain GraphStore has no projection cursor")
    ops = [
        {"op": "node", "node": _node("a").model_dump(mode="json")},
        {"op": "node", "node": _node("b").model_dump(mode="json")},
        {"op": "edge", "edge": _edge("a", "b").model_dump(mode="json")},
    ]
    assert graph.apply_delta(1, ops) is True
    assert graph.apply_delta(1, ops) is False  # redelivered: skipped
    assert graph.cursor() == 1
    with pytest.raises(ValueError):
        graph.apply_delta(3, [])  # a gap is refused
    assert len(graph.nodes()) == 2
