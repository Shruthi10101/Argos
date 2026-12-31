"""Neo4j adapter for the ``GraphStore`` port (docs/ARCHITECTURE.md §8.2).

Model:

* every node is ``(:ArgosNode:<Kind> {gid, generation_id, node_id, kind, label, props})`` where
  ``gid = generation_id + "|" + node_id`` carries a uniqueness constraint (Community Edition has
  no composite node keys), and ``props`` is the JSON of the node's string properties (Neo4j
  property values cannot be maps);
* every edge is a relationship whose type is the edge kind (``HAS_DETECTION``, ``CITES``,
  ``CANDIDATE_TECHNIQUE``, ...), with ``event_ids`` (the supporting events), ``props`` and
  ``edge_id``. Relationship types cannot be query parameters, so kinds are validated against
  ``[A-Z][A-Z0-9_]*`` before they reach Cypher, and node labels come from a fixed map;
* writes are idempotent ``MERGE``s, so re-applying an operation changes nothing;
* ``apply_delta`` applies one revision of graph operations and advances a per-generation
  ``(:ProjectionCursor)`` in the same transaction, so a redelivered revision is skipped: the
  graph sees each delta exactly once even though Kafka delivers at least once.

The graph is a projection: it can be dropped and rebuilt from the deltas in PostgreSQL
(``argos_pipeline.graphsync.rebuild``).
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable, Sequence
from typing import Any

from argos_core.ports import GraphEdge, GraphNode, NodeKind
from argos_messaging.retry import register_transient
from neo4j import Driver, GraphDatabase, ManagedTransaction
from neo4j.exceptions import ServiceUnavailable, SessionExpired, TransientError

register_transient(ServiceUnavailable, SessionExpired, TransientError)

_KIND_RE = re.compile(r"^[A-Z][A-Z0-9_]{0,63}$")
_LABELS = {
    NodeKind.INCIDENT: "Incident",
    NodeKind.DETECTION: "Detection",
    NodeKind.EVENT: "Event",
    NodeKind.USER: "User",
    NodeKind.HOST: "Host",
    NodeKind.IP: "IP",
    NodeKind.TECHNIQUE: "Technique",
    NodeKind.HYPOTHESIS: "Hypothesis",
    NodeKind.ACTION: "Action",
}

SCHEMA_STATEMENTS = (
    "CREATE CONSTRAINT argos_node_gid IF NOT EXISTS FOR (n:ArgosNode) REQUIRE n.gid IS UNIQUE",
    "CREATE INDEX argos_node_generation IF NOT EXISTS FOR (n:ArgosNode) ON (n.generation_id)",
    "CREATE CONSTRAINT argos_cursor_generation IF NOT EXISTS "
    "FOR (c:ProjectionCursor) REQUIRE c.generation_id IS UNIQUE",
)


def _kind(kind: str) -> str:
    if not _KIND_RE.match(kind):
        raise ValueError(f"invalid relationship kind {kind!r}")
    return kind


def connect(uri: str, user: str, password: str) -> Driver:
    return GraphDatabase.driver(
        uri, auth=(user, password), max_connection_pool_size=10, connection_timeout=10
    )


def ensure_schema(driver: Driver, database: str | None = None) -> None:
    with driver.session(database=database) as session:
        for statement in SCHEMA_STATEMENTS:
            session.run(statement).consume()


class Neo4jGraphStore:
    def __init__(self, driver: Driver, generation_id: str, database: str | None = None) -> None:
        self._driver = driver
        self.generation_id = generation_id
        self._database = database

    def _gid(self, node_id: str) -> str:
        return f"{self.generation_id}|{node_id}"

    def _write(self, fn: Any, *args: Any) -> Any:
        with self._driver.session(database=self._database) as session:
            return session.execute_write(fn, *args)

    def _read(self, fn: Any, *args: Any) -> Any:
        with self._driver.session(database=self._database) as session:
            return session.execute_read(fn, *args)

    # -------------------------------------------------------------- transaction functions

    def _tx_upsert_node(self, tx: ManagedTransaction, node: GraphNode) -> None:
        label = _LABELS[node.kind]
        tx.run(
            f"MERGE (n:ArgosNode {{gid: $gid}}) SET n:{label}, n.generation_id = $g, "
            "n.node_id = $id, n.kind = $kind, n.label = $label, n.props = $props",
            gid=self._gid(node.node_id),
            g=self.generation_id,
            id=node.node_id,
            kind=node.kind.value,
            label=node.label,
            props=json.dumps(node.properties, sort_keys=True),
        ).consume()

    def _tx_upsert_edge(self, tx: ManagedTransaction, edge: GraphEdge) -> None:
        record = tx.run(
            "MATCH (a:ArgosNode {gid: $s}), (b:ArgosNode {gid: $t}) "
            f"MERGE (a)-[r:{_kind(edge.kind)}]->(b) "
            "SET r.edge_id = $edge_id, r.event_ids = $events, r.props = $props, "
            "r.generation_id = $g RETURN count(r) AS n",
            s=self._gid(edge.source),
            t=self._gid(edge.target),
            edge_id=edge.edge_id,
            events=list(edge.event_ids),
            props=json.dumps(edge.properties, sort_keys=True),
            g=self.generation_id,
        ).single()
        if record is None or record["n"] == 0:
            raise KeyError("edge endpoint is not a node")

    def _tx_remove_outgoing(self, tx: ManagedTransaction, node_id: str, kinds: list[str]) -> None:
        tx.run(
            "MATCH (a:ArgosNode {gid: $gid})-[r]->() WHERE type(r) IN $kinds DELETE r",
            gid=self._gid(node_id),
            kinds=[_kind(k) for k in kinds],
        ).consume()

    # -------------------------------------------------------------- GraphStore port

    def upsert_node(self, node: GraphNode) -> None:
        self._write(self._tx_upsert_node, node)

    def upsert_edge(self, edge: GraphEdge) -> None:
        self._write(self._tx_upsert_edge, edge)

    def remove_outgoing(self, node_id: str, kinds: Iterable[str]) -> None:
        self._write(self._tx_remove_outgoing, node_id, list(kinds))

    def node(self, node_id: str) -> GraphNode | None:
        def read(tx: ManagedTransaction) -> GraphNode | None:
            record = tx.run(
                "MATCH (n:ArgosNode {gid: $gid}) RETURN n", gid=self._gid(node_id)
            ).single()
            return _node(record["n"]) if record else None

        result: GraphNode | None = self._read(read)
        return result

    def nodes(self) -> list[GraphNode]:
        def read(tx: ManagedTransaction) -> list[GraphNode]:
            return [
                _node(r["n"])
                for r in tx.run(
                    "MATCH (n:ArgosNode {generation_id: $g}) RETURN n ORDER BY n.node_id",
                    g=self.generation_id,
                )
            ]

        result: list[GraphNode] = self._read(read)
        return result

    def edges(self) -> list[GraphEdge]:
        def read(tx: ManagedTransaction) -> list[GraphEdge]:
            return [
                _edge(r)
                for r in tx.run(
                    "MATCH (a:ArgosNode {generation_id: $g})-[r]->(b:ArgosNode) "
                    "RETURN a.node_id AS s, type(r) AS k, b.node_id AS t, r.event_ids AS ev, "
                    "r.props AS props ORDER BY r.edge_id",
                    g=self.generation_id,
                )
            ]

        result: list[GraphEdge] = self._read(read)
        return result

    def outgoing(self, node_id: str) -> list[GraphEdge]:
        result: list[GraphEdge] = self._read(self._tx_outgoing, [node_id])
        return result

    def _tx_outgoing(self, tx: ManagedTransaction, node_ids: list[str]) -> list[GraphEdge]:
        return [
            _edge(r)
            for r in tx.run(
                "MATCH (a:ArgosNode)-[r]->(b:ArgosNode) WHERE a.gid IN $gids "
                "RETURN a.node_id AS s, type(r) AS k, b.node_id AS t, r.event_ids AS ev, "
                "r.props AS props ORDER BY r.edge_id",
                gids=[self._gid(n) for n in node_ids],
            )
        ]

    def subgraph(self, root: str, depth: int) -> tuple[list[GraphNode], list[GraphEdge]]:
        """Breadth-first over outgoing edges, level by level: the same reachability rule as
        ``InMemoryGraphStore.subgraph`` (edges leaving nodes closer than ``depth``)."""

        def read(tx: ManagedTransaction) -> tuple[list[GraphNode], list[GraphEdge]]:
            if (
                tx.run("MATCH (n:ArgosNode {gid: $gid}) RETURN 1", gid=self._gid(root)).single()
                is None
            ):
                return [], []
            seen = {root}
            edges: dict[str, GraphEdge] = {}
            frontier = [root]
            for _level in range(depth):
                if not frontier:
                    break
                next_frontier: list[str] = []
                for edge in self._tx_outgoing(tx, frontier):
                    edges[edge.edge_id] = edge
                    if edge.target not in seen:
                        seen.add(edge.target)
                        next_frontier.append(edge.target)
                frontier = next_frontier
            nodes = [
                _node(r["n"])
                for r in tx.run(
                    "MATCH (n:ArgosNode) WHERE n.gid IN $gids RETURN n",
                    gids=[self._gid(n) for n in seen],
                )
            ]
            return nodes, list(edges.values())

        result: tuple[list[GraphNode], list[GraphEdge]] = self._read(read)
        return result

    # -------------------------------------------------------------- projection

    def cursor(self) -> int:
        def read(tx: ManagedTransaction) -> int:
            record = tx.run(
                "MATCH (c:ProjectionCursor {generation_id: $g}) RETURN c.revision AS r",
                g=self.generation_id,
            ).single()
            return int(record["r"]) if record else 0

        result: int = self._read(read)
        return result

    def apply_delta(self, revision: int, ops: Sequence[dict[str, Any]]) -> bool:
        """Apply one revision's operations and advance the cursor atomically.

        Returns False (and changes nothing) if ``revision`` was already applied. A gap (a
        revision more than one past the cursor) raises: deltas must be applied in order."""

        def write(tx: ManagedTransaction) -> bool:
            record = tx.run(
                "MERGE (c:ProjectionCursor {generation_id: $g}) "
                "ON CREATE SET c.revision = 0 RETURN c.revision AS r",
                g=self.generation_id,
            ).single()
            current = int(record["r"]) if record else 0
            if revision <= current:
                return False
            if revision != current + 1:
                raise ValueError(f"graph delta {revision} applied out of order after {current}")
            for op in ops:
                self._tx_apply(tx, op)
            tx.run(
                "MATCH (c:ProjectionCursor {generation_id: $g}) SET c.revision = $r",
                g=self.generation_id,
                r=revision,
            ).consume()
            return True

        applied: bool = self._write(write)
        return applied

    def _tx_apply(self, tx: ManagedTransaction, op: dict[str, Any]) -> None:
        kind = op.get("op")
        if kind == "node":
            self._tx_upsert_node(tx, GraphNode.model_validate(op["node"]))
        elif kind == "edge":
            self._tx_upsert_edge(tx, GraphEdge.model_validate(op["edge"]))
        elif kind == "remove_outgoing":
            self._tx_remove_outgoing(tx, op["node_id"], list(op["kinds"]))
        else:
            raise ValueError(f"unknown graph operation {kind!r}")

    def drop(self) -> None:
        """Remove this generation's nodes, edges and cursor (before a rebuild)."""

        def write(tx: ManagedTransaction) -> None:
            tx.run(
                "MATCH (n:ArgosNode {generation_id: $g}) DETACH DELETE n", g=self.generation_id
            ).consume()
            tx.run(
                "MATCH (c:ProjectionCursor {generation_id: $g}) DELETE c", g=self.generation_id
            ).consume()

        self._write(write)


def _node(n: Any) -> GraphNode:
    return GraphNode(
        node_id=n["node_id"],
        kind=NodeKind(n["kind"]),
        label=n["label"],
        properties=json.loads(n["props"] or "{}"),
    )


def _edge(r: Any) -> GraphEdge:
    return GraphEdge(
        source=r["s"],
        target=r["t"],
        kind=r["k"],
        event_ids=tuple(r["ev"] or ()),
        properties=json.loads(r["props"] or "{}"),
    )
