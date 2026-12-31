"""Graph projection deltas, their application, rebuild, and a content digest.

Investigation runs the unchanged ``project_incident`` against an in-memory mirror of the graph
wrapped in ``TrackingGraph``, which records what the projection touched. ``delta()`` then
compares the touched nodes and (source, kind) edge groups before and after, and returns the
operations that turn the old state into the new one:

* node upserts for new or changed nodes (first, so edge endpoints exist);
* for an edge group that lost an edge: ``remove_outgoing(source, [kind])`` and an upsert of every
  edge the group still has; otherwise upserts of new or changed edges only.

Applying the deltas of a generation in revision order to an empty store reproduces the mirror
exactly. That is what the projector does against Neo4j, and what ``rebuild`` does from the
deltas stored in PostgreSQL. ``digest`` hashes a store's nodes and edges canonically, so a live
graph, a rebuilt one and the in-process graph can be compared byte for byte.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterable, Sequence
from typing import Any, Protocol

from argos_core.ports import GraphEdge, GraphNode, GraphStore, InMemoryGraphStore
from argos_messaging.envelope import RemoveOutgoing, UpsertEdge, UpsertNode


class TrackingGraph:
    """A ``GraphStore`` over an in-memory mirror that records the state it changes."""

    def __init__(self, inner: InMemoryGraphStore) -> None:
        self.inner = inner
        self._nodes_before: dict[str, GraphNode | None] = {}
        self._groups_before: dict[tuple[str, str], dict[str, GraphEdge]] = {}

    def _group(self, source: str, kind: str) -> dict[str, GraphEdge]:
        return {e.edge_id: e for e in self.inner.outgoing(source) if e.kind == kind}

    def _capture_group(self, source: str, kind: str) -> None:
        if (source, kind) not in self._groups_before:
            self._groups_before[(source, kind)] = self._group(source, kind)

    def upsert_node(self, node: GraphNode) -> None:
        if node.node_id not in self._nodes_before:
            self._nodes_before[node.node_id] = self.inner.node(node.node_id)
        self.inner.upsert_node(node)

    def upsert_edge(self, edge: GraphEdge) -> None:
        self._capture_group(edge.source, edge.kind)
        self.inner.upsert_edge(edge)

    def remove_outgoing(self, node_id: str, kinds: Iterable[str]) -> None:
        kinds = list(kinds)
        for kind in kinds:
            self._capture_group(node_id, kind)
        self.inner.remove_outgoing(node_id, kinds)

    def node(self, node_id: str) -> GraphNode | None:
        return self.inner.node(node_id)

    def nodes(self) -> list[GraphNode]:
        return self.inner.nodes()

    def edges(self) -> list[GraphEdge]:
        return self.inner.edges()

    def outgoing(self, node_id: str) -> list[GraphEdge]:
        return self.inner.outgoing(node_id)

    def subgraph(self, root: str, depth: int) -> tuple[list[GraphNode], list[GraphEdge]]:
        return self.inner.subgraph(root, depth)

    def delta(self) -> list[UpsertNode | UpsertEdge | RemoveOutgoing]:
        """Operations since the last call; resets the tracking."""
        ops: list[UpsertNode | UpsertEdge | RemoveOutgoing] = []
        for node_id in sorted(self._nodes_before):
            after = self.inner.node(node_id)
            if after is not None and after != self._nodes_before[node_id]:
                ops.append(UpsertNode(node=after))
        for source, kind in sorted(self._groups_before):
            before = self._groups_before[(source, kind)]
            after_edges = self._group(source, kind)
            if before == after_edges:
                continue
            if before.keys() - after_edges.keys():
                ops.append(RemoveOutgoing(node_id=source, kinds=(kind,)))
                ops.extend(UpsertEdge(edge=after_edges[k]) for k in sorted(after_edges))
            else:
                ops.extend(
                    UpsertEdge(edge=edge)
                    for k, edge in sorted(after_edges.items())
                    if before.get(k) != edge
                )
        self._nodes_before.clear()
        self._groups_before.clear()
        return ops


def apply_ops(store: GraphStore, ops: Sequence[dict[str, Any]]) -> None:
    """Apply serialised operations (``GraphOp.model_dump``) with the port's own methods."""
    for op in ops:
        kind = op.get("op")
        if kind == "node":
            store.upsert_node(GraphNode.model_validate(op["node"]))
        elif kind == "edge":
            store.upsert_edge(GraphEdge.model_validate(op["edge"]))
        elif kind == "remove_outgoing":
            store.remove_outgoing(op["node_id"], list(op["kinds"]))
        else:
            raise ValueError(f"unknown graph operation {kind!r}")


class ProjectionTarget(Protocol):
    """A graph store that applies deltas exactly once per revision."""

    def cursor(self) -> int: ...

    def apply_delta(self, revision: int, ops: Sequence[dict[str, Any]]) -> bool: ...

    def drop(self) -> None: ...

    def nodes(self) -> list[GraphNode]: ...

    def edges(self) -> list[GraphEdge]: ...

    def subgraph(self, root: str, depth: int) -> tuple[list[GraphNode], list[GraphEdge]]: ...


class InMemoryProjection(InMemoryGraphStore):
    """In-memory ``ProjectionTarget`` for tests and the single-process pipeline, with fault
    injection: ``fail_next`` makes the next N applications raise ``ConnectionError``."""

    def __init__(self) -> None:
        super().__init__()
        self.revision = 0
        self.fail_next = 0
        self.available = True

    def cursor(self) -> int:
        self._check()
        return self.revision

    def _check(self) -> None:
        if not self.available:
            raise ConnectionError("graph store unavailable")
        if self.fail_next > 0:
            self.fail_next -= 1
            raise ConnectionError("injected graph store failure")

    def apply_delta(self, revision: int, ops: Sequence[dict[str, Any]]) -> bool:
        self._check()
        if revision <= self.revision:
            return False
        if revision != self.revision + 1:
            raise ValueError(f"graph delta {revision} applied out of order after {self.revision}")
        staged = InMemoryGraphStore()
        for node in self.nodes():
            staged.upsert_node(node)
        for edge in self.edges():
            staged.upsert_edge(edge)
        apply_ops(staged, ops)  # all-or-nothing, like a database transaction
        self.__dict__.update({k: v for k, v in staged.__dict__.items()})
        self.revision = revision
        return True

    def drop(self) -> None:
        InMemoryGraphStore.__init__(self)
        self.revision = 0


def digest(nodes: Iterable[GraphNode], edges: Iterable[GraphEdge]) -> dict[str, Any]:
    """Node and edge counts plus a SHA-256 over the canonical, sorted content."""
    node_rows = sorted(
        json.dumps(n.model_dump(mode="json"), sort_keys=True, separators=(",", ":")) for n in nodes
    )
    edge_rows = sorted(
        json.dumps(e.model_dump(mode="json"), sort_keys=True, separators=(",", ":")) for e in edges
    )
    h = hashlib.sha256()
    for row in node_rows:
        h.update(b"N" + row.encode() + b"\n")
    for row in edge_rows:
        h.update(b"E" + row.encode() + b"\n")
    return {"nodes": len(node_rows), "edges": len(edge_rows), "sha256": h.hexdigest()}


def rebuild(target: ProjectionTarget, deltas: Iterable[tuple[int, list[dict[str, Any]]]]) -> int:
    """Drop the target's projection and re-apply the stored deltas in order."""
    target.drop()
    applied = 0
    for revision, ops in deltas:
        if target.apply_delta(revision, ops):
            applied += 1
    return applied
