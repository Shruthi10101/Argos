"""Storage ports and their in-memory adapters (Phase 1).

Domain code depends on these Protocols only. Phase 3 adds Kafka, PostgreSQL and Neo4j adapters
that must pass the same contract tests (docs/ARCHITECTURE.md §8.3).
"""

from __future__ import annotations

from collections import deque
from collections.abc import Iterable, Iterator
from datetime import datetime
from enum import StrEnum
from typing import Protocol

from pydantic import BaseModel, ConfigDict, Field, model_validator

from argos_core.events import Event
from argos_core.records import AuditRecord

# ------------------------------------------------------------------------------- events


class EventStore(Protocol):
    def add(self, event: Event) -> bool:
        """Store an event; returns False if it was already stored (idempotent)."""
        ...

    def get(self, event_id: str) -> Event | None: ...

    def __contains__(self, event_id: object) -> bool: ...

    def all(self) -> list[Event]: ...

    def between(self, start: datetime, end: datetime) -> list[Event]: ...


class InMemoryEventStore:
    def __init__(self) -> None:
        self._events: dict[str, Event] = {}
        self._ordered: list[Event] = []

    def add(self, event: Event) -> bool:
        if event.event_id in self._events:
            return False
        self._events[event.event_id] = event
        self._ordered.append(event)
        return True

    def get(self, event_id: str) -> Event | None:
        return self._events.get(event_id)

    def __contains__(self, event_id: object) -> bool:
        return event_id in self._events

    def __len__(self) -> int:
        return len(self._events)

    def all(self) -> list[Event]:
        return list(self._ordered)

    def between(self, start: datetime, end: datetime) -> list[Event]:
        """Events with start < time <= end, in ingestion order."""
        return [e for e in self._ordered if start < e.time <= end]


# ------------------------------------------------------------------------------- graph


class NodeKind(StrEnum):
    INCIDENT = "incident"
    DETECTION = "detection"
    EVENT = "event"
    USER = "user"
    HOST = "host"
    IP = "ip"
    TECHNIQUE = "technique"
    HYPOTHESIS = "hypothesis"
    ACTION = "action"


class GraphNode(BaseModel):
    model_config = ConfigDict(
        frozen=True, extra="forbid", json_schema_serialization_defaults_required=True
    )

    node_id: str
    kind: NodeKind
    label: str
    properties: dict[str, str] = Field(default_factory=dict)


class GraphEdge(BaseModel):
    """A typed relationship. Every edge records the events it was derived from.

    The one exception is an edge recording an analyst's decision (``properties["basis"] ==
    "analyst"``): it may cite no events, because it asserts a judgement, not an observation.
    """

    model_config = ConfigDict(
        frozen=True, extra="forbid", json_schema_serialization_defaults_required=True
    )

    source: str
    target: str
    kind: str
    event_ids: tuple[str, ...]
    properties: dict[str, str] = Field(default_factory=dict)

    @model_validator(mode="after")
    def _cites_events(self) -> GraphEdge:
        if not self.event_ids and self.properties.get("basis") != "analyst":
            raise ValueError("an edge must cite at least one event")
        return self

    @property
    def edge_id(self) -> str:
        return f"{self.source}-[{self.kind}]->{self.target}"


class GraphStore(Protocol):
    def upsert_node(self, node: GraphNode) -> None: ...

    def upsert_edge(self, edge: GraphEdge) -> None: ...

    def remove_outgoing(self, node_id: str, kinds: Iterable[str]) -> None: ...

    def node(self, node_id: str) -> GraphNode | None: ...

    def nodes(self) -> list[GraphNode]: ...

    def edges(self) -> list[GraphEdge]: ...

    def outgoing(self, node_id: str) -> list[GraphEdge]: ...

    def subgraph(self, root: str, depth: int) -> tuple[list[GraphNode], list[GraphEdge]]: ...


class InMemoryGraphStore:
    def __init__(self) -> None:
        self._nodes: dict[str, GraphNode] = {}
        self._edges: dict[str, GraphEdge] = {}
        self._out: dict[str, dict[str, GraphEdge]] = {}

    def upsert_node(self, node: GraphNode) -> None:
        self._nodes[node.node_id] = node

    def upsert_edge(self, edge: GraphEdge) -> None:
        for endpoint in (edge.source, edge.target):
            if endpoint not in self._nodes:
                raise KeyError(f"edge endpoint {endpoint} is not a node")
        self._edges[edge.edge_id] = edge
        self._out.setdefault(edge.source, {})[edge.edge_id] = edge

    def remove_outgoing(self, node_id: str, kinds: Iterable[str]) -> None:
        """Drop outgoing edges of the given kinds (used when a projection is recomputed)."""
        wanted = set(kinds)
        for edge_id, edge in list(self._out.get(node_id, {}).items()):
            if edge.kind in wanted:
                del self._out[node_id][edge_id]
                del self._edges[edge_id]

    def node(self, node_id: str) -> GraphNode | None:
        return self._nodes.get(node_id)

    def nodes(self) -> list[GraphNode]:
        return list(self._nodes.values())

    def edges(self) -> list[GraphEdge]:
        return list(self._edges.values())

    def outgoing(self, node_id: str) -> list[GraphEdge]:
        return list(self._out.get(node_id, {}).values())

    def subgraph(self, root: str, depth: int) -> tuple[list[GraphNode], list[GraphEdge]]:
        """Nodes and edges reachable from ``root`` along outgoing edges within ``depth`` hops."""
        if root not in self._nodes:
            return [], []
        seen = {root}
        edges: dict[str, GraphEdge] = {}
        frontier: deque[tuple[str, int]] = deque([(root, 0)])
        while frontier:
            node_id, level = frontier.popleft()
            if level >= depth:
                continue
            for edge in self._out.get(node_id, {}).values():
                edges[edge.edge_id] = edge
                if edge.target not in seen:
                    seen.add(edge.target)
                    frontier.append((edge.target, level + 1))
        return [self._nodes[n] for n in seen], list(edges.values())


# ------------------------------------------------------------------------------- audit


class InMemoryAuditLog:
    """Append-only audit trail. Records cannot be changed or removed through this interface."""

    def __init__(self) -> None:
        self._records: list[AuditRecord] = []

    def append(
        self,
        *,
        time: datetime,
        actor: str,
        operation: str,
        subject_id: str,
        incident_id: str | None,
        before: str | None,
        after: str | None,
        detail: str,
    ) -> AuditRecord:
        record = AuditRecord(
            sequence=len(self._records) + 1,
            time=time,
            actor=actor,
            operation=operation,
            subject_id=subject_id,
            incident_id=incident_id,
            before=before,
            after=after,
            detail=detail,
        )
        self._records.append(record)
        return record

    @classmethod
    def restore(cls, records: Iterable[AuditRecord]) -> InMemoryAuditLog:
        """A log holding previously persisted records; their sequences must run 1, 2, 3, ..."""
        log = cls()
        for expected, record in enumerate(records, start=1):
            if record.sequence != expected:
                raise ValueError("audit records must be contiguous from sequence 1")
            log._records.append(record)
        return log

    def __len__(self) -> int:
        return len(self._records)

    def since(self, sequence: int) -> list[AuditRecord]:
        """Records appended after ``sequence``, in order."""
        return list(self._records[sequence:])

    def __iter__(self) -> Iterator[AuditRecord]:
        return iter(tuple(self._records))

    def for_incident(self, incident_id: str) -> list[AuditRecord]:
        return [r for r in self._records if r.incident_id == incident_id]
