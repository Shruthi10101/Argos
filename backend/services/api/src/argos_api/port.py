"""What the HTTP routes need from a platform.

Two implementations serve the same routes and the same HTTP contract:

* ``argos_api.platform.Platform``: the in-process pipeline over in-memory adapters (Phase 1);
* ``argos_pipeline.api.DistributedPlatform``: reads PostgreSQL and Neo4j and sends commands to
  the investigation service through Kafka (Phase 3).
"""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import AbstractContextManager
from typing import Any, Protocol

from argos_core.events import Event
from argos_core.ports import GraphEdge, GraphNode
from argos_core.records import Action, ActionType, AuditRecord, VerificationResult
from argos_investigation.workflow import Investigator

from argos_api.live import LiveFeed


class EventLookup(Protocol):
    def get(self, event_id: str) -> Event | None: ...

    def __contains__(self, event_id: object) -> bool: ...


class AuditReader(Protocol):
    def for_incident(self, incident_id: str) -> list[AuditRecord]: ...

    def __iter__(self) -> Iterator[AuditRecord]: ...


class GraphReader(Protocol):
    def subgraph(self, root: str, depth: int) -> tuple[list[GraphNode], list[GraphEdge]]: ...


class InvestigationPlatform(Protocol):
    """Reads happen inside ``with platform.lock:``; the response is built inside it too."""

    @property
    def lock(self) -> AbstractContextManager[Any]: ...

    @property
    def generation_id(self) -> str | None: ...

    @property
    def investigator(self) -> Investigator: ...

    @property
    def events(self) -> EventLookup: ...

    @property
    def audit(self) -> AuditReader: ...

    @property
    def graph(self) -> GraphReader: ...

    @property
    def live(self) -> LiveFeed: ...

    def info(self) -> Any: ...

    def run_scenario(self, scenario_id: str, seed: int | None = None) -> Any: ...

    def approve(
        self, action_id: str, *, approver: str, reason: str, generation_id: str
    ) -> Action: ...

    def reject(
        self, action_id: str, *, approver: str, reason: str, generation_id: str
    ) -> Action: ...

    def create_action(
        self,
        incident_id: str,
        *,
        action_type: ActionType,
        target: str,
        rationale: str,
        analyst: str,
        generation_id: str,
    ) -> Action: ...

    def verify(self, incident_id: str, *, generation_id: str) -> VerificationResult: ...

    def graph_consistent(self, incident_id: str) -> bool: ...
