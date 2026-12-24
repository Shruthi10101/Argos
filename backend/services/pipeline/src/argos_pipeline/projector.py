"""Graph projector: applies investigation graph deltas to the graph store (Neo4j).

Consumes ``investigations.updated`` in its own consumer group, so a slow or unavailable graph
store delays only the graph, never investigation (the graph is eventually consistent,
docs/ARCHITECTURE.md §8.2). Each revision is applied with the store's cursor in one graph
transaction (``apply_delta``), so redelivery cannot apply a delta twice.

Self-healing: if the store's cursor is behind the revision received (it was wiped, restored from
an old backup, or the projector joined late), the missing revisions are read from PostgreSQL
(``graph_deltas``) and applied first. A store that is unreachable raises a transient error:
the consumer backs off and catches up when it returns.
"""

from __future__ import annotations

import logging
from collections.abc import Callable

from argos_messaging.envelope import InvestigationUpdate, Topic
from argos_observability import metrics as m
from argos_storage import repositories as repo
from argos_storage.database import Database
from sqlalchemy import Connection

from argos_pipeline.graphsync import ProjectionTarget
from argos_pipeline.runtime import Delivered, OutboxWriter, Worker

log = logging.getLogger(__name__)
SERVICE = "graph-projector"


class GraphProjectorWorker(Worker):
    service = SERVICE
    group = "argos-graph-projector"
    topics = [Topic.INVESTIGATIONS_UPDATED.value]

    def __init__(self, target_for: Callable[[str], ProjectionTarget]) -> None:
        self.target_for = target_for
        self.applied = 0
        self.caught_up = 0

    def recover(self, db: Database) -> None:
        """Nothing to rebuild in memory: progress is the cursor inside the graph store."""

    def handle(self, conn: Connection, delivered: Delivered, out: OutboxWriter) -> None:
        message = delivered.message
        update = message.typed()
        if not isinstance(update, InvestigationUpdate):
            raise ValueError(f"projector does not handle {message.message_type.value}")
        target = self.target_for(message.generation_id)
        cursor = target.cursor()
        if update.revision > cursor + 1:
            for revision, ops in repo.graph_deltas(conn, message.generation_id, cursor):
                if revision >= update.revision:
                    break
                target.apply_delta(revision, ops)
                self.caught_up += 1
            log.info(
                "graph projection caught up from PostgreSQL",
                extra={"generation_id": message.generation_id, "from": cursor},
            )
        if target.apply_delta(update.revision, [op.model_dump(mode="json") for op in update.ops]):
            self.applied += 1
        # Tell live clients the graph moved, in the same transaction as the ledger record: a UI
        # showing "graph catching up" refetches instead of waiting for the next investigation
        # change. A redelivery may repeat these rows; updates are hints, never data.
        for incident_id in update.incident_ids or (None,):
            repo.add_update(conn, message.generation_id, "graph", incident_id)
        m.GRAPH_REVISION.labels(SERVICE).set(update.revision)
