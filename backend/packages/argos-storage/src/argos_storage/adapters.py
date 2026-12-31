"""PostgreSQL adapters for the domain ports, scoped to one generation (one run).

``SqlEventStore`` implements ``argos_core.ports.EventStore``; ``SqlAuditLog`` implements the
audit-log interface the investigator uses (``append``, iteration, ``for_incident``) with the
hash chain of ``repositories.append_audit``. Each call is its own transaction. The pipeline
services batch these writes inside their consumer transactions instead (argos_pipeline); these
adapters are the port-level contract, tested by the same suite as the in-memory adapters
(tests/storage/test_port_contracts.py).
"""

from __future__ import annotations

from collections.abc import Iterator
from datetime import datetime

from argos_core.events import Event
from argos_core.records import AuditRecord
from sqlalchemy import func, select

from argos_storage import repositories as repo
from argos_storage import schema as t
from argos_storage.database import Database


class SqlEventStore:
    def __init__(self, db: Database, generation_id: str) -> None:
        self.db = db
        self.generation_id = generation_id

    def add(self, event: Event) -> bool:
        """Append ``event`` at the next sequence number; False if its ID is already stored."""
        with self.db.transaction() as conn:
            exists = conn.execute(
                select(t.events.c.sequence).where(
                    t.events.c.generation_id == self.generation_id,
                    t.events.c.event_id == event.event_id,
                )
            ).first()
            if exists is not None:
                return False
            last = conn.execute(
                select(func.coalesce(func.max(t.events.c.sequence), 0)).where(
                    t.events.c.generation_id == self.generation_id
                )
            ).scalar_one()
            repo.add_events(conn, self.generation_id, [(int(last) + 1, event)])
            return True

    def get(self, event_id: str) -> Event | None:
        with self.db.transaction() as conn:
            return repo.events_by_id(conn, self.generation_id, [event_id]).get(event_id)

    def __contains__(self, event_id: object) -> bool:
        return isinstance(event_id, str) and self.get(event_id) is not None

    def __len__(self) -> int:
        with self.db.transaction() as conn:
            return repo.event_count(conn, self.generation_id)

    def all(self) -> list[Event]:
        with self.db.transaction() as conn:
            return [e for _, e in repo.events_range(conn, self.generation_id, 0)]

    def between(self, start: datetime, end: datetime) -> list[Event]:
        """Events with start < time <= end, in ingestion order."""
        with self.db.transaction() as conn:
            rows = conn.execute(
                select(t.events.c.payload)
                .where(
                    t.events.c.generation_id == self.generation_id,
                    t.events.c.time > start,
                    t.events.c.time <= end,
                )
                .order_by(t.events.c.sequence)
            )
            return [Event.model_validate(r.payload) for r in rows]


class SqlAuditLog:
    def __init__(self, db: Database, generation_id: str) -> None:
        self.db = db
        self.generation_id = generation_id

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
        with self.db.transaction() as conn:
            last = conn.execute(
                select(func.coalesce(func.max(t.audit_records.c.sequence), 0)).where(
                    t.audit_records.c.generation_id == self.generation_id
                )
            ).scalar_one()
            record = AuditRecord(
                sequence=int(last) + 1,
                time=time,
                actor=actor,
                operation=operation,
                subject_id=subject_id,
                incident_id=incident_id,
                before=before,
                after=after,
                detail=detail,
            )
            repo.append_audit(conn, self.generation_id, [record])
            return record

    def __iter__(self) -> Iterator[AuditRecord]:
        with self.db.transaction() as conn:
            return iter(repo.audit(conn, self.generation_id))

    def for_incident(self, incident_id: str) -> list[AuditRecord]:
        with self.db.transaction() as conn:
            return repo.audit(conn, self.generation_id, incident_id)

    def verify(self) -> bool:
        with self.db.transaction() as conn:
            return repo.verify_audit_chain(conn, self.generation_id)
