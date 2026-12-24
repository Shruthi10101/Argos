"""Repository functions over one connection (always inside a caller's transaction).

Nothing here commits: callers group a consumer's ledger entry, its effects and its outbox rows in
one ``Database.transaction()``, which is what makes a redelivered message harmless.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from argos_core.detections import Detection
from argos_core.events import Event
from argos_core.records import Action, AuditRecord, Hypothesis, Incident, VerificationResult
from argos_investigation.response import Verdict
from argos_investigation.workflow import InvestigatorState
from argos_messaging.envelope import Envelope, encode, headers_for
from sqlalchemy import Connection, Table, delete, func, insert, select, update
from sqlalchemy.dialects import postgresql, sqlite

from argos_storage import schema as t

GENESIS_HASH = "0" * 64


def upsert(conn: Connection, table: Table, rows: Sequence[dict[str, Any]], keys: list[str]) -> None:
    """INSERT ... ON CONFLICT (keys) DO UPDATE, on Postgres and SQLite."""
    if not rows:
        return
    dialect = conn.dialect.name
    builder = postgresql.insert if dialect == "postgresql" else sqlite.insert
    stmt = builder(table).values(list(rows))
    updates = {c.name: stmt.excluded[c.name] for c in table.columns if c.name not in keys}
    conn.execute(stmt.on_conflict_do_update(index_elements=keys, set_=updates))


# ------------------------------------------------------------------ idempotency ledger


def ledger_seen(conn: Connection, group: str, message_id: str) -> bool:
    row = conn.execute(
        select(t.processed_messages.c.outcome).where(
            t.processed_messages.c.consumer_group == group,
            t.processed_messages.c.message_id == message_id,
        )
    ).first()
    return row is not None


def ledger_record(
    conn: Connection,
    group: str,
    message_id: str,
    *,
    topic: str,
    partition: int,
    offset: int,
    outcome: str,
) -> None:
    conn.execute(
        insert(t.processed_messages).values(
            consumer_group=group,
            message_id=message_id,
            topic=topic,
            partition=partition,
            offset=offset,
            outcome=outcome,
        )
    )


def ledger_count(conn: Connection, group: str, outcome: str | None = None) -> int:
    query = select(func.count()).where(t.processed_messages.c.consumer_group == group)
    if outcome is not None:
        query = query.where(t.processed_messages.c.outcome == outcome)
    return int(conn.execute(query).scalar_one())


# ------------------------------------------------------------------ transactional outbox


@dataclass(frozen=True)
class OutboxRow:
    id: int
    topic: str
    key: str | None
    message_id: str
    headers: dict[str, str]
    value: bytes


def outbox_add(
    conn: Connection,
    service: str,
    topic: str,
    key: str | None,
    message: Envelope,
    trace: dict[str, str] | None = None,
) -> None:
    conn.execute(
        insert(t.outbox).values(
            service=service,
            topic=topic,
            message_key=key,
            message_id=message.message_id,
            headers=headers_for(message, trace),
            value=encode(message).decode(),
        )
    )


def outbox_add_raw(
    conn: Connection,
    *,
    service: str,
    topic: str,
    key: str | None,
    message_id: str,
    headers: dict[str, str],
    value: str,
) -> None:
    """An outbox row that is not an envelope (a dead-letter copy of an undecodable record)."""
    conn.execute(
        insert(t.outbox).values(
            service=service,
            topic=topic,
            message_key=key,
            message_id=message_id,
            headers=headers,
            value=value,
        )
    )


def outbox_pending(conn: Connection, service: str, limit: int) -> list[OutboxRow]:
    """Unpublished rows in commit order. On Postgres the rows are locked (SKIP LOCKED), so a
    second relay instance cannot publish the same rows concurrently."""
    query = (
        select(t.outbox)
        .where(t.outbox.c.service == service, t.outbox.c.published_at.is_(None))
        .order_by(t.outbox.c.id)
        .limit(limit)
    )
    if conn.dialect.name == "postgresql":
        query = query.with_for_update(skip_locked=True)
    return [
        OutboxRow(
            id=r.id,
            topic=r.topic,
            key=r.message_key,
            message_id=r.message_id,
            headers=dict(r.headers),
            value=r.value.encode(),
        )
        for r in conn.execute(query)
    ]


def outbox_mark_published(conn: Connection, ids: Iterable[int], now: datetime) -> None:
    ids = list(ids)
    if ids:
        conn.execute(update(t.outbox).where(t.outbox.c.id.in_(ids)).values(published_at=now))


def outbox_backlog(conn: Connection, service: str | None = None) -> int:
    query = select(func.count()).where(t.outbox.c.published_at.is_(None))
    if service is not None:
        query = query.where(t.outbox.c.service == service)
    return int(conn.execute(query).scalar_one())


def outbox_messages(conn: Connection, topic: str) -> list[OutboxRow]:
    """Every outbox row for ``topic`` in commit order (published or not); used by replay."""
    query = select(t.outbox).where(t.outbox.c.topic == topic).order_by(t.outbox.c.id)
    return [
        OutboxRow(r.id, r.topic, r.message_key, r.message_id, dict(r.headers), r.value.encode())
        for r in conn.execute(query)
    ]


# ------------------------------------------------------------------ service checkpoints


def service_state(conn: Connection, service: str) -> tuple[str | None, int]:
    row = conn.execute(
        select(t.service_state.c.generation_id, t.service_state.c.position).where(
            t.service_state.c.service == service
        )
    ).first()
    return (row.generation_id, int(row.position)) if row else (None, 0)


def set_service_state(conn: Connection, service: str, generation_id: str, position: int) -> None:
    upsert(
        conn,
        t.service_state,
        [
            {
                "service": service,
                "generation_id": generation_id,
                "position": position,
                "updated_at": func.now(),
            }
        ],
        ["service"],
    )


# ------------------------------------------------------------------ generations


@dataclass(frozen=True)
class GenerationRow:
    generation_id: str
    scenario_id: str
    seed: int
    spec: dict[str, Any]
    start_command_id: str
    active: bool
    run_id: str | None
    start_time: datetime | None
    sim_now: datetime | None
    event_count: int
    last_sequence: int


def _generation(row: Any) -> GenerationRow:
    return GenerationRow(
        generation_id=row.generation_id,
        scenario_id=row.scenario_id,
        seed=int(row.seed),
        spec=dict(row.spec),
        start_command_id=row.start_command_id,
        active=bool(row.active),
        run_id=row.run_id,
        start_time=row.start_time,
        sim_now=row.sim_now,
        event_count=int(row.event_count),
        last_sequence=int(row.last_sequence),
    )


def create_generation(
    conn: Connection,
    generation_id: str,
    scenario_id: str,
    seed: int,
    spec: dict[str, Any],
    start_command_id: str,
) -> None:
    """Make a new run the single active generation (the partial unique index enforces one)."""
    conn.execute(update(t.generations).where(t.generations.c.active).values(active=False))
    conn.execute(
        insert(t.generations).values(
            generation_id=generation_id,
            scenario_id=scenario_id,
            seed=seed,
            spec=spec,
            start_command_id=start_command_id,
            active=True,
        )
    )


def generation(conn: Connection, generation_id: str) -> GenerationRow | None:
    row = conn.execute(
        select(t.generations).where(t.generations.c.generation_id == generation_id)
    ).first()
    return _generation(row) if row else None


def active_generation(conn: Connection) -> GenerationRow | None:
    row = conn.execute(select(t.generations).where(t.generations.c.active)).first()
    return _generation(row) if row else None


def update_generation_clock(
    conn: Connection,
    generation_id: str,
    *,
    run_id: str,
    start_time: datetime,
    sim_now: datetime,
    last_sequence: int,
) -> None:
    conn.execute(
        update(t.generations)
        .where(t.generations.c.generation_id == generation_id)
        .values(
            run_id=run_id,
            start_time=start_time,
            sim_now=sim_now,
            last_sequence=last_sequence,
            event_count=last_sequence,
        )
    )


# ------------------------------------------------------------------ simulator journal


def journal_append(conn: Connection, generation_id: str, kind: str, payload: dict[str, Any]) -> int:
    step = (
        conn.execute(
            select(func.coalesce(func.max(t.simulation_journal.c.step), 0)).where(
                t.simulation_journal.c.generation_id == generation_id
            )
        ).scalar_one()
        + 1
    )
    conn.execute(
        insert(t.simulation_journal).values(
            generation_id=generation_id, step=step, kind=kind, payload=payload
        )
    )
    return int(step)


def journal(conn: Connection, generation_id: str) -> list[tuple[int, str, dict[str, Any]]]:
    rows = conn.execute(
        select(t.simulation_journal)
        .where(t.simulation_journal.c.generation_id == generation_id)
        .order_by(t.simulation_journal.c.step)
    )
    return [(int(r.step), r.kind, dict(r.payload)) for r in rows]


# ------------------------------------------------------------------ events and effects


def add_events(conn: Connection, generation_id: str, items: Sequence[tuple[int, Event]]) -> None:
    if not items:
        return
    conn.execute(
        insert(t.events),
        [
            {
                "generation_id": generation_id,
                "sequence": seq,
                "event_id": e.event_id,
                "time": e.time,
                "class_name": e.class_name.value,
                "host": e.host,
                "actor_user": e.actor.user if e.actor else None,
                "payload": e.model_dump(mode="json"),
            }
            for seq, e in items
        ],
    )


def events_range(
    conn: Connection, generation_id: str, after: int, upto: int | None = None
) -> list[tuple[int, Event]]:
    query = select(t.events.c.sequence, t.events.c.payload).where(
        t.events.c.generation_id == generation_id, t.events.c.sequence > after
    )
    if upto is not None:
        query = query.where(t.events.c.sequence <= upto)
    rows = conn.execute(query.order_by(t.events.c.sequence))
    return [(int(r.sequence), Event.model_validate(r.payload)) for r in rows]


def events_by_id(
    conn: Connection, generation_id: str, event_ids: Iterable[str]
) -> dict[str, Event]:
    wanted = sorted(set(event_ids))
    found: dict[str, Event] = {}
    for start in range(0, len(wanted), 500):
        chunk = wanted[start : start + 500]
        rows = conn.execute(
            select(t.events.c.event_id, t.events.c.payload).where(
                t.events.c.generation_id == generation_id, t.events.c.event_id.in_(chunk)
            )
        )
        found.update((r.event_id, Event.model_validate(r.payload)) for r in rows)
    return found


def event_count(conn: Connection, generation_id: str) -> int:
    return int(
        conn.execute(
            select(func.count()).where(t.events.c.generation_id == generation_id)
        ).scalar_one()
    )


@dataclass(frozen=True)
class EffectRow:
    action_id: str
    effect: str | None
    error: str | None
    executed_at: datetime


def action_effect(conn: Connection, generation_id: str, action_id: str) -> EffectRow | None:
    row = conn.execute(
        select(t.sim_action_effects).where(
            t.sim_action_effects.c.generation_id == generation_id,
            t.sim_action_effects.c.action_id == action_id,
        )
    ).first()
    return EffectRow(row.action_id, row.effect, row.error, row.executed_at) if row else None


def add_action_effect(
    conn: Connection,
    generation_id: str,
    *,
    action_id: str,
    action_type: str,
    target: str,
    journal_step: int | None,
    effect: str | None,
    error: str | None,
    executed_at: datetime,
) -> None:
    conn.execute(
        insert(t.sim_action_effects).values(
            generation_id=generation_id,
            action_id=action_id,
            action_type=action_type,
            target=target,
            journal_step=journal_step,
            effect=effect,
            error=error,
            executed_at=executed_at,
        )
    )


def action_effects(conn: Connection, generation_id: str) -> list[EffectRow]:
    rows = conn.execute(
        select(t.sim_action_effects)
        .where(t.sim_action_effects.c.generation_id == generation_id)
        .order_by(t.sim_action_effects.c.executed_at, t.sim_action_effects.c.action_id)
    )
    return [EffectRow(r.action_id, r.effect, r.error, r.executed_at) for r in rows]


# ------------------------------------------------------------------ detections


def add_detections(
    conn: Connection,
    generation_id: str,
    items: Sequence[tuple[int, str, int, Detection]],
) -> None:
    """(trigger sequence, trigger event ID, emit index, detection).

    A detection ID emitted again (detectors may re-emit) keeps its first row and trigger, as the
    in-process pipeline does, and counts the extra emission."""
    if not items:
        return
    builder = postgresql.insert if conn.dialect.name == "postgresql" else sqlite.insert
    for seq, trigger, index, d in items:
        stmt = builder(t.detections).values(
            generation_id=generation_id,
            detection_id=d.detection_id,
            detector_id=d.detector_id,
            time=d.time,
            trigger_sequence=seq,
            trigger_event_id=trigger,
            emit_index=index,
            emissions=1,
            payload=d.model_dump(mode="json"),
        )
        conn.execute(
            stmt.on_conflict_do_update(
                index_elements=["generation_id", "detection_id"],
                set_={"emissions": t.detections.c.emissions + 1},
            )
        )


def detection_emissions(conn: Connection, generation_id: str) -> dict[str, int]:
    rows = conn.execute(
        select(t.detections.c.detection_id, t.detections.c.emissions).where(
            t.detections.c.generation_id == generation_id
        )
    )
    return {r.detection_id: int(r.emissions) for r in rows}


def detections(conn: Connection, generation_id: str) -> list[tuple[int, str, Detection]]:
    """(trigger sequence, trigger event ID, detection) in emission order."""
    rows = conn.execute(
        select(t.detections)
        .where(t.detections.c.generation_id == generation_id)
        .order_by(t.detections.c.trigger_sequence, t.detections.c.emit_index)
    )
    return [
        (int(r.trigger_sequence), r.trigger_event_id, Detection.model_validate(r.payload))
        for r in rows
    ]


# ------------------------------------------------------------------ investigation records


@dataclass
class InvestigationProgress:
    """Where investigation is in a generation's streams (persisted with its records)."""

    sim_now: datetime | None = None
    watermark: int = 0  # last event sequence whose effects investigation has applied
    revision: int = 0  # last investigations.updated revision emitted
    pending: dict[str, Any] | None = None  # verification awaiting its window, if any


def save_investigation(
    conn: Connection,
    generation_id: str,
    state: InvestigatorState,
    incident_ids: Iterable[str],
    revisions: dict[str, int],
) -> None:
    """Upsert every record of the given incidents. Ordinals are the dicts' insertion order."""
    incident_order = {iid: n for n, iid in enumerate(state.incidents)}
    action_order = {aid: n for n, aid in enumerate(state.actions)}
    for incident_id in sorted(set(incident_ids)):
        incident = state.incidents[incident_id]
        verdict = state.verdicts.get(incident_id)
        upsert(
            conn,
            t.incidents,
            [
                {
                    "generation_id": generation_id,
                    "incident_id": incident_id,
                    "ordinal": incident_order[incident_id],
                    "title": incident.title,
                    "status": incident.status.value,
                    "investigation_state": incident.investigation_state.value,
                    "verdict": verdict.value if verdict else None,
                    "first_seen": incident.first_seen,
                    "last_seen": incident.last_seen,
                    "payload": incident.model_dump(mode="json"),
                    "pending_review": [
                        d.detection_id for d in state.pending_review.get(incident_id, [])
                    ],
                    "revision": revisions.get(incident_id, 0),
                }
            ],
            ["generation_id", "incident_id"],
        )
        conn.execute(
            delete(t.hypotheses).where(
                t.hypotheses.c.generation_id == generation_id,
                t.hypotheses.c.incident_id == incident_id,
            )
        )
        hyps = state.hypotheses.get(incident_id, [])
        if hyps:
            conn.execute(
                insert(t.hypotheses),
                [
                    {
                        "generation_id": generation_id,
                        "incident_id": incident_id,
                        "position": n,
                        "hypothesis_id": h.hypothesis_id,
                        "template_id": h.template_id,
                        "kind": h.kind.value,
                        "score": h.score,
                        "payload": h.model_dump(mode="json"),
                    }
                    for n, h in enumerate(hyps)
                ],
            )
        upsert(
            conn,
            t.actions,
            [
                {
                    "generation_id": generation_id,
                    "action_id": a.action_id,
                    "incident_id": incident_id,
                    "ordinal": action_order[a.action_id],
                    "action_type": a.action_type.value,
                    "target": a.target,
                    "status": a.status.value,
                    "basis": a.basis.value,
                    "payload": a.model_dump(mode="json"),
                }
                for a in state.actions.values()
                if a.incident_id == incident_id
            ],
            ["generation_id", "action_id"],
        )
        upsert(
            conn,
            t.verifications,
            [
                {
                    "generation_id": generation_id,
                    "incident_id": incident_id,
                    "position": n,
                    "passed": v.passed,
                    "payload": v.model_dump(mode="json"),
                }
                for n, v in enumerate(state.verifications.get(incident_id, []))
            ],
            ["generation_id", "incident_id", "position"],
        )


def load_investigation(conn: Connection, generation_id: str) -> InvestigatorState:
    state = InvestigatorState()
    g = t.incidents.c.generation_id == generation_id
    incident_rows = list(conn.execute(select(t.incidents).where(g).order_by(t.incidents.c.ordinal)))
    by_detection = {d.detection_id: d for _, _, d in detections(conn, generation_id)}
    wanted: set[str] = set()
    for row in incident_rows:
        incident = Incident.model_validate(row.payload)
        state.incidents[incident.incident_id] = incident
        if row.verdict:
            state.verdicts[incident.incident_id] = Verdict(row.verdict)
        wanted.update(incident.detection_ids)
        if row.pending_review:
            state.pending_review[incident.incident_id] = [
                by_detection[d] for d in row.pending_review
            ]
    state.detections = {d: by_detection[d] for d in by_detection if d in wanted}
    for row in conn.execute(
        select(t.hypotheses)
        .where(t.hypotheses.c.generation_id == generation_id)
        .order_by(t.hypotheses.c.incident_id, t.hypotheses.c.position)
    ):
        state.hypotheses.setdefault(row.incident_id, []).append(
            Hypothesis.model_validate(row.payload)
        )
    for row in conn.execute(
        select(t.actions)
        .where(t.actions.c.generation_id == generation_id)
        .order_by(t.actions.c.ordinal)
    ):
        state.actions[row.action_id] = Action.model_validate(row.payload)
    for row in conn.execute(
        select(t.verifications)
        .where(t.verifications.c.generation_id == generation_id)
        .order_by(t.verifications.c.incident_id, t.verifications.c.position)
    ):
        state.verifications.setdefault(row.incident_id, []).append(
            VerificationResult.model_validate(row.payload)
        )
    return state


def progress(conn: Connection, generation_id: str) -> InvestigationProgress | None:
    row = conn.execute(
        select(t.investigation_state).where(t.investigation_state.c.generation_id == generation_id)
    ).first()
    if row is None:
        return None
    return InvestigationProgress(
        sim_now=row.sim_now,
        watermark=int(row.watermark),
        revision=int(row.revision),
        pending=dict(row.pending) or None,
    )


def save_progress(conn: Connection, generation_id: str, value: InvestigationProgress) -> None:
    upsert(
        conn,
        t.investigation_state,
        [
            {
                "generation_id": generation_id,
                "sim_now": value.sim_now,
                "watermark": value.watermark,
                "revision": value.revision,
                "pending": value.pending or {},
            }
        ],
        ["generation_id"],
    )


# ------------------------------------------------------------------ audit (hash-chained)


def _record_hash(prev_hash: str, record: AuditRecord) -> str:
    body = json.dumps(record.model_dump(mode="json"), sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(f"{prev_hash}|{body}".encode()).hexdigest()


def append_audit(conn: Connection, generation_id: str, records: Sequence[AuditRecord]) -> None:
    """Append records; each row's hash covers its content and the previous row's hash, so a
    changed or removed row breaks every later hash (``verify_audit_chain``)."""
    if not records:
        return
    first = records[0].sequence
    prev = conn.execute(
        select(t.audit_records.c.record_hash).where(
            t.audit_records.c.generation_id == generation_id,
            t.audit_records.c.sequence == first - 1,
        )
    ).scalar_one_or_none()
    if prev is None:
        if first != 1:
            raise ValueError("audit records must extend the persisted chain contiguously")
        prev = GENESIS_HASH
    rows = []
    for record in records:
        digest = _record_hash(prev, record)
        rows.append(
            {
                "generation_id": generation_id,
                **record.model_dump(),
                "prev_hash": prev,
                "record_hash": digest,
            }
        )
        prev = digest
    conn.execute(insert(t.audit_records), rows)


def audit(
    conn: Connection, generation_id: str, incident_id: str | None = None
) -> list[AuditRecord]:
    query = select(t.audit_records).where(t.audit_records.c.generation_id == generation_id)
    if incident_id is not None:
        query = query.where(t.audit_records.c.incident_id == incident_id)
    fields = AuditRecord.model_fields
    return [
        AuditRecord.model_validate({k: getattr(r, k) for k in fields})
        for r in conn.execute(query.order_by(t.audit_records.c.sequence))
    ]


def verify_audit_chain(conn: Connection, generation_id: str) -> bool:
    prev = GENESIS_HASH
    fields = AuditRecord.model_fields
    query = (
        select(t.audit_records)
        .where(t.audit_records.c.generation_id == generation_id)
        .order_by(t.audit_records.c.sequence)
    )
    for expected, row in enumerate(conn.execute(query), start=1):
        record = AuditRecord.model_validate({k: getattr(row, k) for k in fields})
        if row.sequence != expected or row.prev_hash != prev:
            return False
        if _record_hash(prev, record) != row.record_hash:
            return False
        prev = row.record_hash
    return True


# ------------------------------------------------------------------ graph deltas, live feed


def add_graph_delta(
    conn: Connection,
    generation_id: str,
    revision: int,
    incident_ids: Sequence[str],
    ops: list[dict[str, Any]],
) -> None:
    conn.execute(
        insert(t.graph_deltas).values(
            generation_id=generation_id,
            revision=revision,
            incident_ids=list(incident_ids),
            ops=ops,
        )
    )


def graph_deltas(
    conn: Connection, generation_id: str, after: int = 0
) -> list[tuple[int, list[dict[str, Any]]]]:
    rows = conn.execute(
        select(t.graph_deltas.c.revision, t.graph_deltas.c.ops)
        .where(t.graph_deltas.c.generation_id == generation_id, t.graph_deltas.c.revision > after)
        .order_by(t.graph_deltas.c.revision)
    )
    return [(int(r.revision), list(r.ops)) for r in rows]


def add_update(conn: Connection, generation_id: str, kind: str, incident_id: str | None) -> None:
    conn.execute(
        insert(t.updates).values(generation_id=generation_id, kind=kind, incident_id=incident_id)
    )


@dataclass(frozen=True)
class UpdateRow:
    revision: int
    generation_id: str
    incident_id: str | None
    kind: str


def updates_since(conn: Connection, revision: int, limit: int = 500) -> list[UpdateRow]:
    rows = conn.execute(
        select(t.updates)
        .where(t.updates.c.revision > revision)
        .order_by(t.updates.c.revision)
        .limit(limit)
    )
    return [UpdateRow(int(r.revision), r.generation_id, r.incident_id, r.kind) for r in rows]


def latest_update(conn: Connection) -> int:
    return int(conn.execute(select(func.coalesce(func.max(t.updates.c.revision), 0))).scalar_one())


# ------------------------------------------------------------------ command results


@dataclass(frozen=True)
class CommandResult:
    command_id: str
    generation_id: str
    kind: str
    status: str
    http_status: int | None
    error: str | None
    result: dict[str, Any] | None


def create_command(conn: Connection, command_id: str, generation_id: str, kind: str) -> None:
    conn.execute(
        insert(t.command_results).values(
            command_id=command_id, generation_id=generation_id, kind=kind, status="pending"
        )
    )


def complete_command(
    conn: Connection,
    command_id: str,
    *,
    ok: bool,
    now: datetime,
    result: dict[str, Any] | None = None,
    http_status: int | None = None,
    error: str | None = None,
) -> None:
    """Record a command's outcome. Only a pending command is completed: a redelivered command
    cannot overwrite the first outcome."""
    conn.execute(
        update(t.command_results)
        .where(
            t.command_results.c.command_id == command_id, t.command_results.c.status == "pending"
        )
        .values(
            status="ok" if ok else "error",
            result=result,
            http_status=http_status,
            error=error,
            completed_at=now,
        )
    )


def command(conn: Connection, command_id: str) -> CommandResult | None:
    row = conn.execute(
        select(t.command_results).where(t.command_results.c.command_id == command_id)
    ).first()
    if row is None:
        return None
    return CommandResult(
        row.command_id,
        row.generation_id,
        row.kind,
        row.status,
        row.http_status,
        row.error,
        dict(row.result) if row.result is not None else None,
    )


# ------------------------------------------------------------------ dead letters


def add_dead_letter(
    conn: Connection,
    *,
    group: str,
    topic: str,
    partition: int,
    offset: int,
    message_id: str | None,
    message_type: str | None,
    error_type: str,
    error_detail: str,
    attempts: int,
    value: bytes,
) -> None:
    conn.execute(
        insert(t.dead_letters).values(
            consumer_group=group,
            topic=topic,
            partition=partition,
            offset=offset,
            message_id=message_id,
            message_type=message_type,
            error_type=error_type[:100],
            error_detail=error_detail[:500],
            attempts=attempts,
            value=value[:65536].decode(errors="replace"),
        )
    )


def dead_letter_count(conn: Connection, group: str | None = None) -> int:
    query = select(func.count()).select_from(t.dead_letters)
    if group is not None:
        query = query.where(t.dead_letters.c.consumer_group == group)
    return int(conn.execute(query).scalar_one())


def incident_revisions(conn: Connection, generation_id: str) -> dict[str, int]:
    rows = conn.execute(
        select(t.incidents.c.incident_id, t.incidents.c.revision).where(
            t.incidents.c.generation_id == generation_id
        )
    )
    return {r.incident_id: int(r.revision) for r in rows}
