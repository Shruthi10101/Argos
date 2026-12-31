"""Repository behaviour on SQLite and, in integration, PostgreSQL."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from argos_core.records import AuditRecord
from argos_messaging.envelope import MessageType, StartSimulation, envelope
from argos_storage import repositories as repo
from argos_storage import schema as t
from argos_storage.database import Database
from sqlalchemy import update
from sqlalchemy.exc import IntegrityError

from tests.storage.conftest import new_generation

T0 = datetime(2026, 1, 1, tzinfo=UTC)


def _audit(n: int) -> AuditRecord:
    return AuditRecord(
        sequence=n,
        time=T0 + timedelta(seconds=n),
        actor="argos",
        operation="op",
        subject_id=f"s{n}",
        incident_id="inc",
        before=None,
        after=None,
        detail=f"d{n}",
    )


def test_only_one_generation_is_active(sql_db: Database) -> None:
    first = new_generation(sql_db)
    second = new_generation(sql_db)
    with sql_db.transaction() as conn:
        active = repo.active_generation(conn)
        assert active is not None and active.generation_id == second
        assert repo.generation(conn, first).active is False  # type: ignore[union-attr]
    with pytest.raises(IntegrityError), sql_db.transaction() as conn:
        conn.execute(update(t.generations).values(active=True))


def test_ledger_rejects_a_second_entry_for_the_same_message(sql_db: Database) -> None:
    with sql_db.transaction() as conn:
        assert not repo.ledger_seen(conn, "g", "m1")
        repo.ledger_record(conn, "g", "m1", topic="t", partition=0, offset=1, outcome="processed")
        assert repo.ledger_seen(conn, "g", "m1")
        assert not repo.ledger_seen(conn, "other-group", "m1")
    with pytest.raises(IntegrityError), sql_db.transaction() as conn:
        repo.ledger_record(conn, "g", "m1", topic="t", partition=0, offset=2, outcome="processed")


def test_outbox_returns_rows_in_commit_order_until_marked(sql_db: Database) -> None:
    gid = new_generation(sql_db)
    with sql_db.transaction() as conn:
        for n in range(3):
            message = envelope(
                MessageType.START_SIMULATION,
                StartSimulation(command_id=f"c{n}", scenario_id="s", seed=n),
                generation_id=gid,
                natural_key=f"c{n}",
                correlation_id="c",
                produced_by="api",
            )
            repo.outbox_add(conn, "api", "simulation.commands", gid, message, {"traceparent": "x"})
    with sql_db.transaction() as conn:
        rows = repo.outbox_pending(conn, "api", 10)
        assert [r.headers["argos-message-type"] for r in rows] == ["simulation.start"] * 3
        assert rows[0].headers["traceparent"] == "x"
        assert [r.id for r in rows] == sorted(r.id for r in rows)
        repo.outbox_mark_published(conn, [rows[0].id], T0)
    with sql_db.transaction() as conn:
        assert len(repo.outbox_pending(conn, "api", 10)) == 2
        assert repo.outbox_backlog(conn, "api") == 2
        assert repo.outbox_pending(conn, "detection", 10) == []


def test_audit_chain_detects_tampering(sql_db: Database) -> None:
    gid = new_generation(sql_db)
    with sql_db.transaction() as conn:
        repo.append_audit(conn, gid, [_audit(1), _audit(2)])
        repo.append_audit(conn, gid, [_audit(3)])
        assert repo.verify_audit_chain(conn, gid)
        assert [r.sequence for r in repo.audit(conn, gid)] == [1, 2, 3]
    with pytest.raises(ValueError), sql_db.transaction() as conn:
        repo.append_audit(conn, gid, [_audit(5)])  # gap
    if sql_db.is_postgres:
        # The append-only trigger refuses the rewrite itself.
        with pytest.raises(Exception, match="append-only"), sql_db.transaction() as conn:
            conn.execute(update(t.audit_records).values(detail="rewritten"))
        return
    with sql_db.transaction() as conn:
        conn.execute(
            update(t.audit_records)
            .where(t.audit_records.c.generation_id == gid, t.audit_records.c.sequence == 2)
            .values(detail="rewritten")
        )
        assert not repo.verify_audit_chain(conn, gid)


def test_command_outcome_is_recorded_once(sql_db: Database) -> None:
    gid = new_generation(sql_db)
    with sql_db.transaction() as conn:
        repo.create_command(conn, "cmd-1", gid, "approve")
        repo.complete_command(conn, "cmd-1", ok=True, now=T0, result={"n": 1})
        repo.complete_command(conn, "cmd-1", ok=False, now=T0, http_status=409, error="late")
        result = repo.command(conn, "cmd-1")
    assert result is not None and result.status == "ok" and result.result == {"n": 1}


def test_action_effect_needs_exactly_one_of_effect_or_error(sql_db: Database) -> None:
    gid = new_generation(sql_db)
    with pytest.raises(IntegrityError), sql_db.transaction() as conn:
        repo.add_action_effect(
            conn,
            gid,
            action_id="a",
            action_type="block_ip",
            target="1.2.3.4",
            journal_step=1,
            effect=None,
            error=None,
            executed_at=T0,
        )
    with sql_db.transaction() as conn:
        repo.add_action_effect(
            conn,
            gid,
            action_id="a",
            action_type="block_ip",
            target="1.2.3.4",
            journal_step=1,
            effect="blocked",
            error=None,
            executed_at=T0,
        )
        effect = repo.action_effect(conn, gid, "a")
    assert effect is not None and effect.executed_at == T0


def test_naive_datetimes_are_refused(sql_db: Database) -> None:
    gid = new_generation(sql_db)
    with pytest.raises(Exception, match="naive"), sql_db.transaction() as conn:
        repo.add_action_effect(
            conn,
            gid,
            action_id="b",
            action_type="block_ip",
            target="1.2.3.4",
            journal_step=1,
            effect="x",
            error=None,
            executed_at=datetime(2026, 1, 1),
        )


def test_snapshot_sees_one_committed_state(sql_db: Database) -> None:
    """API reads run in ``snapshot()``: a commit made while a snapshot is open is not visible
    inside it (PostgreSQL: REPEATABLE READ; SQLite: the WAL read transaction), and on
    PostgreSQL the snapshot refuses writes."""
    first = new_generation(sql_db)
    with sql_db.snapshot() as view:
        before = repo.active_generation(view)
        assert before is not None and before.generation_id == first
        second = new_generation(sql_db)  # committed by another connection meanwhile
        during = repo.active_generation(view)
        assert during is not None and during.generation_id == first
    with sql_db.snapshot() as view:
        after = repo.active_generation(view)
        assert after is not None and after.generation_id == second
    if sql_db.is_postgres:
        from sqlalchemy.exc import InternalError

        with pytest.raises(InternalError, match="read-only"), sql_db.snapshot() as view:
            view.execute(update(t.generations).values(active=False))
