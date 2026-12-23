"""PostgreSQL schema: the system of record (docs/ARCHITECTURE.md §8.1).

The schema is declared once here (SQLAlchemy Core) and created by Alembic migrations
(``argos_storage/migrations``); ``tests/storage/test_migrations.py`` checks that the migrated
database matches this metadata.

Everything a run produces is scoped by ``generation_id`` (one simulation run) and cascades from
``generations``, so an old run can be pruned in one statement.

Tables, by owner:

* ingestion: ``generations`` (run parameters and simulated clock), ``simulation_journal`` (the
  steps that rebuild the simulator after a restart), ``events``, ``sim_action_effects`` (the
  effect ledger for simulated actions);
* detection: ``detections``;
* investigation: ``incidents``, ``hypotheses``, ``actions``, ``verifications``, ``audit_records``
  (append-only, hash-chained), ``investigation_state``, ``graph_deltas``, ``updates`` (the live
  feed), ``command_results``;
* every service: ``processed_messages`` (idempotency ledger), ``service_state`` (checkpoint),
  ``outbox``, ``dead_letters``.

Types are chosen to work on SQLite too, so repository logic can be tested without a server;
Postgres gets JSONB and BIGSERIAL through dialect variants.
"""

from __future__ import annotations

from datetime import UTC, datetime

from sqlalchemy import (
    JSON,
    BigInteger,
    Boolean,
    CheckConstraint,
    Column,
    DateTime,
    Float,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    Integer,
    MetaData,
    PrimaryKeyConstraint,
    String,
    Table,
    Text,
    TypeDecorator,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.engine import Dialect

NAMING = {
    "ix": "ix_%(table_name)s_%(column_0_N_name)s",
    "uq": "uq_%(table_name)s_%(column_0_N_name)s",
    "ck": "ck_%(table_name)s_%(constraint_name)s",
    "fk": "fk_%(table_name)s_%(column_0_name)s_%(referred_table_name)s",
    "pk": "pk_%(table_name)s",
}
metadata = MetaData(naming_convention=NAMING)

Json = JSON().with_variant(JSONB(), "postgresql")
# BIGSERIAL on Postgres; SQLite only auto-increments INTEGER PRIMARY KEY.
Serial = BigInteger().with_variant(Integer(), "sqlite")


class UTCDateTime(TypeDecorator[datetime]):
    """``timestamptz`` on Postgres. SQLite stores no zone, so values are normalised to UTC on the
    way in and marked UTC on the way out; naive datetimes are refused."""

    impl = DateTime(timezone=True)
    cache_ok = True

    def process_bind_param(self, value: datetime | None, dialect: Dialect) -> datetime | None:
        if value is None:
            return None
        if value.tzinfo is None:
            raise ValueError("naive datetimes are not stored")
        return value.astimezone(UTC) if dialect.name == "sqlite" else value

    def process_result_value(self, value: datetime | None, dialect: Dialect) -> datetime | None:
        if value is not None and value.tzinfo is None:
            return value.replace(tzinfo=UTC)
        return value


Timestamp = UTCDateTime()
ID = String(64)


def _generation_fk() -> ForeignKey:
    return ForeignKey("generations.generation_id", ondelete="CASCADE")


generations = Table(
    "generations",
    metadata,
    Column("generation_id", ID, primary_key=True),
    Column("scenario_id", String(100), nullable=False),
    Column("seed", BigInteger, nullable=False),
    Column("spec", Json, nullable=False),  # the ScenarioSpec, so a restarted simulator matches
    Column("start_command_id", ID, nullable=False, unique=True),
    Column("active", Boolean, nullable=False),
    Column("run_id", String(32)),
    Column("start_time", Timestamp),
    Column("sim_now", Timestamp),
    Column("event_count", BigInteger, nullable=False, server_default=text("0")),
    Column("last_sequence", BigInteger, nullable=False, server_default=text("0")),
    Column("created_at", Timestamp, nullable=False, server_default=func.now()),
    Index(
        "ux_generations_single_active",
        "active",
        unique=True,
        postgresql_where=text("active"),
        sqlite_where=text("active"),
    ),
)

simulation_journal = Table(
    "simulation_journal",
    metadata,
    Column("generation_id", ID, _generation_fk(), nullable=False),
    Column("step", Integer, nullable=False),
    Column("kind", String(20), nullable=False),
    Column("payload", Json, nullable=False),
    PrimaryKeyConstraint("generation_id", "step"),
    CheckConstraint("kind IN ('start', 'advance', 'apply_action')", name="kind"),
)

events = Table(
    "events",
    metadata,
    Column("generation_id", ID, _generation_fk(), nullable=False),
    Column("sequence", BigInteger, nullable=False),
    Column("event_id", ID, nullable=False),
    Column("time", Timestamp, nullable=False),
    Column("class_name", String(40), nullable=False),
    Column("host", String(255)),
    Column("actor_user", String(255)),
    Column("payload", Json, nullable=False),
    PrimaryKeyConstraint("generation_id", "sequence"),
    UniqueConstraint("generation_id", "event_id"),
    CheckConstraint("sequence >= 1", name="sequence_positive"),
    Index("ix_events_generation_time", "generation_id", "time"),
)

sim_action_effects = Table(
    "sim_action_effects",
    metadata,
    Column("generation_id", ID, _generation_fk(), nullable=False),
    Column("action_id", ID, nullable=False),
    Column("action_type", String(40), nullable=False),
    Column("target", String(255), nullable=False),
    Column("journal_step", Integer),
    Column("effect", Text),
    Column("error", String(500)),
    Column("executed_at", Timestamp, nullable=False),
    PrimaryKeyConstraint("generation_id", "action_id"),
    CheckConstraint("(effect IS NULL) <> (error IS NULL)", name="effect_xor_error"),
)

detections = Table(
    "detections",
    metadata,
    Column("generation_id", ID, _generation_fk(), nullable=False),
    Column("detection_id", ID, nullable=False),
    Column("detector_id", String(100), nullable=False),
    Column("time", Timestamp, nullable=False),
    Column("trigger_sequence", BigInteger, nullable=False),
    Column("trigger_event_id", ID, nullable=False),
    # Position among the detections emitted while processing the trigger event (detector order).
    Column("emit_index", Integer, nullable=False),
    # How many times detectors emitted this detection ID (the first emission is kept).
    Column("emissions", Integer, nullable=False, server_default=text("1")),
    Column("payload", Json, nullable=False),
    PrimaryKeyConstraint("generation_id", "detection_id"),
    Index("ix_detections_generation_trigger", "generation_id", "trigger_sequence"),
)

incidents = Table(
    "incidents",
    metadata,
    Column("generation_id", ID, _generation_fk(), nullable=False),
    Column("incident_id", ID, nullable=False),
    Column("ordinal", Integer, nullable=False),
    Column("title", String(500), nullable=False),
    Column("status", String(40), nullable=False),
    Column("investigation_state", String(40), nullable=False),
    Column("verdict", String(40)),
    Column("first_seen", Timestamp, nullable=False),
    Column("last_seen", Timestamp, nullable=False),
    Column("payload", Json, nullable=False),
    Column("pending_review", Json, nullable=False),
    Column("revision", BigInteger, nullable=False),
    PrimaryKeyConstraint("generation_id", "incident_id"),
    UniqueConstraint("generation_id", "ordinal"),
    Index("ix_incidents_generation_first_seen", "generation_id", "first_seen"),
)


def _incident_fk() -> ForeignKeyConstraint:
    return ForeignKeyConstraint(
        ["generation_id", "incident_id"],
        ["incidents.generation_id", "incidents.incident_id"],
        ondelete="CASCADE",
    )


hypotheses = Table(
    "hypotheses",
    metadata,
    Column("generation_id", ID, nullable=False),
    Column("incident_id", ID, nullable=False),
    Column("position", Integer, nullable=False),
    Column("hypothesis_id", ID, nullable=False),
    Column("template_id", String(100), nullable=False),
    Column("kind", String(20), nullable=False),
    Column("score", Float, nullable=False),
    Column("payload", Json, nullable=False),
    PrimaryKeyConstraint("generation_id", "incident_id", "position"),
    _incident_fk(),
)

actions = Table(
    "actions",
    metadata,
    Column("generation_id", ID, nullable=False),
    Column("action_id", ID, nullable=False),
    Column("incident_id", ID, nullable=False),
    Column("ordinal", Integer, nullable=False),
    Column("action_type", String(40), nullable=False),
    Column("target", String(255), nullable=False),
    Column("status", String(40), nullable=False),
    Column("basis", String(20), nullable=False),
    Column("payload", Json, nullable=False),
    PrimaryKeyConstraint("generation_id", "action_id"),
    UniqueConstraint("generation_id", "ordinal"),
    _incident_fk(),
    Index("ix_actions_generation_incident", "generation_id", "incident_id"),
)

verifications = Table(
    "verifications",
    metadata,
    Column("generation_id", ID, nullable=False),
    Column("incident_id", ID, nullable=False),
    Column("position", Integer, nullable=False),
    Column("passed", Boolean, nullable=False),
    Column("payload", Json, nullable=False),
    PrimaryKeyConstraint("generation_id", "incident_id", "position"),
    _incident_fk(),
)

audit_records = Table(
    "audit_records",
    metadata,
    Column("generation_id", ID, _generation_fk(), nullable=False),
    Column("sequence", Integer, nullable=False),
    Column("time", Timestamp, nullable=False),
    Column("actor", String(100), nullable=False),
    Column("operation", String(100), nullable=False),
    Column("subject_id", ID, nullable=False),
    Column("incident_id", ID),
    Column("before", String(100)),
    Column("after", String(100)),
    Column("detail", Text, nullable=False),
    Column("prev_hash", String(64), nullable=False),
    Column("record_hash", String(64), nullable=False),
    PrimaryKeyConstraint("generation_id", "sequence"),
    Index("ix_audit_records_generation_incident", "generation_id", "incident_id"),
)

investigation_state = Table(
    "investigation_state",
    metadata,
    Column("generation_id", ID, _generation_fk(), primary_key=True),
    Column("sim_now", Timestamp),
    Column("watermark", BigInteger, nullable=False),
    Column("revision", BigInteger, nullable=False),
    Column("pending", Json, nullable=False),
)

graph_deltas = Table(
    "graph_deltas",
    metadata,
    Column("generation_id", ID, _generation_fk(), nullable=False),
    Column("revision", BigInteger, nullable=False),
    Column("incident_ids", Json, nullable=False),
    Column("ops", Json, nullable=False),
    PrimaryKeyConstraint("generation_id", "revision"),
)

updates = Table(
    "updates",
    metadata,
    Column("revision", Serial, primary_key=True, autoincrement=True),
    Column("generation_id", ID, _generation_fk(), nullable=False),
    Column("incident_id", ID),
    Column("kind", String(40), nullable=False),
    Column("created_at", Timestamp, nullable=False, server_default=func.now()),
    Index("ix_updates_generation_revision", "generation_id", "revision"),
)

command_results = Table(
    "command_results",
    metadata,
    Column("command_id", ID, primary_key=True),
    Column("generation_id", ID, _generation_fk(), nullable=False),
    Column("kind", String(40), nullable=False),
    Column("status", String(20), nullable=False),
    Column("http_status", Integer),
    Column("error", String(500)),
    Column("result", Json),
    Column("created_at", Timestamp, nullable=False, server_default=func.now()),
    Column("completed_at", Timestamp),
    CheckConstraint("status IN ('pending', 'ok', 'error')", name="status"),
)

processed_messages = Table(
    "processed_messages",
    metadata,
    Column("consumer_group", String(100), nullable=False),
    Column("message_id", ID, nullable=False),
    Column("topic", String(100), nullable=False),
    Column("partition", Integer, nullable=False),
    Column("offset", BigInteger, nullable=False),
    Column("outcome", String(20), nullable=False),
    Column("processed_at", Timestamp, nullable=False, server_default=func.now()),
    PrimaryKeyConstraint("consumer_group", "message_id"),
    CheckConstraint("outcome IN ('processed', 'stale', 'dead_lettered')", name="outcome"),
)

service_state = Table(
    "service_state",
    metadata,
    Column("service", String(40), primary_key=True),
    Column("generation_id", ID),
    Column("position", BigInteger, nullable=False, server_default=text("0")),
    Column("updated_at", Timestamp, nullable=False, server_default=func.now()),
)

outbox = Table(
    "outbox",
    metadata,
    Column("id", Serial, primary_key=True, autoincrement=True),
    Column("service", String(40), nullable=False),
    Column("topic", String(100), nullable=False),
    Column("message_key", String(255)),
    Column("message_id", ID, nullable=False, unique=True),
    Column("headers", Json, nullable=False),
    Column("value", Text, nullable=False),
    Column("created_at", Timestamp, nullable=False, server_default=func.now()),
    Column("published_at", Timestamp),
    Index(
        "ix_outbox_unpublished",
        "service",
        "id",
        postgresql_where=text("published_at IS NULL"),
        sqlite_where=text("published_at IS NULL"),
    ),
)

dead_letters = Table(
    "dead_letters",
    metadata,
    Column("id", Serial, primary_key=True, autoincrement=True),
    Column("consumer_group", String(100), nullable=False),
    Column("topic", String(100), nullable=False),
    Column("partition", Integer, nullable=False),
    Column("offset", BigInteger, nullable=False),
    Column("message_id", ID),
    Column("message_type", String(40)),
    Column("error_type", String(100), nullable=False),
    Column("error_detail", String(500), nullable=False),
    Column("attempts", Integer, nullable=False),
    Column("value", Text, nullable=False),
    Column("created_at", Timestamp, nullable=False, server_default=func.now()),
    Index("ix_dead_letters_group", "consumer_group", "id"),
)
