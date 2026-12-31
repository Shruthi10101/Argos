"""Consumer loop and outbox relay: the delivery guarantees every service shares.

Consuming (``ConsumerLoop``), per polled batch of at most ``max_batch`` records:

1. one database transaction: for each record, decode and validate it, skip it if its message ID
   is already in the idempotency ledger (``processed_messages``), skip it as stale if it belongs
   to a generation that is no longer active, otherwise let the worker apply it (state changes,
   rows, outbox messages) and add it to the ledger;
2. commit the transaction, then commit the Kafka offsets.

A crash before (2) redelivers the batch; the ledger turns the redelivery into no-ops, so the
*effects* happen exactly once although delivery is at-least-once. Workers keep derived state in
memory (detector windows, the simulator, the investigator); whenever a transaction fails that
state may be ahead of the database, so the loop asks the worker to ``recover`` (rebuild from the
database) before trying again.

Failures: a transient failure (database, broker or graph store unreachable) is retried with
capped exponential backoff and full jitter for as long as it lasts, and the service reports
not-ready meanwhile. Any other failure isolates the bad record (the batch is retried one record
at a time); a record that still fails after ``RetryPolicy.max_attempts`` is dead-lettered: a
diagnostic row in ``dead_letters`` plus a copy on ``<group>.dlq`` (published through the outbox,
so it is atomic with the ledger entry), and consumption continues.

Publishing (``OutboxRelay``): rows written by those transactions are published in commit order,
the producer is flushed (acknowledged by Kafka with ``acks=all``), and only then are the rows
marked published. A crash in between publishes them again; consumers deduplicate.

Bounded processing and backpressure: a batch is at most ``max_batch`` records, polled only when
the previous one is committed, so a slow database slows consumption (lag grows, visible in
``argos_consumer_lag``) instead of growing memory. Kafka holds the backlog.
"""

from __future__ import annotations

import functools
import logging
import threading
import time
import traceback
import uuid
from abc import ABC, abstractmethod
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime

from argos_messaging.broker import Broker, Consumer, Producer, Record
from argos_messaging.envelope import (
    HEADER_ID,
    HEADER_ORIGIN,
    Envelope,
    SchemaError,
    dead_letter_topic,
    decode,
)
from argos_messaging.retry import RetryPolicy, is_transient, retry_transient
from argos_observability import metrics as m
from argos_observability.health import Health
from argos_observability.logs import correlation_id
from argos_observability.tracing import inject, span
from argos_storage import repositories as repo
from argos_storage.database import Database, advisory_key
from opentelemetry.trace import SpanKind
from prometheus_client import Histogram
from sqlalchemy import Connection, func, select

log = logging.getLogger(__name__)

DLQ_NAMESPACE = uuid.UUID("0c7e5b1a-3f62-4c8d-a9e4-71b2d6f8c053")

# Exceptions whose messages are written by Argos to be client-safe; anything else is reported in
# diagnostics by type and code location only (its message could carry data).
SAFE_MESSAGE_TYPES: tuple[type[BaseException], ...] = (SchemaError,)


def register_safe_messages(*types: type[BaseException]) -> None:
    global SAFE_MESSAGE_TYPES
    SAFE_MESSAGE_TYPES = tuple(dict.fromkeys((*SAFE_MESSAGE_TYPES, *types)))


class SimulatedCrash(BaseException):  # noqa: N818 - it is not an error, it is a test fault
    """Raised by fault-injection hooks to stop a loop the way a killed process stops: no cleanup,
    no commit. A BaseException, so no ``except Exception`` handler swallows it."""


Fault = Callable[[str], None]


def utcnow() -> datetime:
    return datetime.now(UTC)


@dataclass(frozen=True)
class Delivered:
    record: Record
    message: Envelope


class OutboxWriter:
    """Adds messages to the outbox inside the current transaction, carrying the current trace
    context and the originating event's publish time."""

    def __init__(
        self,
        conn: Connection,
        service: str,
        origin_ms: str | None,
        latencies: list[tuple[Histogram, float]] | None = None,
    ) -> None:
        self.conn = conn
        self.service = service
        self._latencies = latencies
        # Only metrics read it; a malformed value (headers are input) is dropped, never fatal.
        self.origin_ms = (
            origin_ms if origin_ms and origin_ms.isdigit() and len(origin_ms) <= 16 else None
        )
        self.count = 0

    def record_latency(self, histogram: Histogram) -> None:
        """Observe the time since the originating event's publication, once the batch commits
        (the consumer loop observes it after the database commit; a failed batch records
        nothing)."""
        if self.origin_ms and self._latencies is not None:
            self._latencies.append((histogram, int(self.origin_ms) / 1000))

    def emit(self, topic: str, key: str | None, message: Envelope) -> None:
        headers = inject()
        if self.origin_ms:
            headers[HEADER_ORIGIN] = self.origin_ms
        repo.outbox_add(self.conn, self.service, topic, key, message, headers)
        self.count += 1


class Worker(ABC):
    """A service's message handler. Subclasses keep derived state in memory and must be able to
    rebuild it from the database at any time (``recover``)."""

    service: str
    group: str
    topics: list[str]

    @abstractmethod
    def recover(self, db: Database) -> None:
        """Rebuild in-memory state from committed data (start-up, and after a failed batch)."""

    @abstractmethod
    def handle(self, conn: Connection, delivered: Delivered, out: OutboxWriter) -> None:
        """Apply one message inside ``conn``'s transaction. Raise to abort the transaction."""

    def accepts(self, conn: Connection, message: Envelope) -> bool:
        """False for messages of a generation that has been replaced (acknowledged, ignored)."""
        active = repo.active_generation(conn)
        return active is not None and active.generation_id == message.generation_id

    def after_commit(self) -> None:  # noqa: B027 - optional hook
        """Called after a batch's transaction committed."""


@dataclass
class LoopStats:
    processed: int = 0
    duplicates: int = 0
    stale: int = 0
    dead_lettered: int = 0
    transient_retries: int = 0
    permanent_retries: int = 0
    recoveries: int = 0
    batches: int = 0
    last_errors: list[str] = field(default_factory=list)


class ConsumerLoop:
    def __init__(
        self,
        worker: Worker,
        db: Database,
        broker: Broker,
        *,
        policy: RetryPolicy | None = None,
        max_batch: int = 500,
        poll_timeout: float = 0.5,
        health: Health | None = None,
        sleep: Callable[[float], None] = time.sleep,
        fault: Fault | None = None,
        client_id: str | None = None,
    ) -> None:
        self.worker = worker
        self.db = db
        self.broker = broker
        self.policy = policy or RetryPolicy()
        self.max_batch = max_batch
        self.poll_timeout = poll_timeout
        self.health = health
        self.sleep = sleep
        self.fault = fault
        self.client_id = client_id or f"{worker.service}-{uuid.uuid4().hex[:8]}"
        self.stats = LoopStats()
        self._consumer: Consumer | None = None
        self._dirty = True  # recover before the first batch
        self._stop = threading.Event()
        self._last_lag = 0.0
        self._latencies: list[tuple[Histogram, float]] = []  # observed after the batch commits

    # -------------------------------------------------------------- lifecycle

    @property
    def consumer(self) -> Consumer:
        if self._consumer is None:
            self._consumer = self.broker.consumer(
                self.worker.group, self.worker.topics, self.client_id
            )
        return self._consumer

    def start(self) -> None:
        self._recover_with_retry()
        if self.health is not None:
            self.health.started = True

    def run(self, stop: threading.Event | None = None) -> None:
        if stop is not None:
            self._stop = stop
        self.start()
        try:
            while not self._stop.is_set():
                self.step()
        finally:
            self.close()

    def close(self) -> None:
        if self._consumer is not None:
            self._consumer.close()
            self._consumer = None

    def stop(self) -> None:
        self._stop.set()

    # -------------------------------------------------------------- one cycle

    def step(self) -> int:
        """Poll once and process what arrived. Returns the number of records handled."""
        if self.health is not None:
            self.health.heartbeat()
        records = self._with_transient_retry(
            lambda: self.consumer.poll_batch(self.max_batch, self.poll_timeout), "poll"
        )
        self._report_lag()
        if not records:
            return 0
        started = time.perf_counter()
        with span(
            f"{self.worker.service} batch",
            attributes={"messaging.batch.message_count": len(records)},
        ):
            try:
                self._with_transient_retry(lambda: self._apply(records), "apply")
            except Exception as exc:
                self._note(exc)
                self.stats.permanent_retries += 1
                m.RETRIES.labels(self.worker.service, "permanent").inc()
                for record in records:
                    self._apply_isolated(record)
        self._fault("before_offset_commit")
        self._with_transient_retry(lambda: self.consumer.commit(records), "commit")
        self.stats.batches += 1
        m.BATCH_SECONDS.labels(self.worker.service).observe(time.perf_counter() - started)
        m.BATCH_SIZE.labels(self.worker.service).observe(len(records))
        return len(records)

    def drain(self, max_idle_polls: int = 1) -> int:
        """Process until a poll returns nothing (tests and the single-process pipeline)."""
        total, idle = 0, 0
        while idle < max_idle_polls:
            handled = self.step()
            total += handled
            idle = idle + 1 if handled == 0 else 0
        return total

    # -------------------------------------------------------------- internals

    def _fault(self, point: str) -> None:
        if self.fault is not None:
            self.fault(point)

    def _with_transient_retry[T](self, operation: Callable[[], T], what: str) -> T:
        def on_retry(exc: BaseException, attempt: int) -> None:
            self.stats.transient_retries += 1
            m.RETRIES.labels(self.worker.service, "transient").inc()
            if self.health is not None:
                self.health.degraded(f"{what}: dependency unavailable ({type(exc).__name__})")
                self.health.heartbeat()
            log.warning(
                "transient failure; backing off",
                extra={"operation": what, "error_type": type(exc).__name__, "attempt": attempt},
            )

        result = retry_transient(
            operation,
            policy=self.policy,
            sleep=self.sleep,
            should_stop=self._stop.is_set,
            on_retry=on_retry,
        )
        if self.health is not None:
            self.health.degraded(None)
        return result

    def _recover_with_retry(self) -> None:
        def recover() -> None:
            self.worker.recover(self.db)
            self._dirty = False
            self.stats.recoveries += 1

        self._with_transient_retry(recover, "recover")

    def _apply(self, records: list[Record]) -> None:
        if self._dirty:
            self.worker.recover(self.db)
            self._dirty = False
            self.stats.recoveries += 1
        outcomes: list[tuple[str, str]] = []
        self._latencies = []
        self._dirty = True  # until the transaction commits, memory may be ahead of the database
        with self.db.transaction() as conn:
            for record in records:
                outcomes.append((record.topic, self._apply_one(conn, record)))
            self._fault("before_db_commit")
        self._dirty = False
        committed = time.time()
        for histogram, origin in self._latencies:
            histogram.observe(max(0.0, committed - origin))
        self._latencies = []
        self._fault("after_db_commit")
        for topic, outcome in outcomes:
            m.MESSAGES.labels(self.worker.service, topic, outcome).inc()
            if outcome == "processed":
                self.stats.processed += 1
            elif outcome == "duplicate":
                self.stats.duplicates += 1
            elif outcome == "stale":
                self.stats.stale += 1
        self.worker.after_commit()

    def _apply_one(self, conn: Connection, record: Record) -> str:
        message = decode(record.value, record.headers)
        group = self.worker.group
        if repo.ledger_seen(conn, group, message.message_id):
            return "duplicate"
        token = correlation_id.set(message.correlation_id)
        try:
            with span(
                f"{self.worker.service} process {message.message_type.value}",
                kind=SpanKind.CONSUMER,
                parent_headers=record.headers,
                attributes={
                    "messaging.system": "kafka",
                    "messaging.destination.name": record.topic,
                    "messaging.message.id": message.message_id,
                    "messaging.kafka.partition": record.partition,
                    "messaging.kafka.offset": record.offset,
                    "argos.generation_id": message.generation_id,
                },
            ):
                if not self.worker.accepts(conn, message):
                    outcome = "stale"
                else:
                    out = OutboxWriter(
                        conn,
                        self.worker.service,
                        record.headers.get(HEADER_ORIGIN),
                        self._latencies,
                    )
                    self.worker.handle(conn, Delivered(record, message), out)
                    self._fault("after_handle")
                    outcome = "processed"
                repo.ledger_record(
                    conn,
                    group,
                    message.message_id,
                    topic=record.topic,
                    partition=record.partition,
                    offset=record.offset,
                    outcome=outcome,
                )
                return outcome
        finally:
            correlation_id.reset(token)

    def _apply_isolated(self, record: Record) -> None:
        attempts = 0
        while True:
            try:
                self._with_transient_retry(lambda: self._apply([record]), "apply")
                return
            except Exception as exc:
                if is_transient(exc):  # only when stopping
                    raise
                attempts += 1
                self._note(exc)
                if attempts >= self.policy.max_attempts:
                    self._with_transient_retry(
                        functools.partial(self._dead_letter, record, exc, attempts),
                        "dead-letter",
                    )
                    return
                self.stats.permanent_retries += 1
                m.RETRIES.labels(self.worker.service, "permanent").inc()
                self.sleep(self.policy.delay(attempts))

    def _dead_letter(self, record: Record, exc: Exception, attempts: int) -> None:
        group = self.worker.group
        try:
            message: Envelope | None = decode(record.value, record.headers)
        except SchemaError:
            message = None
        message_id = (
            message.message_id
            if message is not None
            else record.headers.get(HEADER_ID)
            or str(uuid.uuid5(DLQ_NAMESPACE, f"{record.topic}|{record.partition}|{record.offset}"))
        )
        detail = describe_failure(exc)
        with self.db.transaction() as conn:
            if repo.ledger_seen(conn, group, message_id):
                return
            repo.ledger_record(
                conn,
                group,
                message_id,
                topic=record.topic,
                partition=record.partition,
                offset=record.offset,
                outcome="dead_lettered",
            )
            repo.add_dead_letter(
                conn,
                group=group,
                topic=record.topic,
                partition=record.partition,
                offset=record.offset,
                message_id=message_id,
                message_type=message.message_type.value if message else None,
                error_type=type(exc).__name__,
                error_detail=detail,
                attempts=attempts,
                value=record.value,
            )
            repo.outbox_add_raw(
                conn,
                service=self.worker.service,
                topic=dead_letter_topic(group),
                key=record.key,
                message_id=str(uuid.uuid5(DLQ_NAMESPACE, f"{group}|{message_id}")),
                headers={
                    **record.headers,
                    "argos-dlq-group": group,
                    "argos-dlq-source": f"{record.topic}/{record.partition}/{record.offset}",
                    "argos-dlq-error-type": type(exc).__name__,
                    "argos-dlq-error": detail,
                    "argos-dlq-attempts": str(attempts),
                },
                value=record.value.decode(errors="replace"),
            )
        self.stats.dead_lettered += 1
        m.DEAD_LETTERS.labels(self.worker.service, record.topic).inc()
        m.MESSAGES.labels(self.worker.service, record.topic, "dead_lettered").inc()
        log.error(
            "message dead-lettered",
            extra={
                "topic": record.topic,
                "partition": record.partition,
                "offset": record.offset,
                "message_id": message_id,
                "error_type": type(exc).__name__,
                "attempts": attempts,
            },
        )

    def _note(self, exc: BaseException) -> None:
        self.stats.last_errors = [*self.stats.last_errors[-9:], type(exc).__name__]
        log.warning("message processing failed", extra={"error_type": type(exc).__name__})

    def _report_lag(self) -> None:
        now = time.monotonic()
        if now - self._last_lag < 5:
            return
        self._last_lag = now
        try:
            for (topic, partition), lag in self.consumer.lag().items():
                m.CONSUMER_LAG.labels(self.worker.service, topic, str(partition)).set(lag)
        except Exception as exc:  # lag is advisory; never fail the loop over it
            log.debug("lag unavailable", extra={"error_type": type(exc).__name__})


def describe_failure(exc: BaseException) -> str:
    """A diagnostic that is actionable but carries no message content: the exception type, its
    message only for Argos's own client-safe exceptions, and where it was raised."""
    where = ""
    frames = traceback.extract_tb(exc.__traceback__)
    if frames:
        last = frames[-1]
        module = last.filename.rsplit("/src/", 1)[-1]
        where = f" at {module}:{last.lineno} in {last.name}"
    if isinstance(exc, SAFE_MESSAGE_TYPES):
        return f"{type(exc).__name__}: {exc}{where}"[:500]
    return f"{type(exc).__name__}{where}"[:500]


class OutboxRelay:
    """Publishes a service's outbox rows to Kafka in commit order."""

    def __init__(
        self,
        db: Database,
        broker: Broker,
        service: str,
        *,
        batch: int = 500,
        idle_wait: float = 0.05,
        flush_timeout: float = 10.0,
        policy: RetryPolicy | None = None,
        health: Health | None = None,
        sleep: Callable[[float], None] = time.sleep,
        fault: Fault | None = None,
    ) -> None:
        self.db = db
        self.broker = broker
        self.service = service
        self.batch = batch
        self.idle_wait = idle_wait
        self.flush_timeout = flush_timeout
        self.policy = policy or RetryPolicy()
        self.health = health
        self.sleep = sleep
        self.fault = fault
        self.published = 0
        self.transient_retries = 0
        self._producer: Producer | None = None
        self._stop = threading.Event()

    @property
    def producer(self) -> Producer:
        if self._producer is None:
            self._producer = self.broker.producer(f"{self.service}-outbox")
        return self._producer

    def _reset_producer(self) -> None:
        if self._producer is not None:
            try:
                self._producer.close()
            except Exception as exc:
                log.debug("producer close failed", extra={"error_type": type(exc).__name__})
        self._producer = None

    def step(self) -> int:
        """Publish one batch of pending rows. Returns the number published."""
        try:
            return self._publish()
        except Exception:
            self._reset_producer()
            raise

    def _publish(self) -> int:
        with self.db.transaction() as conn:
            if self.db.is_postgres:
                # One relay per service at a time keeps commit order; others skip this round.
                locked = conn.execute(
                    select(func.pg_try_advisory_xact_lock(advisory_key(f"outbox:{self.service}")))
                ).scalar_one()
                if not locked:
                    return 0
            rows = repo.outbox_pending(conn, self.service, self.batch)
            if not rows:
                m.OUTBOX_BACKLOG.labels(self.service).set(0)
                return 0
            for row in rows:
                self.producer.produce(row.topic, row.key, row.value, row.headers)
            self.producer.flush(self.flush_timeout)
            self._fault("after_produce")
            repo.outbox_mark_published(conn, [r.id for r in rows], utcnow())
        for row in rows:
            m.OUTBOX_PUBLISHED.labels(self.service, row.topic).inc()
        self.published += len(rows)
        return len(rows)

    def drain(self) -> int:
        total = 0
        while (n := self.step()) > 0:
            total += n
        return total

    def step_retrying(self) -> int:
        """``step``, backing off and retrying while the broker or database is unavailable."""

        def on_retry(exc: BaseException, attempt: int) -> None:
            self.transient_retries += 1
            m.RETRIES.labels(self.service, "transient").inc()
            log.warning(
                "outbox publish failed transiently; backing off",
                extra={"error_type": type(exc).__name__, "attempt": attempt},
            )

        return retry_transient(
            self.step,
            policy=self.policy,
            sleep=self.sleep,
            should_stop=self._stop.is_set,
            on_retry=on_retry,
        )

    def drain_retrying(self) -> int:
        total = 0
        while (n := self.step_retrying()) > 0:
            total += n
        return total

    def _fault(self, point: str) -> None:
        if self.fault is not None:
            self.fault(point)

    def run(self, stop: threading.Event | None = None) -> None:
        if stop is not None:
            self._stop = stop
        while not self._stop.is_set():
            if self.health is not None:
                self.health.heartbeat()
            published = self.step_retrying()
            if published == 0:
                self._stop.wait(self.idle_wait)
        # Graceful shutdown: publish what is already committed, then close.
        try:
            self.drain()
        except Exception as exc:
            log.warning("final outbox drain failed", extra={"error_type": type(exc).__name__})
        self._reset_producer()
