"""Process entry points for the worker services and the one-shot ``init`` job.

Each worker process runs its consumer loop(s) and its outbox relay in threads, serves
``/livez``, ``/readyz`` and ``/metrics`` on ``ARGOS_HEALTH_PORT``, and shuts down gracefully on
SIGTERM or SIGINT: the loops finish and commit the batch in hand, the relay publishes what is
already committed, the consumer leaves its group. If any loop dies (an error that is neither
transient nor confined to one message, such as a journal that does not replay), the process
exits non-zero and the container is restarted, recovering from the database.
"""

from __future__ import annotations

import logging
import signal
import threading
import time
from collections.abc import Callable
from types import FrameType

from argos_messaging.envelope import Topic, dead_letter_topic
from argos_messaging.kafka import KafkaBroker, TopicSpec
from argos_messaging.retry import RetryPolicy
from argos_observability.health import Health, serve
from argos_observability.logs import configure_logging
from argos_observability.tracing import configure_tracing
from argos_storage.database import Database, redact_url

from argos_pipeline.config import Settings
from argos_pipeline.detection import DetectionWorker
from argos_pipeline.ingestion import IngestionWorker
from argos_pipeline.investigation import InvestigationWorker
from argos_pipeline.projector import GraphProjectorWorker
from argos_pipeline.runtime import ConsumerLoop, OutboxRelay, Worker

log = logging.getLogger(__name__)

GROUPS = ("argos-ingestion", "argos-detection", "argos-investigation", "argos-graph-projector")


def topic_specs() -> list[TopicSpec]:
    """Phase 3 topic layout: one partition each (total order; docs/ARCHITECTURE.md §7)."""
    config = (("min.insync.replicas", "1"), ("max.message.bytes", "1048588"))
    specs = [TopicSpec(t.value, partitions=1, config=config) for t in Topic]
    specs += [TopicSpec(dead_letter_topic(g), partitions=1, config=config) for g in GROUPS]
    return specs


def wait_for(name: str, check: Callable[[], object], timeout: float = 180.0) -> None:
    deadline = time.monotonic() + timeout
    delay = 0.5
    while True:
        try:
            check()
            return
        except Exception as exc:
            if time.monotonic() > deadline:
                raise
            log.info(
                "waiting for dependency",
                extra={"dependency": name, "error_type": type(exc).__name__},
            )
            time.sleep(delay)
            delay = min(delay * 2, 5.0)


def run_init(settings: Settings) -> int:
    """Migrate PostgreSQL, create Kafka topics and Neo4j constraints. Idempotent."""
    from argos_storage import migrate
    from argos_storage.neo4j_graph import connect, ensure_schema

    db = Database(settings.database_url)
    wait_for("postgres", db.ping)
    migrate.upgrade(settings.database_url)
    log.info(
        "database migrated",
        extra={"database": redact_url(settings.database_url), "revision": migrate.head()},
    )
    broker = KafkaBroker(settings.kafka_bootstrap)
    wait_for("kafka", lambda: broker.ping(5))
    created = broker.ensure_topics(topic_specs())
    log.info("kafka topics ready", extra={"topics_created": created})
    driver = connect(settings.neo4j_uri, settings.neo4j_user, settings.neo4j_password)
    wait_for("neo4j", driver.verify_connectivity)
    ensure_schema(driver)
    driver.close()
    db.dispose()
    log.info("neo4j schema ready")
    return 0


def run_worker(settings: Settings) -> int:
    configure_tracing(
        f"argos-{settings.service}", settings.otel_endpoint, settings.trace_sample_ratio
    )
    db = Database(settings.database_url, pool_size=settings.db_pool_size)
    broker = KafkaBroker(settings.kafka_bootstrap)
    health = Health(settings.service)
    health.add_check("postgres", db.ping)
    health.add_check("kafka", lambda: broker.ping(5))
    policy = RetryPolicy(max_attempts=settings.max_attempts)

    workers: list[Worker]
    driver = None
    if settings.service == "ingestion":
        workers = [IngestionWorker()]
    elif settings.service == "detection":
        workers = [DetectionWorker()]
    elif settings.service == "investigation":
        from argos_storage.neo4j_graph import Neo4jGraphStore, connect

        driver = connect(settings.neo4j_uri, settings.neo4j_user, settings.neo4j_password)
        health.add_check("neo4j", driver.verify_connectivity)
        graph_driver = driver
        workers = [
            InvestigationWorker(),
            GraphProjectorWorker(lambda gid: Neo4jGraphStore(graph_driver, gid)),
        ]
    else:
        raise ValueError(f"unknown service {settings.service!r}")

    stop = threading.Event()

    def on_signal(signum: int, _frame: FrameType | None) -> None:
        log.info("shutdown requested", extra={"signal": signum})
        stop.set()

    signal.signal(signal.SIGTERM, on_signal)
    signal.signal(signal.SIGINT, on_signal)
    serve(health, settings.health_port)
    log.info("service starting", extra=settings.describe())

    loops = [
        ConsumerLoop(
            w,
            db,
            broker,
            policy=policy,
            max_batch=settings.max_batch,
            poll_timeout=settings.poll_timeout,
            health=health,
        )
        for w in workers
    ]
    # One relay per outbox owner: the investigation process also hosts the graph projector,
    # whose dead letters are written to the outbox under its own service name.
    relays = [
        OutboxRelay(db, broker, service, policy=policy, health=health)
        for service in dict.fromkeys(w.service for w in workers)
    ]
    threads = [
        threading.Thread(target=loop.run, args=(stop,), name=loop.worker.group) for loop in loops
    ]
    threads += [
        threading.Thread(target=r.run, args=(stop,), name=f"outbox-{r.service}") for r in relays
    ]
    for thread in threads:
        thread.start()
    exit_code = 0
    while not stop.is_set():
        if any(not t.is_alive() for t in threads):
            log.error("a processing thread stopped unexpectedly; exiting for restart")
            exit_code = 1
            stop.set()
            break
        stop.wait(1.0)
    for thread in threads:
        thread.join(timeout=30)
    if driver is not None:
        driver.close()
    db.dispose()
    log.info("service stopped", extra={"exit_code": exit_code})
    return exit_code


def main(service: str) -> int:
    settings = Settings.from_env(service)
    configure_logging(service, settings.log_level)
    if service == "init":
        return run_init(settings)
    return run_worker(settings)
