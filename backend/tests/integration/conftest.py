"""The distributed pipeline over real PostgreSQL, Kafka and Neo4j.

Runs only when all three servers are configured (``ARGOS_TEST_DATABASE_URL``,
``ARGOS_TEST_KAFKA_BOOTSTRAP``, ``ARGOS_TEST_NEO4J_URI`` with ``_USER``/``_PASSWORD``): the CI
integration job and a local Compose stack set them (docs/OPERATIONS.md). Each test gets

* a fresh PostgreSQL database, created next to the configured one, migrated with Alembic, and
  dropped afterwards (needs CREATEDB, which the Compose and CI users have);
* its own Kafka topics and consumer groups (``NamespacedBroker``), so runs never share offsets;
* generation IDs unique to the test, which is how Neo4j data is scoped.

Point these variables only at disposable local containers.
"""

from __future__ import annotations

import os
import uuid
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from typing import Any

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url

POSTGRES_URL = os.environ.get("ARGOS_TEST_DATABASE_URL")
KAFKA_BOOTSTRAP = os.environ.get("ARGOS_TEST_KAFKA_BOOTSTRAP")
NEO4J_URI = os.environ.get("ARGOS_TEST_NEO4J_URI")
NEO4J_USER = os.environ.get("ARGOS_TEST_NEO4J_USER", "neo4j")
NEO4J_PASSWORD = os.environ.get("ARGOS_TEST_NEO4J_PASSWORD", "")

CONFIGURED = bool(POSTGRES_URL and KAFKA_BOOTSTRAP and NEO4J_URI)


def pytest_collection_modifyitems(items: list[pytest.Item]) -> None:
    skip = pytest.mark.skip(reason="PostgreSQL, Kafka and Neo4j test servers not configured")
    for item in items:
        if "tests/integration/" in str(item.fspath).replace(os.sep, "/"):
            item.add_marker(pytest.mark.integration)
            item.add_marker(pytest.mark.enable_socket)
            if not CONFIGURED:
                item.add_marker(skip)


@dataclass
class Stack:
    """Connections for one test: a fresh database, a namespaced broker, a Neo4j driver."""

    database_url: str
    namespace: str
    generation_prefix: str
    db: Any
    broker: Any
    kafka: Any
    driver: Any

    def generation_ids(self) -> Callable[[], str]:
        numbers = iter(range(1, 1_000_000))
        return lambda: f"{self.generation_prefix}-{next(numbers)}"


@pytest.fixture
def stack() -> Iterator[Stack]:
    from argos_messaging.broker import NamespacedBroker
    from argos_messaging.kafka import KafkaBroker, TopicSpec
    from argos_pipeline.service import topic_specs
    from argos_storage import migrate
    from argos_storage.database import Database
    from argos_storage.neo4j_graph import connect, ensure_schema

    assert POSTGRES_URL and KAFKA_BOOTSTRAP and NEO4J_URI  # noqa: S101 - skipped otherwise
    run = uuid.uuid4().hex[:10]
    name = f"argos_it_{run}"
    admin = create_engine(POSTGRES_URL, isolation_level="AUTOCOMMIT")
    with admin.connect() as conn:
        conn.execute(text(f'CREATE DATABASE "{name}"'))
    url = make_url(POSTGRES_URL).set(database=name).render_as_string(hide_password=False)
    migrate.upgrade(url)
    db = Database(url)

    kafka = KafkaBroker(KAFKA_BOOTSTRAP)
    namespace = f"it-{run}."
    broker = NamespacedBroker(kafka, namespace)
    kafka.ensure_topics(
        [
            TopicSpec(broker.topic(s.name), partitions=s.partitions, config=s.config)
            for s in topic_specs()
        ]
    )
    driver = connect(NEO4J_URI, NEO4J_USER, NEO4J_PASSWORD)
    ensure_schema(driver)
    try:
        yield Stack(url, namespace, f"it-{run}", db, broker, kafka, driver)
    finally:
        db.dispose()
        with admin.connect() as conn:
            conn.execute(text(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)'))
        admin.dispose()
        with driver.session() as session:
            session.run(
                "MATCH (n) WHERE n.gid STARTS WITH $prefix DETACH DELETE n",
                prefix=f"it-{run}",
            ).consume()
            session.run(
                "MATCH (c:ProjectionCursor) WHERE c.generation_id STARTS WITH $prefix "
                "DETACH DELETE c",
                prefix=f"it-{run}",
            ).consume()
        driver.close()
