"""Adapter backends for the shared contract suites.

Every suite runs against the in-memory adapter and the SQL adapter on SQLite (offline). The real
servers join when their URL is in the environment, which only the integration job and the
Compose check set (README, "Phase 3: infrastructure"):

* ``ARGOS_TEST_DATABASE_URL`` (PostgreSQL), ``ARGOS_TEST_NEO4J_URI`` (+ ``_USER``/``_PASSWORD``),
  ``ARGOS_TEST_KAFKA_BOOTSTRAP``.

Those cases carry ``integration`` and pytest-socket's ``enable_socket`` marker: sockets stay
blocked for every other test, and these tests skip (opening nothing) unless their server is
configured. Point them only at disposable local containers: they create and drop data.
"""

from __future__ import annotations

import os
import uuid
from collections.abc import Iterator
from pathlib import Path

import pytest
from argos_storage.database import Database

POSTGRES_URL = os.environ.get("ARGOS_TEST_DATABASE_URL")
NEO4J_URI = os.environ.get("ARGOS_TEST_NEO4J_URI")
KAFKA_BOOTSTRAP = os.environ.get("ARGOS_TEST_KAFKA_BOOTSTRAP")

integration = [pytest.mark.integration, pytest.mark.enable_socket]


def sql_params() -> list[object]:
    return [
        pytest.param("sqlite", id="sqlite"),
        pytest.param(
            "postgres",
            id="postgres",
            marks=[
                *integration,
                pytest.mark.skipif(not POSTGRES_URL, reason="ARGOS_TEST_DATABASE_URL not set"),
            ],
        ),
    ]


def make_database(kind: str, tmp_path: Path) -> Database:
    if kind == "sqlite":
        db = Database(f"sqlite:///{tmp_path / 'contract.db'}")
        db.create_all()
        return db
    assert POSTGRES_URL is not None
    from argos_storage import migrate

    migrate.upgrade(POSTGRES_URL)
    return Database(POSTGRES_URL)


@pytest.fixture(params=sql_params())
def sql_db(request: pytest.FixtureRequest, tmp_path: Path) -> Iterator[Database]:
    db = make_database(request.param, tmp_path)
    yield db
    db.dispose()


def new_generation(db: Database, scenario: str = "contract") -> str:
    from argos_storage import repositories as repo

    gid = f"test-{uuid.uuid4().hex[:12]}"
    with db.transaction() as conn:
        repo.create_generation(conn, gid, scenario, 1, {"scenario_id": scenario}, f"cmd-{gid}")
    return gid
