"""The Alembic migration creates exactly the schema the code declares (argos_storage.schema)."""

from __future__ import annotations

from pathlib import Path

import pytest
from alembic.autogenerate import compare_metadata
from alembic.migration import MigrationContext
from argos_storage import migrate
from argos_storage.schema import metadata
from sqlalchemy import create_engine, inspect

from tests.storage.conftest import POSTGRES_URL


def _diff(url: str) -> list[object]:
    engine = create_engine(url)
    try:
        with engine.connect() as conn:
            return list(compare_metadata(MigrationContext.configure(conn), metadata))
    finally:
        engine.dispose()


def test_migration_matches_metadata_on_sqlite(tmp_path: Path) -> None:
    url = f"sqlite:///{tmp_path / 'm.db'}"
    migrate.upgrade(url)
    assert migrate.current(url) == migrate.head()
    assert _diff(url) == []
    migrate.upgrade(url)  # idempotent
    tables = set(inspect(create_engine(url)).get_table_names())
    assert {"outbox", "processed_messages", "audit_records", "simulation_journal"} <= tables


@pytest.mark.skipif(not POSTGRES_URL, reason="ARGOS_TEST_DATABASE_URL not set")
@pytest.mark.integration
@pytest.mark.enable_socket
def test_migration_matches_metadata_on_postgres() -> None:
    assert POSTGRES_URL is not None
    migrate.upgrade(POSTGRES_URL)
    assert migrate.current(POSTGRES_URL) == migrate.head()
    assert _diff(POSTGRES_URL) == []
