"""Engine and transaction handling.

* One engine per process, with a small bounded pool and pre-ping, so a restarted Postgres is
  noticed on checkout rather than mid-transaction.
* ``transaction()`` is the only way repositories get a connection: it commits on success and
  rolls back on any exception, never leaving a half-applied unit of work.
* Connection failures (``OperationalError``, ``InterfaceError``) are registered as transient, so
  consumers back off and retry instead of dead-lettering messages while the database is down.
* Repository code is dialect-neutral; SQLite (file or in-memory) is supported so repository logic
  runs in the offline test suite. Postgres-only behaviour (row locks with SKIP LOCKED, advisory
  locks, the audit trigger) is exercised by the integration suite against a real server.
"""

from __future__ import annotations

import hashlib
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

from argos_messaging.retry import register_transient
from sqlalchemy import Connection, Engine, create_engine, event, text
from sqlalchemy.exc import DisconnectionError, InterfaceError, OperationalError
from sqlalchemy.pool import StaticPool

from argos_storage.schema import metadata

register_transient(OperationalError, InterfaceError, DisconnectionError)


def redact_url(url: str) -> str:
    """The URL with any password removed, for logs."""
    head, sep, tail = url.partition("@")
    if not sep or "://" not in head:
        return url
    scheme, _, credentials = head.partition("://")
    user = credentials.split(":", 1)[0]
    return f"{scheme}://{user}:***@{tail}"


class Database:
    def __init__(self, url: str, *, pool_size: int = 5, echo: bool = False) -> None:
        self.url = url
        self.dialect = url.split(":", 1)[0].split("+", 1)[0]
        kwargs: dict[str, Any] = {"echo": echo, "future": True}
        if self.dialect == "sqlite":
            kwargs["connect_args"] = {"check_same_thread": False, "timeout": 30}
            if url in ("sqlite://", "sqlite:///:memory:", "sqlite+pysqlite:///:memory:"):
                kwargs["poolclass"] = StaticPool
        else:
            kwargs.update(pool_size=pool_size, max_overflow=2, pool_pre_ping=True)
            kwargs["pool_recycle"] = 1800
        self.engine: Engine = create_engine(url, **kwargs)
        if self.dialect == "sqlite":
            event.listen(self.engine, "connect", _sqlite_pragmas)
            event.listen(self.engine, "begin", _sqlite_begin)

    @property
    def is_postgres(self) -> bool:
        return self.dialect == "postgresql"

    @contextmanager
    def transaction(self) -> Iterator[Connection]:
        with self.engine.connect() as conn:
            if self.dialect == "sqlite":
                # Take SQLite's write lock up front (BEGIN IMMEDIATE, see _sqlite_begin), so two
                # writers queue instead of deadlocking on a read-to-write upgrade.
                conn.execution_options(sqlite_immediate=True)
            with conn.begin():
                yield conn

    @contextmanager
    def snapshot(self) -> Iterator[Connection]:
        """A read-only, repeatable-read view: every query sees the same committed state."""
        with self.engine.connect() as conn:
            if self.is_postgres:
                # Applied by the driver when the transaction begins (a SET TRANSACTION statement
                # here would itself autobegin one). The pool resets both on return.
                conn = conn.execution_options(
                    isolation_level="REPEATABLE READ", postgresql_readonly=True
                )
            with conn.begin():
                yield conn

    def create_all(self) -> None:
        """Create tables directly from metadata (tests on SQLite). Deployments use Alembic."""
        metadata.create_all(self.engine)

    def ping(self) -> None:
        with self.engine.connect() as conn:
            conn.execute(text("SELECT 1"))

    def dispose(self) -> None:
        self.engine.dispose()


def _sqlite_pragmas(dbapi_connection: Any, _record: Any) -> None:
    # Let SQLAlchemy's "begin" event, not the driver, start transactions.
    dbapi_connection.isolation_level = None
    cursor = dbapi_connection.cursor()
    cursor.execute("PRAGMA foreign_keys=ON")
    cursor.execute("PRAGMA journal_mode=WAL")
    cursor.execute("PRAGMA busy_timeout=30000")
    cursor.close()


def _sqlite_begin(conn: Connection) -> None:
    immediate = conn.get_execution_options().get("sqlite_immediate", False)
    conn.exec_driver_sql("BEGIN IMMEDIATE" if immediate else "BEGIN")


def advisory_key(name: str) -> int:
    """A stable signed 64-bit key for pg_advisory_lock."""
    return int.from_bytes(hashlib.sha256(name.encode()).digest()[:8], "big", signed=True)
