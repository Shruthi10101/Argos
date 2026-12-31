"""Database migrations: ``python -m argos_storage.migrate [upgrade|current|check]``.

The database URL is read from ``ARGOS_DATABASE_URL``. ``upgrade`` is idempotent (Alembic records
the applied revision), so every service can run it on start-up; Compose runs it once in a
dedicated ``migrate`` job before the services start.
"""

from __future__ import annotations

import argparse
import logging
import os
import sys
from pathlib import Path

from alembic import command
from alembic.config import Config
from alembic.runtime.migration import MigrationContext
from alembic.script import ScriptDirectory
from sqlalchemy import create_engine

from argos_storage.database import redact_url

MIGRATIONS = Path(__file__).parent / "migrations"
log = logging.getLogger(__name__)


def config(url: str) -> Config:
    cfg = Config()
    cfg.set_main_option("script_location", str(MIGRATIONS))
    # ConfigParser interpolation: a literal % in a password must be doubled.
    cfg.set_main_option("sqlalchemy.url", url.replace("%", "%%"))
    return cfg


def upgrade(url: str, revision: str = "head") -> None:
    command.upgrade(config(url), revision)


def head() -> str:
    script = ScriptDirectory.from_config(config("sqlite://"))
    current = script.get_current_head()
    if current is None:  # pragma: no cover - there is always a migration
        raise RuntimeError("no migrations found")
    return current


def current(url: str) -> str | None:
    engine = create_engine(url)
    try:
        with engine.connect() as conn:
            return MigrationContext.configure(conn).get_current_revision()
    finally:
        engine.dispose()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="argos-migrate")
    parser.add_argument("command", choices=["upgrade", "current", "check"], default="upgrade")
    args = parser.parse_args(argv)
    url = os.environ.get("ARGOS_DATABASE_URL")
    if not url:
        print("ARGOS_DATABASE_URL is not set", file=sys.stderr)
        return 2
    if args.command == "upgrade":
        upgrade(url)
        print(f"migrated {redact_url(url)} to {head()}")
        return 0
    revision = current(url)
    if args.command == "current":
        print(revision or "<none>")
        return 0
    if revision != head():
        print(f"database at {revision or '<none>'}, code expects {head()}", file=sys.stderr)
        return 1
    print(f"database at head {revision}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
