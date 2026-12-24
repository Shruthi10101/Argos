"""Service settings from the environment (no defaults that point at real infrastructure).

Secrets (the database and Neo4j passwords) can be given as ``*_FILE`` paths, the Docker secrets
convention, so they need not appear in ``docker inspect`` output. Settings are never logged
whole; ``describe`` returns a redacted view.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from argos_storage.database import redact_url


class ConfigError(ValueError):
    """A required setting is missing or invalid. The message names the variable only."""


def _get(name: str, default: str | None = None, *, required: bool = False) -> str | None:
    file_var = os.environ.get(f"{name}_FILE")
    if file_var:
        return Path(file_var).read_text().strip()
    value = os.environ.get(name, default)
    if required and not value:
        raise ConfigError(f"{name} is not set")
    return value


def _float(name: str, default: float) -> float:
    raw = os.environ.get(name)
    try:
        return float(raw) if raw else default
    except ValueError:
        raise ConfigError(f"{name} must be a number") from None


def _int(name: str, default: int) -> int:
    raw = os.environ.get(name)
    try:
        return int(raw) if raw else default
    except ValueError:
        raise ConfigError(f"{name} must be an integer") from None


@dataclass(frozen=True)
class Settings:
    service: str
    database_url: str
    kafka_bootstrap: str
    neo4j_uri: str
    neo4j_user: str
    neo4j_password: str
    otel_endpoint: str | None
    trace_sample_ratio: float
    log_level: str
    health_port: int
    max_batch: int
    poll_timeout: float
    command_timeout: float
    db_pool_size: int
    max_attempts: int

    @classmethod
    def from_env(cls, service: str) -> Settings:
        database_url = _get("ARGOS_DATABASE_URL", required=True)
        password = _get("ARGOS_DATABASE_PASSWORD")
        assert database_url is not None  # noqa: S101 - required above
        if password and "@" in database_url and ":***@" not in database_url:
            scheme, rest = database_url.split("://", 1)
            user, host = rest.split("@", 1)
            database_url = f"{scheme}://{user.split(':', 1)[0]}:{password}@{host}"
        return cls(
            service=service,
            database_url=database_url,
            kafka_bootstrap=_get("ARGOS_KAFKA_BOOTSTRAP", "kafka:9092") or "kafka:9092",
            neo4j_uri=_get("ARGOS_NEO4J_URI", "bolt://neo4j:7687") or "bolt://neo4j:7687",
            neo4j_user=_get("ARGOS_NEO4J_USER", "neo4j") or "neo4j",
            neo4j_password=_get("ARGOS_NEO4J_PASSWORD", "") or "",
            otel_endpoint=_get("OTEL_EXPORTER_OTLP_ENDPOINT"),
            trace_sample_ratio=_float("ARGOS_TRACE_SAMPLE_RATIO", 1.0),
            log_level=_get("ARGOS_LOG_LEVEL", "INFO") or "INFO",
            health_port=_int("ARGOS_HEALTH_PORT", 9100),
            max_batch=_int("ARGOS_MAX_BATCH", 500),
            poll_timeout=_float("ARGOS_POLL_TIMEOUT", 0.5),
            command_timeout=_float("ARGOS_COMMAND_TIMEOUT_SECONDS", 120.0),
            db_pool_size=_int("ARGOS_DB_POOL_SIZE", 5),
            max_attempts=_int("ARGOS_MAX_ATTEMPTS", 5),
        )

    def describe(self) -> dict[str, object]:
        return {
            "service": self.service,
            "database": redact_url(self.database_url),
            "kafka": self.kafka_bootstrap,
            "neo4j": self.neo4j_uri,
            "otel": self.otel_endpoint or "disabled",
            "max_batch": self.max_batch,
        }
