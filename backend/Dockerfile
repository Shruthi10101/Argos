# syntax=docker/dockerfile:1
#
# Two images from one file:
#   default (last stage, "api")  the in-process API (Phase 1 platform, in-memory adapters). This is
#                                what Render and scripts/ci/docker-smoke-test.sh build.
#   --target pipeline            the Phase 3 distributed services: argos-service ingestion |
#                                detection | investigation | init, and the API with
#                                ARGOS_MODE=distributed (deploy/compose/docker-compose.yml).
FROM python:3.13-slim AS base

# Pinned uv binary; must match the version used to produce uv.lock closely enough to read it.
COPY --from=ghcr.io/astral-sh/uv:0.14.0 /uv /uvx /bin/

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=never \
    UV_PROJECT_ENVIRONMENT=/opt/venv \
    PATH="/opt/venv/bin:$PATH"

WORKDIR /app

# Install locked third-party dependencies first so this layer is cached across code changes.
# Every workspace member's manifest is needed to resolve the lock; their sources are not.
# --locked fails the build if uv.lock is out of date with pyproject.toml.
COPY pyproject.toml uv.lock .python-version ./
COPY packages/argos-core/pyproject.toml packages/argos-core/
COPY packages/argos-messaging/pyproject.toml packages/argos-messaging/
COPY packages/argos-storage/pyproject.toml packages/argos-storage/
COPY packages/argos-observability/pyproject.toml packages/argos-observability/
COPY services/ingestion/pyproject.toml services/ingestion/
COPY services/detection/pyproject.toml services/detection/
COPY services/investigation/pyproject.toml services/investigation/
COPY services/api/pyproject.toml services/api/
COPY services/pipeline/pyproject.toml services/pipeline/
# Development-only member (evaluation harness): its manifest is needed to resolve the lock; it is
# never installed in any image (dev dependency group).
COPY evaluation/pyproject.toml evaluation/
RUN uv sync --locked --no-dev --no-install-project --no-install-workspace

# Copy only the application sources, never the whole build context, so that secrets, local
# environments, caches and tests cannot enter the image even if .dockerignore is incomplete.
# New runtime modules and workspace members must be added here explicitly.
COPY packages/argos-core/src/ packages/argos-core/src/
COPY services/ingestion/src/ services/ingestion/src/
COPY services/detection/src/ services/detection/src/
COPY services/investigation/src/ services/investigation/src/
COPY services/api/src/ services/api/src/
# Workspace members are installed as regular (non-editable) wheels into /opt/venv.
RUN uv sync --locked --no-dev --no-editable

# v1 entry point and the legacy modules it still uses (the opt-in LLM narrative).
COPY main.py llm_client.py schemas.py ./
COPY agents/ ./agents/
COPY knowledge/ ./knowledge/

RUN useradd --create-home argos

# ------------------------------------------------------------------ distributed services
FROM base AS pipeline

# Phase 3 members. The storage package carries its Alembic migrations (argos_storage/migrations).
COPY packages/argos-messaging/src/ packages/argos-messaging/src/
COPY packages/argos-storage/src/ packages/argos-storage/src/
COPY packages/argos-observability/src/ packages/argos-observability/src/
COPY services/pipeline/src/ services/pipeline/src/
# --inexact keeps the API's packages from the base stage; --package adds argos-pipeline and
# exactly the locked dependencies it declares (Kafka, SQLAlchemy, Alembic, psycopg, Neo4j,
# OpenTelemetry, Prometheus client).
RUN uv sync --locked --no-dev --no-editable --inexact --package argos-pipeline

USER argos
ENV ARGOS_MODE=distributed
# Compose sets the command per service; this default only lists them.
CMD ["argos-service", "--help"]

# ------------------------------------------------------------------ in-process API (default)
FROM base AS api

USER argos

# Render and most hosts provide $PORT; default to 8000 locally.
CMD ["sh", "-c", "uvicorn main:app --host 0.0.0.0 --port ${PORT:-8000}"]
