FROM python:3.13-slim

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

# Install locked runtime dependencies first so this layer is cached across code changes.
# --locked fails the build if uv.lock is out of date with pyproject.toml.
COPY pyproject.toml uv.lock .python-version ./
RUN uv sync --locked --no-dev --no-install-project

# Copy only the application modules, never the whole build context, so that secrets, local
# environments, caches and tests cannot enter the image even if .dockerignore is incomplete.
# New runtime modules must be added here explicitly.
COPY main.py orchestrator.py llm_client.py schemas.py ./
COPY agents/ ./agents/
COPY knowledge/ ./knowledge/

RUN useradd --create-home argos
USER argos

# Render and most hosts provide $PORT; default to 8000 locally.
CMD ["sh", "-c", "uvicorn main:app --host 0.0.0.0 --port ${PORT:-8000}"]
