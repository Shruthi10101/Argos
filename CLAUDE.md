# CLAUDE.md

Guidance for AI coding agents (Claude, Codex) and human contributors working on Argos.

Argos is being rebuilt from a v1 log-to-report LLM pipeline into an evidence-driven security
investigation platform. Read these before starting work:

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md): the design, decisions and trade-offs.
- [docs/ROADMAP.md](docs/ROADMAP.md): the phases, acceptance criteria and measured baselines.

## Non-negotiables

1. **Never invent metrics.** Every number in code comments, docs, the README, PRs or the UI must
   come from a command in this repo that someone can re-run. Record the command, git SHA, dataset
   or seed, and environment. Write "not measured" rather than estimate.
2. **No paid or billable actions without the owner's explicit approval.** That covers:
   - live LLM calls, including evaluations and "quick checks";
   - creating cloud resources (`terraform apply`, AWS CLI writes);
   - downloading large datasets.

   Tests run with `.env` loading disabled, no API key and Python sockets blocked per test. The
   exact isolation boundary, including its gaps, is documented at the top of
   `backend/tests/conftest.py`. Keep it that way, and never weaken it to make a test pass.
3. **No unsupported conclusions.**
   - Detections, hypotheses, verdicts and actions cite the event IDs that support them.
   - The LLM may propose; deterministic code decides. LLM claims are dropped unless their
     citations validate against evidence in the same incident.
4. **No unproven claims about scale or production readiness.** Make them only with a linked
   benchmark result.
5. **No evaluation leakage.**
   - Detection and investigation code must never import `evaluation`, read label files, or
     branch on scenario or dataset IDs.
   - Tune only on the development split. Touch held-out data only at phase gates.
6. **Simulated response only.** Nothing in Argos acts on real systems.
7. **Phase discipline.** Implement only the current, approved roadmap phase. Stop at the phase
   gate for independent review. Note out-of-phase ideas in ROADMAP.md instead of building them.

## Commands

Backend (run from `backend/`; uv manages Python 3.13 and `.venv`):

```bash
uv sync --locked                 # install exactly what uv.lock pins
uv run ruff check .              # lint (pycodestyle, pyflakes, isort, bugbear, pyupgrade, bandit)
uv run ruff format .             # format (v1 modules are excluded; see pyproject.toml)
uv run mypy .                    # type check
uv run pytest                    # tests, offline
uv run pytest --cov              # with coverage
uv run uvicorn main:app --reload # dev server on :8000
uv add <pkg> / uv add --dev <pkg>  # never edit uv.lock by hand
uv add --package argos-detection <pkg>  # dependency of one workspace member
uv run python scripts/export_openapi.py   # after API model changes; then `npm run gen:api`
uv run python scripts/scenario_sweep.py   # development-scenario outcomes (not a benchmark)
uv run argos eval --split development --out DIR   # evaluation harness (docs/EVALUATION.md)
uv run argos compare A/result.json B/result.json  # same results apart from provenance?
uv run argos manifest check                       # label and spec hashes match the manifest
uv run pytest -m integration tests/storage tests/messaging tests/integration
    # real adapters; needs ARGOS_TEST_DATABASE_URL, ARGOS_TEST_KAFKA_BOOTSTRAP, ARGOS_TEST_NEO4J_*
uv run python scripts/compose_equivalence.py --target local|stack [--metrics]  # vs in-process
uv run python scripts/pipeline_benchmark.py inprocess|local|stack|recovery|replay
```

Distributed stack (from `deploy/compose/`; runbook in `docs/OPERATIONS.md`):

```bash
cp .env.example .env && docker compose up -d --build --wait   # set the passwords in .env first
docker compose stop        # keep data;  docker compose down -v  deletes the volumes
```

On macOS, if workspace packages fail to import outside pytest (`No module named 'argos_core'`),
the OS has hidden the editable `.pth` files; set `UV_PROJECT_ENVIRONMENT` to a path outside
`~/Documents` (README, "macOS").

Frontend (run from `frontend/`):

```bash
npm ci && npm run lint && npm run build && npm audit --audit-level=high
npm run dev
npm run e2e   # browser regression test; needs the API, a served build and Google Chrome (README)
```

CI (`.github/workflows/ci.yml`) runs all of the above on Python 3.12 and 3.13, plus the container
smoke test `scripts/ci/docker-smoke-test.sh` (run it locally if Docker is available; CI passes
`--plant-canaries`), the real-infrastructure integration tests against service containers, and a
Compose job (stack equivalence, kill-and-recover, audit chain, graph rebuild). A change is not done until these pass locally.

When adding a runtime module or workspace member to the backend, add it to the explicit `COPY`
lists in `backend/Dockerfile` (manifest and `src/`; the `pipeline` stage has its own list). The
image deliberately does not copy the whole directory. `.dockerignore` patterns must start with `**/` to match below the root.

## Python conventions

- Target Python 3.12 syntax: `list[str]`, `X | None`, `match` where it clarifies.
- **Type everything new.** New packages should pass `mypy --strict`; add per-module overrides in
  `pyproject.toml` as they arrive. v1 modules only need `check_untyped_defs`.
- **Pydantic models at every boundary** (API, Kafka messages, stored records, LLM output).
  Prefer plain dataclasses or functions inside the domain.
- **Keep the domain pure and injectable.** No hidden global state. Inject the clock, the RNG seed,
  stores and the LLM provider through ports (Protocols). Domain logic must be testable without I/O.
- **Determinism.** IDs derive from content or source position (UUIDv5 or hash). Never use wall
  clock or unseeded randomness in domain logic.
- **Idempotency.** Every consumer and command handler must be safe to run twice with the same input.
- **Errors.** Fail closed. Raise specific exceptions; map them to HTTP status codes at the API
  edge. Never swallow exceptions silently. Messages returned to API clients are fixed strings:
  never echo provider or exception text, which can carry request IDs or partially masked keys.
  Log the exception type and status, not its message.
- **Logging.** Structured, with no secrets and no raw LLM keys. Log line content only at debug
  level.
- **Security.** Treat log content as untrusted input everywhere, including in prompts. Validate
  sizes and shapes at boundaries.

## Testing conventions

- **pytest.** Use fixtures over setup code. Tests live under `backend/tests/` and later under each
  workspace package.
- **Detectors and hypotheses.** Every detector, rule and hypothesis predicate has at least one
  positive and one negative fixture. Bug fixes start with a failing test.
- **Mocks.** LLM interactions use the fake provider or recorded responses. Mocking `call_llm` with
  `monkeypatch` is the v1 pattern.
- **Isolation.** Application modules must not do network I/O or read credentials at import time:
  pytest-socket only blocks sockets while a test runs. `conftest.py` disables dotenv and removes
  credentials before importing the app; keep application imports below that block.
- **Contract tests.** Adapters (in-memory, Kafka, Postgres, Neo4j) share one suite per port.
- **Coverage.** It is reported, not gamed. A high percentage on keyword logic proves little.
  Behavioural assertions matter more.

## Frontend conventions

- React and TypeScript, with oxlint. Turn on TypeScript `strict` in Phase 1.
- API types are generated from the backend OpenAPI schema (`frontend/openapi.json` →
  `src/api/schema.d.ts` via `npm run gen:api`). Don't duplicate them by hand.
- The UI shows what the backend concluded and why. It never computes verdicts, tags or scores.
- Label honestly: rule-derived values are not "AI", and LLM-written text is marked as such.

## Git and review workflow

- **Branches.** One branch per phase or sub-step, named `phase-<n>-<topic>`. Never commit
  directly to `main`.
- **Commits.** Small and focused. Keep mechanical changes (formatting, lockfile) separate from
  behaviour changes.
- **Attribution.** No automatic AI attribution: no `Co-Authored-By` trailers for Claude or
  Anthropic in commits, and no "Generated with" footers in pull requests. Keep genuine human
  co-author trailers. Existing history is left as it is; don't rewrite it to remove old trailers.
- **End of a phase:**
  1. Update ROADMAP.md, ticking acceptance criteria and adding measured results with provenance.
  2. Summarise the changed files.
  3. Stop for independent review.
- **Secrets.** Never commit `.env` or any secret. `.env.example` documents the variables.
- **PR #2** (`upgrade/detection-benchmark`) stays open, untouched, until Phase 2 supersedes it.
  Phase 2 preserves its 22 development fixtures, negative cases, evaluation calculations and
  benchmarking concepts (see ROADMAP, "PR #2 decision"). Until then, avoid edits to
  `backend/knowledge/mitre.py` and `backend/orchestrator.py`.

## Repository map (current)

```text
backend/                      uv workspace root; main.py (FastAPI app), v1 modules (agents/, knowledge/, orchestrator.py)
backend/packages/argos-core/  schema, records, state machines, ports + in-memory adapters, evidence validator
backend/services/ingestion/   normaliser, scenarios (YAML), simulator (the only holder of ground truth)
backend/services/detection/   detectors, correlation
backend/services/investigation/ hypotheses, verdicts, proposals, verification, approval workflow
backend/services/api/         composition root, graph projection, /api routes, /api/live (SSE), /analyze mapping
backend/services/pipeline/    Phase 3 services (argos-service CLI): ingestion, detection, investigation, graph projector, distributed platform, LocalCluster
backend/packages/argos-messaging/ envelopes, topics, Kafka and in-memory brokers
backend/packages/argos-storage/   SQLAlchemy schema, Alembic migrations, repositories, SQL port adapters
backend/packages/argos-observability/ JSON logging, OpenTelemetry, Prometheus metrics, health
backend/evaluation/           argos-evaluation (dev-only): metrics, matching, CLI; data/ holds labels and manifests
backend/scripts/              export_openapi.py, scenario_sweep.py, compose_equivalence.py, pipeline_benchmark.py, trace_walkthrough.py
backend/tests/                v1 tests; tests/phase1 the slice; tests/evaluation the harness; tests/{storage,messaging,pipeline,live,observability,integration} Phase 3
deploy/compose/               Docker Compose stack, Prometheus and Grafana configuration
frontend/                     React + TypeScript (strict) + Vite + React Flow; openapi.json, src/api/schema.d.ts (generated)
sample-data/                  synthetic v1 scenario logs
docs/                         ARCHITECTURE.md, ROADMAP.md, EVALUATION.md, OPERATIONS.md; evaluation/ holds generated results
scripts/ci/                   container smoke test
.github/workflows/            CI
render.yaml                   Render blueprint
```
