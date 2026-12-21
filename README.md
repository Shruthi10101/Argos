# Argos

![CI](https://github.com/Shruthi10101/Argos/actions/workflows/ci.yml/badge.svg)

Argos is a security incident analysis project. It is being rebuilt from a log-to-report LLM
pipeline (v1, described below) into an evidence-driven investigation platform (Argos 2.0).

- **Target architecture and design decisions:** [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
- **Phased roadmap, acceptance criteria and measured baselines:** [docs/ROADMAP.md](docs/ROADMAP.md)
- **Contributor and agent conventions:** [CLAUDE.md](CLAUDE.md)

> **Status:** Phase 0 (engineering foundations). Everything below describes what exists **today**.
> Argos 2.0 capabilities (streaming ingestion, anomaly detection, correlation, evidence graphs,
> hypothesis-driven investigation, approved simulated response) are planned, not implemented.

---

## What v1 does today

You paste security log lines in a `TIMESTAMP EVENT_TYPE key=value ...` format, and `/analyze`
runs a fixed five-step pipeline:

| Step | How it works | Uses an LLM? |
| --- | --- | --- |
| Triage | Regex extraction of IPv4 strings, `user=` values and timestamped lines | No |
| Threat | Keyword/rule-based MITRE ATT&CK candidate mapping (7 techniques), plus a free-text LLM analysis that is passed to the report step | Yes (1 call) |
| Risk | Additive keyword score (0–10) mapped to a severity band | No |
| Remediation | LLM-generated action list, parsed into at most 6 lines | Yes (1 call) |
| Report | LLM-generated executive and technical summaries | Yes (1 call) |

Limitations you should know about:

- **The risk score is keyword-based.** It counts substrings such as `download`, `finance` or
  `beacon`, so benign text containing those words raises the score. It is not a learned or
  calibrated model.
- **`risk.confidence` is a deprecated legacy field, not a model confidence.** It is computed
  directly from the risk score (`min(95, score * 10 + 5)`). The UI no longer displays it. The API
  still returns it for backward compatibility, and it is marked `deprecated` in the OpenAPI schema.
- **MITRE mappings are candidates.** They indicate matching keywords, not confirmed techniques.
- **The LLM output is not verified against the logs.** Raw log text is placed in prompts, so
  crafted log content could influence the generated narrative.
- **Nothing is persisted.** Each request is analysed independently; there are no incidents,
  history or correlation across requests.
- **The rate limit is per process.** It holds for a single API instance only.

The bundled scenarios in `sample-data/` (brute-force login followed by outbound traffic, an insider
USB data transfer, and periodic outbound connections with a C2 IDS alert) are short synthetic
examples.

---

## Repository layout

```text
Argos
├── backend/          FastAPI service (Python 3.12/3.13, managed with uv)
│   ├── agents/       v1 pipeline steps
│   ├── knowledge/    v1 MITRE candidate rules
│   ├── tests/        pytest suite (offline; network is blocked)
│   ├── main.py       API: /health, /analyze
│   └── pyproject.toml, uv.lock
├── frontend/         React + TypeScript + Vite dashboard
├── sample-data/      Synthetic example logs
├── docs/             Architecture and roadmap
└── render.yaml       Render deployment blueprint
```

---

## Running locally

Requires [uv](https://docs.astral.sh/uv/) and Node.js 22+.

### Backend

```bash
cd backend
cp .env.example .env              # set OPENAI_API_KEY to use the LLM steps
uv sync                           # creates .venv from uv.lock (installs Python 3.13 if needed)
uv run uvicorn main:app --reload  # http://127.0.0.1:8000, docs at /docs
```

The API starts without an OpenAI key. `/analyze` then returns `503` with a clear message.
If the provider request fails, `/analyze` returns `503` with a fixed, generic message. Provider
error text (which can include request IDs or partially masked keys) is never returned to clients
or written to logs; only the error type and HTTP status are logged.
**Every `/analyze` call makes 3 billable OpenAI requests when a key is configured.**

### Frontend

```bash
cd frontend
cp .env.example .env              # VITE_API_URL, defaults to http://127.0.0.1:8000
npm ci
npm run dev                       # http://localhost:5173
```

---

## Quality checks

The backend suite needs no API key and no network access:

- `tests/conftest.py` sets `PYTHON_DOTENV_DISABLED=1` and removes `OPENAI_API_KEY` *before*
  importing the application, so `backend/.env` is never loaded into the test process.
- After collection, a check fails the run if any import put a key back. Each test also runs
  with the key removed.
- While each test runs, `--disable-socket` (pytest-socket) blocks Python-level network sockets
  and DNS lookups.

The isolation boundary, including what it does **not** cover (network at import time,
subprocesses, Unix sockets, other credentials), is documented at the top of `tests/conftest.py`.

```bash
cd backend
uv run ruff check .            # lint (incl. bandit security rules)
uv run ruff format --check .   # formatting (new code; v1 modules are exempt, see pyproject.toml)
uv run mypy .                  # type check
uv run pytest --cov            # tests + coverage

cd ../frontend
npm run lint && npm run build && npm audit --audit-level=high
```

The tests cover triage extraction, MITRE candidate mapping on the sample scenarios with
false-positive cases, risk thresholds, LLM output parsing, the API (validation, 503 on a missing
key, rate limiting), sanitisation of provider errors, the legacy `risk.confidence` API contract,
and the isolation guardrails themselves.

GitHub Actions runs all of the above on Python 3.12 and 3.13 on every push to `main` and every
pull request. It also runs a container smoke test (`scripts/ci/docker-smoke-test.sh`), which:

- plants fake secrets and caches in `backend/`, then builds the image;
- checks that the image runs as a non-root user and contains no secrets, local environments,
  caches or tests;
- starts the container with no configuration and checks `/health`.

---

## Deployment

### Docker

```bash
docker build -t argos-api backend
docker run -p 8000:8000 --env-file backend/.env argos-api
scripts/ci/docker-smoke-test.sh   # optional local check (requires Docker)
```

The image copies only the application modules (see `backend/Dockerfile`), never the whole
directory. Secrets are passed at runtime (`--env-file`), not baked into the image.

### Render

`render.yaml` defines the API (Docker) and the static frontend:

1. In Render, choose **New > Blueprint** and select this repository.
2. Set `OPENAI_API_KEY` on `argos-api`.
3. Once both services have URLs, set `ALLOWED_ORIGINS` on `argos-api` to the frontend URL and
   `VITE_API_URL` on `argos-web` to the backend URL. Redeploy `argos-web` afterwards, because Vite
   bakes the URL in at build time.

A public deployment is protected by a per-IP, per-process rate limit (`RATE_LIMIT_PER_MINUTE`,
default 10) and a 20,000-character input cap, to limit API costs.

---

## License

This project is provided for educational and portfolio purposes.
