# Argos

![CI](https://github.com/Shruthi10101/Argos/actions/workflows/ci.yml/badge.svg)

**Argos turns security logs into cited incident investigations.** It detects suspicious activity,
weighs competing explanations against the evidence, and proposes a response that a human must
approve. Every conclusion links back to the events behind it.

![Argos evidence ledger](screenshots/ui/ledger-1440.png)

- **Evidence first:** rules and statistics reach the verdicts. An LLM is never needed; it can
  optionally rewrite the executive summary.
- **Human approval:** nothing runs without a named approver, and every response is simulated.
- **Two ways to run it:** one process for a quick demo, or four services on Kafka, PostgreSQL and
  Neo4j with Docker Compose. Recorded runs of both gave [the same results](docs/evaluation/phase3/README.md).

### Measured results, including the weak spots

| What was measured | Result |
| --- | --- |
| Malicious actors detected, 600 held-out synthetic runs | [331 of 480 (69.0%)](docs/evaluation/held-out-aggregate.md) |
| Benign look-alikes wrongly tied to a malicious verdict, same runs | [78 of 680 (11.5%)](docs/evaluation/held-out-aggregate.md) |
| Red-team logons detected in a two-hour window of real LANL data | [0 of 86](docs/evaluation/public-lanl/README.md) |
| Throughput of the Compose stack, 17,311 synthetic events on one laptop | [318 events/s](docs/evaluation/phase3/README.md) |
| Service killed mid-run (detection, investigation, ingestion) | [Recovered each time, no lost or duplicate incidents or actions](docs/evaluation/phase3/README.md) |

**Why 0 of 86:** the only rule that applies to login-only data looks for repeated failures before a
success. All 86 attacker logons succeeded without three failures first, so nothing triggered.
Argos cannot yet detect that kind of login.

These are development measurements, not evidence of production scale or real-world accuracy.

[Architecture](docs/ARCHITECTURE.md) · [Roadmap](docs/ROADMAP.md) · [Evaluation](docs/EVALUATION.md) · [Operations runbook](docs/OPERATIONS.md)

---

## What works today

One complete investigation loop, end to end:

```text
simulate → normalise → detect → correlate → evidence graph → competing hypotheses
        → propose action → human approval → simulated execution → verify → resolve / reopen
```

| Stage | What it does | Where |
| --- | --- | --- |
| Simulator | Discrete-event simulation of a small enterprise (3 hosts, 4 users) with a simulated clock and per-actor seeded RNGs. Three YAML scenarios: an attack, a benign look-alike and background only. Ground-truth labels are kept apart from events. | `services/ingestion` |
| Normaliser | v1 `TIMESTAMP TYPE key=value` lines → canonical `Event` (OCSF-inspired, schema v1, deterministic UUIDv5 IDs). Malformed lines are skipped with a reason. | `services/ingestion` |
| Detection | Rules: failed logins followed by a success; first-seen external destination after a login. Statistical: beacon periodicity (coefficient of variation of inter-arrival times). Third-party `IDS_ALERT`s pass through as unconfirmed detections. | `services/detection` |
| Correlation | Detections that share a user, host or IP within 120 minutes (in either direction, so late-delivered old detections do not join newer incidents) join one incident. | `services/detection` |
| Investigation | Three competing hypotheses (credential compromise, user typo, stale service credentials). Each is scored on weighted evidence predicates, and every predicate cites the events it examined. Follow-on activity counts only when it comes from the login's own target machine, after the login: sharing an incident is not enough. | `services/investigation` |
| Response | `block_ip` and `disable_account` proposals. They execute (in the simulation) only after a named human approves. Explicit state machines and an append-only audit log. | `services/investigation` |
| Verification | Advances simulated time by 30 minutes and checks that the C2 channel stopped, that the attacker cannot log in, and that no related detection reappeared. If verification fails, the incident reopens and is re-assessed. Separately, each executed action is judged on its own target: verified, failed, or unverified when nothing shows its effect. | `services/investigation` |
| Evidence graph | Incident → detections → events → users, hosts and IPs; hypotheses → supporting events; actions → targets. Every edge carries the event IDs it came from. | `services/api` |
| Dashboard | Scenario runner, incident list, ranked hypotheses with each predicate's events, React Flow evidence graph, approve/reject/custom actions, verification results, evidence table and audit trail. | `frontend/` |

Every number the system shows is **rule-derived**: hypothesis scores are the share of
expected-evidence weight met, not probabilities. No step uses an LLM unless you explicitly ask
for one (see `/analyze`).

### Results on the development scenarios

Produced by `uv run python backend/scripts/scenario_sweep.py --seeds 1-50` (run from `backend/`
as `uv run python scripts/scenario_sweep.py --seeds 1-50`). The detectors and hypotheses were
built against these scenarios, so this shows the slice behaves as designed. **It is not a measure
of detection quality**: held-out evaluation is Phase 2.

| Scenario | Seeds 1–50 | Seeds 1001–1050 |
| --- | --- | --- |
| `brute_force_c2` (attack) | 1 incident, verdict malicious, on 50/50 | same, 50/50 |
| `admin_typo_lookalike` (benign look-alike) | 1 incident, verdict benign, no actions proposed, on 50/50 | same, 50/50 |
| `background_only` | no incidents on 50/50 | same, 50/50 |
| Attack response: block only the brute-force source | incident verification **failed** on 50/50 (the C2 beacon continues); the block's own effect **unverified** on 50/50 (nobody retried from that address) | same |
| Then also block the C2 destination | incident verification passed and resolved on 50/50; the C2 block's own effect **verified** on 50/50 (beacons refused) | same |
| Evidence validator problems (all runs) | 0 | 0 |

The command, git SHA and environment are recorded in [docs/ROADMAP.md](docs/ROADMAP.md#phase-1-functional-vertical-slice-in-process).

### Evaluation harness (Phase 2)

`backend/evaluation` measures the pipeline against evaluator-owned ground truth
([docs/EVALUATION.md](docs/EVALUATION.md)); results, with their commands, commits and limits, are
in [docs/evaluation/README.md](docs/evaluation/README.md). All of it is development data the
implementer could see: not held-out accuracy and not real-world effectiveness.

```bash
cd backend
uv run argos eval --split development --out DIR   # 30 variants x 20 seeds, incl. response paths
uv run argos compare A/result.json B/result.json  # identical apart from provenance?
uv run argos fixtures --out DIR                   # PR #2 technique-mapping cases, two inputs
uv run argos manifest check                       # hashes and semantic validation
```

Held-out runs need a sealed manifest, its exact seed set, `--phase-gate` and
`--frozen-revision SHA` (the approved commit, checked out with a clean tree); none exists yet.
The public LANL benchmark (a local subset of the LANL 2015 dataset; the raw data is never
committed) and its limits are in
[docs/evaluation/public-lanl/README.md](docs/evaluation/public-lanl/README.md).

### `/analyze` (pasted logs)

`POST /analyze` keeps the v1 request and response contract, but **it is now deterministic and
needs no API key**. Pasted lines go through the same normaliser, detectors, correlation and
hypotheses (in batch mode: no history, so the first-seen rule has no learning period). The v1
fields are filled in as follows:

- `risk.score` = 10 × the score of the strongest malicious hypothesis. Severity, likelihood and
  impact use the v1 bands (≥8 Critical, ≥6 High, ≥4 Medium).
- `risk.confidence` keeps its deprecated v1 formula, `min(95, int(score × 10 + 5))`, for
  compatibility only.
- `mitre_mapping` lists the candidate techniques attached to detections, with the events behind
  them.
- `remediation_steps` lists the proposed simulated actions, which require approval.
- `technical_report` lists every detection, hypothesis and predicate with its event IDs.
- New field `narrative_source`: `"template"` by default.

**Behaviour changes from v1, by design:**

- Without a key, `/analyze` returns `200` with deterministic results instead of `503`.
- Results now reflect the evidence, not keywords. For `sample-data/brute_force_attack.txt` the
  risk is 5.0 (Medium) rather than v1's keyword-based Critical. Its six lines show 12 failed
  logins from a public address and then a success (5 of the 10 evidence weight), but the
  `LOGIN_SUCCESS` line records no target host, so the later connection from 10.0.0.12 to
  91.234.33.20 cannot be tied to that login. It is still reported as a detection, but it counts
  neither for compromise nor for a benign explanation, and no block of 91.234.33.20 is proposed.
  (Before the Phase 1 review fixes this sample scored 7.0 by counting that connection.)
- No Phase 1 detector covers insider data exfiltration, so `insider_threat.txt` returns "No
  detections in the supplied logs". `malware_beacon.txt` has only three connections (too few for
  the periodicity detector) plus one sensor alert, so it is reported as inconclusive.

Set `"llm_narrative": true` to have the legacy report agent rewrite the executive summary only,
from the structured findings (not raw log lines). That makes one OpenAI request, which may be
billable, and needs `OPENAI_API_KEY`. The result is labelled `narrative_source: "llm"`. The
technical report stays deterministic. If no key is set, or the provider fails, it returns `503`
with a fixed message.

---

## Repository layout

```text
Argos
├── backend/                      uv workspace (Python 3.12/3.13)
│   ├── packages/argos-core/      Event schema, entities, records, state machines, ports + in-memory adapters, evidence validator
│   ├── services/ingestion/       normaliser, scenario specs (YAML), deterministic simulator
│   ├── services/detection/       detectors, correlation
│   ├── services/investigation/   hypotheses, verdicts, proposals, verification, approval workflow
│   ├── services/api/             composition root, graph projection, /api routes, /api/live (SSE), /analyze mapping
│   ├── services/pipeline/        Phase 3 services: ingestion, detection, investigation, graph projector, distributed API platform
│   ├── packages/argos-messaging/ envelopes, topics, Kafka and in-memory brokers
│   ├── packages/argos-storage/   SQLAlchemy schema, Alembic migrations, repositories, SQL port adapters
│   ├── packages/argos-observability/ JSON logging, OpenTelemetry, Prometheus metrics, health
│   ├── agents/, knowledge/       v1 modules (the opt-in LLM narrative still uses agents/report_agent)
│   ├── evaluation/               argos-evaluation (dev-only): metrics, response paths, fixtures, held-out safeguards; data/
│   ├── scripts/                  export_openapi.py, scenario_sweep.py, compose_equivalence.py, pipeline_benchmark.py, trace_walkthrough.py
│   ├── tests/                    pytest (offline; tests/phase1 covers the slice)
│   └── main.py                   FastAPI app: /health, /analyze, /api/*
├── frontend/                     React + TypeScript (strict) + Vite + React Flow
│   ├── openapi.json              committed API schema (source of generated types)
│   └── src/api/schema.d.ts       generated by `npm run gen:api`; do not edit
├── sample-data/                  v1 synthetic example logs
├── deploy/compose/               Docker Compose stack, Prometheus and Grafana configuration
├── docs/                         architecture, roadmap, evaluation, OPERATIONS.md (runbook)
└── scripts/ci/                   container smoke test
```

The services are separate packages with their own dependencies. They run in one process by
default, or as separate containers (below). Detection and investigation cannot import the simulator, labels or evaluation code; a
test enforces this.

---

## Running locally

Requires [uv](https://docs.astral.sh/uv/) and Node.js 22+. No API key is needed.

```bash
cd backend
uv sync                           # creates .venv from uv.lock
uv run uvicorn main:app --reload  # http://127.0.0.1:8000, OpenAPI docs at /docs

cd ../frontend
npm ci
npm run dev                       # http://localhost:5173
```

Select **Launch workspace**, open **Simulation**, choose **Brute force, account compromise and C2 beaconing** and run it. Open the incident and select **Response**.
Enter your name as approver. Try approving only the source-IP block, then **Verify**: the check
fails because the beacon continues, and the incident stays open. The source block itself stays
"executed · effect not observed", because nothing tried that address again. Then approve the C2
block and verify again: the incident resolves and the C2 block is verified (its beacons were
refused). Verification judges the incident's containment and each action's own effect
separately, so an action is never credited with a resolution it did not produce. Open **Log analysis** for the separate `/analyze` view. See the [interface guide and screenshots](docs/UI.md) for evidence navigation and compact layouts.

API walk-through with `curl`:

```bash
curl -X POST localhost:8000/api/simulations -H 'Content-Type: application/json' \
     -d '{"scenario_id": "brute_force_c2", "seed": 7}'   # note generation_id in the response
curl localhost:8000/api/incidents
curl localhost:8000/api/incidents/<incident_id>            # detections, hypotheses, actions, events, audit
curl localhost:8000/api/incidents/<incident_id>/graph
curl -X POST localhost:8000/api/actions/<action_id>/approve -H 'Content-Type: application/json' \
     -d '{"approver": "dana", "generation_id": "<generation_id>"}'
curl -X POST localhost:8000/api/incidents/<incident_id>/verify -H 'Content-Type: application/json' \
     -d '{"generation_id": "<generation_id>"}'
```

State is in memory and per process. Starting a simulation replaces the previous one and gets a
new `generation_id`. Every command (approve, reject, propose, verify) must quote the generation it
was prepared against, and is refused with `409` if the simulation has since been replaced, so an
approval meant for one run can never execute in another (re-running a scenario with the same seed
reproduces the same action IDs). The approver name is self-declared, not authenticated: this is a
local, simulated demo, not an authorisation control.

The dashboard has a browser regression test (`frontend/e2e/dashboard.e2e.mjs`, run in CI). Run it
locally against a running API and a built UI with Google Chrome installed:

```bash
# Start a separate API for the test, e.g. on 8010 (from backend/):
#   uv run uvicorn main:app --port 8010
cd frontend
VITE_API_URL=http://127.0.0.1:8010 npm run build
npx vite preview --host 127.0.0.1 --port 4173 --strictPort

# In another terminal from the repository root
cd frontend
ARGOS_API_URL=http://127.0.0.1:8010 ARGOS_UI_URL=http://127.0.0.1:4173 npm run e2e
```

The test starts simulations and approves actions, so it must not drive your own development
servers. `e2e/target-guard.mjs` refuses, outside CI, the development ports 8000 and 5173 (set
`ARGOS_E2E_ALLOW_DEV_PORTS=1` to override deliberately). It also refuses a served UI whose bundle
was built for a different API than `ARGOS_API_URL`. CI runs its own servers on the defaults.

### macOS: `ModuleNotFoundError: No module named 'argos_core'`

uv installs workspace packages in editable mode via `.pth` files in `.venv`. On some macOS
setups (notably repositories under `~/Documents`), files in `.venv` get the `hidden` file flag,
and Python 3.13 skips hidden `.pth` files. The test suite is unaffected, because pytest's
`pythonpath` lists the package source directories. For `uvicorn` or scripts, either keep the
environment outside the synced folder:

```bash
export UV_PROJECT_ENVIRONMENT="$HOME/.venvs/argos"   # then uv sync / uv run as usual
```

or clear the flag after syncing with `chflags -R nohidden .venv` (it can come back). Linux,
CI and the Docker image are not affected.

---

### Distributed stack (Phase 3)

You need Docker Desktop (or another engine with Compose v2). The containers' memory limits add up
to 6,016 MiB (6,272 MiB with Grafana), so give the Docker VM at least that much. See the
runbook, [docs/OPERATIONS.md](docs/OPERATIONS.md): services, topics, failure
handling, migrations, observability and limits.

```bash
cd deploy/compose
cp .env.example .env               # then set the two passwords; .env is git-ignored
docker compose up -d --build --wait
# API http://127.0.0.1:8000 (ARGOS_API_PORT), Jaeger :16686, Prometheus :9090
docker compose --profile dashboard up -d grafana   # optional Grafana on :3000
docker compose stop                # keep data;  docker compose down -v  deletes the volumes
```

The frontend works against it unchanged (`VITE_API_URL=http://127.0.0.1:8000 npm run dev`).
In-process versus distributed equivalence and the benchmark results are in
[docs/evaluation/phase3/README.md](docs/evaluation/phase3/README.md).

## Quality checks

The backend suite needs no API key and no network access:

- `tests/conftest.py` sets `PYTHON_DOTENV_DISABLED=1` and removes `OPENAI_API_KEY` *before*
  importing the application.
- A post-collection check fails the run if any import put a key back.
- `--disable-socket` (pytest-socket) blocks network sockets while each test runs.

The isolation boundary and its gaps are documented at the top of `tests/conftest.py`.

```bash
cd backend
uv run ruff check .            # lint (incl. bandit security rules)
uv run ruff format --check .   # formatting (v1 modules are exempt, see pyproject.toml)
uv run mypy .                  # type check (strict for the workspace packages)
uv run pytest --cov            # tests + coverage

cd ../frontend
npm run lint && npm run build && npm audit --audit-level=high
```

Phase 1 tests (`backend/tests/phase1/`) cover:

- determinism, including golden stream digests;
- separation of labels from events;
- import boundaries;
- positive and negative fixtures for every detector;
- correlation;
- hypotheses on attacks, look-alikes and ambiguous cases;
- every valid and invalid state transition;
- the approval gate;
- insufficient and correct responses;
- reopening;
- the evidence validator and the graph store contract;
- API end to end;
- the `/analyze` contract;
- whether the OpenAPI snapshot is current.

When API models change, regenerate the frontend types:

```bash
cd backend && uv run python scripts/export_openapi.py && cd ../frontend && npm run gen:api
```

GitHub Actions runs all of this on Python 3.12 and 3.13, checks that the generated types are
current, and runs a container smoke test (`scripts/ci/docker-smoke-test.sh`), which:

- plants fake secrets and caches, including inside the workspace sources, then builds the image;
- checks for a non-root user and for no secrets, environments, caches or tests in the image;
- starts the container with no configuration;
- checks `/health`, a scenario simulation and `/analyze` without a key.

---

## Deployment

### Docker

```bash
docker build -t argos-api backend
docker run -p 8000:8000 argos-api            # add --env-file backend/.env only for llm_narrative
scripts/ci/docker-smoke-test.sh              # optional local check (requires Docker)
```

The image installs the workspace packages as wheels and copies only the listed application
files (see `backend/Dockerfile`), never the whole directory.

### Render

`render.yaml` defines the API (Docker) and the static frontend:

The blueprint runs the single-process mode, without Kafka, PostgreSQL or Neo4j.

1. In Render, choose **New > Blueprint** and select this repository.
2. Once both services have URLs, set `ALLOWED_ORIGINS` on `argos-api` to the frontend URL and
   `VITE_API_URL` on `argos-web` to the backend URL. Redeploy `argos-web` afterwards, because Vite
   bakes the URL in at build time.
3. The blueprint sets no `OPENAI_API_KEY`, so public visitors cannot trigger billable requests.
   `llm_narrative` requests return `503`; everything else works.

`/analyze` has a per-IP, per-process rate limit (`RATE_LIMIT_PER_MINUTE`, default 10) and a
20,000-character input cap. A public deployment shares one in-memory simulation between all
visitors. This mode is a demo, not a multi-user service.

---

## License

This project is provided for educational and portfolio purposes.
