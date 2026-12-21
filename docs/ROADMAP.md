# Argos 2.0 Roadmap

The design is in [ARCHITECTURE.md](ARCHITECTURE.md). Each phase ends with:

1. CI green.
2. This file updated with **measured** results (command plus provenance).
3. **Independent review (Codex)** before the next phase starts.

Acceptance criteria are written so a reviewer can check each one.

**Gates that always apply:**
- No paid LLM evaluation runs without owner approval.
- No billable cloud resources without owner approval.
- No metric enters the docs unless the harness or a benchmark produced it.

| Phase | Theme | Status |
| --- | --- | --- |
| 0 | Engineering foundations | **Complete, awaiting review** |
| 1 | Functional vertical slice (in-process) | Not started |
| 2 | Evaluation harness and data integrity | Not started |
| 3 | Infrastructure and service split (Kafka, PostgreSQL, Neo4j, Compose) | Not started |
| 4 | Detection depth (statistical and ML) | Not started |
| 5 | Investigation depth (stateful hypotheses, retrieval, optional LLM) | Not started |
| 6 | Response and verification depth | Not started |
| 7 | Deployment (Kubernetes, Terraform/AWS) and evidence for scale | Not started |

The frontend develops a little in every phase rather than in a phase of its own.

---

## Phase 0: Engineering foundations

**Goal:** a trustworthy base. Reproducible environments, quality gates, a test suite that can't
reach the network, honest documentation, and a recorded baseline.

### Scope

- Bring the local repository in sync with GitHub (`main` fast-forwarded to `92c9c39`). Open PR #2
  (`upgrade/detection-benchmark`) is deliberately left unmerged; see "Open items".
- Backend tooling:
  - Move to `pyproject.toml` + `uv.lock` (Python `>=3.12,<3.14`, `.python-version` = 3.13).
  - Lock the exact versions previously pinned in `requirements*.txt`, so the migration changes no
    dependency.
  - Add ruff (lint, including bandit `S` rules, and format), mypy (`check_untyped_defs`, pydantic
    plugin), pytest-cov and pytest-socket.
- Test guardrails:
  - `--disable-socket` for the whole suite.
  - An autouse fixture that removes `OPENAI_API_KEY` from the environment.
  - `tests/test_guardrails.py`, which proves both guardrails are active.
- CI:
  - uv-based backend job on Python 3.12 and 3.13: lint, format, mypy, tests with coverage.
  - The frontend job also runs `npm audit --audit-level=high`.
  - Least-privilege `permissions`, concurrency cancellation, current action major versions.
- The Dockerfile installs from `uv.lock` (`uv sync --locked --no-dev`), pinning uv 0.14.0.
- Fix `backend/.gitignore`: its `backend/...` patterns were relative to the wrong directory and
  matched nothing.
- Frontend:
  - `npm audit fix`, which changed only the lockfile: Vite 8.1.0 → 8.4.5, inside the existing
    `^8.1.0` range.
  - Relabel "AI Confidence" as "Heuristic confidence", because the value is derived from the
    keyword score.
- Documentation: corrected README claims, plus this file, ARCHITECTURE.md and CLAUDE.md.

### Acceptance criteria

- [x] Local `main` equals `origin/main`; no local work lost (working tree was clean before the sync).
- [x] `uv sync --locked` succeeds, and every previously pinned package resolves to the same version
      in `uv.lock`. Checked for all 23 pins.
- [x] `ruff check`, `ruff format --check`, `mypy` and `pytest` pass on Python 3.12 and 3.13 locally.
- [x] With the network blocked and no key, the suite passes. A test proves an unmocked LLM call
      fails closed even when a key is present.
- [x] `npm audit` reports 0 vulnerabilities; `npm run lint` and `npm run build` pass.
- [x] The README no longer claims AI confidence, multi-agent reasoning or capabilities v1 lacks.
- [ ] CI passes on GitHub. **Pending:** requires pushing the branch.
- [ ] `docker build` passes. **Pending:** Docker is not installed on the development machine, so
      this is verified only by the CI `docker` job.

### Measured baseline

- **Date:** 2026-12-21.
- **Machine:** macOS 15 (Darwin 24.6.0), Apple Silicon.
- **Toolchain:** CPython 3.12.16 / 3.13.18 (uv-managed), Node 25.9.0, npm 11.12.1.

| Check | Before Phase 0 (`main` @ 92c9c39) | After Phase 0 |
| --- | --- | --- |
| Backend tests (Python 3.13) | 28 passed | 32 passed (+4 guardrail tests) |
| Backend tests (Python 3.12) | not run | 32 passed |
| Line coverage, application code only (`uv run pytest --cov`) | 96.8% (213/220 statements) | 97.7% (214/219 statements) |
| ruff lint | 15 findings (14 auto-fixable), plus 42 `S101` asserts in tests | 0 (asserts allowed in tests) |
| mypy (`check_untyped_defs`) | 0 issues | 0 issues |
| Frontend lint (oxlint) | 0 findings | 0 findings |
| Frontend production build | passes; JS 200.82 kB (63.75 kB gzip) | passes; JS 199.43 kB (63.33 kB gzip), clean `npm ci` with Vite 8.4.5 |
| `npm audit` | 4 (1 critical: `vite`; 3 high: `nanoid`, `postcss`, `source-map-js`), all dev-only | 0 |

#### How these were measured

**Before Phase 0**, on a clean checkout of `main` at `92c9c39`. Run from `backend/`, in a
throwaway environment built from the then-committed requirements files:

```bash
# Tests and coverage. --cov=. includes tests/ in TOTAL (98%). The application-only figure above
# is the per-file rows excluding tests/: 220 statements, 7 missed.
env -u OPENAI_API_KEY uv run --isolated --no-project --python 3.13 \
  --with-requirements requirements-dev.txt --with pytest-cov \
  pytest -q --cov=. --cov-report=term

# Lint: the same rule set Phase 0 adopted. ruff 0.17.8 was "latest" at the time.
uvx ruff@0.17.8 check --select E,F,W,I,B,UP,SIM,S --ignore S101 --line-length 100 \
  --target-version py312 --exclude venv .            # -> 15 findings
uvx ruff@0.17.8 check --select S101 --exclude venv --statistics .   # -> 42 (asserts in tests)

# Types
uv run --isolated --no-project --python 3.13 --with-requirements requirements-dev.txt \
  --with mypy mypy --explicit-package-bases --check-untyped-defs --exclude venv .
```

Frontend (from `frontend/`): `npm ci && npm run lint && npm run build && npm audit`.

**After Phase 0**, on branch `phase-0-foundations`. From `backend/`; the configuration lives in
`pyproject.toml`:

```bash
rm -rf .venv && uv sync --locked
uv run ruff check . && uv run ruff format --check . && uv run mypy .
uv run pytest --cov                     # application-only coverage (tests/ omitted by config)

# Python 3.12, in a separate environment
UV_PROJECT_ENVIRONMENT=/tmp/venv312 uv run --locked --python 3.12 \
  sh -c 'ruff check . && ruff format --check . && mypy . && pytest -q'
```

Frontend (from `frontend/`):
`rm -rf node_modules && npm ci && npm run lint && npm run build && npm audit --audit-level=high`.

Coverage here means *lines executed*, not correctness. Most v1 logic is keyword-based, and high
coverage does not mean the detections are good.

### Open items for the owner

1. **PR #2 (`upgrade/detection-benchmark`) is open and unmerged.** It adds a 22-case detection
   regression benchmark, a throughput benchmark, an opt-in `--live` LLM evaluator and correlated
   MITRE mapping.
   - Phase 0 avoids editing `knowledge/mitre.py` and `orchestrator.py`, so it stays mergeable.
     `orchestrator.py` has a temporary ruff exemption, and v1 files are excluded from the
     formatter.
   - It will conflict in `README.md`. That is a simple text merge.
   - After merging, its new files must pass `ruff format` and `mypy`.
   - Its own README says its 22/22 result was measured on the cases used to develop the rules,
     with no holdout. Phase 2 should treat that corpus as development data.
2. **Local environment:** the old `backend/venv` (Python 3.14) is no longer used and can be
   deleted. uv uses `backend/.venv`.

---

## Phase 1: Functional vertical slice (in-process)

**Goal:** one complete, honest loop for one attack scenario, running in a single process with
in-memory adapters behind ports:

simulate → normalise → detect → correlate → evidence graph → competing hypotheses → propose
action → human approval → simulated execution → verification → resolve.

### Scope

- **Restructure into the uv workspace layout** (ARCHITECTURE §12): `argos-core` plus service
  packages running in one process.
- **`Event` schema v1** (ARCHITECTURE §6.1) with deterministic `event_id`. Normaliser for the v1
  `key=value` log format.
- **Simulator v1:**
  - Simulated clock and seeded RNG.
  - Environment state: hosts, users, firewall rules, account status.
  - Scenario spec format (YAML).
  - Scenarios: **one attack** (brute force → successful login → new outbound C2-like
    connections), **benign background traffic**, and **one benign look-alike** (an admin who
    mistypes a password, then logs in normally, with no follow-on activity).
  - Ground-truth labels written separately from events.
- **Detection:** two rules (repeated failed logins followed by a success; first-seen outbound
  destination after login) and one statistical detector (inter-arrival periodicity for beaconing).
- **Correlation:** entity resolution and time-windowed grouping of detections into incidents.
- **Evidence graph:** a `GraphStore` port with an in-memory implementation; every edge carries
  source event IDs.
- **Investigation:** two or three competing hypotheses (including the benign explanation) with
  predicate-based scoring.
- **Response:** `block_ip` and `disable_account` in the catalog; the approval state machine; an
  audit log (in memory); simulated execution changes the environment; verification over
  simulated time.
- **API:**
  - Endpoints to run a scenario, list and get incidents, get the graph, and approve or reject
    actions.
  - **`/analyze`:** runs pasted logs through normalise → detect → correlate → investigate, and
    keeps the v1 response contract. The v1 LLM narrative becomes optional and is clearly labelled.
- **Frontend increment:**
  - API types generated from OpenAPI.
  - Turn on TypeScript `strict`.
  - Incident list; incident detail with a React Flow evidence graph, hypotheses with supporting
    and contradicting evidence, and approve/reject buttons.

### Acceptance criteria

- **Determinism:** the same seed and configuration produce a byte-identical event stream (hash
  test). Different seeds produce different streams.
- **Clean separation:** a test proves that no event field contains ground-truth label
  information.
- **Rules:** every detector has at least one positive and one negative fixture test.
- **Look-alike:** on the look-alike scenario, the benign hypothesis ranks first and no action is
  proposed.
- **Attack:**
  - On the attack scenario, an incident is created and the malicious hypothesis ranks first.
  - Each hypothesis lists the predicates that passed and failed, each with its event IDs.
  - Every graph edge and every hypothesis claim references event IDs that exist (validator test).
- **Approval:** no action executes without approval. Illegal state transitions are rejected, and
  each transition is tested.
- **Verification:**
  - After an approved `block_ip` on the attacker IP, verification passes and the incident
    resolves.
  - A deliberately insufficient action (blocking the wrong IP) makes verification fail and keeps
    the incident open.
- **`/analyze`:**
  - A contract test shows the v1 response shape still validates.
  - With no LLM configured, `/analyze` returns deterministic results instead of a 503. That is a
    deliberate behaviour change and will be documented.
- **Demo:** an end-to-end test drives the full loop through the API.
- **Records:** the README and this file are updated with results produced by the commands.

**Out of scope:** Kafka, PostgreSQL, Neo4j, ML detectors, the LLM beyond the optional narrative,
and public datasets.

---

## Phase 2: Evaluation harness and data integrity

**Goal:** trustworthy measurement before scaling anything.

### Scope

- `argos eval` CLI that writes metrics JSON with provenance: git SHA, lockfile hash, dataset hash,
  seed, platform.
- Scenario library:
  - At least the three v1 scenario families (brute force, insider, beaconing), each with several
    variants.
  - A benign look-alike for each family.
  - **Development and held-out splits**, separated by variant and seed. The held-out manifests are
    content-hashed and committed before tuning starts.
- **Leakage controls** (ARCHITECTURE §11.2) are enforced by tests: import boundaries, a
  scenario-ID grep, and labels stored separately.
- **Public dataset:**
  - Vet the candidates for licence, size, labels and fit to the Event schema.
  - Write a vetting note and get **owner approval** before downloading.
  - Implement one adapter with a time-based split.
- Bring over what is useful from PR #2, such as the per-case result format and the `--live` opt-in
  guard.
- **Frontend increment:** a read-only metrics page that renders committed harness output.

### Acceptance criteria

- The harness reports every metric family in ARCHITECTURE §11.3 that applies by then: detection
  P/R/F1 at event and incident level, false positives per benign entity-day, look-alike false
  positive rate, time-to-detect, incident grouping, hypothesis top-1, and verification outcome.
- Running the same command twice gives identical metric values (wall-clock timings excluded).
- **Baselines are committed:** the Phase 1 slice on the development split, the held-out split,
  and the public dataset, each labelled with its source. No thresholds are set before the first
  baseline exists. **The owner sets the target thresholds for later phases from this baseline.**
- Leakage tests fail if detection or investigation code imports `evaluation`, reads label files,
  or references scenario IDs.

---

## Phase 3: Infrastructure and service split

**Goal:** run the same functionality on the target infrastructure, with reliability shown in
tests.

### Scope

- Docker Compose: Kafka (KRaft), PostgreSQL, Neo4j, plus the four services. Redis only if a
  justified need has come up (ARCHITECTURE §8.4).
- Kafka, Postgres and Neo4j adapters for the existing ports. Schema migrations with Alembic.
- The four services as separate processes and images.
- **Reliability:**
  - Deterministic IDs; an idempotency ledger; idempotency keys on actions.
  - A transactional outbox.
  - Retries with backoff; DLQ topics.
  - A rebuild-the-graph-from-replay command.
- **Observability:** structured logs, OpenTelemetry tracing across HTTP and Kafka, Prometheus
  metrics, liveness and readiness probes.
- **Reproducible benchmark:** throughput and latency on Compose. The machine and its limits are
  recorded next to the result.
- **Frontend increment:** live incident updates (SSE or WebSocket).

### Acceptance criteria

- **Contract tests:** the same suite passes against the in-memory and the real adapters. The real
  adapters are exercised through containers in CI.
- **Equivalence:** Phase 2 evaluation metrics on Compose match the in-process results exactly for
  the same seed.
- **Fault injection:**
  - Killing a consumer mid-stream and restarting it produces zero lost and zero duplicated
    incidents and actions, compared with ground truth.
  - Redelivering an approval executes the action exactly once.
- **Replay:** replaying topics into a fresh Neo4j reproduces the same graph (node and edge counts
  plus a content hash).
- **Tracing:** one event can be traced from ingestion to incident in the trace viewer.
- **Measurements:** benchmark numbers are published only with their command and environment.

---

## Phase 4: Detection depth (statistical and ML)

### Scope

- **Statistical detectors:** EWMA/z-score rate anomalies per entity, rarity/first-seen,
  periodicity with jitter tolerance.
- **ML:** an unsupervised per-entity model on windowed features (Isolation Forest is the starting
  candidate). Feature definitions are versioned, and the model artefact is reproducible from seed
  and data.
- **Ablation:** rules only, rules plus statistics, and rules plus statistics plus ML.
- **Frontend increment:** detection detail showing the features or scores that triggered the
  detection.

### Acceptance criteria

- Every detector has positive and negative fixtures and a documented false-positive mode.
- The ablation results are reported on the development split, the held-out split and the public
  dataset.
- A detector is adopted only if it improves the agreed metric on **held-out** data. If it doesn't,
  the negative result is recorded.
- The held-out set is evaluated only at this phase's gate.

---

## Phase 5: Investigation depth

### Scope

- **Persistence and recovery:** investigations are persisted state machines (ARCHITECTURE §10.1)
  that resume after a restart.
- **Hypothesis library:** covering all scenario families, each with its benign alternatives.
- **Evidence queries:** expressed as Cypher graph queries.
- **Retrieval:** BM25 over a pinned ATT&CK STIX release and local playbooks.
- **Optional LLM assistance:**
  - A provider interface, with a fake provider and recorded responses for tests.
  - Structured claims with **citation validation**.
  - Prompt-injection test fixtures.
  - Token and cost accounting.
- **Frontend increment:** the investigation timeline, a hypothesis comparison view, and LLM
  content clearly marked as such.

### Acceptance criteria

- **Resumability:** killing the investigation service mid-investigation and restarting it lets
  the investigation finish with the same result.
- **Retrieval evaluation:** precision@k on labelled queries is reported. Embeddings are proposed
  only if the BM25 failures they would fix are shown.
- **Citation validation:** every LLM claim is either validated against existing in-incident
  evidence IDs or dropped. Tests cover fabricated IDs and IDs from other incidents.
- **Prompt injection:** the fixtures do not change hypothesis rankings or action proposals.
- **Deterministic mode:** with the LLM off, the system meets all of its Phase 4 acceptance
  results.
- **LLM comparison:** results with and without the LLM are reported **only after the owner
  approves a cost-estimated live run.**

---

## Phase 6: Response and verification depth

### Scope

- The full action catalog (ARCHITECTURE §10.4).
- Approval roles: a lightweight analyst/approver separation.
- A hash-chained append-only audit log.
- Rollback of simulated actions.
- Scenarios where the attacker pivots, plus partial-containment scenarios.
- **Frontend increment:** an approval queue, the audit trail view, and verification status with
  its evidence.

### Acceptance criteria

- Changing any audit record makes chain verification fail (test).
- For each scenario family:
  - The correct action leads to verified resolution.
  - An insufficient action leads to failed verification.
  - An attacker pivot is detected as reappearance.
- Verification correctness is reported by the harness: true resolution vs. a false "resolved".

---

## Phase 7: Deployment and evidence for scale (after the functional MVP)

### Scope

- Kubernetes manifests or Helm charts, validated on a local kind cluster.
- Terraform for AWS. The Neo4j hosting decision (ARCHITECTURE §8.2) is made here.
- Load tests that substantiate scaling claims.

### Acceptance criteria

- The full system passes the end-to-end test on kind.
- `terraform validate` and `terraform plan` succeed. **`apply` only with owner approval and a
  written cost estimate.**
- Any scalability statement in the docs links to a load-test result with its environment and
  limits.

---

## Decisions log

| Date | Decision | By |
| --- | --- | --- |
| 2026-12-21 | Evidence-first Argos 2.0 direction; stack: uv, Python 3.12/3.13, OCSF-inspired schema, Kafka, PostgreSQL, Neo4j, Redis only when justified, React + TypeScript + React Flow, Compose locally, Kubernetes and Terraform/AWS after MVP | Owner |
| 2026-12-21 | Vertical slice before infrastructure; BM25 before embeddings; `/analyze` kept as an ad-hoc entry point | Owner |
| 2026-12-21 | Phase 0 leaves PR #2 unmerged and avoids conflicting edits; v1 files exempt from the formatter | Implementer, pending review |
