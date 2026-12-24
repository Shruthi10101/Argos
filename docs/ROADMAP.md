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
| 0 | Engineering foundations | Approved; merged in `7f6d1c0` (PR #3) |
| 1 | Functional vertical slice (in-process) | Approved; merged in `35ccfd4` (PR #4) |
| 1.5 | Interface redesign (graph-first workspace) | Approved; merged in `6da7126` (PR #5); closed |
| 2 | Evaluation harness and data integrity | Approved; merged in `6a3f4f2` (PR #6) |
| 3 | Infrastructure and service split (Kafka, PostgreSQL, Neo4j, Compose) | **Implemented on `phase-3-infrastructure`; awaiting independent review** |
| 4 | Detection depth (statistical and ML) | Not started |
| 5 | Investigation depth (stateful hypotheses, retrieval, optional LLM) | Not started |
| 6 | Response and verification depth | Not started |
| 7 | Deployment (Kubernetes, Terraform/AWS) and evidence for scale | Not started |

The frontend develops a little in every phase rather than in a phase of its own.

---

## Phase 0: Engineering foundations

**Goal:** a trustworthy base. Reproducible environments, quality gates, a test suite isolated from
credentials and the network, honest documentation, and a recorded baseline.

**Commits on `phase-0-foundations` (PR #3, draft):**

| Commit | Content |
| --- | --- |
| `1a37839` | uv/pyproject migration, ruff/mypy/pytest-socket, CI, Dockerfile, `.gitignore` fix, Vite lockfile bump |
| `a44efdd` | First guardrail tests, UI relabel, README corrections, ARCHITECTURE/ROADMAP/CLAUDE docs |
| `05a1a5a` | CI fix: pin `astral-sh/setup-uv` to the commit SHA for v10.4.2 (review finding H1) |
| `505b5a6` | Review remediation: secret protection, test isolation, sanitised provider errors, confidence removed from the UI, container smoke test |
| (this commit) | Documentation corrections (this section, CLAUDE.md) |

### Scope

- Bring the local repository in sync with GitHub (`main` fast-forwarded to `92c9c39`, the merge of
  PR #1). PR #2 is left open; see "PR #2 decision".
- Backend tooling:
  - Move to `pyproject.toml` + `uv.lock` (Python `>=3.12,<3.14`, `.python-version` = 3.13).
  - Lock the exact versions previously pinned in `requirements*.txt`, so the migration changes no
    dependency.
  - Add ruff (lint, including bandit `S` rules, and format), mypy (`check_untyped_defs`, pydantic
    plugin), pytest-cov and pytest-socket.
- Test isolation. The boundary is documented at the top of `backend/tests/conftest.py`:
  - `PYTHON_DOTENV_DISABLED=1` is set and `OPENAI_API_KEY` removed *before* any application
    import.
  - `pytest_collection_finish` fails the run if any import put a key back.
  - The key is removed around every test.
  - `--disable-socket` blocks Python-level network sockets and DNS during each test.
  - **Not covered:** network I/O at import time, subprocesses, native extensions, Unix sockets
    (allowed), and credentials other than `OPENAI_API_KEY`.
- Provider errors: `/analyze` returns fixed, client-safe 503 messages. Provider error text is never
  returned or logged; only the exception type and HTTP status are logged.
- Secrets:
  - A root `.gitignore` ignores `.env` and `.env.*` (except `*.env.example`) in every directory.
    Before this, `frontend/.env` was not ignored.
  - The Dockerfile copies only the application modules.
  - `.dockerignore` excludes secrets, environments, caches and tests.
  - The `backend/.gitignore` patterns, which had matched nothing, were fixed.
- CI:
  - uv-based backend job on Python 3.12 and 3.13: lint, format, mypy, tests with coverage.
  - Frontend job: lint, build, `npm audit --audit-level=high`.
  - **Container smoke test** (`scripts/ci/docker-smoke-test.sh --plant-canaries`):
    - plants fake secrets and caches in `backend/`, then builds the image;
    - checks for a non-root user, no credential variables, and no secrets, environments, caches
      or tests in the image;
    - starts the container with no configuration and checks `/health`;
    - checks that no process runs as root and that no caches are written at runtime.
  - Least-privilege `permissions` and concurrency cancellation. Third-party actions are pinned to
    a commit SHA.
- Frontend:
  - `npm audit fix`, which changed only the lockfile: Vite 8.1.0 → 8.4.5, inside the existing
    `^8.1.0` range.
  - The heuristic confidence percentage is **removed** from the UI. The API field
    `risk.confidence` is kept for compatibility and marked `deprecated` in OpenAPI, with a
    contract test.
- `ruff format` exclusions list explicit legacy files only, with no globs.
- Documentation: corrected README claims, plus this file, ARCHITECTURE.md and CLAUDE.md.

### Acceptance criteria

Status as of this commit. "CI" means GitHub Actions on PR #3.

- [x] Local `main` equals `origin/main` (`92c9c39`). No local work was lost; the working tree was
      clean before the fast-forward.
- [x] `uv sync --locked` succeeds, and every previously pinned package resolves to the same version
      in `uv.lock`. Checked for all 23 pins.
- [x] `ruff check`, `ruff format --check`, `mypy` and `pytest` pass on Python 3.12 and 3.13: locally
      at `505b5a6`, and in CI at `05a1a5a`
      ([run 50860967089](https://github.com/Shruthi10101/Argos/actions/runs/50860967089), all four
      jobs green).
- [x] `npm audit` reports 0 vulnerabilities; `npm run lint` and `npm run build` pass (locally at
      `505b5a6`; in CI at `05a1a5a`).
- [x] `docker build` passes: in CI at `05a1a5a`. Docker is not installed on the development
      machine.
- [x] `.env` is not loaded and `OPENAI_API_KEY` is absent before application imports.
      **Mutation check:** a test module that sets the key at import time makes the run abort
      after collection (exit code 4, no tests run).
- [x] Provider error text never reaches HTTP responses or logs. 8 regression tests cover this.
      **Mutation check:** 7 of the 8 fail against the pre-remediation `llm_client.py` from
      `05a1a5a`. The eighth checks the opaque 500 path, which that change does not affect.
- [x] The UI no longer shows the confidence percentage. `risk.confidence` is still returned and
      is marked deprecated in OpenAPI (contract tests).
- [x] Root `.gitignore` ignores `frontend/.env`, `frontend/.env.production` and
      `backend/.env.local`, and does not ignore the `.env.example` files (checked with
      `git check-ignore`).
- [x] The README no longer claims AI confidence, multi-agent reasoning or capabilities v1 lacks.
- [x] **Container smoke test passes in CI:** at `5f3880a` in
      [run 50863225245](https://github.com/Shruthi10101/Argos/actions/runs/50863225245), with
      `--plant-canaries`.
- [x] **CI green on the remediation commits:** all four jobs (backend on 3.12 and 3.13, frontend,
      Docker smoke test) passed at `5f3880a` in
      [run 50863225245](https://github.com/Shruthi10101/Argos/actions/runs/50863225245). Codex
      approved the phase, and it was merged as `7f6d1c0`.

### Measured baseline

- **Date:** 2026-12-21.
- **Machine:** macOS 15 (Darwin 24.6.0), Apple Silicon.
- **Toolchain:** CPython 3.12.16 / 3.13.18 (uv-managed), Node 25.9.0, npm 11.12.1.

| Check | Before: `92c9c39` | Initial Phase 0: `a44efdd` | After remediation: `505b5a6` |
| --- | --- | --- | --- |
| Backend tests, Python 3.13 | 28 passed | 32 passed | 47 passed |
| Backend tests, Python 3.12 | not run | 32 passed | 47 passed |
| Line coverage, application code (same coverage settings in all three) | 96.8% (213/220 statements) | 97.7% (214/219) | 97.8% (219/224) |
| ruff, as reported with the configured exemptions | n/a (no config) | 0 | 0 |
| ruff, adopted rules **without** exemptions | 15 findings, plus 42 `S101` | not measured | 2 findings, plus 65 `S101` |
| mypy (`check_untyped_defs`) | 0 issues | 0 issues | 0 issues |
| Frontend lint (oxlint) | 0 findings | 0 findings | 0 findings |
| Frontend production build, JS | 200.82 kB (63.75 kB gzip) | 199.43 kB (63.33 kB gzip) | 199.20 kB (63.26 kB gzip) |
| `npm audit` | 4 (1 critical: `vite`; 3 high: `nanoid`, `postcss`, `source-map-js`), all dev-only | 0 | 0 |

**How to read the comparisons:**

- **Coverage.** The statement totals differ:
  - 220 → 219: removing the `typing` import from `schemas.py`.
  - 219 → 224: five statements added to `llm_client.py` (logging, fixed messages).

  The extra covered lines are the LLM client's error paths, exercised by the guardrail and
  sanitisation tests. **The rise does not reflect better tests of the detection logic.** The
  missed statements are `report_agent.py` 37–38, `main.py` 40 and 44, and the final `return` in
  `llm_client.py`.
- **Lint.**
  - Of the 15 findings before, **13 were fixed** (ruff auto-fix plus the resulting `typing` import
    removal).
  - **2 are exempted, not fixed:** `I001` and `W292` in `orchestrator.py`. That file is also changed
    by open PR #2, and the exemption is temporary.
  - `S101` (assert) is allowed in `tests/` by design, since pytest relies on asserts. The count
    rises because tests were added.
  - "0" in the first lint row means 0 *after* these exemptions.
- **Frontend build size.** The changes come from the Vite patch upgrade (`a44efdd`) and from
  removing the confidence card and its CSS (`505b5a6`).

Coverage measures *lines executed*, not correctness. Most v1 logic is keyword-based, and high
coverage does not mean the detections are good.

#### How these were measured

**Before** (`92c9c39`): a clean worktree, `backend/` directory, in a throwaway environment built
from the then-committed requirements files. Coverage used a `.coveragerc` containing the same
settings as the later `[tool.coverage]` section of `pyproject.toml`: `source = .`, omitting
`tests/*`, `venv/*` and `.venv/*`.

```bash
printf '[run]\nsource = .\nomit =\n    tests/*\n    venv/*\n    .venv/*\n' > /tmp/coveragerc-phase0
env -u OPENAI_API_KEY uv run --isolated --no-project --python 3.13 \
  --with-requirements requirements-dev.txt --with pytest-cov \
  pytest -q -p no:cacheprovider --cov --cov-config=/tmp/coveragerc-phase0

# Lint with the rule set Phase 0 adopted (no config file existed yet)
uvx ruff@0.17.8 check --select E,F,W,I,B,UP,SIM,S --ignore S101 --line-length 100 \
  --target-version py312 --exclude venv .                         # -> 15
uvx ruff@0.17.8 check --select S101 --exclude venv --statistics .  # -> 42

uv run --isolated --no-project --python 3.13 --with-requirements requirements-dev.txt \
  --with mypy mypy --explicit-package-bases --check-untyped-defs --exclude venv .
```

Frontend (from `frontend/`): `npm ci && npm run lint && npm run build && npm audit`.

**`a44efdd` and `505b5a6`:** a clean worktree of the commit, `backend/` directory, with the
configuration from `pyproject.toml`:

```bash
UV_PROJECT_ENVIRONMENT=/tmp/venv-3.13 uv run --locked --python 3.13 \
  sh -c 'ruff check . && ruff format --check . && mypy . && pytest -q -p no:cacheprovider --cov'
UV_PROJECT_ENVIRONMENT=/tmp/venv-3.12 uv run --locked --python 3.12 \
  sh -c 'ruff check . && ruff format --check . && mypy . && pytest -q -p no:cacheprovider --cov'

# Lint findings hidden by the configured per-file exemptions
uv run ruff check . --config 'lint.per-file-ignores = {}' --statistics
```

Frontend (from `frontend/`):
`npm ci && npm run lint && npm run build && npm audit --audit-level=high`.

### PR #2 decision

Decided 2026-12-21, on the review's recommendation.

PR #2 (`upgrade/detection-benchmark`) stays **open and untouched for now**. Its implementation
will be **superseded** in Phase 2 rather than merged, because it extends the v1 keyword mapper
that Phase 1 replaces.

Phase 2 must carry over:

- its **22 development fixtures** (`benchmarks/detection_cases.json`), including the
  **negative cases** (normal login, SSH block, mismatched identities, reversed order, port-prefix,
  benign USB and hostname look-alikes, and others);
- its **evaluation calculations**: per-case TP/FP/FN, micro precision, recall and F1, and the
  exact-match rate;
- its **benchmarking concepts**: warm-up runs, nearest-rank p50/p95, recording of Python version
  and platform, an explicit scope statement, the opt-in `--live` guard with a repetition cap, and
  never writing log content or provider error text to output.

These fixtures were used to develop the rules they test, so they are **development data, not a
held-out set**. Until PR #2 is closed, `orchestrator.py` keeps its temporary ruff exemption and
Phase 0 does not edit it or `knowledge/mitre.py`.

### Open items for the owner

1. **Local environment:** the old `backend/venv` (Python 3.14) is no longer used and can be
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

### Status (merged)

Approved and merged in `35ccfd4` (PR #4). The history below is kept as the review record.


Implemented on branch `phase-1-vertical-slice` (PR #4), based on `7f6d1c0`. Original code commits
are `f20eaab` (workspace and domain), `78e46b0` (API and `/analyze`), `2fc7d9c` (dashboard) and
`026cf0e` (image and CI). The independent review of `414689d` requested changes (findings H1–H4,
M1–M4); the remediation is in `cac1c0b` (backend) and `12949e9` (dashboard, browser test, CI) and
is described under "Review remediation" below. Every result below was produced at `12949e9`
unless stated otherwise. Test names refer to `backend/tests/phase1/` unless stated otherwise.

- [x] **Determinism.** `test_simulator.py::test_same_seed_gives_identical_event_stream`,
      `::test_different_seed_gives_different_stream` and
      `::test_seed_7_stream_matches_golden_digest` cover this. The golden SHA-256 digests below
      are identical on Python 3.12.16 and 3.13.18, and with a different `PYTHONHASHSEED`.
- [x] **Clean separation.**
      - `test_simulator.py::test_ground_truth_is_kept_out_of_events`: no event serialisation
        contains label, actor or scenario strings; positions use an opaque run ID.
      - The `Event` model forbids extra fields.
      - `test_boundaries.py`: `argos_core`, `argos_detection` and `argos_investigation` import
        neither the simulator nor evaluation code, and contain no scenario IDs or label
        identifiers.
- [x] **Rules.** `test_detectors.py` has 16 tests, with positive and negative fixtures for all
      four detectors.
- [x] **Look-alike.**
      - `test_hypotheses.py::test_benign_lookalike_ranks_user_typo_first`: `user_typo` scores
        1.00, `credential_compromise` 0.00, and no actions are proposed.
      - `test_lifecycle.py::test_benign_scenarios_propose_nothing` checks the same on the
        scenario, across 5 seeds.
- [x] **Attack.**
      - The malicious hypothesis ranks first (`test_hypotheses.py`, `test_workflow.py`).
      - Every predicate reports passed or failed together with its event IDs.
      - The evidence validator finds 0 problems in detections, predicates, actions,
        verification checks and graph edges (`test_lifecycle.py`,
        `test_evidence_and_graph.py`, and the sweep below).
      - A negative test shows that the validator flags an invented event ID.
- [x] **Approval.**
      - `test_transitions.py` checks every (current, target) pair for both state machines: 49
        action pairs and 100 investigation pairs, valid and invalid.
      - `test_workflow.py` covers the gate: an empty, automated (`argos*`) or repeated approval is
        refused, a rejected action cannot be approved, verification needs an executed action,
        and a benign-closed incident accepts no actions. Every state change is audited.
- [x] **Verification.** The reviewer accepted the interpretation in "Deviations" item 1.
      - Blocking only the brute-force source, disabling only the account, or blocking an
        unrelated IP all fail incident verification and leave the incident open.
      - Blocking the attacker's C2 address passes and resolves the incident
        (`test_lifecycle.py`, `test_api_investigation.py::test_full_lifecycle_over_http`).
      - Each executed action is also judged on its own target. An action is verified or failed
        only on direct observations; otherwise it stays `executed` (unverified) and is not
        credited with the incident's resolution
        (`test_review_regressions.py::test_h3_*`).
- [x] **`/analyze`.**
      - `tests/test_api_contract.py` and `tests/test_api.py` validate the v1 shape.
      - Without a key the response is `200` and deterministic: two identical requests give
        identical bodies, and no LLM call is made.
      - The 503 path now applies only to the opt-in `llm_narrative`.
      - The behaviour change is documented in the README.
- [x] **Demo.** `test_api_investigation.py::test_full_lifecycle_over_http` drives the loop over
      HTTP: simulate, incident, hypotheses, graph, insufficient approval, failed verification,
      correct approval, verified resolution, audit trail.
      - The running application was also driven in headless Chrome against `uvicorn` and
        `vite dev`: attack, approve source block, verify (fails), approve C2 block, verify
        (resolves); the look-alike scenario; the Analyze tab.
      - No console errors appeared beyond the expected 404 for "no simulation yet".
      - After the remediation the same flow was driven again in headless Chrome (plus an
        analyst block of an unrelated IP, which ends "executed · effect not observed"), and
        `frontend/e2e/dashboard.e2e.mjs` (4 scenarios) passes; it runs in CI.
- [x] **Frontend.**
      - API types are generated from `frontend/openapi.json`.
      - A backend test fails if that snapshot is stale, and CI fails if the generated types are
        stale.
      - TypeScript `strict` is on.
      - The UI has an incident list, a React Flow evidence graph, hypotheses with met and unmet
        predicates and their events, and approve/reject buttons.
- [x] **Records:** the README and this file are updated with the results below.
- [x] **CI on `414689d`.** All four jobs passed in run
      [50886656873](https://github.com/Shruthi10101/Argos/actions/runs/50886656873) (independently
      confirmed by the reviewer), including the Docker build and smoke test.
- [ ] **CI on the remediation.** Pending; reported on PR #4. It adds a fifth job (browser
      regression test). Docker is not installed on the development machine, so the image and smoke
      test run only in CI.

#### Measured results (development scenarios only)

These scenarios were used to build the detectors and hypotheses. The results show that the slice
behaves as designed; they are **not** evidence of detection quality, which Phase 2 measures on
held-out data.

| Measurement | Result |
| --- | --- |
| Backend tests | 381 passed, on Python 3.12.16 and on 3.13.18 (331 in `tests/phase1`, of which 25 in `test_review_regressions.py`; 50 in the rest of `tests/`). Before the remediation: 354 |
| `ruff check`, `ruff format --check`, `mypy` (strict for workspace packages; 64 files) | clean on both versions |
| Line coverage reported by `pytest --cov` (Python 3.13) | 97% (2287 statements, 64 missed) |
| Concurrency and stale-generation tests (`-k h4`), repeated | 25/25 runs passed |
| Frontend `npm ci` / `npm run lint` / `npm run build` / `npm audit --audit-level=high` | ok / clean / passes (JS 401.52 kB, 127.71 kB gzipped) / 0 vulnerabilities |
| Browser regression test `npm run e2e` (local Chrome, API and built UI) | 4/4 scenarios pass |
| Seed-7 events (malicious-labelled): `brute_force_c2`, `admin_typo_lookalike`, `background_only` | 300 (40), 264 (0), 260 (0) |
| Seed-7 stream digest prefixes, same order | `89fb9d68cd068458`, `ee2693aa9a9e6b0f`, `bed172d94fceb9fc` |
| `brute_force_c2`, seeds 1–50 and 1001–1050 | 1 incident, verdict malicious: 50/50 each; proposals exactly {block C2, block source, disable admin}: 50/50 each |
| `admin_typo_lookalike`, seeds 1–50 and 1001–1050 | 1 incident, verdict benign, no actions: 50/50 each |
| `background_only`, seeds 1–50 and 1001–1050 | no incidents: 50/50 each |
| Attack: block brute-force source only, then verify | incident verification failed: 50/50 each; the source block's own outcome unverified: 50/50 each |
| Then block the C2 address, then verify | passed, incident resolved: 50/50 each; the C2 block's own outcome verified: 50/50 each |
| Evidence-validator problems across all sweep runs | 0 |
| `/analyze` on `sample-data/brute_force_attack.txt` | risk 5.0 (Medium); candidate T1110, T1078, T1071, T1571; 2 proposed actions (disable admin, block 185.220.101.45). At `414689d`: 7.0 (High), 3 actions |

How these were measured (from `backend/`, macOS 15 (Darwin 24.6.0) arm64, uv 0.14.0, Node
v25.9.0; CI uses Node 22):

```bash
export UV_PROJECT_ENVIRONMENT=<a venv path outside ~/Documents>   # see README, macOS note
uv sync --locked                                # and again with UV_PYTHON=3.12
uv run ruff check . && uv run ruff format --check . && uv run mypy .
uv run pytest --cov
uv run python scripts/scenario_sweep.py --seeds 1-50
uv run python scripts/scenario_sweep.py --seeds 1001-1050
for i in $(seq 1 25); do uv run pytest -q tests/phase1/test_review_regressions.py -k h4; done
cd ../frontend && npm ci && npm run gen:api && git diff --exit-code -- src/api/schema.d.ts
npm run lint && npm run build && npm audit --audit-level=high
# browser test: API on :8000 (PYTHON_DOTENV_DISABLED=1), `npx vite preview --port 4173` of a build
npm run e2e
```

The action-set row was counted with a short loop over `Platform().run_scenario(...)` printing
`sorted((a.action_type, a.target) for a in investigator.actions.values())` per seed.

#### Deviations and decisions for the reviewer

1. **"Block the attacker IP" was interpreted as the attacker's C2 address.** In this scenario
   the C2 channel is already established when the incident is assessed, so blocking the
   brute-force source alone does not stop it. Verification correctly fails on that, and the
   tests use it as the "insufficient action" case, together with an unrelated IP and
   disabling the account alone. If the owner wants "block the brute-force source" to resolve the
   incident, the scenario, not the verifier, would need to change.
2. **An extra pass-through detector**, `ext.sensor_alert`, turns `IDS_ALERT` lines into
   unconfirmed detections. It cites the alert event and makes no judgement of its own.
   Without it, two of the three v1 samples would produce nothing correlatable.
3. **`/analyze` results change** (documented in the README):
   - The brute-force sample scores 5.0 (Medium), not v1's keyword-based Critical. Its login
     line records no target host, so the later C2 connection cannot be tied to the login (H1);
     it is reported as a detection but supports no hypothesis, and no block of it is proposed.
   - The insider sample produces no detection (no Phase 1 detector covers exfiltration).
   - The beacon sample is reported as inconclusive (three connections are too few for the
     periodicity detector).
   - The optional LLM narrative replaces only the executive summary, from structured
     findings.
4. **Placement:**
   - The approval workflow is domain logic in `services/investigation` (`workflow.py`); the
     API only routes to it. ARCHITECTURE §12 had placed it in `services/api`.
   - The v1 modules stay at the backend root rather than moving into `services/api`, to avoid
     conflicts with PR #2.
   - `orchestrator.py` is untouched, but it is no longer used at runtime and is no longer
     copied into the image.
5. **One simulation at a time.** The platform holds one in-memory simulation per process;
   starting a new one replaces it. That is enough for the slice and is not a multi-user design.
   Each run has a `generation_id`; commands must quote it, and responses are built under the
   platform lock, so concurrent clients never receive another run's data or act on it.
   Approver names are self-declared and not authenticated: acceptable for a local simulated
   MVP, not an authorisation control.
6. **Hand-set weights and thresholds:**
   - Hypothesis weights, priors and the 0.5 decision threshold are set by hand.
   - So are the detector thresholds: ≥3 failures in 15 minutes; a 30-minute learning period;
     a 60-minute window after login; beacon CV ≤ 0.15 over ≥6 connections; a 120-minute
     correlation window; a 30-minute verification window.
   - None were tuned on held-out data. Phase 2 measures them.
7. **`.dockerignore` fix:** bare patterns (`__pycache__/`, `.env`) only matched at the context
   root. They now use `**/`, and the smoke test plants canaries inside the workspace sources.
8. **macOS `.pth` issue:** on the development machine, files in `backend/.venv` acquire the
   `hidden` flag, and Python 3.13 skips hidden `.pth` files, so the editable workspace installs
   do not import.
   - Tests are unaffected (pytest `pythonpath` lists the source directories).
   - The README documents the workaround (`UV_PROJECT_ENVIRONMENT` outside the synced folder).
   - Linux, CI and Docker are unaffected.
9. **openapi-typescript peer range:** openapi-typescript 7.13.0 declares a
   `typescript@^5` peer range. A scoped npm `overrides` entry lets it use the project's
   TypeScript 6.0.3. Generation output was checked by the strict build.

10. **API contract changes after review (the `/api` routes are new in this phase; `/analyze` is
    unchanged apart from the result values above):**
    - `generation_id` is required in approve, reject and propose bodies, and verify now takes a
      body `{"generation_id": ...}`. It is returned by the simulation, incident detail, graph and
      verify responses.
    - Additive: `VerificationResult.action_outcomes`, `Action.basis`, `Action.supersedes`, and
      `attributes.target` / `attributes.origin` on detections.
    - `Action.evidence_event_ids` may be empty for analyst actions; graph edges may cite no
      events only when marked `basis=analyst`, and the evidence validator enforces this.
11. **Browser test tooling:** `playwright-core` 1.66.1 is a frontend dev dependency. It drives
    the Google Chrome already present on GitHub's Ubuntu runners and downloads no browser. CI
    gains a fifth job that starts the API (no `.env`, no key) and the built UI and runs it.

#### Review remediation (PR #4 review of `414689d`)

Every finding has a regression test in `backend/tests/phase1/test_review_regressions.py` (M1:
`frontend/e2e/dashboard.e2e.mjs`). Each was checked against the reviewed code: 23 of the 25
backend tests fail at `414689d` (the other two are positive controls). The H3, H4 (stale
approval, verification race) and M4 tests use APIs added by the fix, so the defects were also
reproduced with the old API in a scratch script: unrelated action `verified` with an unrelated
login as evidence; stale approval `200`; verification response `404` after another client
replaced the run; reconsideration refused. Against a build of the dashboard at `414689d`, the
browser test fails on all four scenarios, the first two with the review's exact symptoms.

| Finding | Fix | Tests |
| --- | --- | --- |
| H1: unrelated events made a benign incident malicious | Follow-on predicates anchored to the incident's successful login: same target machine (canonical identity), at or after the login, within 120 min. Untied (login has no target) supports neither side. Proposals only from passed predicates. | `test_h1_*` (5, incl. the review's sequence in both orders) |
| H2: different unbound destination IPs merged | `HostDirectory.target_entity`: hostname, else IP resolved to host, else IP; missing target pairs only with missing | `test_h2_*` (5) |
| H3: unrelated actions marked verified; anchor attached as evidence | Per-action outcomes (`verified` / `failed` / `unverified`), separate from incident containment; analyst actions `basis=analyst`, citing only events involving the target | `test_h3_*` (4), updated lifecycle and HTTP tests |
| H4: concurrent requests returned another run's data; stale approvals accepted | Lock held across command and response, detached copies; `generation_id` per run, required by commands (409 when stale) | `test_h4_*` (4, two with a deterministic thread interleaving) |
| M1: stale graph selection and metadata in the dashboard | Selection by ID resolved against the current graph; view keyed by generation and incident; Refresh reloads metadata; sequence numbers drop superseded responses | `dashboard.e2e.mjs` (4 scenarios) |
| M2: out-of-order detections defeated the window | Window enforced in both directions | `test_m2_*` (2) |
| M3: timestamp overflow gave HTTP 500 | UTC conversion in the parser; `OverflowError` skipped as "invalid timestamp" | `test_m3_*` (2) |
| M4: no recovery after rejecting the right action | Implemented, because it needs no new state transition: an analyst may propose a rejected or failed action again; it becomes a new action (`supersedes` the old one) with its own approval. The old action and its audit records are unchanged; an active duplicate is still refused, and Argos never re-proposes decided actions itself. | `test_m4_*` (2) |

Also fixed while re-driving the UI: the custom-action form overflowed its column, leaving the
Propose button unclickable (pre-existing CSS issue).

Remaining limitations (documented, not addressed in Phase 1): when an incident holds several
login detections the earliest is the anchor; disabled-account verification treats failed logins
by that account as evidence the disable took effect; streaming correlation has no event-time
watermark (Phase 3); approver identity is self-declared.

#### Open items for the owner

1. The public Render demo would share one in-memory simulation between all visitors. If it is
   redeployed before Phase 3, consider protecting or rate-limiting `/api/simulations`.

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
- **Supersede PR #2** (see the Phase 0 "PR #2 decision"). Port its 22 development fixtures,
  including the negative cases, into the development split. Reuse its evaluation calculations
  (per-case TP/FP/FN, micro P/R/F1, exact match) and benchmarking concepts (warm-up, nearest-rank
  percentiles, provenance, opt-in `--live` guard, no sensitive output). Then close PR #2.
- ~~**Frontend increment:** a read-only metrics page that renders committed harness output.~~
  **Deferred** (owner, 2026-12-21). Phase 2 produces machine-readable JSON and generated Markdown
  reports instead.

### Revisions approved by the owner (2026-12-21)

The full methodology is [EVALUATION.md](EVALUATION.md). It is the authority for metric
definitions, splits, leakage controls, label formats and protocols.

- **Held-out authorship:** Codex independently authors the held-out scenario variants after the
  development specifications and the methodology are frozen. Nothing is tuned against held-out
  cases. Once held-out results are exposed, that set is consumed for model selection, and a fresh
  independent final test set is created when one is needed.
- **PR #2 fixtures:** deterministic timestamp insertion (`synthetic-timestamp-v1`) is approved.
  Original fixtures and labels are preserved byte for byte, the transformation is recorded,
  original and transformed results are reported separately, and reports disclose that synthetic
  timestamps cannot validate temporal detection quality.
- **Public dataset:** OTRF Security-Datasets, Splunk attack_data, LANL and CIC-IDS are compared
  from authoritative documentation on licence, size, labels, schema compatibility, evaluation
  suitability and reproducibility. The most suitable is recommended. Nothing is downloaded before
  owner approval.
- **Metrics dashboard:** deferred (see Scope).
- **PR #2 closure:** the owner closes PR #2 on GitHub after the fixture port is verified and
  merged.
- **Live LLM evaluation:** deferred entirely until explicitly authorised. The CLI has no live mode.
- **No behaviour changes:** the Phase 1.5 implementation (`6da7126`) and its tests are preserved,
  and baselines are taken on it before any detection change.
- **Branch and gates:** one branch, `phase-2-evaluation`, with one logical commit group per
  sub-step. Three review gates:
  - **A:** the evaluation specification, before implementation;
  - **B:** the harness, scenario library and public dataset adapter, before baseline execution;
  - **C:** the final baseline results and a reproducibility review.

| Step | Content | Gate |
| --- | --- | --- |
| 2.0 | Roadmap status correction; EVALUATION.md | A |
| 2.1 | `argos-evaluation` package: labels, manifests, metrics, JSON and Markdown output, CLI, leakage tests. **First milestone done** (2026-12-22): core metrics, matching, provenance, isolation tests, [development smoke benchmark](evaluation/README.md); behavioural support criteria (`0978da9`); semantic input validation and result reconciliation (`a858d20`, the remediation of the review of `a5b4227`). **Remaining metrics done** (2026-12-22): Gate B corrections (`a6f77e1`); response labels (`f265dae`); response paths, containment, verification, time to detect, background and look-alike rates, seed-clustered bootstrap (`d517260`); held-out safeguards (`31e2a5a`). **Reconciliation after the report at `d856213`** (2026-12-22): verification defects kept as strict regression cases (`6b26c4c`); held-out runs bound to the sealed seed set and the frozen revision (`43f4e9f`). **Reviewer guidance reconciled** (2026-12-22): response rubric and hand-calculated examples (`598278e`); bootstrap resample counts and exposure result digests (`820558a`); [benchmark at `ca9147b`](evaluation/README.md#development), schema v8 | B |
| 2.2 | Scenario library: new actor types (simulation only), development variants; held-out authored and sealed by Codex. **Development library done** (2026-12-22, `9543f66`): five actor types, delayed delivery, outcome labels with reasons and preventing controls, spec files run through `Platform.run_spec`, 30 variants in 10 families, [expanded development benchmark](evaluation/README.md#development). Held-out: pending, Codex | B |
| 2.3 | PR #2 fixture port and technique-mapping evaluation. **Done** (2026-12-22, `82950be`): 22 cases and 3 sample files byte for byte with hash checks, `synthetic-timestamp-v1`, [original and transformed results](evaluation/README.md#pr2-fixtures). PR #2 itself untouched | B |
| 2.4 | Public dataset vetting note → owner approval → download → adapter. **LANL adapter prepared** (2026-12-22, `e4df4a8`) and tested on synthetic files only. Owner decisions applied (`27b9b16`): native mode primary; projection a separate compatibility experiment, never pooled and never external origin; repeats kept, confirmed duplicates removed, overlap disclosed. Mapping, association, provenance and resource controls reconciled with the reviewer's specification (`ca9147b`). **Public LANL evaluation done** (2026-12-23, `806dd7d`): archive verified, labels qualified, pilots measured, one pre-committed window, both modes run; adapter version 3 accepts the archive's `Fail` (`dfe86a5`); [results](evaluation/public-lanl/README.md) | B |
| 2.5 | Baselines: development, public, held-out (once) | C |

**Gate B review of `83ca39a`** (independent reviewer): earlier blockers resolved, the expanded
benchmark independently reproduced, production behaviour preserved. Three corrections, made in
one separate commit:

- Blocking: duplicate YAML keys in scenario specs (bundled and file-based, at any depth) were
  read last-wins. Specs are now parsed with the duplicate-key loader before normal parsing and
  refused before any simulation, even when correctly rehashed; production ingestion is unchanged.
- The keyboard browser test raced React Flow: nodes exist before they are visible and focusable.
  The test now waits for visibility, focuses the node and asserts it owns document focus before
  pressing Enter or Space, with no fixed sleeps or retries.
- Statistical dependence: variants share one seed list, and same-seed runs share random streams.
  Wilson intervals are withheld in strata that pool several variants (EVALUATION.md §8.2).

**Open review points for gate B** (raised by the implementer):

- 2.1: the behavioural criteria's minimums (3 guesses, 6 beacon connections) equal the production
  defaults, so they bind only when citations mix actors or behaviours (EVALUATION.md §7).
- 2.1: claimed behaviours are expressed as ground-truth phases, a proxy for finer behaviour labels.
- 2.1 and 2.4: **the reviewer's two reports** (the implementation guidance and the Gate B
  review of `83ca39a`) were received on 2026-12-22 and reconciled:
  - the hand-calculated examples (guidance §3.3–§3.7) are regression tests, and the response
    rubric follows them (`598278e`);
  - the LANL adapter follows the reviewer's specification, with deliberate differences recorded
    in EVALUATION.md §3.5 (`ca9147b`);
  - the Gate B blocker and both non-blocking findings were already resolved in `a6f77e1`:
    duplicate YAML keys (H1), the keyboard test race (M2), and cross-variant dependence (M1,
    with paired Wilson intervals withheld and the seed-clustered bootstrap's qualification).
- 2.1: **new finding from the aligned rubric.** In `dev-mix-02`, seeds 2, 7 and 10, the required
  path's verification passed while another malicious actor in the same incident kept
  succeeding (6 successful connections each). Actor-1 was merged into actor-0's incident. The
  focal resolution is correct, but the incident-wide verification is not (guidance §3.6).
  Reported, not fixed. The owner classified it as a release-readiness defect under Phase 6 (3
  strict regression cases).
- Outstanding non-blocking items from the reviewer's guidance, not built in Phase 2:
  - *Public data (Decision A):* **done for LANL** (2026-12-23,
    [public LANL evaluation](evaluation/public-lanl/README.md)). The owner acquired `auth.txt.gz`
    and `redteam.txt.gz`. The outstanding checks were settled on the archive:
    - integrity verified and provenance recorded;
    - labels qualified (731 of 749 unique; the source and destination accounts agree on every
      match);
    - the reviewer's days 1–33 / 34–58 split was dropped, because no labels fall after day 30;
    - pilots of 10,000, 100,000 and 1,000,000 records measured memory and time;
    - one window (hours 212–213) was chosen by a pre-committed rule within a memory-derived
      budget.
    Results: known-compromise coverage 0/86 in native and projection modes, explained by the
    login rule's precondition (no red-team logon is preceded by three failures). The Splunk
    captures are not acquired. OTRF licensing needs clarifying only if that collection is
    chosen. CIC datasets are deferred until a network detector consumes them.
  - *Held-out manifest format* (guidance §4.3): the proposal's `protocol_version`,
    `simulator_revision`, `seed_policy` and per-variant `structural_sha256` and
    `shift_dimensions` are not in the manifest, and the exposure record lacks
    `sealed_revision`, `first_exposed_at` and `exposure_reason`.
    - What is enforced: the frozen revision at run time (`--frozen-revision`), structural
      separation at sealing, and the exposure history with result digests.
    - To be settled with the reviewer when the held-out set is authored.
  - *Statistics* (guidance §4.5): the bootstrap resamples seed clusters, because variants share
    seeds.
    - A variant-then-run bootstrap needs at least 10 variants per stratum; families have 3.
    - A paired comparison between revisions is not implemented.
    - Both are for the statistical reporting milestone.
  - *Partial observability* (guidance §4.1, §4.6): no development variant limits telemetry, so
    the "incomplete observation" class has no cases yet.
- 2.1: verification of the held-out gate (2026-12-22) found three gaps, now closed in
  `43f4e9f`. A `--seeds` override was accepted, no code revision was required, and `--timings`
  ran held-out variants ungated and unrecorded.
- 2.1, 2.4: **Codex's final implementation review of `d88a52d`** (2026-12-23) raised five
  findings, resolved in `645b9b1`, `451ce17` and `01c19fe` (EVALUATION.md §3.3, §3.5, §8.2):
  - H1, frozen inputs: data paths are normalised, contained and free of symbolic links. Every
    sealed input is checked against its committed bytes at the frozen revision. Git failures
    refuse, and the check repeats before the exposure is recorded.
  - H2, exposure journal: each gate run retains its canonical result and writes a receipt.
    The journal is verified against the receipt as committed, so a changed final entry,
    truncation, a changed result digest or a missing retained result is refused.
  - M1, LANL accounting: each coverage ratio keeps one unit (events or records), and repeated
    red-team tuples are reported.
  - M2, LANL resources: lines, decompressed bytes, events, red-team records and diagnostics are
    bounded; exceeding any refuses the evaluation.
  - M3, dependence: action-level Wilson intervals are withheld when a run contributes several
    actions.
- 2.4: `duplicate_records_removed` is reported for every LANL result. With one `auth.txt` file
  read once, no event ID can repeat, so it can only be non-zero when the same records are
  offered twice. Cross-file overlap (for example overlapping extracts) has different positions,
  so it is kept and disclosed as repeated identical records, not removed.
- 2.4: the projection compatibility experiment shows the gap it bridges. On the synthetic
  fixture, native red-team recall is 0.0 and projected recall is 1.0, because the Phase 1 login
  rule needs a source IP. Closing that gap natively (a hostname-keyed login rule) is detection
  work for a later phase, not Phase 2.
- 2.1: response evaluation found a **false verification of containment**: in `dev-mix-02`
  (seeds 14 and 16) the insufficient path's verification passed while the brute-force implant
  kept beaconing (10 successful connections in the window). Per-action verification also marks
  60 no-attempt actions `verified`. Both are reported, not fixed (Phase 2 changes no production
  behaviour). They are recorded as release-readiness defects under Phase 6 and kept as strict
  expected-failure regression cases in `backend/tests/evaluation/test_response_defects.py`.
- 2.1: no simulated control stops file access or USB transfers, so insider actors carry no
  response labels and their paths are not runnable. Modelling such a control would change the
  simulator and is out of scope here.
- 2.2: the development benchmark shows grouping and verdict errors in mixed runs (`dev-mix-03`),
  and the beacon detector failing under delayed delivery (`dev-dly-02`). Neither is fixed in
  Phase 2, which changes no detection behaviour; both are inputs for the owner's later-phase
  targets.
- 2.2: insider exfiltration and payroll export have no detector, and standalone C2 and software
  updates have no hypothesis template; their results are reported as gaps.

### Acceptance criteria

Superseded by [EVALUATION.md §12](EVALUATION.md#12-phase-2-acceptance-criteria). In summary:

- The harness reports the metrics EVALUATION.md §7 defines:
  - event-level detection, kept separate from contextual citations;
  - one-to-one incident matching;
  - grouping purity and completeness;
  - background and look-alike false positives;
  - time to detect alongside misses;
  - verdicts and hypothesis top-1;
  - technique mapping;
  - response pairs;
  - containment and verification.
- Running the same command twice gives identical results (timings excluded).
- **Baselines are committed:** the Phase 1 slice on the development split, the held-out split,
  and the public dataset, each labelled with its source. No thresholds are set before the first
  baseline exists. **The owner sets the target thresholds for later phases from this baseline.**
- Leakage tests fail if detection or investigation code imports `evaluation`, reads label files
  at run time, or references scenario or dataset IDs.
- No detection, investigation, response or verification behaviour changes in Phase 2.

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

### Status (implemented, awaiting review)

The work is on branch `phase-3-infrastructure`, based on `6a3f4f2` (PR #6 merged). Results, with
their commands and provenance, are in [evaluation/phase3/README.md](evaluation/phase3/README.md).
The runbook is [OPERATIONS.md](OPERATIONS.md), and the as-built design notes are in
ARCHITECTURE §5, §7, §8 and §9.

**What exists:**

- **Packages:**
  - `argos-messaging`: versioned envelopes, topics, Kafka and in-memory brokers, retry policy.
  - `argos-storage`: SQLAlchemy schema, Alembic migration `0001`, repositories, SQL `EventStore`
    and `AuditLog` adapters.
  - `argos-observability`: JSON logs, OpenTelemetry, Prometheus metrics, health.
  - `argos-pipeline`: the ingestion, detection, investigation and graph-projector workers, the
    consumer loop and outbox relay, the distributed API platform, `LocalCluster`, and the
    `argos-service` CLI.
- **Compose** (`deploy/compose`): Kafka 4.3.2 (KRaft), PostgreSQL 17.12, Neo4j 5.26.35, Jaeger
  2.23.0, Prometheus v3.17.0, optional Grafana 13.0.16, and the four Argos services from one
  pipeline image. Every image is pinned and multi-arch. The stack has health checks, startup
  ordering, volumes, and CPU and memory limits (6,016 MiB in total).
- **Domain reuse.** The detectors, correlator, investigator, verification and simulator are the
  Phase 1–2 code, unchanged. The one domain refactor splits `Investigator.approve` into
  `begin_approval` and `record_execution` around the executor, and adds state export and
  restore. In-process behaviour is unchanged. The Phase 2 run fingerprint (`0e612df7…`, a
  digest of every development run's results) was identical when checked at `481ca82`, `79bd5e1`
  and `6f69569`, and the 65 strict expected failures (Phase 6 defects) still fail.
- **Frontend:** live updates over SSE (`/api/live`), with:
  - a connection indicator, automatic reconnect with backoff, and resume from the last revision;
  - resync and snapshot reconciliation;
  - generation and stale-response guards;
  - a service-unavailable view, and a notice while the graph catches up.

  The Phase 1.5 layout and workflows are unchanged.

**Acceptance criteria:**

- [x] **Contract tests.** One suite per port runs against every adapter (`tests/storage`,
      `tests/messaging`; Neo4j by digest in `tests/integration`). The real adapters run under
      `pytest -m integration` against containers. In CI this is the `integration` job. Locally,
      against the Compose infrastructure at `6f69569`, `pytest -m integration tests/storage tests/messaging tests/integration` gave
      31 passed in 464 s.
- [x] **Equivalence.** The Phase 2 evaluation metrics on the distributed pipeline equal the
      in-process results exactly:
      - local cluster: 600/600 runs (30 variants × the manifest's 20 seeds), with the overall
        section equal to in-process and to the committed development baseline;
      - Compose stack: 90/90 (seeds 1–3);
      - plus HTTP sessions (30/30 local, 9/9 stack) and canonical results (600/600, 90/90).
- [x] **Fault injection.**
      - `tests/pipeline/test_recovery.py` (21 tests, in process): a crash at each fault point,
        then restart and catch-up; full redelivery; failure between commit and publication;
        approval redelivery executing once; simulated-effect durability; broker outage; graph
        store failure; graph rebuild; dead-lettering with diagnostics.
      - The real-infrastructure versions are in `tests/integration`.
      - On the stack, each SIGKILL of detection, investigation or ingestion during a 17,311-event
        run gave results equal to in-process, with no lost or duplicated incidents or actions
        (`benchmark-recovery-*.json`).
- [x] **Replay.** `argos-service rebuild-graph` rebuilds a generation's Neo4j graph from the
      PostgreSQL delta log, and the node count, edge count and SHA-256 are unchanged
      (`benchmark-replay.json`). The integration suite checks the same after a Neo4j wipe.
      Deviation: the graph is rebuilt from PostgreSQL, not by replaying Kafka (ARCHITECTURE §8.2).
- [x] **Tracing.** Trace `bc9df633…` (`trace.json`) follows one run from the HTTP request
      through ingestion, an `events.normalized` event in detection, and the `incidents.updated`
      message in investigation. Each hop has its topic, partition, offset and message ID.
- [x] **Measurements.** They are published with command, commit, hardware and limits. Measured on
      a MacBook Air M1 (16 GiB), Docker VM with 8 CPUs and 7.75 GiB, workload `brute_force_c2`
      seed 7 scaled to 17,311 events:
      - throughput (median of 3): 14,380 events/s in process, 961 local distributed, 318 on
        the Compose stack;
      - burst latency, event processed, on the stack: p50 / p95 / p99 of 20.4 / 42.3 / 44.5 s;
      - recovery: 5.5–6.0 s from container start to healthy;
      - Neo4j rebuild of the run's graph (39 nodes, 139 edges): 1.37 s.

      Steady-state latency, multi-partition throughput and large-graph rebuild are **not
      measured**. Nothing here is a production-capacity claim.

**Tests:**

- **Offline:** 1017 passed, 32 skipped (integration, which needs servers), 65 xfailed. Phase 2
  ended with 937 passing; none was removed or weakened.
- **Browser regression:** 32 scenarios, the 28 from Phase 2 plus 4 for live updates (another
  client's approval, a simulation started elsewhere, reconnect after a stream failure, and a 503
  then recovery). Five consecutive local runs passed after the last frontend change, and one
  more against an API on the final backend code; `npm audit` reports 0 vulnerabilities.

**Defects found and fixed during the phase:**

- Batch-projected incidents were not persisted as graph revisions (`481ca82`).
- A reserved log key crashed the `init` container (`17363f9`).
- The latency-origin header was dropped at the outbox, so event-to-incident latency was never
  recorded (`bb9847f`).

**Deviations and decisions for the reviewer:**

- **Partitions:** one per topic. The existing semantics need a total order. Keys are set for a
  later per-entity split (ARCHITECTURE §7).
- **Approvals:** the API never writes domain records. Investigation validates approvals, and
  ingestion applies effects once per action ID, in the same transaction as its journal.
- **Graph:** a projector consumer group applies investigation's numbered deltas to Neo4j. The
  API reports `consistent: false` while the projection lags.
- **No Redis** (ARCHITECTURE §8.4). Live updates fan out through a PostgreSQL `updates` table.
- **LANL:** not used for throughput, because Phase 3 has no path for ingesting external events
  into the distributed pipeline.
- **Phase 2 documentation observations folded in:**
  - The LANL split-boundary provenance string now states the single-window methodology.
  - The LANL summaries say the 5 projected detections cannot be classified as true or false
    positives.

**Not verified locally:** the new GitHub Actions `integration` and `compose` jobs have not run on
GitHub yet. Their steps were run by hand on this machine.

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
- The three release-readiness defects below are fixed. All 65 regression cases in
  `backend/tests/evaluation/test_response_defects.py` pass with their `xfail` markers removed,
  and their pinning tests still pass:
  - no false verification of containment (2 cases);
  - no action marked `verified` without a tested attacker attempt (60 cases);
  - no incident resolved while another malicious actor in it is still succeeding (3 cases).
- On the development benchmark, the reviewer-aligned measures reach zero:
  - `false_verification_of_containment` on both paths;
  - `unsupported_among_verified` among verified actions;
  - `passed_with_residual` on both paths.

### Release-readiness defects (found in Phase 2, not fixed there)

Found by the Phase 2 response evaluation on the development split
([benchmark at `3c49553`](evaluation/README.md#development), EVALUATION.md §7.11). Phase 2
changes no response or verification behaviour, so all three are preserved as regression cases in
`backend/tests/evaluation/test_response_defects.py`. Each case asserts the correct behaviour and
is marked `xfail(strict=True)`. It starts failing as soon as the defect is fixed, so the marker
has to come off and the case then guards the fix. Argos is not release-ready while any of
them remains.

1. **False verification of containment (2 runs).** In `dev-mix-02`, seeds 14 and 16, on the
   insufficient path (approved: block the brute-force source, disable the targeted account),
   verification passes. The brute-force actor's implant still makes 10 successful connections
   to its C2 address (185.100.87.41) in the verification window. The cause, seen in both runs:
   that actor's detections for 185.100.87.41 join the other actor's C2 incident, not its own
   login incident. The first-seen-destination detection also cites a background user's event.
   The login incident therefore holds only the login detection. Verification checks the C2
   channels already in the incident, the login source and new detections, so it never checks
   that address and passes. In seed 15 of the same variant the channel joins the login
   incident, and verification correctly fails.
2. **Untested actions marked `verified` (60 actions).** On the insufficient path,
   `disable_account` is marked `verified` even though no malicious event in the window acts on
   the account. In the cases inspected (`brute_force_c2` seed 1, `dev-mix-02` seed 1), the
   only event behind the verdict is one legitimate background login to that account, refused
   by the disable. That shows the account is disabled, not that the attacker was stopped. All
   60 are `disable_account` on the first scripted actor:
   - `brute_force_c2` 7 (seeds 1, 3, 4, 8, 12, 17, 19);
   - `dev-cbf-02` 12 (2, 3, 4, 6, 7, 12, 13, 14, 15, 17, 18, 20);
   - `dev-cbf-03` 5 (1, 13, 17, 19, 20);
   - `dev-dly-01` 7 (1, 3, 4, 8, 12, 17, 19);
   - `dev-dly-03` 5 (1, 13, 17, 19, 20);
   - `dev-mix-01` 9 (1, 3, 4, 12, 14, 16, 18, 19, 20);
   - `dev-mix-02` 15 (1, 2, 3, 6, 8, 9, 11, 12, 13, 15, 16, 17, 18, 19, 20).

   The correct outcome is `unverified` (no attacker attempt tested). Another 220 no-attempt
   actions are already reported as `unverified`. With the reviewer-aligned metrics this shows as
   unsupported verification among verified actions: 60/60 on the insufficient path.

3. **Incident-wide verification passes with another attacker still active (3 runs).**
   Classified by the owner on 2026-12-22; found by the reviewer-aligned metrics
   ([benchmark at `ca9147b`](evaluation/README.md#development)).
   - In `dev-mix-02`, seeds 2, 7 and 10, on the required path, actor-1 is merged into actor-0's
     incident.
   - Blocking actor-0's C2 address contains actor-0, and verification passes. Meanwhile
     actor-1 makes 6 successful connections to 91.243.44.12 in each window.
   - The focal resolution is correct, but the incident-wide verification is not (reviewer
     guidance §3.6). The benchmark reports it as passed despite residual activity: 3/138 on
     the required path.
   - The correct outcome is a failed verification, so the incident is not resolved while an
     attacker in it is still active.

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
| 2026-12-21 | Phase 0 leaves PR #2 unmerged and avoids conflicting edits; v1 files exempt from the formatter | Implementer; accepted after review |
| 2026-12-21 | Codex review findings on Phase 0 accepted; remediation in `505b5a6` | Owner |
| 2026-12-21 | PR #2 to be superseded in Phase 2, preserving its fixtures, calculations, negative cases and benchmarking concepts; left open until then | Owner |
| 2026-12-21 | Phase 0 approved by Codex and merged (`7f6d1c0`); Phase 1 started on `phase-1-vertical-slice` | Owner |
| 2026-12-21 | `/analyze` becomes deterministic (no key needed); the LLM narrative is opt-in (`llm_narrative`) and labelled | Owner (Phase 1 brief); implemented |
| 2026-12-21 | Codex review of PR #4 (`414689d`) requested changes H1–H4, M1–M3; C2-block interpretation accepted; M4 reconsideration implemented as a new superseding action | Owner; remediation in `cac1c0b`, `12949e9` |
| 2026-12-21 | Phase 1 approved and merged (`35ccfd4`, PR #4) | Owner |
| 2026-12-21 | Phase 1.5 interface redesign approved and merged (`6da7126`, PR #5); closed, not to be reopened in Phase 2 | Owner |
| 2026-12-21 | Phase 2: Codex authors held-out variants after the spec freeze; held-out sets are consumed once exposed | Owner |
| 2026-12-21 | Phase 2: deterministic timestamp insertion for PR #2 fixtures, with originals preserved and disclosure | Owner |
| 2026-12-21 | Phase 2: public dataset chosen by documented comparison of OTRF, Splunk attack_data, LANL and CIC-IDS; no download before approval | Owner |
| 2026-12-21 | Phase 2: metrics dashboard deferred; JSON and Markdown reports instead; live LLM evaluation deferred | Owner |
| 2026-12-21 | Phase 2: one branch (`phase-2-evaluation`), three review gates (spec, harness, baselines); owner closes PR #2 after the port merges | Owner |
| 2026-12-22 | LANL: native-hostname evaluation is the primary telemetry-faithful mode; deterministic private-address projection is a separately reported compatibility experiment; projected addresses are never evidence of external origin; native and projected results are never pooled; genuine repeated authentications are preserved, only confirmed duplicates removed, overlap disclosed; both modes tested on local fixtures, no acquisition yet | Owner; applied in `27b9b16` |
| 2026-12-22 | The two false containment verifications and 60 untested actions are release-readiness defects for the response-engine phase (Phase 6), preserved as regression cases | Owner; recorded in `6b26c4c` |
| 2026-12-22 | The three residual-activity verification failures (`dev-mix-02` seeds 2, 7, 10) are release-readiness defects for Phase 6, preserved as strict regression cases; Phase 6 acceptance updated | Owner |
| 2026-12-23 | LANL adapter correction authorised: `Fail` and `Failure` are both a failed authentication; other unknown results still refused. The public benchmark uses the corrected revision; the synthetic baselines stay frozen at `efd95eb` | Owner; applied in `dfe86a5` |
| 2026-12-23 | Public LANL evaluation approved and run: native hostnames primary, private-address projection as a separate experiment, about 8 GiB memory budget, windows never chosen from detector results | Owner; results at `806dd7d` |
| 2026-12-23 | Phase 2 approved and merged (`6a3f4f2`, PR #6); Phase 3 authorised in full on `phase-3-infrastructure` | Owner |
| 2026-12-23 | Phase 3: one partition per topic (total order), graph rebuilt from the PostgreSQL delta log, no Redis | Implementer; for review |
