# Argos 2.0 Architecture

Status: **target design, approved 2026-12-21.** Nothing in this document beyond the v1 baseline is
implemented yet. [ROADMAP.md](ROADMAP.md) gives the build order and acceptance criteria.

---

## 1. Purpose

Argos continuously monitors a **simulated** enterprise. It:

1. Ingests security events.
2. Detects anomalies.
3. Correlates related events into incidents and builds an evidence graph.
4. Investigates competing hypotheses.
5. Retrieves relevant security knowledge.
6. Proposes response actions, which a human approves.
7. Applies approved actions to the simulated environment.
8. Verifies that the incident is actually resolved.

It is a portfolio and research system. It never acts on real infrastructure.

## 2. Design principles

These principles decide trade-offs when the rest of the document is silent.

1. **Evidence first.** Every conclusion (detection, incident, hypothesis verdict, action proposal,
   resolution) points to the stored events that support it. A conclusion without evidence is a bug.
2. **Deterministic core, optional LLM.** Detection, correlation, hypothesis scoring, approval and
   verification are ordinary code. The LLM may *propose* hypotheses, queries and narrative. It
   never decides a verdict or a score, and its claims must cite evidence IDs that a validator
   checks.
3. **Measure, don't assert.** Metrics come from the evaluation harness, with their provenance
   recorded. No number is published unless the command that produced it can be re-run.
4. **Simulated time.** The simulator runs on a controllable clock with seeded randomness, so a
   given seed and configuration reproduce the same event stream exactly. Real-time playback is a
   mode of the same simulator, not a separate system.
5. **Vertical slice before infrastructure.** Each capability first works end to end in one process,
   behind interfaces ("ports"). Kafka, PostgreSQL and Neo4j adapters replace the in-memory ones
   later and must pass the same contract tests.
6. **Human in the loop for every action.** Nothing executes without an explicit approval, and
   every state change is audited.

## 3. Starting point (v1)

v1 is a synchronous FastAPI `/analyze` endpoint: regex triage, keyword-based MITRE candidates, a
keyword risk score, and three LLM calls (threat narrative, remediation, report). It has no
persistence, correlation or verification. The README describes it accurately.

**Reused:**
- The FastAPI and Pydantic setup.
- The test suite and CI.
- The input limits and rate limiting.
- The sample scenarios, which become seed material for the simulator.
- The Docker and Render setup.
- The frontend build tooling.

**Replaced:** the v1 domain logic (keyword scoring and template reasons). It stays in place until
the slice takes over `/analyze` (Phase 1).

## 4. System overview

```text
                          ┌────────────────────────────────────────────┐
                          │ Ingestion service                          │
  scenario specs (YAML) ─▶│  simulator (sim clock, seeded, owns the    │
  public datasets ───────▶│  simulated environment state)              │
  /analyze (ad hoc) ─────▶│  normalizers → OCSF-inspired Event         │
                          └──────────────┬─────────────────────────────┘
                                         │ events.normalized
                                         ▼
                          ┌────────────────────────────────────────────┐
                          │ Detection & correlation service            │
                          │  rules · statistical detectors · ML        │
                          │  entity resolution · incident clustering   │
                          └──────┬───────────────────────────┬─────────┘
                       detections│                           │incidents.updated
                                 ▼                           ▼
                          ┌────────────────────────────────────────────┐
                          │ Investigation service                      │
                          │  stateful investigations · hypotheses      │
                          │  evidence queries · BM25 retrieval         │
                          │  optional LLM (citations verified)         │
                          │  action proposals · post-action verification│
                          └──────────────┬─────────────────────────────┘
                                         │ actions.proposed
                                         ▼
  analyst ◀──▶ React dashboard ◀──▶ API service ── approve/reject ──▶ actions.approved
                                                                          │
                       simulator applies approved actions to the environment ◀┘
                       (blocked IP, disabled account, isolated host, ...);
                       later events reflect the change, and verification observes it.

  Stores: PostgreSQL (incidents, investigations, actions, audit, idempotency ledger, outbox)
          Neo4j (entity and evidence graph)
          Redis (only where justified, see §8.4)
```

The loop closes in the simulator: an approved action changes the simulated environment, the
scenario script reacts (the attacker may stop, fail, or pivot), and verification checks whether the
malicious activity really stopped. This is what makes "verified resolution" testable rather than
cosmetic.

## 5. Services

There are four independently deployable services, all built from one Python workspace (§12).

| Service | Responsibility | Consumes | Produces |
| --- | --- | --- | --- |
| **Ingestion** | Runs the simulator and owns its environment state; runs dataset replay adapters; normalises events; accepts ad-hoc log batches from `/analyze` | `actions.approved` | `events.normalized`, `actions.executed` |
| **Detection & correlation** | Runs rules and statistical/ML detectors over the stream; resolves entities; groups detections into incidents; writes graph nodes and edges | `events.normalized` | `detections`, `incidents.updated` |
| **Investigation** | Runs a stateful investigation per incident: generates and tests hypotheses, retrieves knowledge, proposes actions, verifies after execution | `incidents.updated`, `actions.executed` | `actions.proposed`, `investigations.updated` |
| **API / dashboard** | REST API for the UI; the approval workflow; `/analyze`; read models | Postgres/Neo4j (reads) | `actions.approved` / `actions.rejected` |

The services are split at the boundaries where the reasons to change and to scale differ. The
detection workload grows with event volume. The investigation workload grows with incident count
and can be LLM-bound. The API has a request/response shape. In Phases 1–2 all four run as modules
in one process.

**As built in Phase 3.** The four services run as separate processes (`argos-service ingestion |
detection | investigation`, and the API image with `ARGOS_MODE=distributed`) from one pipeline
image, under Docker Compose. The routing differs from the table above in four ways:

- The API never writes domain records. Its commands go to `simulation.commands` and
  `investigation.commands` through its outbox. Investigation validates approvals and rejections
  and emits `actions.approved` / `actions.rejected`, so the workflow rules run in one place.
- Detection does not write the graph. Investigation emits each graph change as a numbered delta
  on `investigations.updated`, and a graph projector (its own consumer group, in the
  investigation process) applies the deltas to Neo4j.
- Verification asks ingestion to advance the simulation through `simulation.commands`.
- `/analyze` stays in-process in the API (it is a stateless v1 path).

The in-process `Platform` remains, unchanged, for tests, development and the evaluation harness.
Its results are compared with the distributed pipeline's in
[evaluation/phase3](evaluation/phase3/README.md). The runbook is [OPERATIONS.md](OPERATIONS.md).

## 6. Data model

### 6.1 Event (OCSF-inspired, minimal)

We borrow OCSF's *class / activity / status* structure and endpoint/actor naming, without adopting
the full schema. Each event has:

- **Identity and versioning:**
  - `event_id`: deterministic, derived from the source and the source position (§9.1).
  - `schema_version`.
- **Time:**
  - `time`: when the event happened, UTC.
  - `observed_time`: when Argos ingested it.
- **Classification:**
  - `class_name`: `authentication`, `network_activity`, `dns_activity`, `file_activity`,
    `process_activity`, `device_activity` or `detection_finding`.
  - `activity` (for example `logon`, `connect`, `read`, `mount`) and `status`
    (`success` / `failure` / `unknown`).
  - `severity_id` (0–6, as in OCSF).
- **Who and where:** `actor.user`, `src_endpoint {ip, hostname, port}`,
  `dst_endpoint {ip, hostname, port}`, `device {hostname}`.
- **What:** `file {path, size}`, `process {name, pid, parent}`, `dns {query}`.
- **Provenance:** `metadata {source, source_type, original}`. `original` is the raw line, kept for
  evidence display.

Events are Pydantic models in a shared core package. The schema is versioned; incompatible
changes bump `schema_version`, and consumers reject versions they don't know.

> **Defend it:** "OCSF gives a vendor-neutral vocabulary, so a public dataset adapter is a mapping
> exercise rather than a redesign. Adopting all of OCSF would cost weeks of modelling for fields
> the detectors never read. I took its structure and kept the field set to what the detectors
> and the UI actually use."

**Ground-truth labels are never part of an Event.** They live in separate label files and tables
keyed by `event_id` that only the evaluation harness reads (§11.2).

### 6.2 Domain records

| Record | Store | Notes |
| --- | --- | --- |
| Detection | Postgres + graph node | Detector ID and version, the event IDs that triggered it, a score, and ATT&CK candidates |
| Incident | Postgres + graph node | Status lifecycle; a member list of detections and events |
| Investigation | Postgres | Explicit state machine (§10.1); resumable after a restart |
| Hypothesis | Postgres + graph node | Expected-evidence predicates, prior, current score, status |
| EvidenceLink | Neo4j edge | `SUPPORTS` / `CONTRADICTS` between an evidence node and a hypothesis, always carrying the source event IDs |
| Action | Postgres | A typed command from the catalog; status lifecycle (§10.4); idempotency key |
| AuditRecord | Postgres, append-only | Who or what did what and when, with before/after state; hash-chained for tamper evidence |

## 7. Messaging: Apache Kafka

**Topics:**
- `events.normalized`
- `detections`
- `incidents.updated`
- `actions.proposed`
- `actions.approved`
- `actions.rejected`
- `actions.executed`
- `investigations.updated`
- a `.dlq` dead-letter topic per consumer group

Messages carry the schema version and OpenTelemetry trace context in their headers.

**Partitioning (initial):** `events.normalized` is keyed by the primary entity (host if present,
otherwise user), so the per-entity detectors (rates, beacon periodicity) see each entity's events
in order. Correlation across entities happens through the graph, not through partition
co-location. Whether to repartition by a different key is an explicit Phase 3 decision, made with
the benchmark results in hand.

> **Defend it:** "Kafka gives me a durable, replayable log. Replay is how I rebuild state after a
> bug fix and how I run reproducible benchmarks. Consumer groups give independent scaling and
> back-pressure, and offsets give a precise recovery point. A simpler queue (Redis Streams, SQS)
> would also work at demo scale. I chose Kafka because replay and per-key ordering are central to
> the design, and I can show them working, not just claim them."
>
> **Trade-off I accept:** operational weight (a broker in Compose, local memory use) and
> at-least-once delivery semantics, which push idempotency into every consumer (§9.1).

**As built in Phase 3** ([OPERATIONS.md §4](OPERATIONS.md#4-kafka-topics-and-ordering)):

- **Two command topics were added:** `simulation.commands` and `investigation.commands`.
- **Every topic has one partition.** This decision was taken because the existing semantics need a
  total order, not per-entity order:
  - The correlator groups detections across entities in arrival order.
  - Investigation must not read evidence past a detection's horizon.
  - Verification waits for every event up to its window end.

  Keys are still set as proposed above (host, else user, for events), so a later partition
  increase needs no producer change. It does need a new ordering argument and a benchmark.
- **Throughput bound.** Each group has one active consumer, which caps throughput (see the
  Phase 3 benchmark).
- **How the semantics survive the process boundary:**
  - *Stateful detectors and correlation:* detector windows, the host directory and the correlator
    live in the detection process. They are a pure function of the generation's ordered events,
    so on restart they are rebuilt by replaying the stored events up to the service's
    checkpoint through the unchanged detectors. Events carry consecutive sequence numbers, and
    a gap is an error, not a silent skip.
  - *Simulation ordering:* ingestion owns the simulator. Every step (start, advance, applied
    action) is journalled in the same transaction as its outbox messages, so a restart replays
    the journal to the same simulator state. The replay is checked against the stored events.
  - *Investigation:* every incident update carries the sequence of the event that triggered
    the detection. Investigation advances its event view and host directory from PostgreSQL to
    exactly that sequence before it runs the unchanged `Investigator`. This is the horizon the
    in-process pipeline has. `batch.end` markers close each command's events, and graph
    projection and verification completion happen at them, as at the end of an in-process batch.

## 8. Storage

### 8.1 PostgreSQL: system of record

It holds incidents, investigations, hypotheses, actions, the audit log, the idempotency ledger
(processed message IDs) and the transactional outbox. Relational integrity and transactions matter
here: an approval and its audit record must commit together.

### 8.2 Neo4j: evidence and entity graph

It holds the nodes `Event`, `User`, `Host`, `IP`, `Domain`, `File`, `Process`, `Detection`,
`Incident`, `Hypothesis` and `Technique`, with typed relationships such as `AUTHENTICATED_AS`,
`CONNECTED_TO`, `RESOLVED`, `TRIGGERED`, `PART_OF`, `SUPPORTS`, `CONTRADICTS` and
`CANDIDATE_TECHNIQUE`. Every edge records the event IDs it was derived from.

> **Defend it:** "Investigations ask path questions: which hosts did this account touch within
> 30 minutes of the failed logins, and did any of them talk to the beacon destination? Those are
> variable-length traversals that Cypher expresses directly, where SQL needs recursive CTEs.
> PostgreSQL stays the system of record, and the graph is a derived, rebuildable projection
> (rebuilt by replaying Kafka)."
>
> **Trade-off I accept:** a second datastore with its own consistency story. A graph write can lag
> the Postgres commit, so the graph is treated as eventually consistent and is never the sole
> holder of a fact.
>
> **AWS note:** AWS has no managed Neo4j. The options are AuraDB (a marketplace SaaS), self-hosted
> on EKS/EC2, or porting to Amazon Neptune (openCypher). This is decided in Phase 7.

**As built in Phase 3.** The graph is rebuilt from the delta log, not from Kafka.

- Investigation stores every graph change as a numbered delta in PostgreSQL (`graph_deltas`), in
  the same transaction as the records it describes.
- The projector applies each revision idempotently, using a per-generation `ProjectionCursor`
  node. It fills any gap from `graph_deltas`.
- `argos-service rebuild-graph` replays the log into an empty graph and compares content digests.

Replaying from PostgreSQL rather than Kafka means a rebuild does not depend on topic retention.

### 8.3 Graph-store and repository ports

The domain code talks to `GraphStore`, `IncidentRepository`, `EventBus` and similar interfaces.
Phase 1 uses in-memory implementations. Phase 3 adds Kafka, Postgres and Neo4j implementations,
and both kinds must pass the same contract test suite.

**As built in Phase 3.** The shared contract suites are in `backend/tests/storage` and
`backend/tests/messaging`:

- **`EventStore` and `AuditLog`:** in-memory, SQLite and PostgreSQL adapters.
- **Broker:** in-memory and Kafka.
- **Graph:** in-memory and Neo4j projection, compared by content digest in
  `backend/tests/integration`.

The real adapters run when `ARGOS_TEST_DATABASE_URL`, `ARGOS_TEST_KAFKA_BOOTSTRAP` and `ARGOS_TEST_NEO4J_URI`
are set (pytest marker `integration`), and they do in CI.

### 8.4 Redis: only when justified

Redis is added only for a concrete, documented need. Current candidates:

- A shared API rate limit once there is more than one API replica. Today's limiter is per process.
- Short-lived UI state such as SSE fan-out, if Postgres `LISTEN/NOTIFY` proves insufficient.

Detector state does **not** go in Redis by default, because it has to be rebuildable from Kafka.

**Phase 3 decision: no Redis.** Neither candidate came up:

- The API runs as one replica.
- Live updates fan out through a PostgreSQL `updates` table that the API polls into an in-memory
  feed. It is bounded and cheap at this scale, and it needs no `LISTEN/NOTIFY` either.

## 9. Reliability

### 9.1 Delivery and idempotency

- Delivery is **at-least-once** everywhere, and consumers are **idempotent**.
- `event_id` is derived deterministically, for example a UUIDv5 over the source and the
  source-native position (simulator run and sequence number, or dataset file and offset).
  Re-ingesting the same input therefore yields the same IDs.
- Each consumer records the message IDs it has processed in the Postgres ledger, inside the same
  transaction as its side effects. Duplicates are skipped.
- Actions carry an idempotency key, so a redelivered approval cannot execute twice.
- **Transactional outbox:** a service that writes to Postgres and publishes to Kafka writes an
  outbox row in the same transaction, and a relay publishes it. This avoids "committed but never
  published" and its reverse. Kafka transactions alone cannot cover a Postgres side effect.

### 9.2 Failure recovery

- Retries with exponential backoff and jitter for transient errors.
- After N attempts a message goes to the DLQ along with the error. A message that keeps failing
  never blocks its partition.
- Investigations are persisted state machines, so a crashed investigation service resumes from the
  last committed state.
- The Neo4j graph can be rebuilt by replaying `events.normalized` and `detections`.
- **Tested, not assumed:** Phase 3 includes fault-injection tests (kill a consumer mid-batch,
  restart a broker, redeliver messages) that assert *no lost and no duplicated* incidents and
  actions, compared with ground truth.

**As built in Phase 3.** The guarantees and their boundaries are in
[OPERATIONS.md §5](OPERATIONS.md#5-failure-handling-guarantees-and-boundaries). In summary:

- **Delivery** is at-least-once, with exactly-once *application effects*. A batch is applied in
  one PostgreSQL transaction together with the ledger, the outbox rows and the results. Kafka
  offsets are committed only after that transaction.
- **Simulated action effects** are stored together with the simulator journal, so an effect
  survives the loss of the ingestion process. The ledger alone would not ensure that.
- **The fault-injection suite** (`backend/tests/pipeline/test_recovery.py` in-process;
  `backend/tests/integration` against Kafka, PostgreSQL and Neo4j) compares every recovery
  scenario with an uninterrupted in-process run.

### 9.3 Observability

- Structured JSON logs with `trace_id`, `incident_id` and `event_id` where relevant.
- OpenTelemetry traces across HTTP and Kafka (context in message headers), so a single event can
  be followed from ingestion to detection to investigation.
- Prometheus metrics: per-topic throughput, consumer lag, detector latency, event-to-incident
  latency, DLQ counts, investigation durations, and LLM token use (when the LLM is used).
- Liveness and readiness endpoints per service. Readiness reflects broker and database
  connectivity.

## 10. Investigation, knowledge and response

### 10.1 Stateful investigations

Each incident has one investigation with explicit states:
`open → hypothesizing → collecting_evidence → assessed → awaiting_approval → executing →
verifying → resolved | reopened | closed_benign`. Transitions are validated and audited.

### 10.2 Hypotheses

A hypothesis comes from a template, for example "credential compromise via brute force",
"legitimate administrator after typos" or "password spray". It declares:

- **Expected evidence predicates**, for example "a successful login from the same source within T
  after ≥ N failures", or "new outbound destination from the same host after login". Each
  predicate is a typed query over the event store or graph, and the investigator runs it.
- **A prior and a weight for each predicate.** Scoring is transparent: every hypothesis shows which
  predicates passed or failed and which events they used. Weights and priors are tuned only on the
  development split (§11.2).

Competing hypotheses are scored side by side. **Benign explanations are always among the
candidates**, and the evaluation includes look-alike benign scenarios, so the system has to earn
a malicious verdict.

### 10.3 Knowledge retrieval and the optional LLM

- **Retrieval:** BM25 over a pinned MITRE ATT&CK STIX release and local response playbooks.
  Detectors and hypothesis templates declare their ATT&CK candidates. Retrieval supplies
  descriptions, mitigations and related techniques for context.
  **Embeddings are added only if** the retrieval evaluation shows BM25 failing on queries that
  embeddings would plausibly fix. The before/after numbers decide it.
- **LLM (optional, off by default in tests and CI):**
  - Every LLM output is structured as claims: `{statement, cited_event_ids, cited_detection_ids}`.
  - A validator checks that every cited ID exists *and belongs to this incident*. A claim without a
    valid citation is dropped and logged, never displayed as fact.
  - The LLM can propose hypotheses or queries. Accepting one means running it through the same
    deterministic predicate machinery.
  - Untrusted log content goes into prompts only as clearly delimited data. Injection test cases
    (log lines containing instructions) must not change verdicts.
  - All runs record the provider, model, token counts and cost. Tests use a fake provider plus
    recorded responses. **Live LLM evaluations require explicit owner approval and a cost
    estimate first.**

### 10.4 Response and verification

- **Action catalog** (typed, simulated only): `block_ip`, `disable_account`, `isolate_host`,
  `kill_process`, `reset_credentials`. Each declares its preconditions, its effect on the simulated
  environment and its verification predicate.
- **Lifecycle:** `proposed → approved | rejected → executing → executed → verified | failed`. Only
  an authenticated human approval can move an action out of `proposed`. Tests enforce this.
- **Verification:** after execution, the investigation watches simulated time for a defined
  window. It checks that the targeted malicious behaviour stopped *and* that no related detection
  reappeared, for example the attacker pivoting to a new IP. An incident resolves only when
  verification passes. A wrong or insufficient action must produce a failed verification, which
  is a required test case.

## 11. Evaluation

This section is the design intent. The precise metric definitions, splits, leakage controls,
label formats and protocols are in [EVALUATION.md](EVALUATION.md), which takes precedence where
the two differ.

### 11.1 Data sources

1. **Synthetic scenarios** (simulator): attack scenarios, benign background traffic, and
   **benign look-alikes** (an admin mistyping a password, a legitimate software updater with
   periodic check-ins, a payroll officer's normal export).
2. **Independently sourced public datasets**, replayed through adapters. Candidates are vetted
   for licence, size and label quality in Phase 2 before adoption: OTRF Security-Datasets,
   Splunk attack_data, the LANL multi-source cyber-security events corpus, and CIC-IDS flow data.
   These matter because synthetic data we wrote ourselves can't show that the detectors generalise.

### 11.2 Preventing leakage and self-grading

- Labels are stored separately from events. A test enforces that detection and investigation
  packages cannot import the evaluation package or read label files.
- **Development vs. held-out splits** are separated by scenario *variant* and seed, and by time
  for public datasets. Thresholds, weights and priors are tuned only on development data.
- Held-out manifests are content-hashed and committed. Held-out runs happen only at phase gates,
  and every result records the git SHA, the dataset hash and the seed.
- Code may not branch on scenario or dataset identifiers. A CI check greps detector and
  investigator code for known scenario IDs.
- Held-out scenarios are written before the detectors that will be scored on them, and are not
  edited afterwards except to fix labelling errors (documented in the changelog).
- Public-dataset results are reported separately from synthetic results and never averaged into
  them.

### 11.3 Metrics

The harness reports:

- **Detection:** precision, recall and F1 at event level and incident level.
- **False positives:** detections per simulated benign entity-day, plus false-positive rate on the
  look-alike scenarios.
- **Time-to-detect:** in simulated time.
- **Incident grouping:** purity and completeness.
- **Hypotheses:** top-1 accuracy, including on look-alikes.
- **Actions:** whether the proposed action is correct.
- **Verification:** correct resolution vs. a false "resolved".
- **Pipeline (Phase 3+, labelled as local hardware):** event-to-incident latency p50/p95, and
  consumer recovery (duplicates and losses under fault injection).
- **LLM (only when approved):** tokens, cost and latency.

Every run writes JSON that includes its provenance. README and doc numbers are copied from that
JSON, with a link to the command that produced them.

## 12. Code organisation (target)

```text
backend/                      uv workspace root (Python 3.12/3.13)
  packages/argos-core/        event schema, domain models, ports, pure domain logic
  services/ingestion/         simulator, dataset adapters, normalizers
  services/detection/         detectors, correlation
  services/investigation/     investigations, hypotheses, retrieval, LLM adapter, verification
  services/api/               FastAPI app, approval workflow, /analyze
  evaluation/                 harness, labels, splits (only this reads ground truth)
frontend/                     React + TypeScript + React Flow
deploy/compose/               Docker Compose (Phase 3)
deploy/k8s/, deploy/terraform/ (Phase 7)
```

A uv workspace gives one lockfile with per-service dependency sets. scikit-learn ships only in
the detection image, and the Neo4j driver only where it is used. The v1 modules move into
`services/api` when the slice replaces them.

**As built in Phase 1:**

- The approval workflow is domain logic, so it lives in `services/investigation`; `services/api`
  only routes to it.
- The v1 modules and `main.py` remain at the backend root while PR #2 is open.
- `evaluation/` does not exist yet (Phase 2).
- After the independent review of PR #4:
  - Correlation only groups detections; it is not evidence that one caused another. Hypothesis
    predicates about follow-on activity are anchored to the incident's successful login and
    count a detection only if it comes from that login's target machine (canonical identity:
    hostname, else the IP resolved to its host, else the IP), starts after the login and within
    120 minutes. Proposals derive only from the predicates the selected hypothesis passed.
  - Verification has two levels: incident containment, and each action's own effect on its own
    target (`verified`, `failed`, or `unverified`, in which case it stays `executed`).
  - Analyst-proposed actions carry `basis=analyst` and cite only events involving their target,
    possibly none; their graph edges are marked as analyst decisions.
  - The single in-memory simulation has a `generation_id` per run; commands quote it and are
    refused if the run was replaced. The API holds the platform lock across each command and the
    construction of its response.

## 13. Frontend

React + TypeScript. API types are generated from the backend's OpenAPI schema, not copied by hand.
The evidence graph uses React Flow. The frontend grows with each phase:

1. Phase 1 adds the incident list and an incident detail page with a basic evidence graph and the
   approval buttons.
2. Later phases add the hypothesis panel, live updates, verification status and evaluation
   dashboards.

The UI never computes verdicts or tags itself; it shows what the backend concluded and why.

## 14. Deployment

- **Local:** Docker Compose with Kafka (KRaft mode), PostgreSQL, Neo4j and the four services
  (Phase 3).
- **After the functional MVP (Phase 7):**
  - Kubernetes manifests, validated locally on kind.
  - Terraform for AWS: MSK or self-managed Kafka, RDS PostgreSQL, Neo4j per §8.2, EKS.
  - `terraform plan` only. **No billable resources are created without explicit owner approval and
    a written cost estimate.**
- **Render:** keeps hosting the v1 demo until the slice replaces `/analyze`.

## 15. Scalability claims

We claim only what a benchmark in this repository demonstrates, with its environment stated. "Runs
on Kafka" is not evidence of scalability. Throughput and latency numbers come from reproducible
benchmark runs (§11.3), on named hardware, with the limits of the measurement written next to the
result.

## 16. Key risks

| Risk | Mitigation |
| --- | --- |
| Self-grading on synthetic data | Public datasets, held-out splits, look-alikes, leakage tests (§11) |
| Infrastructure crowding out functionality | Vertical slice first; ports with in-memory adapters; Phase 3 only after the slice passes its acceptance criteria |
| Local resource use (Kafka + Neo4j + Postgres) | Compose profiles; small heap settings; in-memory adapters remain for tests |
| LLM producing unsupported conclusions | LLM proposes, never decides; citation validator; injection tests; deterministic mode as the default |
| Neo4j availability on AWS | Ports allow a Neptune adapter; decided in Phase 7 |
| Scope growth | Each phase has acceptance criteria and an independent review gate |
