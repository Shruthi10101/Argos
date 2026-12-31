# Operating the distributed pipeline (Phase 3)

This is the runbook for the Docker Compose deployment: how to start and stop it, how data and
messages flow, what the failure handling guarantees and does not guarantee, how to observe it,
and how a local stack differs from a production one. The design and its trade-offs are in
[ARCHITECTURE.md](ARCHITECTURE.md), and measured results are in
[evaluation/phase3/README.md](evaluation/phase3/README.md).

The in-process deployment (`uvicorn main:app`, Render) is unchanged and remains the default.
Both deployments serve the same routes and, for the same scenario, seed and commands, the same
responses (§7).

## 1. Prerequisites

- Docker with Compose v2.20 or later. Docker Desktop and Colima both work on Apple silicon.
  Give the VM about 8 GB of memory and 4 or more CPUs. The memory limits of the long-running
  containers add up to 6,016 MiB (about 5.9 GiB), or 6,272 MiB with the optional Grafana
  dashboard. The one-shot `init` job (384 MiB) exits before the workers start.
- **macOS and Docker Desktop:** the first container that mounts a file from `~/Documents` (the
  Prometheus configuration) can make macOS ask whether Docker may access the Documents folder.
  Until that prompt is answered, *every* container start waits, even ones that mount nothing,
  and `docker compose up` hangs silently. Allow access, or keep the repository outside
  `~/Documents`.
- About 5 GB of disk for images and about 1 GB for volumes at the benchmark scales.

Every image is pinned and published for `linux/arm64` and `linux/amd64`:

| Component | Image | Role |
| --- | --- | --- |
| Kafka | `apache/kafka:4.3.2` | single-node KRaft (combined broker and controller), no ZooKeeper |
| PostgreSQL | `postgres:17.12` | system of record |
| Neo4j | `neo4j:5.26.35-community` | evidence graph (5.26 is the LTS line) |
| Jaeger | `jaegertracing/jaeger:2.23.0` | OTLP receiver and trace viewer, in-memory storage |
| Prometheus | `prom/prometheus:v3.17.0` | metrics, 2-day retention |
| Grafana (optional) | `grafana/grafana:13.0.16` | provisioned dashboard, anonymous read-only |
| Argos services | `argos-pipeline:local` | built from `backend/Dockerfile --target pipeline` |

## 2. Start and stop

```bash
cd deploy/compose
cp .env.example .env              # then replace both passwords (the file is git-ignored)
docker compose up -d --build --wait     # builds once, runs init, waits for every health check
docker compose ps                       # every service "healthy"; init "exited (0)"
docker compose --profile dashboard up -d grafana    # optional dashboard on :3000

docker compose stop                     # stop, keep containers and data
docker compose down                     # remove containers, keep the data volumes
docker compose down -v                  # remove everything, including all data
```

`up --wait` brings services up in dependency order:

1. PostgreSQL, Kafka and Neo4j start and become healthy.
2. `init` runs once. It applies the Alembic migrations, creates the Kafka topics with explicit
   settings, and creates the Neo4j constraints and indexes. It is idempotent and safe to rerun
   (`docker compose run --rm init`).
3. `ingestion`, `detection`, `investigation` and `api` start only after `init` exits 0.

Each worker reports healthy once `/readyz` answers 200. That means PostgreSQL and Kafka (and,
for investigation and the API, Neo4j) are reachable and the worker is not backing off.

**Ports.** All of these bind to 127.0.0.1 only:

| Service | Address |
| --- | --- |
| API | `:${ARGOS_API_PORT:-8000}` |
| Jaeger UI | `:16686` |
| Prometheus | `:9090` |
| Grafana | `:3000` |
| PostgreSQL | `:55432` |
| Kafka (host listener) | `:29092` |
| Neo4j | `:57474` (HTTP), `:57687` (Bolt) |

To use the UI against the stack, build or serve it with `VITE_API_URL=http://127.0.0.1:<API port>`.

**Graceful shutdown.** On SIGTERM a worker stops polling and finishes the batch in hand. The
batch's database transaction commits and its offsets are committed. The outbox relay publishes
what is already committed, and the consumer leaves its group. `stop_grace_period` is 30 s. A
worker killed harder than that loses nothing: an uncommitted batch is redelivered and an
unpublished outbox row is published on restart (§5).

## 3. Services and data flow

| Process | Consumer group | Consumes | Produces (all through its outbox) |
| --- | --- | --- | --- |
| `api` | (none) | PostgreSQL reads, Neo4j graph reads | `simulation.commands` (start), `investigation.commands` (approve, reject, create action, verify) |
| `ingestion` | `argos-ingestion` | `simulation.commands`, `actions.approved` | `events.normalized`, `actions.executed` |
| `detection` | `argos-detection` | `events.normalized` | `detections`, `incidents.updated` |
| `investigation` | `argos-investigation` | `incidents.updated`, `investigation.commands`, `actions.executed` | `actions.proposed` / `approved` / `rejected`, `investigations.updated`, `simulation.commands` (advance, for verification) |
| `investigation` (second loop) | `argos-graph-projector` | `investigations.updated` | Neo4j writes; `updates` rows for live clients |

**Request path.** An API command is written to the API's outbox and the API then waits on
`command_results`. The result is written by the service that completes the command, in the same
transaction as the command's effects. HTTP status codes map from it exactly as in-process
(404 unknown, 409 refused or stale generation, 422 invalid). If the command does not finish within `ARGOS_COMMAND_TIMEOUT_SECONDS`, the API
answers 503 with a fixed message, and the command may still complete.

**Read path.** Each request reads one REPEATABLE READ, READ ONLY PostgreSQL snapshot, so a
response never mixes two states. Graph responses come from Neo4j and carry
`consistent: false` while the projection is behind the incident's latest revision (§5.6).

**Live updates.** The API process copies new rows of PostgreSQL's `updates` table into its
in-memory feed, which `GET /api/live` streams (§6.4).

## 4. Kafka topics and ordering

`argos-service init` creates every topic. Automatic topic creation is disabled on the broker.

| Topic | Partitions | Key | Contents |
| --- | ---: | --- | --- |
| `simulation.commands` | 1 | generation ID | start, advance (`window_end`) |
| `events.normalized` | 1 | host, else user (`batch` for `batch.end`) | one normalised event, with a consecutive `sequence`; a `batch.end` closes each command's events |
| `detections` | 1 | detection ID | a detection (informational; detection state is not rebuilt from it) |
| `incidents.updated` | 1 | incident ID (`batch` for `batch.end`) | incident snapshot, the detection, the evidence horizon (`sequence`); then the batch's `batch.end` |
| `investigation.commands` | 1 | incident or action ID | approve, reject, create action, verify |
| `actions.proposed` / `approved` / `rejected` | 1 | incident ID | validated workflow facts |
| `actions.executed` | 1 | incident ID | the simulated effect, or the refusal |
| `investigations.updated` | 1 | generation ID | a graph delta (revision, operations, incident IDs) |
| `<group>.dlq` | 1 | original key | dead letters with `argos-dlq-*` diagnostic headers |

Topic settings are `min.insync.replicas=1`, `max.message.bytes=1048588` and 7-day retention.
The replication factor is 1, because one broker is all a laptop needs. The producer is idempotent,
with `acks=all` and lz4 compression. Consumers commit manually, only after the database
transaction that applied a batch has committed.

**Why one partition per topic in Phase 3.** The Phase 1–2 semantics depend on total order:

- Stateful detectors and the cross-entity correlator see events in simulator order.
- Investigation must never read evidence past a detection's horizon.
- Verification waits for "every event up to `window_end`".

One partition per topic gives that order without any coordination. Keys are already set to the
partitioning ARCHITECTURE §7 proposes (host, else user), so raising the partition count later
needs no producer change. It does need the per-entity ordering argument in ARCHITECTURE §7 and a
benchmark, and it remains an explicit later decision. Consumer parallelism is therefore one active
consumer per group in Phase 3, which bounds throughput (see the results).

**Message schema.** Every value is a JSON `Envelope` with:

- `schema_version` (1);
- a deterministic `message_id`, a UUIDv5 over generation, type and natural key;
- `message_type`, `generation_id`, `correlation_id`, `produced_by` and a typed `payload`.

Pydantic validates the envelope on both sides. An unknown version or a malformed payload is a
`SchemaError` and goes to the DLQ (§5.5). Values are capped at 1,000,000 bytes. Headers carry the
message ID, type, schema version and correlation ID, the W3C `traceparent`/`tracestate`, and
`argos-origin-ms`, the time ingestion published the source event, used for latency metrics.

## 5. Failure handling: guarantees and boundaries

Delivery is **at-least-once**. Argos does not use Kafka transactions and does not claim
exactly-once delivery. What it guarantees is **exactly-once application effects**: every
database change, outbox message, audit record and simulated action effect is applied once per
logical message, however often the message is delivered.

### 5.1 Consumers: ledger, outbox and offsets

For each batch (at most `ARGOS_MAX_BATCH`, default 500, records), a consumer:

1. opens one PostgreSQL transaction;
2. skips any message whose ID the `processed_messages` ledger already holds for its group;
3. handles the rest, which writes records, audit entries, outbox rows and `command_results`, and
   records each message in the ledger;
4. commits;
5. then commits the Kafka offsets.

A crash before step 4 leaves nothing behind, and the batch is redelivered. A crash between 4 and 5
redelivers the batch, and the ledger skips it. Because the offset never runs ahead of the
database, the database is the durable checkpoint.

### 5.2 Producers: transactional outbox

Services never produce to Kafka directly. They write outbox rows in the same transaction as
their effects. The relay then publishes rows in ID order, waits for broker acknowledgement
(`flush`), and only then marks them published:

- A crash between commit and publish leaves rows unpublished, and the next relay sends them.
- A crash between publish and marking republishes them. Consumers' ledgers drop the duplicates,
  which have the same message IDs.

A PostgreSQL advisory lock keeps one relay per service active at a time, which preserves order.

### 5.3 In-memory state and restart

Workers keep derived state in memory and rebuild it on start and after any failed batch:

- **Ingestion** owns the simulator. Its durable record is the `simulation_journal` (start,
  advances and applied actions), replayed on recovery. The replay is checked against the stored
  events: the count and the last event ID must match, otherwise the worker refuses to run
  (`RecoveryError`).
- **Detection** replays the stored events up to its checkpoint through the same directory,
  detectors and correlator. An event sequence gap is an error, because events are consecutive per
  generation.
- **Investigation** restores its records (incidents, hypotheses, actions, verifications,
  verdicts and pending reviews) and its progress (simulated clock, evidence watermark, graph
  revision and pending verification) from PostgreSQL.

### 5.4 Approval and simulated action effects

Approval is split at the process boundary. The domain refactor kept the in-process
`Investigator.approve` equal to `begin_approval` + execute + `record_execution`.

1. Investigation validates the approval (`begin_approval`), records it with its audit record and
   emits `actions.approved`.
2. Ingestion applies the action to the simulated environment once per action ID. In the same
   transaction it stores the effect, or the refusal, in `sim_action_effects`, the step in
   `simulation_journal`, and the `actions.executed` message in its outbox. If the batch does not
   commit, the in-memory change is discarded: any failed batch makes the loop rebuild the
   simulator from the journal before it continues, and a crashed process rebuilds it on start.
3. Investigation records the execution (`record_execution`) and completes the API command.

A redelivered approval command is skipped by the ledger, and a second approval of the same
action is refused by the workflow (409). A redelivered `actions.approved` is skipped by the
ingestion ledger; even a distinct message for an action that already has a stored effect
changes nothing, because its `actions.executed` is already in the outbox. The effect is therefore
both recorded once *and* survives the loss of the ingestion process: on restart the journal
re-applies it to the rebuilt simulator, so verification afterwards sees the contained
environment.

### 5.5 Retries, backoff and dead letters

- **Transient errors** (the broker, database or graph store is unreachable or times out) are
  retried indefinitely with exponential backoff and full jitter. A loop that is backing off
  reports `/readyz` 503 and increments `argos_retries_total{kind="transient"}`.
- **Other errors:** the batch is retried record by record. A record that still fails after
  `ARGOS_MAX_ATTEMPTS` (default 5) attempts is written to `dead_letters` and, through the
  outbox, to `<group>.dlq`. The diagnostics are the source topic, partition and offset, the
  message ID and type, the error type, an error detail bounded to 500 characters, the attempt
  count and the original value; the topic copy carries them in `argos-dlq-*` headers. Its offset
  is then committed, so one poison message never blocks a partition. The error detail is kept
  for operators in PostgreSQL and the DLQ only: logs record the error type, and API clients
  only ever receive fixed messages.
- **Inspecting dead letters:**

  ```sql
  SELECT consumer_group, topic, "partition", "offset", error_type, error_detail, attempts
  FROM dead_letters ORDER BY id
  ```

  Correct the cause, then republish the stored value to the source topic. The ledger guarantees
  a message that did succeed is not applied twice.

### 5.6 PostgreSQL and Neo4j consistency

PostgreSQL is the system of record and Neo4j a projection. Investigation writes each graph change
as a numbered delta to `graph_deltas` in the same transaction as the records it describes. It
then emits the delta on `investigations.updated`. The projector, in its own consumer group,
applies each revision in one Neo4j transaction that also advances the graph's
`ProjectionCursor`, so a redelivered revision is a no-op.

- **Neo4j unavailable:** investigation carries on, and only the graph lags. The projector backs
  off, and the API returns `consistent: false` (or 503 if Neo4j cannot be read at all). The UI
  then shows "Evidence graph catching up" and refetches when the projector announces progress
  (the `graph` live update).
- **Neo4j behind or wiped:** when a delta arrives above `cursor + 1`, the projector first
  replays the missing revisions from `graph_deltas`.
- **Full rebuild:**

  ```bash
  docker compose exec investigation argos-service rebuild-graph [--generation ID]
  ```

  This drops the generation's graph, replays every delta, and reports the time taken and
  whether the rebuilt graph's digest equals the digest of the delta log.

### 5.7 Database migrations

Migrations live in `argos_storage/migrations`. Revision `0001` creates the schema. Commands:

```bash
docker compose run --rm init                                  # migrate + topics + graph schema
docker compose exec api python -m argos_storage.migrate current
ARGOS_DATABASE_URL=... uv run python -m argos_storage.migrate upgrade   # from the host
```

`tests/storage/test_migrations.py` checks that the migrated schema equals the SQLAlchemy models,
an empty Alembic autogenerate diff on SQLite and PostgreSQL. A new migration needs a new revision
file, never an edit to `0001`.

`audit_records` is append-only in PostgreSQL: a trigger refuses UPDATE and DELETE, except the
cascade when a whole generation is removed. Each record carries the previous record's hash.
`argos-service audit-verify` recomputes the chain.

### 5.8 What is not guaranteed

- **No exactly-once Kafka delivery,** and no Kafka transactions. Duplicates are expected and
  absorbed.
- **Single broker and single database:** no replication. Losing the PostgreSQL volume loses the
  record; losing the Kafka volume loses unconsumed messages (PostgreSQL still holds every
  committed fact and outbox row).
- **One partition per topic:** no consumer parallelism within a group.
- **Live updates are hints:** a client that cannot reach the stream still gets correct data
  from the normal endpoints; it just does not refresh by itself.
- **Command timeouts:** a 503 after `ARGOS_COMMAND_TIMEOUT_SECONDS` does not cancel the command.
- **Not measured here:** broker failover, disk-full and network-partition behaviour, and
  long-duration soak.

## 6. Observability walkthrough

### 6.1 Logs

Every process writes one JSON object per line to stdout (`docker compose logs -f detection`).
Each line has `ts`, `level`, `logger`, `message`, `service`, and `trace_id`, `span_id` and
`correlation_id` when they are set, plus structured fields such as `topic`, `generation_id`,
`error_type` and `attempt`.

Passwords in URLs and anything that looks like an API key are redacted. Exceptions are logged by
type, never by message. Event content appears only at DEBUG. No held-out evaluation data is ever
loaded by the services, which read only bundled scenario specs and what the API is sent.

### 6.2 Traces

1. Run a simulation through the API:

   ```bash
   curl -X POST localhost:$ARGOS_API_PORT/api/simulations -H 'content-type: application/json' \
     -d '{"scenario_id":"brute_force_c2","seed":7}'
   ```

2. Open Jaeger at <http://127.0.0.1:16686> and search service `argos-api`, operation
   `HTTP POST /api/simulations`. The trace continues across Kafka: the W3C context travels in the
   message headers, and each consumer starts its span as a child. The trace runs through
   `ingestion process simulation.start`, one `detection process event.normalized` span per event,
   and `investigation process incident.updated` for the events that produced a detection.
3. The same from the command line, with each hop's topic, partition, offset and message ID:

   ```bash
   cd backend && uv run python scripts/trace_walkthrough.py
   ```

   The recorded output is in [evaluation/phase3/](evaluation/phase3/README.md).

Sampling is `ARGOS_TRACE_SAMPLE_RATIO` (default 1.0, parent-based). Jaeger keeps traces in
memory only.

### 6.3 Metrics and dashboard

Prometheus (<http://127.0.0.1:9090>) scrapes every worker on `:9100/metrics` and the API on
`/metrics` every 5 s.

| Metric | Meaning |
| --- | --- |
| `argos_messages_processed_total{service,topic,outcome}` | throughput, with outcome `processed`, `duplicate`, `stale` or `dead_lettered` |
| `argos_batch_processing_seconds`, `argos_batch_size` | per-batch latency and size |
| `argos_consumer_lag{service,topic,partition}` | records not yet committed by the group |
| `argos_event_processed_seconds` | from an event's publication by ingestion to the commit of the detection batch that processed it (every event) |
| `argos_event_to_detection_seconds`, `argos_event_to_incident_seconds` | from the publication of an event that triggered detections to the commit of the detection, and of the incident assessment (one observation per such event, or per incident update) |
| `argos_retries_total{service,kind}`, `argos_dead_letters_total{service,topic}` | failure handling |
| `argos_outbox_backlog{service}`, `argos_outbox_published_total` | outbox health |
| `argos_graph_projection_revision` | projector progress |
| `argos_http_requests_total`, `argos_http_request_seconds` | per route template |
| `argos_live_streams`, `argos_ready` | live-update connections and readiness |

`docker compose --profile dashboard up -d grafana` serves a provisioned "Argos pipeline"
dashboard at <http://127.0.0.1:3000> with all of these, plus a Jaeger data source.

### 6.4 Health and live updates

Workers serve `/livez` (the process is alive and its loops are heartbeating) and `/readyz`
(dependencies reachable and not backing off) on `:9100`. The API serves both on its own port.
`GET /api/live` is a Server-Sent Events stream:

- It starts with `hello` (the current revision and generation), then sends one `update` event,
  with an `id:` line, per change. It sends `resync` if the client's position left the 10,000-entry
  ring or is ahead of a restarted API, plus keepalives.
- A stream ends after at most 300 s, and the browser resumes with `Last-Event-ID`.
- At most 32 streams are open per API process; beyond that the endpoint answers 503.

## 7. Verifying a stack

```bash
cd backend
# In-process vs distributed: HTTP sessions for every bundled scenario, canonical results for
# every development-split variant and, with --metrics, the Phase 2 evaluation metrics (never
# the held-out library)
uv run python scripts/compose_equivalence.py --target stack --metrics --api http://127.0.0.1:$ARGOS_API_PORT \
  --database-url "postgresql+psycopg://argos:$ARGOS_POSTGRES_PASSWORD@127.0.0.1:55432/argos" --seeds 1-3
# SIGKILL a service mid-run, restart it, compare with in-process
uv run python scripts/pipeline_benchmark.py recovery --kill detection --scale 16 --database-url ...
```

These start simulations on the stack. The integration tests use their own databases and topics
(see `tests/integration/conftest.py`):

```bash
ARGOS_TEST_DATABASE_URL=postgresql+psycopg://argos:...@127.0.0.1:55432/argos_test \
ARGOS_TEST_KAFKA_BOOTSTRAP=127.0.0.1:29092 ARGOS_TEST_NEO4J_URI=bolt://127.0.0.1:57687 \
ARGOS_TEST_NEO4J_PASSWORD=... uv run pytest -m integration
```

Create `argos_test` first (`docker compose exec postgres psql -U argos -d argos -c 'CREATE
DATABASE argos_test'`); each test then creates and drops its own database next to it.

## 8. Security, and local versus production

This stack is for local development and evaluation. It is not hardened for production.

- **Network:** every published port binds to 127.0.0.1. Inside the Compose network, traffic is
  plaintext (Kafka PLAINTEXT, PostgreSQL without TLS, Neo4j Bolt without TLS). Production needs
  TLS, Kafka SASL and ACLs, and network policy.
- **Credentials:** two passwords in a git-ignored `.env`, delivered to containers as Compose
  secrets (files under `/run/secrets`, read through `*_FILE` variables). They do not appear in
  `docker inspect` environment output. Production needs a secret manager and rotation.
  The PostgreSQL user is the image's superuser; production needs separate migration and runtime
  roles with least privilege.
- **Containers:** the Argos images run as the non-root `argos` user. Images contain only explicit
  source copies (the smoke test checks for secrets, caches and tests). Third-party images run with
  their defaults.
- **API:** no authentication. The approver name is self-declared, as in Phase 1. The UI's
  "simulated" labelling and the simulated-only response are unchanged: nothing acts on real
  systems.
- **Durability and scale:** a single broker and a single database, without replication, backups,
  point-in-time recovery or high availability. Topics have one partition. Jaeger keeps traces in
  memory. Grafana is anonymous read-only. None of the measured numbers is a production capacity
  claim (see the results' limitations).
