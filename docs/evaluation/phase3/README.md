# Phase 3: distributed equivalence and benchmarks

Every number on this page comes from a JSON file in this directory, written by the command shown
next to it. All runs were on one laptop and used only synthetic data: the development split and a
scaled version of one bundled scenario. They are local measurements of a single-broker,
single-database development stack, **not evidence of production capacity or scale**. The private
held-out library was not opened.

## Environment

| | |
| --- | --- |
| Hardware | MacBook Air (`MacBookAir10,1`), Apple M1 (4 performance and 4 efficiency cores), 16 GiB |
| OS | macOS 15.6.1 (24G90) |
| Docker | Docker Desktop engine 29.10.2 (arm64), Compose 5.8.1; VM with 8 CPUs and 8,319,696,896 bytes |
| Images | `apache/kafka:4.3.2`, `postgres:17.12`, `neo4j:5.26.35-community`, `jaegertracing/jaeger:2.23.0`, `prom/prometheus:v3.17.0`; Argos services on `python:3.13-slim` |
| Container limits | kafka 1.5 CPU / 1 GiB; postgres 1 CPU / 512 MiB; neo4j 1 CPU / 1,280 MiB; jaeger and prometheus 0.5 CPU / 512 and 384 MiB; ingestion, detection and api 1 CPU / 512 MiB each; investigation 1 CPU / 768 MiB (recorded in each `benchmark-stack.json`) |
| Host-side scripts | Python 3.13.18 (uv) |
| Topology | one Kafka broker (KRaft), one partition per topic, one active consumer per group (docs/OPERATIONS.md §4) |

## 1. Equivalence with the in-process pipeline

`backend/scripts/compose_equivalence.py` compares the distributed pipeline with the unchanged
in-process `Platform` (docs/EVALUATION.md §9.7). There are three checks:

- **HTTP:** every bundled scenario's scripted API session (run, analyst action, rejection,
  approvals, verification and refused commands), response by response.
- **Canonical:** events, detections, incidents, verdicts, hypotheses and proposals, for every
  development variant.
- **Metrics:** the Phase 2 harness's own observation records for the detection window and for
  every scripted approve-then-verify response path. Each run's scores and the overall metric
  section must match.

| Target | Check | Seeds | Equal | File |
| --- | --- | --- | --- | --- |
| local (all components in one process, SQLite) | HTTP sessions | 1–10 | **30 / 30** | `equivalence-local-http.json` |
| local | canonical results | manifest's 20 | **600 / 600** | `equivalence-local-canonical-metrics.json` |
| local | evaluation metrics, per run | manifest's 20 | **600 / 600** | same |
| local | overall metric section equals in-process | manifest's 20 | **yes** | same |
| local | overall section equals the committed Phase 2 baseline (`docs/evaluation/development/result.json`) | manifest's 20 | **yes** | same |
| Compose stack (Kafka, PostgreSQL, Neo4j) | HTTP sessions | 1–3 | **9 / 9** | `equivalence-stack-http-canonical-metrics.json` |
| Compose stack | canonical results | 1–3 | **90 / 90** | same |
| Compose stack | evaluation metrics, per run, and the overall section | 1–3 | **90 / 90**, overall equal | same |

```bash
cd backend
uv run python scripts/compose_equivalence.py --target local --skip-canonical --seeds 1-10 --out ../docs/evaluation/phase3
uv run python scripts/compose_equivalence.py --target local --skip-http --metrics --out ../docs/evaluation/phase3
uv run python scripts/compose_equivalence.py --target stack --metrics --seeds 1-3 --out ../docs/evaluation/phase3 \
  --api http://127.0.0.1:8011 --database-url postgresql+psycopg://argos:PASSWORD@127.0.0.1:55432/argos
```

**Provenance.**

- The local HTTP file records `7abde8a`; the other two record `c2d56bf`. Their code is
  identical: `git diff 7abde8a c2d56bf -- backend deploy frontend` is empty, and the commits
  between them change only docs and CI.
- Their `dirty: true` flag covers uncommitted documentation and this directory's result files.
  Later reports list the dirty paths instead.
- The checks predate `bb9847f`, which changed only latency-metric recording, not results. At
  that commit, the real-infrastructure integration suite again compared every bundled scenario's
  session, including the Neo4j graph digest, with the in-process pipeline (section 5).
- The stack HTTP check first reported 3/9. All six differences were graph reads taken before the
  projection caught up (empty graph, `consistent: false`). The check now waits for
  `consistent: true`, and the recorded rows note how many reads had to wait (9 reads in total, at most 1.91 s).

## 2. Throughput

Workload (`backend/scripts/pipeline_benchmark.py`): the bundled `brute_force_c2` scenario, seed 7,
with its duration multiplied by the scale and every rate unchanged. That means more background
logins and connections, and still one attack: 3 detections and 1 incident at every scale.

**One run is one burst:** a single command generates the whole simulation, which then flows
through every stage. Three runs per scale, median, with the minimum and maximum. All files
record commit `6f69569` with no uncommitted paths.

| Mode | ×4 (1,060 events) | ×16 (4,260) | ×64 (17,311) |
| --- | --- | --- | --- |
| in-process `Platform` (`benchmark-inprocess.json`) | 14,708 ev/s (5,874–15,409) | 15,996 (15,897–15,997) | 14,380 (13,509–15,091) |
| local distributed, one process (`benchmark-local.json`) | 939 ev/s (825–1,008) | 956 (933–1,008) | 961 (948–974) |
| Compose stack (`benchmark-stack.json`) | 163 ev/s (157–254) | 304 (294–310) | 318 (309–322) |

```bash
uv run python scripts/pipeline_benchmark.py inprocess --scales 4,16,64 --repeat 3 --out ../docs/evaluation/phase3
uv run python scripts/pipeline_benchmark.py local --scales 4,16,64 --repeat 3 --out ../docs/evaluation/phase3
uv run python scripts/pipeline_benchmark.py stack --scales 4,16,64 --repeat 3 --out ../docs/evaluation/phase3 --database-url ...
```

**What the modes measure:**

- **In-process** is the Phase 1 pipeline: in-memory adapters, no serialisation.
- **Local** runs the distributed components on one thread with an in-memory broker and SQLite.
  It measures the per-message overhead of envelopes, the ledger, the outbox and per-batch
  transactions, with no concurrency.
- **Stack** adds Kafka, PostgreSQL, Neo4j and container boundaries. It runs one consumer per
  stage, and stages run concurrently.
- **Warm-up:** the first ×4 runs include warm-up. The slowest in-process run is the first in its
  process.

**Where the time goes:** during the ×64 stack runs, detection and ingestion peaked at 90–102 % of
one CPU, the most their limits allow (table below). This suggests the single-consumer stages are
the bottleneck. It was not profiled further.

## 3. Latency

All latencies are from Prometheus histograms in the services. They run from the moment ingestion
published the source event to Kafka (the record timestamp, carried in `argos-origin-ms`) until
the commit of:

- **event processed:** the detection service's batch that contained the event (every event);
- **event → detection:** the detection the event triggered (only events that triggered one);
- **event → incident:** the investigation batch that assessed the resulting incident update.

Quantiles are interpolated within histogram buckets, as Prometheus' `histogram_quantile` does.
Each figure below is the median of the three runs' values, with the bucket that contains it.

**These are burst latencies.** All of a run's events are published within seconds, and the
pipeline drains them at the throughput above. So a late event's latency is mostly queueing
behind the events published before it, and it grows with the burst size. Latency under a
sustained arrival rate below capacity is **not measured**.

| Stack (`benchmark-stack.json`) | ×4 | ×16 | ×64 |
| --- | --- | --- | --- |
| event processed: p50 / p95 / p99 (s), n = events | 2.06 / 3.12 / 3.82 (n = 1,060) | 5.33 / 10.90 / 14.18 (n = 4,260) | 20.39 / 42.30 / 44.46 (n = 17,311) |
| event → detection p50 (s) | 1.75 [1.5–2.0] | 1.25 [1.0–1.5] | 1.25 [1.0–1.5] |
| event → incident p50 (s) | 2.5 [2.0–3.0] | 1.75 [1.5–2.0] | 1.75 [1.5–2.0] |

| Local (`benchmark-local.json`) | ×4 | ×16 | ×64 |
| --- | --- | --- | --- |
| event processed: p50 / p95 / p99 (s) | 0.76 / 0.98 / 1.00 | 1.82 / 3.18 / 3.84 | 6.90 / 14.00 / 14.80 |
| event → detection p50 (s) | 0.35 [0.3–0.4] | 0.45 [0.4–0.5] | 0.63 [0.5–0.75] |
| event → incident p50 (s) | 0.88 [0.75–1.0] | 0.88 [0.75–1.0] | 1.25 [1.0–1.5] |

**Small samples for detections and incidents.** Event → detection and event → incident have
**3 observations per run**, one per detection, because the workload contains one attack. Their
p95 and p99 are recorded in the files, but they say nothing beyond the p50 and are not reported
here. At every scale the detections fire at event sequences 109, 117 and 161, from the
stored `detections.trigger_sequence`. Those events sit early in the burst, so these latencies
stay flat as the burst grows.

The in-process pipeline has no publication step, so it has no comparable latency. Its run time
is the whole pipeline: 0.07 s, 0.27 s and 1.20 s at ×4, ×16 and ×64.

## 4. Resources

**Stack**, peak per container across the three ×64 runs. Sampled once a second with
`docker stats`, so short spikes can be missed. 100 % CPU means one CPU.

| Container | Peak CPU | Peak memory |
| --- | ---: | ---: |
| kafka | 152 % | 708 MiB |
| neo4j | 72 % | 761 MiB |
| postgres | 78 % | 291 MiB |
| ingestion | 102 % | 200 MiB |
| investigation | 64 % | 186 MiB |
| detection | 96 % | 120 MiB |
| api | 51 % | 132 MiB |
| jaeger | 10 % | 112 MiB |
| prometheus | 1 % | 60 MiB |

**In-process and local**, peak resident memory of the benchmark process (`ru_maxrss`):

| Mode | ×4 | ×16 | ×64 |
| --- | ---: | ---: | ---: |
| in-process | 54 MB | 66 MB | 121 MB |
| local | 87 MB | 112 MB | 203 MB |

The peak never decreases within a process, and the scales run in increasing order. CPU time is
in the files.

## 5. Recovery

`pipeline_benchmark.py recovery --scale 64 --kill SERVICE` starts a ×64 run. After about 3.2 s
it kills one service container with SIGKILL, waits 5 s, and runs `docker compose start`. It then
waits for the run to complete and compares the results with an in-process run of the same
workload. For comparison, an uninterrupted ×64 run takes 54.4 s (median, section 2).

| Killed | Kill to start (s) | Start to healthy (s) | Start to run complete (s) | Run total (s) | Equal to in-process | File |
| --- | ---: | ---: | ---: | ---: | --- | --- |
| detection | 8.55 | 5.52 | 50.76 | 62.49 | **yes** | `benchmark-recovery-detection.json` |
| investigation | 7.97 | 5.51 | 46.65 | 57.89 | **yes** | `benchmark-recovery-investigation.json` |
| ingestion | 7.42 | 5.97 | 59.87 | 70.53 | **yes** | `benchmark-recovery-ingestion.json` |

"Kill to start" is the 5 s wait plus the duration of `docker compose start`. After a restart
the service rebuilds its in-memory state from PostgreSQL and resumes from its committed Kafka
offset:

- detection replays the stored events;
- investigation restores its records;
- ingestion replays the simulator journal.

"Equal to in-process" compares the same canonical results as section 1, so the killed runs show
no lost and no duplicated events, detections, incidents, verdicts or actions.

**Fault injection in the test suites** (not timed):

- `backend/tests/pipeline/test_recovery.py`, in process: crashes at every fault point (after
  handling, before and after the database commit, before the offset commit, and after the relay
  publishes), full redelivery, approval redelivery, broker outage, graph-store failure and graph
  rebuild.
- `backend/tests/integration`, against Kafka, PostgreSQL and Neo4j: the real-infrastructure
  versions.

At `6f69569`, against the Compose infrastructure,
`pytest -m integration tests/storage tests/messaging tests/integration` gave 31 passed in 464 s.

## 6. Replay and reconstruction

`pipeline_benchmark.py replay` rebuilt each part of the latest ×64 run's state from PostgreSQL
(`benchmark-replay.json`, 17,311 events):

| Rebuild | Seconds | Check |
| --- | ---: | --- |
| detection state (replay the stored events through fresh detectors and correlator) | 1.60 | checkpoint position reached |
| investigation state (restore records and progress) | 0.84 | — |
| evidence graph in memory, from `graph_deltas` | 0.0007 | digest equals the delta log |
| Neo4j: `argos-service rebuild-graph` (drop the generation's graph, replay its deltas) | 1.37 | 39 nodes, 139 edges, SHA-256 `8198a129…` equal before and after |

**The graph is small.** The workload has one incident, so its graph is one delta of 39 nodes and
139 edges. These timings do not indicate how long a large graph takes to rebuild. That is not
measured.

## 7. Tracing

`trace.json` comes from `uv run python scripts/trace_walkthrough.py --out ../docs/evaluation/phase3/trace.json`,
run after one `POST /api/simulations`. It shows trace `bc9df633…`: 308 spans across `argos-api`,
`argos-ingestion`, `argos-detection` and `argos-investigation`. The chain is:

1. the HTTP request;
2. `simulation.start`, consumed from `simulation.commands`;
3. an event consumed from `events.normalized`;
4. the incident update consumed from `incidents.updated`.

Each hop records its topic, partition, offset and message ID. The walkthrough is in
docs/OPERATIONS.md §6.2.

## Limitations

- One machine, one run of each configuration (three repetitions per scale). There is no
  variance analysis beyond the minimum and maximum.
- Synthetic data only. The LANL subset was **not** used for throughput testing: Phase 3 has no
  path for ingesting external events into the distributed pipeline, because the simulator is
  its only source. Adding one is out of scope.
- Burst workloads only. Not measured:
  - steady-state latency;
  - throughput with more than one partition or consumer;
  - broker or database failover;
  - long-duration soak;
  - large-graph rebuild.
- Docker Desktop runs containers in a Linux VM on macOS. Its file-system and network overheads
  are part of every stack figure.
