"""Prometheus metrics shared by the services.

Names follow Prometheus conventions (``_total`` counters, ``_seconds`` histograms). Labels are
low-cardinality: service, topic, partition, outcome. Never label by event, incident or user ID.
"""

from __future__ import annotations

from prometheus_client import CollectorRegistry, Counter, Gauge, Histogram

REGISTRY = CollectorRegistry(auto_describe=True)

# Fine enough for the benchmark's histogram-interpolated p50/p95/p99 to be informative
# (scripts/pipeline_benchmark.py reports the bucket bounds with each quantile).
_LATENCY_BUCKETS = (
    0.001,
    0.0025,
    0.005,
    0.01,
    0.025,
    0.05,
    0.075,
    0.1,
    0.15,
    0.2,
    0.3,
    0.4,
    0.5,
    0.75,
    1,
    1.5,
    2,
    3,
    4,
    5,
    7.5,
    10,
    15,
    20,
    30,
    45,
    60,
    90,
    120,
    180,
    300,
    600,
)

MESSAGES = Counter(
    "argos_messages_processed",
    "Messages handled by a consumer, by outcome (processed, duplicate, stale, dead_lettered).",
    ["service", "topic", "outcome"],
    registry=REGISTRY,
)
BATCH_SECONDS = Histogram(
    "argos_batch_processing_seconds",
    "Wall time to process one consumed batch, including its database transaction.",
    ["service"],
    buckets=_LATENCY_BUCKETS,
    registry=REGISTRY,
)
BATCH_SIZE = Histogram(
    "argos_batch_size",
    "Records per consumed batch.",
    ["service"],
    buckets=(1, 2, 5, 10, 25, 50, 100, 250, 500, 1000),
    registry=REGISTRY,
)
CONSUMER_LAG = Gauge(
    "argos_consumer_lag",
    "Records in the partition not yet committed by the consumer group.",
    ["service", "topic", "partition"],
    registry=REGISTRY,
)
RETRIES = Counter(
    "argos_retries",
    "Retries after a failure, by kind (transient: dependency unavailable; permanent).",
    ["service", "kind"],
    registry=REGISTRY,
)
DEAD_LETTERS = Counter(
    "argos_dead_letters",
    "Messages moved to a dead-letter topic.",
    ["service", "topic"],
    registry=REGISTRY,
)
OUTBOX_PUBLISHED = Counter(
    "argos_outbox_published",
    "Outbox rows published to Kafka.",
    ["service", "topic"],
    registry=REGISTRY,
)
OUTBOX_BACKLOG = Gauge(
    "argos_outbox_backlog",
    "Outbox rows committed but not yet published.",
    ["service"],
    registry=REGISTRY,
)
EVENT_PROCESSED = Histogram(
    "argos_event_processed_seconds",
    "From an event's publication by ingestion to the commit of the detection service's batch "
    "that processed it (every event, with or without a detection).",
    buckets=_LATENCY_BUCKETS,
    registry=REGISTRY,
)
EVENT_TO_DETECTION = Histogram(
    "argos_event_to_detection_seconds",
    "From an event's publication by ingestion to the commit of the detection it triggered "
    "(one observation per event that triggered detections).",
    buckets=_LATENCY_BUCKETS,
    registry=REGISTRY,
)
EVENT_TO_INCIDENT = Histogram(
    "argos_event_to_incident_seconds",
    "From an event's publication by ingestion to the commit of the incident assessment that "
    "its detection caused.",
    buckets=_LATENCY_BUCKETS,
    registry=REGISTRY,
)
GRAPH_REVISION = Gauge(
    "argos_graph_projection_revision",
    "Last investigation revision applied to the graph store.",
    ["service"],
    registry=REGISTRY,
)
HTTP_REQUESTS = Counter(
    "argos_http_requests",
    "HTTP requests by route template, method and status.",
    ["route", "method", "status"],
    registry=REGISTRY,
)
HTTP_SECONDS = Histogram(
    "argos_http_request_seconds",
    "HTTP request latency by route template.",
    ["route", "method"],
    buckets=_LATENCY_BUCKETS,
    registry=REGISTRY,
)
LIVE_STREAMS = Gauge(
    "argos_live_streams",
    "Open live-update (SSE) connections.",
    registry=REGISTRY,
)
READY = Gauge(
    "argos_ready",
    "1 when the service reports ready (dependencies reachable, not backing off).",
    ["service"],
    registry=REGISTRY,
)
