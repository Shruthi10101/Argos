"""Latency metrics measure from ingestion's publication of the source event.

Regression: the origin timestamp header was dropped when a message was written to the outbox,
so investigation never observed ``argos_event_to_incident_seconds`` (the Phase 3 benchmark
recorded zero observations)."""

from __future__ import annotations

from argos_ingestion.scenario import load_scenario
from argos_messaging.envelope import HEADER_ORIGIN, Topic
from argos_observability import metrics as m
from argos_pipeline.local import LocalCluster
from argos_storage import repositories as repo
from argos_storage import schema as t
from argos_storage.database import Database
from prometheus_client import Histogram
from sqlalchemy import select

SCENARIO = "brute_force_c2"


def _count(histogram: Histogram) -> float:
    return next(s.value for s in list(histogram.collect())[0].samples if s.name.endswith("_count"))


def test_incident_updates_carry_the_origin_and_investigation_observes_it(
    cluster: LocalCluster, db: Database
) -> None:
    before = (
        _count(m.EVENT_TO_DETECTION),
        _count(m.EVENT_TO_INCIDENT),
        _count(m.EVENT_PROCESSED),
    )
    spec = load_scenario(SCENARIO)
    result = cluster.client.start(spec, spec.default_seed, generation_id="latency-1")
    assert result.status == "ok"

    with db.snapshot() as conn:
        rows = conn.execute(
            select(t.outbox.c.headers).where(t.outbox.c.topic == Topic.INCIDENTS_UPDATED.value)
        ).all()
        detections = len(repo.detections(conn, "latency-1"))
        events = repo.event_count(conn, "latency-1")
    updates = [r.headers for r in rows if r.headers.get("argos-message-type") != "batch.end"]
    assert updates, "the scenario produces incident updates"
    assert all(h.get(HEADER_ORIGIN, "").isdigit() for h in updates)

    assert _count(m.EVENT_PROCESSED) - before[2] == events
    assert _count(m.EVENT_TO_DETECTION) > before[0]
    # One observation per incident update (one per detection emission).
    assert _count(m.EVENT_TO_INCIDENT) - before[1] == len(updates) >= detections


def test_a_malformed_origin_header_is_ignored_not_fatal() -> None:
    from argos_pipeline.runtime import OutboxWriter

    assert OutboxWriter(None, "detection", "12abc").origin_ms is None  # type: ignore[arg-type]
    assert OutboxWriter(None, "detection", "1" * 40).origin_ms is None  # type: ignore[arg-type]
    assert OutboxWriter(None, "detection", "1700000000000").origin_ms == "1700000000000"  # type: ignore[arg-type]
