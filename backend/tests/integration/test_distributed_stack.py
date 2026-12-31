"""The full pipeline over real PostgreSQL, Kafka and Neo4j equals the in-process pipeline.

The same components as tests/pipeline (workers, consumer loops with their ledger, outbox relays,
graph projector, distributed API platform) with the real adapters: ``KafkaBroker`` (here
namespaced per test), PostgreSQL migrated by Alembic, and ``Neo4jGraphStore``. Process-level
faults (a container killed with SIGKILL, Kafka paused, Neo4j stopped) are exercised against the
Compose stack by scripts/compose_faults.py; here faults are injected at the same code points
as the offline suite, but every byte crosses a real broker and real databases.
"""

from __future__ import annotations

import time
import uuid
from collections.abc import Sequence
from typing import Any

import pytest
from argos_api.platform import Platform
from argos_ingestion.scenario import list_scenarios, load_scenario
from argos_messaging.envelope import Topic
from argos_pipeline.equivalence import api_snapshot, scripted_session
from argos_pipeline.graphsync import digest, rebuild
from argos_pipeline.local import LocalCluster
from argos_pipeline.runtime import SimulatedCrash
from argos_storage import repositories as repo
from argos_storage import schema as t
from argos_storage.neo4j_graph import Neo4jGraphStore
from fastapi.testclient import TestClient
from neo4j.exceptions import ServiceUnavailable
from sqlalchemy import func, select

from tests.integration.conftest import Stack
from tests.pipeline.conftest import app_for, generation_counter, http

SCENARIO = "brute_force_c2"
SEED = load_scenario(SCENARIO).default_seed


def cluster_on(stack: Stack, **kwargs: Any) -> LocalCluster:
    kwargs.setdefault("graph_for", lambda gid: Neo4jGraphStore(stack.driver, gid))
    return LocalCluster(
        stack.db,
        broker=stack.broker,
        generation_ids=stack.generation_ids(),
        poll_timeout=0.05,
        timeout=120.0,
        **kwargs,
    )


def reference(scenario_id: str = SCENARIO, seed: int = SEED) -> tuple[list[Any], Platform]:
    platform = Platform(generation_ids=generation_counter("ref"))
    return scripted_session(*http(TestClient(app_for(platform))), scenario_id, seed), platform


def counts(stack: Stack) -> dict[str, int]:
    with stack.db.transaction() as conn:
        return {
            name: int(conn.execute(select(func.count()).select_from(table)).scalar_one())
            for name, table in (
                ("events", t.events),
                ("detections", t.detections),
                ("incidents", t.incidents),
                ("actions", t.actions),
                ("audit", t.audit_records),
                ("effects", t.sim_action_effects),
                ("journal", t.simulation_journal),
            )
        }


def redeliver(stack: Stack, topics: Sequence[str]) -> int:
    """Read every record of ``topics`` back from Kafka and produce it again, unchanged."""
    reader = stack.kafka.consumer(
        f"{stack.namespace}redeliver-{uuid.uuid4().hex[:6]}",
        [stack.broker.topic(name) for name in topics],
        "redeliver",
    )
    producer = stack.kafka.producer("redeliver")
    total, idle = 0, 0
    deadline = time.monotonic() + 60
    while idle < 3 and time.monotonic() < deadline:
        batch = reader.poll_batch(500, 1.0)
        idle = idle + 1 if not batch else 0
        for record in batch:
            producer.produce(record.topic, record.key, record.value, record.headers)
        total += len(batch)
    producer.flush(30)
    reader.close()
    producer.close()
    return total


@pytest.mark.parametrize("scenario_id", list_scenarios())
def test_session_over_kafka_postgres_and_neo4j_equals_in_process(
    stack: Stack, scenario_id: str
) -> None:
    seed = load_scenario(scenario_id).default_seed
    expected, platform = reference(scenario_id, seed)
    cluster = cluster_on(stack)
    actual = scripted_session(*http(TestClient(app_for(cluster.platform))), scenario_id, seed)
    assert [s["step"] for s in actual] == [s["step"] for s in expected]
    for want, got in zip(expected, actual, strict=True):
        assert got == want, want["step"]
    gid = cluster.platform.generation_id
    assert gid is not None
    graph = Neo4jGraphStore(stack.driver, gid)
    assert digest(graph.nodes(), graph.edges()) == digest(
        platform.graph.nodes(), platform.graph.edges()
    )


@pytest.mark.parametrize(
    ("component", "point"),
    [
        ("ingestion", "after_handle"),
        ("detection", "before_db_commit"),
        ("detection", "after_db_commit"),
        ("investigation", "before_db_commit"),
        ("investigation", "after_db_commit"),
        ("relay:ingestion", "after_produce"),
    ],
)
def test_crash_and_restart_over_real_infrastructure(
    stack: Stack, component: str, point: str
) -> None:
    """A component dies at ``point`` while the scenario runs; its replacement recovers from
    PostgreSQL and the committed Kafka offset. Nothing is lost or applied twice."""
    cluster = cluster_on(stack, max_batch=50)
    fired = [False]

    def fault(where: str) -> None:
        if where == point and not fired[0]:
            fired[0] = True
            raise SimulatedCrash(f"{component} killed at {point}")

    cluster.faults[component] = fault
    command_id = uuid.uuid4().hex
    with pytest.raises(SimulatedCrash):
        cluster.client.start(
            load_scenario(SCENARIO),
            SEED,
            generation_id=f"{stack.generation_prefix}-c",
            command_id=command_id,
        )
    del cluster.faults[component]
    cluster.restart(component)
    assert cluster.client.wait(command_id).status == "ok"
    get, _ = http(TestClient(app_for(cluster.platform)))
    platform = Platform(generation_ids=generation_counter("ref"))
    ref_get, ref_post = http(TestClient(app_for(platform)))
    assert ref_post("/api/simulations", {"scenario_id": SCENARIO, "seed": SEED})[0] == 201
    assert api_snapshot(get) == api_snapshot(ref_get)


def test_redelivering_every_topic_changes_nothing(stack: Stack) -> None:
    """At-least-once delivery: Kafka hands every record of every topic over a second time."""
    expected, _ = reference()
    cluster = cluster_on(stack)
    get, post = http(TestClient(app_for(cluster.platform)))
    assert scripted_session(get, post, SCENARIO, SEED) == expected
    before, before_counts = api_snapshot(get), counts(stack)
    redelivered = redeliver(stack, [topic.value for topic in Topic])
    assert redelivered > 0
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:  # until every group has consumed the duplicates
        cluster.pump()
        lags = [sum(loop.consumer.lag().values()) for loop in cluster.loops.values()]
        if not any(lags):
            break
    assert sum(loop.stats.duplicates for loop in cluster.loops.values()) > 0
    assert api_snapshot(get) == before
    assert counts(stack) == before_counts


def test_redelivered_approval_executes_the_simulated_action_once(stack: Stack) -> None:
    cluster = cluster_on(stack)
    get, post = http(TestClient(app_for(cluster.platform)))
    run = post("/api/simulations", {"scenario_id": SCENARIO, "seed": SEED})[1]
    incident = get("/api/incidents")[1][0]["incident_id"]
    action = get(f"/api/incidents/{incident}")[1]["actions"][0]
    body = {"approver": "analyst", "reason": "", "generation_id": run["generation_id"]}
    status, approved = post(f"/api/actions/{action['action_id']}/approve", body)
    assert status == 200 and approved["status"] == "executed"
    assert redeliver(stack, [Topic.INVESTIGATION_COMMANDS.value, Topic.ACTIONS_APPROVED.value]) > 0
    for _ in range(20):
        cluster.pump()
    assert post(f"/api/actions/{action['action_id']}/approve", body)[0] == 409
    with stack.db.transaction() as conn:
        gid = run["generation_id"]
        applied = [s for s in repo.journal(conn, gid) if s[1] == "apply_action"]
        executed = [
            r
            for r in repo.audit(conn, gid)
            if r.subject_id == action["action_id"] and r.after == "executed"
        ]
        assert len(applied) == 1 and len(executed) == 1
        assert len(repo.action_effects(conn, gid)) == 1
        assert repo.verify_audit_chain(conn, gid)


class FlakyGraph:
    """Neo4j that refuses the next ``failures`` writes the way an unreachable server does."""

    def __init__(self, inner: Neo4jGraphStore, failures: int) -> None:
        self.inner = inner
        self.failures = failures

    def apply_delta(self, revision: int, ops: Sequence[dict[str, Any]]) -> bool:
        if self.failures > 0:
            self.failures -= 1
            raise ServiceUnavailable("injected: Neo4j unreachable")
        return self.inner.apply_delta(revision, ops)

    def __getattr__(self, name: str) -> Any:
        return getattr(self.inner, name)


def test_temporary_graph_store_failure_then_rebuild_from_postgres(stack: Stack) -> None:
    """Neo4j fails transiently: the projector backs off and catches up, investigation is never
    blocked. Then the graph is wiped and rebuilt from the PostgreSQL delta log, and both match
    the in-process evidence graph."""
    expected, platform = reference()
    flaky: dict[str, FlakyGraph] = {}

    def graph_for(gid: str) -> Any:
        return flaky.setdefault(gid, FlakyGraph(Neo4jGraphStore(stack.driver, gid), 3))

    cluster = cluster_on(stack, graph_for=graph_for)
    get, post = http(TestClient(app_for(cluster.platform)))
    assert scripted_session(get, post, SCENARIO, SEED) == expected
    assert cluster.loops["graph-projector"].stats.transient_retries >= 3
    gid = cluster.platform.generation_id
    assert gid is not None
    store = Neo4jGraphStore(stack.driver, gid)
    want = digest(platform.graph.nodes(), platform.graph.edges())
    assert digest(store.nodes(), store.edges()) == want
    for incident in get("/api/incidents")[1]:
        assert get(f"/api/incidents/{incident['incident_id']}/graph")[1]["consistent"] is True

    store.drop()
    assert store.nodes() == [] and store.cursor() == 0
    with stack.db.transaction() as conn:
        deltas = repo.graph_deltas(conn, gid)
    assert rebuild(store, deltas) == len(deltas)
    assert digest(store.nodes(), store.edges()) == want
    assert rebuild(store, deltas) == len(deltas)  # repeatable: drop and replay again
    assert digest(store.nodes(), store.edges()) == want
    assert all(not store.apply_delta(r, ops) for r, ops in deltas)  # replays are no-ops
