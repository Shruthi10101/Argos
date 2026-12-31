"""Fault injection: crashes, redelivery, outages. The end state must equal the in-process run.

Each test injects a fault into the single-process cluster (real workers, loops, relays, ledger,
outbox; in-memory broker; SQLite), recovers the way a restarted container does (a new worker
rebuilt from the database, a new consumer starting from the committed offset), and then compares
the full API snapshot with the in-process pipeline for the same scenario and seed: no incident,
detection, action, verification or audit record lost or duplicated.

The same faults against Kafka, PostgreSQL and Neo4j processes are in tests/integration.
"""

from __future__ import annotations

import uuid
from collections.abc import Callable
from typing import Any

import pytest
from argos_api.platform import Platform
from argos_core.ports import GraphEdge, GraphNode, InMemoryGraphStore
from argos_ingestion.scenario import load_scenario
from argos_messaging.envelope import Topic
from argos_pipeline.equivalence import Get, Post, api_snapshot, scripted_session
from argos_pipeline.graphsync import InMemoryProjection, apply_ops, digest, rebuild
from argos_pipeline.local import LOOPS, LocalCluster
from argos_pipeline.projector import GraphProjectorWorker
from argos_pipeline.runtime import SimulatedCrash
from argos_storage import repositories as repo
from argos_storage import schema as t
from argos_storage.database import Database
from fastapi.testclient import TestClient
from sqlalchemy import func, select

from tests.pipeline.conftest import app_for, generation_counter, http

SCENARIO = "brute_force_c2"
SEED = load_scenario(SCENARIO).default_seed


def reference_session() -> list[dict[str, Any]]:
    platform = Platform(generation_ids=generation_counter("ref"))
    return scripted_session(*http(TestClient(app_for(platform))), SCENARIO, SEED)


def reference_snapshot() -> dict[str, Any]:
    platform = Platform(generation_ids=generation_counter("ref"))
    client = TestClient(app_for(platform))
    get, post = http(client)
    assert post("/api/simulations", {"scenario_id": SCENARIO, "seed": SEED})[0] == 201
    return api_snapshot(get)


def crash_once(cluster: LocalCluster, component: str, point: str, after: int = 0) -> list[int]:
    """Make ``component`` crash at ``point`` once, after ``after`` earlier hits of that point."""
    hits = [0]

    def fault(where: str) -> None:
        if where != point:
            return
        hits[0] += 1
        if hits[0] == after + 1:
            raise SimulatedCrash(f"{component} killed at {point}")

    cluster.faults[component] = fault
    return hits


def start_with_crash(cluster: LocalCluster, component: str) -> None:
    """Start the scenario; when the injected crash happens, restart that component and wait."""
    spec = load_scenario(SCENARIO)
    command_id = uuid.uuid4().hex
    with pytest.raises(SimulatedCrash):
        cluster.client.start(spec, SEED, generation_id="dist-1", command_id=command_id)
    del cluster.faults[component]
    cluster.restart(component)
    assert cluster.client.wait(command_id).status == "ok"


def distributed_snapshot(cluster: LocalCluster) -> dict[str, Any]:
    get, _ = http(TestClient(app_for(cluster.platform)))
    return api_snapshot(get)


def counts(db: Database) -> dict[str, int]:
    with db.transaction() as conn:
        return {
            name: int(conn.execute(select(func.count()).select_from(table)).scalar_one())
            for name, table in (
                ("events", t.events),
                ("detections", t.detections),
                ("incidents", t.incidents),
                ("actions", t.actions),
                ("audit", t.audit_records),
                ("effects", t.sim_action_effects),
            )
        }


# ------------------------------------------------------------------ consumer crashes


@pytest.mark.parametrize("component", ["ingestion", "detection", "investigation"])
@pytest.mark.parametrize("point", ["after_handle", "before_db_commit"])
def test_crash_before_commit_loses_and_duplicates_nothing(
    db: Database, component: str, point: str
) -> None:
    cluster = LocalCluster(db, max_batch=50)
    # after_handle fires per message, before_db_commit per batch (investigation has few).
    per_message = point == "after_handle" and component != "ingestion"
    crash_once(cluster, component, point, after=3 if per_message else 0)
    start_with_crash(cluster, component)
    assert distributed_snapshot(cluster) == reference_snapshot()


@pytest.mark.parametrize("component", ["ingestion", "detection", "investigation"])
def test_crash_after_commit_before_offset_commit_is_deduplicated(
    db: Database, component: str
) -> None:
    cluster = LocalCluster(db, max_batch=50)
    crash_once(cluster, component, "after_db_commit", after=1 if component != "ingestion" else 0)
    start_with_crash(cluster, component)
    assert cluster.loops[component].stats.duplicates > 0  # the redelivered batch was skipped
    assert distributed_snapshot(cluster) == reference_snapshot()


def test_every_service_restarted_between_commands(db: Database) -> None:
    """Investigator records, the simulator journal and detector state all recover from the
    database: a session interrupted by restarts after every step equals the in-process one."""
    cluster = LocalCluster(db, generation_ids=generation_counter("dist"))
    original = cluster.pump

    def pump_then_restart() -> int:
        moved = original()
        if moved:
            for name in LOOPS:
                cluster.restart(name)
            for relay in list(cluster.relays):
                cluster.restart(f"relay:{relay}")
        return moved

    cluster.client.pump = pump_then_restart
    actual = scripted_session(*http(TestClient(app_for(cluster.platform))), SCENARIO, SEED)
    assert actual == reference_session()


def test_consumer_catches_up_after_being_down(db: Database) -> None:
    cluster = LocalCluster(db)
    detection = cluster.loops.pop("detection")
    detection.close()
    spec = load_scenario(SCENARIO)
    command_id = uuid.uuid4().hex
    cluster.client.timeout = 0.5
    with pytest.raises(Exception, match="did not respond"):
        cluster.client.start(spec, SEED, generation_id="dist-1", command_id=command_id)
    events = len(cluster.broker.records(Topic.EVENTS_NORMALIZED.value))
    assert events > 0 and cluster.broker.committed("argos-detection", Topic.EVENTS_NORMALIZED) == 0
    cluster.loops["detection"] = cluster._loop("detection")
    cluster.client.timeout = 60
    assert cluster.client.wait(command_id).status == "ok"
    assert cluster.broker.committed("argos-detection", Topic.EVENTS_NORMALIZED) == events
    assert distributed_snapshot(cluster) == reference_snapshot()


# ------------------------------------------------------------------ outbox and redelivery


def test_crash_between_kafka_publish_and_outbox_mark_republishes_harmlessly(
    db: Database,
) -> None:
    cluster = LocalCluster(db)
    crash_once(cluster, "relay:ingestion", "after_produce")
    start_with_crash(cluster, "relay:ingestion")
    published = cluster.broker.records(Topic.EVENTS_NORMALIZED.value)
    ids = {r.headers["argos-message-id"] for r in published}
    assert len(published) > len(ids)  # the first publication was repeated in full
    assert cluster.loops["detection"].stats.duplicates == len(published) - len(ids)
    assert distributed_snapshot(cluster) == reference_snapshot()


def test_committed_but_unpublished_messages_survive_a_relay_crash(db: Database) -> None:
    """Failure between the database commit and Kafka publication: the rows stay in the outbox
    and the next relay publishes them."""
    cluster = LocalCluster(db)
    crash_once(cluster, "relay:api", "after_produce")
    command_id = uuid.uuid4().hex
    with pytest.raises(SimulatedCrash):
        cluster.client.start(
            load_scenario(SCENARIO), SEED, generation_id="g", command_id=command_id
        )
    with db.transaction() as conn:
        assert repo.outbox_backlog(conn, "api") == 1  # committed, not yet marked published
    del cluster.faults["relay:api"]
    cluster.restart("relay:api")
    assert cluster.client.wait(command_id).status == "ok"
    assert distributed_snapshot(cluster) == reference_snapshot()


def redeliver(cluster: LocalCluster, topic: str) -> int:
    """Produce every record of ``topic`` again, unchanged (same message IDs)."""
    records = cluster.broker.records(topic)
    producer = cluster.broker.producer("redeliver")
    for record in records:
        producer.produce(record.topic, record.key, record.value, record.headers)
    producer.flush(1)
    return len(records)


def test_duplicate_delivery_of_every_topic_changes_nothing(db: Database) -> None:
    cluster = LocalCluster(db, generation_ids=generation_counter("dist"))
    session = scripted_session(*http(TestClient(app_for(cluster.platform))), SCENARIO, SEED)
    before = distributed_snapshot(cluster)
    before_counts = counts(db)
    redelivered = sum(redeliver(cluster, topic.value) for topic in Topic)
    cluster.pump()
    assert redelivered > 0
    assert distributed_snapshot(cluster) == before
    assert counts(db) == before_counts
    assert session == reference_session()


def test_redelivered_approval_executes_once(db: Database) -> None:
    cluster = LocalCluster(db, generation_ids=generation_counter("dist"))
    client = TestClient(app_for(cluster.platform))
    get, post = http(client)
    run = post("/api/simulations", {"scenario_id": SCENARIO, "seed": SEED})[1]
    incident = get("/api/incidents")[1][0]["incident_id"]
    action = next(a for a in get(f"/api/incidents/{incident}")[1]["actions"])
    status, approved = post(
        f"/api/actions/{action['action_id']}/approve",
        {"approver": "analyst", "reason": "", "generation_id": run["generation_id"]},
    )
    assert status == 200 and approved["status"] == "executed"
    # Kafka redelivers both the approval command and the approved-action fact.
    redeliver(cluster, Topic.INVESTIGATION_COMMANDS.value)
    redeliver(cluster, Topic.ACTIONS_APPROVED.value)
    cluster.pump()
    # A second, distinct approval request for the same action is refused by the workflow.
    status, refused = post(
        f"/api/actions/{action['action_id']}/approve",
        {"approver": "analyst", "reason": "", "generation_id": run["generation_id"]},
    )
    assert status == 409
    with db.transaction() as conn:
        gid = run["generation_id"]
        steps = [s for s in repo.journal(conn, gid) if s[1] == "apply_action"]
        executed = [
            r
            for r in repo.audit(conn, gid)
            if r.subject_id == action["action_id"] and r.after == "executed"
        ]
        assert len(steps) == 1 and len(executed) == 1
        assert len(repo.action_effects(conn, gid)) == 1
    assert len(cluster.broker.records(Topic.ACTIONS_EXECUTED.value)) == 1


def test_action_effect_survives_an_ingestion_crash(db: Database) -> None:
    """The simulator applies the action in memory, then the process dies before commit: the
    effect is rebuilt from the journal only if it was committed, and applied exactly once.
    Verification afterwards sees the environment the in-process run sees."""
    expected = reference_session()
    cluster = LocalCluster(db, generation_ids=generation_counter("dist"))
    crash_once(cluster, "ingestion", "after_handle", after=1)  # the first action approval
    original = cluster.pump

    def pump() -> int:
        try:
            return original()
        except SimulatedCrash:
            cluster.faults.pop("ingestion", None)
            cluster.restart("ingestion")
            return original()

    cluster.client.pump = pump
    actual = scripted_session(*http(TestClient(app_for(cluster.platform))), SCENARIO, SEED)
    assert actual == expected
    with db.transaction() as conn:
        gid = repo.active_generation(conn).generation_id  # type: ignore[union-attr]
        actions = [s for s in repo.journal(conn, gid) if s[1] == "apply_action"]
        assert len(actions) == len({s[2]["action_id"] for s in actions})


# ------------------------------------------------------------------ outages


def heal_after(n: int, heal: Callable[[], None]) -> Callable[[float], None]:
    calls = [0]

    def sleep(_seconds: float) -> None:
        calls[0] += 1
        if calls[0] >= n:
            heal()

    return sleep


def test_broker_outage_is_ridden_out_with_backoff(db: Database) -> None:
    """The broker goes away while detection is mid-batch (after handling, before it commits
    offsets) and comes back after a few backoff sleeps: consumers and relays retry, nothing is
    dead-lettered, and the end state equals the in-process run."""
    cluster = LocalCluster(db)
    heal = heal_after(5, lambda: cluster.broker.set_available(True))
    for loop in cluster.loops.values():
        loop.sleep = heal
    for relay in cluster.relays.values():
        relay.sleep = heal
    cut = [False]

    def interrupt(point: str) -> None:
        if point == "after_handle" and not cut[0]:
            cut[0] = True
            cluster.broker.set_available(False)

    cluster.faults["detection"] = interrupt
    result = cluster.client.start(
        load_scenario(SCENARIO), SEED, generation_id="dist-1", command_id=uuid.uuid4().hex
    )
    assert result.status == "ok" and cut[0]
    retries = sum(loop.stats.transient_retries for loop in cluster.loops.values()) + sum(
        relay.transient_retries for relay in cluster.relays.values()
    )
    assert retries >= 1
    assert all(loop.stats.dead_lettered == 0 for loop in cluster.loops.values())
    assert distributed_snapshot(cluster) == reference_snapshot()


def test_graph_store_failure_delays_only_the_graph(db: Database) -> None:
    projection = InMemoryProjection()
    cluster = LocalCluster(
        db, graph_for=lambda gid: projection, generation_ids=generation_counter("dist")
    )
    projector = cluster.loops.pop("graph-projector")  # graph store down: projector stuck
    get, post = http(TestClient(app_for(cluster.platform)))
    assert post("/api/simulations", {"scenario_id": SCENARIO, "seed": SEED})[0] == 201
    incident = get("/api/incidents")[1][0]["incident_id"]
    stale = get(f"/api/incidents/{incident}/graph")[1]
    assert stale["consistent"] is False and stale["nodes"] == []
    # Investigation carried on: the incident is assessed and awaiting approval.
    assert get(f"/api/incidents/{incident}")[1]["incident"]["investigation_state"] == (
        "awaiting_approval"
    )
    projection.fail_next = 3  # it comes back flaky, then healthy
    cluster.loops["graph-projector"] = projector
    cluster.pump()
    assert projector.stats.transient_retries >= 3
    fresh = get(f"/api/incidents/{incident}/graph")[1]
    assert fresh["consistent"] is True
    assert api_snapshot(get) == reference_snapshot()


def test_graph_that_catches_up_during_a_read_is_not_reported_consistent(db: Database) -> None:
    """The projector can apply a revision between the API's graph read and its cursor read. The
    response then holds the older graph, so it must not be flagged consistent."""

    class CatchesUpAfterRead(InMemoryProjection):
        catch_up: Callable[[], object] | None = None

        def subgraph(self, root: str, depth: int) -> tuple[list[GraphNode], list[GraphEdge]]:
            result = super().subgraph(root, depth)
            if self.catch_up is not None:
                catch_up, self.catch_up = self.catch_up, None
                catch_up()
            return result

    projection = CatchesUpAfterRead()
    cluster = LocalCluster(
        db, graph_for=lambda gid: projection, generation_ids=generation_counter("dist")
    )
    projector = cluster.loops.pop("graph-projector")  # behind until the graph has been read
    get, post = http(TestClient(app_for(cluster.platform)))
    _, incident = start_scenario(get, post)

    def catch_up() -> None:
        cluster.loops["graph-projector"] = projector
        cluster.pump()

    projection.catch_up = catch_up
    during = get(f"/api/incidents/{incident}/graph")[1]
    assert during["nodes"] == [] and during["consistent"] is False
    after = get(f"/api/incidents/{incident}/graph")[1]
    assert after["nodes"] and after["consistent"] is True


def start_scenario(get: Get, post: Post) -> tuple[str, str]:
    """Start the scenario; return the generation and the first incident."""
    status, run = post("/api/simulations", {"scenario_id": SCENARIO, "seed": SEED})
    assert status == 201
    incident = get("/api/incidents")[1][0]["incident_id"]
    return str(run["generation_id"]), str(incident)


def analyst_round(post: Post, generation: str, incident: str) -> None:
    """Propose an analyst action and reject it: two new graph deltas."""
    status, created = post(
        f"/api/incidents/{incident}/actions",
        {
            "action_type": "disable_account",
            "target": "wiped-graph-check",
            "rationale": "graph recovery check",
            "analyst": "analyst@example.test",
            "generation_id": generation,
        },
    )
    assert status == 201
    status, _ = post(
        f"/api/actions/{created['action_id']}/reject",
        {"approver": "analyst@example.test", "reason": "no", "generation_id": generation},
    )
    assert status == 200


def test_projector_catches_up_from_postgres_after_the_graph_store_is_wiped(
    db: Database,
) -> None:
    """A wiped graph store (an empty volume) heals on the next delta: the projector sees its
    cursor behind and replays the missing revisions from PostgreSQL before applying it."""
    projection = InMemoryProjection()
    cluster = LocalCluster(
        db, graph_for=lambda gid: projection, generation_ids=generation_counter("dist")
    )
    get, post = http(TestClient(app_for(cluster.platform)))
    generation, incident = start_scenario(get, post)
    assert projection.cursor() > 0
    projection.drop()
    analyst_round(post, generation, incident)
    projector = cluster.loops["graph-projector"].worker
    assert isinstance(projector, GraphProjectorWorker) and projector.caught_up > 0

    platform = Platform(generation_ids=generation_counter("ref"))
    ref_get, ref_post = http(TestClient(app_for(platform)))
    ref_generation, ref_incident = start_scenario(ref_get, ref_post)
    analyst_round(ref_post, ref_generation, ref_incident)
    assert digest(projection.nodes(), projection.edges()) == digest(
        platform.graph.nodes(), platform.graph.edges()
    )
    assert get(f"/api/incidents/{incident}/graph")[1]["consistent"] is True


# ------------------------------------------------------------------ poison messages


def test_poison_message_is_dead_lettered_with_diagnostics(db: Database) -> None:
    cluster = LocalCluster(db)
    producer = cluster.broker.producer("bad")
    producer.produce(
        Topic.EVENTS_NORMALIZED.value, "x", b"{not json", {"argos-message-id": "bad-1"}
    )
    producer.flush(1)
    cluster.client.start(load_scenario(SCENARIO), SEED, generation_id="dist-1")
    loop = cluster.loops["detection"]
    assert loop.stats.dead_lettered == 1
    with db.transaction() as conn:
        assert repo.dead_letter_count(conn, "argos-detection") == 1
        row = conn.execute(select(t.dead_letters)).one()
        assert row.error_type == "SchemaError" and "record value is not JSON" in row.error_detail
        assert row.attempts == cluster.policy.max_attempts
    dlq = cluster.broker.records("argos-detection.dlq")
    assert len(dlq) == 1 and dlq[0].headers["argos-dlq-error-type"] == "SchemaError"
    assert dlq[0].headers["argos-dlq-source"].startswith("events.normalized/0/")
    assert distributed_snapshot(cluster) == reference_snapshot()


# ------------------------------------------------------------------ graph rebuild


def test_graph_rebuild_from_postgres_matches_live_and_in_process_graphs(db: Database) -> None:
    projection = InMemoryProjection()
    cluster = LocalCluster(
        db, graph_for=lambda gid: projection, generation_ids=generation_counter("dist")
    )
    scripted_session(*http(TestClient(app_for(cluster.platform))), SCENARIO, SEED)
    platform = Platform(generation_ids=generation_counter("ref"))
    scripted_session(*http(TestClient(app_for(platform))), SCENARIO, SEED)
    live = digest(projection.nodes(), projection.edges())
    in_process = digest(platform.graph.nodes(), platform.graph.edges())
    with db.transaction() as conn:
        gid = repo.active_generation(conn).generation_id  # type: ignore[union-attr]
        deltas = repo.graph_deltas(conn, gid)
    rebuilt = InMemoryProjection()
    assert rebuild(rebuilt, deltas) == len(deltas)
    mirror = InMemoryGraphStore()
    for _revision, ops in deltas:
        apply_ops(mirror, ops)
    assert live == in_process == digest(rebuilt.nodes(), rebuilt.edges())
    assert digest(mirror.nodes(), mirror.edges()) == live
    assert live["nodes"] > 0 and live["edges"] > 0
