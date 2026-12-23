"""The API service in the distributed deployment.

``DistributedPlatform`` serves the unchanged routes (argos_api.routes) from the system of record:

* **reads** come from one repeatable-read PostgreSQL snapshot per request (the scope of
  ``with platform.lock:`` in the route), restored into the same ``Investigator`` class the
  pipeline uses, so every query method and error is the in-process one; the evidence graph
  comes from Neo4j, flagged ``consistent=false`` while its projection is behind;
* **commands** are submitted to the pipeline (argos_pipeline.client) one at a time, under a
  process lock and, on PostgreSQL, a session advisory lock shared by all API replicas: the
  distributed equivalent of the in-process platform lock. The domain outcome comes back from
  the investigation service and is mapped to the same exceptions (404, 409, 422) as in-process.

``configure_distributed(app)`` swaps it into the FastAPI app from ``main.py`` and adds what a
service needs: the outbox relay, the live-update poller, probes, metrics and HTTP tracing.
"""

from __future__ import annotations

import contextlib
import logging
import threading
import time
from collections.abc import AsyncIterator, Callable, Iterator
from contextlib import AbstractContextManager, asynccontextmanager
from typing import Any

from argos_api.live import LiveFeed, Update
from argos_api.platform import (
    NoSimulationError,
    ServiceUnavailableError,
    SimulationInfo,
    StaleSimulationError,
)
from argos_core.entities import HostDirectory
from argos_core.events import Event
from argos_core.ports import GraphEdge, GraphNode, InMemoryAuditLog, InMemoryEventStore
from argos_core.records import Action, ActionType, AuditRecord, VerificationResult
from argos_core.transitions import InvalidTransitionError
from argos_ingestion.scenario import ScenarioSpec, list_scenarios, load_scenario
from argos_investigation.workflow import ApprovalError, Investigator, UnknownRecordError
from argos_messaging.envelope import (
    ApproveCommand,
    CreateActionCommand,
    MessageType,
    RejectCommand,
    VerifyCommand,
)
from argos_messaging.retry import is_transient
from argos_storage import repositories as repo
from argos_storage.database import Database, advisory_key
from sqlalchemy import func, select

from argos_pipeline.client import Command, PipelineClient, new_id
from argos_pipeline.graphsync import ProjectionTarget
from argos_pipeline.investigation import STALE

log = logging.getLogger(__name__)
GRAPH_UNAVAILABLE = "the evidence graph is temporarily unavailable; retry shortly"


def _new_generation_id() -> str:
    return new_id()


class _Snapshot:
    """Everything one request reads, from one committed state."""

    def __init__(self, db: Database) -> None:
        self.investigator = Investigator(
            events=InMemoryEventStore(), directory=HostDirectory(), audit=InMemoryAuditLog()
        )
        self.generation: repo.GenerationRow | None = None
        self.events: dict[str, Event] = {}
        self.audit: list[AuditRecord] = []
        self.revisions: dict[str, int] = {}
        with db.snapshot() as conn:
            self.generation = repo.active_generation(conn)
            if self.generation is None:
                return
            gid = self.generation.generation_id
            state = repo.load_investigation(conn, gid)
            self.investigator.restore_state(state)
            cited: set[str] = set()
            for detection in state.detections.values():
                cited.update(detection.event_ids)
            for hypotheses in state.hypotheses.values():
                for h in hypotheses:
                    cited.update(h.event_ids)
            for action in state.actions.values():
                cited.update(action.evidence_event_ids)
            for results in state.verifications.values():
                for result in results:
                    for check in result.checks:
                        cited.update(check.event_ids)
            self.events = repo.events_by_id(conn, gid, cited)
            self.audit = repo.audit(conn, gid)
            self.revisions = repo.incident_revisions(conn, gid)


class _Events:
    def __init__(self, events: dict[str, Event]) -> None:
        self._events = events

    def get(self, event_id: str) -> Event | None:
        return self._events.get(event_id)

    def __contains__(self, event_id: object) -> bool:
        return event_id in self._events


class _Audit:
    def __init__(self, records: list[AuditRecord]) -> None:
        self._records = records

    def for_incident(self, incident_id: str) -> list[AuditRecord]:
        return [r for r in self._records if r.incident_id == incident_id]

    def __iter__(self) -> Iterator[AuditRecord]:
        return iter(tuple(self._records))


class _Graph:
    """Graph reads that report an unreachable store as 503, not 500."""

    def __init__(self, target: ProjectionTarget | None) -> None:
        self._target = target

    def subgraph(self, root: str, depth: int) -> tuple[list[GraphNode], list[GraphEdge]]:
        if self._target is None:
            return [], []
        try:
            return self._target.subgraph(root, depth)
        except Exception as exc:
            if is_transient(exc):
                raise ServiceUnavailableError(GRAPH_UNAVAILABLE) from exc
            raise


class _Scope:
    """``with platform.lock:``: one read snapshot per thread for the duration."""

    def __init__(self, platform: DistributedPlatform) -> None:
        self._platform = platform

    def __enter__(self) -> _Scope:
        local = self._platform._local
        local.depth = getattr(local, "depth", 0) + 1
        return self

    def __exit__(self, *exc: object) -> None:
        local = self._platform._local
        local.depth -= 1
        if local.depth == 0:
            local.snapshot = None


class DistributedPlatform:
    def __init__(
        self,
        db: Database,
        client: PipelineClient,
        *,
        graph_for: Callable[[str], ProjectionTarget] | None = None,
        live: LiveFeed | None = None,
        generation_ids: Callable[[], str] = _new_generation_id,
    ) -> None:
        self.db = db
        self.client = client
        self.graph_for = graph_for
        self._live = live or LiveFeed()
        self._generation_ids = generation_ids
        self._local = threading.local()
        self._commands = threading.RLock()

    # -------------------------------------------------------------- reads

    @property
    def lock(self) -> AbstractContextManager[Any]:
        return _Scope(self)

    def _snapshot(self) -> _Snapshot:
        local = self._local
        if getattr(local, "depth", 0) == 0:
            return _Snapshot(self.db)
        if getattr(local, "snapshot", None) is None:
            local.snapshot = _Snapshot(self.db)
        snapshot: _Snapshot = local.snapshot
        return snapshot

    def _invalidate(self) -> None:
        self._local.snapshot = None

    @property
    def live(self) -> LiveFeed:
        return self._live

    @property
    def generation_id(self) -> str | None:
        generation = self._snapshot().generation
        return generation.generation_id if generation else None

    @property
    def investigator(self) -> Investigator:
        return self._snapshot().investigator

    @property
    def events(self) -> _Events:
        return _Events(self._snapshot().events)

    @property
    def audit(self) -> _Audit:
        return _Audit(self._snapshot().audit)

    @property
    def graph(self) -> _Graph:
        gid = self.generation_id
        if gid is None or self.graph_for is None:
            return _Graph(None)
        return _Graph(self.graph_for(gid))

    def graph_consistent(self, incident_id: str) -> bool:
        snapshot = self._snapshot()
        if snapshot.generation is None or self.graph_for is None:
            return True
        try:
            cursor = self.graph_for(snapshot.generation.generation_id).cursor()
        except Exception as exc:
            if is_transient(exc):
                raise ServiceUnavailableError(GRAPH_UNAVAILABLE) from exc
            raise
        return cursor >= snapshot.revisions.get(incident_id, 0)

    def info(self) -> SimulationInfo:
        generation = self._snapshot().generation
        if generation is None:
            raise NoSimulationError("no simulation has been started")
        spec = ScenarioSpec.model_validate(generation.spec)
        return SimulationInfo(
            scenario_id=spec.scenario_id,
            title=spec.title,
            description=spec.description,
            seed=generation.seed,
            run_id=generation.run_id or "",
            generation_id=generation.generation_id,
            start=spec.start,
            now=generation.sim_now or spec.start,
            event_count=generation.event_count,
        )

    # -------------------------------------------------------------- commands

    @contextlib.contextmanager
    def _serialised(self) -> Iterator[None]:
        with self._commands:
            if not self.db.is_postgres:
                yield
                return
            with self.db.engine.connect() as conn:
                key = advisory_key("argos-commands")
                conn.execute(select(func.pg_advisory_lock(key)))
                conn.commit()
                try:
                    yield
                finally:
                    conn.execute(select(func.pg_advisory_unlock(key)))
                    conn.commit()

    def run_scenario(self, scenario_id: str, seed: int | None = None) -> SimulationInfo:
        if scenario_id not in list_scenarios():
            raise UnknownRecordError("scenario not found")
        return self.run_spec(load_scenario(scenario_id), seed)

    def run_spec(self, spec: ScenarioSpec, seed: int | None = None) -> SimulationInfo:
        with self._serialised():
            self.client.start(
                spec,
                spec.default_seed if seed is None else seed,
                generation_id=self._generation_ids(),
            )
            self._invalidate()
            return self.info()

    def _command(self, kind: MessageType, command: Command, generation_id: str) -> dict[str, Any]:
        with self._serialised():
            with self.db.transaction() as conn:
                active = repo.active_generation(conn)
            if active is None:
                raise NoSimulationError("no simulation has been started")
            if active.generation_id != generation_id:
                raise StaleSimulationError(STALE)
            result = self.client.submit(generation_id, kind, command)
            self._invalidate()
        if result.status == "ok":
            return result.result or {}
        message = result.error or "the request could not be completed"
        if result.http_status == 404:
            raise UnknownRecordError(message)
        if result.http_status == 409:
            raise (
                StaleSimulationError(message)
                if message == STALE
                else InvalidTransitionError(message)
            )
        if result.http_status == 422:
            raise ApprovalError(message)
        raise RuntimeError("command failed")  # 500, as in-process

    def approve(self, action_id: str, *, approver: str, reason: str, generation_id: str) -> Action:
        result = self._command(
            MessageType.APPROVE,
            ApproveCommand(
                command_id=new_id(), action_id=action_id, approver=approver, reason=reason
            ),
            generation_id,
        )
        return Action.model_validate(result["action"])

    def reject(self, action_id: str, *, approver: str, reason: str, generation_id: str) -> Action:
        result = self._command(
            MessageType.REJECT,
            RejectCommand(
                command_id=new_id(), action_id=action_id, approver=approver, reason=reason
            ),
            generation_id,
        )
        return Action.model_validate(result["action"])

    def create_action(
        self,
        incident_id: str,
        *,
        action_type: ActionType,
        target: str,
        rationale: str,
        analyst: str,
        generation_id: str,
    ) -> Action:
        result = self._command(
            MessageType.CREATE_ACTION,
            CreateActionCommand(
                command_id=new_id(),
                incident_id=incident_id,
                action_type=action_type,
                target=target,
                rationale=rationale,
                analyst=analyst,
            ),
            generation_id,
        )
        return Action.model_validate(result["action"])

    def verify(self, incident_id: str, *, generation_id: str) -> VerificationResult:
        result = self._command(
            MessageType.VERIFY,
            VerifyCommand(command_id=new_id(), incident_id=incident_id),
            generation_id,
        )
        return VerificationResult.model_validate(result["result"])


class LivePoller:
    """Copies new rows of PostgreSQL's ``updates`` table into the API's live feed."""

    def __init__(self, db: Database, feed: LiveFeed, *, interval: float = 0.25) -> None:
        self.db = db
        self.feed = feed
        self.interval = interval
        self.cursor: int | None = None

    def step(self) -> int:
        with self.db.transaction() as conn:
            if self.cursor is None:
                # Start at the present: clients fetch a snapshot on connect.
                self.cursor = repo.latest_update(conn)
                self.feed.advance_to(self.cursor)
                return 0
            rows = repo.updates_since(conn, self.cursor)
        for row in rows:
            self.feed.append(Update(row.revision, row.generation_id, row.incident_id, row.kind))
            self.cursor = row.revision
        return len(rows)

    def run(self, stop: threading.Event) -> None:
        while not stop.is_set():
            try:
                self.step()
            except Exception as exc:
                log.warning("live update poll failed", extra={"error_type": type(exc).__name__})
                stop.wait(min(5.0, self.interval * 8))
                continue
            stop.wait(self.interval)


def configure_distributed(app: Any) -> None:  # pragma: no cover - exercised by Compose/CI
    """Turn the FastAPI app from main.py into the distributed API service."""
    from argos_messaging.kafka import KafkaBroker
    from argos_observability.health import Health
    from argos_observability.logs import configure_logging
    from argos_observability.tracing import configure_tracing
    from argos_storage.neo4j_graph import Neo4jGraphStore, connect

    from argos_pipeline.config import Settings
    from argos_pipeline.http import install_http_observability
    from argos_pipeline.runtime import OutboxRelay

    settings = Settings.from_env("api")
    configure_logging("api", settings.log_level)
    configure_tracing("argos-api", settings.otel_endpoint, settings.trace_sample_ratio)
    db = Database(settings.database_url, pool_size=settings.db_pool_size)
    broker = KafkaBroker(settings.kafka_bootstrap)
    driver = connect(settings.neo4j_uri, settings.neo4j_user, settings.neo4j_password)
    feed = LiveFeed()
    platform = DistributedPlatform(
        db,
        PipelineClient(db, timeout=settings.command_timeout),
        graph_for=lambda gid: Neo4jGraphStore(driver, gid),
        live=feed,
    )
    app.state.platform = platform
    health = Health("api")
    health.add_check("postgres", db.ping)
    health.add_check("kafka", lambda: broker.ping(5))
    health.add_check("neo4j", driver.verify_connectivity)
    install_http_observability(app, health)

    stop = threading.Event()
    relay = OutboxRelay(db, broker, "api", health=health)
    poller = LivePoller(db, feed)
    previous = app.router.lifespan_context

    @asynccontextmanager
    async def lifespan(application: Any) -> AsyncIterator[None]:
        threads = [
            threading.Thread(target=relay.run, args=(stop,), name="outbox", daemon=True),
            threading.Thread(target=poller.run, args=(stop,), name="live", daemon=True),
        ]
        for thread in threads:
            thread.start()
        health.started = True
        async with previous(application):
            yield
        stop.set()
        deadline = time.monotonic() + 10
        for thread in threads:
            thread.join(max(0.1, deadline - time.monotonic()))
        driver.close()
        db.dispose()

    app.router.lifespan_context = lifespan
