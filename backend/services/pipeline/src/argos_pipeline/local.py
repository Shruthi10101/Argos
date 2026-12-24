"""The distributed pipeline in one process, for tests, equivalence checks and benchmarks.

Every production component runs unchanged (workers, consumer loops with their ledger and retry
logic, outbox relays, the projector, the distributed API platform, the command client); only the
transports are swapped: ``InMemoryBroker`` for Kafka (same partition, offset, group and
redelivery semantics), any SQLAlchemy database (a SQLite file offline, PostgreSQL in the
integration suite) and an in-memory projection for Neo4j unless a target is given.

``pump`` runs relays and loops round-robin until nothing moves, so a command completes inside
``PipelineClient.wait``. Fault-injection tests replace a component mid-flight with
``restart(name)``: the old consumer is abandoned without committing (a killed process) and a new
worker recovers from the database, as a restarted container would.
"""

from __future__ import annotations

from collections.abc import Callable

from argos_api.live import LiveFeed
from argos_messaging.broker import Broker, InMemoryBroker
from argos_messaging.retry import RetryPolicy
from argos_storage.database import Database

from argos_pipeline.api import DistributedPlatform, LivePoller
from argos_pipeline.client import PipelineClient
from argos_pipeline.detection import DetectionWorker
from argos_pipeline.graphsync import InMemoryProjection, ProjectionTarget
from argos_pipeline.ingestion import IngestionWorker
from argos_pipeline.investigation import InvestigationWorker
from argos_pipeline.projector import GraphProjectorWorker
from argos_pipeline.runtime import ConsumerLoop, Fault, OutboxRelay, Worker

LOOPS = ("ingestion", "detection", "investigation", "graph-projector")
RELAYS = ("api", "ingestion", "detection", "investigation", "graph-projector")


class LocalCluster:
    def __init__(
        self,
        db: Database,
        *,
        broker: Broker | None = None,
        graph_for: Callable[[str], ProjectionTarget] | None = None,
        max_batch: int = 500,
        timeout: float = 60.0,
        poll_timeout: float = 0.0,
        generation_ids: Callable[[], str] | None = None,
    ) -> None:
        self.db = db
        self.transport: Broker = broker or InMemoryBroker()
        self.max_batch = max_batch
        self.poll_timeout = poll_timeout  # >0 against Kafka, whose fetches are asynchronous
        self.graphs: dict[str, InMemoryProjection] = {}
        self.graph_for = graph_for or self._memory_graph
        self.policy = RetryPolicy(max_attempts=3, base_delay=0.0, max_delay=0.0)
        self.faults: dict[str, Fault] = {}
        self.loops: dict[str, ConsumerLoop] = {}
        self.relays: dict[str, OutboxRelay] = {}
        for name in LOOPS:
            self.loops[name] = self._loop(name)
        for name in RELAYS:
            self.relays[name] = self._relay(name)
        self.client = PipelineClient(db, timeout=timeout, poll_interval=0.0, pump=self.pump)
        self.live = LiveFeed()
        self.poller = LivePoller(db, self.live)
        self.poller.step()  # baseline now, as the API process does at start-up
        kwargs = {"generation_ids": generation_ids} if generation_ids else {}
        self.platform = DistributedPlatform(
            db, self.client, graph_for=self.graph_for, live=self.live, **kwargs
        )

    @property
    def broker(self) -> InMemoryBroker:
        """The in-memory broker, for fault-injection helpers (outages, record inspection)."""
        if not isinstance(self.transport, InMemoryBroker):
            raise TypeError("this cluster runs on a real broker; use .transport")
        return self.transport

    def _memory_graph(self, generation_id: str) -> InMemoryProjection:
        return self.graphs.setdefault(generation_id, InMemoryProjection())

    def _worker(self, name: str) -> Worker:
        if name == "ingestion":
            return IngestionWorker()
        if name == "detection":
            return DetectionWorker()
        if name == "investigation":
            return InvestigationWorker()
        return GraphProjectorWorker(self.graph_for)

    def _fault(self, name: str) -> Fault:
        return lambda point: self.faults[name](point) if name in self.faults else None

    def _loop(self, name: str) -> ConsumerLoop:
        loop = ConsumerLoop(
            self._worker(name),
            self.db,
            self.transport,
            policy=self.policy,
            max_batch=self.max_batch,
            poll_timeout=self.poll_timeout,
            sleep=lambda _s: None,
            fault=self._fault(name),
            client_id=f"{name}-local",
        )
        loop.start()
        return loop

    def _relay(self, service: str) -> OutboxRelay:
        return OutboxRelay(
            self.db,
            self.transport,
            service,
            policy=self.policy,
            sleep=lambda _s: None,
            fault=self._fault(f"relay:{service}"),
        )

    def pump(self, max_rounds: int = 100_000) -> int:
        """Run relays and loops until no component makes progress."""
        total = 0
        for _ in range(max_rounds):
            moved = 0
            for relay in self.relays.values():
                moved += relay.drain_retrying()
            for loop in self.loops.values():
                moved += loop.step()
            total += moved
            if moved == 0:
                self.poller.step()
                return total
        raise RuntimeError("pipeline did not settle")

    def restart(self, name: str) -> None:
        """Simulate a crashed and restarted worker or relay (``relay:<service>``)."""
        if name.startswith("relay:"):
            service = name.split(":", 1)[1]
            self.relays[service] = self._relay(service)
            return
        old = self.loops[name]
        old.close()  # leave the group without committing anything further
        self.loops[name] = self._loop(name)
