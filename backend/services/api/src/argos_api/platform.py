"""Composition root for the Phase 1 slice: one in-process pipeline over in-memory adapters.

    simulator -> event store -> host directory -> detectors -> correlator -> investigator
                                                                   \\-> evidence graph projection

The simulator is the only component that sees ground-truth labels; they stay on the simulator
object and are never passed to detection or investigation (tests/phase1/test_boundaries.py).

One simulation is active at a time; starting a new one replaces all state. FastAPI runs synchronous
handlers in a thread pool, so ``lock`` serialises requests, and callers (the routes) hold it across
a command *and* the construction of its response, then hand out detached copies. Otherwise another
request could replace the simulation in between, and a client would receive another run's data.

Each run gets a fresh ``generation_id``. Every command must quote the generation it was issued
against; a mismatch raises ``StaleSimulationError``. Action IDs are deterministic (re-running the
same scenario and seed reproduces them), so without this check an approval prepared for one run
could execute against its replacement. The generation ID is the only non-deterministic value here:
it identifies a run instance, never feeds detection or investigation, and is injectable for tests.
"""

from __future__ import annotations

import threading
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta

from argos_core.detections import Detection
from argos_core.entities import HostDirectory
from argos_core.events import Event
from argos_core.ports import InMemoryAuditLog, InMemoryEventStore, InMemoryGraphStore
from argos_core.records import Action, ActionType, VerificationResult
from argos_detection.correlation import Correlator
from argos_detection.detectors import Detector, default_detectors
from argos_ingestion.scenario import ScenarioSpec, list_scenarios, load_scenario
from argos_ingestion.simulator import Simulator
from argos_investigation.workflow import Investigator, UnknownRecordError

from argos_api.live import LiveFeed
from argos_api.projection import project_incident

VERIFICATION_WINDOW_MINUTES = 30


class NoSimulationError(LookupError):
    """No simulation has been started. Its message is client-safe."""


class StaleSimulationError(RuntimeError):
    """A command quoted a generation that is no longer active. Its message is client-safe."""


class ServiceUnavailableError(RuntimeError):
    """A backing service did not answer in time (distributed mode only). Client-safe message."""


@dataclass(frozen=True)
class SimulationInfo:
    scenario_id: str
    title: str
    description: str
    seed: int
    run_id: str
    generation_id: str
    start: datetime
    now: datetime
    event_count: int


def _new_generation_id() -> str:
    return uuid.uuid4().hex


class Platform:
    def __init__(
        self,
        *,
        verification_minutes: int = VERIFICATION_WINDOW_MINUTES,
        generation_ids: Callable[[], str] = _new_generation_id,
    ) -> None:
        self.lock = threading.RLock()
        self.verification_window = timedelta(minutes=verification_minutes)
        self._generation_ids = generation_ids
        self.generation_id: str | None = None
        # Live-update feed for the UI (argos_api.live). Kept across runs so revisions only grow.
        self.live = LiveFeed()
        self._reset()

    def _reset(self) -> None:
        self.events = InMemoryEventStore()
        self.directory = HostDirectory()
        self.detectors: list[Detector] = default_detectors(self.directory)
        self.correlator = Correlator()
        self.audit = InMemoryAuditLog()
        self.graph = InMemoryGraphStore()
        self.investigator = Investigator(
            events=self.events, directory=self.directory, audit=self.audit
        )
        self.simulator: Simulator | None = None
        self.spec: ScenarioSpec | None = None

    # ------------------------------------------------------------------ simulation

    @staticmethod
    def scenarios() -> list[ScenarioSpec]:
        return [load_scenario(s) for s in list_scenarios()]

    def run_scenario(self, scenario_id: str, seed: int | None = None) -> SimulationInfo:
        if scenario_id not in list_scenarios():
            raise UnknownRecordError("scenario not found")
        return self.run_spec(load_scenario(scenario_id), seed)

    def run_spec(self, spec: ScenarioSpec, seed: int | None = None) -> SimulationInfo:
        """Run an already-loaded spec. ``run_scenario`` uses this for bundled scenarios; the
        evaluation harness uses it for variant specs loaded from files, which the API never
        lists. Simulation is the same either way."""
        with self.lock:
            self._reset()
            self.generation_id = self._generation_ids()
            self.spec = spec
            self.simulator = Simulator(self.spec, seed=seed)
            self._ingest(self.simulator.run_script())
            self.live.publish(self.generation_id, "simulation")
            return self.info()

    def info(self) -> SimulationInfo:
        sim, spec, generation = self.simulator, self.spec, self.generation_id
        if sim is None or spec is None or generation is None:
            raise NoSimulationError("no simulation has been started")
        return SimulationInfo(
            scenario_id=spec.scenario_id,
            title=spec.title,
            description=spec.description,
            seed=sim.seed,
            run_id=sim.run_id,
            generation_id=generation,
            start=spec.start,
            now=sim.now,
            event_count=len(self.events),
        )

    def _require_simulator(self, generation_id: str) -> Simulator:
        """The active simulator, provided the caller's generation is still the active one."""
        if self.simulator is None:
            raise NoSimulationError("no simulation has been started")
        if generation_id != self.generation_id:
            raise StaleSimulationError(
                "the simulation has been replaced since this request was prepared; reload"
            )
        return self.simulator

    def _ingest(self, events: list[Event]) -> set[str]:
        touched: set[str] = set()
        for event in events:
            if not self.events.add(event):
                continue  # idempotent: a replayed event changes nothing
            self.directory.learn(event)
            for detector in self.detectors:
                for detection in detector.process(event):
                    touched.add(self._on_detection(detection))
        for incident_id in sorted(touched):
            self._project(incident_id)
        return touched

    def _on_detection(self, detection: Detection) -> str:
        result = self.correlator.add(detection)
        self.investigator.on_detection(
            result.incident, detection, created=result.created, now=detection.time
        )
        return result.incident.incident_id

    def _project(self, incident_id: str) -> None:
        project_incident(
            incident_id,
            investigator=self.investigator,
            events=self.events,
            directory=self.directory,
            graph=self.graph,
        )

    # ------------------------------------------------------------------ analyst commands

    def approve(self, action_id: str, *, approver: str, reason: str, generation_id: str) -> Action:
        with self.lock:
            sim = self._require_simulator(generation_id)
            action = self.investigator.approve(
                action_id,
                approver=approver,
                reason=reason,
                now=sim.now,
                executor=lambda a: sim.apply_action(a.action_type.value, a.target),
            )
            self._project(action.incident_id)
            self._announce([action.incident_id])
            return action

    def reject(self, action_id: str, *, approver: str, reason: str, generation_id: str) -> Action:
        with self.lock:
            sim = self._require_simulator(generation_id)
            action = self.investigator.reject(
                action_id, approver=approver, reason=reason, now=sim.now
            )
            self._project(action.incident_id)
            self._announce([action.incident_id])
            return action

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
        with self.lock:
            sim = self._require_simulator(generation_id)
            action = self.investigator.create_action(
                incident_id,
                action_type=action_type,
                target=target,
                rationale=rationale,
                analyst=analyst,
                now=sim.now,
            )
            self._project(incident_id)
            self._announce([incident_id])
            return action

    def verify(self, incident_id: str, *, generation_id: str) -> VerificationResult:
        """Advance simulated time past the response and check that the threat stopped."""
        with self.lock:
            sim = self._require_simulator(generation_id)
            executed = self.investigator.start_verification(incident_id, now=sim.now)
            window_start = max(a.executed_at or sim.now for a in executed)
            window_end = sim.now + self.verification_window
            touched = self._ingest(sim.run_until(window_end))
            result = self.investigator.complete_verification(
                incident_id,
                window_start=window_start,
                window_end=window_end,
                window_events=self.events.between(window_start, window_end),
            )
            self._project(incident_id)
            self._announce(sorted(touched | {incident_id}), clock_moved=True)
            return result

    # ------------------------------------------------------------------ live updates

    def _announce(self, incident_ids: list[str], *, clock_moved: bool = False) -> None:
        if self.generation_id is None:  # pragma: no cover - commands require a simulation
            return
        if clock_moved:
            self.live.publish(self.generation_id, "simulation")
        self.live.publish(self.generation_id, "incident", incident_ids)

    def graph_consistent(self, incident_id: str) -> bool:
        """In-process, the graph is projected synchronously, so it is always current."""
        return True
