"""Composition root for the Phase 1 slice: one in-process pipeline over in-memory adapters.

    simulator -> event store -> host directory -> detectors -> correlator -> investigator
                                                                   \\-> evidence graph projection

The simulator is the only component that sees ground-truth labels; they stay on the simulator
object and are never passed to detection or investigation (tests/phase1/test_boundaries.py).

One simulation is active at a time; starting a new one replaces all state. A lock serialises
requests because FastAPI runs synchronous handlers in a thread pool.
"""

from __future__ import annotations

import threading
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

from argos_api.projection import project_incident

VERIFICATION_WINDOW_MINUTES = 30


class NoSimulationError(LookupError):
    """No simulation has been started. Its message is client-safe."""


@dataclass(frozen=True)
class SimulationInfo:
    scenario_id: str
    title: str
    description: str
    seed: int
    run_id: str
    start: datetime
    now: datetime
    event_count: int


class Platform:
    def __init__(self, *, verification_minutes: int = VERIFICATION_WINDOW_MINUTES) -> None:
        self.lock = threading.RLock()
        self.verification_window = timedelta(minutes=verification_minutes)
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
        with self.lock:
            self._reset()
            self.spec = load_scenario(scenario_id)
            self.simulator = Simulator(self.spec, seed=seed)
            self._ingest(self.simulator.run_script())
            return self.info()

    def info(self) -> SimulationInfo:
        sim, spec = self.simulator, self.spec
        if sim is None or spec is None:
            raise NoSimulationError("no simulation has been started")
        return SimulationInfo(
            scenario_id=spec.scenario_id,
            title=spec.title,
            description=spec.description,
            seed=sim.seed,
            run_id=sim.run_id,
            start=spec.start,
            now=sim.now,
            event_count=len(self.events),
        )

    def _require_simulator(self) -> Simulator:
        if self.simulator is None:
            raise NoSimulationError("no simulation has been started")
        return self.simulator

    def _ingest(self, events: list[Event]) -> None:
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

    def approve(self, action_id: str, *, approver: str, reason: str) -> Action:
        with self.lock:
            sim = self._require_simulator()
            action = self.investigator.approve(
                action_id,
                approver=approver,
                reason=reason,
                now=sim.now,
                executor=lambda a: sim.apply_action(a.action_type.value, a.target),
            )
            self._project(action.incident_id)
            return action

    def reject(self, action_id: str, *, approver: str, reason: str) -> Action:
        with self.lock:
            sim = self._require_simulator()
            action = self.investigator.reject(
                action_id, approver=approver, reason=reason, now=sim.now
            )
            self._project(action.incident_id)
            return action

    def create_action(
        self,
        incident_id: str,
        *,
        action_type: ActionType,
        target: str,
        rationale: str,
        analyst: str,
    ) -> Action:
        with self.lock:
            sim = self._require_simulator()
            action = self.investigator.create_action(
                incident_id,
                action_type=action_type,
                target=target,
                rationale=rationale,
                analyst=analyst,
                now=sim.now,
            )
            self._project(incident_id)
            return action

    def verify(self, incident_id: str) -> VerificationResult:
        """Advance simulated time past the response and check that the threat stopped."""
        with self.lock:
            sim = self._require_simulator()
            executed = self.investigator.start_verification(incident_id, now=sim.now)
            window_start = max(a.executed_at or sim.now for a in executed)
            window_end = sim.now + self.verification_window
            self._ingest(sim.run_until(window_end))
            result = self.investigator.complete_verification(
                incident_id,
                window_start=window_start,
                window_end=window_end,
                window_events=self.events.between(window_start, window_end),
            )
            self._project(incident_id)
            return result
