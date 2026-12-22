"""Run the production pipeline on manifest variants and collect what it observed.

``EvaluationPlatform`` is the production ``Platform`` with one addition: each detector is wrapped
in a pass-through recorder that notes which event was being processed when a detection was emitted
(the explicit trigger, docs/EVALUATION.md §7). The wrapper returns the inner detector's output
unchanged; tests/evaluation/test_isolation.py checks that detections, incidents and verdicts are
identical to the unwrapped platform.

Ground truth enters only here, after the run: the simulator's per-event labels and the variant's
label file. Nothing from either is passed into detection or investigation.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from pathlib import Path

from argos_api.platform import Platform
from argos_core.detections import Detection
from argos_core.events import Event, EventClass
from argos_detection.detectors import Detector
from argos_ingestion.scenario import ScenarioSpec
from argos_ingestion.simulator import actor_inventory

from argos_evaluation.manifest import DATA, Manifest, load_variants
from argos_evaluation.metrics import LabelError
from argos_evaluation.observe import (
    ActorTruth,
    DetectionObs,
    EventLabel,
    EventObs,
    IncidentObs,
    RunObs,
)

GENERATION = "evaluation"


class _TriggerRecorder:
    """Pass-through detector wrapper recording the event that produced each detection."""

    def __init__(self, inner: Detector, triggers: dict[str, str], emissions: Counter[str]):
        self.inner = inner
        self.detector_id = inner.detector_id
        self.version = inner.version
        self._triggers = triggers
        self._emissions = emissions

    def process(self, event: Event) -> list[Detection]:
        detections = self.inner.process(event)
        for detection in detections:
            self._triggers.setdefault(detection.detection_id, event.event_id)
            self._emissions[detection.detection_id] += 1
        return detections


class EvaluationPlatform(Platform):
    def _reset(self) -> None:
        super()._reset()
        self.triggers: dict[str, str] = {}
        self.emissions: Counter[str] = Counter()
        self.detectors = [
            _TriggerRecorder(d, self.triggers, self.emissions) for d in self.detectors
        ]


def _host(event: Event) -> str | None:
    """Where an event happened: a login's target host, otherwise the event's own host."""
    if event.class_name is EventClass.AUTHENTICATION and event.dst_endpoint:
        return event.dst_endpoint.hostname or event.host
    return event.host


@dataclass(frozen=True)
class Variant:
    variant_id: str
    family: str
    scenario_id: str
    actors: dict[str, ActorTruth]
    inventory: frozenset[str]  # every actor the spec defines, background and scripted
    spec: ScenarioSpec  # parsed before any run, so the pipeline never opens evaluation files


def variants(manifest: Manifest, data: Path = DATA) -> list[Variant]:
    """The manifest's variants, after semantic validation (``manifest.load_variants``)."""
    return [
        Variant(
            variant_id=labels.variant_id,
            family=labels.family,
            scenario_id=spec.scenario_id,
            actors={
                name: ActorTruth(a.malicious, a.expected_hypothesis)
                for name, a in sorted(labels.actors.items())
            },
            inventory=frozenset(actor.name for actor in actor_inventory(spec)),
            spec=spec,
        )
        for entry, labels, spec in load_variants(manifest, data)
    ]


def check_observed_actors(labels: dict[str, EventLabel], inventory: frozenset[str]) -> None:
    """Every emitted event must come from an actor the scenario spec defines."""
    unknown = sorted({label.actor for label in labels.values()} - inventory)
    if unknown:
        raise LabelError(f"events attributed to actors the scenario does not define: {unknown}")


def observe(variant: Variant, seed: int) -> RunObs:
    """Run one variant with one seed (detection window only) and collect observations."""
    platform = EvaluationPlatform(generation_ids=lambda: GENERATION)
    platform.run_spec(variant.spec, seed)
    simulator = platform.simulator
    if simulator is None:  # pragma: no cover - run_scenario always sets it
        raise RuntimeError("simulation did not start")
    inv = platform.investigator
    events = [
        EventObs(event_id=e.event_id, time=e.time, order=index, host=_host(e))
        for index, e in enumerate(platform.events.all())
    ]
    labels = {
        event_id: EventLabel(actor=label.actor, malicious=label.malicious, phase=label.phase)
        for event_id, label in simulator.labels.items()
    }
    check_observed_actors(labels, variant.inventory)
    detections = [
        DetectionObs(
            detection_id=d.detection_id,
            detector_id=d.detector_id,
            event_ids=d.event_ids,
            trigger_event_id=platform.triggers.get(d.detection_id),
            attributes=dict(d.attributes),
        )
        for d in inv.detections.values()
    ]
    incidents = [
        IncidentObs(
            incident_id=i.incident_id,
            detection_ids=tuple(i.detection_ids),
            first_seen=i.first_seen,
            verdict=inv.verdicts[i.incident_id].value,
            top_hypothesis=inv.hypotheses[i.incident_id][0].template_id
            if inv.hypotheses.get(i.incident_id)
            else None,
        )
        for i in inv.incidents.values()
    ]
    duplicates = sum(n - 1 for n in platform.emissions.values())
    return RunObs(
        variant_id=variant.variant_id,
        family=variant.family,
        seed=seed,
        events=events,
        labels=labels,
        detections=detections,
        incidents=incidents,
        actors=dict(variant.actors),
        duplicate_emissions=duplicates,
    )
