"""What one evaluation run observed, in plain data the metrics can consume.

The metrics (``argos_evaluation.metrics``) only see these dataclasses, so they can be tested on
hand-built examples without running the pipeline. ``argos_evaluation.harness`` fills them from a
real run.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime


@dataclass(frozen=True)
class EventObs:
    event_id: str
    time: datetime
    order: int  # ingestion position; breaks ties between equal timestamps
    host: str | None = None  # target host of a login; host of any other event


@dataclass(frozen=True)
class EventLabel:
    actor: str
    malicious: bool
    phase: str


@dataclass(frozen=True)
class DetectionObs:
    detection_id: str
    detector_id: str
    event_ids: tuple[str, ...]
    # The event being processed when the detector emitted it, if the run recorded it.
    trigger_event_id: str | None = None
    attributes: dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class IncidentObs:
    incident_id: str
    detection_ids: tuple[str, ...]
    first_seen: datetime
    verdict: str  # malicious | benign | undetermined
    top_hypothesis: str | None


@dataclass(frozen=True)
class ActorTruth:
    """The evaluation label of one scripted actor (from the variant's label file)."""

    malicious: bool
    expected_hypothesis: str | None = None


@dataclass
class RunObs:
    variant_id: str
    family: str
    seed: int
    events: list[EventObs]
    labels: dict[str, EventLabel]
    detections: list[DetectionObs]
    incidents: list[IncidentObs]
    actors: dict[str, ActorTruth]  # scripted actors only; background actors are implicit
    duplicate_emissions: int = 0
    notes: list[str] = field(default_factory=list)
