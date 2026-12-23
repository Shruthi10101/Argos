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
    time: datetime | None = None  # the detection's own time (its last supporting event)


# A response control: (action_type, normalised target), e.g. ("block_ip", "91.234.33.20").
Pair = tuple[str, str]


@dataclass(frozen=True)
class IncidentObs:
    incident_id: str
    detection_ids: tuple[str, ...]
    first_seen: datetime
    verdict: str  # malicious | benign | undetermined
    top_hypothesis: str | None
    # Evidence-based proposed actions at the end of the detection window, deduplicated.
    proposals: tuple[Pair, ...] = ()


@dataclass(frozen=True)
class ActorTruth:
    """The evaluation label of one scripted actor (from the variant's label file)."""

    malicious: bool
    expected_hypothesis: str | None = None
    # §5.2: pairs that together contain the threat, and correct targets that do not alone.
    required_actions: frozenset[Pair] = frozenset()
    insufficient_actions: frozenset[Pair] = frozenset()


@dataclass(frozen=True)
class WindowEvent:
    """One event emitted during a response path's verification window, with its ground truth."""

    actor: str
    malicious: bool
    outcome: str  # success | failure | blocked
    prevented_by: Pair | None  # the control that caused a block or failure, if any
    involves: frozenset[Pair]  # controls that act on this event: its IPs and its user


@dataclass(frozen=True)
class PathObs:
    """One scripted response path (§7.11) for one matched incident, on a fresh platform."""

    actor: str  # the focal actor: the malicious actor the incident is matched to
    incident_id: str
    path: str  # required | insufficient
    not_runnable: str | None = None  # the reason, when the path could not be run
    approved: tuple[Pair, ...] = ()
    passed: bool | None = None  # verification verdict
    action_outcomes: dict[Pair, str] = field(default_factory=dict)  # Argos's per-action outcome
    window: tuple[WindowEvent, ...] = ()
    incident_actors: frozenset[str] = frozenset()  # malicious actors with detections in it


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
    entities: int = 0  # hosts plus users in the variant's inventory (§7.5 exposure)
    window_days: float = 0.0  # detection-window length
    responses: list[PathObs] = field(default_factory=list)
