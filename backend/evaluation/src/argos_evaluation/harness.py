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
from argos_core.records import Action, ActionBasis
from argos_core.transitions import ActionStatus, InvalidTransitionError
from argos_detection.detectors import Detector
from argos_ingestion.scenario import ScenarioSpec
from argos_ingestion.simulator import actor_inventory
from argos_investigation.workflow import ApprovalError

from argos_evaluation.manifest import DATA, Manifest, canonical_ip, load_variants
from argos_evaluation.metrics import LabelError, incident_actors, incident_matching
from argos_evaluation.observe import (
    ActorTruth,
    DetectionObs,
    EventLabel,
    EventObs,
    IncidentObs,
    Pair,
    PathObs,
    RunObs,
    WindowEvent,
)

GENERATION = "evaluation"
APPROVER = "evaluation-harness"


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
                name: ActorTruth(
                    a.malicious,
                    a.expected_hypothesis,
                    required_actions=frozenset(a.required_actions),
                    insufficient_actions=frozenset(a.valid_insufficient_actions),
                )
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
            time=d.time,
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
            proposals=tuple(sorted(_proposals(inv.incident_actions(i.incident_id)))),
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
        entities=len(variant.spec.hosts) + len(variant.spec.users),
        window_days=variant.spec.duration_minutes / 1440,
    )


def pair(action_type: str, target: str) -> Pair:
    """(action_type, normalised target): canonical text for IPs, the exact string otherwise."""
    return action_type, (canonical_ip(target) or target) if action_type == "block_ip" else target


def _proposals(actions: list[Action]) -> dict[Pair, Action]:
    """Evidence-based proposals, deduplicated by pair (the first action ID wins)."""
    found: dict[Pair, Action] = {}
    for action in sorted(actions, key=lambda a: a.action_id):
        if action.basis is ActionBasis.EVIDENCE and action.status is ActionStatus.PROPOSED:
            found.setdefault(pair(action.action_type.value, action.target), action)
    return found


def _involves(event: Event) -> frozenset[Pair]:
    """Controls that act on an event: blocking either of its IPs, or disabling its user."""
    found: set[Pair] = set()
    for endpoint in (event.src_endpoint, event.dst_endpoint):
        if endpoint is not None and endpoint.ip:
            found.add(pair("block_ip", endpoint.ip))
    if event.actor is not None and event.actor.user:
        found.add(("disable_account", event.actor.user))
    return frozenset(found)


def respond(variant: Variant, seed: int, run: RunObs) -> list[PathObs]:
    """The scripted response paths (§7.11) for every malicious actor of an observed run.

    Each runnable path runs on a fresh platform with the same spec and seed, so the detection
    window is identical. Only pairs Argos itself proposed are approved, then ``verify`` runs
    once. Ground truth chooses which proposals a path approves; it never enters detection,
    investigation or verification."""
    matched = incident_matching(run)
    by_actor = {actor: incident for incident, actor in matched.items()}
    members = incident_actors(run)
    proposed = {i.incident_id: set(i.proposals) for i in run.incidents}
    paths: list[PathObs] = []
    for actor, truth in sorted(run.actors.items()):
        if not truth.malicious:
            continue
        incident = by_actor.get(actor)
        for name in ("required", "insufficient"):
            if incident is None:
                paths.append(PathObs(actor, "", name, not_runnable="no matched incident"))
                continue
            offered = proposed[incident]
            required, insufficient = truth.required_actions, truth.insufficient_actions
            reason: str | None = None
            approve: frozenset[Pair] = frozenset()
            if name == "required":
                if not required:
                    reason = "no required actions labelled"
                elif not required <= offered:
                    reason = "a required action was not proposed"
                else:
                    approve = required
            elif not insufficient:
                reason = "no valid-insufficient actions labelled"
            elif not offered & insufficient:
                reason = "no valid-insufficient action was proposed"
            else:
                approve = frozenset(offered & insufficient)
            if reason is not None:
                paths.append(PathObs(actor, incident, name, not_runnable=reason))
                continue
            paths.append(_run_path(variant, seed, actor, incident, name, approve, members))
    return paths


def _run_path(
    variant: Variant,
    seed: int,
    actor: str,
    incident: str,
    name: str,
    approve: frozenset[Pair],
    members: dict[str, frozenset[str]],
) -> PathObs:
    platform = EvaluationPlatform(generation_ids=lambda: GENERATION)
    platform.run_spec(variant.spec, seed)
    simulator = platform.simulator
    if simulator is None:  # pragma: no cover - run_spec always sets it
        raise RuntimeError("simulation did not start")
    offered = _proposals(platform.investigator.incident_actions(incident))
    approved = tuple(sorted(approve))
    try:
        for chosen in approved:
            platform.approve(
                offered[chosen].action_id,
                approver=APPROVER,
                reason=f"scripted {name} response path (evaluation)",
                generation_id=GENERATION,
            )
        before = set(simulator.labels)
        result = platform.verify(incident, generation_id=GENERATION)
    except (InvalidTransitionError, ApprovalError) as exc:
        return PathObs(
            actor, incident, name, not_runnable=f"workflow refused: {type(exc).__name__}"
        )
    window: list[WindowEvent] = []
    for event_id, label in simulator.labels.items():
        if event_id in before:
            continue
        event = platform.events.get(event_id)
        if event is None:  # pragma: no cover - delivery only reorders within a batch
            raise LabelError(f"window event {event_id} was never delivered")
        window.append(
            WindowEvent(
                actor=label.actor,
                malicious=label.malicious,
                outcome=label.outcome.value,
                prevented_by=None if label.prevented_by is None else pair(*label.prevented_by),
                involves=_involves(event),
            )
        )
    by_id = {offered[p].action_id: p for p in approved}
    return PathObs(
        actor=actor,
        incident_id=incident,
        path=name,
        approved=approved,
        passed=result.passed,
        action_outcomes={
            by_id[o.action_id]: o.outcome.value
            for o in result.action_outcomes
            if o.action_id in by_id
        },
        window=tuple(window),
        incident_actors=members.get(incident, frozenset()),
    )
