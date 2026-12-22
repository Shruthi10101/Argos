"""Metric definitions (docs/EVALUATION.md §7). Pure functions over ``RunObs``.

Per run, ``score_run`` produces integer counts (``RunCounts``). Counts from several runs are summed
before any ratio is formed (micro-averaging, §8.1), so ratios are always reported with the counts
behind them.

Attribution (§7, "Detection truth"):

* The **trigger** of a detection is the event the detector was processing when it emitted the
  detection, when the run recorded it (``trigger_event_id``). Otherwise the newest cited event,
  by (time, ingestion order), is used as a proxy. Both are recorded, and disagreements counted.
* A detection is **true** when its trigger is labelled malicious, and is then attributed to the
  trigger's actor.
* Cited events of a true detection are split into **malicious supporting evidence** (malicious,
  same actor), **cross-actor evidence** (malicious, another actor) and **benign context**.
* **Ambiguous cases** are counted, not resolved: a false detection that cites malicious events,
  a true detection that cites another malicious actor's events, and a recorded trigger that
  differs from the proxy.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field

from argos_evaluation.matching import match
from argos_evaluation.observe import DetectionObs, EventLabel, EventObs, RunObs

VERDICTS = ("malicious", "benign", "undetermined")
INCIDENT_CLASSES = ("matched", "fragment", "lookalike", "false")


class LabelError(ValueError):
    """The run's ground truth is incomplete or inconsistent; the run cannot be scored."""


@dataclass(frozen=True)
class Attribution:
    detection_id: str
    trigger_event_id: str
    trigger_source: str  # recorded | proxy
    proxy_event_id: str
    true: bool
    actor: str
    supporting: frozenset[str]
    cross_actor: frozenset[str]
    context: frozenset[str]


@dataclass
class RunCounts:
    """Integer counts for one run, or the sum over runs. Ratios are built from these."""

    runs: int = 0
    events: int = 0
    malicious_events: int = 0
    # detections
    detections: int = 0
    true_detections: int = 0
    false_detections: int = 0
    duplicate_emissions: int = 0
    triggers_recorded: int = 0
    triggers_proxy: int = 0
    trigger_proxy_disagreements: int = 0
    false_citing_malicious: int = 0
    true_citing_other_actor: int = 0
    # events
    detected_malicious_events: int = 0
    falsely_flagged_events: int = 0
    context_citations: int = 0
    cross_actor_citations: int = 0
    # actors
    malicious_actors: int = 0
    detected_actors: int = 0
    lookalike_actors: int = 0
    lookalike_detection_flagged: int = 0
    lookalike_verdict_flagged: int = 0
    # incidents
    incidents: int = 0
    matched_incidents: int = 0
    fragment_incidents: int = 0
    lookalike_incidents: int = 0
    false_incidents: int = 0
    # grouping (unit: detection)
    purity_numerator: int = 0
    purity_denominator: int = 0
    completeness_numerator: int = 0
    completeness_denominator: int = 0
    # hypotheses on matched malicious incidents with an expected template
    hypothesis_scored: int = 0
    hypothesis_top1_correct: int = 0
    hypothesis_no_template: int = 0
    # verdict confusion: incident class -> verdict -> count
    verdicts: dict[str, Counter[str]] = field(
        default_factory=lambda: {c: Counter() for c in INCIDENT_CLASSES}
    )
    per_phase_total: Counter[str] = field(default_factory=Counter)
    per_phase_detected: Counter[str] = field(default_factory=Counter)
    missed: list[str] = field(default_factory=list)
    merged: list[str] = field(default_factory=list)

    def add(self, other: RunCounts) -> None:
        for name, value in vars(other).items():
            mine = getattr(self, name)
            if isinstance(value, int):
                setattr(self, name, mine + value)
            elif isinstance(value, Counter):
                mine.update(value)
            elif isinstance(value, dict):
                for key, counter in value.items():
                    mine[key].update(counter)
            elif isinstance(value, list):
                mine.extend(value)


def attribute(
    detection: DetectionObs, events: dict[str, EventObs], labels: dict[str, EventLabel]
) -> Attribution:
    cited = [events[i] for i in detection.event_ids]
    proxy = max(cited, key=lambda e: (e.time, e.order)).event_id
    recorded = detection.trigger_event_id
    if recorded is not None and recorded in detection.event_ids:
        trigger, source = recorded, "recorded"
    else:
        trigger, source = proxy, "proxy"
    head = labels[trigger]
    supporting, cross, context = set(), set(), set()
    for event_id in detection.event_ids:
        label = labels[event_id]
        if not label.malicious:
            context.add(event_id)
        elif head.malicious and label.actor == head.actor:
            supporting.add(event_id)
        else:
            cross.add(event_id)
    return Attribution(
        detection_id=detection.detection_id,
        trigger_event_id=trigger,
        trigger_source=source,
        proxy_event_id=proxy,
        true=head.malicious,
        actor=head.actor,
        supporting=frozenset(supporting),
        cross_actor=frozenset(cross) if head.malicious else frozenset(),
        context=frozenset(context) if head.malicious else frozenset(),
    )


def _check_labels(run: RunObs) -> None:
    missing = [e.event_id for e in run.events if e.event_id not in run.labels]
    if missing:
        raise LabelError(f"{len(missing)} event(s) have no ground-truth label")
    known = {e.event_id for e in run.events}
    for detection in run.detections:
        if not set(detection.event_ids) <= known:
            raise LabelError(f"detection {detection.detection_id} cites unknown events")
    detection_ids = {d.detection_id for d in run.detections}
    if len(detection_ids) != len(run.detections):
        raise LabelError("duplicate detection IDs; deduplicate before scoring")
    for incident in run.incidents:
        if not set(incident.detection_ids) <= detection_ids:
            raise LabelError(f"incident {incident.incident_id} holds unknown detections")
    for label in run.labels.values():
        if label.actor.startswith("bg-"):
            if label.malicious:
                raise LabelError(f"background actor {label.actor} labelled malicious")
            continue
        truth = run.actors.get(label.actor)
        if truth is None:
            raise LabelError(f"scripted actor {label.actor} has no entry in the label file")
        if truth.malicious != label.malicious:
            raise LabelError(f"label file and simulator disagree about {label.actor}")


def score_run(run: RunObs) -> RunCounts:
    _check_labels(run)
    c = RunCounts(runs=1, events=len(run.events), duplicate_emissions=run.duplicate_emissions)
    run_key = f"{run.variant_id}/seed-{run.seed}"
    events = {e.event_id: e for e in run.events}
    malicious = {e.event_id for e in run.events if run.labels[e.event_id].malicious}
    c.malicious_events = len(malicious)
    for event_id in malicious:
        c.per_phase_total[run.labels[event_id].phase] += 1

    attributions = {d.detection_id: attribute(d, events, run.labels) for d in run.detections}
    c.detections = len(attributions)
    for a in attributions.values():
        c.true_detections += a.true
        c.false_detections += not a.true
        c.triggers_recorded += a.trigger_source == "recorded"
        c.triggers_proxy += a.trigger_source == "proxy"
        c.trigger_proxy_disagreements += (
            a.trigger_source == "recorded" and a.trigger_event_id != a.proxy_event_id
        )
    by_id = {d.detection_id: d for d in run.detections}
    for a in attributions.values():
        cites_malicious = bool(set(by_id[a.detection_id].event_ids) & malicious)
        c.false_citing_malicious += (not a.true) and cites_malicious
        c.true_citing_other_actor += a.true and bool(a.cross_actor)

    # Event level (§7.2)
    detected = {i for a in attributions.values() if a.true for i in a.supporting}
    flagged = {
        i for a in attributions.values() if not a.true for i in by_id[a.detection_id].event_ids
    }
    c.detected_malicious_events = len(detected)
    c.falsely_flagged_events = len(flagged - detected)
    c.context_citations = len({i for a in attributions.values() for i in a.context})
    c.cross_actor_citations = len({i for a in attributions.values() for i in a.cross_actor})
    for event_id in detected:
        c.per_phase_detected[run.labels[event_id].phase] += 1

    # Actor level (§7.1, §7.6)
    malicious_actors = sorted(a for a, t in run.actors.items() if t.malicious)
    lookalikes = sorted(a for a, t in run.actors.items() if not t.malicious)
    detected_actors = {a.actor for a in attributions.values() if a.true}
    c.malicious_actors = len(malicious_actors)
    c.detected_actors = len(detected_actors & set(malicious_actors))
    c.missed = [f"{run_key}/{a}" for a in malicious_actors if a not in detected_actors]
    triggered_by = {a.detection_id: a.actor for a in attributions.values()}
    c.lookalike_actors = len(lookalikes)

    # Incident level (§7.3): n(i, a) = true detections in incident i attributed to actor a
    incidents = sorted(run.incidents, key=lambda i: (i.first_seen, i.incident_id))
    weights = [
        [
            sum(
                1
                for d in incident.detection_ids
                if attributions[d].true and attributions[d].actor == actor
            )
            for actor in malicious_actors
        ]
        for incident in incidents
    ]
    pairs = match(weights)
    matched_actors = {malicious_actors[a] for a in pairs.values()}
    c.incidents = len(incidents)
    c.matched_incidents = len(pairs)
    c.merged = [
        f"{run_key}/{a}"
        for a in malicious_actors
        if a in detected_actors and a not in matched_actors
    ]
    for index, incident in enumerate(incidents):
        if index in pairs:
            kind = "matched"
        elif any(weights[index]):
            kind = "fragment"
        elif incident.detection_ids and all(
            triggered_by[d] in lookalikes for d in incident.detection_ids
        ):
            kind = "lookalike"
        else:
            kind = "false"
        c.fragment_incidents += kind == "fragment"
        c.lookalike_incidents += kind == "lookalike"
        c.false_incidents += kind == "false"
        c.verdicts[kind][incident.verdict] += 1
        if kind == "matched":
            expected = run.actors[malicious_actors[pairs[index]]].expected_hypothesis
            if expected is None:
                c.hypothesis_no_template += 1
            else:
                c.hypothesis_scored += 1
                c.hypothesis_top1_correct += incident.top_hypothesis == expected

    for actor in lookalikes:
        flagged_incidents = [
            i for i in incidents if any(triggered_by[d] == actor for d in i.detection_ids)
        ]
        c.lookalike_detection_flagged += bool(flagged_incidents)
        c.lookalike_verdict_flagged += any(i.verdict == "malicious" for i in flagged_incidents)

    # Grouping (§7.4), unit = detection
    for index, incident in enumerate(incidents):
        c.purity_numerator += max(weights[index], default=0)
        c.purity_denominator += len(incident.detection_ids)
    for col in range(len(malicious_actors)):
        column = [weights[i][col] for i in range(len(incidents))]
        if sum(column):
            c.completeness_numerator += max(column)
            c.completeness_denominator += sum(column)
    return c
