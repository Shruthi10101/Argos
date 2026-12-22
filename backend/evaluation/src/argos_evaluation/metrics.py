"""Metric definitions (docs/EVALUATION.md §7). Pure functions over ``RunObs``.

Per run, ``score_run`` produces integer counts (``RunCounts``). Counts from several runs are summed
before any ratio is formed (micro-averaging, §8.1), so ratios are always reported with the counts
behind them.

Primary attribution is **behaviour-supported** (§7, "Detection truth"). For a detection *d* and
actor *a*, support(d, a) is the number of *a*'s malicious events among the distinct events *d*
cites. *d* is **supported**, and attributed to the actor with the most support, when that actor's
malicious events make up at least half of the cited events (``SUPPORT_SHARE``). One malicious
event therefore cannot carry a detection whose evidence is mostly benign. Ties between actors go to
the smallest actor name and are counted.

The **recorded trigger** (the event being processed when the detector emitted *d*) and the
newest-cited proxy are secondary diagnostics only. Their disagreements with the primary
attribution are counted, never used to score.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field

from argos_evaluation.matching import match
from argos_evaluation.observe import DetectionObs, EventLabel, EventObs, RunObs

VERDICTS = ("malicious", "benign", "undetermined")
INCIDENT_CLASSES = ("matched", "fragment", "lookalike", "false")
SUPPORT_SHARE = 0.5


class LabelError(ValueError):
    """The run's ground truth is incomplete or inconsistent; the run cannot be scored."""


@dataclass(frozen=True)
class Attribution:
    detection_id: str
    cited: tuple[str, ...]  # distinct cited events, in citation order
    supported: bool
    actor: str | None  # attributed actor when supported
    source: str  # actor with most cited events (attributed actor when supported)
    support: int  # cited malicious events of the attributed actor (0 when unsupported)
    actor_tie: bool
    supporting: frozenset[str]  # malicious events of the attributed actor
    cross_actor: frozenset[str]  # malicious events of other actors, in a supported detection
    context: frozenset[str]  # benign events, in a supported detection
    # Secondary diagnostics
    trigger_event_id: str
    trigger_source: str  # recorded | proxy
    proxy_event_id: str
    trigger_malicious: bool


@dataclass
class RunCounts:
    """Integer counts for one run, or the sum over runs. Ratios are built from these."""

    runs: int = 0
    events: int = 0
    malicious_events: int = 0
    # detections (primary: behaviour-supported)
    detections: int = 0
    supported_detections: int = 0
    unsupported_detections: int = 0
    mixed_support_detections: int = 0  # supported, but some cited events are not the actor's
    attribution_ties: int = 0
    duplicate_emissions: int = 0
    # detections (secondary: trigger diagnostics)
    triggers_recorded: int = 0
    triggers_proxy: int = 0
    trigger_proxy_disagreements: int = 0
    supported_with_benign_trigger: int = 0
    unsupported_with_malicious_trigger: int = 0
    trigger_actor_differs: int = 0  # supported, malicious trigger of another actor
    # events: predicted positives P = every event cited by any detection
    cited_events: int = 0
    cited_malicious_events: int = 0
    # events: citation composition (partition of P) and attributed coverage
    attributed_malicious_events: int = 0  # DM: supporting evidence of supported detections
    other_malicious_citations: int = 0  # cited malicious events outside DM
    benign_context_citations: int = 0  # benign, cited by at least one supported detection
    benign_unsupported_citations: int = 0  # benign, cited only by unsupported detections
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
    # grouping (unit: supported detection)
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
    per_phase_attributed: Counter[str] = field(default_factory=Counter)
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


def _leader(counts: Counter[str]) -> tuple[str, int, bool]:
    top = max(counts.values())
    leaders = sorted(name for name, n in counts.items() if n == top)
    return leaders[0], top, len(leaders) > 1


def attribute(
    detection: DetectionObs, events: dict[str, EventObs], labels: dict[str, EventLabel]
) -> Attribution:
    cited = tuple(dict.fromkeys(detection.event_ids))
    malicious_by_actor = Counter(labels[e].actor for e in cited if labels[e].malicious)
    supported, actor, support, tie = False, None, 0, False
    if malicious_by_actor:
        leader, top, tie = _leader(malicious_by_actor)
        if top >= SUPPORT_SHARE * len(cited):
            supported, actor, support = True, leader, top
    if actor is not None:
        source = actor
    else:
        source, _, _ = _leader(Counter(labels[e].actor for e in cited))
        tie = False  # ties only matter for attribution
    supporting, cross, context = set(), set(), set()
    if supported:
        for event_id in cited:
            label = labels[event_id]
            if not label.malicious:
                context.add(event_id)
            elif label.actor == actor:
                supporting.add(event_id)
            else:
                cross.add(event_id)
    proxy = max((events[i] for i in cited), key=lambda e: (e.time, e.order)).event_id
    recorded = detection.trigger_event_id
    if recorded is not None and recorded in cited:
        trigger, trigger_source = recorded, "recorded"
    else:
        trigger, trigger_source = proxy, "proxy"
    return Attribution(
        detection_id=detection.detection_id,
        cited=cited,
        supported=supported,
        actor=actor,
        source=source,
        support=support,
        actor_tie=tie,
        supporting=frozenset(supporting),
        cross_actor=frozenset(cross),
        context=frozenset(context),
        trigger_event_id=trigger,
        trigger_source=trigger_source,
        proxy_event_id=proxy,
        trigger_malicious=labels[trigger].malicious,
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


def _score_detections(
    c: RunCounts, attributions: dict[str, Attribution], labels: dict[str, EventLabel]
) -> None:
    c.detections = len(attributions)
    for a in attributions.values():
        c.supported_detections += a.supported
        c.unsupported_detections += not a.supported
        c.mixed_support_detections += a.supported and a.support < len(a.cited)
        c.attribution_ties += a.actor_tie
        c.triggers_recorded += a.trigger_source == "recorded"
        c.triggers_proxy += a.trigger_source == "proxy"
        c.trigger_proxy_disagreements += (
            a.trigger_source == "recorded" and a.trigger_event_id != a.proxy_event_id
        )
        c.supported_with_benign_trigger += a.supported and not a.trigger_malicious
        c.unsupported_with_malicious_trigger += (not a.supported) and a.trigger_malicious
        c.trigger_actor_differs += (
            a.supported and a.trigger_malicious and labels[a.trigger_event_id].actor != a.actor
        )


def _score_events(
    c: RunCounts, attributions: dict[str, Attribution], run: RunObs, malicious: set[str]
) -> None:
    cited = {i for a in attributions.values() for i in a.cited}
    attributed = {i for a in attributions.values() if a.supported for i in a.supporting}
    in_supported = {i for a in attributions.values() if a.supported for i in a.cited}
    c.cited_events = len(cited)
    c.cited_malicious_events = len(cited & malicious)
    c.attributed_malicious_events = len(attributed)
    c.other_malicious_citations = len((cited & malicious) - attributed)
    c.benign_context_citations = len((cited - malicious) & in_supported)
    c.benign_unsupported_citations = len((cited - malicious) - in_supported)
    for event_id in attributed:
        c.per_phase_attributed[run.labels[event_id].phase] += 1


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
    _score_detections(c, attributions, run.labels)
    _score_events(c, attributions, run, malicious)

    # Actor level (§7.1, §7.6)
    malicious_actors = sorted(a for a, t in run.actors.items() if t.malicious)
    lookalikes = sorted(a for a, t in run.actors.items() if not t.malicious)
    detected_actors = {a.actor for a in attributions.values() if a.supported}
    c.malicious_actors = len(malicious_actors)
    c.detected_actors = len(detected_actors & set(malicious_actors))
    c.missed = [f"{run_key}/{a}" for a in malicious_actors if a not in detected_actors]
    c.lookalike_actors = len(lookalikes)

    # Incident level (§7.3). n(i, a): supported detections in i attributed to a (grouping unit).
    # w(i, a): distinct malicious events of a cited by those detections (evidence overlap).
    incidents = sorted(run.incidents, key=lambda i: (i.first_seen, i.incident_id))
    counts: list[list[int]] = []
    weights: list[list[int]] = []
    for incident in incidents:
        mine = [attributions[d] for d in incident.detection_ids]
        counts.append(
            [sum(1 for a in mine if a.supported and a.actor == actor) for actor in malicious_actors]
        )
        weights.append(
            [
                len({i for a in mine if a.supported and a.actor == actor for i in a.supporting})
                for actor in malicious_actors
            ]
        )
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
        mine = [attributions[d] for d in incident.detection_ids]
        if index in pairs:
            kind = "matched"
        elif any(weights[index]):
            kind = "fragment"
        elif mine and all(not a.supported and a.source in lookalikes for a in mine):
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
        flagged = [
            i
            for i in incidents
            if any(
                not attributions[d].supported and attributions[d].source == actor
                for d in i.detection_ids
            )
        ]
        c.lookalike_detection_flagged += bool(flagged)
        c.lookalike_verdict_flagged += any(i.verdict == "malicious" for i in flagged)

    # Grouping (§7.4), unit = detection
    for index, incident in enumerate(incidents):
        c.purity_numerator += max(counts[index], default=0)
        c.purity_denominator += len(incident.detection_ids)
    for col in range(len(malicious_actors)):
        column = [counts[i][col] for i in range(len(incidents))]
        if sum(column):
            c.completeness_numerator += max(column)
            c.completeness_denominator += sum(column)
    return c
