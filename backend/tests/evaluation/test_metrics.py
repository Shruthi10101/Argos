"""Metric definitions (docs/EVALUATION.md §7) on hand-built runs with hand-calculated answers."""

from datetime import UTC, datetime, timedelta

import pytest
from argos_evaluation.metrics import LabelError, RunCounts, attribute, score_run
from argos_evaluation.observe import (
    ActorTruth,
    DetectionObs,
    EventLabel,
    EventObs,
    IncidentObs,
    RunObs,
)
from argos_evaluation.schema import section

T0 = datetime(2026, 1, 1, tzinfo=UTC)


def _t(minute: int) -> datetime:
    return T0 + timedelta(minutes=minute)


def _events(n: int) -> list[EventObs]:
    return [EventObs(f"e{k}", _t(k), k) for k in range(1, n + 1)]


ATTACKER = EventLabel("actor-0", True, "credential_access")
C2 = EventLabel("actor-0", True, "command_and_control")
DISCOVERY = EventLabel("actor-0", True, "discovery")
TYPO = EventLabel("actor-1", False, "typo_login")
BG = EventLabel("bg-login-alice", False, "background")


def worked_example() -> RunObs:
    """The example worked by hand in ``test_worked_example_counts``.

    Events: e1-e3 brute force (actor-0), e4 benign login, e5-e6 beacons (actor-0), e7-e8 typo
    look-alike (actor-1), e9 benign connection, e10 discovery (actor-0).

    Detections and their behaviour support (share of cited events that are actor-0's):
      d1 e1 e2 e3   3/3 supported
      d2 e4 e5      1/2 supported (mixed; e4 is benign context)
      d3 e5 e6      2/2 supported
      d4 e7 e8      0/2 unsupported (look-alike source)
      d5 e6 e9      1/2 supported (mixed), although its recorded trigger e9 is benign
      d6 e9 e4 e10  1/3 unsupported, although its recorded trigger e10 is malicious
    """
    labels = {
        "e1": ATTACKER,
        "e2": ATTACKER,
        "e3": ATTACKER,
        "e4": BG,
        "e5": C2,
        "e6": C2,
        "e7": TYPO,
        "e8": TYPO,
        "e9": BG,
        "e10": DISCOVERY,
    }
    detections = [
        DetectionObs("d1", "login", ("e1", "e2", "e3"), "e3"),
        DetectionObs("d2", "first_seen", ("e4", "e5"), "e5"),
        DetectionObs("d3", "beacon", ("e5", "e6"), "e6"),
        DetectionObs("d4", "login", ("e7", "e8"), "e8"),
        DetectionObs("d5", "first_seen", ("e6", "e9"), "e9"),
        DetectionObs("d6", "other", ("e9", "e4", "e10"), "e10"),
    ]
    incidents = [
        IncidentObs("I1", ("d1", "d2"), _t(1), "malicious", "credential_compromise"),
        IncidentObs("I2", ("d3",), _t(5), "malicious", "credential_compromise"),
        IncidentObs("I3", ("d4",), _t(7), "benign", "user_typo"),
        IncidentObs("I4", ("d5",), _t(6), "undetermined", "credential_compromise"),
        IncidentObs("I5", ("d6",), _t(8), "undetermined", "credential_compromise"),
    ]
    return RunObs(
        variant_id="v",
        family="f",
        seed=1,
        events=_events(10),
        labels=labels,
        detections=detections,
        incidents=incidents,
        actors={
            "actor-0": ActorTruth(True, "credential_compromise"),
            "actor-1": ActorTruth(False, "user_typo"),
        },
    )


def test_worked_example_counts():
    c = score_run(worked_example())
    assert c.malicious_events == 6  # e1 e2 e3 e5 e6 e10
    # Primary attribution
    assert (c.detections, c.supported_detections, c.unsupported_detections) == (6, 4, 2)
    assert (c.mixed_support_detections, c.attribution_ties) == (2, 0)  # d2, d5
    # Secondary trigger diagnostics
    assert (c.triggers_recorded, c.triggers_proxy, c.trigger_proxy_disagreements) == (6, 0, 0)
    assert c.supported_with_benign_trigger == 1  # d5
    assert c.unsupported_with_malicious_trigger == 1  # d6
    # Events: P = all 10 cited events, 6 of them malicious
    assert (c.cited_events, c.cited_malicious_events) == (10, 6)
    assert c.attributed_malicious_events == 5  # e1 e2 e3 e5 e6
    assert c.other_malicious_citations == 1  # e10, cited only by unsupported d6
    assert c.benign_context_citations == 2  # e4 (d2), e9 (d5)
    assert c.benign_unsupported_citations == 2  # e7 e8
    # Actors
    assert (c.malicious_actors, c.detected_actors) == (1, 1)
    assert (c.lookalike_actors, c.lookalike_detection_flagged, c.lookalike_verdict_flagged) == (
        1,
        1,
        0,
    )
    # Incidents: evidence overlap with actor-0 is I1 4, I2 2, I4 1; I1 wins the single slot.
    assert (c.incidents, c.matched_incidents) == (5, 1)
    assert (c.fragment_incidents, c.lookalike_incidents, c.false_incidents) == (2, 1, 1)
    assert (c.purity_numerator, c.purity_denominator) == (4, 6)  # 2+1+0+1+0 over 6
    assert (c.completeness_numerator, c.completeness_denominator) == (2, 4)
    assert (c.hypothesis_scored, c.hypothesis_top1_correct) == (1, 1)
    assert c.verdicts["matched"]["malicious"] == 1
    assert dict(c.verdicts["fragment"]) == {"malicious": 1, "undetermined": 1}
    assert c.verdicts["lookalike"]["benign"] == 1
    assert c.verdicts["false"]["undetermined"] == 1
    assert dict(c.per_phase_total) == {
        "credential_access": 3,
        "command_and_control": 2,
        "discovery": 1,
    }
    assert dict(c.per_phase_attributed) == {"credential_access": 3, "command_and_control": 2}
    assert c.missed == [] and c.merged == []


def test_worked_example_ratios():
    s = section(score_run(worked_example()), variants=1, variant_recalls=[])
    assert s.detection.precision.value == pytest.approx(4 / 6)
    assert s.detection.recall.value == 1.0
    assert s.event.precision.value == pytest.approx(6 / 10)
    assert s.event.recall.value == 1.0
    assert s.event.f1.value == pytest.approx(0.75)
    assert s.malicious_evidence_coverage.value == pytest.approx(5 / 6)
    composition = s.citation_composition
    assert (
        composition.attributed_malicious
        + composition.other_malicious
        + composition.benign_context
        + composition.benign_unsupported
        == composition.cited_events
    )
    assert s.incident.precision.value == pytest.approx(1 / 5)
    assert s.incident.recall.value == 1.0
    assert s.incident.f1.value == pytest.approx(1 / 3)
    assert s.grouping_purity.value == pytest.approx(4 / 6)
    assert s.grouping_completeness.value == pytest.approx(0.5)
    assert s.per_phase_evidence_coverage["discovery"].value == 0.0


def _attr(run, index):
    return attribute(run.detections[index], {e.event_id: e for e in run.events}, run.labels)


def test_supported_detection_partitions_citations():
    a = _attr(worked_example(), 1)  # d2
    assert a.supported and a.actor == "actor-0" and a.support == 1
    assert a.supporting == {"e5"} and a.context == {"e4"} and not a.cross_actor


def test_malicious_trigger_alone_does_not_make_a_detection_correct():
    a = _attr(worked_example(), 5)  # d6: trigger e10 malicious, 1 of 3 cited events
    assert a.trigger_malicious and not a.supported and a.actor is None
    assert a.source == "bg-login-alice" and not a.supporting and not a.context


def test_benign_trigger_does_not_make_supported_evidence_wrong():
    a = _attr(worked_example(), 4)  # d5: trigger e9 benign, half the evidence actor-0's
    assert a.supported and not a.trigger_malicious and a.actor == "actor-0"


def test_proxy_trigger_is_the_newest_cited_event():
    events = [EventObs("a", _t(1), 0), EventObs("b", _t(2), 1), EventObs("c", _t(2), 2)]
    labels = {"a": BG, "b": BG, "c": ATTACKER}
    a = attribute(DetectionObs("d", "x", ("a", "b", "c")), {e.event_id: e for e in events}, labels)
    assert a.trigger_source == "proxy" and a.trigger_event_id == "c"  # same time, later order
    assert a.trigger_malicious and not a.supported  # 1 of 3


def test_recorded_trigger_disagreeing_with_proxy_is_counted():
    # Out-of-order delivery: the detector fired on e1 after a newer e2 had arrived.
    run = RunObs(
        variant_id="v",
        family="f",
        seed=1,
        events=_events(2),
        labels={"e1": ATTACKER, "e2": BG},
        detections=[DetectionObs("d", "x", ("e1", "e2"), "e1")],
        incidents=[IncidentObs("I", ("d",), _t(1), "malicious", None)],
        actors={"actor-0": ActorTruth(True)},
    )
    c = score_run(run)
    assert c.supported_detections == 1
    assert (c.triggers_recorded, c.trigger_proxy_disagreements) == (1, 1)
    assert c.hypothesis_no_template == 1  # expected_hypothesis is None


def test_uncited_recorded_trigger_falls_back_to_proxy():
    events = _events(2)
    a = attribute(
        DetectionObs("d", "x", ("e1", "e2"), "elsewhere"),
        {e.event_id: e for e in events},
        {"e1": ATTACKER, "e2": BG},
    )
    assert a.trigger_source == "proxy" and a.trigger_event_id == "e2"


def test_repeated_citations_count_once():
    events = _events(2)
    a = attribute(
        DetectionObs("d", "x", ("e1", "e2", "e2", "e2")),
        {e.event_id: e for e in events},
        {"e1": ATTACKER, "e2": BG},
    )
    assert a.cited == ("e1", "e2") and a.supported  # 1 of 2 distinct events


def _two_attackers(incidents, detections):
    other = EventLabel("actor-1", True, "credential_access")
    return RunObs(
        variant_id="v",
        family="f",
        seed=3,
        events=_events(4),
        labels={"e1": ATTACKER, "e2": ATTACKER, "e3": other, "e4": BG},
        detections=detections,
        incidents=incidents,
        actors={"actor-0": ActorTruth(True), "actor-1": ActorTruth(True)},
    )


def test_merged_actor_is_detected_but_not_matched():
    detections = [
        DetectionObs("d1", "x", ("e1",), "e1"),
        DetectionObs("d2", "x", ("e2",), "e2"),
        DetectionObs("d3", "x", ("e3",), "e3"),
    ]
    incident = IncidentObs("I", ("d1", "d2", "d3"), _t(1), "malicious", None)
    c = score_run(_two_attackers([incident], detections))
    assert (c.detected_actors, c.matched_incidents) == (2, 1)
    assert c.merged == ["v/seed-3/actor-1"] and c.missed == []  # overlap 2 beats 1
    assert (c.purity_numerator, c.purity_denominator) == (2, 3)


def test_missed_actor_is_listed():
    run = _two_attackers(
        [IncidentObs("I", ("d1",), _t(1), "malicious", None)],
        [DetectionObs("d1", "x", ("e1",), "e1")],
    )
    assert score_run(run).missed == ["v/seed-3/actor-1"]


def test_actor_tie_goes_to_smallest_name_and_is_counted():
    run = _two_attackers(
        [IncidentObs("I", ("d1",), _t(1), "malicious", None)],
        [DetectionObs("d1", "x", ("e2", "e3"), "e3")],
    )
    a = _attr(run, 0)
    assert a.supported and a.actor == "actor-0" and a.actor_tie and a.cross_actor == {"e3"}
    c = score_run(run)
    assert (c.attribution_ties, c.trigger_actor_differs) == (1, 1)
    assert c.other_malicious_citations == 1 and c.missed == ["v/seed-3/actor-1"]


def test_quiet_run_gives_undefined_not_zero():
    run = RunObs("v", "f", 1, _events(2), {"e1": BG, "e2": BG}, [], [], {})
    s = section(score_run(run), variants=1, variant_recalls=[])
    for value in (
        s.detection.precision,
        s.detection.recall,
        s.event.precision,
        s.incident.precision,
    ):
        assert value.value is None and value.undefined
    assert s.detection.f1.value is None


@pytest.mark.parametrize(
    "change",
    ["missing_label", "unknown_actor", "disagreeing_actor", "duplicate", "unknown_detection"],
)
def test_bad_ground_truth_is_refused(change):
    run = worked_example()
    if change == "missing_label":
        del run.labels["e10"]
    elif change == "unknown_actor":
        del run.actors["actor-1"]
    elif change == "disagreeing_actor":
        run.actors["actor-1"] = ActorTruth(True)
    elif change == "duplicate":
        run.detections.append(run.detections[0])
    else:
        run.incidents.append(IncidentObs("I9", ("nope",), _t(1), "benign", None))
    with pytest.raises(LabelError):
        score_run(run)


def test_counts_add_up_across_runs():
    total = RunCounts()
    total.add(score_run(worked_example()))
    total.add(score_run(worked_example()))
    assert (total.runs, total.detections, total.matched_incidents) == (2, 12, 2)
    assert total.verdicts["lookalike"]["benign"] == 2
    assert total.per_phase_total["credential_access"] == 6
