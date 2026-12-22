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
    """The example worked by hand in this module's tests.

    e1-e3 brute force (actor-0), e4 benign login, e5-e6 beacons (actor-0), e7-e8 typo look-alike
    (actor-1), e9 benign connection, e10 discovery (actor-0, never cited).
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
        DetectionObs("d2", "first_seen", ("e4", "e5"), "e5"),  # benign login as context
        DetectionObs("d3", "beacon", ("e5", "e6"), "e6"),
        DetectionObs("d4", "login", ("e7", "e8"), "e8"),  # look-alike
        DetectionObs("d5", "first_seen", ("e6", "e9"), "e9"),  # benign trigger, cites e6
    ]
    incidents = [
        IncidentObs("I1", ("d1", "d2"), _t(1), "malicious", "credential_compromise"),
        IncidentObs("I2", ("d3",), _t(5), "malicious", "credential_compromise"),
        IncidentObs("I3", ("d4",), _t(7), "benign", "user_typo"),
        IncidentObs("I4", ("d5",), _t(6), "undetermined", "credential_compromise"),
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
    assert (c.detections, c.true_detections, c.false_detections) == (5, 3, 2)
    assert c.detected_malicious_events == 5  # e1 e2 e3 e5 e6
    assert c.falsely_flagged_events == 3  # e7 e8 e9 (e6 is already detected)
    assert c.context_citations == 1  # e4
    assert c.false_citing_malicious == 1  # d5 cites e6
    assert (c.malicious_actors, c.detected_actors) == (1, 1)
    assert (c.incidents, c.matched_incidents) == (4, 1)
    assert (c.fragment_incidents, c.lookalike_incidents, c.false_incidents) == (1, 1, 1)
    assert (c.purity_numerator, c.purity_denominator) == (3, 5)  # 2 + 1 + 0 + 0 over 5
    assert (c.completeness_numerator, c.completeness_denominator) == (2, 3)
    assert (c.lookalike_actors, c.lookalike_detection_flagged, c.lookalike_verdict_flagged) == (
        1,
        1,
        0,
    )
    assert (c.hypothesis_scored, c.hypothesis_top1_correct) == (1, 1)
    assert c.verdicts["matched"]["malicious"] == 1
    assert c.verdicts["fragment"]["malicious"] == 1
    assert c.verdicts["lookalike"]["benign"] == 1
    assert c.verdicts["false"]["undetermined"] == 1
    assert dict(c.per_phase_total) == {
        "credential_access": 3,
        "command_and_control": 2,
        "discovery": 1,
    }
    assert dict(c.per_phase_detected) == {"credential_access": 3, "command_and_control": 2}
    assert c.missed == [] and c.merged == []


def test_worked_example_ratios():
    s = section(score_run(worked_example()), variants=1, variant_recalls=[])
    assert s.detection.precision.value == pytest.approx(3 / 5)
    assert s.detection.recall.value == 1.0
    assert s.event.precision.value == pytest.approx(5 / 8)
    assert s.event.recall.value == pytest.approx(5 / 6)
    assert s.event.f1.value == pytest.approx(2 * (5 / 8) * (5 / 6) / (5 / 8 + 5 / 6))
    assert s.incident.precision.value == pytest.approx(1 / 4)
    assert s.incident.recall.value == 1.0
    assert s.incident.f1.value == pytest.approx(0.4)
    assert s.grouping_purity.value == pytest.approx(0.6)
    assert s.grouping_completeness.value == pytest.approx(2 / 3)
    assert s.per_phase_event_recall["discovery"].value == 0.0


def test_attribution_partitions_citations():
    run = worked_example()
    events = {e.event_id: e for e in run.events}
    a = attribute(run.detections[1], events, run.labels)
    assert a.true and a.actor == "actor-0"
    assert a.supporting == {"e5"} and a.context == {"e4"} and not a.cross_actor


def test_proxy_trigger_uses_newest_event_then_order():
    events = [EventObs("a", _t(1), 0), EventObs("b", _t(2), 1), EventObs("c", _t(2), 2)]
    labels = {"a": BG, "b": BG, "c": ATTACKER}
    a = attribute(DetectionObs("d", "x", ("a", "b", "c")), {e.event_id: e for e in events}, labels)
    assert a.trigger_source == "proxy" and a.trigger_event_id == "c" and a.true


def test_recorded_trigger_wins_over_proxy_and_disagreement_is_counted():
    # Out-of-order delivery: the detector fired on e1 (malicious) after a newer benign e2 arrived.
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
    assert c.true_detections == 1
    assert (c.triggers_recorded, c.trigger_proxy_disagreements) == (1, 1)
    assert c.hypothesis_no_template == 1  # expected_hypothesis is None


def test_trigger_not_cited_falls_back_to_proxy():
    events = _events(2)
    a = attribute(
        DetectionObs("d", "x", ("e1", "e2"), "elsewhere"),
        {e.event_id: e for e in events},
        {"e1": ATTACKER, "e2": BG},
    )
    assert a.trigger_source == "proxy" and a.trigger_event_id == "e2" and not a.true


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
    run = _two_attackers(
        [IncidentObs("I", ("d1", "d2", "d3"), _t(1), "malicious", None)], detections
    )
    c = score_run(run)
    assert (c.detected_actors, c.matched_incidents) == (2, 1)
    assert c.merged == ["v/seed-3/actor-1"] and c.missed == []
    assert (c.purity_numerator, c.purity_denominator) == (2, 3)


def test_missed_actor_is_listed():
    run = _two_attackers(
        [IncidentObs("I", ("d1",), _t(1), "malicious", None)],
        [DetectionObs("d1", "x", ("e1",), "e1")],
    )
    c = score_run(run)
    assert c.missed == ["v/seed-3/actor-1"]
    assert c.cross_actor_citations == 0


def test_cross_actor_citation_counted():
    run = _two_attackers(
        [IncidentObs("I", ("d1",), _t(1), "malicious", None)],
        [DetectionObs("d1", "x", ("e2", "e3"), "e2")],
    )
    c = score_run(run)
    assert (c.true_citing_other_actor, c.cross_actor_citations) == (1, 1)


def test_quiet_run_gives_undefined_not_zero():
    run = RunObs("v", "f", 1, _events(2), {"e1": BG, "e2": BG}, [], [], {})
    s = section(score_run(run), variants=1, variant_recalls=[])
    for value in (s.detection.precision, s.detection.recall, s.incident.precision):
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
    assert (total.runs, total.detections, total.matched_incidents) == (2, 10, 2)
    assert total.verdicts["lookalike"]["benign"] == 2
    assert total.per_phase_total["credential_access"] == 6
