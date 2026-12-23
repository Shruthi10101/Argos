"""Metric definitions (docs/EVALUATION.md §7) on hand-built runs with hand-calculated answers."""

from datetime import UTC, datetime, timedelta

import pytest
from argos_evaluation.behaviour import BENIGN_CORE, SHORT_SERIES, TOO_FEW_GUESSES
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
BG_NET = EventLabel("bg-net-web", False, "background")

LOGIN, FIRST_SEEN, BEACON = (
    "auth.failed_then_successful_login",
    "net.first_seen_destination_after_login",
    "net.beacon_periodicity",
)


def login(did, ids, trigger=None):
    return DetectionObs(did, LOGIN, ids, trigger or ids[-1], {"success_event_id": ids[-1]})


def first_seen(did, login_id, connection, trigger=None):
    return DetectionObs(
        did, FIRST_SEEN, (login_id, connection), trigger or connection, {"login_event_id": login_id}
    )


def beacon(did, ids, trigger=None):
    return DetectionObs(did, BEACON, ids, trigger or ids[-1])


def worked_example() -> RunObs:
    """The example worked by hand in ``test_worked_example_counts``.

    Events (one per minute; host web unless noted): e1-e3 attacker guesses, e4 attacker success,
    e5 benign login, e6 attacker C2, e7-e9 typo failures and e10 typo success (look-alike, host db),
    e11-e15 attacker C2, e16 attacker discovery (never cited), e17 benign connection.

    Behavioural support:
      d1 login e1-e4         supported (4 essential)
      d2 first-seen e5 e6    supported (e6 essential, e5 legitimate context)
      d3 beacon e6 e11-e15   supported (6 essential)
      d4 login e7-e10        unsupported: benign success (look-alike)
      d5 first-seen e4 e17   unsupported: benign connection, though half the citations are malicious
      d6 beacon e11-e15 e17  unsupported: 5-connection series, though 5 of 6 citations are malicious
    """
    labels = {f"e{k}": ATTACKER for k in range(1, 5)}
    labels |= {"e5": BG, "e6": C2, "e7": TYPO, "e8": TYPO, "e9": TYPO, "e10": TYPO}
    labels |= {f"e{k}": C2 for k in range(11, 16)}
    labels |= {"e16": DISCOVERY, "e17": BG_NET}
    events = [EventObs(f"e{k}", _t(k), k, "db" if 7 <= k <= 10 else "web") for k in range(1, 18)]
    c2 = ("e11", "e12", "e13", "e14", "e15")
    detections = [
        login("d1", ("e1", "e2", "e3", "e4")),
        first_seen("d2", "e5", "e6"),
        beacon("d3", ("e6", *c2)),
        login("d4", ("e7", "e8", "e9", "e10")),
        first_seen("d5", "e4", "e17"),
        beacon("d6", (*c2, "e17"), trigger="e15"),  # recorded trigger differs from the proxy
    ]
    incidents = [
        IncidentObs("I1", ("d1", "d2"), _t(1), "malicious", "credential_compromise"),
        IncidentObs("I2", ("d3",), _t(6), "malicious", "credential_compromise"),
        IncidentObs("I3", ("d4",), _t(7), "benign", "user_typo"),
        IncidentObs("I4", ("d5",), _t(4), "undetermined", "credential_compromise"),
        IncidentObs("I5", ("d6",), _t(11), "undetermined", "credential_compromise"),
    ]
    return RunObs(
        variant_id="v",
        family="f",
        seed=1,
        events=events,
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
    assert c.malicious_events == 11  # e1-e4, e6, e11-e16
    # Primary: behavioural support
    assert (c.detections, c.supported_detections, c.unsupported_detections) == (6, 3, 3)
    assert (c.supported_with_context, c.supported_with_unrelated) == (1, 0)  # d2
    assert dict(c.unsupported_reasons) == {BENIGN_CORE: 2, SHORT_SERIES: 1}
    assert dict(c.detector_total) == {LOGIN: 2, FIRST_SEEN: 2, BEACON: 2}
    assert dict(c.detector_supported) == {LOGIN: 1, FIRST_SEEN: 1, BEACON: 1}
    # Secondary: citation share accepts d1 d2 d3 d5 d6; d5 and d6 are behaviourally unsupported
    assert (c.share_supported, c.share_yes_behaviour_no, c.share_no_behaviour_yes) == (5, 2, 0)
    # Secondary: trigger
    assert (c.triggers_recorded, c.trigger_proxy_disagreements) == (6, 1)  # d6: e15 vs e17
    assert c.unsupported_with_malicious_trigger == 1  # d6
    assert c.supported_with_benign_trigger == 0
    # Events: P = e1-e15 and e17 (16), 10 malicious
    assert (c.cited_events, c.cited_malicious_events) == (16, 10)
    assert c.essential_events == 10  # e1-e4, e6, e11-e15
    assert c.context_events == 1  # e5
    assert c.unrelated_events == 0
    assert c.unsupported_only_events == 5  # e7-e10, e17
    assert c.malicious_outside_essential == 0
    # Actors
    assert (c.malicious_actors, c.detected_actors) == (1, 1)
    assert (c.lookalike_actors, c.lookalike_detection_flagged, c.lookalike_verdict_flagged) == (
        1,
        1,
        0,
    )
    # Incidents: essential overlap with actor-0 is I1 5, I2 6; one slot, so I2 (6) is matched.
    assert (c.incidents, c.matched_incidents) == (5, 1)
    assert (c.fragment_incidents, c.lookalike_incidents, c.false_incidents) == (1, 1, 2)
    assert (c.purity_numerator, c.purity_denominator) == (3, 6)  # 2+1+0+0+0 over 6
    assert (c.completeness_numerator, c.completeness_denominator) == (2, 3)
    assert (c.hypothesis_scored, c.hypothesis_top1_correct) == (1, 1)
    assert c.verdicts["matched"]["malicious"] == 1
    assert c.verdicts["fragment"]["malicious"] == 1
    assert c.verdicts["lookalike"]["benign"] == 1
    assert c.verdicts["false"]["undetermined"] == 2
    assert dict(c.per_phase_total) == {
        "credential_access": 4,
        "command_and_control": 6,
        "discovery": 1,
    }
    assert dict(c.per_phase_essential) == {"credential_access": 4, "command_and_control": 6}
    assert c.missed == [] and c.merged == []


def test_worked_example_ratios():
    s = section(score_run(worked_example()), variants=1, variant_recalls=[])
    assert s.detection.precision.value == pytest.approx(3 / 6)
    assert s.detection.actor_recall.value == 1.0
    assert s.detection.f1.value is None
    assert "recall over actors" in (s.detection.f1.undefined or "")
    assert s.event.precision.value == pytest.approx(10 / 16)
    assert s.event.recall.value == pytest.approx(10 / 11)
    assert s.event.f1.value == pytest.approx(20 / 27)
    assert s.malicious_evidence_coverage.value == pytest.approx(10 / 11)
    composition = s.citation_composition
    assert (
        composition.essential
        + composition.legitimate_context
        + composition.unrelated
        + composition.unsupported_only
        == composition.cited_events
    )
    assert s.incident.precision.value == pytest.approx(1 / 5)
    assert s.incident.recall.value == 1.0
    assert s.incident.f1.value == pytest.approx(1 / 3)
    assert s.grouping_purity.value == pytest.approx(0.5)
    assert s.grouping_completeness.value == pytest.approx(2 / 3)
    assert s.per_phase_evidence_coverage["discovery"].value == 0.0
    assert s.attribution.per_detector_support[LOGIN].value == 0.5


def _attr(run, index):
    return attribute(run.detections[index], {e.event_id: e for e in run.events}, run.labels)


def test_attribution_records_roles_and_diagnostics():
    run = worked_example()
    d2 = _attr(run, 1)
    assert d2.supported and d2.actor == "actor-0"
    assert d2.essential == {"e6"} and d2.context == {"e5"} and not d2.unrelated
    d5 = _attr(run, 4)
    assert not d5.supported and d5.reason == BENIGN_CORE and d5.share_supported
    assert d5.source == "actor-0"  # tie between actor-0 and bg-net-web goes to the smaller name


def test_proxy_trigger_is_the_newest_cited_event():
    events = [EventObs("a", _t(1), 0), EventObs("b", _t(2), 1), EventObs("c", _t(2), 2)]
    labels = {"a": BG, "b": BG, "c": ATTACKER}
    a = attribute(DetectionObs("d", "x", ("a", "b", "c")), {e.event_id: e for e in events}, labels)
    assert a.trigger_source == "proxy" and a.trigger_event_id == "c"  # same time, later order
    assert a.trigger_malicious and not a.supported


def test_uncited_recorded_trigger_falls_back_to_proxy():
    events = _events(2)
    a = attribute(
        DetectionObs("d", "x", ("e1", "e2"), "elsewhere"),
        {e.event_id: e for e in events},
        {"e1": ATTACKER, "e2": BG},
    )
    assert a.trigger_source == "proxy" and a.trigger_event_id == "e2"


def test_repeated_citations_count_once():
    events = _events(4)
    labels = {"e1": ATTACKER, "e2": ATTACKER, "e3": ATTACKER, "e4": ATTACKER}
    a = attribute(
        login("d", ("e1", "e1", "e2", "e3", "e3", "e4")), {e.event_id: e for e in events}, labels
    )
    assert a.cited == ("e1", "e2", "e3", "e4") and a.supported


def _two_attackers(incidents, detections):
    other = EventLabel("actor-1", True, "credential_access")
    labels = {f"a{k}": ATTACKER for k in range(4)} | {f"b{k}": other for k in range(4)}
    events = [EventObs(eid, _t(k), k, "web") for k, eid in enumerate(labels)]
    return RunObs(
        variant_id="v",
        family="f",
        seed=3,
        events=events,
        labels=labels,
        detections=detections,
        incidents=incidents,
        actors={"actor-0": ActorTruth(True), "actor-1": ActorTruth(True)},
    )


A_LOGIN = ("a0", "a1", "a2", "a3")
B_LOGIN = ("b0", "b1", "b2", "b3")


def test_merged_actor_is_detected_but_not_matched():
    detections = [login("d1", A_LOGIN), login("d2", B_LOGIN)]
    incident = IncidentObs("I", ("d1", "d2"), _t(0), "malicious", None)
    c = score_run(_two_attackers([incident], detections))
    assert (c.detected_actors, c.matched_incidents) == (2, 1)
    # Equal overlap (4 and 4): the lexicographic tie-break gives the incident to actor-0.
    assert c.merged == ["v/seed-3/actor-1"] and c.missed == []
    assert (c.purity_numerator, c.purity_denominator) == (1, 2)


def test_two_incidents_two_actors_both_matched():
    detections = [login("d1", A_LOGIN), login("d2", B_LOGIN)]
    incidents = [
        IncidentObs("I1", ("d1",), _t(0), "malicious", None),
        IncidentObs("I2", ("d2",), _t(4), "malicious", None),
    ]
    c = score_run(_two_attackers(incidents, detections))
    assert c.matched_incidents == 2 and c.merged == [] and c.missed == []


def test_missed_actor_is_listed():
    run = _two_attackers(
        [IncidentObs("I", ("d1",), _t(0), "malicious", None)], [login("d1", A_LOGIN)]
    )
    assert score_run(run).missed == ["v/seed-3/actor-1"]


def test_mixed_actor_login_is_an_unsupported_finding():
    # actor-1 succeeds after 2 of its own guesses; 2 guesses are actor-0's.
    run = _two_attackers(
        [IncidentObs("I", ("d1",), _t(0), "malicious", None)],
        [login("d1", ("a0", "a1", "b0", "b1", "b3"))],
    )
    c = score_run(run)
    assert c.supported_detections == 0 and dict(c.unsupported_reasons) == {TOO_FEW_GUESSES: 1}
    assert c.share_yes_behaviour_no == 1
    assert sorted(c.missed) == ["v/seed-3/actor-0", "v/seed-3/actor-1"]
    assert c.false_incidents == 1


def test_quiet_run_gives_undefined_not_zero():
    run = RunObs("v", "f", 1, _events(2), {"e1": BG, "e2": BG}, [], [], {})
    s = section(score_run(run), variants=1, variant_recalls=[])
    for value in (
        s.detection.precision,
        s.detection.actor_recall,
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
    assert total.per_phase_total["credential_access"] == 8
    assert total.unsupported_reasons[BENIGN_CORE] == 4


# --- statistical dependence: actors sharing a run are not independent (§8.2) ------------------


def test_two_malicious_actors_in_one_run_are_clustered():
    run = _two_attackers(
        [IncidentObs("I", ("d1",), _t(0), "malicious", None)], [login("d1", A_LOGIN)]
    )
    c = score_run(run)
    assert (c.clustered_malicious_runs, c.clustered_lookalike_runs) == (1, 0)
    # one of two actors detected, so the run does not count as fully detected
    assert (c.runs_with_malicious, c.runs_all_malicious_detected) == (1, 0)


def test_clustered_actors_get_no_wilson_interval_but_runs_do():
    # Twelve runs: in each, two attackers; actor-0 detected, actor-1 detected in 6 runs only.
    total = RunCounts()
    for k in range(12):
        detections = [login("d1", A_LOGIN)] + ([login("d2", B_LOGIN)] if k < 6 else [])
        incidents = [
            IncidentObs(f"I{i}", (d.detection_id,), _t(0), "malicious", None)
            for i, d in enumerate(detections)
        ]
        total.add(score_run(_two_attackers(incidents, detections)))
    s = section(total, variants=1, variant_recalls=[])
    recall = s.detection.actor_recall
    assert (recall.numerator, recall.denominator) == (18, 24)
    assert recall.interval is None
    assert recall.interval_withheld and "12 run(s)" in recall.interval_withheld
    assert s.incident.recall.interval is None and s.incident.recall.interval_withheld
    runs = s.detection.run_recall
    assert (runs.numerator, runs.denominator) == (6, 12)
    assert runs.interval is not None and runs.interval.method == "wilson"


def _one_attacker():
    labels = {f"a{k}": ATTACKER for k in range(4)}
    return RunObs(
        variant_id="v",
        family="f",
        seed=1,
        events=[EventObs(eid, _t(k), k, "web") for k, eid in enumerate(labels)],
        labels=labels,
        detections=[login("d1", A_LOGIN)],
        incidents=[IncidentObs("I", ("d1",), _t(0), "malicious", None)],
        actors={"actor-0": ActorTruth(True)},
    )


def test_single_actor_runs_keep_their_wilson_interval():
    total = RunCounts()
    for _ in range(10):
        total.add(score_run(_one_attacker()))
    s = section(total, variants=1, variant_recalls=[])
    assert s.detection.actor_recall.interval is not None
    assert s.detection.actor_recall.interval_withheld is None


def test_strata_pooling_several_variants_withhold_wilson_intervals():
    total = RunCounts()
    for _ in range(10):
        total.add(score_run(_one_attacker()))
    s = section(total, variants=2, variant_recalls=[])
    for r in (s.detection.actor_recall, s.detection.run_recall, s.incident.recall):
        assert r.interval is None
        assert "variants share each seed" in (r.interval_withheld or "")
    assert (s.detection.run_recall.numerator, s.detection.run_recall.denominator) == (10, 10)
