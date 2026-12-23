"""Response, containment and the remaining §7 metrics, on hand-built observations with
hand-calculated answers, plus the response paths on real simulator runs.

The examples are the implementer's own. The reviewer's hand-calculated examples are in
``test_reviewer_response_examples.py``; two rows here changed when the rubric was aligned with
them (marked below).
"""

import shutil
from dataclasses import replace
from datetime import UTC, datetime, timedelta

import pytest
from argos_evaluation import response
from argos_evaluation.harness import observe, respond, variants
from argos_evaluation.manifest import DATA, ActorLabel, load_manifest
from argos_evaluation.metrics import BOOT_COLUMNS, RunCounts, score_run
from argos_evaluation.observe import (
    ActorTruth,
    DetectionObs,
    EventLabel,
    EventObs,
    IncidentObs,
    PathObs,
    RunObs,
    WindowEvent,
)
from argos_evaluation.ratios import cluster_bootstrap
from argos_evaluation.schema import latency, section
from pydantic import ValidationError

from tests.evaluation.test_input_integrity import _edit_labels, _refused, _rewrite
from tests.evaluation.test_metrics import worked_example

C2_IP, SOURCE_IP, USER = "91.234.33.20", "185.220.101.45", "admin"
BLOCK_C2, BLOCK_SOURCE, DISABLE = (
    ("block_ip", C2_IP),
    ("block_ip", SOURCE_IP),
    (
        "disable_account",
        USER,
    ),
)


def ev(actor="actor-0", outcome="success", prevented_by=None, involves=(), malicious=True):
    return WindowEvent(actor, malicious, outcome, prevented_by, frozenset(involves))


def path(window=(), passed=True, approved=(BLOCK_C2,), outcomes=None, members=("actor-0",)):
    return PathObs(
        actor="actor-0",
        incident_id="I",
        path="required",
        approved=approved,
        passed=passed,
        action_outcomes=outcomes or {},
        window=tuple(window),
        incident_actors=frozenset(members),
    )


# --- containment truth and named outcomes (§7.11) ---------------------------------------------


def test_containment_truth_classes():
    assert response.containment_truth(path([])) == "unobserved"
    # benign and other actors' events say nothing about the focal actor
    assert response.containment_truth(path([ev(malicious=False), ev("actor-1")])) == ("unobserved")
    blocked = ev(outcome="blocked", prevented_by=BLOCK_C2, involves=[BLOCK_C2])
    failed = ev(outcome="failure", prevented_by=DISABLE, involves=[DISABLE])
    both = (BLOCK_C2, DISABLE)
    assert response.containment_truth(path([blocked, failed], approved=both)) == (
        "contained_observed"
    )
    assert response.containment_truth(path([blocked, ev()])) == "not_contained"
    # Containment must be attributed to an executed control (guidance §3.2): a failure with no
    # preventing control, or one stopped by a control the path did not execute, is not shown.
    wrong_password = ev(outcome="failure", involves=[DISABLE])
    assert response.containment_truth(path([blocked, wrong_password])) == "inconclusive"
    assert response.containment_truth(path([blocked, failed])) == "inconclusive"


@pytest.mark.parametrize(
    ("window", "passed", "outcome"),
    [
        ([ev(outcome="blocked", prevented_by=BLOCK_C2)], True, "correct_resolution"),
        ([], True, "unsupported_resolution"),
        ([ev(outcome="blocked", prevented_by=BLOCK_C2)], False, "false_failure"),
        # Changed by the guidance's rubric (§3.3, R8): refusing to resolve with nothing observed
        # is conservative, not a false failure.
        ([], False, "conservative_refusal"),
        ([ev(outcome="failure")], True, "unsupported_resolution"),
        ([ev(outcome="failure")], False, "conservative_refusal"),
        ([ev()], True, "false_verification_of_containment"),
        ([ev()], False, "unsuccessful_containment_reported"),
    ],
)
def test_named_outcomes(window, passed, outcome):
    assert response.named_outcome(path(window, passed)) == outcome


# --- control-specific action truth -------------------------------------------------------------


def test_action_truth_is_control_specific():
    by_c2 = ev(outcome="blocked", prevented_by=BLOCK_C2, involves=[BLOCK_C2])
    assert response.action_truth(path([by_c2]), BLOCK_C2) == "effective_observed"
    assert response.action_truth(path([by_c2]), BLOCK_SOURCE) == "no_attempt"
    # A login from a blocked source by a disabled user: the source block stopped it (it is
    # checked first), so the account action cannot be shown to work in this window.
    both = ev(outcome="blocked", prevented_by=BLOCK_SOURCE, involves=[BLOCK_SOURCE, DISABLE])
    assert response.action_truth(path([both]), BLOCK_SOURCE) == "effective_observed"
    assert response.action_truth(path([both]), DISABLE) == "inconclusive"
    # Any success involving the target makes the action ineffective, even beside a block.
    assert response.action_truth(path([by_c2, ev(involves=[BLOCK_C2])]), BLOCK_C2) == (
        "ineffective"
    )
    # A benign event involving the target is not an attempt.
    assert response.action_truth(path([ev(malicious=False, involves=[DISABLE])]), DISABLE) == (
        "no_attempt"
    )


def test_residual_activity_is_incident_wide_and_kept_apart():
    window = [
        ev(outcome="blocked", prevented_by=BLOCK_C2),
        ev("actor-1"),
        ev("actor-1"),
        ev("actor-2"),
    ]
    contained = path(window, members=("actor-0", "actor-1"))
    assert response.containment_truth(contained) == "contained_observed"
    # actor-2 is not in the incident, so its success is not residual activity of this incident
    assert len(response.residual_events(contained)) == 2


# --- proposals (§7.10), worked example extended ------------------------------------------------


def _with_proposals() -> RunObs:
    run = worked_example()
    truth = ActorTruth(
        True,
        "credential_compromise",
        required_actions=frozenset({BLOCK_C2, ("block_ip", "8.8.8.8")}),
        insufficient_actions=frozenset({BLOCK_SOURCE}),
    )
    proposals = {
        # matched (I2): one required, one insufficient, one wrong type on a required target
        "I2": (BLOCK_C2, BLOCK_SOURCE, ("disable_account", C2_IP)),
        "I3": (("disable_account", "bob"),),  # look-alike incident
    }
    incidents = [replace(i, proposals=proposals.get(i.incident_id, ())) for i in run.incidents]
    return replace(run, incidents=incidents, actors={**run.actors, "actor-0": truth})


def test_proposal_counts_hand_calculated():
    c = score_run(_with_proposals())
    assert (c.proposals_on_matched, c.proposals_valid, c.proposals_incorrect) == (3, 2, 1)
    assert (c.required_total, c.required_proposed) == (2, 1)
    # I3 is the look-alike incident, I4 and I5 are false: 3 incidents, one with 1 pair
    assert (c.lookalike_or_false_incidents, c.unnecessary_incidents) == (3, 1)
    assert c.unnecessary_proposals == 1
    assert c.lookalike_action_proposed == 1
    s = section(c, variants=1, variant_recalls=[]).response.proposals
    assert s.precision.value == pytest.approx(2 / 3)
    assert s.required_recall.value == pytest.approx(1 / 2)


# --- path scoring and end-to-end ---------------------------------------------------------------


def _run_with_paths(paths, actors) -> RunObs:
    return RunObs("v", "f", 1, [], {}, [], [], actors, responses=list(paths))


def test_path_scoring_and_end_to_end_hand_calculated():
    actors = {
        "actor-0": ActorTruth(True, required_actions=frozenset({BLOCK_C2})),
        "actor-1": ActorTruth(True, required_actions=frozenset({("block_ip", "1.2.3.4")})),
        "actor-2": ActorTruth(True),  # no labelled required actions: outside end-to-end
    }
    blocked = ev(outcome="blocked", prevented_by=BLOCK_C2, involves=[BLOCK_C2])
    paths = [
        path([blocked], True, outcomes={BLOCK_C2: "verified"}),
        replace(
            path([ev(involves=[BLOCK_SOURCE])], True, approved=(BLOCK_SOURCE,)),
            path="insufficient",
            action_outcomes={BLOCK_SOURCE: "verified"},
        ),
        PathObs("actor-1", "I2", "required", not_runnable="a required action was not proposed"),
        PathObs("actor-2", "", "required", not_runnable="no matched incident"),
    ]
    c = RunCounts()
    response.score_paths(c, _run_with_paths(paths, actors))
    assert dict(c.path_runnable) == {"required": 1, "insufficient": 1}
    assert dict(c.path_not_runnable["required"]) == {
        "a required action was not proposed": 1,
        "no matched incident": 1,
    }
    assert c.containment["required/contained_observed"]["passed"] == 1
    assert c.containment["insufficient/not_contained"]["passed"] == 1  # verification error
    assert c.action_truth["required/effective_observed"]["verified"] == 1
    assert c.action_truth["insufficient/ineffective"]["verified"] == 1
    assert (c.e2e_actors, c.e2e_success, c.e2e_clustered_runs) == (2, 1, 1)
    c.runs, c.per_run = 1, [(1, tuple(0 for _ in BOOT_COLUMNS))]  # as score_run would add
    c.malicious_actors = 3
    s = section(c, variants=1, variant_recalls=[]).response
    insufficient = s.paths["insufficient"]
    assert insufficient.false_verification_of_containment.value == 1.0
    assert insufficient.verification_correct.value == 0.0
    assert insufficient.named_outcomes["false_verification_of_containment"] == 1
    assert s.paths["required"].contained_observed.value == 1.0
    assert s.paths["required"].verification_correct.value == 1.0
    assert s.end_to_end.value == pytest.approx(1 / 2)
    # The funnel accounts for both eligible actors; actor-2 has no applicable response.
    assert s.funnel.stages["contained_observed"] == 1
    assert s.funnel.stages["missing_required_proposal"] == 1
    assert s.funnel.no_applicable_response == 1
    assert s.funnel.end_to_end_all_malicious.value == pytest.approx(1 / 3)


@pytest.fixture
def data_copy(tmp_path):
    target = tmp_path / "data"
    shutil.copytree(DATA, target)
    return target


def test_lookalike_labels_carry_no_actions(data_copy):
    # checked after maliciousness agrees with the scenario, so that refusal is reported first
    _edit_labels(
        data_copy,
        "development/admin_typo_lookalike.labels.yaml",
        lambda r: r["actors"]["actor-0"].update(required_actions=[["disable_account", "admin"]]),
    )
    _rewrite(data_copy)
    _refused(data_copy, "look-alike actor-0 has actions")


def test_action_targets_must_be_the_actors_own_parameters(data_copy):
    _edit_labels(
        data_copy,
        "development/brute_force_c2.labels.yaml",
        lambda r: r["actors"]["actor-0"].update(required_actions=[["block_ip", "8.8.8.8"]]),
    )
    _rewrite(data_copy)
    _refused(data_copy, "block_ip 8.8.8.8 names no parameter of that actor")


def test_action_pairs_are_well_formed():
    with pytest.raises(ValidationError, match="both required and insufficient"):
        ActorLabel(
            malicious=True, required_actions=(BLOCK_C2,), valid_insufficient_actions=(BLOCK_C2,)
        )
    with pytest.raises(ValidationError, match="canonical IP"):
        ActorLabel(malicious=True, required_actions=(("block_ip", "091.234.33.20"),))


# --- time to detect, misses, background and look-alike ranking --------------------------------


def test_time_to_detect_and_miss_breakdown_hand_calculated():
    c = score_run(worked_example())
    # actor-0's first malicious event is e1 (minute 1). Its supported detections have no own
    # time here, so each takes its newest cited event: d1 e4 (4), d2 e6 (6), d3 e15 (15).
    assert c.latencies == [180.0]
    # credential_access: first e1 (1), d1 at 4. command_and_control: first e6 (6), d2 at 6.
    assert dict(c.phase_latencies) == {"command_and_control": [0.0], "credential_access": [180.0]}
    # discovery (e16) is behaviour no criterion claims
    assert (c.claimable_malicious_events, c.unclaimable_malicious_events) == (10, 1)
    assert (c.missed_detection, c.missed_unsupported_behaviour) == (0, 0)
    # The detection's own time wins over its newest cited event.
    run = worked_example()
    detections = [
        replace(d, time=run.events[4].time) if d.detection_id == "d1" else d for d in run.detections
    ]
    assert score_run(replace(run, detections=detections)).latencies == [240.0]


def test_missed_actor_with_only_unclaimable_behaviour_is_unsupported_behaviour():
    labels = {
        "x1": EventLabel("actor-0", True, "collection"),
        "x2": EventLabel("actor-1", True, "credential_access"),
    }
    t = datetime(2026, 1, 1, tzinfo=UTC)
    run = RunObs(
        "v",
        "f",
        1,
        [EventObs("x1", t, 0), EventObs("x2", t + timedelta(seconds=1), 1)],
        labels,
        [],
        [],
        {"actor-0": ActorTruth(True), "actor-1": ActorTruth(True)},
    )
    c = score_run(run)
    assert (c.missed_unsupported_behaviour, c.missed_detection) == (1, 1)


def test_latency_percentiles_need_five_detected_actors():
    few = latency([30.0, 10.0], missed=1)
    assert few.p50 is None and few.values == (10.0, 30.0) and few.maximum == 30.0
    many = latency([50.0, 10.0, 40.0, 20.0, 30.0], missed=0)
    # nearest rank: p50 = ceil(2.5) = 3rd value, p95 = ceil(4.75) = 5th
    assert (many.p50, many.p95, many.maximum, many.values) == (30.0, 50.0, 50.0, None)


def test_background_rate_per_inventory_entity_day():
    t = datetime(2026, 1, 1, tzinfo=UTC)
    bg = EventLabel("bg-net-web", False, "background")
    events = [EventObs(f"b{k}", t + timedelta(minutes=k), k) for k in range(6)]
    run = RunObs(
        "v",
        "f",
        1,
        events,
        {e.event_id: bg for e in events},
        [DetectionObs("d", "net.beacon_periodicity", tuple(e.event_id for e in events))],
        [IncidentObs("I", ("d",), t, "undetermined", None)],
        {},
        entities=7,
        window_days=0.125,
    )
    c = score_run(run)
    assert (c.background_unsupported, c.exposure_entity_days, c.false_incidents) == (1, 0.875, 1)
    b = section(c, variants=1, variant_recalls=[]).background
    assert b.unsupported_per_entity_day.value == pytest.approx(1 / 0.875, abs=1e-6)
    assert b.false_incidents_per_run.value == 1.0


def test_lookalike_ranking_hand_calculated():
    c = score_run(worked_example())
    # I3 is the only look-alike incident; its top hypothesis is the expected user_typo
    assert (c.lookalike_ranking_scored, c.lookalike_ranking_correct) == (1, 1)
    assert (c.lookalike_incident_flagged, c.lookalike_action_proposed) == (1, 0)
    run = worked_example()
    wrong = [
        replace(i, top_hypothesis="credential_compromise") if i.incident_id == "I3" else i
        for i in run.incidents
    ]
    assert score_run(replace(run, incidents=wrong)).lookalike_ranking_correct == 0


# --- seed-paired cluster bootstrap (§8.2) ------------------------------------------------------


def test_bootstrap_keeps_same_seed_runs_together():
    rows = [(1, 2)] * 20
    # 20 runs of two variants on seeds 1-10: only 10 clusters
    paired = cluster_bootstrap(rows, [(0, 1)], clusters=[k % 10 for k in range(20)])
    assert paired[0] is not None and paired[0].clusters == 10
    # 20 runs of two variants on seeds 1-5: 5 clusters, too few for an interval
    assert cluster_bootstrap(rows, [(0, 1)], clusters=[k % 5 for k in range(20)]) == [None]
    # every cluster has ratio 1/2, so every resample does too
    assert (paired[0].low, paired[0].high) == (0.5, 0.5)


def test_bootstrap_is_deterministic_and_brackets_the_estimate():
    rows = [(k % 3, 3) for k in range(30)]
    first = cluster_bootstrap(rows, [(0, 1)])[0]
    assert first == cluster_bootstrap(rows, [(0, 1)])[0]
    assert first is not None and first.low <= 1 / 3 <= first.high


def test_section_qualifies_paired_bootstrap_intervals():
    total = RunCounts()
    for seed in range(1, 11):
        for variant in ("a", "b"):
            total.add(score_run(replace(worked_example(), variant_id=variant, seed=seed)))
    assert len(total.per_run) == 20 and len(total.per_run[0][1]) == len(BOOT_COLUMNS)
    interval = section(total, variants=2, variant_recalls=[]).detection.precision.interval
    assert interval is not None and interval.clusters == 10
    assert "seed-paired" in (interval.qualification or "")


# --- the response paths on real simulator runs -------------------------------------------------


@pytest.fixture(scope="module")
def development():
    return {v.variant_id: v for v in variants(load_manifest("development"))}


def test_brute_force_paths_on_the_simulator(development):
    variant = development["brute_force_c2"]
    run = observe(variant, 1)
    assert run.incidents[0].proposals == (BLOCK_SOURCE, BLOCK_C2, DISABLE)
    found = {p.path: p for p in respond(variant, 1, run)}
    required, insufficient = found["required"], found["insufficient"]
    # Blocking the C2 server stops the beacon: every focal event in the window is blocked by it.
    assert required.approved == (BLOCK_C2,)
    focal = response.focal_events(required)
    assert focal and all(e.outcome == "blocked" and e.prevented_by == BLOCK_C2 for e in focal)
    assert response.named_outcome(required) == "correct_resolution"
    assert response.action_truth(required, BLOCK_C2) == "effective_observed"
    # Blocking the source and disabling the account leave the implant beaconing.
    assert insufficient.approved == (BLOCK_SOURCE, DISABLE)
    assert response.containment_truth(insufficient) == "not_contained"
    assert response.named_outcome(insufficient) == "unsuccessful_containment_reported"
    assert response.action_truth(insufficient, BLOCK_SOURCE) == "no_attempt"


def test_paths_that_cannot_run_say_why(development):
    run = observe(development["dev-c2b-01"], 1)
    reasons = {p.path: p.not_runnable for p in respond(development["dev-c2b-01"], 1, run)}
    assert reasons == {
        "required": "a required action was not proposed",
        "insufficient": "no valid-insufficient actions labelled",
    }
    insider = development["dev-ins-01"]
    reasons = {p.path: p.not_runnable for p in respond(insider, 1, observe(insider, 1))}
    assert reasons == {"required": "no matched incident", "insufficient": "no matched incident"}
