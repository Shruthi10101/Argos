"""The reviewer's hand-calculated response-evaluation examples, as regression tests.

Source: the independent reviewer's Phase 2 implementation guidance, §3.3 (R1-R12), §3.4
(A1-A10 and the overlapping-control case), §3.5 (proposals), §3.6 (several actors in one
incident) and §3.7 (conditional versus end-to-end). Every expected value below is the
reviewer's, copied from the guidance; none was derived from Argos's output.

The verifier's verdict and Argos's per-action outcome are inputs, as in the guidance: some rows
deliberately describe incorrect verifier decisions. The reviewer's class names map to this
package's as follows: "unobserved" is ``unobserved``; "correct refusal, unsuccessful
containment" is ``unsuccessful_containment_reported``; "false verification" is
``false_verification_of_containment``; the rest are the same words in snake case.

Notation (guidance §3.3): B blocks the malicious destination, S blocks the malicious login
source, D disables the compromised account, X is an unrelated action.
"""

from collections import Counter

import pytest
from argos_evaluation import response
from argos_evaluation.harness import pair
from argos_evaluation.metrics import BOOT_COLUMNS, RunCounts
from argos_evaluation.observe import ActorTruth, PathObs, RunObs, WindowEvent
from argos_evaluation.ratios import ratio
from argos_evaluation.schema import section

B = ("block_ip", "91.234.33.20")
S = ("block_ip", "185.220.101.45")
D = ("disable_account", "admin")
X = ("block_ip", "8.8.8.8")


def ev(outcome, *, by=None, involves=(), actor="focal", malicious=True):
    return WindowEvent(actor, malicious, outcome, by, frozenset(involves))


def run_path(controls, window, passed, outcomes=None, actor="focal", members=("focal",)):
    return PathObs(
        actor=actor,
        incident_id="I",
        path="required",
        approved=tuple(controls),
        passed=passed,
        action_outcomes=dict(outcomes or {}),
        window=tuple(window),
        incident_actors=frozenset(members),
    )


# --- §3.3 incident-level verification examples ---------------------------------------------------

DESTINATION_BLOCKED = ev("blocked", by=B, involves=[B])
DESTINATION_SUCCEEDS = ev("success", involves=[B])
OTHER_CHANNEL_SUCCEEDS = ev("success", involves=[("block_ip", "203.0.113.9")])

INCIDENT_EXAMPLES = {
    "R1": ((B,), [DESTINATION_BLOCKED] * 3, True, "contained_observed", "correct_resolution"),
    "R2": (
        (S,),
        [DESTINATION_SUCCEEDS],
        False,
        "not_contained",
        "unsuccessful_containment_reported",
    ),
    # correct credentials refused because the account is disabled
    "R3": (
        (D,),
        [ev("failure", by=D, involves=[D])],
        True,
        "contained_observed",
        "correct_resolution",
    ),
    # an independent login fails solely because the credentials are wrong
    "R4": ((S,), [ev("failure", involves=[D])], True, "inconclusive", "unsupported_resolution"),
    # the source firewall stops the login before the account is checked
    "R5": (
        (S, D),
        [ev("blocked", by=S, involves=[S, D])],
        True,
        "contained_observed",
        "correct_resolution",
    ),
    "R6": (
        (B,),
        [DESTINATION_BLOCKED, OTHER_CHANNEL_SUCCEEDS],
        True,
        "not_contained",
        "false_verification_of_containment",
    ),
    "R7": ((B,), [], True, "unobserved", "unsupported_resolution"),
    "R8": ((B,), [], False, "unobserved", "conservative_refusal"),
    "R9": ((B,), [DESTINATION_BLOCKED] * 2, False, "contained_observed", "false_failure"),
    "R10": ((S,), [ev("failure", involves=[D])], False, "inconclusive", "conservative_refusal"),
    "R11": (
        (S,),
        [DESTINATION_SUCCEEDS],
        True,
        "not_contained",
        "false_verification_of_containment",
    ),
    "R12": (
        (B,),
        [DESTINATION_BLOCKED, OTHER_CHANNEL_SUCCEEDS],
        False,
        "not_contained",
        "unsuccessful_containment_reported",
    ),
}


@pytest.mark.parametrize("example", sorted(INCIDENT_EXAMPLES))
def test_incident_example_truth_and_classification(example):
    controls, window, passed, truth, outcome = INCIDENT_EXAMPLES[example]
    path = run_path(controls, window, passed)
    assert response.containment_truth(path) == truth
    assert response.named_outcome(path) == outcome


def _incident_grid() -> dict[str, dict[str, int]]:
    grid = {t: dict.fromkeys(response.VERIFICATION, 0) for t in response.CONTAINMENT}
    for controls, window, passed, _, _ in INCIDENT_EXAMPLES.values():
        path = run_path(controls, window, passed)
        grid[response.containment_truth(path)]["passed" if passed else "failed"] += 1
    return grid


def test_incident_confusion_matrix():
    assert _incident_grid() == {
        "contained_observed": {"passed": 3, "failed": 1},
        "not_contained": {"passed": 2, "failed": 2},
        "inconclusive": {"passed": 1, "failed": 1},
        "unobserved": {"passed": 1, "failed": 1},
    }


EXPECTED_INCIDENT_METRICS = {
    "observed_containment": (4, 12),
    "unsuccessful_containment": (4, 12),
    "inconclusive_or_unobserved": (4, 12),
    "false_verification_given_continuation": (2, 4),
    "false_verification_of_containment": (2, 12),
    "supported_resolution_among_passed": (3, 7),
    "unsupported_resolution_among_passed": (2, 7),
    "false_resolution_among_passed": (2, 7),
    "false_failure_given_containment": (1, 4),
}


def test_incident_aggregate_metrics_and_invariants():
    found = response.incident_metrics(_incident_grid())
    for name, expected in EXPECTED_INCIDENT_METRICS.items():
        assert found[name] == expected, name
    assert sum(sum(row.values()) for row in _incident_grid().values()) == 12
    passed = 7
    assert (
        found["supported_resolution_among_passed"][0]
        + found["unsupported_resolution_among_passed"][0]
        + found["false_resolution_among_passed"][0]
        == passed
    )
    assert ratio(*found["observed_containment"]).value == pytest.approx(0.3333, abs=5e-5)
    assert ratio(*found["false_verification_of_containment"]).value == pytest.approx(
        0.1667, abs=5e-5
    )
    assert ratio(*found["supported_resolution_among_passed"]).value == pytest.approx(
        0.4286, abs=5e-5
    )


def test_the_reported_path_result_carries_the_same_figures():
    """The same twelve paths through ``score_paths`` and ``section``, as a real run reports."""
    actors, paths = {}, []
    for index, (controls, window, passed, _, _) in enumerate(INCIDENT_EXAMPLES.values()):
        actor = f"actor-{index}"
        actors[actor] = ActorTruth(True, required_actions=frozenset(controls))
        relabelled = [
            WindowEvent(actor, e.malicious, e.outcome, e.prevented_by, e.involves) for e in window
        ]
        paths.append(run_path(controls, relabelled, passed, actor=actor, members=(actor,)))
    run = RunObs("v", "f", 1, [], {}, [], [], actors, responses=paths)
    c = RunCounts(runs=1, malicious_actors=len(actors))
    response.score_paths(c, run, detected=set(actors))
    c.per_run = [(1, tuple(0 for _ in BOOT_COLUMNS))]
    reported = section(c, variants=1, variant_recalls=[]).response.paths["required"]
    for name, (k, d) in EXPECTED_INCIDENT_METRICS.items():
        got = reported.verification_metrics[name]
        assert (got.numerator, got.denominator) == (k, d), name
    assert reported.named_outcomes == {
        "correct_resolution": 3,
        "false_failure": 1,
        "unsupported_resolution": 2,
        "conservative_refusal": 2,
        "false_verification_of_containment": 2,
        "unsuccessful_containment_reported": 2,
    }


# --- §3.4 per-action examples -------------------------------------------------------------------

ACTION_EXAMPLES = {
    "A1": (B, [ev("blocked", by=B, involves=[B])], "effective_observed", "verified"),
    "A2": (D, [ev("failure", by=D, involves=[D])], "effective_observed", "verified"),
    "A3": (S, [], "no_attempt", "unverified"),
    "A4": (D, [ev("blocked", by=S, involves=[S, D])], "inconclusive", "unverified"),
    "A5": (B, [ev("success", involves=[B])], "ineffective", "failed"),
    "A6": (
        B,
        [ev("blocked", by=B, involves=[B]), ev("success", involves=[B])],
        "ineffective",
        "verified",
    ),
    "A7": (D, [ev("failure", involves=[D])], "inconclusive", "verified"),
    "A8": (B, [], "no_attempt", "verified"),
    "A9": (B, [ev("blocked", by=B, involves=[B])], "effective_observed", "unverified"),
    "A10": (D, [ev("success", involves=[D])], "ineffective", "failed"),
}


@pytest.mark.parametrize("example", sorted(ACTION_EXAMPLES))
def test_action_example_truth(example):
    action, window, truth, _ = ACTION_EXAMPLES[example]
    controls = (action, S) if example == "A4" else (action,)
    assert response.action_truth(run_path(controls, window, True), action) == truth


def test_action_confusion_matrix_and_metrics():
    grid = {t: dict.fromkeys(response.ACTION_OUTCOMES, 0) for t in response.ACTION_TRUTH}
    for _, _, truth, reported in ACTION_EXAMPLES.values():
        grid[truth][reported] += 1
    assert grid == {
        "effective_observed": {"verified": 2, "failed": 0, "unverified": 1},
        "ineffective": {"verified": 1, "failed": 2, "unverified": 0},
        "inconclusive": {"verified": 1, "failed": 0, "unverified": 1},
        "no_attempt": {"verified": 1, "failed": 0, "unverified": 1},
    }
    assert response.action_metrics(grid) == {
        "supported_among_verified": (2, 5),
        "false_among_verified": (1, 5),
        "unsupported_among_verified": (2, 5),
        "ineffective_reported_failed": (2, 3),
    }


def test_overlapping_controls_credit_only_the_preventing_control():
    """R5: one prevented login cannot establish both controls."""
    path = run_path((S, D), INCIDENT_EXAMPLES["R5"][1], True)
    assert response.containment_truth(path) == "contained_observed"
    assert response.action_truth(path, S) == "effective_observed"
    assert response.action_truth(path, D) == "inconclusive"


# --- §3.5 proposals -----------------------------------------------------------------------------

R, V = frozenset({B}), frozenset({S, D})


@pytest.mark.parametrize(
    ("proposed", "precision", "recall", "required_runs", "insufficient_runs"),
    [
        ({B, S, X}, (2, 3), (1, 1), True, True),
        ({B}, (1, 1), (1, 1), True, False),
        ({S, D}, (2, 2), (0, 1), False, True),
        ({X}, (0, 1), (0, 1), False, False),
        (set(), (0, 0), (0, 1), False, False),
        # {B, B, S} after deduplication, with B written in another canonical-equal form
        ({pair(*B), pair("block_ip", "91.234.33.20"), S}, (2, 2), (1, 1), True, True),
    ],
)
def test_proposal_examples(proposed, precision, recall, required_runs, insufficient_runs):
    valid, incorrect, required = response.proposal_scores(proposed, R, V)
    assert (valid, len(proposed)) == precision
    assert incorrect == len(proposed) - valid
    assert (required, len(R)) == recall
    reason, approve = response.path_plan("required", R, V, proposed)
    assert (reason is None) is required_runs
    assert approve == (R if required_runs else frozenset())
    reason, approve = response.path_plan("insufficient", R, V, proposed)
    assert (reason is None) is insufficient_runs
    assert approve == (frozenset(proposed & V) if insufficient_runs else frozenset())


def test_proposal_edge_cases():
    assert ratio(0, 0).value is None  # {} has undefined precision, never 0 or 1
    # the wrong action type on the correct target is incorrect
    assert response.proposal_scores({("disable_account", B[1])}, R, V) == (0, 1, 0)
    # equivalent IP representations are one pair; account names keep their exact identity
    assert pair("block_ip", "2001:DB8:0:0::1") == pair("block_ip", "2001:db8::1")
    assert pair("disable_account", "Admin") != pair("disable_account", "admin")
    # empty R: no applicable required response, so the required path is not runnable
    assert response.path_plan("required", frozenset(), V, {S}) == (
        "no required actions labelled",
        frozenset(),
    )


# --- §3.6 several malicious actors in one incident ------------------------------------------------


def test_focal_containment_does_not_erase_another_actors_activity():
    """A is matched and contained by its own block; B, merged into A's incident, keeps going."""
    b_a = ("block_ip", "198.51.100.7")  # A's required block
    b_b = ("block_ip", "198.51.100.8")  # B's required block, never proposed
    window = [
        ev("blocked", by=b_a, involves=[b_a], actor="A"),
        ev("success", involves=[b_b], actor="B"),
    ]
    a_path = run_path((b_a,), window, True, actor="A", members=("A", "B"))
    # Did B-A prevent A's activity? Yes. Did the matched actor's required response work? Yes.
    assert response.containment_truth(a_path) == "contained_observed"
    assert response.named_outcome(a_path) == "correct_resolution"
    # Was B contained, and was the whole incident safely resolved? No.
    assert len(response.residual_events(a_path)) == 1
    b_path = PathObs("B", "", "required", not_runnable="no matched incident")
    actors = {
        "A": ActorTruth(True, required_actions=frozenset({b_a})),
        "B": ActorTruth(True, required_actions=frozenset({b_b})),
    }
    run = RunObs("v", "f", 1, [], {}, [], [], actors, responses=[a_path, b_path])
    c = RunCounts(runs=1, malicious_actors=2)
    response.score_paths(c, run, detected={"A", "B"})
    # Was the incident-wide verification correct? No: it passed with B still active.
    assert c.residual_passed["required"] == 1
    # B's matching failure stays in the funnel; no incident is invented for it.
    assert c.e2e_stages == Counter({"contained_observed": 1, "merged_actor": 1})
    assert (c.e2e_actors, c.e2e_success) == (2, 1)


# --- §3.7 conditional success versus end-to-end effectiveness ------------------------------------


def test_funnel_example():
    stages = dict.fromkeys(response.FUNNEL_STAGES, 0) | {
        "missed_actor": 20,  # 100 eligible, 80 detected
        "merged_actor": 10,  # 70 matched
        "missing_required_proposal": 20,  # 50 with every required proposal
        "execution_failed": 5,  # 45 executed
        "not_contained": 9,
        "contained_observed": 36,
    }
    assert sum(stages.values()) == 100
    found = response.funnel_metrics(stages, resolved=32)
    assert found == {
        "detection_actor_recall": (80, 100),
        "incident_recall": (70, 100),
        "required_proposal_availability": (50, 70),
        "execution_success": (45, 50),
        "conditional_observed_containment": (36, 45),
        "verification_sensitivity": (32, 36),
        "end_to_end_supported_resolution": (32, 100),
    }
    assert ratio(*found["required_proposal_availability"]).value == pytest.approx(0.7143, abs=5e-5)
    assert ratio(*found["verification_sensitivity"]).value == pytest.approx(0.8889, abs=5e-5)
    # The conditional 80% must not stand in for the 32% end to end.
    assert ratio(*found["conditional_observed_containment"]).value == pytest.approx(0.8)
    assert ratio(*found["end_to_end_supported_resolution"]).value == pytest.approx(0.32)


# --- Codex final review, M3: action units that share a run are not independent -------------------


def _action_section(controls):
    """Ten runs (seeds 1-10), each one required path approving ``controls``, every action
    verified and effective, through ``score_paths`` and ``section``."""
    c = RunCounts()
    for seed in range(1, 11):
        actors = {"focal": ActorTruth(True, required_actions=frozenset(controls))}
        window = [ev("blocked", by=a, involves=[a]) for a in controls]
        path = run_path(controls, window, True, outcomes=dict.fromkeys(controls, "verified"))
        one = RunCounts(runs=1, malicious_actors=1)
        run = RunObs("v", "f", seed, [], {}, [], [], actors, responses=[path])
        response.score_paths(one, run, {"focal"})
        one.per_run = [(seed, tuple(0 for _ in BOOT_COLUMNS))]
        c.add(one)
    return section(c, variants=1, variant_recalls=[]).response.paths["required"]


def test_action_intervals_are_withheld_when_a_run_contributes_several_actions():
    single = _action_section((B,))
    assert single.action_metrics["supported_among_verified"].interval is not None  # 10 runs
    several = _action_section((B, D))
    supported = several.action_metrics["supported_among_verified"]
    assert (supported.numerator, supported.denominator) == (20, 20)  # the estimate is unchanged
    assert supported.interval is None
    assert "units are clustered: 10 run(s)" in str(supported.interval_withheld)
    # Path-level proportions still have one path per run, so they keep their interval.
    assert several.contained_observed.interval is not None
