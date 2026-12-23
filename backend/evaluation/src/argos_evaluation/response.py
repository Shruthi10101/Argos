"""Response proposal and containment metrics (docs/EVALUATION.md §7.10, §7.11). Pure functions.

The harness runs each scripted response path on a fresh platform and records what happened in
the verification window (``PathObs``). This module only classifies those observations; it never
runs anything.

Classes:

* **Containment truth** of the focal actor, over its malicious events in the window *W*, in
  this precedence (the reviewer's rubric, implementation guidance §3.2):

  - ``not_contained``: some event succeeded;
  - ``contained_observed``: *W* is non-empty and every event in it was stopped by one of the
    path's executed (approved) controls (its ``prevented_by``);
  - ``inconclusive``: none succeeded, but at least one failed without being attributed to an
    executed control (a wrong password, say), so the window does not show containment;
  - ``unobserved``: *W* is empty.
* **Named outcome**: containment truth crossed with the verification verdict (§7.11 table).
  ``inconclusive`` or ``unobserved`` with ``passed`` is an unsupported resolution; with
  ``failed`` it is a conservative refusal, not a false failure.
* **Action truth** of one approved pair, over the malicious events in the window that the pair
  acts on (its IP as source or destination, or its account as user):

  - ``no_attempt``: no such event;
  - ``ineffective``: one of them succeeded;
  - ``effective_observed``: none succeeded, and at least one was stopped by this pair itself;
  - ``inconclusive``: none succeeded, but every stop is attributed to some other control, so the
    window cannot show whether this pair works (prevention is control-specific: the simulator's
    ``prevented_by``).
* **Residual malicious activity**: successful malicious events in the window from the other
  malicious actors with detections in the same incident. The focal actor's containment says
  nothing about them; they are reported next to it, never folded in.
"""

from __future__ import annotations

from collections import Counter
from typing import TYPE_CHECKING

from argos_evaluation.observe import Pair, PathObs, RunObs, WindowEvent

if TYPE_CHECKING:
    from argos_evaluation.metrics import RunCounts

PATHS = ("required", "insufficient")
CONTAINMENT = ("contained_observed", "inconclusive", "unobserved", "not_contained")
VERIFICATION = ("passed", "failed")
ACTION_TRUTH = ("effective_observed", "inconclusive", "ineffective", "no_attempt")
ACTION_OUTCOMES = ("verified", "failed", "unverified")
NAMED_OUTCOMES = {
    ("contained_observed", "passed"): "correct_resolution",
    ("contained_observed", "failed"): "false_failure",
    ("inconclusive", "passed"): "unsupported_resolution",
    ("inconclusive", "failed"): "conservative_refusal",
    ("unobserved", "passed"): "unsupported_resolution",
    ("unobserved", "failed"): "conservative_refusal",
    ("not_contained", "passed"): "false_verification_of_containment",
    ("not_contained", "failed"): "unsuccessful_containment_reported",
}
# End-to-end funnel stages (guidance §3.7), one per malicious actor with labelled required
# actions; the stage is where its required path stopped, or the containment truth it reached.
FUNNEL_STAGES = (
    "missed_actor",
    "merged_actor",
    "missing_required_proposal",
    "execution_failed",
    "unobserved",
    "inconclusive",
    "not_contained",
    "contained_observed",
)


def focal_events(path: PathObs) -> list[WindowEvent]:
    return [e for e in path.window if e.malicious and e.actor == path.actor]


def containment_truth(path: PathObs) -> str:
    focal = focal_events(path)
    if not focal:
        return "unobserved"
    if any(e.outcome == "success" for e in focal):
        return "not_contained"
    executed = set(path.approved)
    if all(e.prevented_by in executed for e in focal):
        return "contained_observed"
    return "inconclusive"


def named_outcome(path: PathObs) -> str:
    if path.passed is None:
        raise ValueError("a path that ran has a verification verdict")
    return NAMED_OUTCOMES[(containment_truth(path), "passed" if path.passed else "failed")]


def action_truth(path: PathObs, pair: tuple[str, str]) -> str:
    acting = [e for e in path.window if e.malicious and pair in e.involves]
    if not acting:
        return "no_attempt"
    if any(e.outcome == "success" for e in acting):
        return "ineffective"
    if any(e.prevented_by == pair for e in acting):
        return "effective_observed"
    return "inconclusive"


def residual_events(path: PathObs) -> list[WindowEvent]:
    others = path.incident_actors - {path.actor}
    return [e for e in path.window if e.malicious and e.actor in others and e.outcome == "success"]


Fraction = tuple[int, int]  # (numerator, denominator); the caller attaches intervals


def incident_metrics(grid: dict[str, dict[str, int]]) -> dict[str, Fraction]:
    """Guidance §3.3 aggregates over one path's truth × verdict grid. The three passed
    categories partition the passed verifications."""
    total = sum(sum(row.values()) for row in grid.values())
    passed = sum(row["passed"] for row in grid.values())
    contained = sum(grid["contained_observed"].values())
    continued = sum(grid["not_contained"].values())
    open_truth = sum(grid["inconclusive"].values()) + sum(grid["unobserved"].values())
    unsupported = grid["inconclusive"]["passed"] + grid["unobserved"]["passed"]
    return {
        "observed_containment": (contained, total),
        "unsuccessful_containment": (continued, total),
        "inconclusive_or_unobserved": (open_truth, total),
        "false_verification_given_continuation": (grid["not_contained"]["passed"], continued),
        "false_verification_of_containment": (grid["not_contained"]["passed"], total),
        "supported_resolution_among_passed": (grid["contained_observed"]["passed"], passed),
        "unsupported_resolution_among_passed": (unsupported, passed),
        "false_resolution_among_passed": (grid["not_contained"]["passed"], passed),
        "false_failure_given_containment": (grid["contained_observed"]["failed"], contained),
        "verification_correct": (
            grid["contained_observed"]["passed"] + grid["not_contained"]["failed"],
            total,
        ),
    }


def action_metrics(grid: dict[str, dict[str, int]]) -> dict[str, Fraction]:
    """Guidance §3.4 aggregates over the action truth × reported outcome grid."""
    verified = sum(row["verified"] for row in grid.values())
    ineffective = sum(grid["ineffective"].values())
    return {
        "supported_among_verified": (grid["effective_observed"]["verified"], verified),
        "false_among_verified": (grid["ineffective"]["verified"], verified),
        "unsupported_among_verified": (
            grid["inconclusive"]["verified"] + grid["no_attempt"]["verified"],
            verified,
        ),
        "ineffective_reported_failed": (grid["ineffective"]["failed"], ineffective),
    }


def funnel_metrics(stages: dict[str, int], resolved: int) -> dict[str, Fraction]:
    """Guidance §3.7: each stage conditional on the previous one, and end to end. ``stages``
    counts eligible actors by ``FUNNEL_STAGES``; ``resolved`` counts those observed contained
    whose verification passed (supported verified resolution)."""
    eligible = sum(stages.values())
    detected = eligible - stages["missed_actor"]
    matched = detected - stages["merged_actor"]
    proposed = matched - stages["missing_required_proposal"]
    executed = proposed - stages["execution_failed"]
    contained = stages["contained_observed"]
    return {
        "detection_actor_recall": (detected, eligible),
        "incident_recall": (matched, eligible),
        "required_proposal_availability": (proposed, matched),
        "execution_success": (executed, proposed),
        "conditional_observed_containment": (contained, executed),
        "verification_sensitivity": (resolved, contained),
        "end_to_end_supported_resolution": (resolved, eligible),
    }


def path_plan(
    name: str, required: frozenset[Pair], insufficient: frozenset[Pair], proposed: set[Pair]
) -> tuple[str | None, frozenset[Pair]]:
    """(reason the path is not runnable, or None; the pairs it approves). §7.11, guidance §3.5:
    ``required`` runs when R ⊆ P and approves R; ``insufficient`` runs when P ∩ V ≠ ∅ and
    approves P ∩ V. A missing proposal is never treated as containment."""
    if name == "required":
        if not required:
            return "no required actions labelled", frozenset()
        if not required <= proposed:
            return "a required action was not proposed", frozenset()
        return None, required
    if not insufficient:
        return "no valid-insufficient actions labelled", frozenset()
    if not proposed & insufficient:
        return "no valid-insufficient action was proposed", frozenset()
    return None, frozenset(proposed & insufficient)


def proposal_scores(
    proposed: set[Pair], required: frozenset[Pair], insufficient: frozenset[Pair]
) -> tuple[int, int, int]:
    """(valid proposals, incorrect proposals, required pairs proposed) for one matched
    incident: precision is valid / |P|, required recall is the last / |R| (§7.10)."""
    valid = required | insufficient
    return len(proposed & valid), len(proposed - valid), len(proposed & required)


def score_proposals(
    c: RunCounts, run: RunObs, matched: dict[str, str], kinds: dict[str, str]
) -> None:
    """§7.10, over the detection-window run's incidents."""
    for incident in run.incidents:
        proposed = set(incident.proposals)
        kind = kinds[incident.incident_id]
        if kind == "matched":
            truth = run.actors[matched[incident.incident_id]]
            valid, incorrect, required = proposal_scores(
                proposed, truth.required_actions, truth.insufficient_actions
            )
            c.proposals_on_matched += len(proposed)
            c.proposals_valid += valid
            c.proposals_incorrect += incorrect
            c.required_total += len(truth.required_actions)
            c.required_proposed += required
        elif kind in ("lookalike", "false"):
            c.lookalike_or_false_incidents += 1
            c.unnecessary_proposals += len(proposed)
            c.unnecessary_incidents += bool(proposed)


def _stage(path: PathObs, detected: set[str]) -> str:
    """The funnel stage of an eligible actor, from its required path."""
    reason = path.not_runnable
    if reason == "no matched incident":
        return "merged_actor" if path.actor in detected else "missed_actor"
    if reason == "a required action was not proposed":
        return "missing_required_proposal"
    if reason is not None and reason.startswith("workflow refused"):
        return "execution_failed"
    if reason is not None:  # pragma: no cover - other reasons mean the actor is not eligible
        raise ValueError(f"unexpected reason for an eligible actor: {reason}")
    return containment_truth(path)


def score_paths(c: RunCounts, run: RunObs, detected: set[str] | None = None) -> None:
    """§7.11, over the response paths the harness ran for this run. ``detected`` holds the
    malicious actors with a supported detection, to split missed from merged actors."""
    detected = set() if detected is None else detected
    with_required = {a for a, t in run.actors.items() if t.malicious and t.required_actions}
    c.e2e_no_applicable += sum(
        1 for t in run.actors.values() if t.malicious and not t.required_actions
    )
    if run.responses:  # paths were evaluated: every eligible actor has a required path
        required_paths = {p.actor for p in run.responses if p.path == "required"}
        if not with_required <= required_paths:
            raise ValueError("an actor with required actions has no required path")
    e2e_success: set[str] = set()
    runnable: Counter[str] = Counter()
    approved: Counter[str] = Counter()  # action units this run adds to each path's grid
    for path in run.responses:
        if path.path == "required" and path.actor in with_required:
            c.e2e_stages[_stage(path, detected)] += 1
        if path.not_runnable is not None:
            c.path_not_runnable[path.path][path.not_runnable] += 1
            continue
        c.path_runnable[path.path] += 1
        runnable[path.path] += 1
        truth = containment_truth(path)
        verdict = "passed" if path.passed else "failed"
        c.containment[f"{path.path}/{truth}"][verdict] += 1
        residual = residual_events(path)
        c.residual_paths[path.path] += bool(residual)
        c.residual_passed[path.path] += bool(residual) and bool(path.passed)
        c.residual_events[path.path] += len(residual)
        approved[path.path] += len(path.approved)
        for pair in path.approved:
            outcome = path.action_outcomes.get(pair, "unverified")
            c.action_truth[f"{path.path}/{action_truth(path, pair)}"][outcome] += 1
        if path.path == "required" and truth == "contained_observed" and path.passed:
            e2e_success.add(path.actor)
    for name, n in runnable.items():
        c.path_clustered_runs[name] += n > 1
    for name, n in approved.items():
        c.action_clustered_runs[name] += n > 1
    c.e2e_actors += len(with_required)
    c.e2e_success += len(e2e_success & with_required)
    c.e2e_clustered_runs += len(with_required) > 1
