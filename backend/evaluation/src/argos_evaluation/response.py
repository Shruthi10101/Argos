"""Response proposal and containment metrics (docs/EVALUATION.md §7.10, §7.11). Pure functions.

The harness runs each scripted response path on a fresh platform and records what happened in
the verification window (``PathObs``). This module only classifies those observations; it never
runs anything.

Classes:

* **Containment truth** of the focal actor, over its malicious events in the window *W*:
  ``not_contained`` (some event succeeded), ``contained_observed`` (*W* non-empty, none
  succeeded) or ``contained_unobserved`` (*W* empty).
* **Named outcome**: containment truth crossed with the verification verdict (§7.11 table).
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

from argos_evaluation.observe import PathObs, RunObs, WindowEvent

if TYPE_CHECKING:
    from argos_evaluation.metrics import RunCounts

PATHS = ("required", "insufficient")
CONTAINMENT = ("contained_observed", "contained_unobserved", "not_contained")
VERIFICATION = ("passed", "failed")
ACTION_TRUTH = ("effective_observed", "inconclusive", "ineffective", "no_attempt")
ACTION_OUTCOMES = ("verified", "failed", "unverified")
NAMED_OUTCOMES = {
    ("contained_observed", "passed"): "correct_resolution",
    ("contained_unobserved", "passed"): "unsupported_resolution",
    ("contained_observed", "failed"): "false_failure",
    ("contained_unobserved", "failed"): "false_failure",
    ("not_contained", "passed"): "false_verification_of_containment",
    ("not_contained", "failed"): "unsuccessful_containment_reported",
}


def focal_events(path: PathObs) -> list[WindowEvent]:
    return [e for e in path.window if e.malicious and e.actor == path.actor]


def containment_truth(path: PathObs) -> str:
    focal = focal_events(path)
    if any(e.outcome == "success" for e in focal):
        return "not_contained"
    return "contained_observed" if focal else "contained_unobserved"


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


def score_proposals(
    c: RunCounts, run: RunObs, matched: dict[str, str], kinds: dict[str, str]
) -> None:
    """§7.10, over the detection-window run's incidents."""
    for incident in run.incidents:
        proposed = set(incident.proposals)
        kind = kinds[incident.incident_id]
        if kind == "matched":
            truth = run.actors[matched[incident.incident_id]]
            valid = truth.required_actions | truth.insufficient_actions
            c.proposals_on_matched += len(proposed)
            c.proposals_valid += len(proposed & valid)
            c.proposals_incorrect += len(proposed - valid)
            c.required_total += len(truth.required_actions)
            c.required_proposed += len(proposed & truth.required_actions)
        elif kind in ("lookalike", "false"):
            c.lookalike_or_false_incidents += 1
            c.unnecessary_proposals += len(proposed)
            c.unnecessary_incidents += bool(proposed)


def score_paths(c: RunCounts, run: RunObs) -> None:
    """§7.11, over the response paths the harness ran for this run."""
    with_required = {a for a, t in run.actors.items() if t.malicious and t.required_actions}
    e2e_success: set[str] = set()
    runnable: Counter[str] = Counter()
    for path in run.responses:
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
        c.residual_events[path.path] += len(residual)
        for pair in path.approved:
            outcome = path.action_outcomes.get(pair, "unverified")
            c.action_truth[f"{path.path}/{action_truth(path, pair)}"][outcome] += 1
        if path.path == "required" and truth == "contained_observed" and path.passed:
            e2e_success.add(path.actor)
    for name, n in runnable.items():
        c.path_clustered_runs[name] += n > 1
    c.e2e_actors += len(with_required)
    c.e2e_success += len(e2e_success & with_required)
    c.e2e_clustered_runs += len(with_required) > 1
