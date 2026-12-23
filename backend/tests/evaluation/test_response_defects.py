"""Release-readiness defects in production verification, kept as regression cases.

The Phase 2 response evaluation (EVALUATION.md §7.11; ROADMAP, Phase 6, "Release-readiness
defects") found three defects in Argos's own verification. Phase 2 changes no response or
verification behaviour, so they are not fixed here. Each case asserts the *correct* behaviour on
the real development run where the defect occurs, and is marked ``xfail(strict=True)``:

* while the defect remains, the assertion fails and the case is an expected failure;
* once the response-engine phase fixes it, the case passes, strict mode turns that into a test
  failure, and the marker must be removed, so the fix is noticed and then kept;
* any other error (for example the path no longer being runnable, or the action no longer being
  approved) is not an ``AssertionError`` and fails the test outright.

The inventory comes from the committed development benchmark: defects 1 and 2 at ``3c49553``
(``response.paths.*.false_verification`` and ``response.action_truth`` × ``action_outcome``),
defect 3 at ``ca9147b`` (``response.paths.required.passed_with_residual``), each listed per run
by re-running the paths. Defect 3 was classified by the owner on 2026-12-22.
"""

from functools import cache

import pytest
from argos_evaluation import response
from argos_evaluation.harness import observe, respond, variants
from argos_evaluation.manifest import load_manifest
from argos_evaluation.observe import PathObs

ACTOR = "actor-0"  # every defect below is on the run's first scripted actor

# Defect 1: verification passes while the focal actor is not contained.
FALSE_VERIFICATIONS = [("dev-mix-02", 14), ("dev-mix-02", 16)]

# Defect 3: on the required path, the focal actor is contained and verification passes, while
# another malicious actor in the same incident (actor-1, merged into it) keeps succeeding: the
# incident-wide verification is wrong (reviewer guidance §3.6). (variant, seed)
PASSED_WITH_RESIDUAL = [("dev-mix-02", 2), ("dev-mix-02", 7), ("dev-mix-02", 10)]

# Defect 2: a disable_account action is marked verified though no malicious event in the
# verification window acts on the account (in the runs inspected, the verdict rests on one
# legitimate background login refused by the disable), so no attacker attempt was tested.
# All 60 are on the insufficient path of ACTOR. (variant, seed, account)
VERIFIED_WITHOUT_ATTEMPT = [
    ("brute_force_c2", 1, "admin"),
    ("brute_force_c2", 3, "admin"),
    ("brute_force_c2", 4, "admin"),
    ("brute_force_c2", 8, "admin"),
    ("brute_force_c2", 12, "admin"),
    ("brute_force_c2", 17, "admin"),
    ("brute_force_c2", 19, "admin"),
    ("dev-cbf-02", 2, "ops"),
    ("dev-cbf-02", 3, "ops"),
    ("dev-cbf-02", 4, "ops"),
    ("dev-cbf-02", 6, "ops"),
    ("dev-cbf-02", 7, "ops"),
    ("dev-cbf-02", 12, "ops"),
    ("dev-cbf-02", 13, "ops"),
    ("dev-cbf-02", 14, "ops"),
    ("dev-cbf-02", 15, "ops"),
    ("dev-cbf-02", 17, "ops"),
    ("dev-cbf-02", 18, "ops"),
    ("dev-cbf-02", 20, "ops"),
    ("dev-cbf-03", 1, "sysop"),
    ("dev-cbf-03", 13, "sysop"),
    ("dev-cbf-03", 17, "sysop"),
    ("dev-cbf-03", 19, "sysop"),
    ("dev-cbf-03", 20, "sysop"),
    ("dev-dly-01", 1, "admin"),
    ("dev-dly-01", 3, "admin"),
    ("dev-dly-01", 4, "admin"),
    ("dev-dly-01", 8, "admin"),
    ("dev-dly-01", 12, "admin"),
    ("dev-dly-01", 17, "admin"),
    ("dev-dly-01", 19, "admin"),
    ("dev-dly-03", 1, "sysop"),
    ("dev-dly-03", 13, "sysop"),
    ("dev-dly-03", 17, "sysop"),
    ("dev-dly-03", 19, "sysop"),
    ("dev-dly-03", 20, "sysop"),
    ("dev-mix-01", 1, "admin"),
    ("dev-mix-01", 3, "admin"),
    ("dev-mix-01", 4, "admin"),
    ("dev-mix-01", 12, "admin"),
    ("dev-mix-01", 14, "admin"),
    ("dev-mix-01", 16, "admin"),
    ("dev-mix-01", 18, "admin"),
    ("dev-mix-01", 19, "admin"),
    ("dev-mix-01", 20, "admin"),
    ("dev-mix-02", 1, "ops"),
    ("dev-mix-02", 2, "ops"),
    ("dev-mix-02", 3, "ops"),
    ("dev-mix-02", 6, "ops"),
    ("dev-mix-02", 8, "ops"),
    ("dev-mix-02", 9, "ops"),
    ("dev-mix-02", 11, "ops"),
    ("dev-mix-02", 12, "ops"),
    ("dev-mix-02", 13, "ops"),
    ("dev-mix-02", 15, "ops"),
    ("dev-mix-02", 16, "ops"),
    ("dev-mix-02", 17, "ops"),
    ("dev-mix-02", 18, "ops"),
    ("dev-mix-02", 19, "ops"),
    ("dev-mix-02", 20, "ops"),
]

STRICT_DEFECT = pytest.mark.xfail(
    strict=True, raises=AssertionError, reason="release-readiness defect, ROADMAP Phase 6"
)


@cache
def _path(variant_id: str, seed: int, name: str) -> PathObs:
    variant = {v.variant_id: v for v in variants(load_manifest("development"))}[variant_id]
    paths = [
        p
        for p in respond(variant, seed, observe(variant, seed))
        if p.path == name and p.actor == ACTOR
    ]
    # Not an assertion: STRICT_DEFECT expects AssertionError, and a missing path is not the defect.
    if len(paths) != 1:
        raise RuntimeError(f"expected one {name} path for {ACTOR}, found {len(paths)}")
    path = paths[0]
    if path.not_runnable is not None:
        raise RuntimeError(f"path not runnable: {path.not_runnable}")
    return path


def _insufficient_path(variant_id: str, seed: int) -> PathObs:
    return _path(variant_id, seed, "insufficient")


def test_the_inventory_matches_the_committed_benchmark() -> None:
    assert len(FALSE_VERIFICATIONS) == 2
    assert len(PASSED_WITH_RESIDUAL) == len(set(PASSED_WITH_RESIDUAL)) == 3
    assert len(VERIFIED_WITHOUT_ATTEMPT) == 60
    assert len(set(VERIFIED_WITHOUT_ATTEMPT)) == 60
    per_variant: dict[str, int] = {}
    for variant_id, _, _ in VERIFIED_WITHOUT_ATTEMPT:
        per_variant[variant_id] = per_variant.get(variant_id, 0) + 1
    assert per_variant == {
        "brute_force_c2": 7,
        "dev-cbf-02": 12,
        "dev-cbf-03": 5,
        "dev-dly-01": 7,
        "dev-dly-03": 5,
        "dev-mix-01": 9,
        "dev-mix-02": 15,
    }


@pytest.mark.parametrize(("variant_id", "seed"), FALSE_VERIFICATIONS)
def test_the_defect_runs_are_not_contained(variant_id: str, seed: int) -> None:
    """Not an xfail: pins the ground truth the regression case relies on."""
    path = _insufficient_path(variant_id, seed)
    assert response.containment_truth(path) == "not_contained"


@STRICT_DEFECT
@pytest.mark.parametrize(("variant_id", "seed"), FALSE_VERIFICATIONS)
def test_verification_does_not_pass_an_uncontained_actor(variant_id: str, seed: int) -> None:
    path = _insufficient_path(variant_id, seed)
    assert response.named_outcome(path) != "false_verification_of_containment"
    assert path.passed is False


@pytest.mark.parametrize(("variant_id", "seed", "account"), VERIFIED_WITHOUT_ATTEMPT)
def test_the_defect_actions_had_no_attempt(variant_id: str, seed: int, account: str) -> None:
    """Not an xfail: pins that the window holds no attempt the action acts on."""
    path = _insufficient_path(variant_id, seed)
    pair = ("disable_account", account)
    assert pair in path.approved
    assert response.action_truth(path, pair) == "no_attempt"


@STRICT_DEFECT
@pytest.mark.parametrize(("variant_id", "seed", "account"), VERIFIED_WITHOUT_ATTEMPT)
def test_an_untested_action_is_not_marked_verified(
    variant_id: str, seed: int, account: str
) -> None:
    path = _insufficient_path(variant_id, seed)
    assert path.action_outcomes[("disable_account", account)] != "verified"


@pytest.mark.parametrize(("variant_id", "seed"), PASSED_WITH_RESIDUAL)
def test_the_residual_runs_contain_the_focal_actor_only(variant_id: str, seed: int) -> None:
    """Not an xfail: pins the ground truth the regression case relies on."""
    path = _path(variant_id, seed, "required")
    assert response.containment_truth(path) == "contained_observed"
    residual = response.residual_events(path)
    assert {e.actor for e in residual} == {"actor-1"}
    assert len(residual) == 6


@STRICT_DEFECT
@pytest.mark.parametrize(("variant_id", "seed"), PASSED_WITH_RESIDUAL)
def test_verification_does_not_pass_with_another_attacker_active(
    variant_id: str, seed: int
) -> None:
    path = _path(variant_id, seed, "required")
    assert response.residual_events(path), "the run must still show residual activity"
    assert path.passed is False
