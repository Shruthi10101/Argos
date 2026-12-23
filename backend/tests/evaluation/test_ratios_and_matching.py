"""Ratios, F1, Wilson intervals and one-to-one matching, against hand-calculated answers."""

import pytest
from argos_evaluation.evaluate import nearest_rank
from argos_evaluation.matching import MAX_ACTORS, match
from argos_evaluation.ratios import (
    ZERO_DENOMINATOR,
    cluster_bootstrap,
    f1,
    proportion,
    ratio,
    wilson,
)


def test_ratio_keeps_counts():
    r = ratio(3, 4)
    assert (r.numerator, r.denominator, r.value, r.undefined) == (3, 4, 0.75, None)


def test_zero_denominator_is_undefined_not_zero():
    r = ratio(0, 0)
    assert r.value is None and r.undefined == ZERO_DENOMINATOR


@pytest.mark.parametrize("args", [(-1, 2), (3, 2), (1, -1)])
def test_ratio_rejects_impossible_counts(args):
    with pytest.raises(ValueError):
        ratio(*args)


def test_f1_rules():
    assert f1(ratio(1, 2), ratio(1, 1)).value == pytest.approx(2 * 0.5 * 1 / 1.5)
    assert f1(ratio(0, 3), ratio(0, 2)).value == 0.0  # both defined and zero
    undefined = f1(ratio(0, 0), ratio(1, 1))
    assert undefined.value is None and undefined.undefined


def test_wilson_matches_hand_calculation():
    # 8/10, z = 1.96: centre 0.716738, half-width 0.226582 (computed by hand).
    low, high = wilson(8, 10)
    assert low == pytest.approx(0.490156, abs=1e-5)
    assert high == pytest.approx(0.943318, abs=1e-5)
    assert wilson(0, 10)[0] == 0.0 and wilson(10, 10)[1] == 1.0


def test_interval_only_with_ten_runs():
    assert proportion(8, 10, runs=9).interval is None
    interval = proportion(8, 10, runs=10).interval
    assert interval is not None and interval.method == "wilson"
    assert proportion(0, 0, runs=50).interval is None  # undefined stays undefined


def test_nearest_rank_percentiles():
    assert nearest_rank([4.0, 1.0, 3.0, 2.0], 50) == 2.0
    assert nearest_rank([4.0, 1.0, 3.0, 2.0], 95) == 4.0
    assert nearest_rank([7.0], 95) == 7.0


# ----------------------------------------------------------------------------- matching


def test_fragment_cannot_inflate_recall():
    # One actor, two incidents holding its detections: only one incident matches.
    assert match([[3], [2]]) == {0: 0}


def test_not_greedy():
    # Greedy (incident 0 takes actor 0) matches one pair; the optimum matches two.
    assert match([[2, 1], [2, 0]]) == {0: 1, 1: 0}


def test_cardinality_before_weight():
    # 0->0 alone weighs 5; 0->1 plus 1->0 weighs only 2 but matches two pairs, which wins.
    assert match([[5, 1], [1, 0]]) == {0: 1, 1: 0}


def test_weight_breaks_cardinality_ties():
    # Either incident can take the one actor; the larger evidence overlap wins.
    assert match([[1], [3]]) == {1: 0}
    assert match([[2, 0], [0, 1], [3, 0]]) == {1: 1, 2: 0}


def test_full_tie_breaks_by_incident_then_actor_order():
    assert match([[1, 1], [1, 1]]) == {0: 0, 1: 1}
    assert match([[1], [1]]) == {0: 0}


def test_zero_weights_and_empty():
    assert match([]) == {}
    assert match([[0, 0], [0, 0]]) == {}
    assert match([[0], [4]]) == {1: 0}


def test_matching_rejects_bad_input():
    with pytest.raises(ValueError):
        match([[1, 2], [1]])
    with pytest.raises(ValueError):
        match([[-1]])
    with pytest.raises(ValueError):
        match([[1] * (MAX_ACTORS + 1)])


def test_proportion_withholds_wilson_for_clustered_units():
    clustered = proportion(15, 20, runs=10, clustered_runs=5)
    assert clustered.value == 0.75 and clustered.interval is None
    assert "5 run(s) contribute more than one" in (clustered.interval_withheld or "")
    independent = proportion(15, 20, runs=20)
    assert independent.interval is not None and independent.interval_withheld is None
    few = proportion(3, 4, runs=2, clustered_runs=2)  # below 10 runs: counts only, no note
    assert few.interval is None and few.interval_withheld is None


def test_proportion_withholds_wilson_for_seed_paired_variants():
    # Codex Gate B review of 83ca39a: same-seed runs of different variants share stochastic
    # inputs, so pooling several variants over one seed list pools dependent runs.
    paired = proportion(15, 20, runs=20, paired_variants=2)
    assert paired.interval is None
    assert "2 variants share each seed" in (paired.interval_withheld or "")
    single = proportion(15, 20, runs=20, paired_variants=1)
    assert single.interval is not None and single.interval.method == "wilson"
    assert proportion(15, 20, runs=9, paired_variants=2).interval_withheld is None  # counts only


def test_bootstrap_counts_zero_denominator_resamples():
    """Reviewer guidance §4.5: replicates with a zero denominator are recorded, not hidden."""
    rows = [(1, 1)] + [(0, 0)] * 9  # only the first of 10 clusters has a denominator
    (sparse,) = cluster_bootstrap(rows, [(0, 1)])
    assert sparse is not None and sparse.resamples == 2000
    # A resample misses the one useful cluster with probability (9/10)^10, about 0.35.
    skipped = sparse.zero_denominator_resamples
    assert skipped is not None and 0 < skipped < 2000
    (dense,) = cluster_bootstrap([(1, 2)] * 10, [(0, 1)])
    assert dense is not None and dense.zero_denominator_resamples == 0
