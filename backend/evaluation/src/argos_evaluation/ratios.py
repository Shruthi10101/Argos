"""Ratios that keep their counts, and say so when they are undefined (docs/EVALUATION.md §8.3).

A zero denominator gives ``value=None`` with a reason, never 0 or 1. F1 is undefined when
precision or recall is, and 0 when both are 0.
"""

from __future__ import annotations

import math
import random
from collections.abc import Sequence

from pydantic import BaseModel, ConfigDict

ZERO_DENOMINATOR = "zero denominator"
MIN_RUNS_FOR_INTERVAL = 10
BOOTSTRAP_RESAMPLES = 2000
BOOTSTRAP_SEED = 20261221
_Z95 = 1.959963984540054


class Rate(BaseModel):
    """A count per unit of exposure (not a proportion: the count may exceed the exposure)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    count: int
    exposure: float
    unit: str
    value: float | None
    undefined: str | None = None


def rate(count: int, exposure: float, unit: str) -> Rate:
    if count < 0 or exposure < 0:
        raise ValueError("rate needs a non-negative count and exposure")
    if exposure == 0:
        return Rate(count=count, exposure=0.0, unit=unit, value=None, undefined="zero exposure")
    return Rate(
        count=count, exposure=round(exposure, 6), unit=unit, value=round(count / exposure, 6)
    )


class Interval(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    method: str
    level: float
    low: float
    high: float
    clusters: int | None = None  # resampled units (cluster bootstrap only)
    resamples: int | None = None  # resamples drawn (cluster bootstrap only)
    zero_denominator_resamples: int | None = None  # drawn but skipped: denominator 0
    qualification: str | None = None  # what the interval does and does not describe


class Ratio(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    numerator: int
    denominator: int
    value: float | None
    undefined: str | None = None
    interval: Interval | None = None
    interval_withheld: str | None = None  # why no interval is given although runs >= 10


def ratio(numerator: int, denominator: int) -> Ratio:
    if numerator < 0 or denominator < 0 or numerator > denominator:
        raise ValueError("ratio needs 0 <= numerator <= denominator")
    if denominator == 0:
        return Ratio(numerator=0, denominator=0, value=None, undefined=ZERO_DENOMINATOR)
    return Ratio(numerator=numerator, denominator=denominator, value=numerator / denominator)


def proportion(
    successes: int,
    trials: int,
    *,
    runs: int,
    clustered_runs: int = 0,
    paired_variants: int = 0,
) -> Ratio:
    """A proportion over units, with a 95% Wilson interval when ``runs`` >= 10 and the units are
    independent (docs/EVALUATION.md §8.2). Otherwise the interval is withheld with the reason:

    * ``paired_variants`` > 1: the stratum pools that many variants run on the same seeds. The
      simulator keys every random stream by seed and actor name, so same-seed runs of different
      variants share stochastic inputs (background actors included) and are not independent.
    * ``clustered_runs`` > 0: that many runs contribute more than one unit (e.g. two malicious
      actors in one run): such units share a run, so they are not independent.
    """
    base = ratio(successes, trials)
    if base.value is None or runs < MIN_RUNS_FOR_INTERVAL:
        return base
    if paired_variants > 1:
        return base.model_copy(update={"interval_withheld": paired_withheld(paired_variants)})
    if clustered_runs > 0:
        return base.model_copy(
            update={
                "interval_withheld": (
                    f"units are clustered: {clustered_runs} run(s) contribute more than one; "
                    "an independent-unit Wilson interval does not apply"
                )
            }
        )
    low, high = wilson(successes, trials)
    return base.model_copy(
        update={"interval": Interval(method="wilson", level=0.95, low=low, high=high)}
    )


def paired_withheld(variants: int) -> str:
    return (
        f"runs are paired: {variants} variants share each seed, and same-seed runs share "
        "stochastic inputs; an independent-unit Wilson interval does not apply"
    )


def with_interval(base: Ratio, interval: Interval | None) -> Ratio:
    return (
        base
        if interval is None or base.value is None
        else base.model_copy(update={"interval": interval})
    )


def cluster_bootstrap(
    rows: Sequence[Sequence[int]],
    pairs: Sequence[tuple[int, int]],
    *,
    clusters: Sequence[object] | None = None,
    resamples: int = BOOTSTRAP_RESAMPLES,
    seed: int = BOOTSTRAP_SEED,
) -> list[Interval | None]:
    """95% percentile intervals for pooled ratios, resampling whole clusters of runs (§8.2).

    ``rows`` has one row of integer counts per run; each pair names the numerator and denominator
    columns of one ratio, recomputed as sum(numerator) / sum(denominator) on every resample.
    ``clusters`` gives each run's cluster key (default: every run is its own cluster). Runs that
    share a key are summed and resampled together, which keeps paired runs paired: the harness
    passes the seed, so same-seed runs of different variants, which share stochastic inputs,
    never separate. Resamples whose denominator is 0 are skipped and counted on the interval
    (the reviewer's guidance §4.5: record zero-denominator replicates). With fewer than
    ``MIN_RUNS_FOR_INTERVAL`` clusters, or no valid resample, a ratio gets no interval.
    Percentiles are nearest rank, so the result is deterministic for a given seed and input order.
    """
    keys = list(clusters) if clusters is not None else list(range(len(rows)))
    if len(keys) != len(rows):
        raise ValueError("one cluster key per run")
    columns = sorted({c for pair in pairs for c in pair})
    totals: dict[object, dict[int, int]] = {}
    for key, row in zip(keys, rows, strict=True):
        into = totals.setdefault(key, dict.fromkeys(columns, 0))
        for c in columns:
            into[c] += row[c]
    n = len(totals)
    if n < MIN_RUNS_FOR_INTERVAL:
        return [None for _ in pairs]
    grouped = list(totals.values())  # insertion order: first appearance of each key
    data = {c: [g[c] for g in grouped] for c in columns}
    rng = random.Random(seed)  # noqa: S311 - statistical resampling, not security
    population = range(n)
    values: list[list[float]] = [[] for _ in pairs]
    for _ in range(resamples):
        weights = [0] * n
        for i in rng.choices(population, k=n):
            weights[i] += 1
        picked = [(i, w) for i, w in enumerate(weights) if w]
        sums = {c: sum(data[c][i] * w for i, w in picked) for c in columns}
        for k, (num, den) in enumerate(pairs):
            if sums[den] > 0:
                values[k].append(sums[num] / sums[den])
    intervals: list[Interval | None] = []
    for found in values:
        if not found:
            intervals.append(None)
            continue
        found.sort()
        m = len(found)
        low = found[max(1, math.ceil(0.025 * m)) - 1]
        high = found[max(1, math.ceil(0.975 * m)) - 1]
        intervals.append(
            Interval(
                method="cluster_bootstrap",
                level=0.95,
                low=round(low, 6),
                high=round(high, 6),
                clusters=n,
                resamples=resamples,
                zero_denominator_resamples=resamples - m,
            )
        )
    return intervals


def wilson(successes: int, trials: int, z: float = _Z95) -> tuple[float, float]:
    """Wilson score interval for a binomial proportion (Wilson 1927)."""
    if trials <= 0:
        raise ValueError("wilson needs trials > 0")
    p = successes / trials
    denom = 1 + z * z / trials
    centre = (p + z * z / (2 * trials)) / denom
    half = z * math.sqrt(p * (1 - p) / trials + z * z / (4 * trials * trials)) / denom
    return round(max(0.0, centre - half), 6), round(min(1.0, centre + half), 6)


class F1(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    value: float | None
    undefined: str | None = None


def f1(precision: Ratio, recall: Ratio) -> F1:
    p, r = precision.value, recall.value
    if p is None or r is None:
        return F1(value=None, undefined="precision or recall undefined")
    if p + r == 0:
        return F1(value=0.0)
    return F1(value=2 * p * r / (p + r))


class PRF(BaseModel):
    """Precision, recall and F1 with their counts."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    precision: Ratio
    recall: Ratio
    f1: F1


def prf(precision: Ratio, recall: Ratio) -> PRF:
    return PRF(precision=precision, recall=recall, f1=f1(precision, recall))
