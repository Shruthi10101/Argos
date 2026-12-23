"""Ratios that keep their counts, and say so when they are undefined (docs/EVALUATION.md §8.3).

A zero denominator gives ``value=None`` with a reason, never 0 or 1. F1 is undefined when
precision or recall is, and 0 when both are 0.
"""

from __future__ import annotations

import math

from pydantic import BaseModel, ConfigDict

ZERO_DENOMINATOR = "zero denominator"
MIN_RUNS_FOR_INTERVAL = 10
_Z95 = 1.959963984540054


class Interval(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    method: str
    level: float
    low: float
    high: float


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
