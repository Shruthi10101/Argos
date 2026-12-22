"""Deterministic one-to-one matching (docs/EVALUATION.md §7.3).

Predicted incidents are matched to ground-truth incidents (malicious actor instances). The weight
of a pair is its supported evidence overlap. Among all one-to-one matchings over pairs with
positive weight, the chosen one:

1. maximises the number of matched pairs (cardinality);
2. then maximises the total weight;
3. then is the lexicographically smallest assignment, reading incidents in the given order and
   comparing the index of the actor each is matched to (an unmatched incident compares after
   every actor).

Callers order incidents by (first_seen, incident_id) and actors by name, so the result depends
only on the data. Runs hold a handful of incidents and actors; the exact search below is
exponential in the number of actors and refuses more than ``MAX_ACTORS``.
"""

from __future__ import annotations

from collections.abc import Sequence
from functools import cache

MAX_ACTORS = 16


def match(weights: Sequence[Sequence[int]]) -> dict[int, int]:
    """Return {incident index: actor index} for a weight matrix ``weights[incident][actor]``."""
    rows = len(weights)
    cols = len(weights[0]) if rows else 0
    if any(len(row) != cols for row in weights):
        raise ValueError("weight matrix must be rectangular")
    if any(w < 0 for row in weights for w in row):
        raise ValueError("weights must be non-negative")
    if cols > MAX_ACTORS:
        raise ValueError(f"matching supports at most {MAX_ACTORS} ground-truth units per run")
    unmatched = cols  # sorts after every actor index

    @cache
    def best(i: int, used: int) -> tuple[int, int, tuple[int, ...]]:
        """Best (-pairs, -weight, assignment) for incidents i.. with actors in ``used`` taken."""
        if i == rows:
            return 0, 0, ()
        rest = best(i + 1, used)
        options = [(rest[0], rest[1], (unmatched, *rest[2]))]
        for a in range(cols):
            if weights[i][a] > 0 and not used & (1 << a):
                sub = best(i + 1, used | (1 << a))
                options.append((sub[0] - 1, sub[1] - weights[i][a], (a, *sub[2])))
        return min(options)

    _, _, assignment = best(0, 0)
    return {i: a for i, a in enumerate(assignment) if a != unmatched}
