"""Bounded retries with exponential backoff and full jitter, and failure classification.

A failure is one of:

* **transient** (``is_transient``): infrastructure that may come back (database, broker or graph
  store unreachable). The consumer keeps retrying with capped backoff and reports not-ready; it
  never dead-letters a message because a dependency was down.
* **permanent**: anything else (schema violations, domain errors, bugs). Retried up to
  ``max_attempts`` times in case the cause was environmental after all, then dead-lettered with
  diagnostics.
"""

from __future__ import annotations

import random
from collections.abc import Callable
from dataclasses import dataclass, field

# Exception types that mean "a dependency is unavailable", registered by adapters (SQLAlchemy
# OperationalError, neo4j ServiceUnavailable, ...) so this module needs none of those libraries.
_TRANSIENT: list[type[BaseException]] = [ConnectionError, TimeoutError]


def register_transient(*types: type[BaseException]) -> None:
    for kind in types:
        if kind not in _TRANSIENT:
            _TRANSIENT.append(kind)


def is_transient(exc: BaseException) -> bool:
    seen: set[int] = set()
    current: BaseException | None = exc
    while current is not None and id(current) not in seen:
        if isinstance(current, tuple(_TRANSIENT)):
            return True
        seen.add(id(current))
        current = current.__cause__ or current.__context__
    return False


@dataclass(frozen=True)
class RetryPolicy:
    max_attempts: int = 5  # for permanent failures, before dead-lettering
    base_delay: float = 0.2
    max_delay: float = 10.0
    multiplier: float = 2.0
    rng: random.Random = field(default_factory=random.Random, compare=False, repr=False)

    def delay(self, attempt: int) -> float:
        """Seconds to wait before attempt ``attempt + 1`` (``attempt`` >= 1): full jitter over an
        exponentially growing, capped window, so many consumers do not retry in lockstep."""
        window = min(self.max_delay, self.base_delay * self.multiplier ** (attempt - 1))
        # Jitter for retry spacing, not security.
        return self.rng.uniform(0, window)


def retry_transient[T](
    operation: Callable[[], T],
    *,
    policy: RetryPolicy,
    sleep: Callable[[float], None],
    should_stop: Callable[[], bool],
    on_retry: Callable[[BaseException, int], None] | None = None,
) -> T:
    """Run ``operation``, retrying transient failures until it succeeds or ``should_stop``.

    Permanent failures propagate immediately; the caller decides about dead-lettering."""
    attempt = 0
    while True:
        try:
            return operation()
        except Exception as exc:
            if not is_transient(exc) or should_stop():
                raise
            attempt += 1
            if on_retry is not None:
                on_retry(exc, attempt)
            sleep(policy.delay(min(attempt, 30)))
