"""Explicit state machines. Every lifecycle change in Argos goes through ``require_transition``."""

from __future__ import annotations

from collections.abc import Mapping
from enum import StrEnum


class InvalidTransitionError(ValueError):
    """Raised for a state change the lifecycle does not allow. Its message is client-safe."""


def require_transition[S: StrEnum](
    allowed: Mapping[S, frozenset[S]], current: S, target: S, subject: str
) -> None:
    if target not in allowed.get(current, frozenset()):
        raise InvalidTransitionError(
            f"{subject}: transition {current.value} -> {target.value} is not allowed"
        )


class ActionStatus(StrEnum):
    PROPOSED = "proposed"
    APPROVED = "approved"
    REJECTED = "rejected"
    EXECUTING = "executing"
    EXECUTED = "executed"
    VERIFIED = "verified"
    FAILED = "failed"


ACTION_TRANSITIONS: Mapping[ActionStatus, frozenset[ActionStatus]] = {
    ActionStatus.PROPOSED: frozenset({ActionStatus.APPROVED, ActionStatus.REJECTED}),
    ActionStatus.APPROVED: frozenset({ActionStatus.EXECUTING}),
    ActionStatus.EXECUTING: frozenset({ActionStatus.EXECUTED}),
    ActionStatus.EXECUTED: frozenset({ActionStatus.VERIFIED, ActionStatus.FAILED}),
    ActionStatus.REJECTED: frozenset(),
    ActionStatus.VERIFIED: frozenset(),
    ActionStatus.FAILED: frozenset(),
}


class InvestigationState(StrEnum):
    OPEN = "open"
    HYPOTHESIZING = "hypothesizing"
    COLLECTING_EVIDENCE = "collecting_evidence"
    ASSESSED = "assessed"
    AWAITING_APPROVAL = "awaiting_approval"
    EXECUTING = "executing"
    VERIFYING = "verifying"
    RESOLVED = "resolved"
    REOPENED = "reopened"
    CLOSED_BENIGN = "closed_benign"


_I = InvestigationState
INVESTIGATION_TRANSITIONS: Mapping[InvestigationState, frozenset[InvestigationState]] = {
    _I.OPEN: frozenset({_I.HYPOTHESIZING}),
    _I.HYPOTHESIZING: frozenset({_I.COLLECTING_EVIDENCE}),
    _I.COLLECTING_EVIDENCE: frozenset({_I.ASSESSED}),
    _I.ASSESSED: frozenset({_I.AWAITING_APPROVAL, _I.CLOSED_BENIGN, _I.HYPOTHESIZING}),
    _I.AWAITING_APPROVAL: frozenset({_I.EXECUTING, _I.HYPOTHESIZING}),
    _I.EXECUTING: frozenset({_I.VERIFYING}),
    _I.VERIFYING: frozenset({_I.RESOLVED, _I.REOPENED}),
    _I.RESOLVED: frozenset({_I.REOPENED}),
    _I.REOPENED: frozenset({_I.HYPOTHESIZING}),
    _I.CLOSED_BENIGN: frozenset({_I.REOPENED}),
}
del _I


class IncidentStatus(StrEnum):
    OPEN = "open"
    RESOLVED = "resolved"
    CLOSED_BENIGN = "closed_benign"
