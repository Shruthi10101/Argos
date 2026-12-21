"""Every lifecycle transition, valid and invalid, is checked exhaustively."""

import itertools

import pytest
from argos_core.transitions import (
    ACTION_TRANSITIONS,
    INVESTIGATION_TRANSITIONS,
    ActionStatus,
    InvalidTransitionError,
    InvestigationState,
    require_transition,
)

A, S = ActionStatus, InvestigationState
VALID_ACTION = {
    (A.PROPOSED, A.APPROVED), (A.PROPOSED, A.REJECTED), (A.APPROVED, A.EXECUTING),
    (A.EXECUTING, A.EXECUTED), (A.EXECUTED, A.VERIFIED), (A.EXECUTED, A.FAILED),
}  # fmt: skip
VALID_INVESTIGATION = {
    (S.OPEN, S.HYPOTHESIZING), (S.HYPOTHESIZING, S.COLLECTING_EVIDENCE),
    (S.COLLECTING_EVIDENCE, S.ASSESSED), (S.ASSESSED, S.AWAITING_APPROVAL),
    (S.ASSESSED, S.CLOSED_BENIGN), (S.ASSESSED, S.HYPOTHESIZING),
    (S.AWAITING_APPROVAL, S.EXECUTING), (S.AWAITING_APPROVAL, S.HYPOTHESIZING),
    (S.EXECUTING, S.VERIFYING), (S.VERIFYING, S.RESOLVED), (S.VERIFYING, S.REOPENED),
    (S.RESOLVED, S.REOPENED), (S.CLOSED_BENIGN, S.REOPENED), (S.REOPENED, S.HYPOTHESIZING),
}  # fmt: skip


@pytest.mark.parametrize(("current", "target"), list(itertools.product(A, A)))
def test_action_transitions(current, target):
    if (current, target) in VALID_ACTION:
        require_transition(ACTION_TRANSITIONS, current, target, "action")
    else:
        with pytest.raises(InvalidTransitionError, match=f"{current.value} -> {target.value}"):
            require_transition(ACTION_TRANSITIONS, current, target, "action")


@pytest.mark.parametrize(("current", "target"), list(itertools.product(S, S)))
def test_investigation_transitions(current, target):
    if (current, target) in VALID_INVESTIGATION:
        require_transition(INVESTIGATION_TRANSITIONS, current, target, "investigation")
    else:
        with pytest.raises(InvalidTransitionError):
            require_transition(INVESTIGATION_TRANSITIONS, current, target, "investigation")


def test_terminal_action_states_have_no_exits():
    for state in (A.REJECTED, A.VERIFIED, A.FAILED):
        assert ACTION_TRANSITIONS[state] == frozenset()


def test_tables_cover_every_state():
    assert set(ACTION_TRANSITIONS) == set(A)
    assert set(INVESTIGATION_TRANSITIONS) == set(S)
