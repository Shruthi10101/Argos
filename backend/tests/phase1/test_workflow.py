"""Approval gate: nothing executes without a named human approval in the right state."""

import pytest
from argos_core.records import ActionType
from argos_core.transitions import ActionStatus, InvalidTransitionError, InvestigationState
from argos_investigation.workflow import ApprovalError, UnknownRecordError

C2, SOURCE = "91.234.33.20", "185.220.101.45"


def _actions(platform):
    [incident] = platform.investigator.incidents.values()
    return incident, {
        a.target: a for a in platform.investigator.incident_actions(incident.incident_id)
    }


def test_attack_waits_for_approval_with_proposed_actions(attack):
    incident, actions = _actions(attack)

    assert incident.investigation_state is InvestigationState.AWAITING_APPROVAL
    assert set(actions) == {C2, SOURCE, "admin"}
    assert all(a.status is ActionStatus.PROPOSED for a in actions.values())
    assert attack.simulator.env.blocked_ips == set()
    assert attack.simulator.env.disabled_accounts == set()


def test_approval_executes_in_the_simulation_only(attack):
    _, actions = _actions(attack)
    action = attack.approve(actions[C2].action_id, approver="dana", reason="contain C2")

    assert action.status is ActionStatus.EXECUTED
    assert action.decided_by == "dana"
    assert action.executed_at == attack.simulator.now
    assert attack.simulator.env.blocked_ips == {C2}


@pytest.mark.parametrize("approver", ["", "   ", "argos", "argos-investigation", "ARGOS"])
def test_automated_or_anonymous_approval_is_refused(attack, approver):
    _, actions = _actions(attack)
    with pytest.raises(ApprovalError):
        attack.approve(actions[C2].action_id, approver=approver, reason="")
    assert actions[C2].status is ActionStatus.PROPOSED
    assert attack.simulator.env.blocked_ips == set()


def test_rejected_action_cannot_be_approved(attack):
    _, actions = _actions(attack)
    attack.reject(actions["admin"].action_id, approver="dana", reason="shared admin account")

    with pytest.raises(InvalidTransitionError):
        attack.approve(actions["admin"].action_id, approver="dana", reason="")
    assert attack.simulator.env.disabled_accounts == set()


def test_action_cannot_be_approved_twice(attack):
    _, actions = _actions(attack)
    attack.approve(actions[C2].action_id, approver="dana", reason="")
    with pytest.raises(InvalidTransitionError):
        attack.approve(actions[C2].action_id, approver="dana", reason="")


def test_verify_requires_an_executed_action(attack):
    incident, _ = _actions(attack)
    with pytest.raises(InvalidTransitionError):
        attack.verify(incident.incident_id)


def test_benign_incident_accepts_no_actions(platform):
    platform.run_scenario("admin_typo_lookalike")
    [incident] = platform.investigator.incidents.values()

    assert incident.investigation_state is InvestigationState.CLOSED_BENIGN
    with pytest.raises(InvalidTransitionError):
        platform.create_action(
            incident.incident_id,
            action_type=ActionType.DISABLE_ACCOUNT,
            target="admin",
            rationale="",
            analyst="dana",
        )


def test_analyst_action_still_needs_approval(attack):
    incident, _ = _actions(attack)
    action = attack.create_action(
        incident.incident_id,
        action_type=ActionType.BLOCK_IP,
        target="203.0.113.7",
        rationale="related infrastructure",
        analyst="dana",
    )

    assert action.status is ActionStatus.PROPOSED
    assert action.proposed_by == "dana"
    assert action.evidence_event_ids
    assert attack.simulator.env.blocked_ips == set()


@pytest.mark.parametrize(
    ("action_type", "target"),
    [(ActionType.BLOCK_IP, "not-an-ip"), (ActionType.DISABLE_ACCOUNT, " ")],
)
def test_analyst_action_targets_are_validated(attack, action_type, target):
    incident, _ = _actions(attack)
    with pytest.raises(ApprovalError):
        attack.create_action(
            incident.incident_id,
            action_type=action_type,
            target=target,
            rationale="",
            analyst="dana",
        )


def test_duplicate_analyst_action_is_refused(attack):
    incident, _ = _actions(attack)
    with pytest.raises(ApprovalError):
        attack.create_action(
            incident.incident_id,
            action_type=ActionType.BLOCK_IP,
            target=C2,
            rationale="",
            analyst="dana",
        )


def test_unknown_ids(attack):
    with pytest.raises(UnknownRecordError):
        attack.approve("nope", approver="dana", reason="")
    with pytest.raises(UnknownRecordError):
        attack.verify("nope")


def test_every_state_change_is_audited(attack):
    incident, actions = _actions(attack)
    attack.approve(actions[C2].action_id, approver="dana", reason="contain")
    records = attack.audit.for_incident(incident.incident_id)

    assert [r.sequence for r in attack.audit] == list(range(1, len(list(attack.audit)) + 1))
    approval = next(r for r in records if r.after == "approved")
    assert approval.actor == "dana"
    assert approval.subject_id == actions[C2].action_id
    states = [r.after for r in records if r.operation == "investigation.transition"]
    assert states[:3] == ["hypothesizing", "collecting_evidence", "assessed"]
    assert states[-1] == "executing"
