"""The investigation workflow: lifecycle, approval gate and audit trail.

Every status change goes through ``require_transition`` and is written to the audit log with the
simulated time supplied by the caller (no wall clock in the domain).

Lifecycle used here (states from ``argos_core.transitions``):

* a detection reaches an incident -> hypothesizing -> collecting_evidence -> assessed
* assessed -> awaiting_approval (malicious verdict, actions proposed)
  | closed_benign (benign verdict) | stays assessed (undetermined; analyst decides)
* an action executes only after a named human approves it; the first execution moves the
  investigation to executing
* verify -> verifying -> resolved (all checks pass) | reopened -> re-assessed (any check fails)
* new detections on a resolved or benign-closed incident reopen it

Each executed action is judged on its own target, separately from the incident: it becomes
``verified`` or ``failed`` only when the verification window shows its effect, and otherwise stays
``executed`` (unverified). A resolved incident does not make an unrelated action verified.

Reconsideration: a rejected or failed action is never re-approved. An analyst may propose the same
type and target again; that creates a *new* action (``supersedes`` the old one, its own ID and
approval), and the earlier action and its audit records stay as they were. Argos's own proposals
never re-propose a decided action.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime

from argos_core.detections import Detection
from argos_core.entities import HostDirectory
from argos_core.events import Event
from argos_core.ports import EventStore, InMemoryAuditLog
from argos_core.records import (
    Action,
    ActionBasis,
    ActionOutcome,
    ActionType,
    Hypothesis,
    Incident,
    VerificationResult,
)
from argos_core.transitions import (
    ACTION_TRANSITIONS,
    INVESTIGATION_TRANSITIONS,
    ActionStatus,
    IncidentStatus,
    InvalidTransitionError,
    InvestigationState,
    require_transition,
)

from argos_investigation import response
from argos_investigation.hypotheses import InvestigationContext, evaluate

SYSTEM_ACTOR = "argos"
_I = InvestigationState
_A = ActionStatus

# Called with an approved action; applies it to the (simulated) environment and returns a
# description of what changed. Raising aborts the execution before the action is marked executed.
Executor = Callable[[Action], str]


@dataclass
class InvestigatorState:
    """An investigator's records, as ``export_state`` returns and ``restore_state`` accepts.

    Dict insertion order is meaningful (it orders an incident's actions), so stores that persist
    this must keep it."""

    incidents: dict[str, Incident] = field(default_factory=dict)
    detections: dict[str, Detection] = field(default_factory=dict)
    hypotheses: dict[str, list[Hypothesis]] = field(default_factory=dict)
    actions: dict[str, Action] = field(default_factory=dict)
    verifications: dict[str, list[VerificationResult]] = field(default_factory=dict)
    verdicts: dict[str, response.Verdict] = field(default_factory=dict)
    pending_review: dict[str, list[Detection]] = field(default_factory=dict)


class UnknownRecordError(LookupError):
    """An incident or action ID that does not exist. Its message is client-safe."""


class ApprovalError(ValueError):
    """An approval or analyst request that is not acceptable. Its message is client-safe."""


class Investigator:
    def __init__(
        self, *, events: EventStore, directory: HostDirectory, audit: InMemoryAuditLog
    ) -> None:
        self.events = events
        self.directory = directory
        self.audit = audit
        self.incidents: dict[str, Incident] = {}
        self.detections: dict[str, Detection] = {}
        self.hypotheses: dict[str, list[Hypothesis]] = {}
        self.actions: dict[str, Action] = {}
        self.verifications: dict[str, list[VerificationResult]] = {}
        self.verdicts: dict[str, response.Verdict] = {}
        # Detections that joined an incident while its response was executing or verifying.
        self._pending_review: dict[str, list[Detection]] = {}

    # ------------------------------------------------------------------ queries

    def incident(self, incident_id: str) -> Incident:
        try:
            return self.incidents[incident_id]
        except KeyError:
            raise UnknownRecordError("incident not found") from None

    def action(self, action_id: str) -> Action:
        try:
            return self.actions[action_id]
        except KeyError:
            raise UnknownRecordError("action not found") from None

    def incident_detections(self, incident_id: str) -> list[Detection]:
        return [self.detections[d] for d in self.incident(incident_id).detection_ids]

    def incident_actions(self, incident_id: str) -> list[Action]:
        return [a for a in self.actions.values() if a.incident_id == incident_id]

    def context(self, incident_id: str) -> InvestigationContext:
        return InvestigationContext(
            incident=self.incident(incident_id),
            detections=self.incident_detections(incident_id),
            events=self.events,
            directory=self.directory,
        )

    # ------------------------------------------------------------------ transitions

    def _move(
        self, incident: Incident, target: InvestigationState, now: datetime, why: str
    ) -> None:
        before = incident.investigation_state
        require_transition(INVESTIGATION_TRANSITIONS, before, target, "investigation")
        incident.investigation_state = target
        self.audit.append(
            time=now,
            actor=SYSTEM_ACTOR,
            operation="investigation.transition",
            subject_id=incident.incident_id,
            incident_id=incident.incident_id,
            before=before.value,
            after=target.value,
            detail=why,
        )

    def _set_status(self, incident: Incident, status: IncidentStatus, now: datetime) -> None:
        if incident.status is status:
            return
        before = incident.status
        incident.status = status
        self.audit.append(
            time=now,
            actor=SYSTEM_ACTOR,
            operation="incident.status",
            subject_id=incident.incident_id,
            incident_id=incident.incident_id,
            before=before.value,
            after=status.value,
            detail=f"incident {status.value}",
        )

    def _move_action(
        self, action: Action, target: ActionStatus, now: datetime, actor: str, why: str
    ) -> None:
        before = action.status
        require_transition(ACTION_TRANSITIONS, before, target, "action")
        action.status = target
        self.audit.append(
            time=now,
            actor=actor,
            operation="action.transition",
            subject_id=action.action_id,
            incident_id=action.incident_id,
            before=before.value,
            after=target.value,
            detail=why,
        )

    # ------------------------------------------------------------------ detections

    def on_detection(
        self, incident: Incident, detection: Detection, *, created: bool, now: datetime
    ) -> None:
        """Record a detection the correlator attached to ``incident`` and react to it."""
        self.detections[detection.detection_id] = detection
        self.incidents[incident.incident_id] = incident
        self.audit.append(
            time=now,
            actor=SYSTEM_ACTOR,
            operation="incident.created" if created else "incident.detection_added",
            subject_id=detection.detection_id,
            incident_id=incident.incident_id,
            before=None,
            after=None,
            detail=detection.title,
        )
        state = incident.investigation_state
        if state in (_I.EXECUTING, _I.VERIFYING):
            # Judged by verification, which looks at what happened after the response.
            self._pending_review.setdefault(incident.incident_id, []).append(detection)
            return
        if state in (_I.RESOLVED, _I.CLOSED_BENIGN):
            self._move(incident, _I.REOPENED, now, f"new detection: {detection.title}")
            self._set_status(incident, IncidentStatus.OPEN, now)
        self.assess(incident.incident_id, now=now)

    # ------------------------------------------------------------------ assessment

    def assess(self, incident_id: str, *, now: datetime) -> response.Verdict:
        incident = self.incident(incident_id)
        if incident.investigation_state is not _I.HYPOTHESIZING:
            self._move(incident, _I.HYPOTHESIZING, now, "scoring competing hypotheses")
        ctx = self.context(incident_id)
        hypotheses = evaluate(ctx)
        self.hypotheses[incident_id] = hypotheses
        self._move(
            incident,
            _I.COLLECTING_EVIDENCE,
            now,
            f"evaluated {sum(len(h.predicates) for h in hypotheses)} evidence predicates",
        )
        verdict = response.verdict(hypotheses)
        self.verdicts[incident_id] = verdict
        top = hypotheses[0]
        self._move(
            incident,
            _I.ASSESSED,
            now,
            f"top hypothesis {top.template_id} ({top.kind.value}) score {top.score:.2f}; "
            f"verdict {verdict.value}",
        )
        if verdict is response.Verdict.BENIGN:
            self._move(incident, _I.CLOSED_BENIGN, now, f"benign explanation: {top.title}")
            self._set_status(incident, IncidentStatus.CLOSED_BENIGN, now)
        elif verdict is response.Verdict.MALICIOUS:
            for proposal in response.propose_actions(ctx, top):
                if proposal.action_id in self.actions:
                    continue  # already proposed, decided or tried: never re-proposed
                self.actions[proposal.action_id] = proposal
                self.audit.append(
                    time=now,
                    actor=SYSTEM_ACTOR,
                    operation="action.proposed",
                    subject_id=proposal.action_id,
                    incident_id=incident_id,
                    before=None,
                    after=_A.PROPOSED.value,
                    detail=f"{proposal.action_type.value} {proposal.target}",
                )
            self._move(incident, _I.AWAITING_APPROVAL, now, "response actions need approval")
        return verdict

    # ------------------------------------------------------------------ actions

    def create_action(
        self,
        incident_id: str,
        *,
        action_type: ActionType,
        target: str,
        rationale: str,
        analyst: str,
        now: datetime,
    ) -> Action:
        """An analyst-specified action. It still needs an approval before it runs.

        Its rationale is the analyst's; it cites only incident events that involve the target
        (possibly none), never unrelated evidence. Proposing the type and target of a rejected or
        failed action again creates a new attempt that supersedes it.
        """
        analyst = _human(analyst)
        incident = self.incident(incident_id)
        if incident.investigation_state not in (_I.ASSESSED, _I.AWAITING_APPROVAL, _I.EXECUTING):
            raise InvalidTransitionError(
                f"investigation: cannot add actions while {incident.investigation_state.value}"
            )
        target = target.strip()
        if action_type is ActionType.BLOCK_IP:
            try:
                target = str(ipaddress.ip_address(target))
            except ValueError:
                raise ApprovalError("block_ip target must be an IP address") from None
        elif not target:
            raise ApprovalError("a target is required")
        attempt, previous = 1, None
        while (
            existing := self.actions.get(
                response.action_id_for(incident_id, action_type, target, attempt)
            )
        ) is not None:
            previous = existing
            attempt += 1
        if previous is not None and previous.status not in (_A.REJECTED, _A.FAILED):
            raise ApprovalError("an action of this type for this target already exists")
        action_id = response.action_id_for(incident_id, action_type, target, attempt)
        action = Action(
            action_id=action_id,
            incident_id=incident_id,
            action_type=action_type,
            target=target,
            rationale=rationale or "Analyst-specified action.",
            proposed_by=analyst,
            basis=ActionBasis.ANALYST,
            evidence_event_ids=tuple(
                response.events_involving(self.context(incident_id), action_type, target)
            ),
            supersedes=previous.action_id if previous else None,
        )
        self.actions[action_id] = action
        detail = f"{action_type.value} {target}"
        if previous is not None:
            detail += f"; reconsiders {previous.status.value} action {previous.action_id}"
        self.audit.append(
            time=now,
            actor=analyst,
            operation="action.proposed",
            subject_id=action_id,
            incident_id=incident_id,
            before=None,
            after=_A.PROPOSED.value,
            detail=detail,
        )
        if incident.investigation_state is _I.ASSESSED:
            self._move(incident, _I.AWAITING_APPROVAL, now, "analyst proposed an action")
        return action

    def reject(self, action_id: str, *, approver: str, reason: str, now: datetime) -> Action:
        approver = _human(approver)
        action = self.action(action_id)
        self._move_action(action, _A.REJECTED, now, approver, reason or "rejected")
        action.decided_by, action.decision_reason = approver, reason or None
        return action

    def approve(
        self,
        action_id: str,
        *,
        approver: str,
        reason: str,
        now: datetime,
        executor: Executor,
    ) -> Action:
        """Approve an action and execute it (simulated). No other path executes an action.

        In-process this is ``begin_approval``, the executor and ``record_execution`` in one call.
        The distributed pipeline (Phase 3) runs the same two halves on either side of the
        simulator, which lives in another service; the audit trail is identical."""
        action = self.begin_approval(action_id, approver=approver, reason=reason, now=now)
        effect = executor(action)
        return self.record_execution(action_id, effect=effect, now=now)

    def begin_approval(
        self, action_id: str, *, approver: str, reason: str, now: datetime
    ) -> Action:
        """Validate and record an approval; the action is left ``executing`` for the executor."""
        approver = _human(approver)
        action = self.action(action_id)
        incident = self.incident(action.incident_id)
        if incident.investigation_state not in (_I.AWAITING_APPROVAL, _I.EXECUTING):
            raise InvalidTransitionError(
                f"investigation: cannot approve actions while {incident.investigation_state.value}"
            )
        self._move_action(action, _A.APPROVED, now, approver, reason or "approved")
        action.decided_by, action.decision_reason = approver, reason or None
        if incident.investigation_state is _I.AWAITING_APPROVAL:
            self._move(incident, _I.EXECUTING, now, f"executing approved action {action_id}")
        self._move_action(action, _A.EXECUTING, now, SYSTEM_ACTOR, "executing (simulated)")
        return action

    def record_execution(self, action_id: str, *, effect: str, now: datetime) -> Action:
        """Record that the simulated environment applied an ``executing`` action."""
        action = self.action(action_id)
        self._move_action(action, _A.EXECUTED, now, SYSTEM_ACTOR, effect)
        action.executed_at = now
        return action

    # ------------------------------------------------------------------ durable state

    def export_state(self) -> InvestigatorState:
        """Everything this investigator holds apart from the audit log, for persistence."""
        return InvestigatorState(
            incidents=dict(self.incidents),
            detections=dict(self.detections),
            hypotheses={k: list(v) for k, v in self.hypotheses.items()},
            actions=dict(self.actions),
            verifications={k: list(v) for k, v in self.verifications.items()},
            verdicts=dict(self.verdicts),
            pending_review={k: list(v) for k, v in self._pending_review.items()},
        )

    def restore_state(self, state: InvestigatorState) -> None:
        """Replace this investigator's records with persisted ones (insertion order kept)."""
        self.incidents = dict(state.incidents)
        self.detections = dict(state.detections)
        self.hypotheses = {k: list(v) for k, v in state.hypotheses.items()}
        self.actions = dict(state.actions)
        self.verifications = {k: list(v) for k, v in state.verifications.items()}
        self.verdicts = dict(state.verdicts)
        self._pending_review = {k: list(v) for k, v in state.pending_review.items()}

    # ------------------------------------------------------------------ verification

    def start_verification(self, incident_id: str, *, now: datetime) -> list[Action]:
        incident = self.incident(incident_id)
        executed = [a for a in self.incident_actions(incident_id) if a.status is _A.EXECUTED]
        if incident.investigation_state is not _I.EXECUTING or not executed:
            raise InvalidTransitionError(
                "investigation: verification needs at least one executed action"
            )
        self._move(incident, _I.VERIFYING, now, f"verifying {len(executed)} executed action(s)")
        return executed

    def complete_verification(
        self,
        incident_id: str,
        *,
        window_start: datetime,
        window_end: datetime,
        window_events: list[Event],
    ) -> VerificationResult:
        incident = self.incident(incident_id)
        if incident.investigation_state is not _I.VERIFYING:
            raise InvalidTransitionError("investigation: not verifying")
        executed = [a for a in self.incident_actions(incident_id) if a.status is _A.EXECUTED]
        new_detections = self._pending_review.pop(incident_id, [])
        result = response.verify(
            self.context(incident_id),
            actions=executed,
            window_start=window_start,
            window_end=window_end,
            window_events=window_events,
            new_detections=new_detections,
        )
        self.verifications.setdefault(incident_id, []).append(result)
        failed = [c.check_id for c in result.checks if not c.passed]
        self.audit.append(
            time=window_end,
            actor=SYSTEM_ACTOR,
            operation="verification.completed",
            subject_id=incident_id,
            incident_id=incident_id,
            before=None,
            after="passed" if result.passed else "failed",
            detail="all checks passed" if result.passed else f"failed: {', '.join(failed)}",
        )
        outcomes = {o.action_id: o for o in result.action_outcomes}
        for action in executed:
            outcome = outcomes[action.action_id]
            if outcome.outcome is ActionOutcome.UNVERIFIED:
                self.audit.append(
                    time=window_end,
                    actor=SYSTEM_ACTOR,
                    operation="action.unverified",
                    subject_id=action.action_id,
                    incident_id=incident_id,
                    before=action.status.value,
                    after=action.status.value,
                    detail=outcome.detail,
                )
                continue
            target = _A.VERIFIED if outcome.outcome is ActionOutcome.VERIFIED else _A.FAILED
            self._move_action(action, target, window_end, SYSTEM_ACTOR, outcome.detail)
        if result.passed:
            self._move(incident, _I.RESOLVED, window_end, "verification passed")
            self._set_status(incident, IncidentStatus.RESOLVED, window_end)
        else:
            self._move(incident, _I.REOPENED, window_end, "verification failed")
            self.assess(incident_id, now=window_end)
        return result


def _human(name: str) -> str:
    cleaned = name.strip()
    if not cleaned:
        raise ApprovalError("a named human approver is required")
    if cleaned.lower() == SYSTEM_ACTOR or cleaned.lower().startswith(f"{SYSTEM_ACTOR}-"):
        raise ApprovalError("automated components cannot approve actions")
    return cleaned
