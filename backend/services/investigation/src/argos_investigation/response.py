"""Verdicts, response proposals and post-response verification.

Proposals are only *proposals*: they start in ``proposed`` and nothing executes them until a human
approves (enforced by the approval workflow in argos_api). They are derived only from the
predicates the selected hypothesis actually passed, citing the same events.

Verification runs over simulated time after the response and answers two separate questions:

* Incident-level containment (``checks``): did the malicious behaviour the incident is built on
  stop, and did no related detection reappear?
* Per-action effect (``action_outcomes``): did each executed action have its own expected effect
  on its own target? A block on an address nobody contacted afterwards is ``unverified``: nothing
  shows it working or failing, and it is not credited with the incident's resolution.

Every conclusion cites events: the offending events when a check fails, and the evidence it
verified when it passes.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum

from argos_core.detections import Detection
from argos_core.entities import is_public_ip
from argos_core.events import Event, EventClass, Status
from argos_core.records import (
    Action,
    ActionOutcome,
    ActionType,
    ActionVerification,
    Hypothesis,
    HypothesisKind,
    VerificationCheck,
    VerificationResult,
    record_id,
)

from argos_investigation.hypotheses import (
    BEACON_DETECTOR,
    FIRST_SEEN_RULE,
    InvestigationContext,
    Relation,
)

DECISION_THRESHOLD = 0.5
# Predicate of the selected hypothesis -> the follow-on detector whose detections it vouches for.
_CHANNEL_PREDICATES = {"new_destination": FIRST_SEEN_RULE, "beaconing": BEACON_DETECTOR}


class Verdict(StrEnum):
    MALICIOUS = "malicious"
    BENIGN = "benign"
    UNDETERMINED = "undetermined"


def verdict(hypotheses: list[Hypothesis]) -> Verdict:
    top = hypotheses[0]
    if top.score < DECISION_THRESHOLD:
        return Verdict.UNDETERMINED
    return Verdict.MALICIOUS if top.kind is HypothesisKind.MALICIOUS else Verdict.BENIGN


def action_id_for(incident_id: str, action_type: ActionType, target: str, attempt: int = 1) -> str:
    """Deterministic action ID. Attempt 1 keeps the original form; reconsiderations add a suffix."""
    parts = ("action", incident_id, action_type.value, target)
    return record_id(*parts) if attempt == 1 else record_id(*parts, f"attempt-{attempt}")


def propose_actions(ctx: InvestigationContext, hypothesis: Hypothesis) -> list[Action]:
    """Containment proposals backed by the predicates ``hypothesis`` passed, most urgent first."""
    incident_id = ctx.incident.incident_id
    passed = {p.predicate_id for p in hypothesis.predicates if p.passed}
    proposals: dict[str, Action] = {}

    def add(action_type: ActionType, target: str, rationale: str, ids: tuple[str, ...]) -> None:
        action_id = action_id_for(incident_id, action_type, target)
        proposals.setdefault(
            action_id,
            Action(
                action_id=action_id,
                incident_id=incident_id,
                action_type=action_type,
                target=target,
                rationale=rationale,
                proposed_by="argos-investigation",
                evidence_event_ids=tuple(dict.fromkeys(ids)),
            ),
        )

    channel_detectors = {d for p, d in _CHANNEL_PREDICATES.items() if p in passed}
    related = ctx.follow_on(Relation.RELATED)
    for detector_id in (BEACON_DETECTOR, FIRST_SEEN_RULE):
        if detector_id not in channel_detectors:
            continue
        for follow in (f for f in related if f.detection.detector_id == detector_id):
            dst = follow.detection.attributes["destination_ip"]
            add(
                ActionType.BLOCK_IP,
                dst,
                f"Cut the suspected command-and-control channel to {dst} "
                f"({follow.detection.title}, {follow.reason}).",
                ctx.anchor + follow.network_event_ids,
            )
    login = ctx.login_detection
    if login and hypothesis.kind is HypothesisKind.MALICIOUS:
        user, src = login.attributes["user"], login.attributes["source_ip"]
        add(
            ActionType.DISABLE_ACCOUNT,
            user,
            f"Prevent reuse of the possibly compromised credentials of {user}.",
            login.event_ids,
        )
        if "external_source" in passed and is_public_ip(src):
            add(
                ActionType.BLOCK_IP,
                src,
                f"Block the external source {src} of the failed-then-successful logins.",
                login.event_ids,
            )
    return list(proposals.values())


def events_involving(ctx: InvestigationContext, action_type: ActionType, target: str) -> list[str]:
    """Incident events that involve ``target`` (as an IP endpoint or as the acting user)."""
    found = []
    for event_id in ctx.incident.event_ids:
        event = ctx.events.get(event_id)
        if event is not None and _involves(event, action_type, target):
            found.append(event_id)
    return found


def _involves(event: Event, action_type: ActionType, target: str) -> bool:
    if action_type is ActionType.DISABLE_ACCOUNT:
        return event.actor.user == target
    endpoints = (event.src_endpoint, event.dst_endpoint)
    return any(ep is not None and ep.ip == target for ep in endpoints)


# ------------------------------------------------------------------------------- verification


@dataclass(frozen=True)
class _Channel:
    origin: str
    label: str
    dst: str
    detection: Detection


def _channels(ctx: InvestigationContext) -> list[_Channel]:
    """Channels from follow-on detections tied to the login (see hypotheses.Relation)."""
    seen: dict[tuple[str, str], _Channel] = {}
    for follow in ctx.follow_on(Relation.RELATED):
        detection = follow.detection
        first = ctx.event(follow.network_event_ids[0])
        origin = ctx.directory.origin_entity(first)
        key = origin.key if origin else ""
        label = origin.value if origin else "the host"
        dst = detection.attributes["destination_ip"]
        seen.setdefault((key, dst), _Channel(key, label, dst, detection))
    return list(seen.values())


def _verify_action(action: Action, window_events: list[Event]) -> ActionVerification:
    """Judge one executed action on its own target. Only direct observations count."""
    if action.action_type is ActionType.BLOCK_IP:
        involved = [
            e
            for e in window_events
            if e.class_name in (EventClass.NETWORK_ACTIVITY, EventClass.AUTHENTICATION)
            and _involves(e, action.action_type, action.target)
        ]
        let_through = [e for e in involved if e.status is Status.SUCCESS]
        refused = [
            e
            for e in involved
            if e.class_name is EventClass.NETWORK_ACTIVITY and e.status is Status.FAILURE
        ]
        if let_through:
            return ActionVerification(
                action_id=action.action_id,
                outcome=ActionOutcome.FAILED,
                detail=f"{len(let_through)} successful connection(s) or login(s) involving "
                f"{action.target} after the block.",
                event_ids=tuple(e.event_id for e in let_through),
            )
        if refused:
            return ActionVerification(
                action_id=action.action_id,
                outcome=ActionOutcome.VERIFIED,
                detail=f"The block took effect: {len(refused)} attempt(s) involving "
                f"{action.target} refused, none let through.",
                event_ids=tuple(e.event_id for e in refused),
            )
        return ActionVerification(
            action_id=action.action_id,
            outcome=ActionOutcome.UNVERIFIED,
            detail=f"No traffic involving {action.target} after the block, so its effect cannot "
            "be shown.",
            event_ids=(),
        )
    logins = [
        e
        for e in window_events
        if e.class_name is EventClass.AUTHENTICATION
        and e.activity == "logon"
        and e.actor.user == action.target
    ]
    succeeded = [e for e in logins if e.status is Status.SUCCESS]
    failed = [e for e in logins if e.status is Status.FAILURE]
    if succeeded:
        return ActionVerification(
            action_id=action.action_id,
            outcome=ActionOutcome.FAILED,
            detail=f"{len(succeeded)} successful login(s) as {action.target} after it was "
            "disabled.",
            event_ids=tuple(e.event_id for e in succeeded),
        )
    if failed:
        return ActionVerification(
            action_id=action.action_id,
            outcome=ActionOutcome.VERIFIED,
            detail=f"{len(failed)} login attempt(s) as {action.target} failed and none "
            "succeeded after it was disabled.",
            event_ids=tuple(e.event_id for e in failed),
        )
    return ActionVerification(
        action_id=action.action_id,
        outcome=ActionOutcome.UNVERIFIED,
        detail=f"No login attempts as {action.target} after it was disabled, so its effect "
        "cannot be shown.",
        event_ids=(),
    )


def verify(
    ctx: InvestigationContext,
    *,
    actions: list[Action],
    window_start: datetime,
    window_end: datetime,
    window_events: list[Event],
    new_detections: list[Detection],
) -> VerificationResult:
    checks: list[VerificationCheck] = []
    incident_id = ctx.incident.incident_id

    for channel in _channels(ctx):
        to_dst = []
        for e in window_events:
            if (
                e.class_name is not EventClass.NETWORK_ACTIVITY
                or e.dst_endpoint is None
                or e.dst_endpoint.ip != channel.dst
            ):
                continue
            origin = ctx.directory.origin_entity(e)
            if not channel.origin or (origin is not None and origin.key == channel.origin):
                to_dst.append(e)
        succeeded = [e for e in to_dst if e.status is Status.SUCCESS]
        refused = [e for e in to_dst if e.status is Status.FAILURE]
        if succeeded:
            checks.append(
                VerificationCheck(
                    check_id=f"channel_stopped:{channel.dst}",
                    description=f"Traffic from {channel.label} to {channel.dst} has stopped",
                    passed=False,
                    detail=f"{len(succeeded)} successful connection(s) to {channel.dst} "
                    "after the response.",
                    event_ids=tuple(e.event_id for e in succeeded),
                )
            )
        else:
            checks.append(
                VerificationCheck(
                    check_id=f"channel_stopped:{channel.dst}",
                    description=f"Traffic from {channel.label} to {channel.dst} has stopped",
                    passed=True,
                    detail=f"No successful connections after the response; "
                    f"{len(refused)} attempt(s) refused by the firewall.",
                    event_ids=tuple(e.event_id for e in refused) or channel.detection.event_ids,
                )
            )

    login = ctx.login_detection
    if login and is_public_ip(login.attributes["source_ip"]):
        src = login.attributes["source_ip"]
        logins = [
            e
            for e in window_events
            if e.class_name is EventClass.AUTHENTICATION
            and e.status is Status.SUCCESS
            and e.src_endpoint is not None
            and e.src_endpoint.ip == src
        ]
        checks.append(
            VerificationCheck(
                check_id=f"no_logins_from:{src}",
                description=f"No further successful logins from {src}",
                passed=not logins,
                detail=f"{len(logins)} successful login(s) from {src} after the response."
                if logins
                else f"No successful logins from {src} after the response.",
                event_ids=tuple(e.event_id for e in logins) or ctx.anchor,
            )
        )

    reappeared = [d for d in new_detections if d.time > window_start]
    checks.append(
        VerificationCheck(
            check_id="no_new_detections",
            description="No new related detections after the response",
            passed=not reappeared,
            detail="; ".join(d.title for d in reappeared)
            if reappeared
            else "No new detections joined this incident during the verification window.",
            event_ids=tuple(i for d in reappeared for i in d.event_ids) or ctx.anchor,
        )
    )
    return VerificationResult(
        incident_id=incident_id,
        passed=all(c.passed for c in checks),
        window_start=window_start,
        window_end=window_end,
        action_ids=tuple(a.action_id for a in actions),
        checks=tuple(checks),
        action_outcomes=tuple(_verify_action(a, window_events) for a in actions),
    )
