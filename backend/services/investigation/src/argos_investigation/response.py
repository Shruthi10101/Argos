"""Verdicts, response proposals and post-response verification.

Proposals are only *proposals*: they start in ``proposed`` and nothing executes them until a human
approves (enforced by the approval workflow in argos_api).

Verification runs over simulated time after the response. It checks that the malicious behaviour
the incident is built on actually stopped, and that no related detection reappeared. Every check
cites events: the offending events when it fails, and the evidence it verified when it passes.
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
    ActionType,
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
)

DECISION_THRESHOLD = 0.5


class Verdict(StrEnum):
    MALICIOUS = "malicious"
    BENIGN = "benign"
    UNDETERMINED = "undetermined"


def verdict(hypotheses: list[Hypothesis]) -> Verdict:
    top = hypotheses[0]
    if top.score < DECISION_THRESHOLD:
        return Verdict.UNDETERMINED
    return Verdict.MALICIOUS if top.kind is HypothesisKind.MALICIOUS else Verdict.BENIGN


def action_id_for(incident_id: str, action_type: ActionType, target: str) -> str:
    return record_id("action", incident_id, action_type.value, target)


def propose_actions(ctx: InvestigationContext) -> list[Action]:
    """Containment proposals derived from the incident's detections, most urgent first."""
    incident_id = ctx.incident.incident_id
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
                evidence_event_ids=ids,
            ),
        )

    for detection in ctx.by_detector(BEACON_DETECTOR) + ctx.by_detector(FIRST_SEEN_RULE):
        dst = detection.attributes["destination_ip"]
        add(
            ActionType.BLOCK_IP,
            dst,
            f"Cut the suspected command-and-control channel to {dst} ({detection.title}).",
            detection.event_ids,
        )
    login = ctx.login_detection
    if login:
        user, src = login.attributes["user"], login.attributes["source_ip"]
        add(
            ActionType.DISABLE_ACCOUNT,
            user,
            f"Prevent reuse of the possibly compromised credentials of {user}.",
            login.event_ids,
        )
        if is_public_ip(src):
            add(
                ActionType.BLOCK_IP,
                src,
                f"Block the external source {src} of the failed-then-successful logins.",
                login.event_ids,
            )
    return list(proposals.values())


# ------------------------------------------------------------------------------- verification


@dataclass(frozen=True)
class _Channel:
    host: str
    dst: str
    detection: Detection


def _channels(ctx: InvestigationContext) -> list[_Channel]:
    seen: dict[tuple[str, str], _Channel] = {}
    for detection in ctx.by_detector(BEACON_DETECTOR) + ctx.by_detector(FIRST_SEEN_RULE):
        host = detection.attributes.get("host") or ""
        dst = detection.attributes["destination_ip"]
        seen.setdefault((host, dst), _Channel(host=host, dst=dst, detection=detection))
    return list(seen.values())


def _event_host(ctx: InvestigationContext, event: Event) -> str:
    host = ctx.directory.event_host(event)
    if host:
        return host
    return event.src_endpoint.ip if event.src_endpoint and event.src_endpoint.ip else ""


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
        to_dst = [
            e
            for e in window_events
            if e.class_name is EventClass.NETWORK_ACTIVITY
            and e.dst_endpoint is not None
            and e.dst_endpoint.ip == channel.dst
            and (not channel.host or _event_host(ctx, e) == channel.host)
        ]
        succeeded = [e for e in to_dst if e.status is Status.SUCCESS]
        refused = [e for e in to_dst if e.status is Status.FAILURE]
        where = channel.host or "the host"
        if succeeded:
            checks.append(
                VerificationCheck(
                    check_id=f"channel_stopped:{channel.dst}",
                    description=f"Traffic from {where} to {channel.dst} has stopped",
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
                    description=f"Traffic from {where} to {channel.dst} has stopped",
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
    )
