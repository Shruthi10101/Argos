"""Competing hypotheses with transparent, predicate-based scoring.

Every incident is scored against all templates, including benign explanations, so a malicious
verdict has to be earned. Each template lists *expected evidence* as predicates. A predicate
examines specific events and reports passed or failed, together with the event IDs it used.

Score = (sum of weights of passed predicates) / (sum of all weights), in [0, 1]. Ties are broken
by the template's prior. Weights and priors are fixed by hand for Phase 1; they are not tuned on
held-out data (docs/ROADMAP.md, Phase 2).

Follow-on evidence is tied to one login. Correlation groups detections that merely share an entity
within a time window, which is not enough to say that a connection *followed from* a login. So
every predicate about follow-on activity is anchored to the incident's login detection (its
successful authentication) and classifies each follow-on detection as:

* related: its connections come from the login's target machine (canonical identity, see
  ``HostDirectory.target_entity`` / ``origin_entity``), start at or after the successful login,
  and start within ``FOLLOW_ON_WINDOW`` of it;
* untied: the login records no target, so the relationship can be neither shown nor ruled out;
* unrelated: a different machine, or activity that began before the login or long after it.

Only related detections support the malicious hypothesis. Related *and* untied detections make
"no follow-on activity" fail, because absence cannot be shown either. Unrelated detections count
for neither side.

Limitation (Phase 1): when an incident holds several login detections, the earliest is the anchor.
"""

from __future__ import annotations

import statistics
from collections.abc import Callable
from dataclasses import dataclass
from datetime import timedelta
from enum import StrEnum

from argos_core.detections import Detection
from argos_core.entities import HostDirectory, is_public_ip
from argos_core.events import Event, EventClass, Status
from argos_core.ports import EventStore
from argos_core.records import (
    Hypothesis,
    HypothesisKind,
    Incident,
    PredicateResult,
    record_id,
)

LOGIN_RULE = "auth.failed_then_successful_login"
FIRST_SEEN_RULE = "net.first_seen_destination_after_login"
BEACON_DETECTOR = "net.beacon_periodicity"
FOLLOW_ON = frozenset({FIRST_SEEN_RULE, BEACON_DETECTOR})
FOLLOW_ON_WINDOW = timedelta(minutes=120)


class Relation(StrEnum):
    RELATED = "related"
    UNTIED = "untied"
    UNRELATED = "unrelated"


@dataclass(frozen=True)
class FollowOn:
    """A follow-on detection classified against the incident's anchoring login."""

    detection: Detection
    relation: Relation
    reason: str
    network_event_ids: tuple[str, ...]


@dataclass
class InvestigationContext:
    incident: Incident
    detections: list[Detection]
    events: EventStore
    directory: HostDirectory

    def by_detector(self, detector_id: str) -> list[Detection]:
        return [d for d in self.detections if d.detector_id == detector_id]

    @property
    def login_detection(self) -> Detection | None:
        """The anchoring login detection: the earliest successful login of the incident."""
        found = self.by_detector(LOGIN_RULE)
        return min(found, key=lambda d: (d.time, d.detection_id)) if found else None

    def follow_on(self, *relations: Relation) -> list[FollowOn]:
        """Follow-on detections classified against the anchoring login, filtered by relation."""
        classified = [self.classify(d) for d in self.detections if d.detector_id in FOLLOW_ON]
        return [f for f in classified if not relations or f.relation in relations]

    def classify(self, detection: Detection) -> FollowOn:
        network = sorted(
            (
                self.event(i)
                for i in detection.event_ids
                if self.event(i).class_name is EventClass.NETWORK_ACTIVITY
            ),
            key=lambda e: e.time,
        )
        ids = tuple(e.event_id for e in network) or detection.event_ids
        login = self.login_detection
        if login is None or not network:
            return FollowOn(detection, Relation.UNRELATED, "no login to relate it to", ids)
        success = self.event(login.attributes["success_event_id"])
        first = network[0]
        if first.time < success.time:
            return FollowOn(detection, Relation.UNRELATED, "began before the login", ids)
        if first.time - success.time > FOLLOW_ON_WINDOW:
            minutes = int(FOLLOW_ON_WINDOW.total_seconds() // 60)
            return FollowOn(
                detection, Relation.UNRELATED, f"began over {minutes} min after the login", ids
            )
        target = self.directory.target_entity(success)
        if target is None:
            return FollowOn(detection, Relation.UNTIED, "the login records no target", ids)
        origin = self.directory.origin_entity(first)
        if origin is None or origin.key != target.key:
            where = origin.value if origin else "an unknown machine"
            return FollowOn(
                detection,
                Relation.UNRELATED,
                f"on {where}, not the login's target {target.value}",
                ids,
            )
        return FollowOn(detection, Relation.RELATED, f"from {target.value} after the login", ids)

    @property
    def anchor(self) -> tuple[str, ...]:
        """Events a predicate cites when the evidence it looked for is absent."""
        login = self.login_detection
        if login:
            return (login.attributes["success_event_id"],)
        return self.detections[0].event_ids[-1:]

    def event(self, event_id: str) -> Event:
        found = self.events.get(event_id)
        if found is None:
            raise KeyError(event_id)
        return found

    def failure_events(self) -> list[Event]:
        login = self.login_detection
        if not login:
            return []
        success = login.attributes["success_event_id"]
        return [self.event(i) for i in login.event_ids if i != success]

    def prior_logins_from_source(self) -> list[Event]:
        """Successful logins by the same user from the same source before this incident."""
        login = self.login_detection
        if not login:
            return []
        success = self.event(login.attributes["success_event_id"])
        user, src = login.attributes["user"], login.attributes["source_ip"]
        return [
            e
            for e in self.events.all()
            if e.class_name is EventClass.AUTHENTICATION
            and e.activity == "logon"
            and e.status is Status.SUCCESS
            and e.actor.user == user
            and e.src_endpoint is not None
            and e.src_endpoint.ip == src
            and e.time < success.time
        ]


Check = Callable[[InvestigationContext], tuple[bool, str, tuple[str, ...]]]


@dataclass(frozen=True)
class PredicateSpec:
    predicate_id: str
    description: str
    weight: float
    check: Check


@dataclass(frozen=True)
class HypothesisTemplate:
    template_id: str
    title: str
    kind: HypothesisKind
    prior: float
    predicates: tuple[PredicateSpec, ...]


# ------------------------------------------------------------------------------- predicates


def _no_login(ctx: InvestigationContext) -> tuple[bool, str, tuple[str, ...]]:
    return False, "No failed-then-successful login detection in this incident.", ctx.anchor


def many_failures(ctx: InvestigationContext) -> tuple[bool, str, tuple[str, ...]]:
    login = ctx.login_detection
    if not login:
        return _no_login(ctx)
    count = int(login.attributes["failed_count"])
    ids = tuple(e.event_id for e in ctx.failure_events())
    return count >= 10, f"{count} failed attempts before the success (threshold 10).", ids


def few_failures(ctx: InvestigationContext) -> tuple[bool, str, tuple[str, ...]]:
    login = ctx.login_detection
    if not login:
        return _no_login(ctx)
    count = int(login.attributes["failed_count"])
    ids = tuple(e.event_id for e in ctx.failure_events())
    return count <= 5, f"{count} failed attempts before the success (threshold 5).", ids


def external_source(ctx: InvestigationContext) -> tuple[bool, str, tuple[str, ...]]:
    login = ctx.login_detection
    if not login:
        return _no_login(ctx)
    src = login.attributes["source_ip"]
    public = is_public_ip(src)
    return public, f"Source {src} is {'public' if public else 'internal'}.", ctx.anchor


def internal_source(ctx: InvestigationContext) -> tuple[bool, str, tuple[str, ...]]:
    passed, detail, ids = external_source(ctx)
    if not ctx.login_detection:
        return passed, detail, ids
    return not passed, detail, ids


def new_source_for_user(ctx: InvestigationContext) -> tuple[bool, str, tuple[str, ...]]:
    login = ctx.login_detection
    if not login:
        return _no_login(ctx)
    prior = ctx.prior_logins_from_source()
    ids = ctx.anchor + tuple(e.event_id for e in prior[-5:])
    if prior:
        return False, f"{len(prior)} earlier successful logins from this source.", ids
    return True, "No earlier successful login by this user from this source.", ids


def known_source_for_user(ctx: InvestigationContext) -> tuple[bool, str, tuple[str, ...]]:
    passed, detail, ids = new_source_for_user(ctx)
    if not ctx.login_detection:
        return passed, detail, ids
    return not passed, detail, ids


def _excluded(found: list[FollowOn]) -> str:
    if not found:
        return ""
    reasons = "; ".join(f"{f.detection.title} ({f.reason})" for f in found)
    return f" Not counted: {reasons}."


def _follow_on_after_login(detector_id: str, label: str) -> Check:
    """Passes only for detections of ``detector_id`` related to the anchoring login."""

    def check(ctx: InvestigationContext) -> tuple[bool, str, tuple[str, ...]]:
        if not ctx.login_detection:
            return _no_login(ctx)
        found = [f for f in ctx.follow_on() if f.detection.detector_id == detector_id]
        related = [f for f in found if f.relation is Relation.RELATED]
        others = [f for f in found if f.relation is not Relation.RELATED]
        if not related:
            ids = ctx.anchor + tuple(i for f in others for i in f.network_event_ids)
            return False, f"No {label} tied to the login.{_excluded(others)}", ids
        ids = ctx.anchor + tuple(i for f in related for i in f.network_event_ids)
        detail = "; ".join(f"{f.detection.title} ({f.reason})" for f in related)
        return True, detail + "." + _excluded(others), ids

    return check


def no_follow_on(ctx: InvestigationContext) -> tuple[bool, str, tuple[str, ...]]:
    if not ctx.login_detection:
        return False, "No login activity to explain.", ctx.anchor
    blocking = ctx.follow_on(Relation.RELATED, Relation.UNTIED)
    unrelated = ctx.follow_on(Relation.UNRELATED)
    if blocking:
        ids = ctx.anchor + tuple(i for f in blocking for i in f.network_event_ids)
        detail = "; ".join(f"{f.detection.title} ({f.reason})" for f in blocking)
        return False, f"{len(blocking)} follow-on detection(s) not ruled out: {detail}.", ids
    return (
        True,
        "No new destinations or beaconing from the login's target after the login."
        + _excluded(unrelated),
        ctx.anchor,
    )


def service_account(ctx: InvestigationContext) -> tuple[bool, str, tuple[str, ...]]:
    login = ctx.login_detection
    if not login:
        return _no_login(ctx)
    user = login.attributes["user"]
    passed = user.startswith(("svc-", "svc_")) or user.endswith("$")
    return passed, f"Account {user} {'is' if passed else 'is not'} a service account.", ctx.anchor


def regular_retries(ctx: InvestigationContext) -> tuple[bool, str, tuple[str, ...]]:
    failures = ctx.failure_events()
    if len(failures) < 3:
        ids = tuple(e.event_id for e in failures) or ctx.anchor
        return False, "Fewer than 3 failures; no retry pattern to measure.", ids
    times = [e.time for e in failures]
    gaps = [(b - a).total_seconds() for a, b in zip(times, times[1:], strict=False)]
    mean = statistics.fmean(gaps)
    cv = statistics.pstdev(gaps) / mean if mean > 0 else float("inf")
    ids = tuple(e.event_id for e in failures)
    return cv <= 0.2, f"Failure interval coefficient of variation {cv:.2f} (threshold 0.2).", ids


# ------------------------------------------------------------------------------- templates

TEMPLATES: tuple[HypothesisTemplate, ...] = (
    HypothesisTemplate(
        template_id="credential_compromise",
        title="Credential compromise via brute force, followed by C2 activity",
        kind=HypothesisKind.MALICIOUS,
        prior=0.3,
        predicates=(
            PredicateSpec("many_failures", "High-volume failed logins (10+)", 2, many_failures),
            PredicateSpec("external_source", "Login source is a public IP", 2, external_source),
            PredicateSpec(
                "new_source", "Source never used by this user before", 1, new_source_for_user
            ),
            PredicateSpec(
                "new_destination",
                "Target host contacts a new external destination after the login",
                2,
                _follow_on_after_login(FIRST_SEEN_RULE, "first-seen destination"),
            ),
            PredicateSpec(
                "beaconing",
                "Periodic beaconing from the host",
                3,
                _follow_on_after_login(BEACON_DETECTOR, "periodic beaconing"),
            ),
        ),
    ),
    HypothesisTemplate(
        template_id="user_typo",
        title="Legitimate user mistyped their password",
        kind=HypothesisKind.BENIGN,
        prior=0.6,
        predicates=(
            PredicateSpec(
                "few_failures", "Only a few failed attempts (5 or fewer)", 2, few_failures
            ),
            PredicateSpec("internal_source", "Login source is internal", 2, internal_source),
            PredicateSpec(
                "known_source",
                "User has logged in from this source before",
                2,
                known_source_for_user,
            ),
            PredicateSpec(
                "no_follow_on", "No suspicious activity after the login", 3, no_follow_on
            ),
        ),
    ),
    HypothesisTemplate(
        template_id="stale_service_credentials",
        title="Service account retrying stale credentials",
        kind=HypothesisKind.BENIGN,
        prior=0.1,
        predicates=(
            PredicateSpec("service_account", "Account is a service account", 3, service_account),
            PredicateSpec("internal_source", "Login source is internal", 1, internal_source),
            PredicateSpec(
                "regular_retries", "Failures at machine-regular intervals", 1, regular_retries
            ),
            PredicateSpec(
                "no_follow_on", "No suspicious activity after the login", 2, no_follow_on
            ),
        ),
    ),
)


def evaluate(ctx: InvestigationContext) -> list[Hypothesis]:
    """Score every template against the incident and return hypotheses ranked best first."""
    scored: list[tuple[float, float, str, tuple[PredicateResult, ...], HypothesisTemplate]] = []
    for template in TEMPLATES:
        results = []
        for spec in template.predicates:
            passed, detail, event_ids = spec.check(ctx)
            results.append(
                PredicateResult(
                    predicate_id=spec.predicate_id,
                    description=spec.description,
                    weight=spec.weight,
                    passed=passed,
                    detail=detail,
                    event_ids=tuple(dict.fromkeys(event_ids)) or ctx.anchor,
                )
            )
        total = sum(r.weight for r in results)
        score = round(sum(r.weight for r in results if r.passed) / total, 3)
        scored.append((score, template.prior, template.template_id, tuple(results), template))
    scored.sort(key=lambda item: (-item[0], -item[1], item[2]))
    return [
        Hypothesis(
            hypothesis_id=record_id("hypothesis", ctx.incident.incident_id, template.template_id),
            incident_id=ctx.incident.incident_id,
            template_id=template.template_id,
            title=template.title,
            kind=template.kind,
            prior=template.prior,
            score=score,
            rank=rank,
            predicates=results,
        )
        for rank, (score, _, _, results, template) in enumerate(scored, start=1)
    ]
