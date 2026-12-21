"""Competing hypotheses with transparent, predicate-based scoring.

Every incident is scored against all templates, including benign explanations, so a malicious
verdict has to be earned. Each template lists *expected evidence* as predicates. A predicate
examines specific events and reports passed or failed, together with the event IDs it used.

Score = (sum of weights of passed predicates) / (sum of all weights), in [0, 1]. Ties are broken
by the template's prior. Weights and priors are fixed by hand for Phase 1; they are not tuned on
held-out data (docs/ROADMAP.md, Phase 2).
"""

from __future__ import annotations

import statistics
from collections.abc import Callable
from dataclasses import dataclass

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
        found = self.by_detector(LOGIN_RULE)
        return found[0] if found else None

    @property
    def follow_on(self) -> list[Detection]:
        return [d for d in self.detections if d.detector_id in FOLLOW_ON]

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


def _detector_present(detector_id: str, label: str) -> Check:
    def check(ctx: InvestigationContext) -> tuple[bool, str, tuple[str, ...]]:
        found = ctx.by_detector(detector_id)
        if not found:
            return False, f"No {label} detected in this incident.", ctx.anchor
        ids = tuple(i for d in found for i in d.event_ids)
        return True, "; ".join(d.title for d in found), ids

    return check


def no_follow_on(ctx: InvestigationContext) -> tuple[bool, str, tuple[str, ...]]:
    if not ctx.login_detection:
        return False, "No login activity to explain.", ctx.anchor
    follow = ctx.follow_on
    if follow:
        ids = tuple(i for d in follow for i in d.event_ids)
        return False, f"{len(follow)} suspicious follow-on detection(s).", ids
    return True, "No new destinations or beaconing after the login.", ctx.anchor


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
                _detector_present(FIRST_SEEN_RULE, "first-seen destination"),
            ),
            PredicateSpec(
                "beaconing",
                "Periodic beaconing from the host",
                3,
                _detector_present(BEACON_DETECTOR, "periodic beaconing"),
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
