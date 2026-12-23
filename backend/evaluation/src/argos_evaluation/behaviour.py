"""Evaluator-owned behavioural support criteria for the existing detectors (EVALUATION.md §7).

A detection makes a claim about behaviour. It is **behaviourally supported** only when ground
truth shows one malicious actor actually performing the behaviour it claims, with the events that
the claim depends on. Counting malicious citations is not enough: a detection whose citations
are mostly malicious can still be unsupported. An example is a login detection whose
failures are the attacker's but whose success is a benign user's.

The criteria live here, in the evaluator, and use only ground-truth labels and the detection's
cited events and attributes. They do not import or read production thresholds. Each criterion
gives every cited event one role:

* ``essential``: the actor's malicious events that the claim depends on;
* ``context``: benign events the claim legitimately references, e.g. the prior login on the same
  host that a first-seen-destination claim is anchored to;
* ``unrelated``: anything else cited, such as another actor's events, events of a behaviour the
  detector does not claim, or a login on another host.

A detection that fails its criterion is an **unsupported finding**, with a fixed reason code.

The claimed behaviours are expressed as ground-truth phases (``CLAIMED_PHASES``). The minimum
counts are the behaviour each rule claims to describe: "repeated failed guesses, then success"
needs several failures (``MIN_GUESSES``), and "periodic beaconing" needs a series
(``MIN_BEACON_SERIES``). They are fixed here before any results, and are not tuned.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass

from argos_evaluation.observe import DetectionObs, EventLabel, EventObs

LOGIN_RULE = "auth.failed_then_successful_login"
FIRST_SEEN_RULE = "net.first_seen_destination_after_login"
BEACON_DETECTOR = "net.beacon_periodicity"
SENSOR_ALERT = "ext.sensor_alert"

CLAIMED_PHASES: dict[str, frozenset[str]] = {
    LOGIN_RULE: frozenset({"credential_access"}),
    FIRST_SEEN_RULE: frozenset({"command_and_control"}),
    BEACON_DETECTOR: frozenset({"command_and_control"}),
}
ALERT_PHASES: dict[str, frozenset[str]] = {
    "brute_force": frozenset({"credential_access"}),
    "possible_c2_beacon": frozenset({"command_and_control"}),
}
MIN_GUESSES = 3
MIN_BEACON_SERIES = 6

# Reason codes for unsupported findings
NO_CRITERION = "no evaluator criterion for this detector"
MISSING_ATTRIBUTE = "detection lacks an attribute the criterion needs"
BENIGN_CORE = "the claimed core event is benign"
WRONG_BEHAVIOUR = "the claimed core event belongs to a behaviour the detector does not claim"
TOO_FEW_GUESSES = "too few of the actor's own failed guesses"
SHORT_SERIES = "too few of one actor's beacon connections"


@dataclass(frozen=True)
class Support:
    supported: bool
    actor: str | None
    essential: frozenset[str]
    context: frozenset[str]
    unrelated: frozenset[str]
    reason: str | None  # set when unsupported


def _claims(label: EventLabel, phases: frozenset[str]) -> bool:
    return label.malicious and label.phase in phases


def _result(
    cited: tuple[str, ...],
    actor: str | None,
    essential: set[str],
    context: set[str],
    reason: str | None,
) -> Support:
    supported = reason is None and actor is not None
    if not supported:
        # An unsupported finding has no essential evidence or legitimate context.
        essential, context = set(), set()
        actor = None
    return Support(
        supported=supported,
        actor=actor,
        essential=frozenset(essential),
        context=frozenset(context),
        unrelated=frozenset(set(cited) - essential - context),
        reason=reason,
    )


def _login(d: DetectionObs, cited: tuple[str, ...], labels: dict[str, EventLabel]) -> Support:
    success = d.attributes.get("success_event_id")
    if success not in cited:
        return _result(cited, None, set(), set(), MISSING_ATTRIBUTE)
    head = labels[success]
    if not head.malicious:
        return _result(cited, None, set(), set(), BENIGN_CORE)
    if not _claims(head, CLAIMED_PHASES[LOGIN_RULE]):
        return _result(cited, None, set(), set(), WRONG_BEHAVIOUR)
    guesses = {
        e
        for e in cited
        if e != success
        and labels[e].actor == head.actor
        and _claims(labels[e], CLAIMED_PHASES[LOGIN_RULE])
    }
    reason = None if len(guesses) >= MIN_GUESSES else TOO_FEW_GUESSES
    return _result(cited, head.actor, {success, *guesses}, set(), reason)


def _first_seen(
    d: DetectionObs,
    cited: tuple[str, ...],
    labels: dict[str, EventLabel],
    events: dict[str, EventObs],
) -> Support:
    login = d.attributes.get("login_event_id")
    others = [e for e in cited if e != login]
    if login not in cited or len(others) != 1:
        return _result(cited, None, set(), set(), MISSING_ATTRIBUTE)
    connection = others[0]
    head = labels[connection]
    if not head.malicious:
        return _result(cited, None, set(), set(), BENIGN_CORE)
    if not _claims(head, CLAIMED_PHASES[FIRST_SEEN_RULE]):
        return _result(cited, None, set(), set(), WRONG_BEHAVIOUR)
    essential, context = {connection}, set()
    anchor, conn = labels[login], events[connection]
    same_host_before = (
        events[login].host is not None
        and events[login].host == conn.host
        and events[login].time <= conn.time
    )
    if anchor.malicious and anchor.actor == head.actor and same_host_before:
        essential.add(login)  # the actor's own login, then its connection
    elif not anchor.malicious and same_host_before:
        context.add(login)  # a benign login the claim is anchored to
    # else: another actor's login, or a login elsewhere: unrelated
    return _result(cited, head.actor, essential, context, None)


def _beacon(d: DetectionObs, cited: tuple[str, ...], labels: dict[str, EventLabel]) -> Support:
    claimed = CLAIMED_PHASES[BEACON_DETECTOR]
    by_actor = Counter(labels[e].actor for e in cited if _claims(labels[e], claimed))
    if not by_actor:
        if any(labels[e].malicious for e in cited):
            return _result(cited, None, set(), set(), WRONG_BEHAVIOUR)
        return _result(cited, None, set(), set(), BENIGN_CORE)
    top = max(by_actor.values())
    actor = sorted(a for a, n in by_actor.items() if n == top)[0]
    series = {e for e in cited if labels[e].actor == actor and _claims(labels[e], claimed)}
    reason = None if len(series) >= MIN_BEACON_SERIES else SHORT_SERIES
    return _result(cited, actor, series, set(), reason)


def _alert(d: DetectionObs, cited: tuple[str, ...], labels: dict[str, EventLabel]) -> Support:
    phases = ALERT_PHASES.get(d.attributes.get("alert_type", ""))
    if phases is None or len(cited) != 1:
        return _result(cited, None, set(), set(), NO_CRITERION)
    head = labels[cited[0]]
    if not head.malicious:
        return _result(cited, None, set(), set(), BENIGN_CORE)
    if not _claims(head, phases):
        return _result(cited, None, set(), set(), WRONG_BEHAVIOUR)
    return _result(cited, head.actor, {cited[0]}, set(), None)


def support(
    detection: DetectionObs, events: dict[str, EventObs], labels: dict[str, EventLabel]
) -> Support:
    cited = tuple(dict.fromkeys(detection.event_ids))
    kind = detection.detector_id
    if kind == LOGIN_RULE:
        return _login(detection, cited, labels)
    if kind == FIRST_SEEN_RULE:
        return _first_seen(detection, cited, labels, events)
    if kind == BEACON_DETECTOR:
        return _beacon(detection, cited, labels)
    if kind == SENSOR_ALERT:
        return _alert(detection, cited, labels)
    return _result(cited, None, set(), set(), NO_CRITERION)
