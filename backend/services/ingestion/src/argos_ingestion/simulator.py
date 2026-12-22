"""Deterministic discrete-event simulator of a small enterprise.

* **Simulated clock.** Nothing reads the wall clock; time only moves when ``run_until`` is called.
* **Seeded randomness.** Each actor has its own ``random.Random`` seeded from the run seed and the
  actor name, so a given (scenario, seed) always produces a byte-identical event stream.
* **Environment state.** Hosts, users, blocked IPs and disabled accounts. Approved response
  actions change this state (``apply_action``), and later activity reflects it: a blocked
  destination turns connection attempts into ``FIREWALL_BLOCK`` events.
* **Ground truth kept apart.** Each emitted event's label goes into ``labels`` (keyed by event ID),
  never into the event itself. Detection and investigation code cannot import this module
  (enforced by tests/test_import_boundaries.py).

Actors are generators: they yield an ``Intent`` (what they try to do, and when) and receive the
``Outcome`` decided by the environment, so attackers react to containment.
"""

from __future__ import annotations

import hashlib
import heapq
import ipaddress
import random
from collections.abc import Generator
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from enum import StrEnum
from typing import Literal

from argos_core.events import Event

from argos_ingestion.normalize import parse_line
from argos_ingestion.scenario import (
    AdminTypoActor,
    BruteForceC2Actor,
    HostSpec,
    ScenarioSpec,
    UserSpec,
)

SOURCE = "simulator"
BACKGROUND_PREFIX = "bg-"  # reserved for background actors
SCRIPTED_PREFIX = "actor-"
# Whether each scripted actor type is malicious; the single source for labels and inventories.
MALICIOUS_BY_TYPE: dict[str, bool] = {"brute_force_c2": True, "admin_typo": False}


class Outcome(StrEnum):
    SUCCESS = "success"
    FAILURE = "failure"
    BLOCKED = "blocked"


@dataclass(frozen=True)
class Intent:
    at: datetime
    kind: Literal["login", "connect", "file_read"]
    user: str | None = None
    src_ip: str | None = None
    host: str | None = None
    dst_ip: str | None = None
    port: int | None = None
    password_ok: bool = True
    path: str | None = None


ActorGen = Generator[Intent, Outcome, None]


@dataclass(frozen=True)
class GroundTruthLabel:
    """Evaluation-only label for one simulated event. Never attached to the Event."""

    actor: str
    malicious: bool
    phase: str


@dataclass(frozen=True)
class ActorIdentity:
    """One actor a scenario defines: background (``bg-*``) or scripted (``actor-<index>``)."""

    name: str
    malicious: bool
    scripted: bool


def actor_inventory(spec: ScenarioSpec) -> tuple[ActorIdentity, ...]:
    """Every actor the simulator creates for ``spec``, in creation order, without running it.

    Names may repeat if the spec repeats a user or host name; callers that need unique
    identities must check.
    """
    background = [
        ActorIdentity(f"{BACKGROUND_PREFIX}login-{user.name}", False, False) for user in spec.users
    ] + [
        ActorIdentity(f"{BACKGROUND_PREFIX}net-{host.hostname}", False, False)
        for host in spec.hosts
        if host.destinations
    ]
    scripted = [
        ActorIdentity(f"{SCRIPTED_PREFIX}{index}", MALICIOUS_BY_TYPE[actor.type], True)
        for index, actor in enumerate(spec.actors)
    ]
    return (*background, *scripted)


@dataclass
class EnvironmentState:
    host_ips: dict[str, str]
    blocked_ips: set[str] = field(default_factory=set)
    disabled_accounts: set[str] = field(default_factory=set)


class SimulationActionError(ValueError):
    """An action could not be applied to the simulated environment. Message is client-safe."""


@dataclass
class _Actor:
    name: str
    malicious: bool
    gen: ActorGen
    pending: Intent | None = None
    phase: str = "background"


class Simulator:
    def __init__(self, spec: ScenarioSpec, seed: int | None = None) -> None:
        self.spec = spec
        self.seed = spec.default_seed if seed is None else seed
        self.now = spec.start
        self.end_of_script = spec.start + timedelta(minutes=spec.duration_minutes)
        self.env = EnvironmentState(host_ips={h.hostname: h.ip for h in spec.hosts})
        self.labels: dict[str, GroundTruthLabel] = {}
        self.run_id = hashlib.sha256(f"{spec.scenario_id}:{self.seed}".encode()).hexdigest()[:12]
        self._seq = 0
        self._tiebreak = 0
        self._queue: list[tuple[datetime, int, int]] = []
        self._actors: list[_Actor] = []
        self._build_actors()

    # ------------------------------------------------------------------ setup

    def _rng(self, name: str) -> random.Random:
        # Seeded simulation RNG, not security. str seeds are hashed deterministically.
        return random.Random(f"{self.seed}:{name}")  # noqa: S311

    def _add_actor(self, name: str, malicious: bool, gen: ActorGen) -> None:
        actor = _Actor(name=name, malicious=malicious, gen=gen)
        self._actors.append(actor)
        self._schedule(len(self._actors) - 1, next(gen))

    def _build_actors(self) -> None:
        identities = iter(actor_inventory(self.spec))
        for user in self.spec.users:
            self._add_identity(next(identities), self._background_logins(user))
        for host in self.spec.hosts:
            if host.destinations:
                self._add_identity(next(identities), self._background_net(host))
        for index, actor in enumerate(self.spec.actors):
            if isinstance(actor, BruteForceC2Actor):
                self._add_identity(next(identities), self._brute_force_c2(actor, index))
            elif isinstance(actor, AdminTypoActor):
                self._add_identity(next(identities), self._admin_typo(actor, index))

    def _add_identity(self, identity: ActorIdentity, gen: ActorGen) -> None:
        self._add_actor(identity.name, identity.malicious, gen)

    def _schedule(self, actor_index: int, intent: Intent) -> None:
        self._actors[actor_index].pending = intent
        self._tiebreak += 1
        heapq.heappush(self._queue, (intent.at, self._tiebreak, actor_index))

    # ------------------------------------------------------------------ running

    def run_until(self, end: datetime) -> list[Event]:
        """Advance simulated time to ``end``; return the events emitted, in order."""
        if end < self.now:
            raise ValueError("simulated time cannot move backwards")
        emitted: list[Event] = []
        while self._queue and self._queue[0][0] <= end:
            _, _, index = heapq.heappop(self._queue)
            actor = self._actors[index]
            intent = actor.pending
            assert intent is not None  # noqa: S101 - internal invariant
            outcome, line = self._resolve(intent)
            if line is not None:
                emitted.append(self._emit(line, actor))
            try:
                self._schedule(index, actor.gen.send(outcome))
            except StopIteration:
                actor.pending = None
        self.now = end
        return emitted

    def run_script(self) -> list[Event]:
        """Run the scenario for its configured duration."""
        return self.run_until(self.end_of_script)

    def _emit(self, line: str, actor: _Actor) -> Event:
        self._seq += 1
        event, reason = parse_line(
            line, source=SOURCE, source_type="v1_keyvalue", position=f"{self.run_id}:{self._seq}"
        )
        if event is None:  # pragma: no cover - simulator lines are always well-formed
            raise RuntimeError(f"simulator produced an unparseable line: {reason}")
        self.labels[event.event_id] = GroundTruthLabel(
            actor=actor.name, malicious=actor.malicious, phase=actor.phase
        )
        return event

    # ------------------------------------------------------------------ environment

    def apply_action(self, action_type: str, target: str) -> str:
        """Apply an approved response action to the environment, effective from ``now``."""
        if action_type == "block_ip":
            try:
                ipaddress.ip_address(target)
            except ValueError as exc:
                raise SimulationActionError("block_ip target must be an IP address") from exc
            self.env.blocked_ips.add(target)
            return f"perimeter firewall now blocks traffic to and from {target}"
        if action_type == "disable_account":
            self.env.disabled_accounts.add(target)
            return f"account {target} disabled"
        raise SimulationActionError(f"unsupported action type {action_type}")

    def _resolve(self, intent: Intent) -> tuple[Outcome, str | None]:
        ts = intent.at.strftime("%Y-%m-%d %H:%M:%S")
        env = self.env
        if intent.kind == "login":
            host_ip = env.host_ips.get(intent.host or "", "")
            target = f"host={intent.host} dst={host_ip}"
            if intent.src_ip in env.blocked_ips:
                return Outcome.BLOCKED, (
                    f"{ts} FIREWALL_BLOCK src={intent.src_ip} dst={host_ip} port=22 "
                    f"protocol=SSH host={intent.host}"
                )
            if intent.user in env.disabled_accounts:
                return Outcome.FAILURE, (
                    f"{ts} FAILED_LOGIN user={intent.user} ip={intent.src_ip} {target} "
                    "reason=account_disabled"
                )
            if not intent.password_ok:
                return Outcome.FAILURE, (
                    f"{ts} FAILED_LOGIN user={intent.user} ip={intent.src_ip} {target}"
                )
            return Outcome.SUCCESS, (
                f"{ts} LOGIN_SUCCESS user={intent.user} ip={intent.src_ip} {target}"
            )
        if intent.kind == "connect":
            src = env.host_ips.get(intent.host or "", "")
            fields = f"src={src} dst={intent.dst_ip} port={intent.port} protocol=TCP"
            if intent.dst_ip in env.blocked_ips:
                return Outcome.BLOCKED, f"{ts} FIREWALL_BLOCK {fields} host={intent.host}"
            return Outcome.SUCCESS, f"{ts} OUTBOUND_CONNECTION {fields} host={intent.host}"
        # file_read
        return Outcome.SUCCESS, (
            f"{ts} FILE_ACCESS user={intent.user} file={intent.path} action=read host={intent.host}"
        )

    # ------------------------------------------------------------------ actors

    def _background_logins(self, user: UserSpec) -> ActorGen:
        rng = self._rng(f"bg-login-{user.name}")
        bg = self.spec.background
        # Warm-up: every user logs in once early, so "usual source" history exists.
        t = self.spec.start + timedelta(minutes=rng.uniform(1, 10))
        while True:
            host = rng.choice(user.hosts)
            if rng.random() < bg.single_typo_probability:
                yield Intent(t, "login", user.name, user.workstation_ip, host, password_ok=False)
                t += timedelta(seconds=rng.uniform(5, 15))
            yield Intent(t, "login", user.name, user.workstation_ip, host)
            t += timedelta(minutes=rng.expovariate(1 / bg.login_mean_interval_minutes))

    def _background_net(self, host: HostSpec) -> ActorGen:
        rng = self._rng(f"bg-net-{host.hostname}")
        bg = self.spec.background
        # Warm-up: contact every usual destination once, establishing the host's baseline.
        warmup = sorted(rng.uniform(30, 300) for _ in host.destinations)
        for offset, dst in zip(warmup, host.destinations, strict=True):
            yield Intent(
                self.spec.start + timedelta(seconds=offset),
                "connect",
                host=host.hostname,
                dst_ip=dst,
                port=bg.outbound_port,
            )
        t = self.spec.start + timedelta(seconds=warmup[-1])
        while True:
            t += timedelta(seconds=rng.expovariate(1 / bg.outbound_mean_interval_seconds))
            dst = rng.choice(host.destinations)
            yield Intent(t, "connect", host=host.hostname, dst_ip=dst, port=bg.outbound_port)

    def _brute_force_c2(self, spec: BruteForceC2Actor, index: int) -> ActorGen:
        rng = self._rng(f"actor-{index}")
        lo, hi = spec.attempt_interval_seconds
        t = self.spec.start + timedelta(minutes=spec.start_offset_minutes)
        self._set_phase(index, "credential_access")
        for _ in range(spec.failed_attempts):
            yield Intent(
                t, "login", spec.target_user, spec.source_ip, spec.target_host, password_ok=False
            )
            t += timedelta(seconds=rng.uniform(lo, hi))
        outcome = yield Intent(t, "login", spec.target_user, spec.source_ip, spec.target_host)
        if outcome is not Outcome.SUCCESS:
            return  # contained before the credentials worked
        self._set_phase(index, "discovery")
        t += timedelta(seconds=rng.uniform(60, 180))
        yield Intent(
            t, "file_read", user=spec.target_user, host=spec.target_host, path="/etc/passwd"
        )
        self._set_phase(index, "command_and_control")
        t += timedelta(seconds=rng.uniform(120, 240))
        while True:  # the implant keeps beaconing, and retries when blocked
            yield Intent(t, "connect", host=spec.target_host, dst_ip=spec.c2_ip, port=spec.c2_port)
            jitter = rng.uniform(-spec.beacon_jitter_seconds, spec.beacon_jitter_seconds)
            t += timedelta(seconds=spec.beacon_interval_seconds + jitter)

    def _admin_typo(self, spec: AdminTypoActor, index: int) -> ActorGen:
        rng = self._rng(f"actor-{index}")
        user = next(u for u in self.spec.users if u.name == spec.user)
        lo, hi = spec.retry_interval_seconds
        t = self.spec.start + timedelta(minutes=spec.start_offset_minutes)
        self._set_phase(index, "typo_login")
        for _ in range(spec.failed_attempts):
            yield Intent(
                t, "login", user.name, user.workstation_ip, spec.target_host, password_ok=False
            )
            t += timedelta(seconds=rng.uniform(lo, hi))
        yield Intent(t, "login", user.name, user.workstation_ip, spec.target_host)

    def _set_phase(self, scripted_index: int, phase: str) -> None:
        name = f"actor-{scripted_index}"
        for actor in self._actors:
            if actor.name == name:
                actor.phase = phase
