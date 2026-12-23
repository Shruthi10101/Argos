"""Scenario specifications (YAML) for the simulator.

A scenario describes a small enterprise (hosts, users), benign background activity, and zero or
more scripted actors. Specs are validated strictly; unknown keys are errors.
"""

from __future__ import annotations

from datetime import datetime
from importlib import resources
from pathlib import Path
from typing import Annotated, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, model_validator


class _Spec(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class HostSpec(_Spec):
    hostname: str
    ip: str
    # External destinations this host contacts during normal operation.
    destinations: tuple[str, ...] = ()


class UserSpec(_Spec):
    name: str
    workstation_ip: str
    # Hosts the user normally logs in to.
    hosts: tuple[str, ...]


class BackgroundSpec(_Spec):
    login_mean_interval_minutes: float = Field(default=45, gt=0)
    single_typo_probability: float = Field(default=0.05, ge=0, le=1)
    outbound_mean_interval_seconds: float = Field(default=180, gt=0)
    outbound_port: int = 443


class BruteForceC2Actor(_Spec):
    """External brute force -> successful login -> credential file read -> periodic C2 beacon."""

    type: Literal["brute_force_c2"]
    start_offset_minutes: float = Field(ge=0)
    source_ip: str
    target_user: str
    target_host: str
    failed_attempts: int = Field(ge=1)
    attempt_interval_seconds: tuple[float, float] = (2.0, 4.0)
    c2_ip: str
    c2_port: int
    beacon_interval_seconds: float = Field(gt=0)
    beacon_jitter_seconds: float = Field(ge=0)


class AdminTypoActor(_Spec):
    """Benign look-alike: a user mistypes their password a few times, then logs in normally."""

    type: Literal["admin_typo"]
    start_offset_minutes: float = Field(ge=0)
    user: str
    target_host: str
    failed_attempts: int = Field(ge=1)
    retry_interval_seconds: tuple[float, float] = (6.0, 30.0)


class C2BeaconActor(_Spec):
    """A host already running an implant beacons to an external server. No preceding intrusion
    is simulated, so nothing links the beacon to a login."""

    type: Literal["c2_beacon"]
    start_offset_minutes: float = Field(ge=0)
    host: str
    c2_ip: str
    c2_port: int
    beacon_interval_seconds: float = Field(gt=0)
    beacon_jitter_seconds: float = Field(ge=0)


class InsiderExfilActor(_Spec):
    """A user with legitimate access logs in from their own workstation, reads sensitive files and
    copies them to removable media, once per session. Sessions repeat; once the account is
    disabled, later session logins fail and the actor keeps retrying."""

    type: Literal["insider_exfil"]
    start_offset_minutes: float = Field(ge=0)
    user: str
    target_host: str
    files: tuple[str, ...] = Field(min_length=1)
    session_interval_minutes: float = Field(gt=0)
    destination: str = "usb"


class SoftwareUpdaterActor(_Spec):
    """Benign look-alike of beaconing: a host checks a vendor update server at a fixed interval."""

    type: Literal["software_updater"]
    start_offset_minutes: float = Field(ge=0)
    host: str
    vendor_ip: str
    port: int = 443
    interval_seconds: float = Field(gt=0)
    jitter_seconds: float = Field(ge=0)


class PayrollExportActor(_Spec):
    """Benign look-alike of exfiltration: a finance user exports payroll files to the bank's
    transfer service, ``exports`` times."""

    type: Literal["payroll_export"]
    start_offset_minutes: float = Field(ge=0)
    user: str
    target_host: str
    files: tuple[str, ...] = Field(min_length=1)
    destination: str
    exports: int = Field(default=1, ge=1)
    export_interval_minutes: float = Field(default=60, gt=0)


class ServiceRetryActor(_Spec):
    """Benign authentication failures: a service account on an internal host retries a stale
    password at a machine-regular interval; optionally the password is then fixed (one success)."""

    type: Literal["service_retry"]
    start_offset_minutes: float = Field(ge=0)
    account: str
    source_host: str
    target_host: str
    failed_attempts: int = Field(ge=1)
    retry_interval_seconds: float = Field(gt=0)
    retry_jitter_seconds: float = Field(default=0, ge=0)
    ends_with_success: bool = True


ActorSpec = Annotated[
    BruteForceC2Actor
    | AdminTypoActor
    | C2BeaconActor
    | InsiderExfilActor
    | SoftwareUpdaterActor
    | PayrollExportActor
    | ServiceRetryActor,
    Field(discriminator="type"),
]


class DeliverySpec(_Spec):
    """Delayed delivery: each event is independently delayed by up to ``max_delay_seconds`` with
    probability ``delay_probability``, and each batch the simulator returns is ordered by delivery
    time. Event timestamps are unchanged, so later events can arrive before earlier ones."""

    delay_probability: float = Field(ge=0, le=1)
    max_delay_seconds: float = Field(gt=0)


class ScenarioSpec(_Spec):
    scenario_id: str
    title: str
    description: str
    default_seed: int
    start: datetime
    duration_minutes: float = Field(gt=0)
    hosts: tuple[HostSpec, ...] = Field(min_length=1)
    users: tuple[UserSpec, ...] = Field(min_length=1)
    background: BackgroundSpec = BackgroundSpec()
    actors: tuple[ActorSpec, ...] = ()
    delivery: DeliverySpec | None = None

    @model_validator(mode="after")
    def _references_resolve(self) -> ScenarioSpec:
        """Hosts and users are unique, and everything that names one names a defined one."""
        hosts = [h.hostname for h in self.hosts]
        users = [u.name for u in self.users]
        if len(set(hosts)) != len(hosts):
            raise ValueError("a hostname is defined more than once")
        if len(set(users)) != len(users):
            raise ValueError("a user name is defined more than once")
        for user in self.users:
            if not set(user.hosts) <= set(hosts):
                raise ValueError(f"user {user.name} names an undefined host")
        for index, actor in enumerate(self.actors):
            for field in ("target_host", "host", "source_host"):
                value = getattr(actor, field, None)
                if value is not None and value not in hosts:
                    raise ValueError(f"actor {index} names undefined host {value}")
            named = getattr(actor, "user", None)
            if named is not None and named not in users:
                raise ValueError(f"actor {index} names undefined user {named}")
        return self


def load_scenario(scenario_id: str) -> ScenarioSpec:
    """Load a bundled scenario by ID (file ``scenarios/<id>.yaml``)."""
    if scenario_id not in list_scenarios():
        raise KeyError(f"unknown scenario {scenario_id!r}")
    text = resources.files("argos_ingestion.scenarios").joinpath(f"{scenario_id}.yaml").read_text()
    return parse_scenario(text)


def load_scenario_file(path: Path) -> ScenarioSpec:
    """Load a scenario spec from a file outside the bundled set (evaluation variants). Bundled
    scenarios are what the API lists; specs loaded this way are never added to that list."""
    return parse_scenario(path.read_text(encoding="utf-8"))


def parse_scenario(text: str) -> ScenarioSpec:
    return ScenarioSpec.model_validate(yaml.safe_load(text))


def list_scenarios() -> list[str]:
    folder = resources.files("argos_ingestion.scenarios")
    return sorted(
        entry.name.removesuffix(".yaml")
        for entry in folder.iterdir()
        if entry.name.endswith(".yaml")
    )
