"""Scenario specifications (YAML) for the simulator.

A scenario describes a small enterprise (hosts, users), benign background activity, and zero or
more scripted actors. Specs are validated strictly; unknown keys are errors.
"""

from __future__ import annotations

from datetime import datetime
from importlib import resources
from typing import Annotated, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field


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


ActorSpec = Annotated[BruteForceC2Actor | AdminTypoActor, Field(discriminator="type")]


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


def load_scenario(scenario_id: str) -> ScenarioSpec:
    """Load a bundled scenario by ID (file ``scenarios/<id>.yaml``)."""
    if scenario_id not in list_scenarios():
        raise KeyError(f"unknown scenario {scenario_id!r}")
    text = resources.files("argos_ingestion.scenarios").joinpath(f"{scenario_id}.yaml").read_text()
    return parse_scenario(text)


def parse_scenario(text: str) -> ScenarioSpec:
    return ScenarioSpec.model_validate(yaml.safe_load(text))


def list_scenarios() -> list[str]:
    folder = resources.files("argos_ingestion.scenarios")
    return sorted(
        entry.name.removesuffix(".yaml")
        for entry in folder.iterdir()
        if entry.name.endswith(".yaml")
    )
