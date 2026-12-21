"""Detections: the output of a rule or statistical detector, always tied to source events."""

from __future__ import annotations

import uuid
from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field

from argos_core.entities import EntityRef

DETECTION_NAMESPACE = uuid.UUID("8a7f0c2d-1b9e-4d36-b8a5-2f61c0e4d7a3")


class Technique(BaseModel):
    """An ATT&CK technique *candidate*: a lead for the analyst, not a confirmed technique."""

    model_config = ConfigDict(
        frozen=True, extra="forbid", json_schema_serialization_defaults_required=True
    )

    technique_id: str
    name: str
    tactic: str


class Detection(BaseModel):
    model_config = ConfigDict(
        frozen=True, extra="forbid", json_schema_serialization_defaults_required=True
    )

    detection_id: str
    detector_id: str
    detector_version: str
    title: str
    description: str
    time: datetime  # time of the last supporting event
    first_time: datetime
    event_ids: tuple[str, ...] = Field(min_length=1)
    entities: tuple[EntityRef, ...]
    score: float = Field(ge=0.0, le=1.0)
    techniques: tuple[Technique, ...] = ()
    attributes: dict[str, str] = Field(default_factory=dict)


def detection_id_for(detector_id: str, event_ids: tuple[str, ...]) -> str:
    return str(uuid.uuid5(DETECTION_NAMESPACE, detector_id + "|" + "|".join(sorted(event_ids))))
