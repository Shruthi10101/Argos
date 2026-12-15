from pydantic import BaseModel, Field
from typing import List, Optional

MAX_LOG_CHARS = 20_000


class LogRequest(BaseModel):
    logs: str = Field(min_length=1, max_length=MAX_LOG_CHARS)


class Indicator(BaseModel):
    type: str
    value: str
    description: Optional[str] = None


class TimelineEvent(BaseModel):
    timestamp: str
    event: str
    significance: str


class MitreTechnique(BaseModel):
    technique_id: str
    name: str
    tactic: str
    reason: str


class RiskScore(BaseModel):
    likelihood: str
    impact: str
    severity: str
    score: float
    confidence: int
    explanation: str


class ArgosResponse(BaseModel):
    incident_title: str
    triage_summary: str
    indicators: List[Indicator]
    timeline: List[TimelineEvent]
    mitre_mapping: List[MitreTechnique]
    risk: RiskScore
    remediation_steps: List[str]
    executive_summary: str
    technical_report: str