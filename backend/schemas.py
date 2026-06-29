from pydantic import BaseModel
from typing import List, Optional


class LogRequest(BaseModel):
    logs: str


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