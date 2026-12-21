from pydantic import BaseModel, Field

MAX_LOG_CHARS = 20_000


class LogRequest(BaseModel):
    logs: str = Field(min_length=1, max_length=MAX_LOG_CHARS)


class Indicator(BaseModel):
    type: str
    value: str
    description: str | None = None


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
    indicators: list[Indicator]
    timeline: list[TimelineEvent]
    mitre_mapping: list[MitreTechnique]
    risk: RiskScore
    remediation_steps: list[str]
    executive_summary: str
    technical_report: str
