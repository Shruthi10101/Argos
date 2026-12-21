from typing import Literal

from pydantic import BaseModel, Field

MAX_LOG_CHARS = 20_000


class LogRequest(BaseModel):
    logs: str = Field(min_length=1, max_length=MAX_LOG_CHARS)
    llm_narrative: bool = Field(
        default=False,
        description=(
            "Opt in to an LLM-written executive summary (requires OPENAI_API_KEY and may incur "
            "provider cost). Detections, hypotheses, risk and remediation stay deterministic."
        ),
    )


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
    # Legacy field kept only for API compatibility; the UI no longer displays it.
    confidence: int = Field(
        description=(
            "Deprecated. Computed as min(95, score * 10 + 5) from the keyword-based risk "
            "score; it is not a model or statistical confidence. Retained for backward "
            "compatibility and scheduled for removal when the v1 pipeline is replaced."
        ),
        json_schema_extra={"deprecated": True},
    )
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
    narrative_source: Literal["template", "llm"] = Field(
        default="template",
        description=(
            "Who wrote executive_summary: 'template' (deterministic, rule-derived) or 'llm' "
            "(LLM-written from the structured findings; not evidence-validated)."
        ),
    )
