"""Deterministic analysis of pasted logs, mapped onto the legacy v1 ``/analyze`` response contract.

Pasted logs run through the same normaliser, detectors, correlator and hypotheses as the
simulated pipeline, in batch mode (no history, so no learning period). Nothing here calls an LLM.
Every field of the v1 response is derived from detections and hypotheses, and the technical report
cites event IDs.

Mapping (documented in README.md):

* ``risk.score`` = 10 x the score of the strongest malicious hypothesis across incidents;
  severity, likelihood and impact use the v1 bands (8 / 6 / 4).
* ``risk.confidence`` keeps its deprecated v1 formula, ``min(95, int(score * 10 + 5))``.
* ``remediation_steps`` lists the proposed (simulated, approval-gated) actions.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from argos_core.detections import Detection
from argos_core.entities import EntityKind, EntityRef, HostDirectory, event_entities, is_public_ip
from argos_core.events import Event
from argos_core.ports import InMemoryAuditLog, InMemoryEventStore
from argos_core.records import Action, Hypothesis, HypothesisKind, Incident
from argos_detection.correlation import Correlator
from argos_detection.detectors import default_detectors
from argos_ingestion.normalize import SkippedLine, normalize_text
from argos_investigation.response import Verdict
from argos_investigation.workflow import Investigator

MAX_CITED_IDS = 6
_LEADING_TIMESTAMP = re.compile(r"^\s*\d{4}-\d{2}-\d{2}[ T][0-9:.]+(?:Z|[+-]\d{2}:?\d{2})?\s*")


@dataclass
class BatchAnalysis:
    events: list[Event]
    skipped: list[SkippedLine]
    incidents: list[Incident]
    detections: list[Detection]
    hypotheses: dict[str, list[Hypothesis]]
    verdicts: dict[str, Verdict]
    actions: list[Action]
    cited: set[str] = field(default_factory=set)


def run_batch(text: str) -> BatchAnalysis:
    normalized = normalize_text(text, source="analyze")
    events = sorted(normalized.events, key=lambda e: e.time)  # stable: ties keep line order
    store = InMemoryEventStore()
    directory = HostDirectory()
    for event in events:
        store.add(event)
        directory.learn(event)  # batch: bindings stated anywhere in the paste are usable
    detectors = default_detectors(directory, batch=True)
    correlator = Correlator()
    investigator = Investigator(events=store, directory=directory, audit=InMemoryAuditLog())
    detections: list[Detection] = []
    for event in events:
        for detector in detectors:
            for detection in detector.process(event):
                detections.append(detection)
                result = correlator.add(detection)
                investigator.on_detection(
                    result.incident, detection, created=result.created, now=detection.time
                )
    cited = {i for d in detections for i in d.event_ids}
    return BatchAnalysis(
        events=events,
        skipped=normalized.skipped,
        incidents=list(investigator.incidents.values()),
        detections=detections,
        hypotheses=investigator.hypotheses,
        verdicts=investigator.verdicts,
        actions=list(investigator.actions.values()),
        cited=cited,
    )


def _ids(ids: tuple[str, ...] | list[str]) -> str:
    shown = list(ids)[:MAX_CITED_IDS]
    more = len(ids) - len(shown)
    return ", ".join(shown) + (f" (+{more} more)" if more > 0 else "")


def _bands(score: float) -> tuple[str, str, str]:
    if score >= 8:
        return "Critical", "High", "High"
    if score >= 6:
        return "High", "Medium", "High"
    if score >= 4:
        return "Medium", "Medium", "Medium"
    return "Low", "Low", "Low"


def _strongest_malicious(analysis: BatchAnalysis) -> Hypothesis | None:
    candidates = [
        h for hs in analysis.hypotheses.values() for h in hs if h.kind is HypothesisKind.MALICIOUS
    ]
    return max(candidates, key=lambda h: h.score, default=None)


def _indicators(analysis: BatchAnalysis) -> list[dict[str, str]]:
    directory = HostDirectory()
    for event in analysis.events:
        directory.learn(event)
    seen: dict[str, tuple[EntityKind, str, int]] = {}
    for event in analysis.events:
        refs = [r for _, r in event_entities(event, directory)]
        for endpoint in (event.src_endpoint, event.dst_endpoint):
            if endpoint and endpoint.ip:  # list IPs even where they resolve to a known host
                refs.append(EntityRef(kind=EntityKind.IP, value=endpoint.ip))
        for ref in dict.fromkeys(refs):
            kind, value, count = seen.get(ref.key, (ref.kind, ref.value, 0))
            seen[ref.key] = (kind, value, count + 1)
    labels = {EntityKind.IP: "IP Address", EntityKind.USER: "User Account", EntityKind.HOST: "Host"}
    result = []
    for kind, value, count in sorted(seen.values(), key=lambda v: (v[0].value, v[1])):
        scope = ""
        if kind is EntityKind.IP:
            scope = "public, " if is_public_ip(value) else "internal, "
        result.append(
            {"type": labels[kind], "value": value, "description": f"{scope}in {count} event(s)"}
        )
    return result


def _timeline(analysis: BatchAnalysis) -> list[dict[str, str]]:
    titles: dict[str, list[str]] = {}
    for detection in analysis.detections:
        for event_id in detection.event_ids:
            titles.setdefault(event_id, []).append(detection.detector_id)
    rows = []
    for event in analysis.events:
        text = _LEADING_TIMESTAMP.sub("", event.metadata.original or "")
        cited_by = titles.get(event.event_id)
        rows.append(
            {
                "timestamp": event.time.strftime("%Y-%m-%d %H:%M:%S"),
                "event": text,
                "significance": f"Evidence for {', '.join(dict.fromkeys(cited_by))} "
                f"(event {event.event_id})"
                if cited_by
                else f"Context only; not cited by any detection (event {event.event_id})",
            }
        )
    return rows


def to_v1_response(analysis: BatchAnalysis) -> dict[str, Any]:
    """Build a dict that validates against the v1 ``ArgosResponse`` model."""
    strongest = _strongest_malicious(analysis)
    score = round(10 * strongest.score, 1) if strongest else 0.0
    severity, likelihood, impact = _bands(score)
    verdicts = [v.value for v in analysis.verdicts.values()]

    mitre: dict[str, dict[str, str]] = {}
    for detection in analysis.detections:
        for technique in detection.techniques:
            mitre.setdefault(
                technique.technique_id,
                {
                    "technique_id": technique.technique_id,
                    "name": technique.name,
                    "tactic": technique.tactic,
                    "reason": f"Candidate technique from '{detection.title}' "
                    f"(events {_ids(detection.event_ids)}). Not confirmed.",
                },
            )

    if analysis.actions:
        remediation = [
            f"[Simulated, requires approval] {a.action_type.value.replace('_', ' ')} "
            f"{a.target}: {a.rationale} (evidence: {_ids(a.evidence_event_ids)})"
            for a in analysis.actions
        ]
    elif not analysis.detections:
        remediation = ["No containment proposed: no detector fired on these logs."]
    elif "benign" in verdicts and "malicious" not in verdicts:
        remediation = [
            "No containment proposed: a benign explanation best fits the evidence. "
            "Review the hypotheses in the technical report."
        ]
    else:
        remediation = [
            "No containment proposed: the evidence is inconclusive. An analyst should review "
            "the detections listed in the technical report."
        ]

    if strongest is not None and strongest.score > 0:
        met = sum(p.weight for p in strongest.predicates if p.passed)
        total = sum(p.weight for p in strongest.predicates)
        explanation = (
            f"Rule-derived: score = 10 x the strongest malicious hypothesis "
            f"('{strongest.title}', {met:g} of {total:g} expected-evidence weight met). "
            "Not a model or statistical confidence."
        )
    else:
        explanation = "Rule-derived: no malicious hypothesis is supported by the evidence."

    if analysis.incidents:
        top_incident = max(
            analysis.incidents,
            key=lambda i: (
                analysis.hypotheses[i.incident_id][0].score
                if analysis.verdicts[i.incident_id] is Verdict.MALICIOUS
                else -1.0
            ),
        )
        top = analysis.hypotheses[top_incident.incident_id][0]
        verdict = analysis.verdicts[top_incident.incident_id]
        title = top.title if verdict is not Verdict.UNDETERMINED else top_incident.title
    else:
        verdict, title = Verdict.UNDETERMINED, "No detections in the supplied logs"

    triage = (
        f"Parsed {len(analysis.events)} event(s); skipped {len(analysis.skipped)} line(s). "
        f"{len(analysis.detections)} detection(s) correlated into {len(analysis.incidents)} "
        f"incident(s). Verdicts: {', '.join(verdicts) or 'none'}."
    )
    executive = (
        f"{title}. Argos assessed this as {verdict.value} with rule-derived risk {score:.1f}/10 "
        f"({severity}). "
        + (
            f"{len(analysis.actions)} simulated containment action(s) are proposed and need a "
            "human approval before anything runs."
            if analysis.actions
            else "No containment action is proposed."
        )
    )
    lines = [triage, ""]
    for incident in analysis.incidents:
        lines.append(f"Incident {incident.incident_id}: {incident.title}")
        for detection_id in incident.detection_ids:
            detection = next(d for d in analysis.detections if d.detection_id == detection_id)
            lines.append(
                f"  Detection {detection.detector_id} v{detection.detector_version}: "
                f"{detection.description} Events: {_ids(detection.event_ids)}."
            )
        for hypothesis in analysis.hypotheses[incident.incident_id]:
            lines.append(
                f"  Hypothesis #{hypothesis.rank} {hypothesis.template_id} "
                f"({hypothesis.kind.value}) score {hypothesis.score:.2f}:"
            )
            for predicate in hypothesis.predicates:
                mark = "met" if predicate.passed else "not met"
                lines.append(
                    f"    [{mark}] {predicate.description}: {predicate.detail} "
                    f"Events: {_ids(predicate.event_ids)}."
                )
    if analysis.skipped:
        lines.append(
            "Skipped lines: "
            + "; ".join(f"line {s.line_number} ({s.reason})" for s in analysis.skipped[:10])
        )

    return {
        "incident_title": title,
        "triage_summary": triage,
        "indicators": _indicators(analysis),
        "timeline": _timeline(analysis),
        "mitre_mapping": list(mitre.values()),
        "risk": {
            "likelihood": likelihood,
            "impact": impact,
            "severity": severity,
            "score": score,
            "confidence": min(95, int(score * 10 + 5)),
            "explanation": explanation,
        },
        "remediation_steps": remediation,
        "executive_summary": executive,
        "technical_report": "\n".join(lines).strip(),
    }
