"""Markdown report generated from an ``EvaluationResult`` alone (docs/EVALUATION.md §10.2)."""

from __future__ import annotations

from argos_evaluation.metrics import INCIDENT_CLASSES
from argos_evaluation.ratios import PRF, Ratio
from argos_evaluation.schema import EvaluationResult, Section


def _r(r: Ratio) -> str:
    if r.value is None:
        return f"undefined ({r.undefined}; {r.numerator}/{r.denominator})"
    text = f"{r.value:.3f} ({r.numerator}/{r.denominator})"
    if r.interval:
        text += f", 95% {r.interval.method} [{r.interval.low:.3f}, {r.interval.high:.3f}]"
    return text


def _f1(p: PRF) -> str:
    return "undefined" if p.f1.value is None else f"{p.f1.value:.3f}"


def _section(lines: list[str], s: Section) -> None:
    n = s.sample_sizes
    lines += [
        f"Sample sizes: {n.runs} runs, {n.variants} variant(s), {n.events} events "
        f"({n.malicious_events} malicious), {n.detections} detections, {n.incidents} incidents, "
        f"{n.malicious_actors} malicious actor(s), {n.lookalike_actors} look-alike actor(s).",
        "",
        "| Level | Precision | Recall | F1 |",
        "| --- | --- | --- | --- |",
    ]
    for name, prf in (("Detection", s.detection), ("Event", s.event), ("Incident", s.incident)):
        lines.append(f"| {name} | {_r(prf.precision)} | {_r(prf.recall)} | {_f1(prf)} |")
    b = s.incident_breakdown
    lines += [
        "",
        "Detection precision = behaviour-supported detections / detections. Detection recall = "
        "malicious actors with at least one supported detection / malicious actors. Event "
        "precision and recall are over the predicted-positive set P = every cited event. "
        "Incident precision and recall use the one-to-one matching (§7.3).",
        "",
        f"- Malicious evidence coverage (malicious events cited as supporting evidence of a "
        f"detection attributed to their own actor / malicious events): "
        f"{_r(s.malicious_evidence_coverage)}.",
        f"- Citation composition of P ({s.citation_composition.cited_events} events): "
        f"{s.citation_composition.attributed_malicious} attributed malicious, "
        f"{s.citation_composition.other_malicious} other malicious, "
        f"{s.citation_composition.benign_context} benign context in supported detections, "
        f"{s.citation_composition.benign_unsupported} benign in unsupported detections only.",
        "",
        f"- Incidents: {b.matched} matched, {b.fragment} fragment, {b.lookalike} look-alike, "
        f"{b.false} false.",
        f"- Grouping purity: {_r(s.grouping_purity)}; completeness: {_r(s.grouping_completeness)}.",
        f"- Look-alike actors with a detection: {_r(s.lookalike_detection_flagged)}; "
        f"with a malicious verdict: {_r(s.lookalike_malicious_verdict)}.",
        f"- Hypothesis top-1 on matched malicious incidents: {_r(s.hypothesis_top1)} "
        f"(no template for {s.hypothesis_no_template}).",
        "- Between-variant spread of actor recall: "
        + (
            f"{s.between_variant_actor_recall.minimum:.3f} to "
            f"{s.between_variant_actor_recall.maximum:.3f} over "
            f"{s.between_variant_actor_recall.variants} variants."
            if s.between_variant_actor_recall.minimum is not None
            and s.between_variant_actor_recall.maximum is not None
            else f"undefined ({s.between_variant_actor_recall.undefined})."
        ),
        "",
        "Verdict confusion (rows: incident class; columns: verdict):",
        "",
        "| Class | malicious | benign | undetermined |",
        "| --- | --- | --- | --- |",
    ]
    for kind in INCIDENT_CLASSES:
        row = s.verdict_confusion[kind]
        lines.append(f"| {kind} | {row['malicious']} | {row['benign']} | {row['undetermined']} |")
    if s.per_phase_evidence_coverage:
        lines += ["", "Malicious evidence coverage per attack phase:", ""]
        phases = sorted(s.per_phase_evidence_coverage)
        lines += [f"- {phase}: {_r(s.per_phase_evidence_coverage[phase])}" for phase in phases]
    a = s.attribution
    lines += [
        "",
        f"Attribution (primary, behaviour-supported): {a.supported_detections} supported and "
        f"{a.unsupported_detections} unsupported detections; {a.mixed_support_detections} "
        f"supported with some evidence not the actor's; {a.attribution_ties} actor ties; "
        f"{a.duplicate_emissions} duplicate emissions.",
        "",
        f"Trigger diagnostics (secondary, not used to score): recorded {a.triggers_recorded}, "
        f"proxy {a.triggers_proxy}, recorded-vs-proxy disagreements "
        f"{a.trigger_proxy_disagreements}; supported with a benign trigger "
        f"{a.supported_with_benign_trigger}; unsupported with a malicious trigger "
        f"{a.unsupported_with_malicious_trigger}; trigger from another actor "
        f"{a.trigger_actor_differs}.",
        "",
    ]


def render(result: EvaluationResult) -> str:
    p = result.provenance
    lines = [
        f"# Argos evaluation: {result.split} split",
        "",
        f"> {result.disclosure}",
        "",
        "## Provenance",
        "",
        f"- Commit `{p.git_commit}`" + (" (working tree dirty)" if p.git_dirty else ""),
        f"- Command: `{' '.join(p.command)}`" if p.command else "- Command: (library call)",
        f"- Manifest `{p.manifest_sha256}` (status {p.manifest_status})",
        f"- Seeds: {p.seeds[0]}–{p.seeds[-1]} ({len(p.seeds)})" if p.seeds else "- Seeds: none",
        f"- uv.lock `{p.uv_lock_sha256}`; Python {p.python_version}; {p.platform}",
        f"- Result schema version {result.schema_version}",
        "",
        "## Overall",
        "",
    ]
    _section(lines, result.overall)
    lines += ["## Per family", ""]
    for family in sorted(result.per_family):
        lines += [f"### {family}", ""]
        _section(lines, result.per_family[family])
    lines += ["## Per variant", ""]
    for variant in sorted(result.per_variant):
        lines += [f"### {variant}", ""]
        _section(lines, result.per_variant[variant])
    lines += ["## Missed and merged attacks", ""]
    lines += [f"- Missed (no true detection): {m}" for m in result.missed_attacks] or [
        "- Missed (no true detection): none"
    ]
    lines += [f"- Merged (detected, unmatched): {m}" for m in result.merged_attacks] or [
        "- Merged (detected, unmatched): none"
    ]
    lines += ["", "## Metric applicability", ""]
    for status in result.applicability:
        reason = f": {status.reason}" if status.reason else ""
        lines.append(f"- {status.metric}: {status.status}{reason}")
    return "\n".join(lines) + "\n"
