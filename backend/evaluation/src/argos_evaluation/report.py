"""Markdown report generated from an ``EvaluationResult`` alone (docs/EVALUATION.md §10.2)."""

from __future__ import annotations

from argos_evaluation import response
from argos_evaluation.metrics import INCIDENT_CLASSES
from argos_evaluation.ratios import PRF, Rate, Ratio
from argos_evaluation.schema import EvaluationResult, Funnel, Latency, PathResult, Section


def _r(r: Ratio) -> str:
    if r.value is None:
        return f"undefined ({r.undefined}; {r.numerator}/{r.denominator})"
    text = f"{r.value:.3f} ({r.numerator}/{r.denominator})"
    if r.interval:
        text += f", 95% {r.interval.method} [{r.interval.low:.3f}, {r.interval.high:.3f}]"
    elif r.interval_withheld:
        text += f", no interval ({r.interval_withheld})"
    return text


def _rate(r: Rate) -> str:
    if r.value is None:
        return f"undefined ({r.undefined}; {r.count} over {r.exposure} {r.unit})"
    return f"{r.value:.4f} per {r.unit} ({r.count} over {r.exposure:g})"


def _latency(t: Latency) -> str:
    missed = "" if t.missed is None else f", {t.missed} missed (not imputed)"
    if t.values is not None:
        listed = ", ".join(f"{v:g}" for v in t.values)
        return f"{t.detected} detected{missed}; values (s): {listed}"
    if t.p50 is None:
        return f"{t.detected} detected{missed}; {t.undefined}"
    return f"{t.detected} detected{missed}; p50 {t.p50:g} s, p95 {t.p95:g} s, max {t.maximum:g} s"


def _funnel(lines: list[str], f: Funnel) -> None:
    # fixed orders: a result file may store keys sorted
    stages = "; ".join(f"{k} {f.stages[k]}" for k in response.FUNNEL_STAGES)
    lines += [
        f"Response funnel (eligible actors, by where the required path stopped): {stages}. "
        f"Supported resolutions {f.supported_resolutions}; no applicable response "
        f"{f.no_applicable_response} malicious actor(s). End to end over all malicious actors: "
        f"{_r(f.end_to_end_all_malicious)}.",
        "",
    ]
    lines += [f"- {k.replace('_', ' ')}: {_r(f.ratios[k])}." for k in sorted(f.ratios)]
    lines.append("")


def _paths(lines: list[str], paths: dict[str, PathResult]) -> None:
    for name in response.PATHS:  # fixed order: result files may store keys sorted
        p = paths[name]
        not_run = "; ".join(f"{k}: {n}" for k, n in p.not_runnable.items()) or "none"
        lines += [
            f"- `{name}` path: {p.runnable} run; not runnable: {not_run}.",
            f"  - Observed contained (conditional success): {_r(p.contained_observed)}.",
            f"  - Unsuccessful containment (response property): {_r(p.unsuccessful_containment)}.",
            "  - False verification of containment (verification error): "
            f"{_r(p.false_verification_of_containment)}.",
            f"  - Verification correct: {_r(p.verification_correct)}.",
            f"  - Residual malicious activity by other incident actors: {_r(p.residual_activity)}"
            f" ({p.residual_events} successful events); passed despite it: "
            f"{_r(p.passed_with_residual)}.",
            "  - Named outcomes: "
            + ("; ".join(f"{k} {n}" for k, n in p.named_outcomes.items() if n) or "none")
            + ".",
        ]
        if p.runnable:
            lines += [
                "",
                f"  | {name}: containment truth, verification verdict | passed | failed |",
                "  | --- | --- | --- |",
            ]
            for truth in response.CONTAINMENT:
                row = p.containment[truth]
                lines.append(f"  | {truth} | {row['passed']} | {row['failed']} |")
            lines += [
                "",
                f"  | {name}: action truth, per-action outcome | verified | failed | unverified |",
                "  | --- | --- | --- | --- |",
            ]
            for truth in response.ACTION_TRUTH:
                row = p.action_confusion[truth]
                lines.append(
                    f"  | {truth} | {row['verified']} | {row['failed']} | {row['unverified']} |"
                )
            lines.append("")
            lines += [
                f"  - {k.replace('_', ' ')}: {_r(r)}."
                for k, r in sorted((p.verification_metrics | p.action_metrics).items())
            ]
            lines.append("")


def _f1(p: PRF) -> str:
    return "undefined" if p.f1.value is None else f"{p.f1.value:.3f}"


def _section(lines: list[str], s: Section) -> None:
    n = s.sample_sizes
    lines += [
        f"Sample sizes: {n.runs} runs, {n.variants} variant(s), {n.events} events "
        f"({n.malicious_events} malicious), {n.detections} detections, {n.incidents} incidents, "
        f"{n.malicious_actors} malicious actor(s), {n.lookalike_actors} look-alike actor(s).",
        "",
    ]
    boot = s.detection.precision.interval
    if boot is not None and boot.qualification:
        lines += [f"Bootstrap intervals ({boot.clusters} clusters): {boot.qualification}.", ""]
    lines += ["| Level | Precision | Recall | F1 |", "| --- | --- | --- | --- |"]
    det = s.detection
    lines.append(
        f"| Detection (recall over actors) | {_r(det.precision)} | {_r(det.actor_recall)} | "
        "not computed (different units) |"
    )
    for name, prf in (("Event", s.event), ("Incident", s.incident)):
        lines.append(f"| {name} | {_r(prf.precision)} | {_r(prf.recall)} | {_f1(prf)} |")
    b = s.incident_breakdown
    lines += [
        "",
        "Detection precision = behaviourally supported detections / detections (§7). Actor "
        "recall = malicious actors with at least one supported detection / malicious actors. No "
        "detection F1 is formed from them: they count different units. Event "
        "precision and recall are over the predicted-positive set P = every cited event. "
        "Incident precision and recall use the one-to-one matching (§7.3).",
        "",
        f"- Run-level recall (runs with malicious actors in which every one was detected; the "
        f"run is the independent unit): {_r(det.run_recall)}.",
        f"- Malicious evidence coverage (essential evidence of supported detections / malicious "
        f"events): {_r(s.malicious_evidence_coverage)}.",
        f"- Citation composition of P ({s.citation_composition.cited_events} events): "
        f"{s.citation_composition.essential} essential, "
        f"{s.citation_composition.legitimate_context} legitimate context, "
        f"{s.citation_composition.unrelated} unrelated (in supported detections), "
        f"{s.citation_composition.unsupported_only} cited only by unsupported findings; "
        f"{s.citation_composition.malicious_outside_essential} malicious events cited but not "
        f"essential.",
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
        f"Behavioural support (primary): {a.supported_detections} supported, "
        f"{a.unsupported_detections} unsupported findings; {a.supported_with_context} supported "
        f"with legitimate context; {a.supported_with_unrelated} supported with unrelated "
        f"evidence; {a.duplicate_emissions} duplicate emissions.",
        "",
        "Per detector (supported / detections): "
        + ("; ".join(f"{d} {_r(r)}" for d, r in a.per_detector_support.items()) or "no detections")
        + ".",
        "",
        "Unsupported findings by reason: "
        + ("; ".join(f"{k}: {n}" for k, n in a.unsupported_reasons.items()) or "none")
        + ".",
        "",
        f"Citation-share diagnostic (secondary, not used to score): {a.share_supported} detections "
        f"with at least half their citations from one malicious actor; {a.share_yes_behaviour_no} "
        f"of those behaviourally unsupported; {a.share_no_behaviour_yes} supported without that "
        f"share.",
        "",
        f"Time to detect (simulated seconds from the actor's first malicious event): "
        f"{_latency(s.time_to_detect)}."
        + "".join(
            f" Phase {phase}: {_latency(t)}." for phase, t in s.time_to_detect_per_phase.items()
        ),
        "",
        f"Missed actors: {s.misses.missed_actors} = {s.misses.missed_detection} missed "
        f"detections (claimable behaviour present) + {s.misses.unsupported_behaviour} unsupported "
        f"behaviour (no phase any evaluator criterion claims). Malicious events: "
        f"{s.misses.claimable_malicious_events} in claimable phases, "
        f"{s.misses.unclaimable_malicious_events} outside them.",
        "",
        f"Background unsupported detections: {_rate(s.background.unsupported_per_entity_day)}. "
        f"False incidents: {_rate(s.background.false_incidents_per_run)}.",
        "",
        f"Look-alike instances: detection-flagged {_r(s.lookalike.detection_flagged)}; "
        f"incident-flagged {_r(s.lookalike.incident_flagged)}; verdict-flagged "
        f"{_r(s.lookalike.verdict_flagged)}; action-proposed {_r(s.lookalike.action_proposed)}. "
        f"Hypothesis top-1 on look-alike incidents: {_r(s.lookalike.hypothesis_top1)} (no "
        f"template for {s.lookalike.hypothesis_no_template}).",
        "",
        f"Response proposals (matched incidents): precision {_r(s.response.proposals.precision)}; "
        f"required-action recall {_r(s.response.proposals.required_recall)}; "
        f"{s.response.proposals.incorrect} incorrect. Unnecessary (look-alike and false "
        f"incidents): {s.response.proposals.unnecessary} pairs; incidents with any: "
        f"{_r(s.response.proposals.incidents_with_unnecessary)}.",
        "",
        f"End-to-end response effectiveness (actors with required actions contained, observed and "
        f"verified on the required path): {_r(s.response.end_to_end)}.",
        "",
    ]
    _funnel(lines, s.response.funnel)
    _paths(lines, s.response.paths)
    lines += [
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
    lines += [f"- Missed (no supported detection): {m}" for m in result.missed_attacks] or [
        "- Missed (no supported detection): none"
    ]
    lines += [f"- Merged (detected, unmatched): {m}" for m in result.merged_attacks] or [
        "- Merged (detected, unmatched): none"
    ]
    lines += ["", "## Metric applicability", ""]
    for status in result.applicability:
        reason = f": {status.reason}" if status.reason else ""
        lines.append(f"- {status.metric}: {status.status}{reason}")
    return "\n".join(lines) + "\n"
