"""Versioned result schema (docs/EVALUATION.md §10.1) and aggregation from counts.

The deterministic part of a result is everything except ``provenance``, which names the commit
and environment. Timings are written to a separate file and never appear here (§9.5).
"""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, model_validator

from argos_evaluation.metrics import INCIDENT_CLASSES, VERDICTS, RunCounts
from argos_evaluation.ratios import F1, PRF, Ratio, prf, proportion, ratio

SCHEMA_VERSION = "5"

DISCLOSURE = (
    "PROVISIONAL, DEVELOPMENT DATA ONLY. These scenarios were used to build the detectors and "
    "hypotheses, so the results show behaviour on familiar data. They are not held-out accuracy "
    "and not real-world effectiveness. Repeated seeds of one variant measure seed variability, "
    "not generalisation to different scenarios."
)


class _Model(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class SampleSizes(_Model):
    runs: int
    variants: int
    events: int
    malicious_events: int
    detections: int
    malicious_actors: int
    lookalike_actors: int
    incidents: int


class Attribution(_Model):
    """Primary behavioural support, then the secondary citation-share and trigger diagnostics."""

    supported_detections: int
    unsupported_detections: int
    supported_with_context: int
    supported_with_unrelated: int
    duplicate_emissions: int
    unsupported_reasons: dict[str, int]
    per_detector_support: dict[str, Ratio]
    share_supported: int
    share_yes_behaviour_no: int
    share_no_behaviour_yes: int
    triggers_recorded: int
    triggers_proxy: int
    trigger_proxy_disagreements: int
    supported_with_benign_trigger: int
    unsupported_with_malicious_trigger: int
    trigger_actor_differs: int


class CitationComposition(_Model):
    """Partition of the predicted-positive event set P (every event cited by any detection)."""

    cited_events: int
    essential: int
    legitimate_context: int
    unrelated: int
    unsupported_only: int
    malicious_outside_essential: int


class DetectionLevel(_Model):
    """Detection precision and actor recall use different units (detections and actors), so no
    F1 is formed from them (§7.1)."""

    precision: Ratio
    actor_recall: Ratio
    # Runs with malicious actors in which every one was detected. Runs are independent, so this
    # keeps a Wilson interval where actor recall's is withheld for clustered actors (§8.2).
    run_recall: Ratio
    f1: F1


DETECTION_F1_UNAVAILABLE = (
    "not computed: precision is over detections and recall over actors; a detection-level F1 "
    "needs independently labelled detection opportunities"
)


class IncidentBreakdown(_Model):
    matched: int
    fragment: int
    lookalike: int
    false: int


class Spread(_Model):
    """Variability across structurally different variants (not seeds)."""

    variants: int
    minimum: float | None
    maximum: float | None
    undefined: str | None = None


class Section(_Model):
    sample_sizes: SampleSizes
    detection: DetectionLevel
    event: PRF
    malicious_evidence_coverage: Ratio
    citation_composition: CitationComposition
    incident: PRF
    incident_breakdown: IncidentBreakdown
    grouping_purity: Ratio
    grouping_completeness: Ratio
    lookalike_detection_flagged: Ratio
    lookalike_malicious_verdict: Ratio
    hypothesis_top1: Ratio
    hypothesis_no_template: int
    verdict_confusion: dict[str, dict[str, int]]
    per_phase_evidence_coverage: dict[str, Ratio]
    attribution: Attribution
    between_variant_actor_recall: Spread


class MetricStatus(_Model):
    metric: str
    status: str  # implemented | not_implemented | not_applicable
    reason: str | None = None


class Provenance(_Model):
    git_commit: str
    git_dirty: bool
    dirty_paths: tuple[str, ...]
    uv_lock_sha256: str
    python_version: str
    platform: str
    packages: dict[str, str]
    split: str
    manifest_status: str
    manifest_sha256: str
    files: dict[str, str]  # data-relative path or bundled spec -> sha256
    seeds: tuple[int, ...]
    command: tuple[str, ...]


class EvaluationResult(_Model):
    schema_version: str
    split: str
    disclosure: str
    provenance: Provenance
    overall: Section
    per_family: dict[str, Section]
    per_variant: dict[str, Section]
    variant_family: dict[str, str]  # variant ID -> family
    missed_attacks: tuple[str, ...]
    merged_attacks: tuple[str, ...]
    applicability: tuple[MetricStatus, ...]

    @model_validator(mode="after")
    def _reconciles(self) -> EvaluationResult:
        """Overall, per-family and per-variant sample sizes must agree (refuses a result whose
        breakdowns were edited, truncated or assembled inconsistently)."""
        seeds = self.provenance.seeds
        if not seeds or len(set(seeds)) != len(seeds):
            raise ValueError("seeds must be present and distinct")
        if set(self.per_variant) != set(self.variant_family):
            raise ValueError("per-variant sections and the variant-family map disagree")
        if set(self.per_family) != set(self.variant_family.values()):
            raise ValueError("per-family sections and the variant-family map disagree")
        for vid, section in self.per_variant.items():
            if section.sample_sizes.variants != 1:
                raise ValueError(f"variant {vid} must count exactly one variant")
            if section.sample_sizes.runs != len(seeds):
                raise ValueError(
                    f"variant {vid} has {section.sample_sizes.runs} runs, not one "
                    f"per seed ({len(seeds)})"
                )
        groups = {
            family: [self.per_variant[v] for v, f in self.variant_family.items() if f == family]
            for family in self.per_family
        }
        checks = [(f"family {f}", self.per_family[f], parts) for f, parts in groups.items()]
        checks.append(("overall", self.overall, list(self.per_variant.values())))
        for name, total, parts in checks:
            if total.sample_sizes.variants != len(parts):
                raise ValueError(
                    f"{name} counts {total.sample_sizes.variants} variants, not {len(parts)}"
                )
            for field in ADDITIVE_SIZES:
                expected = sum(getattr(p.sample_sizes, field) for p in parts)
                if getattr(total.sample_sizes, field) != expected:
                    raise ValueError(f"{name} {field} does not equal the sum of its variants")
        return self


# Sample sizes that add up across variants (``variants`` is checked separately).
ADDITIVE_SIZES = (
    "runs",
    "events",
    "malicious_events",
    "detections",
    "malicious_actors",
    "lookalike_actors",
    "incidents",
)


APPLICABILITY: tuple[MetricStatus, ...] = (
    MetricStatus(metric="detection precision and actor recall (§7.1)", status="implemented"),
    MetricStatus(
        metric="detection-level F1 (§7.1)",
        status="not_applicable",
        reason="precision and recall use different units; needs labelled detection opportunities",
    ),
    MetricStatus(
        metric="event precision/recall/F1 over cited events; evidence coverage (§7.2)",
        status="implemented",
    ),
    MetricStatus(metric="incident precision/recall/F1, one-to-one (§7.3)", status="implemented"),
    MetricStatus(metric="grouping purity and completeness (§7.4)", status="implemented"),
    MetricStatus(metric="look-alike detection and verdict rates (§7.6)", status="implemented"),
    MetricStatus(metric="verdicts and hypothesis top-1 (§7.8)", status="implemented"),
    MetricStatus(
        metric="background false positives per entity-day (§7.5)",
        status="not_implemented",
        reason="later milestone of Phase 2",
    ),
    MetricStatus(
        metric="time to detect (§7.7)", status="not_implemented", reason="later milestone"
    ),
    MetricStatus(
        metric="technique mapping (§7.9)",
        status="not_implemented",
        reason="needs the PR #2 fixture port (later milestone)",
    ),
    MetricStatus(
        metric="response proposals (§7.10)", status="not_implemented", reason="later milestone"
    ),
    MetricStatus(
        metric="containment and verification (§7.11)",
        status="not_implemented",
        reason="needs the simulator outcome label (later milestone)",
    ),
    MetricStatus(
        metric="event-level bootstrap intervals (§8.2)",
        status="not_implemented",
        reason="later milestone; counts are reported",
    ),
)


def section(c: RunCounts, *, variants: int, variant_recalls: list[Ratio]) -> Section:
    """Ratios and intervals for one stratum. Every variant of a split runs on the manifest's one
    seed list, so a stratum of several variants pools seed-paired runs (§8.2)."""
    defined = [r.value for r in variant_recalls if r.value is not None]
    if len(defined) >= 2:
        spread = Spread(variants=len(defined), minimum=min(defined), maximum=max(defined))
    else:
        spread = Spread(
            variants=len(defined),
            minimum=None,
            maximum=None,
            undefined="fewer than 2 variants with malicious actors",
        )
    return Section(
        sample_sizes=SampleSizes(
            runs=c.runs,
            variants=variants,
            events=c.events,
            malicious_events=c.malicious_events,
            detections=c.detections,
            malicious_actors=c.malicious_actors,
            lookalike_actors=c.lookalike_actors,
            incidents=c.incidents,
        ),
        detection=DetectionLevel(
            precision=ratio(c.supported_detections, c.detections),
            actor_recall=proportion(
                c.detected_actors,
                c.malicious_actors,
                runs=c.runs,
                clustered_runs=c.clustered_malicious_runs,
                paired_variants=variants,
            ),
            run_recall=proportion(
                c.runs_all_malicious_detected,
                c.runs_with_malicious,
                runs=c.runs_with_malicious,
                paired_variants=variants,
            ),
            f1=F1(value=None, undefined=DETECTION_F1_UNAVAILABLE),
        ),
        event=prf(
            ratio(c.cited_malicious_events, c.cited_events),
            ratio(c.cited_malicious_events, c.malicious_events),
        ),
        malicious_evidence_coverage=ratio(c.essential_events, c.malicious_events),
        citation_composition=CitationComposition(
            cited_events=c.cited_events,
            essential=c.essential_events,
            legitimate_context=c.context_events,
            unrelated=c.unrelated_events,
            unsupported_only=c.unsupported_only_events,
            malicious_outside_essential=c.malicious_outside_essential,
        ),
        incident=prf(
            ratio(c.matched_incidents, c.incidents),
            proportion(
                c.matched_incidents,
                c.malicious_actors,
                runs=c.runs,
                clustered_runs=c.clustered_malicious_runs,
                paired_variants=variants,
            ),
        ),
        incident_breakdown=IncidentBreakdown(
            matched=c.matched_incidents,
            fragment=c.fragment_incidents,
            lookalike=c.lookalike_incidents,
            false=c.false_incidents,
        ),
        grouping_purity=ratio(c.purity_numerator, c.purity_denominator),
        grouping_completeness=ratio(c.completeness_numerator, c.completeness_denominator),
        lookalike_detection_flagged=proportion(
            c.lookalike_detection_flagged,
            c.lookalike_actors,
            runs=c.runs,
            clustered_runs=c.clustered_lookalike_runs,
            paired_variants=variants,
        ),
        lookalike_malicious_verdict=proportion(
            c.lookalike_verdict_flagged,
            c.lookalike_actors,
            runs=c.runs,
            clustered_runs=c.clustered_lookalike_runs,
            paired_variants=variants,
        ),
        hypothesis_top1=ratio(c.hypothesis_top1_correct, c.hypothesis_scored),
        hypothesis_no_template=c.hypothesis_no_template,
        verdict_confusion={k: {v: c.verdicts[k][v] for v in VERDICTS} for k in INCIDENT_CLASSES},
        per_phase_evidence_coverage={
            phase: ratio(c.per_phase_essential[phase], total)
            for phase, total in sorted(c.per_phase_total.items())
        },
        attribution=Attribution(
            supported_detections=c.supported_detections,
            unsupported_detections=c.unsupported_detections,
            supported_with_context=c.supported_with_context,
            supported_with_unrelated=c.supported_with_unrelated,
            duplicate_emissions=c.duplicate_emissions,
            unsupported_reasons=dict(sorted(c.unsupported_reasons.items())),
            per_detector_support={
                d: ratio(c.detector_supported[d], n) for d, n in sorted(c.detector_total.items())
            },
            share_supported=c.share_supported,
            share_yes_behaviour_no=c.share_yes_behaviour_no,
            share_no_behaviour_yes=c.share_no_behaviour_yes,
            triggers_recorded=c.triggers_recorded,
            triggers_proxy=c.triggers_proxy,
            trigger_proxy_disagreements=c.trigger_proxy_disagreements,
            supported_with_benign_trigger=c.supported_with_benign_trigger,
            unsupported_with_malicious_trigger=c.unsupported_with_malicious_trigger,
            trigger_actor_differs=c.trigger_actor_differs,
        ),
        between_variant_actor_recall=spread,
    )
