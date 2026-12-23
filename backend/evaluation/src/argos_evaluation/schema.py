"""Versioned result schema (docs/EVALUATION.md §10.1) and aggregation from counts.

The deterministic part of a result is everything except ``provenance``, which names the commit
and environment. Timings are written to a separate file and never appear here (§9.5).
"""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, model_validator

from argos_evaluation import response
from argos_evaluation.metrics import (
    BOOT_COLUMNS,
    BOOTSTRAPPED,
    INCIDENT_CLASSES,
    VERDICTS,
    RunCounts,
)
from argos_evaluation.ratios import (
    F1,
    PRF,
    Rate,
    Ratio,
    cluster_bootstrap,
    prf,
    proportion,
    rate,
    ratio,
    with_interval,
)

SCHEMA_VERSION = "8"
MIN_FOR_PERCENTILES = 5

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


class Latency(_Model):
    """Time to detect (§7.7), simulated seconds, over detected actors only; misses are counted,
    never imputed."""

    detected: int
    missed: int | None  # None for a per-phase entry, where a miss has no phase-level meaning
    p50: float | None
    p95: float | None
    maximum: float | None
    values: tuple[float, ...] | None = None  # listed instead of percentiles when n < 5
    undefined: str | None = None


class MissBreakdown(_Model):
    """Missed malicious actors split by whether any detector criterion claims their behaviour."""

    missed_actors: int
    missed_detection: int  # claimable malicious behaviour was present and went undetected
    unsupported_behaviour: int  # no malicious event in any phase an evaluator criterion claims
    claimable_malicious_events: int
    unclaimable_malicious_events: int


class Background(_Model):
    unsupported_per_entity_day: Rate
    false_incidents_per_run: Rate


class Lookalike(_Model):
    """§7.6 outcomes per look-alike actor instance, and §7.8 ranking on look-alike incidents."""

    detection_flagged: Ratio
    incident_flagged: Ratio
    verdict_flagged: Ratio
    action_proposed: Ratio
    hypothesis_top1: Ratio
    hypothesis_no_template: int


class Proposals(_Model):
    """§7.10, over evidence-based proposed pairs at the end of the detection window."""

    precision: Ratio  # |P ∩ (R ∪ V)| / |P| on matched incidents
    required_recall: Ratio  # |P ∩ R| / |R|
    incorrect: int
    unnecessary: int  # pairs proposed on look-alike and false incidents
    incidents_with_unnecessary: Ratio


class PathResult(_Model):
    """One scripted response path (§7.11)."""

    runnable: int
    not_runnable: dict[str, int]
    containment: dict[str, dict[str, int]]  # truth -> verification verdict -> paths
    named_outcomes: dict[str, int]
    contained_observed: Ratio  # conditional success: the focal actor was observed contained
    unsuccessful_containment: Ratio  # truth not_contained (a property of the response)
    false_verification_of_containment: Ratio  # passed while not_contained (verification error)
    verification_correct: Ratio  # passed when contained_observed, failed when not_contained
    residual_activity: Ratio  # paths with successful activity by other incident actors
    residual_events: int
    passed_with_residual: Ratio  # passed verifications with residual activity (incident-wide)
    verification_metrics: dict[str, Ratio]  # guidance §3.3 (response.incident_metrics)
    action_confusion: dict[str, dict[str, int]]  # action truth -> Argos's per-action outcome
    action_metrics: dict[str, Ratio]  # guidance §3.4 (response.action_metrics)


class Funnel(_Model):
    """Guidance §3.7, over malicious actors with labelled required actions (eligible)."""

    stages: dict[str, int]  # eligible actors by where the required path stopped or ended
    supported_resolutions: int  # observed contained and verification passed
    no_applicable_response: int  # malicious actors without a labelled required response
    ratios: dict[str, Ratio]  # each stage given the previous, and end to end
    end_to_end_all_malicious: Ratio  # supported resolutions / all malicious actors


class ResponseSection(_Model):
    proposals: Proposals
    paths: dict[str, PathResult]
    # Malicious actors with labelled required actions whose required path ran, was observed
    # contained and passed verification / all such actors (misses and non-runnable count).
    end_to_end: Ratio
    funnel: Funnel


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
    time_to_detect: Latency
    time_to_detect_per_phase: dict[str, Latency]
    misses: MissBreakdown
    background: Background
    lookalike: Lookalike
    response: ResponseSection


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
    # Hash of the split's content-defining fields (not its status); the same before and after
    # exposure (argos_evaluation.heldout.dataset_identity).
    dataset_identity: str
    # Held-out only: earlier recorded exposures of this data. Above 0, the result is
    # post-exposure and not evidence of generalisation (§3.3).
    prior_exposures: int = 0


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
    MetricStatus(metric="background false positives per entity-day (§7.5)", status="implemented"),
    MetricStatus(metric="look-alike outcome rates (§7.6)", status="implemented"),
    MetricStatus(metric="time to detect, with misses (§7.7)", status="implemented"),
    MetricStatus(metric="verdicts and hypothesis top-1 (§7.8)", status="implemented"),
    MetricStatus(
        metric="technique mapping (§7.9)",
        status="not_applicable",
        reason="scored on the PR #2 fixtures by `argos fixtures` (docs/evaluation/pr2-fixtures); "
        "never pooled with scenario results",
    ),
    MetricStatus(metric="response proposals (§7.10)", status="implemented"),
    MetricStatus(metric="containment and verification (§7.11)", status="implemented"),
    MetricStatus(
        metric="run-cluster bootstrap intervals for pooled ratios (§8.2)", status="implemented"
    ),
    MetricStatus(
        metric="intervals for clustered actor proportions (§8.2)",
        status="not_applicable",
        reason="withheld: actors of one run are not independent units",
    ),
)


def latency(values: list[float], missed: int | None) -> Latency:
    ordered = sorted(values)
    n = len(ordered)
    if n == 0:
        return Latency(
            detected=0, missed=missed, p50=None, p95=None, maximum=None, undefined="no detections"
        )
    if n < MIN_FOR_PERCENTILES:
        return Latency(
            detected=n,
            missed=missed,
            p50=None,
            p95=None,
            maximum=ordered[-1],
            values=tuple(ordered),
            undefined=f"fewer than {MIN_FOR_PERCENTILES} detected actors; values listed",
        )
    return Latency(
        detected=n,
        missed=missed,
        p50=nearest_rank(ordered, 50),
        p95=nearest_rank(ordered, 95),
        maximum=ordered[-1],
    )


def nearest_rank(ordered: list[float], percentile: int) -> float:
    rank = max(1, -(-len(ordered) * percentile // 100))  # ceil(n * p / 100), at least 1
    return ordered[rank - 1]


def _path(c: RunCounts, name: str, variants: int) -> PathResult:
    runs = c.runs
    clustered = c.path_clustered_runs[name]
    n = c.path_runnable[name]
    grid = {
        truth: {v: c.containment[f"{name}/{truth}"][v] for v in response.VERIFICATION}
        for truth in response.CONTAINMENT
    }
    named: dict[str, int] = {}
    for (truth, verdict), outcome in response.NAMED_OUTCOMES.items():
        named[outcome] = named.get(outcome, 0) + grid[truth][verdict]

    def prop(k: int, d: int = n) -> Ratio:
        return proportion(k, d, runs=runs, clustered_runs=clustered, paired_variants=variants)

    def action_prop(k: int, d: int) -> Ratio:  # the unit is an approved action, not a path
        return proportion(
            k,
            d,
            runs=runs,
            clustered_runs=c.action_clustered_runs[name],
            paired_variants=variants,
        )

    actions = {
        truth: {o: c.action_truth[f"{name}/{truth}"][o] for o in response.ACTION_OUTCOMES}
        for truth in response.ACTION_TRUTH
    }
    passed = sum(row["passed"] for row in grid.values())

    return PathResult(
        runnable=n,
        not_runnable=dict(sorted(c.path_not_runnable[name].items())),
        containment=grid,
        named_outcomes=dict(sorted(named.items())),
        contained_observed=prop(sum(grid["contained_observed"].values())),
        unsuccessful_containment=prop(sum(grid["not_contained"].values())),
        false_verification_of_containment=prop(grid["not_contained"]["passed"]),
        verification_correct=prop(
            grid["contained_observed"]["passed"] + grid["not_contained"]["failed"]
        ),
        residual_activity=prop(c.residual_paths[name]),
        residual_events=c.residual_events[name],
        passed_with_residual=prop(c.residual_passed[name], passed),
        verification_metrics={
            key: prop(k, d) for key, (k, d) in response.incident_metrics(grid).items()
        },
        action_confusion=actions,
        action_metrics={
            key: action_prop(k, d) for key, (k, d) in response.action_metrics(actions).items()
        },
    )


def _funnel(c: RunCounts, variants: int) -> Funnel:
    stages = {stage: c.e2e_stages[stage] for stage in response.FUNNEL_STAGES}
    if sum(stages.values()) > c.e2e_actors:  # equal whenever response paths were evaluated
        raise ValueError("funnel stages exceed the eligible actors")

    def prop(k: int, d: int) -> Ratio:
        return proportion(
            k, d, runs=c.runs, clustered_runs=c.e2e_clustered_runs, paired_variants=variants
        )

    return Funnel(
        stages=stages,
        supported_resolutions=c.e2e_success,
        no_applicable_response=c.e2e_no_applicable,
        ratios={
            key: prop(k, d)
            for key, (k, d) in response.funnel_metrics(stages, c.e2e_success).items()
        },
        end_to_end_all_malicious=proportion(
            c.e2e_success,
            c.malicious_actors,
            runs=c.runs,
            clustered_runs=c.clustered_malicious_runs,
            paired_variants=variants,
        ),
    )


def section(c: RunCounts, *, variants: int, variant_recalls: list[Ratio]) -> Section:
    """Ratios and intervals for one stratum. Every variant of a split runs on the manifest's one
    seed list, so a stratum of several variants pools seed-paired runs (§8.2)."""
    index = {name: i for i, name in enumerate(BOOT_COLUMNS)}
    boot = dict(
        zip(
            [name for name, _, _ in BOOTSTRAPPED],
            cluster_bootstrap(
                [row for _, row in c.per_run],
                [(index[num], index[den]) for _, num, den in BOOTSTRAPPED],
                clusters=[key for key, _ in c.per_run],
            ),
            strict=True,
        )
    )
    if len(c.per_run) != c.runs:
        raise ValueError("per-run bootstrap rows do not match the run count")
    qualification = (
        f"seed-paired: the {variants} variants' runs with the same seed are resampled together; "
        "describes seed variability of this fixed set of variants, not variant variability"
        if variants > 1
        else "describes seed variability of one variant, not variant variability"
    )
    boot = {
        name: None if found is None else found.model_copy(update={"qualification": qualification})
        for name, found in boot.items()
    }
    defined = [r.value for r in variant_recalls if r.value is not None]

    def lookalike(k: int) -> Ratio:
        return proportion(
            k,
            c.lookalike_actors,
            runs=c.runs,
            clustered_runs=c.clustered_lookalike_runs,
            paired_variants=variants,
        )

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
            precision=with_interval(
                ratio(c.supported_detections, c.detections), boot["detection_precision"]
            ),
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
            with_interval(ratio(c.cited_malicious_events, c.cited_events), boot["event_precision"]),
            with_interval(
                ratio(c.cited_malicious_events, c.malicious_events), boot["event_recall"]
            ),
        ),
        malicious_evidence_coverage=with_interval(
            ratio(c.essential_events, c.malicious_events), boot["evidence_coverage"]
        ),
        citation_composition=CitationComposition(
            cited_events=c.cited_events,
            essential=c.essential_events,
            legitimate_context=c.context_events,
            unrelated=c.unrelated_events,
            unsupported_only=c.unsupported_only_events,
            malicious_outside_essential=c.malicious_outside_essential,
        ),
        incident=prf(
            with_interval(ratio(c.matched_incidents, c.incidents), boot["incident_precision"]),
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
        grouping_purity=with_interval(
            ratio(c.purity_numerator, c.purity_denominator), boot["grouping_purity"]
        ),
        grouping_completeness=with_interval(
            ratio(c.completeness_numerator, c.completeness_denominator),
            boot["grouping_completeness"],
        ),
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
        time_to_detect=latency(c.latencies, c.malicious_actors - c.detected_actors),
        time_to_detect_per_phase={
            phase: latency(values, None) for phase, values in sorted(c.phase_latencies.items())
        },
        misses=MissBreakdown(
            missed_actors=c.malicious_actors - c.detected_actors,
            missed_detection=c.missed_detection,
            unsupported_behaviour=c.missed_unsupported_behaviour,
            claimable_malicious_events=c.claimable_malicious_events,
            unclaimable_malicious_events=c.unclaimable_malicious_events,
        ),
        background=Background(
            unsupported_per_entity_day=rate(
                c.background_unsupported, c.exposure_entity_days, "inventory entity-day"
            ),
            false_incidents_per_run=rate(c.false_incidents, c.runs, "run"),
        ),
        lookalike=Lookalike(
            detection_flagged=lookalike(c.lookalike_detection_flagged),
            incident_flagged=lookalike(c.lookalike_incident_flagged),
            verdict_flagged=lookalike(c.lookalike_verdict_flagged),
            action_proposed=lookalike(c.lookalike_action_proposed),
            hypothesis_top1=ratio(c.lookalike_ranking_correct, c.lookalike_ranking_scored),
            hypothesis_no_template=c.lookalike_ranking_no_template,
        ),
        response=ResponseSection(
            proposals=Proposals(
                precision=with_interval(
                    ratio(c.proposals_valid, c.proposals_on_matched), boot["proposal_precision"]
                ),
                required_recall=with_interval(
                    ratio(c.required_proposed, c.required_total), boot["required_action_recall"]
                ),
                incorrect=c.proposals_incorrect,
                unnecessary=c.unnecessary_proposals,
                incidents_with_unnecessary=ratio(
                    c.unnecessary_incidents, c.lookalike_or_false_incidents
                ),
            ),
            paths={name: _path(c, name, variants) for name in response.PATHS},
            end_to_end=proportion(
                c.e2e_success,
                c.e2e_actors,
                runs=c.runs,
                clustered_runs=c.e2e_clustered_runs,
                paired_variants=variants,
            ),
            funnel=_funnel(c, variants),
        ),
    )
