"""Evaluate a split: run every variant and seed, score, aggregate, attach provenance."""

from __future__ import annotations

import time
from collections.abc import Sequence
from datetime import date
from pathlib import Path

from pydantic import BaseModel, ConfigDict

from argos_evaluation import heldout, provenance
from argos_evaluation.harness import observe, respond, variants
from argos_evaluation.manifest import (
    DATA,
    Manifest,
    ManifestError,
    Split,
    check_seeds,
    load_manifest,
    load_variants,
    sha256_bytes,
    spec_bytes,
)
from argos_evaluation.metrics import RunCounts, score_run
from argos_evaluation.ratios import Ratio, ratio
from argos_evaluation.schema import (
    APPLICABILITY,
    DISCLOSURE,
    SCHEMA_VERSION,
    EvaluationResult,
    Provenance,
    section,
)


def _recall(c: RunCounts) -> Ratio:
    return ratio(c.detected_actors, c.malicious_actors)


def evaluate(
    split: Split,
    *,
    seeds: Sequence[int] | None = None,
    command: Sequence[str] = (),
    manifest: Manifest | None = None,
    data: Path = DATA,
    phase_gate: bool = False,
    frozen_revision: str | None = None,
    repository: heldout.Repository | None = None,
) -> EvaluationResult:
    manifest = manifest or load_manifest(split, data)
    if manifest.split != split:
        raise ManifestError("manifest split differs from the requested split")
    chosen = check_seeds(list(seeds) if seeds is not None else manifest.seeds.values())
    prior_exposures = 0
    repo = repository or provenance.GitRepository()
    if split == "held-out":  # every safeguard before any simulation (§3.3)
        prior_exposures = heldout.check_gate_ready(
            manifest,
            phase_gate=phase_gate,
            seeds=seeds,
            frozen_revision=frozen_revision,
            repo=repo,
            data=data,
        )
        development = load_manifest("development", data)
        heldout.check_split_integrity(
            development,
            load_variants(development, data),
            manifest,
            load_variants(manifest, data),
        )
    found = variants(manifest, data)
    overall = RunCounts()
    per_variant: dict[str, RunCounts] = {}
    per_family: dict[str, RunCounts] = {}
    family_variants: dict[str, list[str]] = {}
    for variant in found:
        counts = RunCounts()
        for seed in chosen:
            run = observe(variant, seed)
            run.responses = respond(variant, seed, run)
            counts.add(score_run(run))
        per_variant[variant.variant_id] = counts
        family_variants.setdefault(variant.family, []).append(variant.variant_id)
        per_family.setdefault(variant.family, RunCounts()).add(counts)
        overall.add(counts)
    variant_family = {v.variant_id: v.family for v in found}

    def recalls(ids: list[str]) -> list[Ratio]:
        return [_recall(per_variant[i]) for i in ids]

    if split == "held-out":  # the tree must still be the frozen revision, exactly
        commit = heldout.check_revision_integrity(
            manifest, frozen_revision=frozen_revision, repo=repo, data=data
        )
        dirty, dirty_paths = False, tuple[str, ...]()
    else:
        commit, dirty, dirty_paths = provenance.git_state()
    files = {entry.labels: entry.labels_sha256 for entry in manifest.variants}
    files.update(
        {
            entry.spec.describe(): sha256_bytes(spec_bytes(entry.spec, data))
            for entry in manifest.variants
        }
    )
    result = EvaluationResult(
        schema_version=SCHEMA_VERSION,
        split=split,
        disclosure=DISCLOSURE,
        provenance=Provenance(
            git_commit=commit,
            git_dirty=dirty,
            dirty_paths=dirty_paths,
            uv_lock_sha256=provenance.lockfile_hash(),
            python_version=provenance.python_version(),
            platform=provenance.platform_string(),
            packages=provenance.environment(),
            split=split,
            manifest_status=manifest.status,
            manifest_sha256=manifest.manifest_sha256,
            files=dict(sorted(files.items())),
            seeds=tuple(chosen),
            command=tuple(command),
            dataset_identity=heldout.dataset_identity(manifest),
            prior_exposures=prior_exposures,
        ),
        overall=section(overall, variants=len(found), variant_recalls=recalls(list(per_variant))),
        per_family={
            family: section(per_family[family], variants=len(ids), variant_recalls=recalls(ids))
            for family, ids in sorted(family_variants.items())
        },
        per_variant={
            vid: section(c, variants=1, variant_recalls=recalls([vid]))
            for vid, c in sorted(per_variant.items())
        },
        variant_family=dict(sorted(variant_family.items())),
        missed_attacks=tuple(overall.missed),
        merged_attacks=tuple(overall.merged),
        applicability=APPLICABILITY,
    )
    if split == "held-out":  # the result now exists: record the exposure before returning it
        heldout.record_exposure(
            split,
            result.provenance.dataset_identity,
            on=date.today(),
            commit=commit,
            command=command,
            result=result,
            data=data,
        )
    return result


class Timings(BaseModel):
    """Local-hardware timings, kept apart from deterministic results (§9.5)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    note: str
    platform: str
    python_version: str
    git_commit: str
    repetitions: int
    runs_per_repetition: int
    events_per_repetition: int
    seconds_per_repetition: tuple[float, ...]
    seconds_p50: float
    seconds_p95: float
    events_per_second_p50: float


def nearest_rank(values: Sequence[float], percentile: float) -> float:
    ordered = sorted(values)
    if not ordered:
        raise ValueError("no values")
    rank = max(1, -(-len(ordered) * percentile // 100))  # ceil(n * p / 100), at least 1
    return ordered[int(rank) - 1]


def measure(split: Split, *, seeds: Sequence[int] | None, repetitions: int) -> Timings:
    """Pipeline time for the whole split (run + observe; scoring excluded), one warm-up first.
    Never on held-out data: only a gated evaluation runs it, and timings would be unrecorded
    runs."""
    if split == "held-out":
        raise ManifestError("timings never run on held-out data")
    manifest = load_manifest(split)
    chosen = check_seeds(list(seeds) if seeds is not None else manifest.seeds.values())
    found = variants(manifest)

    def once() -> int:
        return sum(len(observe(v, s).events) for v in found for s in chosen)

    once()  # warm-up
    durations, events = [], 0
    for _ in range(repetitions):
        start = time.perf_counter()
        events = once()
        durations.append(round(time.perf_counter() - start, 6))
    p50 = nearest_rank(durations, 50)
    return Timings(
        note="Local hardware, single process; not comparable across machines.",
        platform=provenance.platform_string(),
        python_version=provenance.python_version(),
        git_commit=provenance.git_state()[0],
        repetitions=repetitions,
        runs_per_repetition=len(found) * len(chosen),
        events_per_repetition=events,
        seconds_per_repetition=tuple(durations),
        seconds_p50=p50,
        seconds_p95=nearest_rank(durations, 95),
        events_per_second_p50=round(events / p50, 1) if p50 > 0 else 0.0,
    )
