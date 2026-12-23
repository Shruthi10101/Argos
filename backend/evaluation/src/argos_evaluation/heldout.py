"""Held-out safeguards (docs/EVALUATION.md §3.3, §4): identity, exposure, integrity, sealing.

No held-out scenario exists in this repository and none is read here unless a sealed manifest
is present. Tests exercise these checks on throwaway manifests in temporary directories.

* **Dataset identity**: a hash of what defines a split's data (split, seeds, every variant's
  spec and label references with their hashes). It leaves out ``status``, so it is the same
  before and after exposure, and any change to the data changes it.
* **Exposure history**: a separate, append-only JSON Lines file per split. Each entry names the
  dataset identity, date, commit, command and canonical result digest of a run whose results
  were produced, and chains
  the SHA-256 of the previous line, so an edited or deleted entry is detected.
* **Split integrity** (§3.3): seed ranges disjoint and held-out seeds at or above 10001;
  variant IDs and files not shared; hostnames, user names and external IPs disjoint from the
  development split's; no held-out spec structurally identical to a development spec once
  identifiers, titles, seeds and names are removed.
* **Sealed execution**: a held-out run needs ``--phase-gate``, a sealed (or exposed) manifest
  whose files are committed and unmodified, matching status and exposure history, and a clean
  integrity check. It runs exactly the sealed seed set (no override, no subset) and only at the
  frozen revision approved for the gate (``--frozen-revision``, a full commit SHA), which must be
  the checked-out commit with a clean working tree. The run appends to the exposure history
  before its result is returned; results on an already-exposed identity are marked
  post-exposure.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from collections.abc import Iterable, Sequence
from datetime import date
from pathlib import Path

import yaml
from argos_ingestion.scenario import ScenarioSpec
from pydantic import BaseModel, ConfigDict

from argos_evaluation.manifest import (
    DATA,
    Manifest,
    ManifestError,
    Split,
    VariantEntry,
    VariantLabels,
    listing_hash,
    load_manifest,
    load_variants,
    read_yaml,
)

HELD_OUT_MIN_SEED = 10001
FULL_SHA = re.compile(r"[0-9a-f]{40}")
GENESIS = "0" * 64
IDENTITY_FIELDS = ("split", "seeds", "variants")


class _Model(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


# --- dataset identity ---------------------------------------------------------------------------


def dataset_identity(manifest: Manifest) -> str:
    """SHA-256 over the canonical JSON of the content-defining fields (not ``status``)."""
    body = manifest.model_dump(mode="json", include=set(IDENTITY_FIELDS))
    return hashlib.sha256(
        json.dumps(body, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


# --- exposure history ---------------------------------------------------------------------------


class ExposureEntry(_Model):
    dataset_identity: str
    date: date
    commit: str
    command: tuple[str, ...]
    result_sha256: str  # canonical digest of the result this run produced (``result_digest``)
    previous_sha256: str  # SHA-256 of the previous line, or GENESIS for the first entry


def exposure_path(split: Split, data: Path = DATA) -> Path:
    return data / "exposure" / f"{split}.jsonl"


def _line_hash(line: str) -> str:
    return hashlib.sha256(line.encode("utf-8")).hexdigest()


def read_exposures(split: Split, data: Path = DATA) -> list[ExposureEntry]:
    """Every exposure entry, after checking the chain; an empty list if none was recorded."""
    path = exposure_path(split, data)
    if not path.is_file():
        return []
    entries: list[ExposureEntry] = []
    previous = GENESIS
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        try:
            entry = ExposureEntry.model_validate_json(line)
        except ValueError as exc:
            raise ManifestError(f"exposure history line {number} is malformed") from exc
        if entry.previous_sha256 != previous:
            raise ManifestError(f"exposure history line {number} breaks the chain (edited?)")
        entries.append(entry)
        previous = _line_hash(line)
    return entries


def result_digest(result: BaseModel) -> str:
    """SHA-256 of a result's canonical JSON (sorted keys, no whitespace)."""
    body = json.dumps(result.model_dump(mode="json"), sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(body.encode()).hexdigest()


def record_exposure(
    split: Split,
    identity: str,
    *,
    on: date,
    commit: str,
    command: Iterable[str],
    result_sha256: str,
    data: Path = DATA,
) -> ExposureEntry:
    """Append one entry (never rewrites earlier ones)."""
    path = exposure_path(split, data)
    existing = read_exposures(split, data)
    previous = GENESIS
    if existing:
        previous = _line_hash(path.read_text(encoding="utf-8").splitlines()[-1])
    entry = ExposureEntry(
        dataset_identity=identity,
        date=on,
        commit=commit,
        command=tuple(command),
        result_sha256=result_sha256,
        previous_sha256=previous,
    )
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as handle:
        handle.write(entry.model_dump_json() + "\n")
    return entry


def check_exposure_consistency(manifest: Manifest, data: Path = DATA) -> int:
    """Status and history must agree; returns how many earlier exposures this identity has."""
    identity = dataset_identity(manifest)
    exposures = [e for e in read_exposures(manifest.split, data) if e.dataset_identity == identity]
    if manifest.status == "exposed" and not exposures:
        raise ManifestError("manifest says exposed, but the exposure history has no entry for it")
    if manifest.status != "exposed" and exposures:
        raise ManifestError(
            f"the exposure history records this data, but the manifest is {manifest.status}"
        )
    return len(exposures)


# --- split integrity (§3.3) ---------------------------------------------------------------------


def _external(value: str) -> bool:
    try:
        return ipaddress.ip_address(value).is_global
    except ValueError:
        return False


def spec_entities(spec: ScenarioSpec) -> dict[str, set[str]]:
    """Hostnames, user names and external IPs a spec names, background inventory included."""
    hosts = {h.hostname for h in spec.hosts}
    users = {u.name for u in spec.users}
    ips = {d for h in spec.hosts for d in h.destinations if _external(d)}
    for actor in spec.actors:
        for name, value in actor.model_dump().items():
            if not isinstance(value, str):
                continue
            if _external(value):
                ips.add(value)
            elif name in ("host", "target_host", "source_host"):
                hosts.add(value)
            elif name in ("user", "target_user", "account"):
                users.add(value)
    return {"hostnames": hosts, "user names": users, "external IPs": ips}


def normalised_structure(spec: ScenarioSpec) -> str:
    """The spec without identifiers, titles, descriptions and seeds, with every hostname, user
    name and IP replaced by a placeholder in order of first appearance. Two specs that differ
    only in naming have the same structure."""
    body = spec.model_dump(
        mode="json", exclude={"scenario_id", "title", "description", "default_seed"}
    )
    names: dict[str, str] = {}
    entities = set().union(*spec_entities(spec).values())
    entities |= {h.ip for h in spec.hosts} | {u.workstation_ip for u in spec.users}

    def rename(value: object) -> object:
        if isinstance(value, dict):
            return {k: rename(v) for k, v in value.items()}
        if isinstance(value, list):
            return [rename(v) for v in value]
        if isinstance(value, str) and value in entities:
            return names.setdefault(value, f"<{len(names)}>")
        return value

    return json.dumps(rename(body), sort_keys=True, separators=(",", ":"))


Loaded = list[tuple[VariantEntry, VariantLabels, ScenarioSpec]]


def check_split_integrity(
    development: Manifest, dev_variants: Loaded, held_out: Manifest, held_variants: Loaded
) -> None:
    """Refuse a held-out split that is not independent of the development split (§3.3)."""
    dev_seeds, held_seeds = development.seeds, held_out.seeds
    if held_seeds.first < HELD_OUT_MIN_SEED:
        raise ManifestError(f"held-out seeds must start at {HELD_OUT_MIN_SEED} or above")
    if held_seeds.first <= dev_seeds.last and dev_seeds.first <= held_seeds.last:
        raise ManifestError("held-out and development seed ranges overlap")
    shared_ids = {lab.variant_id for _, lab, _ in dev_variants} & {
        lab.variant_id for _, lab, _ in held_variants
    }
    if shared_ids:
        raise ManifestError(f"variant IDs used in both splits: {sorted(shared_ids)}")
    dev_files = {e.labels for e in development.variants} | {
        e.spec.describe() for e in development.variants
    }
    held_files = {e.labels for e in held_out.variants} | {
        e.spec.describe() for e in held_out.variants
    }
    if dev_files & held_files:
        raise ManifestError(f"files listed in both splits: {sorted(dev_files & held_files)}")
    dev_entities: dict[str, set[str]] = {}
    for _, _, spec in dev_variants:
        for kind, values in spec_entities(spec).items():
            dev_entities.setdefault(kind, set()).update(values)
    dev_structures = {normalised_structure(spec): lab.variant_id for _, lab, spec in dev_variants}
    for _, labels, spec in held_variants:
        for kind, values in spec_entities(spec).items():
            shared = values & dev_entities.get(kind, set())
            if shared:
                raise ManifestError(
                    f"{labels.variant_id} shares {kind} with the development split: "
                    f"{sorted(shared)}"
                )
        twin = dev_structures.get(normalised_structure(spec))
        if twin is not None:
            raise ManifestError(
                f"{labels.variant_id} is structurally identical to development variant {twin}"
            )


# --- sealing and gate execution -----------------------------------------------------------------


def seal_fields(raw: dict[str, object]) -> dict[str, object]:
    """An ``open`` held-out manifest's fields with status ``sealed`` and the hash recomputed."""
    if raw.get("split") != "held-out":
        raise ManifestError("only a held-out manifest is sealed")
    if raw.get("status") != "open":
        raise ManifestError(f"manifest is {raw.get('status')}; only an open manifest is sealed")
    fields = {k: v for k, v in raw.items() if k != "manifest_sha256"}
    fields["status"] = "sealed"
    fields["manifest_sha256"] = listing_hash(fields)
    return fields


def seal_manifest(split: Split, data: Path = DATA) -> Manifest:
    """Seal an open held-out manifest after its hashes, its variants and its independence from
    the development split all check out. Sealing never changes the dataset identity."""
    path = data / "manifests" / f"{split}.yaml"
    raw = read_yaml(path)
    fields = seal_fields(raw)
    current = load_manifest(split, data)  # hashes
    development = load_manifest("development", data)
    check_split_integrity(
        development, load_variants(development, data), current, load_variants(current, data)
    )
    header = (
        "# Sealed by `argos manifest seal`. Sealed manifests are never rewritten; a labelling\n"
        "# fix is a reviewed edit recorded in docs/EVALUATION.md with before and after hashes.\n"
    )
    path.write_text(header + yaml.safe_dump(fields, sort_keys=False), encoding="utf-8")
    sealed = load_manifest(split, data)
    if dataset_identity(sealed) != dataset_identity(current):  # pragma: no cover - invariant
        raise ManifestError("sealing changed the dataset identity")
    return sealed


def mark_exposed(split: Split, data: Path = DATA) -> Manifest:
    """Move a sealed manifest to ``exposed`` once the exposure history records its data. The
    identity is unchanged; the manifest hash is recomputed. Required before the next gate run,
    so exposure is always acknowledged in the manifest as well as in the history."""
    current = load_manifest(split, data)
    if current.status != "sealed":
        raise ManifestError(f"manifest is {current.status}; only a sealed manifest is exposed")
    identity = dataset_identity(current)
    if not any(e.dataset_identity == identity for e in read_exposures(split, data)):
        raise ManifestError("no recorded exposure of this data; nothing to acknowledge")
    path = data / "manifests" / f"{split}.yaml"
    raw = read_yaml(path)
    fields = {k: v for k, v in raw.items() if k != "manifest_sha256"}
    fields["status"] = "exposed"
    fields["manifest_sha256"] = listing_hash(fields)
    header = "# Exposed: see the exposure history (data/exposure). Never rewritten.\n"
    path.write_text(header + yaml.safe_dump(fields, sort_keys=False), encoding="utf-8")
    return load_manifest(split, data)


def check_gate_ready(
    manifest: Manifest,
    *,
    phase_gate: bool,
    dirty_paths: Iterable[str],
    seeds: Sequence[int] | None,
    frozen_revision: str | None,
    commit: str,
    data: Path = DATA,
) -> int:
    """Every condition for running a held-out split; returns prior exposures of this data.

    ``seeds`` is the caller's override (``None`` runs the manifest's); ``commit`` and
    ``dirty_paths`` describe the checked-out tree."""
    dirty_paths = tuple(dirty_paths)
    if not phase_gate:
        raise ManifestError("held-out evaluation runs only at a phase gate (--phase-gate)")
    if manifest.status not in ("sealed", "exposed"):
        raise ManifestError("a held-out manifest must be sealed and committed before any run")
    data_prefix = "backend/evaluation/data/"
    relevant = {f"{data_prefix}manifests/{manifest.split}.yaml"}
    for entry in manifest.variants:
        relevant.add(data_prefix + entry.labels)
        if entry.spec.path is not None:
            relevant.add(data_prefix + entry.spec.path)
    # git lists a wholly untracked directory once, as ``dir/``: match it as a prefix too
    touched = sorted(
        r for r in relevant for d in dirty_paths if r == d or r.startswith(d.rstrip("/") + "/")
    )
    if touched:
        raise ManifestError(f"sealed files are uncommitted or modified: {touched}")
    if manifest != load_manifest(manifest.split, data):
        raise ManifestError("a held-out run uses the committed sealed manifest, unaltered")
    if seeds is not None and set(seeds) != set(manifest.seeds.values()):
        raise ManifestError("a held-out run uses exactly the sealed seed set (no override)")
    if frozen_revision is None:
        raise ManifestError(
            "held-out evaluation needs the frozen revision approved for the gate "
            "(--frozen-revision)"
        )
    if not FULL_SHA.fullmatch(frozen_revision):
        raise ManifestError("the frozen revision must be a full 40-character commit SHA")
    if commit != frozen_revision:
        raise ManifestError("the checked-out commit is not the frozen revision")
    if dirty_paths:
        raise ManifestError(
            "the working tree differs from the frozen revision (uncommitted changes)"
        )
    return check_exposure_consistency(manifest, data)
