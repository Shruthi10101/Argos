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
from collections.abc import Iterable, Iterator, Sequence
from contextlib import contextmanager
from datetime import date
from pathlib import Path
from typing import Protocol

import yaml
from argos_ingestion.scenario import ScenarioSpec
from pydantic import BaseModel, ConfigDict, Field

from argos_evaluation.manifest import (
    DATA,
    Manifest,
    ManifestError,
    Split,
    VariantEntry,
    VariantLabels,
    data_file,
    listing_hash,
    load_manifest,
    load_variants,
    read_yaml,
    spec_bytes,
)
from argos_evaluation.provenance import GitError, GitRepository

HELD_OUT_MIN_SEED = 10001
FULL_SHA = re.compile(r"[0-9a-f]{40}")
GENESIS = "0" * 64
SHA256 = r"^[0-9a-f]{64}$"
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


# --- frozen revision -----------------------------------------------------------------------------

DATA_IN_REPO = "backend/evaluation/data/"
BUNDLED_IN_REPO = "backend/services/ingestion/src/argos_ingestion/scenarios/"


class Repository(Protocol):
    """The checked-out repository, as the held-out checks see it. ``GitRepository`` is the real
    one; every method raises ``GitError`` rather than guessing when git fails."""

    def head(self) -> str: ...

    def dirty_paths(self) -> tuple[str, ...]: ...

    def committed(self, revision: str, path: str) -> bytes | None: ...


@contextmanager
def _git_fails_closed() -> Iterator[None]:
    try:
        yield
    except GitError as exc:
        raise ManifestError(f"held-out checks need a working git and fail closed: {exc}") from exc


def sealed_inputs(manifest: Manifest, data: Path = DATA) -> dict[str, bytes]:
    """Repository path to working-tree bytes of every input a run of this manifest reads: the
    manifest, each label file and each scenario spec (bundled or under the data directory)."""
    name = f"manifests/{manifest.split}.yaml"
    inputs = {DATA_IN_REPO + name: data_file(data, name).read_bytes()}
    for entry in manifest.variants:
        inputs[DATA_IN_REPO + entry.labels] = data_file(data, entry.labels).read_bytes()
        content = spec_bytes(entry.spec, data)  # a bundled ID must name a bundled scenario
        if entry.spec.bundled is not None:
            inputs[f"{BUNDLED_IN_REPO}{entry.spec.bundled}.yaml"] = content
        else:
            inputs[DATA_IN_REPO + str(entry.spec.path)] = content
    return inputs


def check_revision_integrity(
    manifest: Manifest, *, frozen_revision: str | None, repo: Repository, data: Path = DATA
) -> str:
    """The checked-out tree is exactly the frozen revision: HEAD is that commit, nothing is
    modified or untracked, and every sealed input is a regular file committed at that revision
    with identical bytes. Any git failure refuses the run. Returns the revision."""
    if frozen_revision is None:
        raise ManifestError(
            "held-out evaluation needs the frozen revision approved for the gate "
            "(--frozen-revision)"
        )
    if not FULL_SHA.fullmatch(frozen_revision):
        raise ManifestError("the frozen revision must be a full 40-character commit SHA")
    with _git_fails_closed():
        head = repo.head()
        dirty_paths = repo.dirty_paths()
        inputs = sealed_inputs(manifest, data)
        # git lists a wholly untracked directory once, as ``dir/``: match it as a prefix too
        touched = sorted(
            r for r in inputs for d in dirty_paths if r == d or r.startswith(d.rstrip("/") + "/")
        )
        if touched:
            raise ManifestError(f"sealed files are uncommitted or modified: {touched}")
        if head != frozen_revision:
            raise ManifestError("the checked-out commit is not the frozen revision")
        if dirty_paths:
            raise ManifestError(
                "the working tree differs from the frozen revision (uncommitted changes)"
            )
        for path, content in inputs.items():
            committed = repo.committed(frozen_revision, path)
            if committed is None:
                raise ManifestError(
                    f"sealed input {path} is not a regular file committed at the frozen revision"
                )
            if committed != content:
                raise ManifestError(f"sealed input {path} differs from its committed bytes")
    return frozen_revision


# --- exposure history ---------------------------------------------------------------------------


class ExposureEntry(_Model):
    dataset_identity: str
    date: date
    commit: str
    command: tuple[str, ...]
    result_sha256: str = Field(pattern=SHA256)  # ``result_digest`` of the result produced
    previous_sha256: str  # SHA-256 of the previous line, or GENESIS for the first entry


class ExposureReceipt(_Model):
    """The journal's terminal state, committed with it after every gate run. Verification reads
    the committed copy, so editing, truncating or extending the journal, or swapping a retained
    result, cannot pass without a matching reviewed commit of the receipt as well."""

    split: Split
    dataset_identity: str
    entries: int = Field(ge=1)
    terminal_sha256: str = Field(pattern=SHA256)  # SHA-256 of the journal's last line
    evaluated_revision: str
    result_sha256: str = Field(pattern=SHA256)


def journal_name(split: Split) -> str:
    return f"exposure/{split}.jsonl"


def receipt_name(split: Split) -> str:
    return f"exposure/{split}.receipt.json"


def retained_result_name(split: Split, digest: str) -> str:
    return f"exposure/results/{split}/{digest}.json"


def exposure_path(split: Split, data: Path = DATA) -> Path:
    return data / journal_name(split)


def _line_hash(line: str) -> str:
    return hashlib.sha256(line.encode("utf-8")).hexdigest()


def _journal_lines(split: Split, data: Path) -> list[str]:
    path = data_file(data, journal_name(split), missing_ok=True)
    return path.read_text(encoding="utf-8").splitlines() if path.is_file() else []


def _chain(lines: Sequence[str]) -> list[ExposureEntry]:
    entries: list[ExposureEntry] = []
    previous = GENESIS
    for number, line in enumerate(lines, start=1):
        try:
            entry = ExposureEntry.model_validate_json(line)
        except ValueError as exc:
            raise ManifestError(f"exposure history line {number} is malformed") from exc
        if entry.previous_sha256 != previous:
            raise ManifestError(f"exposure history line {number} breaks the chain (edited?)")
        entries.append(entry)
        previous = _line_hash(line)
    return entries


def read_exposures(split: Split, data: Path = DATA) -> list[ExposureEntry]:
    """Every exposure entry, after checking the chain; an empty list if none was recorded. The
    chain alone cannot see a change to the last entry or its removal: ``verify_exposures``
    checks those against the committed receipt."""
    return _chain(_journal_lines(split, data))


def canonical_result(result: BaseModel) -> bytes:
    """A result's canonical JSON (sorted keys, no whitespace): the retained bytes."""
    body = json.dumps(result.model_dump(mode="json"), sort_keys=True, separators=(",", ":"))
    return body.encode()


def result_digest(result: BaseModel) -> str:
    """SHA-256 of a result's canonical JSON."""
    return hashlib.sha256(canonical_result(result)).hexdigest()


def record_exposure(
    split: Split,
    identity: str,
    *,
    on: date,
    commit: str,
    command: Iterable[str],
    result: BaseModel,
    data: Path = DATA,
) -> ExposureEntry:
    """Retain the result's canonical JSON, append one entry (never rewriting earlier ones) and
    write the receipt. All three are committed together before anything else reads them."""
    lines = _journal_lines(split, data)
    _chain(lines)
    body = canonical_result(result)
    digest = hashlib.sha256(body).hexdigest()
    retained = data_file(data, retained_result_name(split, digest), missing_ok=True)
    if retained.exists() and retained.read_bytes() != body:  # pragma: no cover - SHA-256
        raise ManifestError("a retained result with this digest holds different bytes")
    entry = ExposureEntry(
        dataset_identity=identity,
        date=on,
        commit=commit,
        command=tuple(command),
        result_sha256=digest,
        previous_sha256=_line_hash(lines[-1]) if lines else GENESIS,
    )
    line = entry.model_dump_json()
    receipt = ExposureReceipt(
        split=split,
        dataset_identity=identity,
        entries=len(lines) + 1,
        terminal_sha256=_line_hash(line),
        evaluated_revision=commit,
        result_sha256=digest,
    )
    journal = data_file(data, journal_name(split), missing_ok=True)
    receipt_file = data_file(data, receipt_name(split), missing_ok=True)
    retained.parent.mkdir(parents=True, exist_ok=True)
    retained.write_bytes(body)
    with journal.open("a", encoding="utf-8") as handle:
        handle.write(line + "\n")
    receipt_file.write_text(receipt.model_dump_json(indent=2) + "\n", encoding="utf-8")
    return entry


def verify_exposures(
    split: Split, *, repo: Repository, revision: str, data: Path = DATA
) -> list[ExposureEntry]:
    """The exposure journal, checked against the receipt committed at ``revision``: the journal
    is committed unchanged, its entry count, last line, dataset identity, evaluated revision
    and result digest match the receipt, and every entry's retained result is committed with
    the digest it records. Git failures refuse."""
    with _git_fails_closed():
        lines = _journal_lines(split, data)
        entries = _chain(lines)
        committed_journal = repo.committed(revision, DATA_IN_REPO + journal_name(split))
        committed_receipt = repo.committed(revision, DATA_IN_REPO + receipt_name(split))
        if not lines:
            if committed_journal is not None or committed_receipt is not None:
                raise ManifestError(
                    "the exposure journal is missing or empty, but one is committed (deleted?)"
                )
            return []
        if committed_receipt is None:
            raise ManifestError(
                "the exposure journal has no committed receipt: commit the journal, receipt "
                "and retained result after every gate run"
            )
        working = data_file(data, journal_name(split)).read_bytes()
        if committed_journal != working:
            raise ManifestError("the exposure journal differs from its committed copy")
        try:
            receipt = ExposureReceipt.model_validate_json(committed_receipt)
        except ValueError as exc:
            raise ManifestError("the committed exposure receipt is malformed") from exc
        last = entries[-1]
        if receipt.split != split:
            raise ManifestError("the exposure receipt names another split")
        if receipt.entries != len(entries):
            raise ManifestError(
                f"the exposure journal has {len(entries)} entries; its receipt records "
                f"{receipt.entries} (truncated or extended?)"
            )
        if receipt.terminal_sha256 != _line_hash(lines[-1]):
            raise ManifestError("the final exposure entry differs from its receipt (edited?)")
        if (receipt.dataset_identity, receipt.evaluated_revision, receipt.result_sha256) != (
            last.dataset_identity,
            last.commit,
            last.result_sha256,
        ):
            raise ManifestError("the exposure receipt and the final entry disagree")
        for number, entry in enumerate(entries, start=1):
            name = retained_result_name(split, entry.result_sha256)
            try:
                retained = data_file(data, name).read_bytes()
            except ManifestError as exc:
                raise ManifestError(
                    f"the retained result of exposure entry {number} is missing or unsafe"
                ) from exc
            if hashlib.sha256(retained).hexdigest() != entry.result_sha256:
                raise ManifestError(
                    f"the retained result of exposure entry {number} does not match its digest"
                )
            if repo.committed(revision, DATA_IN_REPO + name) != retained:
                raise ManifestError(
                    f"the retained result of exposure entry {number} is not committed unchanged"
                )
    return entries


def check_exposure_consistency(
    manifest: Manifest, *, repo: Repository, revision: str, data: Path = DATA
) -> int:
    """Status and verified history must agree; returns earlier exposures of this identity."""
    identity = dataset_identity(manifest)
    history = verify_exposures(manifest.split, repo=repo, revision=revision, data=data)
    exposures = [e for e in history if e.dataset_identity == identity]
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
    path = data_file(data, f"manifests/{split}.yaml")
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


def mark_exposed(split: Split, data: Path = DATA, *, repo: Repository | None = None) -> Manifest:
    """Move a sealed manifest to ``exposed`` once the committed exposure history records its
    data. The identity is unchanged; the manifest hash is recomputed. Required before the next
    gate run, so exposure is always acknowledged in the manifest as well as in the history."""
    repo = repo or GitRepository()
    current = load_manifest(split, data)
    if current.status != "sealed":
        raise ManifestError(f"manifest is {current.status}; only a sealed manifest is exposed")
    identity = dataset_identity(current)
    with _git_fails_closed():
        head = repo.head()
    history = verify_exposures(split, repo=repo, revision=head, data=data)
    if not any(e.dataset_identity == identity for e in history):
        raise ManifestError("no recorded exposure of this data; nothing to acknowledge")
    path = data_file(data, f"manifests/{split}.yaml")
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
    seeds: Sequence[int] | None,
    frozen_revision: str | None,
    repo: Repository,
    data: Path = DATA,
) -> int:
    """Every condition for running a held-out split; returns prior exposures of this data.

    ``seeds`` is the caller's override (``None`` runs the manifest's); ``repo`` is the checked-out
    repository, which must be the frozen revision exactly (``check_revision_integrity``)."""
    if not phase_gate:
        raise ManifestError("held-out evaluation runs only at a phase gate (--phase-gate)")
    if manifest.status not in ("sealed", "exposed"):
        raise ManifestError("a held-out manifest must be sealed and committed before any run")
    if manifest != load_manifest(manifest.split, data):
        raise ManifestError("a held-out run uses the committed sealed manifest, unaltered")
    if seeds is not None and set(seeds) != set(manifest.seeds.values()):
        raise ManifestError("a held-out run uses exactly the sealed seed set (no override)")
    revision = check_revision_integrity(
        manifest, frozen_revision=frozen_revision, repo=repo, data=data
    )
    return check_exposure_consistency(manifest, repo=repo, revision=revision, data=data)
