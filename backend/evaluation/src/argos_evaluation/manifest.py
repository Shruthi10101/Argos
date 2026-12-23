"""Label files and split manifests (docs/EVALUATION.md §5).

Only this package reads them. A manifest lists every variant of a split with SHA-256 hashes of its
scenario spec and label file, plus a hash over the whole listing. ``load_manifest`` refuses to
proceed if any hash differs, so results always correspond to exactly the files recorded.

Matching hashes only prove the files are the recorded ones, not that they make sense. Semantic
validation is separate (``load_manifest`` for the listing, ``load_variants`` for each variant):

* the seed range is ordered and every (variant, seed) evaluation unit is unique;
* no variant ID, label file or scenario spec appears twice;
* each label file's split is the manifest's split;
* each label file names exactly the scripted actors the scenario spec defines, none reserved for
  background actors, with the maliciousness the simulator gives them;
* YAML mappings never repeat a key (PyYAML would otherwise keep the last one silently), in
  manifests, label files and scenario specs alike, bundled or file-based
  (``strict_spec_mapping``).
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
from importlib import resources
from pathlib import Path, PurePosixPath
from typing import Literal

import yaml
from argos_ingestion.scenario import ScenarioSpec, list_scenarios
from argos_ingestion.simulator import BACKGROUND_PREFIX, SCRIPTED_PREFIX, actor_inventory
from pydantic import BaseModel, ConfigDict, Field, StrictInt, model_validator

DATA = Path(__file__).resolve().parents[2] / "data"
MANIFESTS = DATA / "manifests"
Split = Literal["development", "held-out", "public"]
IDENTIFIER = r"^[a-z0-9][a-z0-9_.-]*$"


class ManifestError(ValueError):
    """A manifest or label file is missing, malformed, inconsistent, or does not match its
    recorded hash."""


class _UniqueKeyLoader(yaml.SafeLoader):
    """Safe loader that refuses a mapping with a repeated key."""


def _unique_mapping(loader: yaml.SafeLoader, node: yaml.MappingNode) -> dict[object, object]:
    seen: set[object] = set()
    for key_node, _ in node.value:
        key = loader.construct_object(key_node, deep=True)
        if key in seen:
            raise ManifestError(f"duplicate key {key!r} in a YAML mapping")
        seen.add(key)
    return loader.construct_mapping(node, deep=True)


_UniqueKeyLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG,
    _unique_mapping,
)


class _Model(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


ActionPair = tuple[Literal["block_ip", "disable_account"], str]


class ActorLabel(_Model):
    malicious: bool
    # The hypothesis template that should rank first; None when no template models the behaviour.
    expected_hypothesis: str | None = None
    # §5.2: pairs that together contain the actor, and correct targets that do not alone. Empty
    # when no control the simulator models can contain the actor (e.g. file access, USB).
    required_actions: tuple[ActionPair, ...] = ()
    valid_insufficient_actions: tuple[ActionPair, ...] = ()

    @model_validator(mode="after")
    def _actions(self) -> ActorLabel:
        required, insufficient = self.required_actions, self.valid_insufficient_actions
        for pairs in (required, insufficient):
            if len(set(pairs)) != len(pairs):
                raise ValueError("an action pair is listed twice")
        if set(required) & set(insufficient):
            raise ValueError("an action pair cannot be both required and insufficient")
        for action_type, target in (*required, *insufficient):
            if action_type == "block_ip" and canonical_ip(target) != target:
                raise ValueError(f"block_ip target {target!r} is not a canonical IP address")
        return self


def canonical_ip(text: str) -> str | None:
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        return None


class VariantLabels(_Model):
    variant_id: str = Field(pattern=IDENTIFIER)
    family: str = Field(pattern=IDENTIFIER)
    split: Split
    actors: dict[str, ActorLabel] = Field(default_factory=dict)


def check_relative_path(text: str) -> str:
    """A data-directory path as manifests write it: relative, POSIX, already normalised (no
    empty, ``.`` or ``..`` components, no backslash, no trailing slash). Raises ValueError."""
    if not text or "\\" in text or "\x00" in text:
        raise ValueError("a data path must be a non-empty POSIX path")
    pure = PurePosixPath(text)
    if pure.is_absolute() or ".." in pure.parts:
        raise ValueError("a data path must stay inside the data directory")
    if pure.as_posix() != text or "." in text.split("/"):
        raise ValueError("a data path must be normalised (no '.', '//' or trailing '/')")
    return text


def data_file(data: Path, relative: str, *, missing_ok: bool = False) -> Path:
    """The regular file ``relative`` names under ``data``, refusing paths that escape it and any
    symbolic link on the way: a link could swap a sealed input without changing the manifest.
    With ``missing_ok`` the file may be absent (a path about to be written); anything else
    there must still be a regular file."""
    try:
        check_relative_path(relative)
    except ValueError as exc:
        raise ManifestError(f"unsafe data path {relative!r}: {exc}") from exc
    current = data
    for part in PurePosixPath(relative).parts:
        current = current / part
        if current.is_symlink():
            raise ManifestError(f"symbolic link in data path: {relative}")
    root = data.resolve()
    resolved = current.resolve()
    if resolved != root and root not in resolved.parents:
        raise ManifestError(f"data path escapes the data directory: {relative}")
    if missing_ok and not current.exists():
        return current
    if not current.is_file():
        raise ManifestError(f"missing file {relative}")
    return current


class SpecRef(_Model):
    """Exactly one of: a scenario bundled with argos_ingestion, or a spec file under the data
    directory (evaluation-only variants, which the API never lists)."""

    bundled: str | None = None
    path: str | None = None

    @model_validator(mode="after")
    def _exactly_one(self) -> SpecRef:
        if (self.bundled is None) == (self.path is None):
            raise ValueError("a spec reference names exactly one of bundled or path")
        if self.path is not None:
            check_relative_path(self.path)
        return self

    def describe(self) -> str:
        return f"bundled:{self.bundled}" if self.bundled is not None else str(self.path)


class VariantEntry(_Model):
    labels: str  # path relative to the data directory
    labels_sha256: str
    spec: SpecRef
    spec_sha256: str

    @model_validator(mode="after")
    def _safe_labels(self) -> VariantEntry:
        check_relative_path(self.labels)
        return self


class SeedRange(_Model):
    first: StrictInt = Field(ge=0)
    last: StrictInt = Field(ge=0)

    @model_validator(mode="after")
    def _ordered(self) -> SeedRange:
        if self.last < self.first:
            raise ValueError("seed range is reversed (last < first)")
        return self

    def values(self) -> list[int]:
        return list(range(self.first, self.last + 1))


class Manifest(_Model):
    split: Split
    status: Literal["open", "sealed", "exposed"]
    seeds: SeedRange
    variants: tuple[VariantEntry, ...] = Field(min_length=1)
    manifest_sha256: str

    @model_validator(mode="after")
    def _distinct_entries(self) -> Manifest:
        labels = [entry.labels for entry in self.variants]
        specs = [entry.spec for entry in self.variants]
        if len(set(labels)) != len(labels):
            raise ValueError("a label file is listed more than once")
        if len(set(specs)) != len(specs):
            raise ValueError("a scenario spec is listed more than once")
        return self


def check_seeds(seeds: list[int]) -> list[int]:
    """Seeds chosen for a run: at least one, non-negative integers, no repeats."""
    if not seeds:
        raise ManifestError("no seeds to run")
    if any(type(s) is not int or s < 0 for s in seeds):
        raise ManifestError("seeds must be non-negative integers")
    if len(set(seeds)) != len(seeds):
        raise ManifestError("a seed is listed more than once (duplicate evaluation units)")
    return seeds


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def bundled_spec_text(scenario_id: str) -> bytes:
    folder = resources.files("argos_ingestion.scenarios")
    return folder.joinpath(f"{scenario_id}.yaml").read_bytes()


def spec_bytes(spec: SpecRef, data: Path = DATA) -> bytes:
    if spec.bundled is not None:
        if spec.bundled not in list_scenarios():
            raise ManifestError(f"no bundled scenario {spec.bundled}")
        return bundled_spec_text(spec.bundled)
    try:
        path = data_file(data, str(spec.path))
    except ManifestError as exc:
        if str(exc).startswith("missing file"):
            raise ManifestError(f"missing spec file {spec.path}") from exc
        raise
    return path.read_bytes()


def listing_hash(manifest_fields: dict[str, object]) -> str:
    """Hash of the manifest content other than ``manifest_sha256``, as canonical JSON."""
    body = {k: v for k, v in manifest_fields.items() if k != "manifest_sha256"}
    return sha256_bytes(json.dumps(body, sort_keys=True, separators=(",", ":")).encode())


def manifest_path(split: Split) -> Path:
    return MANIFESTS / f"{split}.yaml"


def read_yaml(path: Path) -> dict[str, object]:
    if not path.is_file():
        raise ManifestError(f"missing file {path.name}")
    loaded = yaml.load(path.read_text(encoding="utf-8"), Loader=_UniqueKeyLoader)  # noqa: S506
    if not isinstance(loaded, dict):
        raise ManifestError(f"{path.name} is not a mapping")
    return loaded


def load_manifest(split: Split, data: Path = DATA) -> Manifest:
    raw = read_yaml(data_file(data, f"manifests/{split}.yaml"))
    try:
        manifest = Manifest.model_validate(raw)
    except ValueError as exc:  # pydantic.ValidationError is a ValueError
        raise ManifestError(f"{split} manifest is invalid: {_first_error(exc)}") from exc
    if manifest.split != split:
        raise ManifestError("manifest split does not match its file name")
    if listing_hash(raw) != manifest.manifest_sha256:
        raise ManifestError(f"{split} manifest hash mismatch")
    for entry in manifest.variants:
        if sha256_bytes(data_file(data, entry.labels).read_bytes()) != entry.labels_sha256:
            raise ManifestError(f"label file hash mismatch: {entry.labels}")
        if sha256_bytes(spec_bytes(entry.spec, data)) != entry.spec_sha256:
            raise ManifestError(f"scenario spec hash mismatch: {entry.spec.describe()}")
    return manifest


def _first_error(exc: ValueError) -> str:
    errors = getattr(exc, "errors", None)
    if callable(errors):
        first = errors()[0]
        where = ".".join(str(p) for p in first.get("loc", ()))
        return f"{where}: {first.get('msg', '')}" if where else str(first.get("msg", ""))
    return str(exc)


def load_labels(entry: VariantEntry, data: Path = DATA) -> VariantLabels:
    try:
        return VariantLabels.model_validate(read_yaml(data_file(data, entry.labels)))
    except ManifestError:
        raise
    except ValueError as exc:
        raise ManifestError(f"{entry.labels} is invalid: {_first_error(exc)}") from exc


def strict_spec_mapping(raw: bytes, where: str) -> dict[object, object]:
    """Parse spec bytes with the duplicate-key loader, before normal scenario parsing.

    ``yaml.safe_load`` (which production ingestion uses, unchanged) keeps the last of two equal
    keys, so a spec with a repeated key at any depth (top level, ``delivery``, an actor's
    parameters) is ambiguous: two readers can disagree about what it says, and its hash still
    matches once recorded. Evaluation refuses such a spec, bundled or file-based, before any
    simulation."""
    try:
        loaded = yaml.load(raw.decode("utf-8"), Loader=_UniqueKeyLoader)  # noqa: S506
    except ManifestError as exc:
        raise ManifestError(f"{where}: {exc}") from exc
    except (yaml.YAMLError, UnicodeDecodeError) as exc:
        raise ManifestError(f"{where} is not valid YAML") from exc
    if not isinstance(loaded, dict):
        raise ManifestError(f"{where} is not a mapping")
    return loaded


def load_spec(entry: VariantEntry, labels: VariantLabels, data: Path = DATA) -> ScenarioSpec:
    """Parse a variant's spec. A bundled spec keeps its ID; a file spec's ``scenario_id`` must be
    the variant ID and must not shadow a bundled scenario."""
    where = entry.spec.describe()
    try:
        spec = ScenarioSpec.model_validate(strict_spec_mapping(spec_bytes(entry.spec, data), where))
    except ManifestError:
        raise
    except ValueError as exc:
        raise ManifestError(f"{entry.spec.describe()} is invalid: {_first_error(exc)}") from exc
    if entry.spec.bundled is not None and spec.scenario_id != entry.spec.bundled:
        raise ManifestError(f"scenario {entry.spec.bundled} declares a different scenario_id")
    if entry.spec.path is not None:
        if spec.scenario_id != labels.variant_id:
            raise ManifestError(f"{entry.spec.path}: scenario_id must equal the variant ID")
        if spec.scenario_id in list_scenarios():
            raise ManifestError(f"{entry.spec.path} reuses bundled scenario ID {spec.scenario_id}")
    return spec


def check_actor_inventory(spec: ScenarioSpec, labels: VariantLabels) -> None:
    """The label file must name exactly the scenario's scripted actors, with the simulator's
    maliciousness, and no identity reserved for background actors."""
    inventory = actor_inventory(spec)
    names = [actor.name for actor in inventory]
    repeated = sorted({n for n in names if names.count(n) > 1})
    if repeated:
        raise ManifestError(f"scenario {spec.scenario_id} repeats actor identities: {repeated}")
    where = f"{labels.variant_id}"
    reserved = sorted(a for a in labels.actors if a.startswith(BACKGROUND_PREFIX))
    if reserved:
        raise ManifestError(f"{where}: actor names reserved for background actors: {reserved}")
    scripted = {actor.name: actor.malicious for actor in inventory if actor.scripted}
    missing = sorted(set(scripted) - set(labels.actors))
    if missing:
        raise ManifestError(f"{where}: scripted actors missing from the label file: {missing}")
    unknown = sorted(set(labels.actors) - set(scripted))
    if unknown:
        raise ManifestError(f"{where}: label file names actors not in the scenario: {unknown}")
    wrong = sorted(a for a, label in labels.actors.items() if label.malicious != scripted[a])
    if wrong:
        raise ManifestError(f"{where}: maliciousness disagrees with the scenario for {wrong}")
    check_action_targets(spec, labels)


def check_action_targets(spec: ScenarioSpec, labels: VariantLabels) -> None:
    """A look-alike carries no actions, and every labelled action target must be one of the
    actor's own spec parameters (an IP or an account it uses), so a label cannot name a control
    unrelated to the actor. Runs after maliciousness is checked against the scenario."""
    for name, label in sorted(labels.actors.items()):
        if not label.malicious and (label.required_actions or label.valid_insufficient_actions):
            raise ManifestError(
                f"{labels.variant_id}: look-alike {name} has actions; any proposal for a "
                "look-alike is unnecessary"
            )
        index = int(name.removeprefix(SCRIPTED_PREFIX))
        values = {v for v in spec.actors[index].model_dump().values() if isinstance(v, str)}
        for action_type, target in (*label.required_actions, *label.valid_insufficient_actions):
            if target not in values:
                raise ManifestError(
                    f"{labels.variant_id}: {name} action {action_type} {target} names no "
                    "parameter of that actor"
                )


def load_variants(
    manifest: Manifest, data: Path = DATA
) -> list[tuple[VariantEntry, VariantLabels, ScenarioSpec]]:
    """Semantic validation of every variant of a hash-checked manifest (module docstring)."""
    found: list[tuple[VariantEntry, VariantLabels, ScenarioSpec]] = []
    seen: set[str] = set()
    for entry in manifest.variants:
        labels = load_labels(entry, data)
        if labels.split != manifest.split:
            raise ManifestError(
                f"{entry.labels} says split {labels.split}; the manifest is {manifest.split}"
            )
        if labels.variant_id in seen:
            raise ManifestError(f"variant ID {labels.variant_id} is used more than once")
        seen.add(labels.variant_id)
        spec = load_spec(entry, labels, data)
        check_actor_inventory(spec, labels)
        found.append((entry, labels, spec))
    return found


def refresh_manifest(split: Split, data: Path = DATA) -> Manifest:
    """Recompute every hash of an ``open`` manifest and rewrite it. Sealed or exposed manifests
    are never rewritten: changing them requires a recorded, reviewed edit (§3.3)."""
    path = data_file(data, f"manifests/{split}.yaml")
    raw = read_yaml(path)
    if raw.get("status") != "open":
        raise ManifestError(f"{split} manifest is {raw.get('status')}; refusing to rewrite")
    variants = []
    entries = raw.get("variants")
    if not isinstance(entries, list):
        raise ManifestError("variants must be a list")
    for item in entries:
        if not isinstance(item, dict):
            raise ManifestError("each variant must be a mapping")
        labels, spec = str(item["labels"]), dict(item["spec"])
        try:
            ref = SpecRef.model_validate(spec)
        except ValueError as exc:
            raise ManifestError(f"invalid spec reference: {_first_error(exc)}") from exc
        label_file = data_file(data, labels)
        strict_spec_mapping(spec_bytes(ref, data), ref.describe())  # never hash an ambiguous spec
        variants.append(
            {
                "labels": labels,
                "labels_sha256": sha256_bytes(label_file.read_bytes()),
                "spec": spec,
                "spec_sha256": sha256_bytes(spec_bytes(ref, data)),
            }
        )
    fields: dict[str, object] = {
        "split": raw["split"],
        "status": raw["status"],
        "seeds": raw["seeds"],
        "variants": variants,
    }
    fields["manifest_sha256"] = listing_hash(fields)
    try:
        manifest = Manifest.model_validate(fields)
    except ValueError as exc:
        raise ManifestError(f"{split} manifest is invalid: {_first_error(exc)}") from exc
    header = (
        "# Generated by `argos manifest refresh`; edit labels or variants, then refresh.\n"
        "# Hashes: SHA-256 of each file's bytes; manifest_sha256 covers the canonical JSON of\n"
        "# every field above it.\n"
    )
    path.write_text(header + yaml.safe_dump(fields, sort_keys=False), encoding="utf-8")
    return manifest
