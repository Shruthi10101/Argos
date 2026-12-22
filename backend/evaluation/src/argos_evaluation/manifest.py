"""Label files and split manifests (docs/EVALUATION.md §5).

Only this package reads them. A manifest lists every variant of a split with SHA-256 hashes of its
scenario spec and label file, plus a hash over the whole listing. ``load_manifest`` refuses to
proceed if any hash differs, so results always correspond to exactly the files recorded.
"""

from __future__ import annotations

import hashlib
import json
from importlib import resources
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field

DATA = Path(__file__).resolve().parents[2] / "data"
MANIFESTS = DATA / "manifests"
Split = Literal["development", "held-out", "public"]


class _Model(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class ActorLabel(_Model):
    malicious: bool
    # The hypothesis template that should rank first; None when no template models the behaviour.
    expected_hypothesis: str | None = None


class VariantLabels(_Model):
    variant_id: str
    family: str
    split: Split
    actors: dict[str, ActorLabel] = Field(default_factory=dict)


class SpecRef(_Model):
    bundled: str  # a scenario bundled with argos_ingestion


class VariantEntry(_Model):
    labels: str  # path relative to the data directory
    labels_sha256: str
    spec: SpecRef
    spec_sha256: str


class SeedRange(_Model):
    first: int = Field(ge=0)
    last: int = Field(ge=0)

    def values(self) -> list[int]:
        return list(range(self.first, self.last + 1))


class Manifest(_Model):
    split: Split
    status: Literal["open", "sealed", "exposed"]
    seeds: SeedRange
    variants: tuple[VariantEntry, ...]
    manifest_sha256: str


class ManifestError(ValueError):
    """A manifest or label file is missing, malformed, or does not match its recorded hash."""


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def bundled_spec_text(scenario_id: str) -> bytes:
    folder = resources.files("argos_ingestion.scenarios")
    return folder.joinpath(f"{scenario_id}.yaml").read_bytes()


def listing_hash(manifest_fields: dict[str, object]) -> str:
    """Hash of the manifest content other than ``manifest_sha256``, as canonical JSON."""
    body = {k: v for k, v in manifest_fields.items() if k != "manifest_sha256"}
    return sha256_bytes(json.dumps(body, sort_keys=True, separators=(",", ":")).encode())


def manifest_path(split: Split) -> Path:
    return MANIFESTS / f"{split}.yaml"


def _read_yaml(path: Path) -> dict[str, object]:
    if not path.is_file():
        raise ManifestError(f"missing file {path.name}")
    loaded = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(loaded, dict):
        raise ManifestError(f"{path.name} is not a mapping")
    return loaded


def load_manifest(split: Split, data: Path = DATA) -> Manifest:
    raw = _read_yaml(data / "manifests" / f"{split}.yaml")
    manifest = Manifest.model_validate(raw)
    if manifest.split != split:
        raise ManifestError("manifest split does not match its file name")
    if listing_hash(raw) != manifest.manifest_sha256:
        raise ManifestError(f"{split} manifest hash mismatch")
    for entry in manifest.variants:
        if sha256_bytes((data / entry.labels).read_bytes()) != entry.labels_sha256:
            raise ManifestError(f"label file hash mismatch: {entry.labels}")
        if sha256_bytes(bundled_spec_text(entry.spec.bundled)) != entry.spec_sha256:
            raise ManifestError(f"scenario spec hash mismatch: {entry.spec.bundled}")
    return manifest


def load_labels(entry: VariantEntry, data: Path = DATA) -> VariantLabels:
    return VariantLabels.model_validate(_read_yaml(data / entry.labels))


def refresh_manifest(split: Split, data: Path = DATA) -> Manifest:
    """Recompute every hash of an ``open`` manifest and rewrite it. Sealed or exposed manifests
    are never rewritten: changing them requires a recorded, reviewed edit (§3.3)."""
    path = data / "manifests" / f"{split}.yaml"
    raw = _read_yaml(path)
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
        variants.append(
            {
                "labels": labels,
                "labels_sha256": sha256_bytes((data / labels).read_bytes()),
                "spec": spec,
                "spec_sha256": sha256_bytes(bundled_spec_text(str(spec["bundled"]))),
            }
        )
    fields: dict[str, object] = {
        "split": raw["split"],
        "status": raw["status"],
        "seeds": raw["seeds"],
        "variants": variants,
    }
    fields["manifest_sha256"] = listing_hash(fields)
    header = (
        "# Generated by `argos manifest refresh`; edit labels or variants, then refresh.\n"
        "# Hashes: SHA-256 of each file's bytes; manifest_sha256 covers the canonical JSON of\n"
        "# every field above it.\n"
    )
    path.write_text(header + yaml.safe_dump(fields, sort_keys=False), encoding="utf-8")
    return Manifest.model_validate(fields)
