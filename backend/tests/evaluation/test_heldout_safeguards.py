"""Held-out safeguards (docs/EVALUATION.md §3.3): identity, exposure history, split integrity,
sealing and gate execution.

No held-out scenario exists. These tests build a throwaway "held-out" manifest in a temporary
directory from a renamed copy of a development spec, purely to exercise the checks; it is never
committed and never evaluated as held-out data.
"""

import hashlib
import json
import shutil
from datetime import date

import pytest
import yaml
from argos_evaluation import evaluate as evaluate_module
from argos_evaluation import harness, provenance
from argos_evaluation.cli import main
from argos_evaluation.evaluate import evaluate, measure
from argos_evaluation.heldout import (
    BUNDLED_IN_REPO,
    DATA_IN_REPO,
    check_gate_ready,
    check_revision_integrity,
    check_split_integrity,
    dataset_identity,
    exposure_path,
    mark_exposed,
    normalised_structure,
    read_exposures,
    receipt_name,
    record_exposure,
    result_digest,
    retained_result_name,
    seal_manifest,
    sealed_inputs,
    spec_entities,
    verify_exposures,
)
from argos_evaluation.manifest import (
    DATA,
    ManifestError,
    SpecRef,
    listing_hash,
    load_manifest,
    load_variants,
    refresh_manifest,
    sha256_bytes,
    spec_bytes,
)
from argos_evaluation.provenance import GitError, GitRepository
from argos_ingestion.scenario import ScenarioSpec
from pydantic import BaseModel

BASE = "development/dev-cbf-03"
FIXTURE = "ho-fixture"


def _rename_map(spec: ScenarioSpec) -> dict[str, str]:
    entities = spec_entities(spec)
    mapping = {h: f"ho-{h}" for h in entities["hostnames"]}
    mapping |= {u: f"ho{u}" for u in entities["user names"]}
    mapping |= {ip: f"5.188.10.{k + 1}" for k, ip in enumerate(sorted(entities["external IPs"]))}
    return mapping


def _rename(value, mapping):
    if isinstance(value, dict):
        return {k: _rename(v, mapping) for k, v in value.items()}
    if isinstance(value, list):
        return [_rename(v, mapping) for v in value]
    return mapping.get(value, value) if isinstance(value, str) else value


def _build(data, *, rename=True, change=True, seeds=(10001, 10002)):
    """Write an open held-out manifest with one variant derived from a development spec."""
    base = ScenarioSpec.model_validate(yaml.safe_load((data / f"{BASE}.yaml").read_text()))
    mapping = _rename_map(base) if rename else {}
    raw = _rename(base.model_dump(mode="json"), mapping)
    raw["scenario_id"] = FIXTURE
    if change:
        raw["actors"][0]["failed_attempts"] += 1
    labels = _rename(yaml.safe_load((data / f"{BASE}.labels.yaml").read_text()), mapping)
    labels |= {"variant_id": FIXTURE, "split": "held-out"}
    folder = data / "held-out"
    folder.mkdir(exist_ok=True)
    (folder / f"{FIXTURE}.yaml").write_text(yaml.safe_dump(raw, sort_keys=False))
    (folder / f"{FIXTURE}.labels.yaml").write_text(yaml.safe_dump(labels, sort_keys=False))
    spec_ref = SpecRef(path=f"held-out/{FIXTURE}.yaml")
    entry: dict[str, object] = {
        "labels": f"held-out/{FIXTURE}.labels.yaml",
        "labels_sha256": sha256_bytes((folder / f"{FIXTURE}.labels.yaml").read_bytes()),
        "spec": {"path": f"held-out/{FIXTURE}.yaml"},
    }
    entry["spec_sha256"] = sha256_bytes(spec_bytes(spec_ref, data))
    fields: dict[str, object] = {
        "split": "held-out",
        "status": "open",
        "seeds": {"first": seeds[0], "last": seeds[1]},
        "variants": [entry],
    }
    fields["manifest_sha256"] = listing_hash(fields)
    (data / "manifests" / "held-out.yaml").write_text(yaml.safe_dump(fields, sort_keys=False))


@pytest.fixture
def data(tmp_path):
    target = tmp_path / "data"
    shutil.copytree(DATA, target)
    return target


class FakeRepository:
    """Git, as the held-out checks see it, over a temporary data directory: ``commit`` snapshots
    the directory as a new revision; ``dirty_paths`` compares the directory with HEAD's
    snapshot, as ``git status`` would. Bundled specs are read from the package, as committed."""

    def __init__(self, data):
        self.data = data
        self.snapshots: dict[str, dict[str, bytes]] = {}
        self.head_sha = ""
        self.forced_head: str | None = None
        self.forced_dirty: tuple[str, ...] | None = None
        self.failing = False

    def _tree(self) -> dict[str, bytes]:
        files = {}
        for path in self.data.rglob("*"):
            name = DATA_IN_REPO + path.relative_to(self.data).as_posix()
            if path.is_symlink():
                files[name] = b"symlink:" + str(path.readlink()).encode()
            elif path.is_file():
                files[name] = path.read_bytes()
        return files

    def commit(self) -> str:
        tree = self._tree()
        digest = hashlib.sha1(  # noqa: S324 - a revision name for the fake, not security
            json.dumps(
                [len(self.snapshots), sorted((k, v.hex()) for k, v in tree.items())]
            ).encode()
        ).hexdigest()
        self.snapshots[digest] = tree
        self.head_sha = digest
        return digest

    def _check(self) -> None:
        if self.failing:
            raise GitError("git rev-parse failed with status 128")

    def head(self) -> str:
        self._check()
        return self.forced_head if self.forced_head is not None else self.head_sha

    def dirty_paths(self) -> tuple[str, ...]:
        self._check()
        if self.forced_dirty is not None:
            return self.forced_dirty
        tree, snapshot = self._tree(), self.snapshots.get(self.head_sha, {})
        return tuple(
            sorted(k for k in tree.keys() | snapshot.keys() if tree.get(k) != snapshot.get(k))
        )

    def committed(self, revision: str, path: str) -> bytes | None:
        self._check()
        if revision not in self.snapshots:
            raise GitError("git ls-tree failed with status 128")
        if path.startswith(BUNDLED_IN_REPO):
            return (provenance.REPO / path).read_bytes()
        content = self.snapshots[revision].get(path)
        return None if content is None or content.startswith(b"symlink:") else content


@pytest.fixture
def repo(data):
    return FakeRepository(data)


def _integrity(data):
    dev, held = load_manifest("development", data), load_manifest("held-out", data)
    check_split_integrity(dev, load_variants(dev, data), held, load_variants(held, data))


# --- dataset identity ---------------------------------------------------------------------------


def test_identity_ignores_status_and_follows_content(data):
    _build(data)
    opened = load_manifest("held-out", data)
    sealed = seal_manifest("held-out", data)
    assert sealed.status == "sealed" and sealed.manifest_sha256 != opened.manifest_sha256
    assert dataset_identity(sealed) == dataset_identity(opened)
    _build(data, seeds=(10001, 10003))
    assert dataset_identity(load_manifest("held-out", data)) != dataset_identity(opened)


def test_development_identity_is_stable():
    first = dataset_identity(load_manifest("development"))
    assert first == dataset_identity(load_manifest("development")) and len(first) == 64


# --- exposure history ---------------------------------------------------------------------------


class _Result(BaseModel):
    value: int


def _expose(data, identity="id0", value=0, commit="c" * 40):
    return record_exposure(
        "held-out",
        identity,
        on=date(2026, 12, 22),
        commit=commit,
        command=["x"],
        result=_Result(value=value),
        data=data,
    )


def test_exposure_history_is_append_only_and_chained(data):
    for k in range(2):
        _expose(data, f"id{k}", k)
    entries = read_exposures("held-out", data)
    assert [e.dataset_identity for e in entries] == ["id0", "id1"]
    path = exposure_path("held-out", data)
    lines = path.read_text().splitlines()
    path.write_text(lines[0].replace("id0", "idX") + "\n" + lines[1] + "\n")  # edit an entry
    with pytest.raises(ManifestError, match="line 2 breaks the chain"):
        read_exposures("held-out", data)
    path.write_text(lines[1] + "\n")  # delete the first entry
    with pytest.raises(ManifestError, match="line 1 breaks the chain"):
        read_exposures("held-out", data)


def test_a_recorded_exposure_retains_its_result_and_writes_a_receipt(data, repo):
    entry = _expose(data, value=7)
    retained = data / retained_result_name("held-out", entry.result_sha256)
    assert retained.read_bytes() == b'{"value":7}'
    assert entry.result_sha256 == result_digest(_Result(value=7))
    receipt = json.loads((data / receipt_name("held-out")).read_text())
    assert receipt["entries"] == 1 and receipt["result_sha256"] == entry.result_sha256
    assert receipt["evaluated_revision"] == "c" * 40
    assert verify_exposures("held-out", repo=repo, revision=repo.commit(), data=data) == [entry]


def _verify(data, repo):
    return verify_exposures("held-out", repo=repo, revision=repo.commit(), data=data)


def test_a_committed_edit_of_the_final_entry_is_refused(data, repo):
    # The chain cannot see this (no later line hashes the last one); the receipt can.
    _expose(data, "id0", 0)
    _expose(data, "id1", 1)
    path = exposure_path("held-out", data)
    lines = path.read_text().splitlines()
    assert len(read_exposures("held-out", data)) == 2
    path.write_text(lines[0] + "\n" + lines[1].replace('"x"', '"y"') + "\n")
    assert len(read_exposures("held-out", data)) == 2  # the chain still holds
    with pytest.raises(ManifestError, match="final exposure entry differs from its receipt"):
        _verify(data, repo)


def test_a_committed_truncation_is_refused(data, repo):
    _expose(data, "id0", 0)
    _expose(data, "id1", 1)
    path = exposure_path("held-out", data)
    path.write_text(path.read_text().splitlines()[0] + "\n")  # drop the last entry
    with pytest.raises(ManifestError, match="1 entries; its receipt records 2"):
        _verify(data, repo)
    path.write_text("")  # or every entry
    with pytest.raises(ManifestError, match="missing or empty, but one is committed"):
        _verify(data, repo)


def test_an_uncommitted_journal_or_journal_edit_is_refused(data, repo):
    before = repo.commit()
    _expose(data)
    with pytest.raises(ManifestError, match="no committed receipt"):
        verify_exposures("held-out", repo=repo, revision=before, data=data)
    revision = repo.commit()
    path = exposure_path("held-out", data)
    path.write_text(path.read_text().replace('"x"', '"y"'))  # a local edit, not committed
    with pytest.raises(ManifestError, match="differs from its committed copy"):
        verify_exposures("held-out", repo=repo, revision=revision, data=data)


def test_a_changed_result_digest_is_refused(data, repo):
    entry = _expose(data, value=3)
    retained = data / retained_result_name("held-out", entry.result_sha256)
    retained.write_bytes(b'{"value":4}')  # the retained result is swapped
    with pytest.raises(ManifestError, match="entry 1 does not match its digest"):
        _verify(data, repo)
    retained.write_bytes(b'{"value":3}')
    receipt = data / receipt_name("held-out")
    original = receipt.read_text()
    receipt.write_text(original.replace(entry.result_sha256, "e" * 64))  # the receipt alone
    with pytest.raises(ManifestError, match="receipt and the final entry disagree"):
        _verify(data, repo)
    # Rewriting the entry's digest and the receipt together names a result never retained.
    path = exposure_path("held-out", data)
    line = path.read_text().splitlines()[0].replace(entry.result_sha256, "e" * 64)
    path.write_text(line + "\n")
    rewritten = json.loads(original) | {
        "result_sha256": "e" * 64,
        "terminal_sha256": hashlib.sha256(line.encode()).hexdigest(),
    }
    receipt.write_text(json.dumps(rewritten))
    with pytest.raises(ManifestError, match="entry 1 is missing or unsafe"):
        _verify(data, repo)


def test_a_missing_retained_result_is_refused(data, repo):
    entry = _expose(data)
    (data / retained_result_name("held-out", entry.result_sha256)).unlink()
    with pytest.raises(ManifestError, match="entry 1 is missing or unsafe"):
        _verify(data, repo)


# --- split integrity ----------------------------------------------------------------------------


def test_an_independent_fixture_passes_integrity(data):
    _build(data)
    _integrity(data)


def test_seeds_must_be_disjoint_and_high(data):
    _build(data, seeds=(5, 30))
    with pytest.raises(ManifestError, match="start at 10001"):
        _integrity(data)


def test_entities_must_be_disjoint_from_development(data):
    _build(data, rename=False)
    with pytest.raises(ManifestError, match="shares hostnames with the development split"):
        _integrity(data)


def test_a_renamed_copy_is_structurally_identical(data):
    _build(data, change=False)
    with pytest.raises(
        ManifestError, match="structurally identical to development variant dev-cbf-03"
    ):
        _integrity(data)


def test_normalised_structure_ignores_names_but_not_parameters():
    base = ScenarioSpec.model_validate(yaml.safe_load((DATA / f"{BASE}.yaml").read_text()))
    renamed = ScenarioSpec.model_validate(
        _rename(base.model_dump(mode="json"), _rename_map(base)) | {"scenario_id": "other"}
    )
    assert normalised_structure(renamed) == normalised_structure(base)
    changed = base.model_dump(mode="json")
    changed["actors"][0]["failed_attempts"] += 1
    assert normalised_structure(ScenarioSpec.model_validate(changed)) != normalised_structure(base)


# --- sealing and gate execution -----------------------------------------------------------------


def test_sealing_rules(data):
    with pytest.raises(ManifestError, match="only a held-out manifest is sealed"):
        seal_manifest("development", data)
    _build(data)
    seal_manifest("held-out", data)
    with pytest.raises(ManifestError, match="only an open manifest is sealed"):
        seal_manifest("held-out", data)
    with pytest.raises(ManifestError, match="refusing to rewrite"):
        refresh_manifest("held-out", data)


def test_a_structural_copy_cannot_be_sealed(data):
    _build(data, change=False)
    with pytest.raises(ManifestError, match="structurally identical"):
        seal_manifest("held-out", data)
    assert load_manifest("held-out", data).status == "open"


def _gate(manifest, data, repo, *, commit=None, dirty_paths=None, **overrides):
    """``commit`` and ``dirty_paths`` override what the repository reports."""
    repo.forced_head, repo.forced_dirty = commit, dirty_paths
    arguments = {
        "phase_gate": True,
        "seeds": None,
        "frozen_revision": repo.head_sha,
        "repo": repo,
        "data": data,
    }
    try:
        return check_gate_ready(manifest, **(arguments | overrides))
    finally:
        repo.forced_head = repo.forced_dirty = None


def test_gate_conditions(data, repo):
    _build(data)
    repo.commit()
    opened = load_manifest("held-out", data)
    with pytest.raises(ManifestError, match="phase gate"):
        _gate(opened, data, repo, phase_gate=False)
    with pytest.raises(ManifestError, match="must be sealed"):
        _gate(opened, data, repo)
    sealed = seal_manifest("held-out", data)
    with pytest.raises(ManifestError, match="uncommitted or modified"):
        _gate(sealed, data, repo)  # sealed but not committed: the fake's status sees it
    repo.commit()
    assert _gate(sealed, data, repo) == 0
    for dirty in (
        "backend/evaluation/data/manifests/held-out.yaml",
        "backend/evaluation/data/held-out/",
    ):
        with pytest.raises(ManifestError, match="uncommitted or modified"):
            _gate(sealed, data, repo, dirty_paths=(dirty,))


def test_a_gate_run_uses_exactly_the_sealed_seed_set(data, repo):
    _build(data, seeds=(10001, 10003))
    sealed = seal_manifest("held-out", data)
    repo.commit()
    assert _gate(sealed, data, repo, seeds=None) == 0
    assert _gate(sealed, data, repo, seeds=[10003, 10001, 10002]) == 0  # same set, any order
    for override in ([10001], [10001, 10002], [10001, 10002, 10003, 10004], [1, 2, 3]):
        with pytest.raises(ManifestError, match="exactly the sealed seed set"):
            _gate(sealed, data, repo, seeds=override)
    # Nor can a caller hand in an altered manifest object in place of the committed one.
    altered = sealed.model_copy(update={"seeds": sealed.seeds.model_copy(update={"last": 10001})})
    with pytest.raises(ManifestError, match="committed sealed manifest"):
        _gate(altered, data, repo)


def test_a_gate_run_needs_the_frozen_revision_checked_out_and_clean(data, repo):
    _build(data)
    sealed = seal_manifest("held-out", data)
    frozen = repo.commit()
    with pytest.raises(ManifestError, match="--frozen-revision"):
        _gate(sealed, data, repo, frozen_revision=None)
    for malformed in ("0123456", frozen.upper(), frozen + "0", "HEAD", "main"):
        with pytest.raises(ManifestError, match="full 40-character"):
            _gate(sealed, data, repo, frozen_revision=malformed)
    with pytest.raises(ManifestError, match="not the frozen revision"):
        _gate(sealed, data, repo, commit="f" * 40)
    with pytest.raises(ManifestError, match="not the frozen revision"):
        _gate(sealed, data, repo, commit="unknown")
    with pytest.raises(ManifestError, match="working tree differs"):
        _gate(sealed, data, repo, dirty_paths=("backend/services/detection/src/x.py",))


# --- frozen input integrity (Codex final review, H1) --------------------------------------------


def test_every_sealed_input_must_be_committed_with_identical_bytes(data, repo):
    _build(data)
    sealed = seal_manifest("held-out", data)
    labels = DATA_IN_REPO + f"held-out/{FIXTURE}.labels.yaml"
    spec = DATA_IN_REPO + f"held-out/{FIXTURE}.yaml"
    frozen = repo.commit()
    # ``git status`` can report a clean tree while a file differs from its commit (for example
    # after ``git update-index --assume-unchanged``): the bytes are compared regardless.
    for name in (labels, spec, DATA_IN_REPO + "manifests/held-out.yaml"):
        original = repo.snapshots[frozen].pop(name)
        with pytest.raises(ManifestError, match=f"sealed input {name} is not a regular file"):
            _gate(sealed, data, repo, dirty_paths=())
        repo.snapshots[frozen][name] = original + b"# differs\n"
        with pytest.raises(ManifestError, match=f"sealed input {name} differs"):
            _gate(sealed, data, repo, dirty_paths=())
        repo.snapshots[frozen][name] = original
    assert _gate(sealed, data, repo) == 0


def test_a_symbolic_link_cannot_stand_in_for_a_sealed_file(data, repo, tmp_path):
    _build(data)
    seal_manifest("held-out", data)
    labels = data / "held-out" / f"{FIXTURE}.labels.yaml"
    elsewhere = tmp_path / "elsewhere.labels.yaml"
    elsewhere.write_bytes(labels.read_bytes())  # identical bytes: only the link differs
    labels.unlink()
    labels.symlink_to(elsewhere)
    with pytest.raises(ManifestError, match="symbolic link in data path"):
        load_manifest("held-out", data)
    labels.unlink()
    labels.write_bytes(elsewhere.read_bytes())
    # A linked directory on the way is refused too.
    moved = tmp_path / "moved"
    (data / "held-out").rename(moved)
    (data / "held-out").symlink_to(moved, target_is_directory=True)
    with pytest.raises(ManifestError, match="symbolic link in data path"):
        load_manifest("held-out", data)


def test_sealed_inputs_name_the_repository_files_a_run_reads():
    manifest = load_manifest("development")
    inputs = sealed_inputs(manifest)
    assert sum(k.startswith(BUNDLED_IN_REPO) for k in inputs) == sum(
        e.spec.bundled is not None for e in manifest.variants
    )
    for name, content in inputs.items():
        assert (provenance.REPO / name).read_bytes() == content


@pytest.mark.parametrize(
    "path",
    [
        "../development/dev-cbf-03.yaml",
        "/etc/passwd",
        "held-out/./x.yaml",
        "held-out//x.yaml",
        "held-out/x.yaml/",
        "held-out\\x.yaml",
        "",
    ],
)
def test_manifest_paths_must_be_normalised_and_contained(data, path):
    _build(data)
    raw = yaml.safe_load((data / "manifests" / "held-out.yaml").read_text())
    raw["variants"][0]["labels"] = path
    raw["manifest_sha256"] = listing_hash({k: v for k, v in raw.items() if k != "manifest_sha256"})
    (data / "manifests" / "held-out.yaml").write_text(yaml.safe_dump(raw, sort_keys=False))
    with pytest.raises(ManifestError):
        load_manifest("held-out", data)
    with pytest.raises(ValueError, match="data path"):
        SpecRef(path=path)


def test_git_failures_refuse_rather_than_pass(data, repo, monkeypatch):
    _build(data)
    sealed = seal_manifest("held-out", data)
    frozen = repo.commit()
    repo.failing = True
    with pytest.raises(ManifestError, match="fail closed"):
        _gate(sealed, data, repo, frozen_revision=frozen)
    with pytest.raises(ManifestError, match="fail closed"):
        verify_exposures("held-out", repo=repo, revision=frozen, data=data)
    repo.failing = False
    with pytest.raises(ManifestError, match="fail closed"):  # a revision git does not know
        verify_exposures("held-out", repo=repo, revision="f" * 40, data=data)
    # The real repository: no git binary, and a revision that does not exist.
    real = GitRepository()
    with pytest.raises(GitError):
        real.committed("f" * 40, "backend/pyproject.toml")
    monkeypatch.setattr(shutil, "which", lambda _: None)
    for call in (real.head, real.dirty_paths):
        with pytest.raises(GitError, match="not available"):
            call()
    with pytest.raises(ManifestError, match="fail closed"):
        check_revision_integrity(sealed, frozen_revision=frozen, repo=real, data=data)


# --- gate execution -----------------------------------------------------------------------------


def test_gate_run_records_exposure_and_requires_acknowledgement(data, repo):
    _build(data)
    frozen = repo.commit()

    def run(**kwargs):
        kwargs.setdefault("phase_gate", True)
        kwargs.setdefault("frozen_revision", frozen)
        return evaluate("held-out", data=data, repository=repo, **kwargs)

    with pytest.raises(ManifestError, match="must be sealed"):
        run()
    seal_manifest("held-out", data)
    frozen = repo.commit()
    with pytest.raises(ManifestError, match="phase gate"):
        run(phase_gate=False)
    with pytest.raises(ManifestError, match="exactly the sealed seed set"):
        run(seeds=[10001])
    with pytest.raises(ManifestError, match="--frozen-revision"):
        run(frozen_revision=None)
    assert read_exposures("held-out", data) == []  # every refusal came before any run
    first = run()
    assert first.provenance.prior_exposures == 0
    assert first.provenance.git_commit == frozen and not first.provenance.git_dirty
    (entry,) = read_exposures("held-out", data)
    assert entry.dataset_identity == first.provenance.dataset_identity
    assert entry.commit == frozen
    assert first.provenance.seeds == (10001, 10002)  # the whole sealed set
    assert entry.result_sha256 == result_digest(first)  # the exposure names what it produced
    retained = data / retained_result_name("held-out", entry.result_sha256)
    assert json.loads(retained.read_bytes()) == first.model_dump(mode="json")
    # The new exposure record is uncommitted: nothing runs until it is committed.
    with pytest.raises(ManifestError, match="working tree differs"):
        run()
    with pytest.raises(ManifestError, match="no committed receipt"):
        mark_exposed("held-out", data, repo=repo)
    frozen = repo.commit()
    # The history now records this data: a sealed manifest no longer matches it.
    with pytest.raises(ManifestError, match="manifest is sealed"):
        run()
    mark_exposed("held-out", data, repo=repo)
    frozen = repo.commit()
    again = run()
    assert again.provenance.prior_exposures == 1  # post-exposure
    assert again.provenance.dataset_identity == first.provenance.dataset_identity
    assert len(read_exposures("held-out", data)) == 2


def test_the_tree_is_rechecked_before_exposure_is_recorded(data, repo, monkeypatch):
    """A sealed input changed while the run executes: the result is refused, nothing recorded."""
    _build(data)
    seal_manifest("held-out", data)
    frozen = repo.commit()
    real_respond = harness.respond

    def tamper(variant, seed, run):
        labels = data / "held-out" / f"{FIXTURE}.labels.yaml"
        labels.write_text(labels.read_text() + "# edited mid-run\n")
        return real_respond(variant, seed, run)

    monkeypatch.setattr(evaluate_module, "respond", tamper)
    with pytest.raises(ManifestError, match="uncommitted or modified"):
        evaluate("held-out", data=data, repository=repo, phase_gate=True, frozen_revision=frozen)
    assert read_exposures("held-out", data) == []
    assert not (data / receipt_name("held-out")).exists()


def test_exposed_status_needs_a_recorded_exposure(data, repo):
    _build(data)
    seal_manifest("held-out", data)
    repo.commit()
    with pytest.raises(ManifestError, match="nothing to acknowledge"):
        mark_exposed("held-out", data, repo=repo)


def test_no_held_out_data_is_present_in_the_repository():
    assert not (DATA / "manifests" / "held-out.yaml").exists()
    assert not (DATA / "held-out").exists()
    assert not exposure_path("held-out").exists()
    assert not (DATA / "exposure").exists()


def test_timings_never_run_on_held_out_data(capsys):
    with pytest.raises(ManifestError, match="never run on held-out"):
        measure("held-out", seeds=None, repetitions=1)
    code = main(["eval", "--split", "held-out", "--phase-gate", "--timings", "1"])
    assert code == 2
    assert "never run on held-out" in capsys.readouterr().err
