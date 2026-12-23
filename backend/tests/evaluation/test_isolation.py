"""Ground truth stays out of production code (docs/EVALUATION.md §4)."""

import ast
import sys
from pathlib import Path

import pytest
from argos_api.platform import Platform
from argos_evaluation.harness import GENERATION, EvaluationPlatform, variants
from argos_evaluation.manifest import load_manifest
from argos_ingestion import simulator as simulator_module
from argos_ingestion.scenario import list_scenarios

BACKEND = Path(__file__).resolve().parents[2]
EVALUATION = BACKEND / "evaluation"
PRODUCTION = {
    "argos_core": BACKEND / "packages/argos-core/src/argos_core",
    "argos_ingestion": BACKEND / "services/ingestion/src/argos_ingestion",
    "argos_detection": BACKEND / "services/detection/src/argos_detection",
    "argos_investigation": BACKEND / "services/investigation/src/argos_investigation",
    "argos_api": BACKEND / "services/api/src/argos_api",
}


def _snapshot(platform: Platform) -> tuple:
    """Every production output: canonical events, detections, incidents, hypotheses, verdicts,
    actions, verifications, the audit log and the evidence graph."""
    inv = platform.investigator
    return (
        [e.model_dump_json() for e in platform.events.all()],
        sorted(d.model_dump_json() for d in inv.detections.values()),
        sorted(i.model_dump_json() for i in inv.incidents.values()),
        sorted((k, v.value) for k, v in inv.verdicts.items()),
        sorted((k, [h.model_dump_json() for h in v]) for k, v in inv.hypotheses.items()),
        sorted(a.model_dump_json() for a in inv.actions.values()),
        sorted((k, [r.model_dump_json() for r in v]) for k, v in inv.verifications.items()),
        [r.model_dump_json() for r in platform.audit],
        sorted(repr(edge) for edge in platform.graph.edges()),
    )


def _run(cls, scenario: str, seed: int) -> Platform:
    platform = cls(generation_ids=lambda: GENERATION)
    platform.run_scenario(scenario, seed)
    return platform


def _simulator(platform: Platform) -> simulator_module.Simulator:
    assert platform.simulator is not None
    return platform.simulator


def _respond(platform: Platform) -> None:
    """Approve every proposed action of every incident and verify, so the run also covers the
    simulator writing labels during the verification window."""
    inv = platform.investigator
    for incident_id in sorted(inv.incidents):
        actions = [a for a in inv.incident_actions(incident_id) if a.status.value == "proposed"]
        if not actions:
            continue
        for action in actions:
            platform.approve(action.action_id, approver="t", reason="", generation_id=GENERATION)
        platform.verify(incident_id, generation_id=GENERATION)


@pytest.mark.parametrize("scenario", list_scenarios())
@pytest.mark.parametrize("seed", [1, 7])
def test_trigger_recorder_does_not_change_the_pipeline(scenario, seed):
    assert _snapshot(_run(EvaluationPlatform, scenario, seed)) == _snapshot(
        _run(Platform, scenario, seed)
    )


# ------------------------------------------------------------------ behavioural label invariance
#
# The simulator writes one label per event as it emits it. Each store below replaces the
# simulator's label map and changes what is stored, while the events themselves are untouched.
# If any production code depended on the labels, its outputs would change.


class _RemovedLabels(dict):
    """Labels are dropped: the map stays empty."""

    def __setitem__(self, key, value):
        pass


class _ReplacedLabels(dict):
    """Every label is replaced by one with the opposite maliciousness and another actor."""

    def __setitem__(self, key, value):
        super().__setitem__(
            key,
            simulator_module.GroundTruthLabel(
                actor="replaced", malicious=not value.malicious, phase="replaced"
            ),
        )


class _PermutedLabels(dict):
    """Labels of consecutive events are swapped pairwise; ``finish`` stores an unpaired last one.
    The result is a permutation of the true labels over the same events."""

    def __init__(self):
        super().__init__()
        self.pending = None

    def __setitem__(self, key, value):
        if self.pending is None:
            self.pending = (key, value)
            return
        first_key, first_value = self.pending
        self.pending = None
        super().__setitem__(first_key, value)
        super().__setitem__(key, first_value)

    def finish(self):
        if self.pending is not None:
            super().__setitem__(*self.pending)
            self.pending = None


class _WriteOnlyLabels(dict):
    """Accepts writes; any read raises, so a read anywhere in the pipeline fails the test."""

    def _refuse(self, *args, **kwargs):
        raise AssertionError("production code read ground-truth labels")

    __getitem__ = get = __iter__ = __contains__ = __len__ = _refuse
    items = keys = values = copy = _refuse


STORES = {
    "removed": _RemovedLabels,
    "replaced": _ReplacedLabels,
    "permuted": _PermutedLabels,
    "write-only": _WriteOnlyLabels,
}


@pytest.mark.parametrize("store", sorted(STORES))
@pytest.mark.parametrize("scenario", list_scenarios())
@pytest.mark.parametrize("seed", [1, 7])
def test_production_outputs_do_not_depend_on_labels(monkeypatch, store, scenario, seed):
    reference = _run(Platform, scenario, seed)
    _respond(reference)
    true_labels = dict(_simulator(reference).labels)

    original_init = simulator_module.Simulator.__init__

    def init(self, *args, **kwargs):
        original_init(self, *args, **kwargs)
        self.labels = STORES[store]()

    monkeypatch.setattr(simulator_module.Simulator, "__init__", init)
    altered = _run(Platform, scenario, seed)
    _respond(altered)
    labels = _simulator(altered).labels
    if isinstance(labels, _PermutedLabels):
        labels.finish()

    assert _snapshot(altered) == _snapshot(reference)

    # The alteration really happened (the test is not vacuous).
    if store == "removed":
        assert dict.__len__(labels) == 0 and true_labels
    elif store == "replaced":
        assert all(
            labels[k].malicious != v.malicious and labels[k].actor == "replaced"
            for k, v in true_labels.items()
        )
    elif store == "permuted":
        assert set(labels) == set(true_labels)
        assert sorted(map(repr, labels.values())) == sorted(map(repr, true_labels.values()))
        assert sum(labels[k] != v for k, v in true_labels.items()) > 0


_OPENED: list[str] = []
_WATCHING: list[bool] = [False]


def _audit(event: str, args: tuple) -> None:
    if _WATCHING[0] and event == "open" and args and isinstance(args[0], str | Path):
        _OPENED.append(str(args[0]))


sys.addaudithook(_audit)  # audit hooks cannot be removed; it only records while watching


def test_pipeline_opens_no_evaluation_files():
    _OPENED.clear()
    _WATCHING[0] = True
    try:
        for scenario in list_scenarios():
            Platform(generation_ids=lambda: GENERATION).run_scenario(scenario, 3)
    finally:
        _WATCHING[0] = False
    leaked = [p for p in _OPENED if str(EVALUATION) in str(Path(p).resolve())]
    assert not leaked


def _imports(path: Path) -> set[str]:
    found: set[str] = set()
    for node in ast.walk(ast.parse(path.read_text())):
        if isinstance(node, ast.Import):
            found.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            found.add(node.module)
    return found


@pytest.mark.parametrize("package", sorted(PRODUCTION))
def test_no_production_package_imports_evaluation(package):
    for path in sorted(PRODUCTION[package].rglob("*.py")):
        leaks = {m for m in _imports(path) if m.split(".")[0] == "argos_evaluation"}
        assert not leaks, f"{path} imports {leaks}"


def test_label_files_are_not_bundled_with_production_scenarios():
    bundled = PRODUCTION["argos_ingestion"] / "scenarios"
    assert not list(bundled.rglob("*.labels.yaml"))
    assert not list(PRODUCTION["argos_api"].rglob("*.labels.yaml"))


class _LabelDependentPlatform(Platform):
    """Negative control: a deliberately leaky pipeline that drops events labelled malicious."""

    def _ingest(self, events):
        labels = _simulator(self).labels
        super()._ingest([e for e in events if not labels[e.event_id].malicious])


def test_invariance_check_detects_a_label_dependent_pipeline(monkeypatch):
    honest = _run(_LabelDependentPlatform, "brute_force_c2", 7)
    original_init = simulator_module.Simulator.__init__

    def init(self, *args, **kwargs):
        original_init(self, *args, **kwargs)
        self.labels = _ReplacedLabels()

    monkeypatch.setattr(simulator_module.Simulator, "__init__", init)
    altered = _run(_LabelDependentPlatform, "brute_force_c2", 7)
    assert _snapshot(altered) != _snapshot(honest)


# --- evaluation-only variant specs (loaded from files, run with Platform.run_spec) ------------

_LIBRARY = {v.variant_id: v for v in variants(load_manifest("development"))}
_FILE_VARIANTS = sorted(v for v in _LIBRARY if v not in list_scenarios())


def _run_spec(cls, variant_id: str, seed: int) -> Platform:
    platform = cls(generation_ids=lambda: GENERATION)
    platform.run_spec(_LIBRARY[variant_id].spec, seed)
    return platform


@pytest.mark.parametrize("variant_id", _FILE_VARIANTS)
def test_trigger_recorder_does_not_change_variant_runs(variant_id):
    assert _snapshot(_run_spec(EvaluationPlatform, variant_id, 3)) == _snapshot(
        _run_spec(Platform, variant_id, 3)
    )


def test_variant_runs_open_no_evaluation_files():
    """Specs are parsed before the run; the pipeline itself never opens evaluation data."""
    _OPENED.clear()
    _WATCHING[0] = True
    try:
        for variant_id in _FILE_VARIANTS:
            _run_spec(Platform, variant_id, 3)
    finally:
        _WATCHING[0] = False
    leaked = [p for p in _OPENED if str(EVALUATION) in str(Path(p).resolve())]
    assert not leaked


@pytest.mark.parametrize("store", sorted(STORES))
@pytest.mark.parametrize("variant_id", ["dev-mix-02", "dev-dly-03", "dev-ins-01", "dev-svc-01"])
def test_variant_outputs_do_not_depend_on_labels(monkeypatch, store, variant_id):
    reference = _run_spec(Platform, variant_id, 2)
    _respond(reference)
    true_labels = dict(_simulator(reference).labels)
    original_init = simulator_module.Simulator.__init__

    def init(self, *args, **kwargs):
        original_init(self, *args, **kwargs)
        self.labels = STORES[store]()

    monkeypatch.setattr(simulator_module.Simulator, "__init__", init)
    altered = _run_spec(Platform, variant_id, 2)
    _respond(altered)
    labels = _simulator(altered).labels
    if isinstance(labels, _PermutedLabels):
        labels.finish()
    assert _snapshot(altered) == _snapshot(reference)
    if store == "removed":
        assert dict.__len__(labels) == 0 and true_labels
    elif store == "permuted":
        assert sum(labels[k] != v for k, v in true_labels.items()) > 0
