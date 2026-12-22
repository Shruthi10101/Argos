"""Ground truth stays out of production code (docs/EVALUATION.md §4)."""

import ast
import sys
from pathlib import Path

import pytest
from argos_api.platform import Platform
from argos_evaluation.harness import GENERATION, EvaluationPlatform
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
    inv = platform.investigator
    return (
        sorted(d.model_dump_json() for d in inv.detections.values()),
        sorted(i.model_dump_json() for i in inv.incidents.values()),
        sorted((k, v.value) for k, v in inv.verdicts.items()),
        sorted((k, [h.model_dump_json() for h in v]) for k, v in inv.hypotheses.items()),
        sorted(a.model_dump_json() for a in inv.actions.values()),
    )


def _run(cls, scenario: str, seed: int) -> Platform:
    platform = cls(generation_ids=lambda: GENERATION)
    platform.run_scenario(scenario, seed)
    return platform


@pytest.mark.parametrize("scenario", list_scenarios())
@pytest.mark.parametrize("seed", [1, 7])
def test_trigger_recorder_does_not_change_the_pipeline(scenario, seed):
    assert _snapshot(_run(EvaluationPlatform, scenario, seed)) == _snapshot(
        _run(Platform, scenario, seed)
    )


class _WriteOnlyLabels(dict):
    """Accepts writes from the simulator; any read raises, proving the pipeline never reads."""

    def _refuse(self, *args, **kwargs):
        raise AssertionError("production code read ground-truth labels")

    __getitem__ = get = __iter__ = __contains__ = __len__ = _refuse
    items = keys = values = copy = _refuse


def test_pipeline_never_reads_labels_and_results_are_unchanged(monkeypatch):
    reference = Platform(generation_ids=lambda: GENERATION)
    reference.run_scenario("brute_force_c2", 7)
    original_init = simulator_module.Simulator.__init__

    def init(self, *args, **kwargs):
        original_init(self, *args, **kwargs)
        self.labels = _WriteOnlyLabels()

    monkeypatch.setattr(simulator_module.Simulator, "__init__", init)
    blind = Platform(generation_ids=lambda: GENERATION)
    blind.run_scenario("brute_force_c2", 7)
    # Also exercise approval and verification with labels unreadable.
    for platform in (reference, blind):
        incident = next(iter(platform.investigator.incidents.values()))
        for action in platform.investigator.incident_actions(incident.incident_id):
            platform.approve(action.action_id, approver="t", reason="", generation_id=GENERATION)
        platform.verify(incident.incident_id, generation_id=GENERATION)
    assert _snapshot(blind) == _snapshot(reference)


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
