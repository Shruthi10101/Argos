"""No evaluation leakage: detection and investigation cannot see the simulator or labels."""

import ast
from pathlib import Path

import pytest

BACKEND = Path(__file__).resolve().parents[2]
GUARDED = {
    "argos_detection": BACKEND / "services/detection/src/argos_detection",
    "argos_investigation": BACKEND / "services/investigation/src/argos_investigation",
    "argos_core": BACKEND / "packages/argos-core/src/argos_core",
}
FORBIDDEN_MODULES = ("argos_ingestion", "argos_api", "evaluation", "benchmarks")
SCENARIO_IDS = ("brute_force_c2", "admin_typo_lookalike", "background_only")


def _sources():
    for package, root in GUARDED.items():
        for path in sorted(root.rglob("*.py")):
            yield pytest.param(path, id=f"{package}/{path.name}")


def _imports(tree: ast.AST) -> set[str]:
    found: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            found.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            found.add(node.module)
    return found


@pytest.mark.parametrize("path", list(_sources()))
def test_guarded_module_does_not_import_simulator_or_evaluation(path):
    imports = _imports(ast.parse(path.read_text()))
    leaks = {m for m in imports if m.split(".")[0] in FORBIDDEN_MODULES}
    assert not leaks, f"{path} imports {leaks}"


def _code_tokens(tree: ast.AST) -> tuple[set[str], list[str]]:
    """Identifiers, and string constants other than docstrings."""
    docstrings = {
        id(node.body[0].value)
        for node in ast.walk(tree)
        if isinstance(node, ast.Module | ast.ClassDef | ast.FunctionDef)
        and node.body
        and isinstance(node.body[0], ast.Expr)
        and isinstance(node.body[0].value, ast.Constant)
    }
    names: set[str] = set()
    strings: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Name):
            names.add(node.id)
        elif isinstance(node, ast.Attribute):
            names.add(node.attr)
        elif isinstance(node, ast.arg):
            names.add(node.arg)
        elif (
            isinstance(node, ast.Constant)
            and isinstance(node.value, str)
            and id(node) not in docstrings
        ):
            strings.append(node.value)
    return names, strings


@pytest.mark.parametrize("path", list(_sources()))
def test_guarded_module_does_not_branch_on_scenarios_or_labels(path):
    names, strings = _code_tokens(ast.parse(path.read_text()))
    assert not names & {"labels", "GroundTruthLabel", "malicious_actors", "scenario_id"}
    for marker in SCENARIO_IDS:
        assert not any(marker in s for s in strings), f"{path} mentions {marker!r}"


def test_guarded_sources_exist():
    assert sum(1 for _ in _sources()) >= 10
