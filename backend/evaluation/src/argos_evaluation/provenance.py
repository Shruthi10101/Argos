"""Provenance of a result: commit, working-tree state, lockfile, environment (§10.1)."""

from __future__ import annotations

import platform
import shutil
import subprocess  # noqa: S404 - fixed git commands, no shell, no user input
import sys
from importlib import metadata
from pathlib import Path

from argos_evaluation.manifest import sha256_bytes

BACKEND = Path(__file__).resolve().parents[3]
REPO = BACKEND.parent
PACKAGES = (
    "argos-core",
    "argos-ingestion",
    "argos-detection",
    "argos-investigation",
    "argos-api",
    "argos-evaluation",
)


def _git(*args: str) -> str:
    git = shutil.which("git")
    if git is None:
        return ""
    completed = subprocess.run(  # noqa: S603 - fixed argument list
        [git, "-C", str(REPO), *args], capture_output=True, text=True, check=False
    )
    return completed.stdout if completed.returncode == 0 else ""


def git_state() -> tuple[str, bool, tuple[str, ...]]:
    commit = _git("rev-parse", "HEAD").strip() or "unknown"
    lines = [line for line in _git("status", "--porcelain").splitlines() if line.strip()]
    paths = tuple(sorted(line[3:] for line in lines))
    return commit, bool(paths), paths


def environment() -> dict[str, str]:
    versions = {}
    for name in PACKAGES:
        try:
            versions[name] = metadata.version(name)
        except metadata.PackageNotFoundError:
            versions[name] = "not installed"
    return versions


def lockfile_hash() -> str:
    lock = BACKEND / "uv.lock"
    return sha256_bytes(lock.read_bytes()) if lock.is_file() else "missing"


def python_version() -> str:
    return sys.version.split()[0]


def platform_string() -> str:
    return platform.platform()
