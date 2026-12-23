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


class GitError(RuntimeError):
    """Git is unavailable or a git command failed. Integrity checks treat this as a refusal."""


def _git_checked(*args: str) -> bytes:
    """Run a fixed git command and return its output, raising ``GitError`` on any failure
    (unlike ``_git``, which provenance records use and which degrades to empty output)."""
    git = shutil.which("git")
    if git is None:
        raise GitError("git is not available")
    completed = subprocess.run(  # noqa: S603 - fixed argument list
        [git, "-C", str(REPO), *args], capture_output=True, check=False
    )
    if completed.returncode != 0:
        raise GitError(f"git {args[0]} failed with status {completed.returncode}")
    return completed.stdout


class GitRepository:
    """Strict, read-only view of this repository for held-out integrity checks."""

    def head(self) -> str:
        return _git_checked("rev-parse", "--verify", "HEAD").decode().strip()

    def dirty_paths(self) -> tuple[str, ...]:
        """Every changed, staged, deleted or untracked path (both sides of a rename)."""
        out = _git_checked("status", "--porcelain=v1", "-z", "--untracked-files=all").decode()
        fields = iter(out.split("\0"))
        paths: set[str] = set()
        for field in fields:
            if not field:
                continue
            paths.add(field[3:])
            if field[0] in "RC":  # a rename or copy is followed by its source path
                paths.add(next(fields, ""))
        return tuple(sorted(p for p in paths if p))

    def committed(self, revision: str, path: str) -> bytes | None:
        """The bytes of ``path`` at ``revision``; ``None`` if no regular file is committed there
        (absent, a directory, or a symbolic link)."""
        listed = _git_checked("ls-tree", "-z", revision, "--", path).decode()
        entry = next((e for e in listed.split("\0") if e.endswith("\t" + path)), None)
        if entry is None:
            return None
        mode, kind, _ = entry.split("\t", 1)[0].split(" ")
        if kind != "blob" or mode == "120000":
            return None
        return _git_checked("show", f"{revision}:{path}")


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
