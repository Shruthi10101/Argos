"""``argos`` command line (docs/EVALUATION.md §9).

    argos eval --split development [--seeds 1-20] [--out DIR] [--timings N]
    argos manifest check [--split development]
    argos manifest refresh --split development
    argos manifest seal --split held-out        # open -> sealed, after every integrity check
    argos compare A/result.json B/result.json   # identical apart from provenance?
    argos fixtures [--out DIR]                  # PR #2 technique mapping, original and transformed

Held-out evaluation needs ``--phase-gate``, ``--frozen-revision SHA`` (the full commit approved
for the gate, checked out with a clean tree), the sealed seed set and a sealed manifest; none
exists yet. Timings never run on held-out data. There is no
live LLM mode: ``--live`` is refused. Error messages are fixed strings.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import cast

from argos_evaluation.evaluate import evaluate, measure
from argos_evaluation.fixtures import FixtureError, evaluate_fixtures, render_fixtures
from argos_evaluation.heldout import seal_manifest
from argos_evaluation.manifest import (
    ManifestError,
    Split,
    load_manifest,
    load_variants,
    refresh_manifest,
)
from argos_evaluation.metrics import LabelError
from argos_evaluation.report import render
from argos_evaluation.schema import EvaluationResult

LIVE_REFUSED = "live LLM evaluation is not authorised in Phase 2; nothing was run"
HELD_OUT_REFUSED = "held-out evaluation runs only at a phase gate (--phase-gate)"
PUBLIC_UNAVAILABLE = (
    "no public dataset has been acquired or approved for a benchmark; the LANL adapter is tested "
    "on synthetic files only; nothing was run"
)


def _seeds(text: str) -> list[int]:
    low, _, high = text.partition("-")
    try:
        first, last = int(low), int(high or low)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("seeds must look like 1-20") from exc
    if first < 0 or last < first:
        raise argparse.ArgumentTypeError("seeds must look like 1-20")
    return list(range(first, last + 1))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="argos", description="Argos evaluation harness")
    commands = parser.add_subparsers(dest="command", required=True)

    run = commands.add_parser("eval", help="evaluate one split")
    run.add_argument("--split", choices=["development", "held-out", "public"], required=True)
    run.add_argument("--seeds", type=_seeds, help="override the manifest's seeds, e.g. 1-5")
    run.add_argument("--out", type=Path, help="directory for result.json and report.md")
    run.add_argument("--timings", type=int, default=0, help="also time N repetitions")
    run.add_argument("--phase-gate", action="store_true", help="required for held-out")
    run.add_argument(
        "--frozen-revision",
        metavar="SHA",
        help="required for held-out: the full commit SHA approved for the gate",
    )
    run.add_argument("--live", action="store_true", help=argparse.SUPPRESS)

    manifest = commands.add_parser("manifest", help="check or refresh split manifests")
    manifest.add_argument("action", choices=["check", "refresh", "seal"])
    manifest.add_argument("--split", choices=["development", "held-out", "public"])
    compare = commands.add_parser("compare", help="compare two results, ignoring provenance")
    compare.add_argument("first", type=Path)
    compare.add_argument("second", type=Path)
    fixtures = commands.add_parser("fixtures", help="PR #2 technique-mapping cases (§7.9)")
    fixtures.add_argument("--out", type=Path, help="directory for result.json and report.md")
    return parser


def _fixtures(args: argparse.Namespace) -> int:
    try:
        result = evaluate_fixtures()
    except FixtureError as exc:
        print(f"fixture problem: {exc}", file=sys.stderr)
        return 2
    payload = json.dumps(result.model_dump(mode="json"), indent=2, sort_keys=True) + "\n"
    report = render_fixtures(result)
    if args.out:
        args.out.mkdir(parents=True, exist_ok=True)
        (args.out / "result.json").write_text(payload, encoding="utf-8")
        (args.out / "report.md").write_text(report, encoding="utf-8")
    else:
        sys.stdout.write(report)
    return 0


def _compare(first: Path, second: Path) -> int:
    """Exit 0 when two result files agree on everything except ``provenance`` (§9.4)."""
    loaded = []
    for path in (first, second):
        data = json.loads(path.read_text(encoding="utf-8"))
        try:
            EvaluationResult.model_validate(data)
        except ValueError:  # pydantic.ValidationError, including failed reconciliation
            print(f"{path.name} is not a valid, internally consistent result")
            return 1
        data.pop("provenance")
        loaded.append(data)
    differing = sorted(
        k for k in loaded[0].keys() | loaded[1].keys() if loaded[0].get(k) != loaded[1].get(k)
    )
    if differing:
        print(f"results differ in: {', '.join(differing)}")
        return 1
    print("results identical apart from provenance")
    return 0


def _eval(args: argparse.Namespace, argv: Sequence[str]) -> int:
    if args.live:
        print(LIVE_REFUSED, file=sys.stderr)
        return 2
    split = cast(Split, args.split)
    if split == "public":
        print(PUBLIC_UNAVAILABLE, file=sys.stderr)
        return 2
    if split == "held-out" and not args.phase_gate:
        print(HELD_OUT_REFUSED, file=sys.stderr)
        return 2
    if split == "held-out" and args.timings > 0:
        print("timings never run on held-out data", file=sys.stderr)
        return 2
    try:
        result = evaluate(
            split,
            seeds=args.seeds,
            command=("argos", *argv),
            phase_gate=args.phase_gate,
            frozen_revision=args.frozen_revision,
        )
    except (ManifestError, LabelError) as exc:
        print(f"manifest problem: {exc}", file=sys.stderr)
        return 2
    payload = json.dumps(result.model_dump(mode="json"), indent=2, sort_keys=True) + "\n"
    report = render(result)
    if args.out:
        args.out.mkdir(parents=True, exist_ok=True)
        (args.out / "result.json").write_text(payload, encoding="utf-8")
        (args.out / "report.md").write_text(report, encoding="utf-8")
    else:
        sys.stdout.write(report)
    if args.timings > 0:
        timings = measure(split, seeds=args.seeds, repetitions=args.timings)
        text = json.dumps(timings.model_dump(mode="json"), indent=2) + "\n"
        if args.out:
            (args.out / "timings.json").write_text(text, encoding="utf-8")
        else:
            sys.stdout.write(text)
    return 0


def _manifest(args: argparse.Namespace) -> int:
    splits: list[Split] = [cast(Split, args.split)] if args.split else ["development"]
    try:
        for split in splits:
            if args.action == "seal":
                manifest = seal_manifest(split)
            elif args.action == "refresh":
                manifest = refresh_manifest(split)
            else:
                manifest = load_manifest(split)
            load_variants(manifest)  # semantic checks, beyond hashes
            print(f"{split}: {manifest.status}, {len(manifest.variants)} variant(s), ok")
    except ManifestError as exc:
        print(f"manifest problem: {exc}", file=sys.stderr)
        return 2
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    args_list = list(sys.argv[1:] if argv is None else argv)
    args = build_parser().parse_args(args_list)
    if args.command == "eval":
        return _eval(args, args_list)
    if args.command == "compare":
        return _compare(args.first, args.second)
    if args.command == "fixtures":
        return _fixtures(args)
    return _manifest(args)


if __name__ == "__main__":
    raise SystemExit(main())
