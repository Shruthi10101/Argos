"""Public LANL evaluation driver (docs/evaluation/public-lanl/README.md).

Prepares a bounded chronological subset of the owner-provided LANL "cyber1" archives and runs
the frozen ``argos_evaluation.public.evaluate_lanl`` on it, in one mode per run. It adds no
scoring of its own and changes no evaluation code: it only cuts input and measures resources.

    uv run python scripts/lanl_public_eval.py subset --auth RAW/auth.txt.gz \
        --redteam RAW/redteam.txt.gz --first-records 10000 --out DIR
    uv run python scripts/lanl_public_eval.py subset ... --from-time T0 --to-time T1 --out DIR
    uv run python scripts/lanl_public_eval.py run --subset DIR --mode native --out OUT

``subset`` streams the gzip archive (never decompressing it to disk) and writes, outside the
repository, ``auth.txt`` (a contiguous run of source lines: the first N, or every line with
``T0 <= time < T1``), ``redteam.txt`` (the red-team records whose time falls within the
subset's first and last authentication times) and ``subset.json`` (source digests, the rule,
the source line range and the subset digests). The archive is in time order (checked), so a
contiguous run of lines is a chronological window.

``run`` sets every resource limit to the subset's own size, so a larger file is refused rather
than truncated, and writes ``result.json`` (the frozen ``PublicResult``) and
``resources.json`` (wall time and peak resident memory of the process). Raw data is never
written into the repository.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import os
import platform
import resource
import subprocess  # noqa: S404 - fixed sysctl query, no shell
import sys
import time
from datetime import UTC, datetime
from pathlib import Path

os.environ["PYTHON_DOTENV_DISABLED"] = "1"
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from argos_evaluation.public import ResourceLimits, evaluate_lanl  # noqa: E402

ORIGIN = datetime(2026, 1, 1, tzinfo=UTC)  # synthetic epoch for LANL's relative seconds
RELEASE = (
    "LANL Comprehensive, Multi-Source Cyber-Security Events (cyber1), csr.lanl.gov/data/cyber1, "
    "downloaded by the owner on 2026-12-23; doi:10.17021/1179829; CC0 1.0"
)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 22), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _time(line: bytes) -> int:
    return int(line[: line.index(b",")])


def subset(args: argparse.Namespace) -> None:
    out: Path = args.out
    out.mkdir(parents=True, exist_ok=True)
    auth_out, redteam_out = out / "auth.txt", out / "redteam.txt"
    first_line = last_line = 0
    first_time = last_time = previous = -1
    written = 0
    with gzip.open(args.auth, "rb") as source, auth_out.open("wb") as sink:
        for number, line in enumerate(source, start=1):
            seconds = _time(line)
            if seconds < previous:
                raise SystemExit(f"source line {number} is out of time order; refusing")
            previous = seconds
            if args.first_records is None:
                if seconds < args.from_time:
                    continue
                if seconds >= args.to_time:
                    break
            elif written == args.first_records:
                break
            sink.write(line)
            written += 1
            first_line = first_line or number
            first_time = seconds if first_time < 0 else first_time
            last_line, last_time = number, seconds
    if written == 0:
        raise SystemExit("the rule selects no records")
    kept = 0
    with gzip.open(args.redteam, "rb") as source, redteam_out.open("wb") as sink:
        for line in source:
            if line.strip() and first_time <= _time(line) <= last_time:
                sink.write(line)
                kept += 1
    rule = (
        f"the first {args.first_records} source records"
        if args.first_records is not None
        else f"every source record with {args.from_time} <= time < {args.to_time}"
    )
    record = {
        "source": {
            name: {"file": path.name, "sha256": sha256_file(path), "bytes": path.stat().st_size}
            for name, path in (("auth", args.auth), ("redteam", args.redteam))
        },
        "rule": rule,
        "source_lines": [first_line, last_line],
        "auth_records": written,
        "time_range": [first_time, last_time],
        "redteam_rule": "red-team records with first auth time <= time <= last auth time",
        "redteam_records": kept,
        "subset": {
            "auth.txt": {"sha256": sha256_file(auth_out), "bytes": auth_out.stat().st_size},
            "redteam.txt": {
                "sha256": sha256_file(redteam_out),
                "bytes": redteam_out.stat().st_size,
            },
        },
    }
    (out / "subset.json").write_text(json.dumps(record, indent=2) + "\n")
    print(json.dumps(record, indent=2))


def _cpu() -> str:
    try:
        return subprocess.run(  # noqa: S603 - fixed argument list
            ["/usr/sbin/sysctl", "-n", "machdep.cpu.brand_string"],
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return platform.processor() or "unknown"


def run(args: argparse.Namespace) -> None:
    folder: Path = args.subset
    meta = json.loads((folder / "subset.json").read_text())
    auth, redteam = folder / "auth.txt", folder / "redteam.txt"
    for name in ("auth.txt", "redteam.txt"):
        if sha256_file(folder / name) != meta["subset"][name]["sha256"]:
            raise SystemExit(f"{name} differs from subset.json; refusing")
    size = max(meta["auth_records"], 1)
    limits = ResourceLimits(
        max_input_lines=size,
        max_input_bytes=max(meta["subset"]["auth.txt"]["bytes"], 1),
        max_records=size,
        max_redteam_records=max(meta["redteam_records"], 1),
        max_diagnostics=size,
    )
    projected = args.mode == "projection"
    started = time.perf_counter()
    result = evaluate_lanl(
        auth,
        redteam,
        origin=ORIGIN,
        limits=limits,
        project_addresses=projected,
        projection_approved=projected,  # owner approval of 2026-12-23 (README)
        dataset_release=RELEASE,
    )
    seconds = time.perf_counter() - started
    peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    peak_bytes = peak if sys.platform == "darwin" else peak * 1024
    out: Path = args.out
    out.mkdir(parents=True, exist_ok=True)
    (out / "result.json").write_text(result.model_dump_json(indent=2) + "\n")
    resources = {
        "note": "Local hardware, one process; not comparable across machines.",
        "mode": args.mode,
        "subset_rule": meta["rule"],
        "auth_records": meta["auth_records"],
        "events": result.events,
        "seconds": round(seconds, 3),
        "events_per_second": round(result.events / seconds, 1) if seconds > 0 else None,
        "peak_rss_bytes": peak_bytes,
        "peak_rss_gib": round(peak_bytes / 2**30, 3),
        "python": platform.python_version(),
        "platform": platform.platform(),
        "cpu": _cpu(),
    }
    (out / "resources.json").write_text(json.dumps(resources, indent=2) + "\n")
    print(json.dumps(resources, indent=2))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    commands = parser.add_subparsers(dest="command", required=True)
    cut = commands.add_parser("subset", help="cut a chronological subset (outside the repo)")
    cut.add_argument("--auth", type=Path, required=True)
    cut.add_argument("--redteam", type=Path, required=True)
    cut.add_argument("--out", type=Path, required=True)
    cut.add_argument("--first-records", type=int)
    cut.add_argument("--from-time", type=int)
    cut.add_argument("--to-time", type=int)
    go = commands.add_parser("run", help="run the frozen LANL evaluation on a subset")
    go.add_argument("--subset", type=Path, required=True)
    go.add_argument("--mode", choices=["native", "projection"], required=True)
    go.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    if args.command == "subset":
        by_count = args.first_records is not None
        by_time = args.from_time is not None and args.to_time is not None
        if by_count == by_time:
            parser.error("give --first-records, or both --from-time and --to-time")
        subset(args)
    else:
        run(args)


if __name__ == "__main__":
    main()
