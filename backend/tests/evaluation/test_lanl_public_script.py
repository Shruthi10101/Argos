"""The public LANL driver's subset rules (scripts/lanl_public_eval.py), on hand-written lines."""

import argparse
import gzip
import importlib.util
import json
from pathlib import Path

import pytest

SCRIPTS = Path(__file__).resolve().parents[2] / "scripts"


def _load(name):
    spec = importlib.util.spec_from_file_location(name, SCRIPTS / f"{name}.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


driver = _load("lanl_public_eval")
window = _load("lanl_select_window")

AUTH = "".join(
    f"{t},U1@DOM1,U1@DOM1,C1,C2,NTLM,Network,LogOn,Success\n" for t in (1, 1, 2, 5, 5, 9)
)
REDTEAM = "1,U1@DOM1,C1,C2\n5,U1@DOM1,C1,C2\n9,U1@DOM1,C1,C2\n"


def _archives(tmp_path, auth=AUTH):
    paths = tmp_path / "auth.txt.gz", tmp_path / "redteam.txt.gz"
    for path, body in zip(paths, (auth, REDTEAM), strict=True):
        with gzip.open(path, "wt") as handle:
            handle.write(body)
    return paths


def _cut(tmp_path, **rule):
    auth, redteam = _archives(tmp_path)
    args = {"first_records": None, "from_time": None, "to_time": None} | rule
    out = tmp_path / "out"
    driver.subset(argparse.Namespace(auth=auth, redteam=redteam, out=out, **args))
    return out, json.loads((out / "subset.json").read_text())


def test_first_records_is_a_contiguous_prefix(tmp_path):
    out, meta = _cut(tmp_path, first_records=3)
    assert (out / "auth.txt").read_text() == "".join(AUTH.splitlines(keepends=True)[:3])
    assert meta["source_lines"] == [1, 3] and meta["time_range"] == [1, 2]
    assert (out / "redteam.txt").read_text() == "1,U1@DOM1,C1,C2\n"  # only labels inside it


def test_a_time_window_is_half_open(tmp_path):
    out, meta = _cut(tmp_path, from_time=2, to_time=9)
    assert meta["auth_records"] == 3 and meta["source_lines"] == [3, 5]
    assert meta["redteam_records"] == 1  # time 5; times 1 and 9 fall outside
    assert meta["subset"]["auth.txt"]["sha256"] == driver.sha256_file(out / "auth.txt")


def test_out_of_order_input_is_refused(tmp_path):
    auth, redteam = _archives(tmp_path, auth=AUTH.replace("9,", "0,", 1))
    with pytest.raises(SystemExit, match="out of time order"):
        driver.subset(
            argparse.Namespace(
                auth=auth,
                redteam=redteam,
                out=tmp_path / "o",
                first_records=None,
                from_time=0,
                to_time=99,
            )
        )


def test_the_window_holds_most_labels_within_the_budget():
    hours = {0: 50, 1: 60, 2: 70, 3: 40, 4: 90}
    redteam = [3600 + 5, 2 * 3600, 2 * 3600 + 1, 4 * 3600]  # hours 1, 2, 2, 4
    chosen = window.choose(hours, redteam, budget=130)
    assert (chosen["from_time"], chosen["to_time"]) == (3600, 3 * 3600)  # hours 1-2: 3 labels
    assert (chosen["records"], chosen["redteam_records"]) == (130, 3)
    # A tie on labels goes to fewer records, then the earliest.
    tie = window.choose({0: 10, 1: 5, 2: 5}, [10, 2 * 3600], budget=10)
    assert (tie["from_time"], tie["to_time"], tie["records"]) == (2 * 3600, 3 * 3600, 5)
    with pytest.raises(SystemExit, match="no whole hour fits"):
        window.choose({0: 99}, [], budget=10)
