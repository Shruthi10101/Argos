"""The public LANL driver's subset rules (scripts/lanl_public_eval.py), on hand-written lines."""

import argparse
import gzip
import importlib.util
import json
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "lanl_public_eval.py"
_spec = importlib.util.spec_from_file_location("lanl_public_eval", SCRIPT)
assert _spec is not None and _spec.loader is not None
driver = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(driver)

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
