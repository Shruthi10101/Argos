"""LANL authentication adapter and capability-limited public metrics, on small synthetic files.

Every line here is written by hand in LANL's published record format. None of it is LANL data,
and nothing is downloaded.
"""

import inspect
import ipaddress
from datetime import UTC, datetime

import pytest
from argos_core.entities import is_public_ip
from argos_core.events import EventClass, Status
from argos_evaluation import public
from argos_evaluation.public import (
    REDTEAM,
    UNKNOWN,
    PublicLabelError,
    associate,
    evaluate_lanl,
    parse_redteam,
)
from argos_ingestion import lanl
from argos_ingestion.lanl import (
    PROJECTION_NETWORK,
    LanlRecordError,
    parse_record,
    project_address,
    read_auth,
)
from argos_investigation import hypotheses

ORIGIN = datetime(2026, 1, 1, tzinfo=UTC)

# U7 on C17 guesses U7's password on C586 three times, then succeeds (red-team activity at 140).
# The rest is ordinary activity.
AUTH = """\
100,U7@DOM1,U7@DOM1,C17,C586,NTLM,Network,LogOn,Failure
110,U7@DOM1,U7@DOM1,C17,C586,NTLM,Network,LogOn,Failure
120,U7@DOM1,U7@DOM1,C17,C586,NTLM,Network,LogOn,Failure
140,U7@DOM1,U7@DOM1,C17,C586,NTLM,Network,LogOn,Success
150,U22@DOM1,U22@DOM1,C3,C3,?,?,TGS,Success
160,C625$@DOM1,C625$@DOM1,C625,C625,Kerberos,Network,LogOn,Success
"""
REDTEAM_LINES = "140,U7@DOM1,C17,C586\n"


def _write(tmp_path, auth=AUTH, redteam=REDTEAM_LINES):
    auth_path, redteam_path = tmp_path / "auth.txt", tmp_path / "redteam.txt"
    auth_path.write_text(auth)
    redteam_path.write_text(redteam)
    return auth_path, redteam_path


# --- the adapter (production ingestion) --------------------------------------------------------


def test_record_fields_and_unknown_values():
    r = parse_record("150,U22@DOM1,U22@DOM1,C3,C3,?,?,TGS,Success\n")
    assert (r.time, r.source_user, r.source_computer, r.destination_computer) == (
        150,
        "U22@DOM1",
        "C3",
        "C3",
    )
    assert (r.auth_type, r.logon_type, r.orientation, r.status) == (
        None,
        None,
        "TGS",
        Status.SUCCESS,
    )


@pytest.mark.parametrize(
    ("line", "reason"),
    [
        ("1,U1@D,U1@D,C1,C2,NTLM,Network,LogOn", "expected 9 fields"),
        ("x,U1@D,U1@D,C1,C2,NTLM,Network,LogOn,Success", "not an integer"),
        ("-1,U1@D,U1@D,C1,C2,NTLM,Network,LogOn,Success", "negative"),
        ("1,U1@D,U1@D,C1,C2,NTLM,Network,LogOn,Maybe", "neither Success nor Failure"),
        ("1," + "U" * 600 + ",U1@D,C1,C2,NTLM,Network,LogOn,Success", "too long"),
    ],
)
def test_malformed_records_are_refused(line, reason):
    with pytest.raises(LanlRecordError, match=reason):
        parse_record(line)


def test_events_keep_native_hostnames_and_invent_no_address():
    (event,) = read_auth(["140,U7@DOM1,U7@DOM1,C17,C586,NTLM,Network,LogOn,Success"], origin=ORIGIN)
    assert event.class_name is EventClass.AUTHENTICATION and event.status is Status.SUCCESS
    assert event.time == datetime(2026, 1, 1, 0, 2, 20, tzinfo=UTC)
    assert event.actor.user == "U7"
    assert event.src_endpoint is not None and event.src_endpoint.hostname == "C17"
    assert event.dst_endpoint is not None and event.dst_endpoint.hostname == "C586"
    assert event.src_endpoint.ip is None and event.dst_endpoint.ip is None
    assert event.metadata.original.startswith("140,U7@DOM1")


def test_event_ids_are_deterministic_from_file_and_line():
    first = [e.event_id for e in read_auth(AUTH.splitlines(), origin=ORIGIN)]
    second = [e.event_id for e in read_auth(AUTH.splitlines(), origin=ORIGIN)]
    assert first == second and len(set(first)) == 6
    other = [e.event_id for e in read_auth(AUTH.splitlines(), origin=ORIGIN, file_name="b.txt")]
    assert not set(first) & set(other)


def test_origin_must_be_explicit_and_aware():
    with pytest.raises(ValueError, match="timezone-aware"):
        list(read_auth(AUTH.splitlines(), origin=datetime(2026, 1, 1)))  # noqa: DTZ001


def test_skipped_lines_and_record_limit():
    skipped: list[lanl.Skipped] = []
    events = list(read_auth(["bad", "", *AUTH.splitlines()], origin=ORIGIN, skipped=skipped))
    assert len(events) == 6
    assert [(s.line_number, s.reason) for s in skipped] == [(1, "expected 9 fields, found 1")]
    with pytest.raises(LanlRecordError, match="more than 2 records"):
        list(read_auth(AUTH.splitlines(), origin=ORIGIN, max_records=2))


def test_address_projection_is_deterministic_private_and_off_by_default():
    address = project_address("C586")
    assert address == project_address("C586")
    assert ipaddress.ip_address(address) in PROJECTION_NETWORK
    assert ipaddress.ip_address(address).is_private
    (projected,) = read_auth(
        ["140,U7@DOM1,U7@DOM1,C17,C586,NTLM,Network,LogOn,Success"],
        origin=ORIGIN,
        project_addresses=True,
    )
    assert projected.dst_endpoint is not None and projected.dst_endpoint.ip == address
    assert projected.dst_endpoint.hostname == "C586"


def test_the_adapter_reads_no_files_and_no_labels():
    source = inspect.getsource(lanl)
    assert "open(" not in source and "read_text" not in source
    assert "import argos_evaluation" not in source and "from argos_evaluation" not in source
    assert "redteam" not in source.lower()


# --- labels and metrics (evaluation only) -------------------------------------------------------


def test_redteam_parsing():
    assert parse_redteam(["140,U7@DOM1,C17,C586", ""]) == [
        public.RedTeamRecord(140, "U7@DOM1", "C17", "C586")
    ]
    with pytest.raises(PublicLabelError, match="needs 4 fields"):
        parse_redteam(["140,U7@DOM1,C17"])


def test_unlabelled_events_are_unknown_never_benign():
    events = list(read_auth(AUTH.splitlines(), origin=ORIGIN))
    association = associate(events, parse_redteam(REDTEAM_LINES.splitlines()))
    labels = association.labels
    assert set(labels.values()) == {REDTEAM, UNKNOWN}
    assert [labels[e.event_id] for e in events] == [UNKNOWN] * 3 + [REDTEAM] + [UNKNOWN] * 2
    assert (association.unmatched, association.several) == (0, 0)


def test_lanl_metrics_on_synthetic_files(tmp_path):
    auth, redteam = _write(tmp_path, redteam=REDTEAM_LINES + "999,U9@DOM1,C1,C2\n")
    result = evaluate_lanl(auth, redteam, origin=ORIGIN)
    assert (result.events, result.redteam_events, result.unknown_events) == (6, 1, 5)
    assert (result.redteam_records, result.redteam_records_unmatched) == (2, 1)
    # Native hostnames carry no source IP, and the Phase 1 login rule needs one: nothing fires.
    # This is a measured capability gap, not hidden by projecting addresses.
    assert result.redteam_event_recall.value == 0.0
    assert (result.detections, result.detections_citing_redteam) == (0, 0)
    assert (result.provenance.mode, result.provenance.role) == ("native", "primary")
    assert set(result.provenance.files) == {"auth.txt", "redteam.txt"}
    statuses = {s.metric: s.status for s in result.applicability}
    assert statuses["detection and event precision (§7.1, §7.2)"] == "not_applicable"


def test_projection_needs_the_owners_approval(tmp_path):
    auth, redteam = _write(tmp_path)
    with pytest.raises(PermissionError, match="owner's approval"):
        evaluate_lanl(auth, redteam, origin=ORIGIN, project_addresses=True)
    approved = evaluate_lanl(
        auth, redteam, origin=ORIGIN, project_addresses=True, projection_approved=True
    )
    assert approved.provenance.mode == "private-address-projection"
    assert approved.provenance.role == "compatibility experiment"
    # With projected addresses the login rule sees a source and cites the red-team success.
    assert approved.redteam_event_recall.value == 1.0
    assert approved.detections == approved.detections_citing_redteam == 1


# --- owner decisions of 2026-12-22: modes, external origin, repeated records ---------------------


def test_both_modes_on_one_fixture_are_separate_results(tmp_path):
    """Native is primary; the projection is a separately reported experiment, never pooled."""
    auth, redteam = _write(tmp_path)
    native = evaluate_lanl(auth, redteam, origin=ORIGIN)
    projected = evaluate_lanl(
        auth, redteam, origin=ORIGIN, project_addresses=True, projection_approved=True
    )
    assert (native.provenance.mode, projected.provenance.mode) == (
        public.NATIVE,
        public.PROJECTION,
    )
    # Same telemetry and labels in both: the mode changes only what detectors can see.
    assert native.provenance.files == projected.provenance.files
    for field in ("events", "redteam_events", "unknown_events", "redteam_records_unmatched"):
        assert getattr(native, field) == getattr(projected, field)
    assert (native.redteam_event_recall.value, projected.redteam_event_recall.value) == (0.0, 1.0)
    # One mode per result, and nothing in the result model holds a second mode or a pooled
    # figure.
    assert "mode" not in public.PublicResult.model_fields
    assert not [f for f in public.PublicResult.model_fields if "pool" in f or "combined" in f]
    assert [n for n in dir(public) if "pool" in n.lower() or "combine" in n.lower()] == []


def test_projected_addresses_are_never_external_origin(tmp_path):
    hosts = [f"C{i}" for i in range(5000)] + ["C625$", "ANONYMOUS LOGON", "TGT", "?x"]
    for host in hosts:
        address = project_address(host)
        assert ipaddress.ip_address(address) in PROJECTION_NETWORK
        assert not is_public_ip(address)  # the only test production uses for external origin
    auth, redteam = _write(tmp_path)
    projected = evaluate_lanl(
        auth, redteam, origin=ORIGIN, project_addresses=True, projection_approved=True
    )
    assert projected.detections == 1  # the login rule fired, so hypotheses were scored
    assert projected.external_origin_claims == 0


def test_a_projected_run_refuses_any_external_origin_claim(tmp_path, monkeypatch):
    """The backstop: if anything ever treated a projected address as public, no result."""
    monkeypatch.setattr(hypotheses, "is_public_ip", lambda value: True)
    auth, redteam = _write(tmp_path)
    with pytest.raises(public.ProjectionEvidenceError):
        evaluate_lanl(
            auth, redteam, origin=ORIGIN, project_addresses=True, projection_approved=True
        )


REPEATED = AUTH + "140,U7@DOM1,U7@DOM1,C17,C586,NTLM,Network,LogOn,Success\n"


def test_genuine_repeated_records_are_kept_and_disclosed(tmp_path):
    """An identical line on another line number is a separate authentication, not a duplicate."""
    events = list(read_auth(REPEATED.splitlines(), origin=ORIGIN))
    assert len(events) == 7 and len({e.event_id for e in events}) == 7
    association = associate(events, parse_redteam(REDTEAM_LINES.splitlines()))
    assert [association.labels[e.event_id] for e in events].count(REDTEAM) == 2
    assert (association.unmatched, association.several) == (0, 1)
    auth, redteam = _write(tmp_path, auth=REPEATED)
    result = evaluate_lanl(auth, redteam, origin=ORIGIN)
    assert (result.events, result.redteam_events) == (7, 2)
    assert result.repeated_identical_records == 1
    assert result.duplicate_records_removed == 0
    assert result.redteam_records_matching_several_events == 1


def test_only_confirmed_duplicates_are_removed():
    """The same file and line offered twice is one event; the second copy is removed and counted."""
    events = list(read_auth(AUTH.splitlines(), origin=ORIGIN, project_addresses=True))
    once = public.run_events(events)
    twice = public.run_events(events + events[3:4])
    assert (once.duplicates_removed, twice.duplicates_removed) == (0, 1)
    assert twice.detections == once.detections
