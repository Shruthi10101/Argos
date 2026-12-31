"""LANL authentication adapter and capability-limited public metrics, on small synthetic files.

Every line here is written by hand in LANL's published record format. None of it is LANL data,
and nothing is downloaded.
"""

import gzip
import inspect
import io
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
    ResourceLimitError,
    ResourceLimits,
    associate,
    bounded_lines,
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
        ("1,U1@D,U1@D,C1,C2,NTLM,Network,LogOn,Maybe", "not Success, Fail, Failure or"),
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
    # The complete domain-qualified account (reviewer's mapping, guidance §2.2).
    assert event.actor.user == "U7@DOM1"
    assert event.activity == "logon" and event.device is None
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
        public.RedTeamRecord(140, "U7@DOM1", "C17", "C586", line=1)
    ]
    with pytest.raises(PublicLabelError, match="needs 4 fields"):
        parse_redteam(["140,U7@DOM1,C17"])


def test_unlabelled_events_are_unknown_never_benign():
    events = list(read_auth(AUTH.splitlines(), origin=ORIGIN))
    association = associate(events, parse_redteam(REDTEAM_LINES.splitlines()))
    labels = association.labels
    assert set(labels.values()) == {REDTEAM, UNKNOWN}
    assert [labels[e.event_id] for e in events] == [UNKNOWN] * 3 + [REDTEAM] + [UNKNOWN] * 2
    assert (association.unique, association.ambiguous, association.unmatched) == (1, 0, 0)
    assert association.label_positions == {events[3].event_id: 1}  # the label's source line


def test_lanl_metrics_on_synthetic_files(tmp_path):
    auth, redteam = _write(tmp_path, redteam=REDTEAM_LINES + "999,U9@DOM1,C1,C2\n")
    result = evaluate_lanl(auth, redteam, origin=ORIGIN)
    assert (result.events, result.redteam_events, result.unknown_events) == (6, 1, 5)
    assert (result.redteam_records, result.redteam_records_unmatched) == (2, 1)
    # Native hostnames carry no source IP, and the Phase 1 login rule needs one: nothing fires.
    # This is a measured capability gap, not hidden by projecting addresses.
    assert result.known_compromise_coverage.value == 0.0
    assert (result.label_join_coverage.numerator, result.label_join_coverage.denominator) == (1, 2)
    assert result.coverage_over_all_records.value == 0.0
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
    assert approved.known_compromise_coverage.value == 1.0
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
    assert (
        native.known_compromise_coverage.value,
        projected.known_compromise_coverage.value,
    ) == (0.0, 1.0)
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
    """An identical line on another line number is a separate authentication, not a duplicate.
    A red-team record matching both repeats cannot say which one it means: both are ambiguous
    (reviewer's rule, guidance §2.3), and they leave the primary coverage figure."""
    events = list(read_auth(REPEATED.splitlines(), origin=ORIGIN))
    assert len(events) == 7 and len({e.event_id for e in events}) == 7
    association = associate(events, parse_redteam(REDTEAM_LINES.splitlines()))
    assert [association.labels[e.event_id] for e in events].count(public.AMBIGUOUS) == 2
    assert (association.unique, association.ambiguous, association.unmatched) == (0, 1, 0)
    assert association.label_positions == {}
    auth, redteam = _write(tmp_path, auth=REPEATED)
    result = evaluate_lanl(auth, redteam, origin=ORIGIN)
    assert (result.events, result.redteam_events, result.ambiguous_events) == (7, 0, 2)
    assert result.repeated_identical_records == 1
    assert result.duplicate_records_removed == 0
    assert result.redteam_records_ambiguous == 1
    assert result.known_compromise_coverage.value is None  # no uniquely matched event
    assert result.label_join_coverage.value == 0.0


def test_only_confirmed_duplicates_are_removed():
    """The same file and line offered twice is one event; the second copy is removed and counted."""
    events = list(read_auth(AUTH.splitlines(), origin=ORIGIN, project_addresses=True))
    once = public.run_events(events)
    twice = public.run_events(events + events[3:4])
    assert (once.duplicates_removed, twice.duplicates_removed) == (0, 1)
    assert twice.detections == once.detections


# --- reconciliation with the reviewer's adapter specification (guidance §2.2, §2.4) -------------


def test_accounts_of_different_domains_stay_distinct():
    events = list(
        read_auth(
            [
                "1,U7@DOM1,U7@DOM1,C1,C2,NTLM,Network,LogOn,Success",
                "2,U7@DOM2,U7@DOM2,C1,C2,NTLM,Network,LogOn,Success",
            ],
            origin=ORIGIN,
        )
    )
    assert [e.actor.user for e in events] == ["U7@DOM1", "U7@DOM2"]


@pytest.mark.parametrize(
    ("orientation", "activity"),
    [
        ("LogOn", "logon"),
        ("LogOff", "logoff"),
        ("TGS", "tgs"),
        ("TGT", "tgt"),
        ("AuthMap", "authmap"),
        ("?", "unknown"),
    ],
)
def test_only_logon_records_become_logons(orientation, activity):
    (event,) = read_auth(
        [f"1,U7@DOM1,U7@DOM1,C1,C2,NTLM,Network,{orientation},Success"], origin=ORIGIN
    )
    assert event.activity == activity


def test_a_logoff_never_feeds_the_login_rule():
    """Failures then a successful *logoff* must not look like a compromise."""
    lines = [f"{t},U7@DOM1,U7@DOM1,C17,C586,NTLM,Network,LogOn,Failure" for t in (1, 2, 3)]
    lines.append("4,U7@DOM1,U7@DOM1,C17,C586,NTLM,Network,LogOff,Success")
    events = list(read_auth(lines, origin=ORIGIN, project_addresses=True))
    assert public.run_events(events).detections == []
    lines[-1] = lines[-1].replace("LogOff", "LogOn")
    events = list(read_auth(lines, origin=ORIGIN, project_addresses=True))
    assert [d for d, _ in public.run_events(events).detections] == [
        "auth.failed_then_successful_login"
    ]


def test_an_unknown_result_is_kept_as_unknown():
    (event,) = read_auth(["1,U7@DOM1,U7@DOM1,C1,C2,NTLM,Network,LogOn,?"], origin=ORIGIN)
    assert event.status is Status.UNKNOWN


def test_projection_is_one_to_one_and_recorded():
    projection = lanl.AddressProjection()
    hosts = [f"C{i}" for i in range(20000)]
    addresses = [projection.address(h) for h in hosts]
    assert len(set(addresses)) == len(hosts)  # no two hostnames share an address
    assert all(ipaddress.ip_address(a) in PROJECTION_NETWORK for a in addresses)
    assert projection.address("C5") == addresses[5]  # stable within the replay
    again = lanl.AddressProjection()
    assert [again.address(h) for h in hosts] == addresses  # deterministic
    assert again.mapping_sha256() == projection.mapping_sha256()
    # 20,000 hostnames in 2^23 addresses: SHA-256 candidates do collide, and each was resolved.
    assert projection.collisions_resolved > 0
    # A forced collision: the second hostname takes its next candidate.
    forced = lanl.AddressProjection()
    first = forced.address("A")
    forced._taken.add(project_address("B"))
    assert forced.address("B") == project_address("B", 1) != first
    assert forced.collisions_resolved == 1


def test_a_redteam_record_matches_only_logon_events():
    """A ticket request with the same tuple is not a logon candidate (guidance §2.4)."""
    lines = [
        "140,U7@DOM1,U7@DOM1,C17,C586,Kerberos,Network,TGS,Success",
        "140,U7@DOM1,U7@DOM1,C17,C586,NTLM,Network,LogOn,Success",
    ]
    events = list(read_auth(lines, origin=ORIGIN))
    association = associate(events, parse_redteam(REDTEAM_LINES.splitlines()))
    assert [association.labels[e.event_id] for e in events] == [UNKNOWN, REDTEAM]


def test_an_inconsistent_replay_is_refused():
    (event,) = read_auth(["1,U7@DOM1,U7@DOM1,C1,C2,NTLM,Network,LogOn,Success"], origin=ORIGIN)
    (changed,) = read_auth(["1,U7@DOM1,U7@DOM1,C1,C2,NTLM,Network,LogOn,Failure"], origin=ORIGIN)
    assert changed.event_id == event.event_id  # same file and line
    with pytest.raises(public.ReplayConflictError):
        public.run_events([event, changed])


def test_accounting_ordering_and_eligibility_are_disclosed(tmp_path):
    lines = AUTH + "90,U7@DOM1,U7@DOM1,C17,C586,NTLM,Network,LogOff,Success\nnot,a,record\n"
    auth, redteam = _write(tmp_path, auth=lines)
    result = evaluate_lanl(auth, redteam, origin=ORIGIN)
    assert result.record_accounting == {
        "activity:logoff": 1,
        "activity:logon": 5,
        "activity:tgs": 1,
        "skipped:expected 9 fields, found 3": 1,
    }
    assert sum(result.record_accounting.values()) == 8  # every non-empty input line
    assert result.out_of_order_records == 1  # the logoff at 90 arrives after 160
    assert result.detector_eligibility["logon_events"] == 5
    assert result.detector_eligibility["without_source_address"] == 5  # native: no addresses
    p = result.provenance
    assert (p.ordering_policy, p.duplicate_policy, p.detector_state) == (
        public.ORDERING_POLICY,
        public.DUPLICATE_POLICY,
        public.DETECTOR_STATE,
    )
    assert (
        p.projection is None and p.disclosure is None and p.split_boundary == public.SPLIT_BOUNDARY
    )
    assert p.file_bytes["auth.txt"] == len(lines.encode())
    assert p.adapter_version == lanl.ADAPTER_VERSION and len(p.uv_lock_sha256) == 64


def test_projection_provenance_and_disclosure(tmp_path):
    auth, redteam = _write(tmp_path)
    result = evaluate_lanl(
        auth, redteam, origin=ORIGIN, project_addresses=True, projection_approved=True
    )
    p = result.provenance
    assert p.disclosure == public.PROJECTION_DISCLOSURE
    assert p.projection is not None and p.projection.hostnames == 4  # C17, C586, C3, C625
    assert p.projection.version == lanl.PROJECTION_VERSION
    assert len(p.projection.mapping_sha256) == 64


def test_conversion_is_repeatable_and_independent_of_labels(tmp_path):
    """Guidance §2.6 acceptance: identical canonical digests on repeat; labels change nothing."""
    auth, redteam = _write(tmp_path)
    first = evaluate_lanl(auth, redteam, origin=ORIGIN)
    again = evaluate_lanl(auth, redteam, origin=ORIGIN)
    (tmp_path / "empty.txt").write_text("")
    unlabelled = evaluate_lanl(auth, tmp_path / "empty.txt", origin=ORIGIN)
    digests = {r.provenance.canonical_events_sha256 for r in (first, again, unlabelled)}
    assert len(digests) == 1


def test_gzip_input_streams_and_keeps_event_ids(tmp_path):
    auth, redteam = _write(tmp_path)
    (tmp_path / "gz").mkdir()
    packed = tmp_path / "gz" / "auth.txt.gz"
    with gzip.open(packed, "wt", encoding="utf-8") as handle:
        handle.write(AUTH)
    plain = evaluate_lanl(auth, redteam, origin=ORIGIN)
    compressed = evaluate_lanl(packed, redteam, origin=ORIGIN)
    assert compressed.provenance.canonical_events_sha256 == plain.provenance.canonical_events_sha256
    assert compressed.provenance.files["auth.txt.gz"] == public.sha256_file(packed)


def test_no_raw_telemetry_or_identity_in_the_result(tmp_path):
    auth, redteam = _write(tmp_path)
    for project in (False, True):
        result = evaluate_lanl(
            auth, redteam, origin=ORIGIN, project_addresses=project, projection_approved=project
        )
        text = result.model_dump_json()
        for line in AUTH.splitlines():
            assert line not in text
        for identity in ("U7@DOM1", "U22", "C17", "C586", "C625", "10.1"):
            assert identity not in text


# --- Codex final review, M1: each coverage ratio keeps one unit ---------------------------------


def test_coverage_ratios_keep_their_units_and_repeated_tuples_are_reported(tmp_path):
    """Two red-team records name the same tuple, which matches one event. Event coverage counts
    that event once; the record ratios count both records. Before the fix, coverage over all
    records divided cited events (1) by records (3)."""
    repeated = REDTEAM_LINES + REDTEAM_LINES + "999,U9@DOM1,C1,C2\n"
    auth, redteam = _write(tmp_path, redteam=repeated)
    result = evaluate_lanl(
        auth, redteam, origin=ORIGIN, project_addresses=True, projection_approved=True
    )
    assert (result.redteam_records, result.redteam_records_unique) == (3, 2)
    assert (result.redteam_records_unmatched, result.redteam_repeated_tuples) == (1, 1)
    assert result.redteam_events == 1
    events = result.known_compromise_coverage
    assert (events.numerator, events.denominator) == (1, 1)  # events
    join = result.label_join_coverage
    assert (join.numerator, join.denominator) == (2, 3)  # records
    overall = result.coverage_over_all_records
    assert (overall.numerator, overall.denominator) == (2, 3)  # records, not events / records


def test_record_coverage_counts_only_records_whose_event_is_cited(tmp_path):
    auth, redteam = _write(tmp_path, redteam=REDTEAM_LINES + "160,C625$@DOM1,C625,C625\n")
    result = evaluate_lanl(
        auth, redteam, origin=ORIGIN, project_addresses=True, projection_approved=True
    )
    assert (result.redteam_records_unique, result.redteam_events) == (2, 2)
    assert result.redteam_repeated_tuples == 0
    assert (result.known_compromise_coverage.numerator, result.redteam_events) == (1, 2)
    overall = result.coverage_over_all_records
    assert (overall.numerator, overall.denominator) == (1, 2)


# --- Codex final review, M2: resource bounds refuse, never truncate -----------------------------


@pytest.mark.parametrize(
    ("limits", "auth", "redteam", "message"),
    [
        (ResourceLimits(max_input_lines=5), AUTH, REDTEAM_LINES, "max_input_lines=5"),
        (ResourceLimits(max_input_lines=7), "\n" * 8, REDTEAM_LINES, "max_input_lines=7"),
        (ResourceLimits(max_input_bytes=100), AUTH, REDTEAM_LINES, "max_input_bytes=100"),
        (ResourceLimits(max_records=5), AUTH, REDTEAM_LINES, "max_records=5"),
        (ResourceLimits(max_redteam_records=1), AUTH, REDTEAM_LINES * 2, "max_redteam_records=1"),
        (ResourceLimits(max_diagnostics=1), AUTH + "x\ny\n", REDTEAM_LINES, "max_diagnostics=1"),
    ],
)
def test_each_resource_limit_refuses_the_evaluation(tmp_path, limits, auth, redteam, message):
    auth_path, redteam_path = _write(tmp_path, auth=auth, redteam=redteam)
    with pytest.raises(ResourceLimitError, match=f"exceeds {message}; the evaluation is refused"):
        evaluate_lanl(auth_path, redteam_path, origin=ORIGIN, limits=limits)


def test_inputs_at_the_limits_are_accepted_and_the_limits_recorded(tmp_path):
    auth, redteam = _write(tmp_path, auth=AUTH + "x\n")
    limits = ResourceLimits(
        max_input_lines=7,
        max_input_bytes=len((AUTH + "x\n").encode()),
        max_records=6,
        max_redteam_records=1,
        max_diagnostics=1,
    )
    result = evaluate_lanl(auth, redteam, origin=ORIGIN, limits=limits)
    assert (result.events, result.skipped_lines) == (6, 1)
    assert result.provenance.limits == limits
    assert evaluate_lanl(auth, redteam, origin=ORIGIN).provenance.limits == ResourceLimits()


def test_the_byte_limit_counts_decompressed_bytes(tmp_path):
    auth, redteam = _write(tmp_path)
    packed = tmp_path / "auth.txt.gz"
    body = AUTH * 200
    with gzip.open(packed, "wt", encoding="utf-8") as handle:
        handle.write(body)
    limit = len(body.encode()) - 1
    assert packed.stat().st_size < limit  # the compressed file alone would pass
    with pytest.raises(ResourceLimitError, match=f"max_input_bytes={limit}"):
        evaluate_lanl(
            packed,
            redteam,
            origin=ORIGIN,
            limits=ResourceLimits(
                max_input_bytes=limit, max_input_lines=10_000, max_records=10_000
            ),
        )


class _Recording(io.BytesIO):
    """Records the longest single read, to show no line is held whole."""

    longest = 0

    def readline(self, size=-1):
        piece = super().readline(size)
        self.longest = max(self.longest, len(piece))
        return piece


def test_an_oversize_line_is_read_in_bounded_pieces_and_skipped(tmp_path):
    lines = AUTH.splitlines()
    oversize = "1," + "A" * (1 << 20)  # one megabyte without a line break
    body = "\n".join([lines[0], oversize, *lines[1:]]) + "\n"
    handle = _Recording(body.encode())
    read = list(bounded_lines(handle, ResourceLimits()))
    assert handle.longest <= lanl.MAX_LINE_BYTES + 2
    assert len(read) == len(lines) + 1  # physical line numbers are kept
    assert len(read[1].encode()) > lanl.MAX_LINE_BYTES  # the parser refuses it as too long
    auth, redteam = _write(tmp_path, auth=body)
    result = evaluate_lanl(auth, redteam, origin=ORIGIN)
    assert result.events == 6 and result.record_accounting["skipped:line too long"] == 1
    assert result.redteam_events == 1  # the later red-team line still joins its event


def test_crlf_input_converts_as_lf_input_did(tmp_path):
    auth, redteam = _write(tmp_path)
    crlf = tmp_path / "crlf"
    crlf.mkdir()
    (crlf / "auth.txt").write_bytes(AUTH.replace("\n", "\r\n").encode())
    first = evaluate_lanl(auth, redteam, origin=ORIGIN)
    second = evaluate_lanl(crlf / "auth.txt", redteam, origin=ORIGIN)
    assert first.provenance.canonical_events_sha256 == second.provenance.canonical_events_sha256


# --- the archive's own result token (owner-authorised correction, 2026-12-23) -------------------

# Lines in the published archive's exact field format and tokens (written by hand, not LANL data):
# a computer account, ``?`` for absent fields, and ``Fail`` for a failed authentication.
ARCHIVE_FORMAT = """\
1,C101$@DOM1,C101$@DOM1,C988,C988,?,Network,LogOff,Success
2,U66@DOM1,U66@DOM1,C2,C3,NTLM,Network,LogOn,Fail
3,U66@DOM1,U66@DOM1,C2,C3,NTLM,Network,LogOn,Fail
4,U66@DOM1,U66@DOM1,C2,C3,NTLM,Network,LogOn,Fail
5,U66@DOM1,U66@DOM1,C2,C3,NTLM,Network,LogOn,Success
6,ANONYMOUS LOGON@C586,ANONYMOUS LOGON@C586,C1250,C586,NTLM,Network,LogOn,Success
"""


@pytest.mark.parametrize(
    ("token", "status"),
    [
        ("Fail", Status.FAILURE),
        ("Failure", Status.FAILURE),
        ("FAIL", Status.FAILURE),
        ("Success", Status.SUCCESS),
        ("?", Status.UNKNOWN),
    ],
)
def test_fail_and_failure_are_one_failed_status(token, status):
    assert parse_record(f"2,U66@DOM1,U66@DOM1,C2,C3,NTLM,Network,LogOn,{token}").status == status


@pytest.mark.parametrize("token", ["Failed", "Fails", "F", "Error", "0", ""])
def test_other_result_tokens_are_still_refused(token):
    with pytest.raises(LanlRecordError, match="not Success, Fail, Failure or"):
        parse_record(f"2,U66@DOM1,U66@DOM1,C2,C3,NTLM,Network,LogOn,{token}")


def test_archive_format_failures_reach_the_login_rule(tmp_path):
    """Before the correction every ``Fail`` line was skipped, so the login rule never saw one."""
    events = list(read_auth(ARCHIVE_FORMAT.splitlines(), origin=ORIGIN))
    assert [e.status for e in events].count(Status.FAILURE) == 3
    auth, redteam = _write(tmp_path, auth=ARCHIVE_FORMAT, redteam="5,U66@DOM1,C2,C3\n")
    result = evaluate_lanl(auth, redteam, origin=ORIGIN)
    assert result.skipped_lines == 0
    assert not any(k.startswith("skipped:") for k in result.record_accounting)
    projected = evaluate_lanl(
        auth, redteam, origin=ORIGIN, project_addresses=True, projection_approved=True
    )
    assert projected.known_compromise_coverage.value == 1.0
    assert projected.detections == projected.detections_citing_redteam == 1
