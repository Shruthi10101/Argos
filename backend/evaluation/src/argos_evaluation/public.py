"""Public-dataset evaluation for LANL authentication data (docs/EVALUATION.md §3.5, §5.4).

Nothing is downloaded: this module reads files the owner provides, and tests use small synthetic
files. No public dataset has been acquired or approved for a benchmark yet.

Labels stay here, apart from production ingestion: ``argos_ingestion.lanl`` turns
authentication lines into events and never sees ``redteam.txt``.

**Label association** (the reviewer's rule, implementation guidance §2.3): a red-team record
names time, source ``user@domain``, source computer and destination computer. Candidates are
the events of the logon cohort (``activity == "logon"``) with exactly that tuple. A record with
one candidate labels it ``redteam`` and keeps the record's line number as the event's label
position. A record with several candidates labels them all ``ambiguous``, and they are left out of
the primary coverage figure. A record with none is reported as unmatched. Every other event is
``unknown``, never benign: the red-team file lists known compromise activity, not all of it, so
no metric here counts a false positive. No detection output or later event takes part in the
join. (The reviewer's names: ``known_redteam`` is ``redteam``, ``unlabelled`` is ``unknown``.)

**Modes** (owner decision, 2026-12-22). ``native`` keeps LANL's anonymised hostnames and
invents no address: it is the primary, telemetry-faithful mode. ``private-address-projection``
also gives each hostname a deterministic private address (``lanl.project_address``) so the
existing IP-dependent detectors can run. It is a compatibility experiment, needs the owner's
approval per run, and is reported separately. Each result carries exactly one mode, and no
function here combines results, so native and projected figures are never pooled. A projected
address is private, so it is never evidence of external network origin. Production treats an
address as external only when ``is_public_ip`` holds. As a backstop, a projected run refuses
to produce a result if any hypothesis still passes ``external_source``.

**Repeated records** (owner decision). LANL logs genuine repeated authentications, often as
identical lines. Each line is its own event (its ID comes from file and line), so repeats are
kept and counted (``repeated_identical_records``). Only confirmed duplicates are removed: the
same event ID offered twice with the same content, that is, the same file and line read twice.
Their count is reported as ``duplicate_records_removed``. The same event ID with different
content is an inconsistent replay and is refused. A red-team record whose tuple matches several
events (repeats) makes them ``ambiguous``, as above.

**Resources and provenance** (guidance §2.5, §2.6): input is streamed in bounded reads, gzip
included (``.gz``), so no line is held whole past ``lanl.MAX_LINE_BYTES``. ``ResourceLimits``
bounds physical lines and decompressed bytes per file, accepted events, red-team records and
skipped-line diagnostics. Exceeding any refuses the evaluation with the limit's name, rather than
truncating it, so a partial replay is never reported as a result. Events are replayed once, in a
stable order by (time, line number), through one continuous detector state. Records out of time
order are put in place by that sort and counted, so the reordering is disclosed, not silent. The
provenance records file digests and sizes, versions, the projection's mapping digest, the policies,
the limits, the canonical event digest, and the git, lockfile and Python state. Results hold counts
only, never raw records or identities.

**Capability-limited metrics** (§3.5, guidance §2.3). Each ratio keeps one unit: known-compromise
coverage counts events (uniquely matched red-team events cited by any detection / uniquely matched
red-team events); label-join coverage counts records (uniquely matched records / all records);
coverage over all records counts records (records whose uniquely matched event is cited / all
records). Red-team records repeating an earlier record's tuple stay in every record count and are
reported separately (``redteam_repeated_tuples``), as are counts of detections by what they cite.
Precision, incident, grouping, hypothesis, verdict and response metrics need benign or actor labels
the dataset does not have, and are listed as ``not_applicable`` with the reason.
"""

from __future__ import annotations

import gzip
import hashlib
from collections import Counter
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Final, Literal, Protocol

from argos_core.entities import HostDirectory
from argos_core.events import Event
from argos_core.ports import InMemoryAuditLog, InMemoryEventStore
from argos_detection.correlation import Correlator
from argos_detection.detectors import default_detectors
from argos_ingestion import lanl
from argos_investigation.workflow import Investigator
from pydantic import BaseModel, ConfigDict, Field

from argos_evaluation import provenance as git_provenance
from argos_evaluation.ratios import Ratio, ratio
from argos_evaluation.schema import MetricStatus

DATASET = "LANL Comprehensive, Multi-Source Cyber-Security Events (auth.txt, redteam.txt)"
REDTEAM, AMBIGUOUS, UNKNOWN = "redteam", "ambiguous", "unknown"
REDTEAM_FIELDS = 4
type Mode = Literal["native", "private-address-projection"]
NATIVE: Final = "native"
PROJECTION: Final = "private-address-projection"
ROLES: dict[Mode, str] = {NATIVE: "primary", PROJECTION: "compatibility experiment"}
EXTERNAL_PREDICATE = "external_source"  # the only predicate that asserts external origin
PROJECTION_DISCLOSURE = (
    "synthetic private-address aliases (one per hostname) preserve source identity for "
    "IP-keyed detectors; they carry no network or geographic meaning and are never external"
)
ORDERING_POLICY = "stable sort by (relative time, line number); out-of-order records counted"
DUPLICATE_POLICY = (
    "repeated identical records kept; the same event ID with the same content removed and "
    "counted; with different content refused"
)
DETECTOR_STATE = "one continuous replay; detector state never reset"
SPLIT_BOUNDARY = (
    "none: one chronological evaluation window chosen by the pre-committed label-density rule "
    "(docs/EVALUATION.md section 3.5); no development/evaluation split, because nothing is tuned "
    "on public data and no red-team label falls after day 30"
)
PROJECTION_REFUSED = (
    "the private-address projection changes what detectors see; a benchmark may enable it only "
    "with the owner's approval"
)

APPLICABILITY: tuple[MetricStatus, ...] = (
    MetricStatus(
        metric="known-compromise coverage (uniquely matched red-team events cited)",
        status="implemented",
    ),
    MetricStatus(metric="label-join coverage and coverage over all records", status="implemented"),
    MetricStatus(
        metric="detections citing red-team, ambiguous, or only unknown events",
        status="implemented",
        reason="counts only; unknown is not benign",
    ),
    MetricStatus(
        metric="detection and event precision (§7.1, §7.2)",
        status="not_applicable",
        reason="unlabelled events are unknown, not benign, so no false positive can be counted",
    ),
    MetricStatus(
        metric="behavioural support and actor recall (§7, §7.1)",
        status="not_applicable",
        reason="labels are per event; there are no actor labels or phases",
    ),
    MetricStatus(
        metric="incidents, grouping, look-alikes, hypotheses, verdicts (§7.3-§7.8)",
        status="not_applicable",
        reason="no incident, campaign or benign-explanation labels",
    ),
    MetricStatus(
        metric="response and containment (§7.10, §7.11)",
        status="not_applicable",
        reason="recorded telemetry: no simulator, so no outcome under a response",
    ),
    MetricStatus(
        metric="time to detect (§7.7)",
        status="not_implemented",
        reason="needs a campaign start per compromise; red-team records give none",
    ),
)


class _Model(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


@dataclass(frozen=True)
class RedTeamRecord:
    time: int
    user: str
    source_computer: str
    destination_computer: str
    line: int = 0  # physical line in the red-team file (1-based), the label position


class PublicLabelError(ValueError):
    """A red-team label line is malformed."""


class ProjectionEvidenceError(RuntimeError):
    """A projected run treated a projected (private) address as external origin."""


class ReplayConflictError(ValueError):
    """The same source position (event ID) arrived twice with different content."""


class ResourceLimitError(RuntimeError):
    """Input exceeded a resource limit. The evaluation is refused, never truncated: a partial
    replay must not be reported as a result over the files given."""


class ResourceLimits(_Model):
    """Bounds on one LANL evaluation, recorded in its provenance (guidance §2.5). Each applies
    to the files given; exceeding any refuses the whole evaluation with the limit's name."""

    max_input_lines: int = Field(default=2_000_000, ge=1)  # physical lines, per file
    max_input_bytes: int = Field(default=512 * 2**20, ge=1)  # decompressed bytes, per file
    max_records: int = Field(default=1_000_000, ge=1)  # accepted authentication events
    max_redteam_records: int = Field(default=100_000, ge=1)
    max_diagnostics: int = Field(default=10_000, ge=0)  # skipped-line diagnostics kept


def _refuse(limit: str, value: int) -> ResourceLimitError:
    return ResourceLimitError(f"input exceeds {limit}={value}; the evaluation is refused")


class _LineReader(Protocol):
    def readline(self, size: int = -1, /) -> bytes: ...


def bounded_lines(handle: _LineReader, limits: ResourceLimits) -> Iterator[str]:
    """Physical lines of a binary stream as text, with bounded reads: a line longer than
    ``lanl.MAX_LINE_BYTES`` is read in bounded pieces, its excess discarded, and only its first
    piece passed on (which the parser refuses as too long), so line numbers stay physical and
    no line is ever held whole. Counts lines and (decompressed) bytes against the limits."""
    piece_limit = lanl.MAX_LINE_BYTES + 2  # a longest valid line and its line ending
    total = lines = 0
    while True:
        piece = handle.readline(piece_limit)
        if not piece:
            return
        lines += 1
        if lines > limits.max_input_lines:
            raise _refuse("max_input_lines", limits.max_input_lines)
        total += len(piece)
        first = piece
        while len(piece) == piece_limit and not piece.endswith(b"\n"):  # an oversize line
            piece = handle.readline(piece_limit)
            total += len(piece)
            if total > limits.max_input_bytes:
                raise _refuse("max_input_bytes", limits.max_input_bytes)
        if total > limits.max_input_bytes:
            raise _refuse("max_input_bytes", limits.max_input_bytes)
        if first is not piece:  # truncated: decoded only to be refused as too long
            yield first.decode("utf-8", errors="replace")
            continue
        if first.endswith(b"\r\n"):  # as text mode's newline translation did
            first = first[:-2] + b"\n"
        yield first.decode("utf-8")


class _Diagnostics(list[lanl.Skipped]):
    """Skipped-line diagnostics, refusing the evaluation past ``max_diagnostics``."""

    def __init__(self, limit: int) -> None:
        super().__init__()
        self.limit = limit

    def append(self, item: lanl.Skipped) -> None:
        if len(self) >= self.limit:
            raise _refuse("max_diagnostics", self.limit)
        super().append(item)


def parse_redteam(lines: Iterable[str], *, max_records: int | None = None) -> list[RedTeamRecord]:
    records: list[RedTeamRecord] = []
    for number, line in enumerate(lines, start=1):
        if not line.strip():
            continue
        if max_records is not None and len(records) == max_records:
            raise _refuse("max_redteam_records", max_records)
        if len(line.encode("utf-8")) > lanl.MAX_LINE_BYTES:
            raise PublicLabelError(f"redteam line {number} is too long")
        parts = [p.strip() for p in line.rstrip("\r\n").split(",")]
        if len(parts) != REDTEAM_FIELDS or not all(parts):
            raise PublicLabelError(f"redteam line {number} needs {REDTEAM_FIELDS} fields")
        try:
            seconds = int(parts[0])
        except ValueError as exc:
            raise PublicLabelError(f"redteam line {number}: time is not an integer") from exc
        records.append(RedTeamRecord(seconds, parts[1], parts[2], parts[3], number))
    return records


def _key(record: lanl.AuthRecord) -> tuple[int, str | None, str | None, str | None]:
    return (
        record.time,
        record.source_user,
        record.source_computer,
        record.destination_computer,
    )


@dataclass(frozen=True)
class Association:
    labels: dict[str, str]  # event ID -> redteam | ambiguous | unknown
    label_positions: dict[str, int]  # redteam event ID -> red-team file line that labelled it
    unique: int  # red-team records matching exactly one event
    ambiguous: int  # red-team records matching several events (all of those ambiguous)
    unmatched: int  # red-team records matching no event
    record_events: tuple[str, ...] = ()  # per uniquely matched record (record units), its event
    repeated_tuples: int = 0  # records whose tuple repeats an earlier red-team record's


def associate(events: list[Event], redteam: list[RedTeamRecord]) -> Association:
    """The reviewer's association (module docstring). The tuple is re-read from each event's
    original line, so ingestion carries no label."""
    candidates: dict[tuple[int, str | None, str | None, str | None], list[str]] = {}
    for event in events:
        if event.activity != lanl.LOGON:
            continue
        key = _key(lanl.parse_record(event.metadata.original))
        candidates.setdefault(key, []).append(event.event_id)
    labels = dict.fromkeys((e.event_id for e in events), UNKNOWN)
    positions: dict[str, int] = {}
    unique = ambiguous = unmatched = 0
    record_events: list[str] = []
    seen: set[tuple[int, str, str, str]] = set()
    repeated = 0
    for record in redteam:
        key = (record.time, record.user, record.source_computer, record.destination_computer)
        repeated += key in seen
        seen.add(key)
        found = candidates.get(key, [])
        if len(found) == 1:
            unique += 1
            record_events.append(found[0])
            if labels[found[0]] != AMBIGUOUS:
                labels[found[0]] = REDTEAM
                positions.setdefault(found[0], record.line)
        elif found:
            ambiguous += 1
            for event_id in found:
                labels[event_id] = AMBIGUOUS
                positions.pop(event_id, None)
        else:
            unmatched += 1
    return Association(
        labels, positions, unique, ambiguous, unmatched, tuple(record_events), repeated
    )


def repeated_identical(events: list[Event]) -> int:
    """Events whose original line repeats an earlier event's line exactly (kept, not removed)."""
    seen: set[str] = set()
    repeats = 0
    for event in events:
        if event.metadata.original in seen:
            repeats += 1
        seen.add(event.metadata.original)
    return repeats


@dataclass(frozen=True)
class PipelineRun:
    detections: list[tuple[str, tuple[str, ...]]]  # (detector ID, cited event IDs)
    duplicates_removed: int  # events refused by the store as an already-seen event ID
    external_origin_claims: int  # hypotheses that passed the external-origin predicate


def out_of_order(events: list[Event]) -> int:
    """Events, in file order, earlier than an event before them (the replay sorts them)."""
    latest: datetime | None = None
    late = 0
    for event in events:
        if latest is not None and event.time < latest:
            late += 1
        latest = event.time if latest is None else max(latest, event.time)
    return late


def events_digest(events: list[Event]) -> str:
    """SHA-256 over the canonical events in emission order: equal across repeated conversions."""
    digest = hashlib.sha256()
    for event in events:
        digest.update(event.model_dump_json().encode("utf-8") + b"\n")
    return digest.hexdigest()


def run_events(events: list[Event]) -> PipelineRun:
    """Stream events through the production detectors, correlator and investigator (with the
    normal learning period). A repeated event ID with identical content is a confirmed duplicate
    and is skipped; with different content the replay is refused."""
    store = InMemoryEventStore()
    directory = HostDirectory()
    detectors = default_detectors(directory)
    correlator = Correlator()
    investigator = Investigator(events=store, directory=directory, audit=InMemoryAuditLog())
    found: list[tuple[str, tuple[str, ...]]] = []
    duplicates = 0
    for event in sorted(events, key=lambda e: e.time):  # stable: ties keep file order
        if not store.add(event):
            kept = store.get(event.event_id)
            if kept is not None and kept != event:
                raise ReplayConflictError(
                    "one source position arrived twice with different content"
                )
            duplicates += 1
            continue
        directory.learn(event)
        for detector in detectors:
            for detection in detector.process(event):
                found.append((detection.detector_id, detection.event_ids))
                result = correlator.add(detection)
                investigator.on_detection(
                    result.incident, detection, created=result.created, now=detection.time
                )
    claims = sum(
        1
        for ranked in investigator.hypotheses.values()
        for h in ranked
        for p in h.predicates
        if p.predicate_id == EXTERNAL_PREDICATE and p.passed
    )
    return PipelineRun(found, duplicates, claims)


class ProjectionRecord(_Model):
    version: str
    mapping_sha256: str  # the mapping itself stays outside version control
    hostnames: int
    collisions_resolved: int


class PublicProvenance(_Model):
    dataset: str
    dataset_release: str | None  # as stated by whoever acquired the files; None if not stated
    files: dict[str, str]  # file name -> sha256 of the bytes read (compressed when .gz)
    file_bytes: dict[str, int]
    adapter: str
    adapter_version: str
    origin: datetime  # the synthetic epoch added to LANL's relative seconds
    mode: Mode
    role: str  # primary | compatibility experiment: never pooled with the other mode
    disclosure: str | None  # required wording when addresses are projected
    projection: ProjectionRecord | None
    label_association: str
    split_boundary: str
    ordering_policy: str
    duplicate_policy: str
    detector_state: str
    limits: ResourceLimits
    canonical_events_sha256: str
    git_commit: str
    git_dirty: bool
    uv_lock_sha256: str
    python_version: str


class PublicResult(_Model):
    provenance: PublicProvenance
    events: int
    skipped_lines: int
    record_accounting: dict[str, int]  # every input record: activity:<name> or skipped:<reason>
    detector_eligibility: dict[str, int]  # logon events by what the login rule can use
    out_of_order_records: int
    repeated_identical_records: int  # kept: genuine repeated authentications
    duplicate_records_removed: int  # confirmed duplicates only: the same event ID twice
    redteam_records: int
    redteam_records_unique: int
    redteam_records_ambiguous: int
    redteam_records_unmatched: int
    redteam_repeated_tuples: int  # records repeating an earlier record's tuple (all counted)
    redteam_events: int  # uniquely matched
    ambiguous_events: int
    unknown_events: int
    # Event units: cited uniquely matched events / uniquely matched events.
    known_compromise_coverage: Ratio
    # Record units: uniquely matched records / all red-team records.
    label_join_coverage: Ratio
    # Record units: records whose uniquely matched event is cited / all red-team records.
    coverage_over_all_records: Ratio
    detections: int
    detections_citing_redteam: int
    detections_citing_ambiguous: int  # citing an ambiguous event but no red-team event
    detections_citing_only_unknown: int  # not false positives: unknown is not benign
    external_origin_claims: int  # always 0 in projection mode (a run refuses otherwise)
    applicability: tuple[MetricStatus, ...]


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


@contextmanager
def open_lines(path: Path, limits: ResourceLimits) -> Iterator[Iterator[str]]:
    """Stream a file's lines within ``limits``, decompressing ``.gz`` on the fly (never to
    disk); the byte limit counts decompressed bytes."""
    if path.suffix == ".gz":
        with gzip.open(path, "rb") as handle:
            yield bounded_lines(handle, limits)
    else:
        with path.open("rb") as handle:
            yield bounded_lines(handle, limits)


def _record_name(path: Path) -> str:
    """The file name positions use: the same for ``auth.txt`` and ``auth.txt.gz``, so event IDs
    do not depend on compression."""
    return path.name.removesuffix(".gz")


def evaluate_lanl(
    auth: Path,
    redteam: Path,
    *,
    origin: datetime,
    limits: ResourceLimits | None = None,
    project_addresses: bool = False,
    projection_approved: bool = False,
    dataset_release: str | None = None,
) -> PublicResult:
    """Score the Phase 1 pipeline on LANL-format files, in one mode. The projection is refused
    unless the caller states that the owner approved it, and its result is a separate
    compatibility experiment, never combined with a native result."""
    if project_addresses and not projection_approved:
        raise PermissionError(PROJECTION_REFUSED)
    limits = limits or ResourceLimits()
    mode: Mode = PROJECTION if project_addresses else NATIVE
    skipped = _Diagnostics(limits.max_diagnostics)
    projection = lanl.AddressProjection() if project_addresses else None
    with open_lines(auth, limits) as lines:
        try:
            events = list(
                lanl.read_auth(
                    lines,
                    origin=origin,
                    file_name=_record_name(auth),
                    max_records=limits.max_records,
                    project_addresses=project_addresses,
                    skipped=skipped,
                    projection=projection,
                )
            )
        except lanl.LanlRecordError as exc:  # malformed lines are skipped: only the bound
            raise _refuse("max_records", limits.max_records) from exc
    with open_lines(redteam, limits) as lines:
        records = parse_redteam(lines, max_records=limits.max_redteam_records)
    association = associate(events, records)
    labels = association.labels
    run = run_events(events)
    if mode == PROJECTION and run.external_origin_claims:
        raise ProjectionEvidenceError(
            "a projected address was treated as external origin; the result is refused"
        )
    detections = run.detections
    cited = {i for _, ids in detections for i in ids}
    status = Counter(labels.values())
    cited_redteam = sum(1 for i in cited if labels[i] == REDTEAM)  # event units
    cited_records = sum(1 for i in association.record_events if i in cited)  # record units
    citing = sum(1 for _, ids in detections if any(labels[i] == REDTEAM for i in ids))
    citing_ambiguous = sum(
        1
        for _, ids in detections
        if not any(labels[i] == REDTEAM for i in ids) and any(labels[i] == AMBIGUOUS for i in ids)
    )
    accounting = Counter(f"activity:{e.activity}" for e in events)
    accounting.update(f"skipped:{s.reason}" for s in skipped)
    logons = [e for e in events if e.activity == lanl.LOGON]
    eligibility = {
        "logon_events": len(logons),
        "with_user_and_source_address": sum(
            1 for e in logons if e.actor.user and e.src_endpoint and e.src_endpoint.ip
        ),
        "without_user": sum(1 for e in logons if not e.actor.user),
        "without_source_address": sum(
            1 for e in logons if not (e.src_endpoint and e.src_endpoint.ip)
        ),
        "with_unknown_status": sum(1 for e in logons if e.status.value == "unknown"),
    }
    commit, dirty, _ = git_provenance.git_state()
    return PublicResult(
        provenance=PublicProvenance(
            dataset=DATASET,
            dataset_release=dataset_release,
            files={auth.name: sha256_file(auth), redteam.name: sha256_file(redteam)},
            file_bytes={auth.name: auth.stat().st_size, redteam.name: redteam.stat().st_size},
            adapter="argos_ingestion.lanl",
            adapter_version=lanl.ADAPTER_VERSION,
            origin=origin,
            mode=mode,
            role=ROLES[mode],
            disclosure=PROJECTION_DISCLOSURE if projection is not None else None,
            projection=None
            if projection is None
            else ProjectionRecord(
                version=lanl.PROJECTION_VERSION,
                mapping_sha256=projection.mapping_sha256(),
                hostnames=len(projection),
                collisions_resolved=projection.collisions_resolved,
            ),
            label_association=(
                "exact (time, source user@domain, source computer, destination computer) over "
                "logon events; one candidate: redteam; several: ambiguous; none: unmatched"
            ),
            split_boundary=SPLIT_BOUNDARY,
            ordering_policy=ORDERING_POLICY,
            duplicate_policy=DUPLICATE_POLICY,
            detector_state=DETECTOR_STATE,
            limits=limits,
            canonical_events_sha256=events_digest(events),
            git_commit=commit,
            git_dirty=dirty,
            uv_lock_sha256=git_provenance.lockfile_hash(),
            python_version=git_provenance.python_version(),
        ),
        events=len(events),
        skipped_lines=len(skipped),
        record_accounting=dict(sorted(accounting.items())),
        detector_eligibility=eligibility,
        out_of_order_records=out_of_order(events),
        repeated_identical_records=repeated_identical(events),
        duplicate_records_removed=run.duplicates_removed,
        redteam_records=len(records),
        redteam_records_unique=association.unique,
        redteam_records_ambiguous=association.ambiguous,
        redteam_records_unmatched=association.unmatched,
        redteam_repeated_tuples=association.repeated_tuples,
        redteam_events=status[REDTEAM],
        ambiguous_events=status[AMBIGUOUS],
        unknown_events=status[UNKNOWN],
        known_compromise_coverage=ratio(cited_redteam, status[REDTEAM]),
        label_join_coverage=ratio(association.unique, len(records)),
        coverage_over_all_records=ratio(cited_records, len(records)),
        detections=len(detections),
        detections_citing_redteam=citing,
        detections_citing_ambiguous=citing_ambiguous,
        detections_citing_only_unknown=len(detections) - citing - citing_ambiguous,
        external_origin_claims=run.external_origin_claims,
        applicability=APPLICABILITY,
    )
