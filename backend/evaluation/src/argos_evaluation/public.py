"""Public-dataset evaluation for LANL authentication data (docs/EVALUATION.md §3.5, §5.4).

Nothing is downloaded: this module reads files the owner provides, and tests use small synthetic
files. No public dataset has been acquired or approved for a benchmark yet.

Labels stay here, apart from production ingestion: ``argos_ingestion.lanl`` turns
authentication lines into events and never sees ``redteam.txt``.

**Label association** (implementer's rule, pending reconciliation with the reviewer's): an
authentication record is ``redteam`` when its time, source ``user@domain``, source computer and
destination computer equal those of a red-team record. Every other event is ``unknown``. The
red-team file lists known compromise activity, not all of it, so an unlabelled event is **never**
treated as benign, and no metric here counts a false positive.

**Capability-limited metrics** (§3.5): event-level red-team labels support only recall over
labelled events and counts of detections by what they cite. Precision, incident, grouping,
hypothesis, verdict and response metrics need benign or actor labels the dataset does not have,
and are listed as ``not_applicable`` with the reason.
"""

from __future__ import annotations

import hashlib
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from argos_core.entities import HostDirectory
from argos_core.events import Event
from argos_core.ports import InMemoryAuditLog, InMemoryEventStore
from argos_detection.correlation import Correlator
from argos_detection.detectors import default_detectors
from argos_ingestion import lanl
from argos_investigation.workflow import Investigator
from pydantic import BaseModel, ConfigDict

from argos_evaluation.ratios import Ratio, ratio
from argos_evaluation.schema import MetricStatus

DATASET = "LANL Comprehensive, Multi-Source Cyber-Security Events (auth.txt, redteam.txt)"
REDTEAM, UNKNOWN = "redteam", "unknown"
REDTEAM_FIELDS = 4
PROJECTION_REFUSED = (
    "the private-address projection changes what detectors see; a benchmark may enable it only "
    "with the owner's approval"
)

APPLICABILITY: tuple[MetricStatus, ...] = (
    MetricStatus(metric="red-team event recall (cited by any detection)", status="implemented"),
    MetricStatus(
        metric="detections citing red-team events, and citing only unknown events",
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
        reason="needs a campaign start per compromise; pending the label-association review",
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


class PublicLabelError(ValueError):
    """A red-team label line is malformed."""


def parse_redteam(lines: Iterable[str]) -> list[RedTeamRecord]:
    records = []
    for number, line in enumerate(lines, start=1):
        if not line.strip():
            continue
        if len(line.encode("utf-8")) > lanl.MAX_LINE_BYTES:
            raise PublicLabelError(f"redteam line {number} is too long")
        parts = [p.strip() for p in line.rstrip("\r\n").split(",")]
        if len(parts) != REDTEAM_FIELDS or not all(parts):
            raise PublicLabelError(f"redteam line {number} needs {REDTEAM_FIELDS} fields")
        try:
            seconds = int(parts[0])
        except ValueError as exc:
            raise PublicLabelError(f"redteam line {number}: time is not an integer") from exc
        records.append(RedTeamRecord(seconds, parts[1], parts[2], parts[3]))
    return records


def _key(record: lanl.AuthRecord) -> tuple[int, str | None, str | None, str | None]:
    return (
        record.time,
        record.source_user,
        record.source_computer,
        record.destination_computer,
    )


def associate(events: list[Event], redteam: list[RedTeamRecord]) -> tuple[dict[str, str], int]:
    """Event ID -> ``redteam`` or ``unknown``, and the number of red-team records that match no
    event. The key is re-read from each event's original line, so ingestion carries no label."""
    wanted = {(r.time, r.user, r.source_computer, r.destination_computer) for r in redteam}
    labels: dict[str, str] = {}
    matched: set[tuple[int, str | None, str | None, str | None]] = set()
    for event in events:
        key = _key(lanl.parse_record(event.metadata.original))
        if key in wanted:
            labels[event.event_id] = REDTEAM
            matched.add(key)
        else:
            labels[event.event_id] = UNKNOWN
    return labels, len(wanted - matched)


def run_events(events: list[Event]) -> list[tuple[str, tuple[str, ...]]]:
    """Stream events through the production detectors, correlator and investigator (with the
    normal learning period). Returns (detector ID, cited event IDs) per detection."""
    store = InMemoryEventStore()
    directory = HostDirectory()
    detectors = default_detectors(directory)
    correlator = Correlator()
    investigator = Investigator(events=store, directory=directory, audit=InMemoryAuditLog())
    found: list[tuple[str, tuple[str, ...]]] = []
    for event in sorted(events, key=lambda e: e.time):  # stable: ties keep file order
        if not store.add(event):
            continue
        directory.learn(event)
        for detector in detectors:
            for detection in detector.process(event):
                found.append((detection.detector_id, detection.event_ids))
                result = correlator.add(detection)
                investigator.on_detection(
                    result.incident, detection, created=result.created, now=detection.time
                )
    return found


class PublicProvenance(_Model):
    dataset: str
    files: dict[str, str]  # file name -> sha256
    adapter: str
    adapter_version: str
    origin: datetime
    project_addresses: bool
    label_association: str


class PublicResult(_Model):
    provenance: PublicProvenance
    events: int
    skipped_lines: int
    redteam_records: int
    redteam_records_unmatched: int
    redteam_events: int
    unknown_events: int
    redteam_event_recall: Ratio
    detections: int
    detections_citing_redteam: int
    detections_citing_only_unknown: int  # not false positives: unknown is not benign
    applicability: tuple[MetricStatus, ...]


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def evaluate_lanl(
    auth: Path,
    redteam: Path,
    *,
    origin: datetime,
    max_records: int = 1_000_000,
    project_addresses: bool = False,
    projection_approved: bool = False,
) -> PublicResult:
    """Score the Phase 1 pipeline on LANL-format files. The projection is refused unless the
    caller states that the owner approved it."""
    if project_addresses and not projection_approved:
        raise PermissionError(PROJECTION_REFUSED)
    skipped: list[lanl.Skipped] = []
    with auth.open(encoding="utf-8") as handle:
        events = list(
            lanl.read_auth(
                handle,
                origin=origin,
                file_name=auth.name,
                max_records=max_records,
                project_addresses=project_addresses,
                skipped=skipped,
            )
        )
    with redteam.open(encoding="utf-8") as handle:
        records = parse_redteam(handle)
    labels, unmatched = associate(events, records)
    detections = run_events(events)
    flagged = {REDTEAM}
    cited_redteam = {i for _, ids in detections for i in ids if labels[i] in flagged}
    total_redteam = sum(1 for v in labels.values() if v == REDTEAM)
    citing = sum(1 for _, ids in detections if any(labels[i] == REDTEAM for i in ids))
    return PublicResult(
        provenance=PublicProvenance(
            dataset=DATASET,
            files={auth.name: sha256_file(auth), redteam.name: sha256_file(redteam)},
            adapter="argos_ingestion.lanl",
            adapter_version=lanl.ADAPTER_VERSION,
            origin=origin,
            project_addresses=project_addresses,
            label_association="time, source user@domain, source and destination computer",
        ),
        events=len(events),
        skipped_lines=len(skipped),
        redteam_records=len(records),
        redteam_records_unmatched=unmatched,
        redteam_events=total_redteam,
        unknown_events=len(events) - total_redteam,
        redteam_event_recall=ratio(len(cited_redteam), total_redteam),
        detections=len(detections),
        detections_citing_redteam=citing,
        detections_citing_only_unknown=len(detections) - citing,
        applicability=APPLICABILITY,
    )
