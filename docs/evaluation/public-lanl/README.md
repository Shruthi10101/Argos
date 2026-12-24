# Public LANL evaluation (Phase 2)

On a two-hour window of real LANL authentication telemetry, the Phase 1 pipeline detected
**none of the 86 uniquely labelled red-team logons**, in either mode.

- **Native hostnames** (primary): no detections at all. The only detector that applies to
  authentication-only data needs a source IP address, and LANL gives hostnames.
- **Private-address projection** (compatibility experiment): 5 detections, none citing a
  red-team event. They are counted, not scored as true or false positives (see Results).

The cause is a capability gap, not a threshold. The applicable rule needs at least three failed
logons before a success. None of the 86 red-team logons in the window, all successful, has
three failures before it (below). Nothing was tuned.

These are capability-limited measurements on one window holding 93 of the 749 red-team records
(12.4%). They are not precision, not real-world effectiveness, and not representative of the
whole 58 days. Public results are never pooled with synthetic results, and native and projected
results are never pooled with each other (EVALUATION.md §3.5).

## Revisions

| What | Revision |
| --- | --- |
| Synthetic development and held-out baselines | frozen at `efd95eb` |
| LANL adapter correction (`Fail` is a failed authentication; adapter version 3) | `dfe86a5` |
| Published results | `806dd7d`, clean tree |

The correction was authorised by the owner after the first pilot found it. The archive writes
`Fail`, which adapter version 2 refused, so every failed authentication was skipped. The
correction changes only the LANL adapter, which the synthetic baselines do not use. Afterwards,
the production fingerprint was unchanged, the development benchmark compared identical apart
from provenance, and the full backend suite passed (933 passed, 65 expected failures).

## Archive and integrity

[`archive.json`](archive.json). The owner downloaded the files from csr.lanl.gov/data/cyber1
(LANL, CC0 1.0, doi:10.17021/1179829) on 2026-12-23. They are kept outside the repository.
LANL publishes no checksums and no per-file counts.

| | `auth.txt.gz` | `redteam.txt.gz` |
| --- | --- | --- |
| Bytes | 7,626,505,158 | 4,846 |
| SHA-256 | `9c6b0cc2…89bf672` | `60663583…8051669` |
| Integrity | full decompression with gzip's CRC check: ok | `gzip -t`: ok |
| Records | 1,051,430,459 | 749 (715 distinct lines) |
| Decompressed bytes | 73,413,019,178 | 22,986 |
| Time range (s) | 1–5,011,199 (58 days) | 150,885–2,557,047 (days 2–30) |

There are no out-of-order records, every record has 9 fields, the longest line is 120 bytes,
and 468,170,253 records are `LogOn`. The single profiling pass took 4,399 s. Its hourly index is
[`auth-hours.txt`](auth-hours.txt): hour, records and first source line.

## Red-team label qualification (whole archive)

[`label-qualification.json`](label-qualification.json). This uses the evaluation's own
association over every authentication line at a red-team timestamp (185,021 lines): exact time,
`user@domain`, source computer and destination computer, over logon events.

- 731 of 749 records (97.6%) match exactly one event, 4 are ambiguous and 14 match no
  authentication line. Together they label 700 distinct events.
- 34 records repeat an earlier record's tuple.
- **The source versus destination user question is settled for this archive.** On every
  matched row the two accounts are identical, so the source-account join, the destination-account
  join and joins over any orientation all give the same 731 / 4 / 14.
- All 739 matched rows are NTLM network logons from 4 source computers (735 `Success`, 4 `Fail`),
  by 104 accounts against 301 destination computers.
- The labels fall on 18 days, unevenly: day 9 holds 273 and day 13 holds 209.

## Resource pilots

[`resource-runs.json`](resource-runs.json) lists every measurement. Each run is one process on
an Apple M1 with 16 GiB. Pilots take the first N records of the archive, which contain no
red-team records. The published runs, at `806dd7d`:

| Records | Mode | Seconds | Events/s | Peak RSS (GiB) |
| ---: | --- | ---: | ---: | ---: |
| 10,000 | native | 0.357 | 27,990 | 0.073 |
| 10,000 | projection | 0.412 | 24,282 | 0.074 |
| 100,000 | native | 3.733 | 26,791 | 0.419 |
| 100,000 | projection | 4.231 | 23,634 | 0.423 |
| 1,000,000 | native | 47.325 | 21,130 | 3.561 |
| 1,000,000 | projection | 54.480 | 18,355 | 3.580 |

- Memory grows roughly linearly: about 3.5 GiB per further million events (from 100,000 to
  1,000,000 records, clean runs). The replay keeps every event in memory.
- An earlier pilot set ran while the archive scan occupied another core. Its throughput was
  lower (5,483–13,263 events/s) and its peak RSS was 0.068–3.258 GiB. Those runs are listed,
  not used.
- The record budget, **1,750,000**, was fixed from the first pilot set before the window was
  chosen, and recorded in `3d75458`. That set's slope (about 3.2 GiB per million) predicted about
  5.6 GiB at the budget; the clean slope predicts about 6.2 GiB. Both are under the 8 GiB limit. Every limit in a run is set to the subset's own size, so a larger input would be
  refused, not truncated.

## Evaluation window

[`window.json`](window.json), [`window-subset.json`](window-subset.json). The rule was committed
in `3d75458` before any detector ran on the window. It reads only the hourly index and the
red-team times:

- candidates are runs of consecutive whole hours within the record budget;
- the window is the candidate holding the most red-team records; ties go to fewer records, then
  the earliest.

It chose **hours 212–213** (seconds 763,200–770,399; day 9, 20:00–22:00 from the epoch):
1,279,762 records from source lines 149,913,524–151,193,285, and 93 red-team records. The
selection is informed by labels and by nothing else. It favours a dense stretch of the red-team
campaign and is not a random sample of time. The detector state starts empty at the window
start; the applicable rule needs no learning period.

## Results

[`native/result.json`](native/result.json), [`projection/result.json`](projection/result.json).

The `provenance.split_boundary` field in these recorded results (and in `pilots/`) was written
before the methodology was approved and still reads "not set … the reviewer proposes days 1-33
development, 34-58 evaluation". That proposal was not adopted: the evaluation uses one
chronological window and no split (§3.5 of [EVALUATION.md](../../EVALUATION.md)). The recorded
files are kept unchanged as the Phase 2 record; runs from Phase 3 on write the approved wording.

| | Native (primary) | Projection (experiment) |
| --- | ---: | ---: |
| Events (all records accepted; none skipped) | 1,279,762 | 1,279,762 |
| Logon events | 553,184 | 553,184 |
| Logon events with user and source address | 0 | 553,184 |
| Red-team records: unique / ambiguous / unmatched | 86 / 0 / 7 | 86 / 0 / 7 |
| Label-join coverage (records) | 86/93 = 0.925 | 86/93 = 0.925 |
| Known-compromise coverage (events) | 0/86 = 0.000 | 0/86 = 0.000 |
| Coverage over all red-team records (records) | 0/93 = 0.000 | 0/93 = 0.000 |
| Detections | 0 | 5 |
| Detections citing red-team / ambiguous / only unknown | 0 / 0 / 0 | 0 / 0 / 5 |
| External-origin claims | 0 | 0 |

- Other activities kept as their own kind: 570,704 logoffs, 104,631 TGS and 41,364 TGT records,
  9,848 AuthMap records, and 31 screen lock and unlock records.
- The projection gave 9,120 hostnames distinct private addresses, with 5 collisions resolved,
  mapping digest `90ca475b…143730d14`.
- **The 5 projected detections cannot be classified as true or false positives.** Each cites only
  events without a red-team label, and such events are `unknown`, not benign: the dataset has no
  benign labels, so it cannot say whether these detections are right or wrong. They are counted,
  not scored.
- No interval is reported. The 86 events come from one campaign through 4 source computers, so
  they are not independent units.
- Precision, incident, grouping, hypothesis, verdict and response metrics are `not_applicable`.
  The dataset has no benign or actor labels; the reasons are in each result's `applicability`.

**Why coverage is zero.** `backend/scripts/lanl_rule_precondition.py` reads only the window's
telemetry and labels ([`rule-precondition.json`](rule-precondition.json)):

- all 86 red-team logons in the window are successful;
- none has at least 3 failed logons with the same account, source and destination in the
  15 minutes before it;
- the window holds 1,660 failed logons in all.

The login rule needs that precondition, and no other Phase 1 detector consumes authentication
records. These red-team logons are credential use without repeated failures beforehand.
Detecting them needs a different rule, which is later-phase detection work.

**Determinism.** Each mode ran at `3d75458`, `505d087` and `806dd7d` with identical results apart
from provenance, including the canonical event digest.

## Reproduce

From `backend/`, with `UV_PROJECT_ENVIRONMENT` set as in the README and the two archives in
`RAW` (outside the repository). `OUT` is a working directory, also outside it.

```bash
export PYTHON_DOTENV_DISABLED=1 OPENAI_API_KEY=
shasum -a 256 $RAW/auth.txt.gz $RAW/redteam.txt.gz   # compare with archive.json
scripts/lanl_profile_auth.sh $RAW $OUT                # one pass, about 73 minutes here
uv run python scripts/lanl_qualify_labels.py $OUT/auth-at-redteam-times.txt $OUT/redteam.txt \
  $OUT/label-qualification.json
uv run python scripts/lanl_select_window.py $OUT/auth-hours.txt $OUT/redteam.txt \
  --budget 1750000 --out $OUT/window.json             # hours 212-213
uv run python scripts/lanl_public_eval.py subset --auth $RAW/auth.txt.gz \
  --redteam $RAW/redteam.txt.gz --from-time 763200 --to-time 770400 --out $OUT/window
uv run python scripts/lanl_public_eval.py run --subset $OUT/window --mode native \
  --out $OUT/native
uv run python scripts/lanl_public_eval.py run --subset $OUT/window --mode projection \
  --out $OUT/projection                               # owner-approved experiment
uv run python scripts/lanl_rule_precondition.py $OUT/window
```

- Pilots: `subset --first-records 10000` (or `100000`, `1000000`), then `run`.
- The subset digests in `window-subset.json` and the canonical event digest in each result
  confirm the same input.
- Timings and memory differ by machine and are never compared across machines.

## Limitations

- **One window.** It holds 93 of 749 red-team records (12.4%), chosen for label density. Other
  days, other campaign phases and quiet periods are not measured.
- **Known compromise only.** The red-team file lists some compromise activity, not all of it.
  Unlabelled events are unknown, so nothing here measures false positives or precision.
- **Authentication only.** Only the login rule applies. The process, flow and DNS files were not
  downloaded or used, and the other detectors need network or IDS telemetry.
- **Native mode cannot fire the login rule** (no source IP). The projection invents private
  addresses to show what the rule does when it can run; it is a compatibility experiment.
- **Scale.** The replay holds every event in memory, about 3.5 GiB per million events here. The
  whole corpus was profiled but not replayed; that needs streaming state, which is not built.
- **Memory measurement.** Peak RSS is `ru_maxrss`, which on macOS excludes compressed memory.
  For the same window it varied between runs, 3.095–4.049 GiB. The highest value seen, 4.049 GiB,
  is the one compared with the 8 GiB budget.
- **Timings** are local (Apple M1, 16 GiB) and from single runs per commit.
- **Labels without telemetry.** 14 red-team records (7 in the window) have no matching
  authentication line in the archive.
- **Synthetic epoch.** Times are placed at 2026-01-01T00:00Z plus LANL's seconds. No detector
  uses time of day.
