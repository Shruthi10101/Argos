# Argos evaluation specification

**Status:** Phase 2. Provisionally approved by the owner (2026-12-22) with the corrections in the
changelog. Independent review of the methodology and the first implementation milestone is still
pending, so every result produced under it is **provisional**. After that review this document is
**frozen**. Later changes go in the changelog (§14) with a reason,
and a change made after held-out results are exposed is reported as post-exposure (§3.3).

This document defines what the Phase 2 harness measures, on which data, and how. It does not
report any results. Every number Argos publishes about detection or investigation quality must come
from a harness run that follows this document. The run records its provenance (§10).

Related: [ARCHITECTURE.md](ARCHITECTURE.md) §11 and [ROADMAP.md](ROADMAP.md), Phase 2.

---

## 1. Principles

1. **Measure before changing.** Phase 2 adds measurement only. Detector, correlation, hypothesis,
   response and verification behaviour stays exactly as merged in `6da7126`. Baselines are taken on
   that behaviour.
2. **Ground truth stays out of the system under test.** Only the evaluation package and the
   simulator read labels (§4).
3. **Held-out data is spent once.** It is authored independently, sealed before use, and
   consumed when its results are exposed (§3.3).
4. **Counts before rates.** Every rate is reported with its numerator and denominator. An
   undefined rate is reported as undefined, never as 0 or 1 (§8.3).
5. **Seeds are not generalisation.** Seed-to-seed variation within one variant is reported as seed
   variability. Generalisation claims need held-out *variants* (§3.2).
6. **Measure only what the labels support.** Public datasets are scored only on the capabilities
   their labels and telemetry can support (§3.5).
7. **Offline and free.** No paid API calls, cloud resources or live LLM evaluation. The harness
   has no live mode in Phase 2 (§9.6).

---

## 2. Terms

| Term | Meaning |
| --- | --- |
| **Family** | A kind of behaviour, malicious or benign look-alike, e.g. credential brute force with follow-on activity |
| **Variant** | One scenario specification (YAML) of a family: entities, parameters, timing, background mix |
| **Seed** | The random seed of one simulation of a variant |
| **Run** | One simulation of one variant with one seed, plus any scripted response paths (§7.11) |
| **Actor** | One scripted behaviour instance inside a run. Background actors are named `bg-*`; scripted actors `actor-<n>` |
| **Malicious actor** | A scripted actor whose label is `malicious: true` |
| **Look-alike actor** | A scripted actor whose label is `malicious: false`, designed to resemble a malicious family |
| **Detection window** | The scripted run before any response action: events from `run_script()` only |
| **Verification window** | The simulated period one `verify` call advances through |
| **Case** | One PR #2 fixture: a log text with an expected technique set |
| **Split** | `development`, `held-out` or `public`. Results from different splits are never pooled |

---

## 3. Data sources and splits

### 3.1 Synthetic scenario library

The simulator (`services/ingestion`) generates events and per-event ground truth. Families for
Phase 2:

| Family | Kind | Phase 1 detector coverage | Notes |
| --- | --- | --- | --- |
| `credential_brute_force` | malicious | `auth.failed_then_successful_login`; follow-on via `net.first_seen_destination_after_login`, `net.beacon_periodicity` | Brute force, login, discovery and C2. This is the existing `brute_force_c2` actor |
| `c2_beaconing` | malicious | `net.beacon_periodicity` | Periodic connections from a host with no preceding brute force. New actor type |
| `insider_exfiltration` | malicious | **none** | File reads, downloads and a removable-media transfer. New actor type. Expected recall is near 0; it is measured anyway so the gap is visible |
| `admin_typo` | look-alike for brute force | same as brute force | Existing actor |
| `software_updater` | look-alike for beaconing | same as beaconing | Periodic check-ins to a vendor host. New actor type |
| `payroll_export` | look-alike for insider | none | A finance user's routine export. New actor type |
| `background_only` | benign | all | No scripted actor. Measures background false positives |
| `benign_auth_failure` | look-alike for brute force | same as brute force | A service account retrying a stale password (`service_retry`), with or without a final success. Added in Step 2.2 |
| `mixed_activity` | malicious and benign together | as for its actors | Several actors in one run, including unrelated malicious incidents. Added in Step 2.2 |
| `delayed_delivery` | malicious and benign | as for its actors | Events delivered late and out of order (`delivery` in the spec). Added in Step 2.2 |

New actor types are written in Step 2.2 against the frozen simulator interfaces. They add no
detector or hypothesis logic. Implemented: `c2_beacon`, `insider_exfil`, `software_updater`,
`payroll_export` and `service_retry`, plus optional delayed delivery: each event is delayed with
probability `delay_probability` by up to `max_delay_seconds`, and a batch is delivered in delivery
order, while event timestamps are unchanged. Specs without `delivery` simulate exactly as before.

### 3.2 Development split

- Authored by the implementer in Step 2.2. Includes the three existing bundled scenarios.
- **At least 3 variants per family.** Variants differ in parameters (attempt counts, intervals,
  jitter, timing offsets), entities and background mix, not only in seed.
- **Seeds 1–20 for every variant.**
- **Step 2.2 library:** 30 variants in the 10 families above, 3 per family, over three
  environments (the bundled one; a larger, busier one; a small, quiet one). The 27 new specs and
  every label file live in `backend/evaluation/data/development/`; the bundled directory, which
  the API lists, still holds only the three original scenarios.
- Development data may be inspected freely and used for debugging. Phase 2 does **not** tune on
  it, because Phase 2 changes no detection behaviour. Tuning in later phases uses only this split.
- The PR #2 fixtures (§3.4) belong to this split.

### 3.3 Held-out split

- **Authored by Codex** after gate A, once this specification and the development specs are frozen.
  The implementer does not see the held-out specs before they are sealed.
- **Format:** the same scenario YAML, using only actor types the frozen simulator supports. If
  Codex needs a new actor type, it is implemented and reviewed as simulator code (no detection
  logic) before sealing, and the request is recorded in the changelog.
- **Independence constraints**, enforced by tests where marked ✓:
  - ✓ No held-out variant is structurally identical to a development variant: its normalised
    specification, without identifiers, titles and seeds, must differ.
  - ✓ The hostnames, user names and external IPs of held-out variants are disjoint from the
    development split's. This covers background inventory and actor parameters alike.
  - ✓ Held-out seeds are drawn from a range disjoint from development seeds (10001 and above).
  - Codex records in the manifest what each variant changes relative to the development families,
    so the report can say what kind of shift was tested.
- **Sealing:** the held-out manifest lists every spec file with its SHA-256, the seeds, and a
  manifest hash. It is committed before any harness run on it. ✓ A test fails if a sealed spec or
  the manifest hash changes. The only allowed edits are labelling-error fixes, each recorded in
  the changelog with before and after hashes.
- **Execution:** only at gate C, with `--phase-gate`. The output records the flag.
- **Exposure and consumption:** when held-out results are first shown to anyone, the manifest's
  `status` changes from `sealed` to `exposed`, with the date and the commit of the run.
  - From then on the set is **consumed for model selection**. Results on it after any detection or
    investigation change are labelled `post-exposure` and are not evidence of generalisation.
  - A claim needing an unbiased estimate after that requires a fresh, independently authored final
    test set, sealed in the same way.
- No threshold, weight or prior is ever chosen to optimise a held-out result.
- **Implemented safeguards** (`argos_evaluation.heldout`; no held-out data exists yet):
  - *Dataset identity:* SHA-256 over the canonical split, seeds and variant references with
    their hashes, excluding `status`. Every result records it (`provenance.dataset_identity`).
  - *Exposure history:* `data/exposure/<split>.jsonl`, separate from the manifest and
    append-only. Each entry names the identity, date, commit, command and the SHA-256 of the
    canonical result it produced, and chains the previous line's SHA-256, so an edit or
    deletion of an earlier entry is refused.
  - *Exposure receipt and retained results:* the chain cannot see a change to the last entry
    or its removal. Each gate run therefore also writes the result's canonical JSON to
    `data/exposure/results/<split>/<sha256>.json` and a receipt,
    `data/exposure/<split>.receipt.json`. The receipt records the dataset identity, entry
    count, SHA-256 of the last line, evaluated revision and result digest. The journal,
    receipt and retained result are committed together after the run. Verification reads the
    receipt **as committed at the revision under check** (never the working copy) and refuses:
    - a journal that differs from its committed copy;
    - a count, last-line digest, identity, revision or result digest that differs from the
      receipt (a changed final entry, truncation or extension);
    - a missing, unsafe or altered retained result for any entry;
    - a journal without a committed receipt, or a committed journal that has been emptied.

    The receipt is as trustworthy as the reviewed commit history that holds it.
  - *Split integrity:* the ✓ checks above, plus no variant ID or file shared across splits.
    Structural identity compares specs with identifiers, titles, descriptions and seeds removed
    and every hostname, user name and IP replaced by a positional placeholder.
  - *Sealing:* `argos manifest seal --split held-out` moves an open manifest to `sealed` only
    after hashes, variants and integrity check out; sealed and exposed manifests are never
    refreshed.
  - *Gate execution:* a held-out run needs `--phase-gate`, a sealed or exposed manifest whose
    files are committed and unmodified, status and verified history in agreement, and a
    passing integrity check, all before any simulation. The run records its exposure (above).
    The next run is refused until the exposure record is committed and the manifest is marked
    `exposed` (`argos_evaluation.heldout.mark_exposed`, which also verifies the committed
    receipt). Later results carry `prior_exposures` > 0 and are post-exposure.
  - *Frozen inputs:* manifest, label and spec paths must be relative, normalised (no `.`, `..`,
    `//`, backslash or trailing `/`) and inside the data directory, with no symbolic link on
    the way. Before any simulation, and again after it and before the exposure is recorded,
    the run checks, through a strict view of git, that HEAD is the frozen revision and the tree
    is clean. It also checks that every sealed input (manifest, labels, specs, bundled specs
    included) is a regular file committed at that revision with identical bytes, so a file
    hidden from `git status` (for example by `--assume-unchanged`) is still caught. Any git
    failure (git missing, an unknown revision, a failed command) refuses the run.
  - *Sealed seed set and frozen revision:* a held-out run uses exactly the sealed seed set. A
    `--seeds` override that differs from it (a subset, a superset or other seeds) is refused,
    and so is a manifest object that differs from the committed one. The run also needs
    `--frozen-revision SHA`, the full 40-character commit approved for the gate. That commit
    must be checked out with a clean working tree, so the evaluated code is exactly the frozen
    code. `--timings` is refused on held-out data, because timing runs would be unrecorded
    executions. Every refusal happens before any simulation and before any exposure is
    recorded (`backend/tests/evaluation/test_heldout_safeguards.py`).

### 3.4 PR #2 fixtures (development, technique mapping)

- **Source:** `origin/upgrade/detection-benchmark` at `3fad28b`,
  `backend/benchmarks/detection_cases.json`: 22 cases. Three reference `sample-data` files and 19
  inline texts.
- **Preservation:** the case file and the three sample files are copied byte for byte into the
  evaluation package. Their SHA-256 hashes are recorded and checked by a test. Labels (expected
  technique sets) are **not edited**.
- **Why a transformation is needed:** the Phase 1 normaliser requires a leading
  `YYYY-MM-DD HH:MM:SS` timestamp. 19 of the 22 cases have none, so each of their lines is
  skipped.
  - Checked on `6da7126` with `normalize_text` on each case: the 3 sample-data cases parse 6 lines each; the other 19 parse 0
    lines.
- **Transformation `synthetic-timestamp-v1`:** each line without a leading timestamp gets
  `2026-01-01 00:00:00` plus *k* seconds, where *k* is the line's zero-based index within its case.
  Lines that already start with a timestamp are unchanged. The transformation never alters the
  rest of the line. Empty lines carry nothing to parse and stay empty (they still count towards
  *k*).
- **Implementation:** `backend/evaluation/data/fixtures/pr2/` holds the copies;
  `argos_evaluation.fixtures` checks their hashes before reading and runs `argos fixtures`. The
  system under test is the Phase 1 batch pipeline (`argos_api.analyze.run_batch`), not the v1
  keyword mapper PR #2 measured, so PR #2's numbers are not comparable.
- **Reporting:** every technique-mapping result is reported twice, for the *original* and the
  *transformed* input, and labelled as such. The report must state:
  > Synthetic timestamps make these cases parseable. They cannot validate temporal detection
  > quality: spacing, ordering windows and periodicity in these cases are artefacts of the
  > transformation.
- **Label semantics:** the labels are the technique sets PR #2 expected from the v1 keyword
  mapper's view of each text. Several techniques (T1003.008, T1005, T1052, T1041) have no Phase 1
  detector, and several cases fall below Phase 1 thresholds. Misses are reported as misses.

### 3.5 Public dataset

- **Selection:** in Step 2.4 the implementer researches OTRF Security-Datasets, Splunk
  attack_data, the LANL multi-source corpus and CIC-IDS, using authoritative documentation only.
  - The comparison covers licence, size, available labels, schema compatibility, evaluation
    suitability and reproducibility.
  - The note recommends the most suitable dataset. **Nothing is downloaded until the owner
    approves.**
- **Adapter:** the approved dataset is read by one adapter in `services/ingestion` that emits
  canonical `Event`s. Labels go to a separate label file. The dataset version, file hashes and the
  adapter's transformations are recorded.
- **Split:** by time. The earlier period is development, the later is held-out, with a boundary
  fixed before any run.
  - Genuine repeated records are kept: an authentication logged twice is two events, even when
    the lines are identical. Only confirmed duplicates are removed, meaning the same source
    record (same file and line) read twice. Their count is reported. Records with identical
    content on both sides of the boundary are disclosed as an overlap count, not removed
    (owner decision, 2026-12-22).
  - Entity overlap across the boundary is unavoidable over time and is reported as a count of
    shared entities.
- **Capability-limited scoring:** a metric is computed only if the dataset's labels and telemetry
  can support it. The vetting note lists the applicable metrics per §7 section.
  - For example, flow-only data cannot score login detection. Data without incident-level labels
    cannot score incident grouping.
  - Metrics that don't apply are reported as `not_applicable` with the reason.
- Public results are never averaged with synthetic results.
- **LANL authentication adapter (run on the real archive, 2026-12-23; results in
  [evaluation/public-lanl](evaluation/public-lanl/README.md)):** `argos_ingestion.lanl`
  streams `auth.txt` records into canonical authentication events. Its field mapping, label
  association, provenance and resource controls are reconciled with the independent reviewer's
  adapter specification (implementation guidance §2.2–§2.6). The deliberate differences, and
  their reasons, are listed last.
  - **Mapping:**
    - `actor.user` is the complete domain-qualified destination account.
    - `activity` is `logon` only for orientation `LogOn`. Logoffs and Kerberos ticket records
      keep their own activity, so they never enter the logon cohort or the login rule.
    - `Fail` (the token the published archive uses) and `Failure` are both a failed
      authentication; `Success` is a success; a `?` result is `unknown`. Any other result,
      and other malformed records, are refused with a counted reason.
    - *Correction, adapter version 3 (owner-authorised, 2026-12-23).* Versions 1–2 accepted
      only `Failure`, but the published archive writes `Fail`, so every failed authentication
      was skipped. Found on the first real-data pilot. The public LANL benchmark uses the
      corrected revision. The synthetic development baseline and the independent held-out
      baseline stay frozen at their original revision (`efd95eb`): the correction touches
      only the LANL adapter, which neither uses, and their outputs were rechecked unchanged.
    - The source account, authentication type and logon type stay in `metadata.original`.
  - **Two modes, never pooled** (owner decision, 2026-12-22).
    - `native` is the primary, telemetry-faithful mode: computers stay native hostnames and
      no address is invented.
    - `private-address-projection` is a separately reported compatibility experiment for the
      existing IP-dependent detectors. Each computer gets a deterministic private address
      (`10.128.0.0/9`, SHA-256 of the hostname). The evaluation refuses this mode unless the
      caller records the owner's approval.
    - Each result's provenance names its `mode` and `role` (`primary` or `compatibility
      experiment`). No function combines results across modes.
  - **Projected addresses are never evidence of external network origin.** They are private,
    and production treats an address as external only when `is_public_ip` holds. A projected
    run refuses to produce a result if any hypothesis passes `external_source`, and every
    result reports `external_origin_claims`.
  - **Repeated records are preserved** (owner decision, 2026-12-22). Each line is its own event,
    so identical repeated authentications are kept and counted (`repeated_identical_records`).
    Only confirmed duplicates (the same event ID offered twice with the same content) are
    removed and counted (`duplicate_records_removed`). A red-team record whose tuple matches
    several repeats makes them `ambiguous` (below), and `redteam_records_ambiguous` discloses
    this.
  - **Label association** is the reviewer's exact tuple join: time, source `user@domain`,
    source computer, destination computer.
    - It runs over logon events, and only red-team records take part: no detection output and no
      later event.
    - One candidate makes the event `redteam`, with the label's line number kept. Several
      candidates make them all `ambiguous`. None is reported as unmatched.
    - Red-team labels are read only by `argos_evaluation.public`, never by ingestion. Events
      without a red-team match are `unknown`, never benign.
  - **Applicable metrics:**
    - known-compromise coverage (event units): uniquely matched red-team events cited by any
      detection / uniquely matched red-team events;
    - label-join coverage (record units): uniquely matched records / all records;
    - coverage over all red-team records (record units): records whose uniquely matched event
      is cited / all records;
    - red-team records that repeat an earlier record's tuple (`redteam_repeated_tuples`). They
      stay in every record count and are reported separately, because several records can
      name one event;
    - counts of detections citing red-team, ambiguous, or only unknown events.
    - Precision and every incident, grouping, hypothesis, verdict and response metric are
      `not_applicable` (no benign or actor labels; recorded telemetry has no simulator).
  - **Resources and provenance:**
    - Input is streamed in bounded reads, gzip included, and never decompressed to disk. A
      line longer than the adapter's limit is read in bounded pieces and skipped, never held
      whole.
    - `ResourceLimits` bounds physical lines and decompressed bytes per file, accepted
      events, red-team records and skipped-line diagnostics. Exceeding any refuses the
      evaluation with the limit's name rather than truncating it, so no partial replay can
      pass as a result. The limits are recorded in the provenance.
    - The replay is one continuous detector state, in a stable order by (time, line number).
      Out-of-order records are counted.
    - Every input record is accounted for, by activity or by skip reason. Detector eligibility
      is reported.
    - The same event ID with different content is refused as an inconsistent replay.
    - The provenance records:
      - file digests and sizes, the dataset release as stated, adapter and projection versions;
      - the projection's mapping digest, collision count and required disclosure wording;
      - the synthetic epoch, the ordering, duplicate and detector-state policies, and the split
        boundary;
      - the canonical event digest, and the git, lockfile and Python state.
    - Results hold counts only: no raw records, hostnames or accounts.
  - Measured on synthetic files (`backend/tests/evaluation/test_public_lanl.py`): the Phase 1
    login rule requires a source IP, so in native mode it never fires (known-compromise coverage
    0.0 on the fixture), and with the projection it does (1.0). The native result is the primary
    figure. The gap is a capability finding, not something the projection repairs.
  - Measured on the real archive (adapter version 3, `806dd7d`): one two-hour window, 1,279,762
    records, 86 uniquely labelled red-team logons. Known-compromise coverage is 0/86 in both
    modes. Native has no detections; projection has 5, none citing a red-team event. None of the
    86 logons has the three failures the login rule needs, so this is a capability finding.
  - **Differences from the reviewer's specification, deliberately kept:**
    - *Primary mode.* The reviewer recommended the projection as the primary mode. The owner
      chose native hostnames as primary, with the projection as a separately reported
      experiment (decision of 2026-12-22).
    - *`device.hostname`.* Left unset. Production's `HostDirectory` binds an event's private
      source IP to its device host. With projected addresses, naming the destination computer
      there would bind the source computer's address to the wrong host.
    - *Projection uniqueness.* One-to-one, as required. Collisions are resolved by probing the
      next SHA-256 candidate, so the mapping is fixed for one whole-file replay. Replay the
      whole file once, so every period shares it.
    - *Bounded subset and split boundary.* One chronological evaluation window, not a
      development / evaluation split. The window holds the most red-team records among
      whole-hour windows within a record budget set from measured memory. The rule was committed
      before any detector ran on it and reads no detector output. The reviewer's days 1–33 /
      34–58 split is not used: every red-team record falls in days 2–30, so days 34–58 hold no
      labels. Nothing is tuned on public data, so no development portion is needed.
    - *Red-team user field.* Joined against the authentication source `user@domain`, as the
      reviewer's tuple says. Checked on the archive: on every matched row the source and
      destination accounts are identical, so either join gives the same associations
      (731 unique, 4 ambiguous, 14 unmatched of 749).

---

## 4. Leakage safeguards

| Risk | Control | Enforcement |
| --- | --- | --- |
| Detection or investigation code reads labels | Labels live only in the simulator's label map and under `backend/evaluation/` | Existing AST import test, extended: guarded packages (`argos_core`, `argos_detection`, `argos_investigation`) may not import `argos_ingestion`, `argos_api`, `argos_evaluation`, `evaluation` or `benchmarks` |
| Label files opened at run time | Runtime guard | New test: run the full pipeline on a development run under a Python audit hook (`sys.addaudithook`) that fails on any `open` of a path under `backend/evaluation/`. The pipeline must complete |
| Code branches on scenario or dataset identifiers | Identifier grep | Existing test, extended: the forbidden list is **derived** from every manifest (family names, variant IDs, bundled scenario IDs, dataset IDs) instead of being hard-coded |
| Guarded code references evaluation paths | String grep | New test: no string constant in guarded code mentions `evaluation/`, `labels`, `manifest` or `held-out` |
| Held-out specs leak into development | Sealing, hashes, authorship | Tests in §3.3. Held-out specs live in `backend/evaluation/scenarios/held-out/`, never in the bundled scenario directory the API and UI list |
| Related variants leak across splits | Structural and entity disjointness | Tests in §3.3 |
| Repeated public records across the time boundary | Overlap disclosed; only confirmed duplicates (same source record) removed; genuine repeats kept | Adapter and evaluation counts (§3.5) |
| Seeds mistaken for generalisation | Reporting rule | Per-variant breakdown. Seed variability is labelled as such (§8.2) |
| Tuning on held-out | Process | Held-out runs only at gates; exposure marks the set consumed (§3.3) |

---

## 5. Ground truth and label formats

### 5.1 Event labels (simulator)

The simulator emits `GroundTruthLabel(actor, malicious, phase)` per event ID, kept outside the
`Event`.

- **Outcome fields (Step 2.2):**
  - `outcome`: `success` | `failure` | `blocked`, as the environment resolved the intent;
  - `outcome_reason`: why it did not succeed: `invalid_password`, `account_disabled`,
    `source_blocked` or `destination_blocked`; empty on success;
  - `prevented_by`: the response control that caused the outcome, as an (`action_type`, `target`)
    pair, e.g. (`block_ip`, the C2 address) or (`disable_account`, the user); empty when no
    control caused it (a wrong password, or success).
  Containment truth and per-action truth (§7.11) use them. They touch only the label, never the
  event or any detection input; a test checks that no event carries them.
- **Phases in use:**
  - `background`;
  - `credential_access`, `discovery` and `command_and_control` (brute force);
  - `typo_login` (look-alike);
  - `command_and_control` (standalone beacon);
  - `collection` and `exfiltration` (insider);
  - `update_check`, `payroll_export` and `service_retry` (look-alikes).

### 5.2 Actor labels (per variant)

A YAML file next to each variant spec, read only by the harness:

```yaml
variant_id: cbf-dev-02           # unique across all splits
family: credential_brute_force
split: development
actors:
  actor-0:
    malicious: true
    expected_hypothesis: credential_compromise
    required_actions:            # pairs that together contain the threat
      - [block_ip, 91.234.33.20]
    valid_insufficient_actions:  # correct targets that do not contain it alone
      - [block_ip, 185.220.101.45]
      - [disable_account, admin]
```

- A look-alike actor has `malicious: false` and `expected_hypothesis` set to the benign template,
  e.g. `user_typo`. It has no actions: any proposal for it is unnecessary.
- Validation: action types are `block_ip` or `disable_account`; a `block_ip` target is a canonical
  IP address; no pair is listed twice or as both required and insufficient; every target is one
  of the actor's own spec parameters.
- An actor no simulated control can contain has no actions. The simulator's controls act on logins
  and connections only, so `insider_exfil` (file access, USB, transfers) has none, and its
  response paths are reported as not runnable with that reason.
- Development labels: `brute_force_c2` requires `[block_ip, c2_ip]`, with `[block_ip, source_ip]`
  and `[disable_account, target_user]` insufficient; `c2_beacon` requires `[block_ip, c2_ip]`.
- Background actors need no entry. They are benign, and any detection they trigger is a false
  positive.

### 5.3 Fixture labels (PR #2)

The original `detection_cases.json`, unchanged: `{id, fixture | logs, expected: [technique IDs]}`.

### 5.4 Public dataset labels

Defined in the vetting note after approval: the label granularity (event, host-time window or
campaign), and the mapping to the units in §7.

### 5.5 Manifests

One per split under `backend/evaluation/manifests/`:

```yaml
split: held-out
status: sealed            # sealed | exposed
exposed: null             # {date, commit} once exposed
seeds: [10001, ...]
variants:
  - {spec: scenarios/held-out/xyz.yaml, labels: scenarios/held-out/xyz.labels.yaml, sha256: ...}
manifest_sha256: ...      # over the canonical listing above
```

**Semantic validation.** Matching hashes prove only that the files are the recorded ones. The
harness also refuses, before running anything:

- a seed range that is reversed, negative or not made of integers, and any repeated seed, so
  every (variant, seed) evaluation unit is unique;
- a manifest with no variants, or one listing the same label file or scenario spec twice;
- a variant ID used twice, or one that is not a lower-case identifier;
- a label file whose `split` differs from the manifest's;
- a label file that does not name **exactly** the scripted actors the scenario spec defines
  (`actor-<index>`, one per entry in `actors`, from the simulator's actor inventory). That covers
  missing actors, actors the spec does not define, and names reserved for background actors
  (`bg-*`). It is checked against the spec, not against the actors seen in emitted events;
- a label whose maliciousness differs from the simulator's for that actor type;
- a scenario spec whose actor inventory repeats an identity (e.g. a repeated user name);
- any YAML mapping with a repeated key, in the manifest, a label file or a scenario spec. Specs
  are checked whether bundled or file-based, at every depth (top level, `delivery`, actor
  parameters), before the normal scenario parser reads them and before any simulation.
  Production ingestion keeps PyYAML's behaviour (the last of two equal keys wins); an ambiguous
  spec is refused even when its hash is recorded correctly, and `argos manifest refresh` refuses
  to hash one.

During a run, an event attributed to an actor outside the spec's inventory refuses the run. A
result file must reconcile (§10.1) or `argos compare` reports it as invalid.

---

## 6. System under test and run procedure

- **Scenario runs** use the production composition (`argos_api.platform.Platform`) without
  behaviour changes.
  - Evaluation specs that are not bundled are loaded from file (`load_scenario_file`) and run with
    `Platform.run_spec`, which `run_scenario` itself delegates to. A manifest entry names either
    `bundled: <id>` or `path: <file under backend/evaluation/data>`; a file spec's `scenario_id`
    must be its variant ID and must not shadow a bundled scenario. A test checks that a bundled
    scenario loaded by path gives the same events, detections and incidents as loading it by ID.
- **Fixture cases** use the batch path `argos_api.analyze.run_batch`, the same code `/analyze`
  uses.
- **Response paths** (§7.11) use `Platform.approve` and `Platform.verify` with the approver name
  `harness`. Every action is simulated.
- Within a run, metrics in §7.1–§7.9 use the **detection window** only. Response metrics use the
  response paths, each on a fresh platform with the same variant and seed.

---

## 7. Metric definitions

### Notation

For a run:

- *E*: events in the detection window.
- *M* ⊆ *E*: events labelled malicious.
- *A*<sub>m</sub>: malicious actors. *A*<sub>l</sub>: look-alike actors.
- *D*: detections.
- For a detection *d*, cites(*d*) is its `event_ids`.
- cites⁺(*d*): the distinct events in cites(*d*). Repeated citations count once.
- *M*<sub>*a*</sub> ⊆ *M*: malicious events of actor *a*.

**Detection truth (primary): behavioural support.** A detection makes a claim about behaviour.
It is **behaviourally supported** only when ground truth shows one malicious actor performing the
behaviour the detector claims, with the events the claim depends on. A majority of malicious
citations does not make a detection correct.

- The criteria are owned by the evaluator (`argos_evaluation/behaviour.py`). They use only
  ground-truth labels, the cited events (time, host) and the detection's attributes. They never
  import or read production code or thresholds.
- Each criterion names a **core event** (the event the claim is about) and gives every event in
  cites⁺(*d*) exactly one role:

  | Role | Meaning |
  | --- | --- |
  | essential | the actor's malicious events, in a claimed phase, that the claim depends on |
  | legitimate context | benign events the claim legitimately references |
  | unrelated | anything else cited: another actor's events, another behaviour's events, a login on another host |

- A detection that fails its criterion is an **unsupported finding**, with a reason code. It has
  no essential or context events; all its citations are unrelated. Its **source** is the actor
  (background, look-alike or malicious) with the most cited events, ties to the smallest name.
  Look-alike flags (§7.6) and incident classes (§7.3) use the source.
- A supported detection is **attributed** to the actor of its core event, actor(*d*).

**Criteria for the existing detectors.** Claimed phases are ground-truth label phases.

| Detector | Core event | Supported when | Essential | Legitimate context | Unrelated |
| --- | --- | --- | --- | --- | --- |
| `auth.failed_then_successful_login` | `success_event_id` | the success is malicious in `credential_access`, and at least 3 of the cited failures are the same actor's `credential_access` events | the success and that actor's cited `credential_access` events | none | every other cited event |
| `net.first_seen_destination_after_login` | the cited event that is not `login_event_id` (the connection) | the connection is malicious in `command_and_control` | the connection; the login too if it is the same actor's malicious event on the same host at or before the connection | the login, if it is benign, on the same host, at or before the connection | the login otherwise (another actor's, another host, or later) |
| `net.beacon_periodicity` | the actor with the most cited `command_and_control` events (ties to the smallest name) | that actor has at least 6 cited `command_and_control` events | that actor's cited `command_and_control` events | none | every other cited event |
| `ext.sensor_alert` | the single cited event | it is malicious in the phase its `alert_type` names (`brute_force`: `credential_access`; `possible_c2_beacon`: `command_and_control`) | the event | none | none |

The host of an authentication event is its destination host; of any other event, its `host`.

**Reason codes for unsupported findings.**

| Code | Meaning |
| --- | --- |
| benign core | the core event is benign (e.g. a look-alike's typo login, or a benign connection after an attacker's login) |
| wrong behaviour | the core event is malicious but in a phase the detector does not claim |
| too few guesses | the actor's own cited failed guesses number fewer than 3 |
| short series | one actor's cited beacon connections number fewer than 6 |
| missing attribute | the detection lacks an attribute its criterion needs |
| no criterion | no criterion exists for the detector or alert type; an unknown detector is always an unsupported finding, never silently credited |

**Status of the criteria.** They were written before results and are not tuned. The minimums (3
guesses, 6 connections) describe the behaviour the rules claim ("repeated guesses, then success";
"a periodic series"). They happen to equal the production defaults. Production fires only after
counting its own events, so these minimums bind only when the citations mix actors or behaviours;
they are not an independent check of the production threshold. This is an open point for review.

**Secondary diagnostics (never used to score).**

- **Citation share** (the earlier primary rule): a detection is share-supported when at least
  half its distinct citations are one malicious actor's events. The report counts share-supported
  detections and the two disagreements with behavioural support: share yes but behaviour no
  (e.g. three attacker failures plus a benign success) and share no but behaviour yes.
- **Trigger.** The trigger trig(*d*) is the event the detector was processing when it emitted *d*.
  - **Recorded trigger.** On scenario runs the harness wraps each production detector in a
    pass-through recorder that notes this event. The wrapper returns the detector's output
    unchanged; a test checks that every production output is identical to the unwrapped platform.
  - **Proxy.** When no trigger was recorded, or the recorded event is not among cites(*d*), the
    newest cited event by (`time`, ingestion order) stands in.
  - The report counts recorded and proxy triggers, recorded-versus-proxy disagreements, supported
    detections with a benign trigger, unsupported detections with a malicious trigger, and
    supported detections whose trigger is another actor's.

**Ambiguous attribution cases.** These are counted and reported, never silently resolved:

1. A supported detection citing legitimate context, e.g. a first-seen-destination detection on
   the attacker's connection anchored to a benign login on the same host.
2. A supported detection citing unrelated events, e.g. another actor's failed login. Only
   actor(*d*) gets credit; the unrelated events count against event precision.
3. An unsupported finding whose citations are mostly malicious. Its malicious citations are
   reported as malicious outside essential evidence (§7.2), never as attributed evidence.
4. Two actors with equally many beacon connections. The smallest actor name is the core actor.
5. A detection emitted more than once with the same ID. Scored once; extra emissions counted.

### 7.1 Detection level

- **Detection precision:** supported detections / |*D*|. The unit is the detection.
- **Actor recall:** malicious actors with at least one supported detection attributed to them /
  |*A*<sub>m</sub>|. The unit is the malicious actor.
- **Detection-level F1 is not computed.** Precision and recall here have different units, so
  their harmonic mean is not an F1. A detection-level F1 needs independently labelled detection
  opportunities (the detections a perfect system should emit), which the labels do not define.
  The result reports it as undefined with this reason.
- Also reported: supported and unsupported counts, supported detections with context or
  unrelated citations, unsupported reasons, support per detector, and the secondary diagnostics.

### 7.2 Event level: predicted positives, evidence coverage and citation composition

- **Predicted-positive event set:** *P* = ⋃<sub>*d*∈*D*</sub> cites⁺(*d*). Every event any
  detection cites is an event Argos flags as evidence.
- **Event precision:** |*P* ∩ *M*| / |*P*|. **Event recall:** |*P* ∩ *M*| / |*M*|.
  **Event F1:** harmonic mean (§8.3 for zero cases). Benign context counts against precision
  here, because it is in *P*.
- **Malicious evidence coverage**, reported separately: |*ESS*| / |*M*|, where *ESS* is the
  union of the essential events (§7) of all supported detections. An essential event is always
  the attributed actor's own malicious event, so coverage answers how much of each attack is cited
  as evidence by detections credited to that attacker.
- **Citation composition:** a partition of *P*. An event that has several roles across detections
  takes the first that applies:
  1. essential (*ESS*);
  2. legitimate context (context of some supported detection);
  3. unrelated (cited by some supported detection, in neither role above);
  4. unsupported only (cited only by unsupported findings).

  Also reported: malicious events outside essential evidence, |(*P* ∩ *M*) \ *ESS*|. They are
  another actor's events, events of an unclaimed behaviour, or malicious citations of
  unsupported findings.
- **Per-phase evidence coverage:** |*ESS* ∩ *M*<sub>phase</sub>| / |*M*<sub>phase</sub>| for each
  label phase. This shows behaviour no detector covers, e.g. discovery.

### 7.3 Incident level: one-to-one matching

- **Ground-truth units:** malicious actors, one per actor instance per run.
- **Supported evidence overlap:** for a predicted incident *i* and malicious actor *a*,
  *w*(*i*,*a*) is the number of distinct essential events of supported detections in *i*
  attributed to *a*. A pair is eligible when *w*(*i*,*a*) > 0.
- **Matching:** a deterministic one-to-one matching between predicted incidents and ground-truth
  incidents over eligible pairs. Among all such matchings the chosen one:
  1. maximises the number of matched pairs (cardinality); then
  2. maximises the total supported evidence overlap Σ*w*(*i*,*a*); then
  3. is the lexicographically smallest assignment when incidents are read in (`first_seen`,
     `incident_id`) order and actors are ordered by name, an unmatched incident comparing after
     every actor.

  The search is exact (memoised over subsets of actors) and refuses runs with more than 16
  ground-truth units.
- **Incident recall:** matched actors / |*A*<sub>m</sub>|.
- **Incident precision:** matched incidents / all incidents.
- **Unmatched incidents**, reported by kind:
  - *fragment*: has supported evidence overlap with some actor (necessarily an already-matched
    one, below);
  - *look-alike incident*: every detection in it is unsupported and has a look-alike source;
  - *false incident*: everything else.

A fragmented or duplicated incident can therefore never raise recall above one per actor, and it
lowers precision. Two kinds of miss are listed by run:

- **missed:** a malicious actor with no supported detection at all;
- **merged:** a malicious actor with supported detections, all of them in incidents matched to
  other actors. It counts against incident recall but not detection recall.

Because cardinality comes first, an unmatched incident with overlap with an *unmatched* actor
cannot occur (matching that pair would add a pair), so every unmatched incident with overlap is a
fragment.

Look-alike incidents count against incident precision even when their verdict is benign. That is
deliberate: precision here measures grouping into incidents, and the verdict confusion matrix
(§7.8) shows separately whether the investigation cleared them.

### 7.4 Grouping purity and completeness

The unit is the detection. Let *n*(*i*,*a*) be the number of supported detections in *i*
attributed to *a*, and |*i*| the number of detections in *i*, supported or not.

- **Purity** (micro): Σ<sub>*i*</sub> max<sub>*a*</sub> *n*(*i*,*a*) / Σ<sub>*i*</sub> |*i*|.
  - The sum covers every incident, including those with no supported detection, whose max term
    is 0.
  - Unsupported detections in an incident lower its purity.
- **Completeness** (micro): Σ<sub>*a*</sub> max<sub>*i*</sub> *n*(*i*,*a*) / Σ<sub>*a*</sub>
  Σ<sub>*i*</sub> *n*(*i*,*a*).
  - The sum covers malicious actors with at least one supported detection.
  - It is 1 when each actor's supported detections fall in a single incident.
- Both are also reported per family. Undefined when the denominator is 0 (§8.3).

### 7.5 Background false positives

- **Background unsupported detections per inventory entity-day.**
  - Numerator: unsupported detections whose source is a background actor (`bg-*`).
  - Denominator: Σ over runs of (number of distinct hosts plus users in the variant's inventory) ×
    (detection-window length in days).
  - The denominator is exposure. It does not exclude compromised entities, and the name says
    "inventory" to make that explicit.
- Computed separately for `background_only` runs and for all runs.
- Also reported: false incidents per run.

### 7.6 Look-alike false positives

For each look-alike actor instance, four binary outcomes:

| Outcome | True when |
| --- | --- |
| detection-flagged | an unsupported detection has it as its source (§7) |
| incident-flagged | an incident contains such a detection |
| verdict-flagged | such an incident's verdict is `malicious` |
| action-proposed | such an incident has an evidence-based proposed action |

Each rate is instances flagged / look-alike instances, per look-alike family.

A detection-flagged look-alike with a benign verdict is the intended Phase 1 behaviour for
`admin_typo`. That is why detection-level and verdict-level outcomes are reported separately.

### 7.7 Time to detect, with misses

- **Time to detect** for each malicious actor *a* with at least one supported detection: the
  earliest `time` of a supported detection attributed to *a*, minus the time of *a*'s first malicious event, in
  simulated seconds. A detection's `time` is its own timestamp (its last supporting event); a
  detection without one takes its newest cited event.
- **Missed actors, split:** a missed actor with malicious events in some phase an evaluator
  criterion claims is a *missed detection*; one with none is *unsupported behaviour*, which no
  existing detector claims to detect. Malicious events are also counted inside and outside
  claimable phases.
- **Reported together:**
  - detected actors and missed actors, with counts and shares;
  - p50, p95 and maximum by nearest rank, over detected actors only, with *n*.
- Misses are never imputed into the percentiles. A percentile over fewer than 5 detected actors
  is not reported; the individual values are listed instead.
- Also per phase: the time from the first event of the phase that a detector covers, e.g.
  `command_and_control`, to its first supported detection.

### 7.8 Verdicts and hypotheses

- **Verdict confusion matrix:** rows are the incident's ground-truth class: matched to a malicious
  actor, look-alike incident, false incident, fragment. Columns are the verdict: `malicious`,
  `benign`, `undetermined`.
- **Hypothesis top-1 accuracy:**
  - For matched malicious incidents: the rank-1 hypothesis's `template_id` equals the actor's
    `expected_hypothesis`.
  - For look-alike incidents: the expected benign template.
  - Reported separately for the two groups, with *n*.
  - Missed actors are excluded from the denominator, because §7.3 already counts them.

### 7.9 Technique mapping (PR #2 cases)

- **Predicted set** per case: the union of `technique_id`s over the technique candidates of the
  case's detections.
- **Per case:** TP, FP and FN set sizes, plus the false-positive and false-negative technique
  lists. Exact match when the predicted set equals the expected set.
- **Aggregate:** micro precision, recall and F1 over all cases, and the exact-match rate.
- Computed for both the original and the transformed input (§3.4).
- **Deviation from PR #2:** PR #2 returned 0.0 for an undefined ratio. Here it is undefined
  (§8.3).

### 7.10 Response proposals

- **Units:** evidence-based proposals (`basis=evidence`) as deduplicated (`action_type`,
  normalised `target`) pairs. Normalised target: canonical IP text for IPs; otherwise exact
  string.
- **For each matched malicious incident**, with *P* its proposed pairs, *R* the actor's required
  pairs and *V* its valid-insufficient pairs:
  - **proposal precision** = |*P* ∩ (*R* ∪ *V*)| / |*P*|;
  - **required-action recall** = |*P* ∩ *R*| / |*R*|;
  - **incorrect proposals** = |*P* \ (*R* ∪ *V*)|. A wrong action type on the right target is
    incorrect.
- **Unnecessary proposals:** pairs proposed on look-alike and false incidents, reported as a count
  and per incident.

### 7.11 Containment and verification

Two scripted response paths per malicious-actor run, each on a fresh platform with the same
variant and seed. Only proposed pairs are approved, so the path exercises Argos's own proposals.

| Path | Approves | Runnable when |
| --- | --- | --- |
| `required` | every proposed pair in *R* | *R* ⊆ *P* |
| `insufficient` | every proposed pair in *V*, none in *R* | *P* ∩ *V* ≠ ∅ |

- A path that isn't runnable is counted under `not_runnable` with the reason: no matched
  incident; no required actions labelled; a required action was not proposed; no
  valid-insufficient actions labelled; no valid-insufficient action was proposed; or the workflow
  refused an approval.
- The verification window *W* is every event the simulator emits during `verify`.
- After approval, `verify` is called once. If the incident reopens and the `required` path was
  not yet applied, no further step is taken: each path has exactly one verification.

**Containment truth**, for the verification window, from the simulator labels with `outcome` and
`prevented_by` (§5.1). Let *W* be the actor's malicious events in the window. The classes follow
the independent reviewer's rubric (implementation guidance §3.2), in this precedence:

| Truth class | Condition |
| --- | --- |
| `not_contained` | some event in *W* has outcome `success` |
| `contained_observed` | *W* is non-empty, and every event in it was stopped by one of the path's executed (approved) controls |
| `inconclusive` | none succeeded, but at least one failed without being attributed to an executed control (a wrong password, say) |
| `unobserved` | *W* is empty: the actor attempted nothing in the window |

**Verification verdict:** `passed` (incident resolved) or `failed` (reopened).

Named outcomes:

| Truth \ verdict | `passed` | `failed` |
| --- | --- | --- |
| `contained_observed` | correct resolution | false failure |
| `inconclusive` | unsupported resolution | conservative refusal |
| `unobserved` | unsupported resolution | conservative refusal |
| `not_contained` | **false verification of containment** | unsuccessful containment, correctly reported |

- **Unsuccessful containment** (truth `not_contained`) is a property of the response: the
  approved actions didn't stop the threat. Its rate is reported per path. On the `insufficient`
  path it is expected by construction.
- **False verification of containment** (`passed` while `not_contained`) is a property of
  verification and is the critical error.
- These two are never combined.

**Per-action outcomes** (`verified`, `failed`, `unverified`) are compared with per-action truth in
a 3 × 3 matrix. The truth classes are:

- effective-observed: no malicious event involving the action's target succeeded, and at least
  one was stopped by this action itself (its `prevented_by` is the action's pair);
- inconclusive: none succeeded, but every stop was caused by another control, so the window cannot
  show whether this action works (prevention is control-specific);
- no-attempt: no malicious event involved the target;
- ineffective: a malicious event involving the target was `success`.

An event *involves* `block_ip x` when *x* is its source or destination IP, and
`disable_account u` when *u* is its user.

**Further response measures**, per path:

- **Conditional success:** paths whose focal actor is `contained_observed` / runnable paths.
- **Verification correct:** (`passed` and `contained_observed`) plus (`failed` and
  `not_contained`), over runnable paths. `inconclusive` and `unobserved` are never counted as
  correct.
- **Verification metrics** (guidance §3.3), from the truth × verdict grid:
  - observed containment, unsuccessful containment, and inconclusive-or-unobserved, each over
    runnable paths;
  - false verification, given actual continuation (`not_contained`) and over all paths;
  - supported, unsupported and false resolution among passed verifications, which partition
    them;
  - false failure, given observed containment.
- **Action metrics** (guidance §3.4), from the action truth × outcome grid: supported, false and
  unsupported verification among `verified` actions, and ineffective actions reported `failed`.
- **Residual malicious activity:** successful malicious events in *W* from the other malicious
  actors with supported detections in the same incident. Reported as paths with any, and as an
  event count, beside the focal actor's containment and never folded into it. **Passed despite
  residual activity** counts passed verifications with any. Each of those is an incident-wide
  verification error, even when the focal actor was contained (guidance §3.6).
- **End-to-end response effectiveness:** malicious actors with labelled required actions whose
  `required` path ran, was `contained_observed` and `passed` / all such actors. Missed actors and
  non-runnable paths stay in the denominator.
- **Response funnel** (guidance §3.7). Each eligible actor (with labelled required actions) gets
  one stage: `missed_actor`, `merged_actor`, `missing_required_proposal` or `execution_failed`
  (workflow refused), or the containment truth its required path reached.
  - Ratios, each conditional on the previous stage: detection actor recall, incident recall,
    required-proposal availability, execution success, conditional observed containment, and
    verification sensitivity (passed given observed containment).
  - End to end over eligible actors (the end-to-end figure above), and over all malicious
    actors. Actors with no labelled required response are counted as `no_applicable_response`.
  - The guidance's `verification_not_runnable` stage has no counterpart: once its approvals
    succeed, verification always runs, and a refused approval is `execution_failed`.

---

## 8. Aggregation, sample sizes and uncertainty

### 8.1 Strata and pooling

- Results are reported per **split**, then per **family**, then per **variant**.
- Micro-averaged values pool counts across runs within a stratum. Variant-level values are listed
  alongside, so one variant cannot hide another.
- Splits are never pooled. Public and synthetic results are never pooled.
- Every value carries its sample sizes: runs, actors, incidents, detections, events and cases, as
  relevant.

### 8.2 Uncertainty

- **Independent unit:** the run, or for fixtures the case. Events and detections within a run are
  not independent.
- **Proportions over runs or actors** (actor recall, look-alike rates, path outcome rates): 95%
  Wilson score interval, **only when the units are independent**.
  - Actors of the same run share its background, entities and pipeline state, so they are not
    independent. When any run in a stratum contributes more than one unit to a proportion (two
    malicious actors in a mixed run, say), the Wilson interval is withheld and the result says
    why (`interval_withheld`), with the number of such runs.
  - The same rule holds for **per-action proportions** (§7.11 action metrics), whose unit is an
    approved action, not a path. A run approving two or more actions (across a path's
    incidents) contributes several dependent units, so the action metrics withhold the Wilson
    interval whenever any run does. Path-level proportions keep their own rule.
  - **Run-level recall** is reported alongside: runs with malicious actors in which every one was
    detected / runs with malicious actors. The run is the independent unit, so it keeps its
    Wilson interval.
  - **Shared seeds.** Every variant of a split runs on the manifest's single seed list, and the
    simulator keys each random stream by seed and actor name. Same-seed runs of different
    variants therefore share stochastic inputs: background actors, and same-named scripted
    actors, draw identical random sequences. A stratum pooling more than one variant (a family,
    or the whole split) is made of seed-paired runs, not independent ones, so its Wilson
    intervals are withheld (`interval_withheld`), run-level recall included. A single variant's
    runs use distinct seeds and keep their intervals.
- **Ratios pooled over events or detections** (event precision and recall, purity, completeness):
  95% cluster bootstrap over runs.
  - Also applied to detection precision, evidence coverage, incident precision, proposal
    precision and required-action recall.
  - The cluster is the **seed**: runs with the same seed, which share stochastic inputs, are summed
    and resampled together, so paired runs stay paired. In a single variant each run is its own
    cluster. The interval needs at least 10 clusters, records their number, and states that it
    describes seed variability for that fixed set of variants, not variant variability.
  - 2,000 resamples, percentile interval, bootstrap RNG seed `20261221`, so the interval is
    deterministic. Each ratio is recomputed from summed numerator and denominator in every
    resample. Resamples with a zero denominator are skipped, and the interval records how many
    (`zero_denominator_resamples`) beside the number drawn.
- An interval is reported only when the stratum has at least 10 runs (or cases). Otherwise counts
  only.
- **Seed variability and variant variability are different quantities.**
  - Pooling the seeds of one variant, and any interval over those runs, describes **seed
    variability**: how much the same scenario structure varies with randomness.
  - **Variant variability** is the spread of per-variant values across structurally different
    variants of a family. It is reported as the minimum and maximum of the per-variant value (the
    first milestone does this for actor recall), and is undefined with fewer than 2 variants.
  - No interval across variants is reported when a family has fewer than 10 variants.
  - Neither is evidence of external generalisation. Repeated seeds never are; held-out variants
    authored independently (§3.3) and the public dataset are the only generalisation evidence
    Phase 2 can produce. The report states this.

### 8.3 Zero denominators and edge cases

- A ratio with denominator 0 is `null`, with `"undefined": "zero denominator"`. Its numerator and
  denominator are still reported.
- F1 is `null` if precision or recall is `null`. It is 0 if both are 0.
- A stratum with no runs is omitted from the report and listed as `not_run`.

### 8.4 Unsupported metrics, missing labels, duplicates and misses

| Situation | Handling |
| --- | --- |
| A metric the data or the current implementation cannot support | Listed under `applicability` as `not_applicable` or `not_implemented`, with a reason; never a number |
| An event with no ground-truth label, a scripted actor missing from the label file, or a label file that disagrees with the simulator about maliciousness | The run is refused (`LabelError`); nothing is scored from it |
| A detection or incident referring to unknown events or detections | The run is refused |
| A detection emitted more than once | Scored once; extra emissions counted (§7, case 5) |
| A detector or alert type with no evaluator criterion | An unsupported finding with reason "no criterion"; counted, never credited (§7) |
| Detection-level F1 | Not computed: precision is over detections, recall over actors (§7.1) |
| Duplicate detection IDs in the scored list | Refused; the harness deduplicates first |
| Duplicate variants, entries or seeds; split mismatch; label actors that differ from the spec's inventory | Refused before any run (§5.5) |
| A result whose overall, per-family and per-variant sample sizes disagree | Refused when loaded (§10.1) |
| Missed and merged attacks | Listed individually by variant, seed and actor (§7.3), next to every recall figure |

---

## 9. Protocols

### 9.1 Development runs

Any time, on any commit, for debugging and baselines.

### 9.2 Gate B

Harness, scenario library and the public adapter are reviewed **before** any baseline run. Only
smoke runs on development data happen before gate B.

### 9.3 Gate C

Baselines, in this order:

1. development (synthetic plus PR #2 cases);
2. public development portion;
3. held-out synthetic, once, with `--phase-gate`;
4. public held-out portion, once.

Each result file is committed with its report. Held-out exposure is recorded in the manifest
(§3.3).

### 9.4 Determinism

The CLI is run twice on the same commit and inputs. The two JSON files must be identical. Results
contain no wall-clock values, and timings are written to a separate `timings.json`. Re-running at
a different commit changes only `provenance`. A test enforces this on a small development subset.

### 9.5 Timings

- Measured separately, after the deterministic pass.
- Method: one warm-up run, then *N* timed repetitions (default 5), with nearest-rank p50 and p95.
- Labelled as local hardware, with the platform string.
- Never compared across machines. Never part of the determinism check.

### 9.6 LLM

Deferred. The `llm_narrative` path is not evaluated in Phase 2.

### 9.7 Distributed equivalence (Phase 3)

The harness runs on the in-process `Platform`. The Phase 3 distributed pipeline must score
identically, which `backend/scripts/compose_equivalence.py` checks against the same development
split, on the in-process `LocalCluster` (`--target local`) or the Compose services
(`--target stack`). With `--metrics`:

1. It rebuilds this harness's observation records from the distributed run, for the detection
   window and for every scripted response path (§7.11).
2. It requires them to equal the in-process records.
3. It requires the per-run scores and the overall section to be identical.
4. When it ran on the manifest's seeds, it requires the result to equal the committed
   development baseline.

The rebuilt records draw on:

- events, and detections with their trigger event and emission counts, from PostgreSQL;
- labels from replaying the ingestion journal, since ground truth never leaves the simulator;
- approvals and verifications through the distributed command path.

Only the development split is read. Results:
[evaluation/phase3/README.md](evaluation/phase3/README.md).

- The CLI accepts no live option. Passing `--live` exits with a fixed message saying live
  evaluation is not authorised.
- The PR #2 `--live` concept (opt-in, capped) is documented for a later, separately approved
  phase.

---

## 10. Output formats

### 10.1 JSON result

One file per split run, validated by a versioned Pydantic model:

```text
schema_version
generated_at                       # excluded from determinism comparison
provenance:
  git_commit, git_dirty, dirty_paths
  uv_lock_sha256, python_version, platform
  workspace_package_versions
  split, manifest_sha256, manifest_status
  specs: [{variant_id, sha256}], seeds
  datasets: [{name, version, files: [{path, sha256}]}]
  transformations: [{name, version, applies_to}]
  cli_args
results:                           # sections per §7, each with counts, rates, intervals
  per_family, per_variant, per_case (fixtures)
variant_family: {variant_id: family}
not_applicable: [{metric, reason}]
not_run: [...]
timings:                           # optional; excluded from determinism comparison
```

- **Reconciliation.** Loading a result checks that every per-variant section has one run per
  seed; and that each family's, and the overall, runs, events, malicious events, detections,
  malicious and look-alike actors, incidents and variant counts equal the sums over their
  variants (`variant_family` says which variants belong to which family).
- No raw log text, file contents, provider text, host user names or environment secrets appear
  in the output.
- Event and incident IDs may appear, for traceability.

### 10.2 Human-readable report

Markdown, generated from the JSON alone. No figure appears in a report unless it is in the JSON.
Each report contains:

- provenance;
- the scope statement;
- the disclosures in §3.4 and §8.2;
- per-family tables with sample sizes and intervals;
- confusion matrices (§7.8, §7.11);
- missed-detection counts next to time to detect;
- a "not applicable" section.

Committed reports live under `docs/evaluation/`.

---

## 11. What Phase 2 does not measure

- Pipeline latency and fault recovery: Phase 3, on its infrastructure.
- LLM quality, tokens or cost: deferred until authorised.
- Generalisation beyond the held-out variants and the one public dataset.
- Whether ATT&CK candidates are correct beyond the PR #2 technique labels.
- Analyst usability.

---

## 12. Phase 2 acceptance criteria

These replace the Phase 2 criteria in ROADMAP.md. The roadmap links here.

1. `uv run argos eval` produces JSON (§10.1) and a Markdown report (§10.2) for the
   `development`, `held-out` and `public` splits.
2. Every metric in §7 is implemented as defined, with unit tests on hand-built examples. Each
   example has a known answer, and the examples cover fragments, duplicates, contextual
   citations, zero denominators and every truth or verdict cell in §7.11.
3. The determinism test (§9.4) passes in CI.
4. Leakage tests (§4) pass in CI, including the runtime audit-hook test and the derived
   identifier list.
5. The development library has every family in §3.1, with at least 3 variants each and seeds
   1–20. The held-out library is authored by Codex, sealed, and its hash is checked by a test.
6. The 22 PR #2 cases are preserved byte for byte, with hashes tested. Their original and
   transformed results are both reported with the §3.4 disclosure.
7. The public dataset vetting note is approved by the owner before any download. One adapter
   exists with a time split, de-duplication and capability-limited metrics.
8. **Baselines are committed:** development, held-out and public. Each has its JSON, its report and
   its exact command, and is labelled with its source. The held-out manifest is marked `exposed`.
9. No detector, correlation, hypothesis, response or verification behaviour differs from
   `6da7126`. CI's existing backend tests (385 at `6da7126`) and browser scenarios (28) still pass.
10. No thresholds are set in Phase 2. The owner sets later-phase targets from the baseline.

---

## 13. Review gates (one branch: `phase-2-evaluation`)

| Gate | Reviewed | Before |
| --- | --- | --- |
| A | This specification and the roadmap correction | Any harness code |
| B | Harness, metric unit tests, leakage tests, scenario library (development plus sealed held-out), PR #2 port, public vetting note and adapter | Any baseline run |
| C | Baseline JSON and reports, reproducibility (determinism re-run by the reviewer) | Merge |

---

## 14. Changelog

| Date | Change | Reason |
| --- | --- | --- |
| 2026-12-21 | Initial draft for gate A | Phase 2, Step 2.0 |
| 2026-12-22 | Trigger: recorded trigger first, newest-cited event as a proxy; evidence split into triggering, malicious supporting, benign contextual and cross-actor; ambiguous cases listed (§7) | Owner's methodological corrections |
| 2026-12-22 | Incident matching changed from maximum-cardinality-then-weight to maximum-weight-then-cardinality, with a lexicographic tie-break (§7.3); missed versus merged attacks defined | Owner's methodological corrections |
| 2026-12-22 | Seed variability distinguished from variant variability; neither treated as generalisation (§8.2) | Owner's methodological corrections |
| 2026-12-22 | Handling of unsupported metrics, missing labels, duplicates and misses (§8.4); determinism compares whole files (§9.4) | Owner's methodological corrections |
| 2026-12-22 | Primary detection truth changed from "malicious trigger" to behaviour-supported attribution (½ share of distinct citations); trigger kept as a secondary diagnostic (§7, §7.1) | Owner remediation request 1 |
| 2026-12-22 | Matching order restored to cardinality first, then total supported evidence overlap (now counted in events), then lexicographic (§7.3); this reverses the earlier same-day change | Owner remediation request 2 |
| 2026-12-22 | Event precision and recall defined over the predicted-positive set *P* (all cited events); attributed coverage and citation composition reported separately (§7.2) | Owner remediation request 4 |
| 2026-12-22 | Behavioural support replaces the ½ citation share as primary detection truth: evaluator-owned per-detector criteria with essential, legitimate context and unrelated roles and reason codes for unsupported findings; citation share and trigger kept as secondary diagnostics (§7, §7.2, §7.3) | Owner correction: a malicious majority must not make a conclusion correct |
| 2026-12-22 | Detection F1 removed; detection precision and actor recall reported separately, detection-level F1 undefined until detection opportunities are labelled (§7.1) | Owner correction: different evaluation units |
| 2026-12-22 | Semantic input validation (§5.5): duplicate variants, entries and seeds, reversed seed ranges, label split, exact actor inventory from the spec, reserved and repeated identities, duplicate YAML keys; result reconciliation (§10.1); result schema version 4 | Independent review of `a5b4227`: input-integrity blockers |
| 2026-12-22 | Step 2.2 development library: five actor types, delayed delivery, three added families (`benign_auth_failure`, `mixed_activity`, `delayed_delivery`), 30 variants; outcome, outcome reason and preventing control in labels (§5.1); spec files and `Platform.run_spec` (§6) | Owner request: expanded development library |
| 2026-12-22 | Wilson intervals withheld when a run contributes more than one actor; run-level recall added (§8.2); result schema version 5 | Owner request: mixed-actor runs are not independent units |
| 2026-12-22 | Duplicate-key validation extended to scenario specs, bundled and file-based, before parsing and before any run (§5.5); Wilson intervals withheld in strata that pool seed-paired variants (§8.2) | Independent Gate B review of `83ca39a` |
| 2026-12-22 | Held-out safeguards: dataset identity, chained exposure history, split-integrity checks, sealing and gate preconditions (§3.3); result schema version 7 adds `dataset_identity` and `prior_exposures` | Owner request: held-out safeguards |
| 2026-12-22 | LANL adapter reconciled with the reviewer's specification. Mapping: domain-qualified accounts; only `LogOn` is a logon; `?` result kept as `unknown`; one-to-one projection with a mapping digest. Association: unique, ambiguous and unmatched records over logon events, with coverage figures. Repeated event IDs with different content are refused. Provenance, record accounting, ordering disclosure and gzip streaming are added, and deliberate differences recorded (§3.5) | Independent reviewer's implementation guidance §2 |
| 2026-12-22 | Bootstrap intervals record resamples drawn and zero-denominator resamples skipped (§8.2); held-out exposure entries record the canonical result digest (§3.3) | Independent reviewer's implementation guidance §4.3–§4.5 |
| 2026-12-22 | Response rubric aligned with the reviewer's hand-calculated examples. Containment truth adds `inconclusive` (attempts not attributed to an executed control), and `contained_unobserved` becomes `unobserved`. Inconclusive or unobserved with a failed verification is a conservative refusal, not a false failure. Adds verification and action metrics, passed despite residual activity, and the response funnel; result schema version 8 (§7.11) | Independent reviewer's implementation guidance §3.2–§3.7 |
| 2026-12-22 | Held-out runs require the exact sealed seed set, the committed manifest and `--frozen-revision` (full SHA, checked out, clean tree); timings refused on held-out (§3.3) | Owner request: verify sealed seed set and frozen revision |
| 2026-12-23 | Held-out: data paths must be normalised and contained, with no symbolic link; every sealed input is checked against its committed bytes at the frozen revision, git failures refuse, and the check repeats before the exposure is recorded. Exposure journal verified against a committed receipt, with retained canonical results (§3.3). LANL: each coverage ratio keeps one unit, repeated red-team tuples reported; resource limits on lines, decompressed bytes, events, red-team records and diagnostics refuse rather than truncate (§3.5). Action-level Wilson intervals withheld when a run contributes several actions (§8.2) | Codex final implementation review of `d88a52d` (H1, H2, M1, M2, M3) |
| 2026-12-23 | Distributed equivalence check (§9.7); the LANL split-boundary provenance string now states the approved single-window methodology | Phase 3 |
| 2026-12-23 | LANL adapter version 3: the archive's `Fail` token is a failed authentication, like `Failure`; other unknown results are still refused (§3.5). The public benchmark uses this revision; synthetic baselines stay at `efd95eb` | Real-data pilot finding; owner-authorised correction |
| 2026-12-23 | Public LANL evaluation run on the real archive: integrity and labels qualified, resource pilots, one window chosen by a pre-committed label-density rule within a measured memory budget, native and projection results published; the days 1–33 / 34–58 split dropped (no labels after day 30) (§3.5) | Owner-approved public evaluation |
| 2026-12-22 | LANL modes: native is primary; private-address projection is a separately reported compatibility experiment, never pooled, and never evidence of external origin. Genuine repeated records kept; only confirmed duplicates removed; overlap disclosed (§3.5, §4) | Owner decisions on the Phase 2 report at `d856213` |
| 2026-12-22 | LANL authentication adapter and capability-limited public metrics, tested on synthetic files only; projection off by default (§3.5) | Owner request: public dataset preparation |
| 2026-12-22 | PR #2 fixtures ported byte for byte with hash checks; `synthetic-timestamp-v1` and technique-mapping metrics implemented, original and transformed reported separately (§3.4, §7.9) | Owner request: PR #2 port |
| 2026-12-22 | Response labels, validation and paths implemented: control-specific action truth with an `inconclusive` class, residual activity, conditional success, verification correctness and end-to-end effectiveness (§5.2, §7.11); detection time and the missed-actor split (§7.7); seed-clustered bootstrap (§8.2); result schema version 6 | Owner request: remaining Phase 2 metrics |
| 2026-12-22 | Simulator `outcome` label field and file-path scenario loader approved by the owner; deferred to the milestone that needs them (containment metrics, evaluation-only variants) | Owner approval; first milestone limited to core infrastructure |
