# Argos evaluation: development split

> PROVISIONAL, DEVELOPMENT DATA ONLY. These scenarios were used to build the detectors and hypotheses, so the results show behaviour on familiar data. They are not held-out accuracy and not real-world effectiveness. Repeated seeds of one variant measure seed variability, not generalisation to different scenarios.

## Provenance

- Commit `a858d20bd041759cb89b96c78c51bedeb41b04cd`
- Command: `argos eval --split development --out ../docs/evaluation/development-smoke --timings 5`
- Manifest `a1e655ab8c3186d6132ba0866e0848ccb4f92708db6c395dfe3c1f270abe08da` (status open)
- Seeds: 1–20 (20)
- uv.lock `a3caef8b5810aec26dc073b221f047c466b285398edb2d8fed1d8353820352fc`; Python 3.13.18; macOS-15.6.1-arm64-arm-64bit-Mach-O
- Result schema version 4

## Overall

Sample sizes: 60 runs, 3 variant(s), 15634 events (785 malicious), 80 detections, 40 incidents, 20 malicious actor(s), 20 look-alike actor(s).

| Level | Precision | Recall | F1 |
| --- | --- | --- | --- |
| Detection (recall over actors) | 0.750 (60/80) | 1.000 (20/20), 95% wilson [0.839, 1.000] | not computed (different units) |
| Event | 0.835 (420/503) | 0.535 (420/785) | 0.652 |
| Incident | 0.500 (20/40) | 1.000 (20/20), 95% wilson [0.839, 1.000] | 0.667 |

Detection precision = behaviourally supported detections / detections (§7). Actor recall = malicious actors with at least one supported detection / malicious actors. No detection F1 is formed from them: they count different units. Event precision and recall are over the predicted-positive set P = every cited event. Incident precision and recall use the one-to-one matching (§7.3).

- Malicious evidence coverage (essential evidence of supported detections / malicious events): 0.535 (420/785).
- Citation composition of P (503 events): 420 essential, 3 legitimate context, 0 unrelated (in supported detections), 80 cited only by unsupported findings; 0 malicious events cited but not essential.

- Incidents: 20 matched, 0 fragment, 20 look-alike, 0 false.
- Grouping purity: 0.750 (60/80); completeness: 1.000 (60/60).
- Look-alike actors with a detection: 1.000 (20/20), 95% wilson [0.839, 1.000]; with a malicious verdict: 0.000 (0/20), 95% wilson [0.000, 0.161].
- Hypothesis top-1 on matched malicious incidents: 1.000 (20/20) (no template for 0).
- Between-variant spread of actor recall: undefined (fewer than 2 variants with malicious actors).

Verdict confusion (rows: incident class; columns: verdict):

| Class | malicious | benign | undetermined |
| --- | --- | --- | --- |
| matched | 20 | 0 | 0 |
| fragment | 0 | 0 | 0 |
| lookalike | 0 | 20 | 0 |
| false | 0 | 0 | 0 |

Malicious evidence coverage per attack phase:

- command_and_control: 0.258 (120/465)
- credential_access: 1.000 (300/300)
- discovery: 0.000 (0/20)

Behavioural support (primary): 60 supported, 20 unsupported findings; 3 supported with legitimate context; 0 supported with unrelated evidence; 0 duplicate emissions.

Per detector (supported / detections): auth.failed_then_successful_login 0.500 (20/40); net.beacon_periodicity 1.000 (20/20); net.first_seen_destination_after_login 1.000 (20/20).

Unsupported findings by reason: the claimed core event is benign: 20.

Citation-share diagnostic (secondary, not used to score): 60 detections with at least half their citations from one malicious actor; 0 of those behaviourally unsupported; 0 supported without that share.

Trigger diagnostics (secondary, not used to score): recorded 80, proxy 0, recorded-vs-proxy disagreements 0; supported with a benign trigger 0; unsupported with a malicious trigger 0; trigger from another actor 0.

## Per family

### admin_typo

Sample sizes: 20 runs, 1 variant(s), 5003 events (0 malicious), 20 detections, 20 incidents, 0 malicious actor(s), 20 look-alike actor(s).

| Level | Precision | Recall | F1 |
| --- | --- | --- | --- |
| Detection (recall over actors) | 0.000 (0/20) | undefined (zero denominator; 0/0) | not computed (different units) |
| Event | 0.000 (0/80) | undefined (zero denominator; 0/0) | undefined |
| Incident | 0.000 (0/20) | undefined (zero denominator; 0/0) | undefined |

Detection precision = behaviourally supported detections / detections (§7). Actor recall = malicious actors with at least one supported detection / malicious actors. No detection F1 is formed from them: they count different units. Event precision and recall are over the predicted-positive set P = every cited event. Incident precision and recall use the one-to-one matching (§7.3).

- Malicious evidence coverage (essential evidence of supported detections / malicious events): undefined (zero denominator; 0/0).
- Citation composition of P (80 events): 0 essential, 0 legitimate context, 0 unrelated (in supported detections), 80 cited only by unsupported findings; 0 malicious events cited but not essential.

- Incidents: 0 matched, 0 fragment, 20 look-alike, 0 false.
- Grouping purity: 0.000 (0/20); completeness: undefined (zero denominator; 0/0).
- Look-alike actors with a detection: 1.000 (20/20), 95% wilson [0.839, 1.000]; with a malicious verdict: 0.000 (0/20), 95% wilson [0.000, 0.161].
- Hypothesis top-1 on matched malicious incidents: undefined (zero denominator; 0/0) (no template for 0).
- Between-variant spread of actor recall: undefined (fewer than 2 variants with malicious actors).

Verdict confusion (rows: incident class; columns: verdict):

| Class | malicious | benign | undetermined |
| --- | --- | --- | --- |
| matched | 0 | 0 | 0 |
| fragment | 0 | 0 | 0 |
| lookalike | 0 | 20 | 0 |
| false | 0 | 0 | 0 |

Behavioural support (primary): 0 supported, 20 unsupported findings; 0 supported with legitimate context; 0 supported with unrelated evidence; 0 duplicate emissions.

Per detector (supported / detections): auth.failed_then_successful_login 0.000 (0/20).

Unsupported findings by reason: the claimed core event is benign: 20.

Citation-share diagnostic (secondary, not used to score): 0 detections with at least half their citations from one malicious actor; 0 of those behaviourally unsupported; 0 supported without that share.

Trigger diagnostics (secondary, not used to score): recorded 20, proxy 0, recorded-vs-proxy disagreements 0; supported with a benign trigger 0; unsupported with a malicious trigger 0; trigger from another actor 0.

### background_only

Sample sizes: 20 runs, 1 variant(s), 4923 events (0 malicious), 0 detections, 0 incidents, 0 malicious actor(s), 0 look-alike actor(s).

| Level | Precision | Recall | F1 |
| --- | --- | --- | --- |
| Detection (recall over actors) | undefined (zero denominator; 0/0) | undefined (zero denominator; 0/0) | not computed (different units) |
| Event | undefined (zero denominator; 0/0) | undefined (zero denominator; 0/0) | undefined |
| Incident | undefined (zero denominator; 0/0) | undefined (zero denominator; 0/0) | undefined |

Detection precision = behaviourally supported detections / detections (§7). Actor recall = malicious actors with at least one supported detection / malicious actors. No detection F1 is formed from them: they count different units. Event precision and recall are over the predicted-positive set P = every cited event. Incident precision and recall use the one-to-one matching (§7.3).

- Malicious evidence coverage (essential evidence of supported detections / malicious events): undefined (zero denominator; 0/0).
- Citation composition of P (0 events): 0 essential, 0 legitimate context, 0 unrelated (in supported detections), 0 cited only by unsupported findings; 0 malicious events cited but not essential.

- Incidents: 0 matched, 0 fragment, 0 look-alike, 0 false.
- Grouping purity: undefined (zero denominator; 0/0); completeness: undefined (zero denominator; 0/0).
- Look-alike actors with a detection: undefined (zero denominator; 0/0); with a malicious verdict: undefined (zero denominator; 0/0).
- Hypothesis top-1 on matched malicious incidents: undefined (zero denominator; 0/0) (no template for 0).
- Between-variant spread of actor recall: undefined (fewer than 2 variants with malicious actors).

Verdict confusion (rows: incident class; columns: verdict):

| Class | malicious | benign | undetermined |
| --- | --- | --- | --- |
| matched | 0 | 0 | 0 |
| fragment | 0 | 0 | 0 |
| lookalike | 0 | 0 | 0 |
| false | 0 | 0 | 0 |

Behavioural support (primary): 0 supported, 0 unsupported findings; 0 supported with legitimate context; 0 supported with unrelated evidence; 0 duplicate emissions.

Per detector (supported / detections): no detections.

Unsupported findings by reason: none.

Citation-share diagnostic (secondary, not used to score): 0 detections with at least half their citations from one malicious actor; 0 of those behaviourally unsupported; 0 supported without that share.

Trigger diagnostics (secondary, not used to score): recorded 0, proxy 0, recorded-vs-proxy disagreements 0; supported with a benign trigger 0; unsupported with a malicious trigger 0; trigger from another actor 0.

### credential_brute_force

Sample sizes: 20 runs, 1 variant(s), 5708 events (785 malicious), 60 detections, 20 incidents, 20 malicious actor(s), 0 look-alike actor(s).

| Level | Precision | Recall | F1 |
| --- | --- | --- | --- |
| Detection (recall over actors) | 1.000 (60/60) | 1.000 (20/20), 95% wilson [0.839, 1.000] | not computed (different units) |
| Event | 0.993 (420/423) | 0.535 (420/785) | 0.695 |
| Incident | 1.000 (20/20) | 1.000 (20/20), 95% wilson [0.839, 1.000] | 1.000 |

Detection precision = behaviourally supported detections / detections (§7). Actor recall = malicious actors with at least one supported detection / malicious actors. No detection F1 is formed from them: they count different units. Event precision and recall are over the predicted-positive set P = every cited event. Incident precision and recall use the one-to-one matching (§7.3).

- Malicious evidence coverage (essential evidence of supported detections / malicious events): 0.535 (420/785).
- Citation composition of P (423 events): 420 essential, 3 legitimate context, 0 unrelated (in supported detections), 0 cited only by unsupported findings; 0 malicious events cited but not essential.

- Incidents: 20 matched, 0 fragment, 0 look-alike, 0 false.
- Grouping purity: 1.000 (60/60); completeness: 1.000 (60/60).
- Look-alike actors with a detection: undefined (zero denominator; 0/0); with a malicious verdict: undefined (zero denominator; 0/0).
- Hypothesis top-1 on matched malicious incidents: 1.000 (20/20) (no template for 0).
- Between-variant spread of actor recall: undefined (fewer than 2 variants with malicious actors).

Verdict confusion (rows: incident class; columns: verdict):

| Class | malicious | benign | undetermined |
| --- | --- | --- | --- |
| matched | 20 | 0 | 0 |
| fragment | 0 | 0 | 0 |
| lookalike | 0 | 0 | 0 |
| false | 0 | 0 | 0 |

Malicious evidence coverage per attack phase:

- command_and_control: 0.258 (120/465)
- credential_access: 1.000 (300/300)
- discovery: 0.000 (0/20)

Behavioural support (primary): 60 supported, 0 unsupported findings; 3 supported with legitimate context; 0 supported with unrelated evidence; 0 duplicate emissions.

Per detector (supported / detections): auth.failed_then_successful_login 1.000 (20/20); net.beacon_periodicity 1.000 (20/20); net.first_seen_destination_after_login 1.000 (20/20).

Unsupported findings by reason: none.

Citation-share diagnostic (secondary, not used to score): 60 detections with at least half their citations from one malicious actor; 0 of those behaviourally unsupported; 0 supported without that share.

Trigger diagnostics (secondary, not used to score): recorded 60, proxy 0, recorded-vs-proxy disagreements 0; supported with a benign trigger 0; unsupported with a malicious trigger 0; trigger from another actor 0.

## Per variant

### admin_typo_lookalike

Sample sizes: 20 runs, 1 variant(s), 5003 events (0 malicious), 20 detections, 20 incidents, 0 malicious actor(s), 20 look-alike actor(s).

| Level | Precision | Recall | F1 |
| --- | --- | --- | --- |
| Detection (recall over actors) | 0.000 (0/20) | undefined (zero denominator; 0/0) | not computed (different units) |
| Event | 0.000 (0/80) | undefined (zero denominator; 0/0) | undefined |
| Incident | 0.000 (0/20) | undefined (zero denominator; 0/0) | undefined |

Detection precision = behaviourally supported detections / detections (§7). Actor recall = malicious actors with at least one supported detection / malicious actors. No detection F1 is formed from them: they count different units. Event precision and recall are over the predicted-positive set P = every cited event. Incident precision and recall use the one-to-one matching (§7.3).

- Malicious evidence coverage (essential evidence of supported detections / malicious events): undefined (zero denominator; 0/0).
- Citation composition of P (80 events): 0 essential, 0 legitimate context, 0 unrelated (in supported detections), 80 cited only by unsupported findings; 0 malicious events cited but not essential.

- Incidents: 0 matched, 0 fragment, 20 look-alike, 0 false.
- Grouping purity: 0.000 (0/20); completeness: undefined (zero denominator; 0/0).
- Look-alike actors with a detection: 1.000 (20/20), 95% wilson [0.839, 1.000]; with a malicious verdict: 0.000 (0/20), 95% wilson [0.000, 0.161].
- Hypothesis top-1 on matched malicious incidents: undefined (zero denominator; 0/0) (no template for 0).
- Between-variant spread of actor recall: undefined (fewer than 2 variants with malicious actors).

Verdict confusion (rows: incident class; columns: verdict):

| Class | malicious | benign | undetermined |
| --- | --- | --- | --- |
| matched | 0 | 0 | 0 |
| fragment | 0 | 0 | 0 |
| lookalike | 0 | 20 | 0 |
| false | 0 | 0 | 0 |

Behavioural support (primary): 0 supported, 20 unsupported findings; 0 supported with legitimate context; 0 supported with unrelated evidence; 0 duplicate emissions.

Per detector (supported / detections): auth.failed_then_successful_login 0.000 (0/20).

Unsupported findings by reason: the claimed core event is benign: 20.

Citation-share diagnostic (secondary, not used to score): 0 detections with at least half their citations from one malicious actor; 0 of those behaviourally unsupported; 0 supported without that share.

Trigger diagnostics (secondary, not used to score): recorded 20, proxy 0, recorded-vs-proxy disagreements 0; supported with a benign trigger 0; unsupported with a malicious trigger 0; trigger from another actor 0.

### background_only

Sample sizes: 20 runs, 1 variant(s), 4923 events (0 malicious), 0 detections, 0 incidents, 0 malicious actor(s), 0 look-alike actor(s).

| Level | Precision | Recall | F1 |
| --- | --- | --- | --- |
| Detection (recall over actors) | undefined (zero denominator; 0/0) | undefined (zero denominator; 0/0) | not computed (different units) |
| Event | undefined (zero denominator; 0/0) | undefined (zero denominator; 0/0) | undefined |
| Incident | undefined (zero denominator; 0/0) | undefined (zero denominator; 0/0) | undefined |

Detection precision = behaviourally supported detections / detections (§7). Actor recall = malicious actors with at least one supported detection / malicious actors. No detection F1 is formed from them: they count different units. Event precision and recall are over the predicted-positive set P = every cited event. Incident precision and recall use the one-to-one matching (§7.3).

- Malicious evidence coverage (essential evidence of supported detections / malicious events): undefined (zero denominator; 0/0).
- Citation composition of P (0 events): 0 essential, 0 legitimate context, 0 unrelated (in supported detections), 0 cited only by unsupported findings; 0 malicious events cited but not essential.

- Incidents: 0 matched, 0 fragment, 0 look-alike, 0 false.
- Grouping purity: undefined (zero denominator; 0/0); completeness: undefined (zero denominator; 0/0).
- Look-alike actors with a detection: undefined (zero denominator; 0/0); with a malicious verdict: undefined (zero denominator; 0/0).
- Hypothesis top-1 on matched malicious incidents: undefined (zero denominator; 0/0) (no template for 0).
- Between-variant spread of actor recall: undefined (fewer than 2 variants with malicious actors).

Verdict confusion (rows: incident class; columns: verdict):

| Class | malicious | benign | undetermined |
| --- | --- | --- | --- |
| matched | 0 | 0 | 0 |
| fragment | 0 | 0 | 0 |
| lookalike | 0 | 0 | 0 |
| false | 0 | 0 | 0 |

Behavioural support (primary): 0 supported, 0 unsupported findings; 0 supported with legitimate context; 0 supported with unrelated evidence; 0 duplicate emissions.

Per detector (supported / detections): no detections.

Unsupported findings by reason: none.

Citation-share diagnostic (secondary, not used to score): 0 detections with at least half their citations from one malicious actor; 0 of those behaviourally unsupported; 0 supported without that share.

Trigger diagnostics (secondary, not used to score): recorded 0, proxy 0, recorded-vs-proxy disagreements 0; supported with a benign trigger 0; unsupported with a malicious trigger 0; trigger from another actor 0.

### brute_force_c2

Sample sizes: 20 runs, 1 variant(s), 5708 events (785 malicious), 60 detections, 20 incidents, 20 malicious actor(s), 0 look-alike actor(s).

| Level | Precision | Recall | F1 |
| --- | --- | --- | --- |
| Detection (recall over actors) | 1.000 (60/60) | 1.000 (20/20), 95% wilson [0.839, 1.000] | not computed (different units) |
| Event | 0.993 (420/423) | 0.535 (420/785) | 0.695 |
| Incident | 1.000 (20/20) | 1.000 (20/20), 95% wilson [0.839, 1.000] | 1.000 |

Detection precision = behaviourally supported detections / detections (§7). Actor recall = malicious actors with at least one supported detection / malicious actors. No detection F1 is formed from them: they count different units. Event precision and recall are over the predicted-positive set P = every cited event. Incident precision and recall use the one-to-one matching (§7.3).

- Malicious evidence coverage (essential evidence of supported detections / malicious events): 0.535 (420/785).
- Citation composition of P (423 events): 420 essential, 3 legitimate context, 0 unrelated (in supported detections), 0 cited only by unsupported findings; 0 malicious events cited but not essential.

- Incidents: 20 matched, 0 fragment, 0 look-alike, 0 false.
- Grouping purity: 1.000 (60/60); completeness: 1.000 (60/60).
- Look-alike actors with a detection: undefined (zero denominator; 0/0); with a malicious verdict: undefined (zero denominator; 0/0).
- Hypothesis top-1 on matched malicious incidents: 1.000 (20/20) (no template for 0).
- Between-variant spread of actor recall: undefined (fewer than 2 variants with malicious actors).

Verdict confusion (rows: incident class; columns: verdict):

| Class | malicious | benign | undetermined |
| --- | --- | --- | --- |
| matched | 20 | 0 | 0 |
| fragment | 0 | 0 | 0 |
| lookalike | 0 | 0 | 0 |
| false | 0 | 0 | 0 |

Malicious evidence coverage per attack phase:

- command_and_control: 0.258 (120/465)
- credential_access: 1.000 (300/300)
- discovery: 0.000 (0/20)

Behavioural support (primary): 60 supported, 0 unsupported findings; 3 supported with legitimate context; 0 supported with unrelated evidence; 0 duplicate emissions.

Per detector (supported / detections): auth.failed_then_successful_login 1.000 (20/20); net.beacon_periodicity 1.000 (20/20); net.first_seen_destination_after_login 1.000 (20/20).

Unsupported findings by reason: none.

Citation-share diagnostic (secondary, not used to score): 60 detections with at least half their citations from one malicious actor; 0 of those behaviourally unsupported; 0 supported without that share.

Trigger diagnostics (secondary, not used to score): recorded 60, proxy 0, recorded-vs-proxy disagreements 0; supported with a benign trigger 0; unsupported with a malicious trigger 0; trigger from another actor 0.

## Missed and merged attacks

- Missed (no supported detection): none
- Merged (detected, unmatched): none

## Metric applicability

- detection precision and actor recall (§7.1): implemented
- detection-level F1 (§7.1): not_applicable: precision and recall use different units; needs labelled detection opportunities
- event precision/recall/F1 over cited events; evidence coverage (§7.2): implemented
- incident precision/recall/F1, one-to-one (§7.3): implemented
- grouping purity and completeness (§7.4): implemented
- look-alike detection and verdict rates (§7.6): implemented
- verdicts and hypothesis top-1 (§7.8): implemented
- background false positives per entity-day (§7.5): not_implemented: later milestone of Phase 2
- time to detect (§7.7): not_implemented: later milestone
- technique mapping (§7.9): not_implemented: needs the PR #2 fixture port (later milestone)
- response proposals (§7.10): not_implemented: later milestone
- containment and verification (§7.11): not_implemented: needs the simulator outcome label (later milestone)
- event-level bootstrap intervals (§8.2): not_implemented: later milestone; counts are reported
