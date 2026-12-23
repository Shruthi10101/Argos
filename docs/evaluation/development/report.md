# Argos evaluation: development split

> PROVISIONAL, DEVELOPMENT DATA ONLY. These scenarios were used to build the detectors and hypotheses, so the results show behaviour on familiar data. They are not held-out accuracy and not real-world effectiveness. Repeated seeds of one variant measure seed variability, not generalisation to different scenarios.

## Provenance

- Commit `a6f77e1f573c862aa2eeaf35bffd943e73b553ab`
- Command: `argos eval --split development --out /private/tmp/claude-501/s/586524962456/scratchpad/gateb`
- Manifest `d25800ff2015a8d10173f5fbb47f3e63bd3d5a986ed42ff0d9dfa00989fecc2e` (status open)
- Seeds: 1–20 (20)
- uv.lock `a3caef8b5810aec26dc073b221f047c466b285398edb2d8fed1d8353820352fc`; Python 3.13.18; macOS-15.6.1-arm64-arm-64bit-Mach-O
- Result schema version 5

## Overall

Sample sizes: 600 runs, 30 variant(s), 224663 events (15144 malicious), 876 detections, 446 incidents, 360 malicious actor(s), 340 look-alike actor(s).

| Level | Precision | Recall | F1 |
| --- | --- | --- | --- |
| Detection (recall over actors) | 0.757 (663/876) | 0.769 (277/360), no interval (runs are paired: 30 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply) | not computed (different units) |
| Event | 0.764 (4258/5576) | 0.281 (4258/15144) | 0.411 |
| Incident | 0.570 (254/446) | 0.706 (254/360), no interval (runs are paired: 30 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply) | 0.630 |

Detection precision = behaviourally supported detections / detections (§7). Actor recall = malicious actors with at least one supported detection / malicious actors. No detection F1 is formed from them: they count different units. Event precision and recall are over the predicted-positive set P = every cited event. Incident precision and recall use the one-to-one matching (§7.3).

- Run-level recall (runs with malicious actors in which every one was detected; the run is the independent unit): 0.723 (217/300), no interval (runs are paired: 30 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
- Malicious evidence coverage (essential evidence of supported detections / malicious events): 0.281 (4258/15144).
- Citation composition of P (5576 events): 4258 essential, 86 legitimate context, 0 unrelated (in supported detections), 1232 cited only by unsupported findings; 0 malicious events cited but not essential.

- Incidents: 254 matched, 0 fragment, 192 look-alike, 0 false.
- Grouping purity: 0.677 (593/876); completeness: 0.997 (661/663).
- Look-alike actors with a detection: 0.626 (213/340), no interval (runs are paired: 30 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply); with a malicious verdict: 0.003 (1/340), no interval (runs are paired: 30 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
- Hypothesis top-1 on matched malicious incidents: 0.875 (140/160) (no template for 94).
- Between-variant spread of actor recall: 0.000 to 1.000 over 15 variants.

Verdict confusion (rows: incident class; columns: verdict):

| Class | malicious | benign | undetermined |
| --- | --- | --- | --- |
| matched | 140 | 20 | 94 |
| fragment | 0 | 0 | 0 |
| lookalike | 0 | 112 | 80 |
| false | 0 | 0 | 0 |

Malicious evidence coverage per attack phase:

- collection: 0.000 (0/560)
- command_and_control: 0.142 (1560/11004)
- credential_access: 0.964 (2698/2800)
- discovery: 0.000 (0/180)
- exfiltration: 0.000 (0/600)

Behavioural support (primary): 663 supported, 213 unsupported findings; 86 supported with legitimate context; 0 supported with unrelated evidence; 0 duplicate emissions.

Per detector (supported / detections): auth.failed_then_successful_login 0.575 (180/313); net.beacon_periodicity 0.758 (251/331); net.first_seen_destination_after_login 1.000 (232/232).

Unsupported findings by reason: the claimed core event is benign: 213.

Citation-share diagnostic (secondary, not used to score): 663 detections with at least half their citations from one malicious actor; 0 of those behaviourally unsupported; 0 supported without that share.

Trigger diagnostics (secondary, not used to score): recorded 876, proxy 0, recorded-vs-proxy disagreements 0; supported with a benign trigger 0; unsupported with a malicious trigger 0; trigger from another actor 0.

## Per family

### admin_typo

Sample sizes: 60 runs, 3 variant(s), 19590 events (0 malicious), 40 detections, 40 incidents, 0 malicious actor(s), 60 look-alike actor(s).

| Level | Precision | Recall | F1 |
| --- | --- | --- | --- |
| Detection (recall over actors) | 0.000 (0/40) | undefined (zero denominator; 0/0) | not computed (different units) |
| Event | 0.000 (0/200) | undefined (zero denominator; 0/0) | undefined |
| Incident | 0.000 (0/40) | undefined (zero denominator; 0/0) | undefined |

Detection precision = behaviourally supported detections / detections (§7). Actor recall = malicious actors with at least one supported detection / malicious actors. No detection F1 is formed from them: they count different units. Event precision and recall are over the predicted-positive set P = every cited event. Incident precision and recall use the one-to-one matching (§7.3).

- Run-level recall (runs with malicious actors in which every one was detected; the run is the independent unit): undefined (zero denominator; 0/0).
- Malicious evidence coverage (essential evidence of supported detections / malicious events): undefined (zero denominator; 0/0).
- Citation composition of P (200 events): 0 essential, 0 legitimate context, 0 unrelated (in supported detections), 200 cited only by unsupported findings; 0 malicious events cited but not essential.

- Incidents: 0 matched, 0 fragment, 40 look-alike, 0 false.
- Grouping purity: 0.000 (0/40); completeness: undefined (zero denominator; 0/0).
- Look-alike actors with a detection: 0.667 (40/60), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply); with a malicious verdict: 0.000 (0/60), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
- Hypothesis top-1 on matched malicious incidents: undefined (zero denominator; 0/0) (no template for 0).
- Between-variant spread of actor recall: undefined (fewer than 2 variants with malicious actors).

Verdict confusion (rows: incident class; columns: verdict):

| Class | malicious | benign | undetermined |
| --- | --- | --- | --- |
| matched | 0 | 0 | 0 |
| fragment | 0 | 0 | 0 |
| lookalike | 0 | 40 | 0 |
| false | 0 | 0 | 0 |

Behavioural support (primary): 0 supported, 40 unsupported findings; 0 supported with legitimate context; 0 supported with unrelated evidence; 0 duplicate emissions.

Per detector (supported / detections): auth.failed_then_successful_login 0.000 (0/40).

Unsupported findings by reason: the claimed core event is benign: 40.

Citation-share diagnostic (secondary, not used to score): 0 detections with at least half their citations from one malicious actor; 0 of those behaviourally unsupported; 0 supported without that share.

Trigger diagnostics (secondary, not used to score): recorded 40, proxy 0, recorded-vs-proxy disagreements 0; supported with a benign trigger 0; unsupported with a malicious trigger 0; trigger from another actor 0.

### background_only

Sample sizes: 60 runs, 3 variant(s), 25368 events (0 malicious), 0 detections, 0 incidents, 0 malicious actor(s), 0 look-alike actor(s).

| Level | Precision | Recall | F1 |
| --- | --- | --- | --- |
| Detection (recall over actors) | undefined (zero denominator; 0/0) | undefined (zero denominator; 0/0) | not computed (different units) |
| Event | undefined (zero denominator; 0/0) | undefined (zero denominator; 0/0) | undefined |
| Incident | undefined (zero denominator; 0/0) | undefined (zero denominator; 0/0) | undefined |

Detection precision = behaviourally supported detections / detections (§7). Actor recall = malicious actors with at least one supported detection / malicious actors. No detection F1 is formed from them: they count different units. Event precision and recall are over the predicted-positive set P = every cited event. Incident precision and recall use the one-to-one matching (§7.3).

- Run-level recall (runs with malicious actors in which every one was detected; the run is the independent unit): undefined (zero denominator; 0/0).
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

### benign_auth_failure

Sample sizes: 60 runs, 3 variant(s), 16101 events (0 malicious), 40 detections, 40 incidents, 0 malicious actor(s), 60 look-alike actor(s).

| Level | Precision | Recall | F1 |
| --- | --- | --- | --- |
| Detection (recall over actors) | 0.000 (0/40) | undefined (zero denominator; 0/0) | not computed (different units) |
| Event | 0.000 (0/280) | undefined (zero denominator; 0/0) | undefined |
| Incident | 0.000 (0/40) | undefined (zero denominator; 0/0) | undefined |

Detection precision = behaviourally supported detections / detections (§7). Actor recall = malicious actors with at least one supported detection / malicious actors. No detection F1 is formed from them: they count different units. Event precision and recall are over the predicted-positive set P = every cited event. Incident precision and recall use the one-to-one matching (§7.3).

- Run-level recall (runs with malicious actors in which every one was detected; the run is the independent unit): undefined (zero denominator; 0/0).
- Malicious evidence coverage (essential evidence of supported detections / malicious events): undefined (zero denominator; 0/0).
- Citation composition of P (280 events): 0 essential, 0 legitimate context, 0 unrelated (in supported detections), 280 cited only by unsupported findings; 0 malicious events cited but not essential.

- Incidents: 0 matched, 0 fragment, 40 look-alike, 0 false.
- Grouping purity: 0.000 (0/40); completeness: undefined (zero denominator; 0/0).
- Look-alike actors with a detection: 0.667 (40/60), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply); with a malicious verdict: 0.000 (0/60), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
- Hypothesis top-1 on matched malicious incidents: undefined (zero denominator; 0/0) (no template for 0).
- Between-variant spread of actor recall: undefined (fewer than 2 variants with malicious actors).

Verdict confusion (rows: incident class; columns: verdict):

| Class | malicious | benign | undetermined |
| --- | --- | --- | --- |
| matched | 0 | 0 | 0 |
| fragment | 0 | 0 | 0 |
| lookalike | 0 | 40 | 0 |
| false | 0 | 0 | 0 |

Behavioural support (primary): 0 supported, 40 unsupported findings; 0 supported with legitimate context; 0 supported with unrelated evidence; 0 duplicate emissions.

Per detector (supported / detections): auth.failed_then_successful_login 0.000 (0/40).

Unsupported findings by reason: the claimed core event is benign: 40.

Citation-share diagnostic (secondary, not used to score): 0 detections with at least half their citations from one malicious actor; 0 of those behaviourally unsupported; 0 supported without that share.

Trigger diagnostics (secondary, not used to score): recorded 40, proxy 0, recorded-vs-proxy disagreements 0; supported with a benign trigger 0; unsupported with a malicious trigger 0; trigger from another actor 0.

### c2_beaconing

Sample sizes: 60 runs, 3 variant(s), 20982 events (2600 malicious), 77 detections, 60 incidents, 60 malicious actor(s), 0 look-alike actor(s).

| Level | Precision | Recall | F1 |
| --- | --- | --- | --- |
| Detection (recall over actors) | 1.000 (77/77) | 1.000 (60/60), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply) | not computed (different units) |
| Event | 0.955 (360/377) | 0.138 (360/2600) | 0.242 |
| Incident | 1.000 (60/60) | 1.000 (60/60), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply) | 1.000 |

Detection precision = behaviourally supported detections / detections (§7). Actor recall = malicious actors with at least one supported detection / malicious actors. No detection F1 is formed from them: they count different units. Event precision and recall are over the predicted-positive set P = every cited event. Incident precision and recall use the one-to-one matching (§7.3).

- Run-level recall (runs with malicious actors in which every one was detected; the run is the independent unit): 1.000 (60/60), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
- Malicious evidence coverage (essential evidence of supported detections / malicious events): 0.138 (360/2600).
- Citation composition of P (377 events): 360 essential, 17 legitimate context, 0 unrelated (in supported detections), 0 cited only by unsupported findings; 0 malicious events cited but not essential.

- Incidents: 60 matched, 0 fragment, 0 look-alike, 0 false.
- Grouping purity: 1.000 (77/77); completeness: 1.000 (77/77).
- Look-alike actors with a detection: undefined (zero denominator; 0/0); with a malicious verdict: undefined (zero denominator; 0/0).
- Hypothesis top-1 on matched malicious incidents: undefined (zero denominator; 0/0) (no template for 60).
- Between-variant spread of actor recall: 1.000 to 1.000 over 3 variants.

Verdict confusion (rows: incident class; columns: verdict):

| Class | malicious | benign | undetermined |
| --- | --- | --- | --- |
| matched | 0 | 0 | 60 |
| fragment | 0 | 0 | 0 |
| lookalike | 0 | 0 | 0 |
| false | 0 | 0 | 0 |

Malicious evidence coverage per attack phase:

- command_and_control: 0.138 (360/2600)

Behavioural support (primary): 77 supported, 0 unsupported findings; 17 supported with legitimate context; 0 supported with unrelated evidence; 0 duplicate emissions.

Per detector (supported / detections): net.beacon_periodicity 1.000 (60/60); net.first_seen_destination_after_login 1.000 (17/17).

Unsupported findings by reason: none.

Citation-share diagnostic (secondary, not used to score): 77 detections with at least half their citations from one malicious actor; 0 of those behaviourally unsupported; 0 supported without that share.

Trigger diagnostics (secondary, not used to score): recorded 77, proxy 0, recorded-vs-proxy disagreements 0; supported with a benign trigger 0; unsupported with a malicious trigger 0; trigger from another actor 0.

### credential_brute_force

Sample sizes: 60 runs, 3 variant(s), 24590 events (3065 malicious), 180 detections, 60 incidents, 60 malicious actor(s), 0 look-alike actor(s).

| Level | Precision | Recall | F1 |
| --- | --- | --- | --- |
| Detection (recall over actors) | 1.000 (180/180) | 1.000 (60/60), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply) | not computed (different units) |
| Event | 0.993 (1320/1329) | 0.431 (1320/3065) | 0.601 |
| Incident | 1.000 (60/60) | 1.000 (60/60), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply) | 1.000 |

Detection precision = behaviourally supported detections / detections (§7). Actor recall = malicious actors with at least one supported detection / malicious actors. No detection F1 is formed from them: they count different units. Event precision and recall are over the predicted-positive set P = every cited event. Incident precision and recall use the one-to-one matching (§7.3).

- Run-level recall (runs with malicious actors in which every one was detected; the run is the independent unit): 1.000 (60/60), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
- Malicious evidence coverage (essential evidence of supported detections / malicious events): 0.431 (1320/3065).
- Citation composition of P (1329 events): 1320 essential, 9 legitimate context, 0 unrelated (in supported detections), 0 cited only by unsupported findings; 0 malicious events cited but not essential.

- Incidents: 60 matched, 0 fragment, 0 look-alike, 0 false.
- Grouping purity: 1.000 (180/180); completeness: 1.000 (180/180).
- Look-alike actors with a detection: undefined (zero denominator; 0/0); with a malicious verdict: undefined (zero denominator; 0/0).
- Hypothesis top-1 on matched malicious incidents: 1.000 (60/60) (no template for 0).
- Between-variant spread of actor recall: 1.000 to 1.000 over 3 variants.

Verdict confusion (rows: incident class; columns: verdict):

| Class | malicious | benign | undetermined |
| --- | --- | --- | --- |
| matched | 60 | 0 | 0 |
| fragment | 0 | 0 | 0 |
| lookalike | 0 | 0 | 0 |
| false | 0 | 0 | 0 |

Malicious evidence coverage per attack phase:

- command_and_control: 0.176 (360/2045)
- credential_access: 1.000 (960/960)
- discovery: 0.000 (0/60)

Behavioural support (primary): 180 supported, 0 unsupported findings; 9 supported with legitimate context; 0 supported with unrelated evidence; 0 duplicate emissions.

Per detector (supported / detections): auth.failed_then_successful_login 1.000 (60/60); net.beacon_periodicity 1.000 (60/60); net.first_seen_destination_after_login 1.000 (60/60).

Unsupported findings by reason: none.

Citation-share diagnostic (secondary, not used to score): 180 detections with at least half their citations from one malicious actor; 0 of those behaviourally unsupported; 0 supported without that share.

Trigger diagnostics (secondary, not used to score): recorded 180, proxy 0, recorded-vs-proxy disagreements 0; supported with a benign trigger 0; unsupported with a malicious trigger 0; trigger from another actor 0.

### delayed_delivery

Sample sizes: 60 runs, 3 variant(s), 21356 events (3404 malicious), 141 detections, 70 incidents, 60 malicious actor(s), 20 look-alike actor(s).

| Level | Precision | Recall | F1 |
| --- | --- | --- | --- |
| Detection (recall over actors) | 0.908 (128/141) | 0.950 (57/60), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply) | not computed (different units) |
| Event | 0.901 (698/775) | 0.205 (698/3404) | 0.334 |
| Incident | 0.814 (57/70) | 0.950 (57/60), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply) | 0.877 |

Detection precision = behaviourally supported detections / detections (§7). Actor recall = malicious actors with at least one supported detection / malicious actors. No detection F1 is formed from them: they count different units. Event precision and recall are over the predicted-positive set P = every cited event. Incident precision and recall use the one-to-one matching (§7.3).

- Run-level recall (runs with malicious actors in which every one was detected; the run is the independent unit): 0.950 (57/60), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
- Malicious evidence coverage (essential evidence of supported detections / malicious events): 0.205 (698/3404).
- Citation composition of P (775 events): 698 essential, 25 legitimate context, 0 unrelated (in supported detections), 52 cited only by unsupported findings; 0 malicious events cited but not essential.

- Incidents: 57 matched, 0 fragment, 13 look-alike, 0 false.
- Grouping purity: 0.908 (128/141); completeness: 1.000 (128/128).
- Look-alike actors with a detection: 0.650 (13/20), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply); with a malicious verdict: 0.000 (0/20), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
- Hypothesis top-1 on matched malicious incidents: 1.000 (40/40) (no template for 17).
- Between-variant spread of actor recall: 0.850 to 1.000 over 3 variants.

Verdict confusion (rows: incident class; columns: verdict):

| Class | malicious | benign | undetermined |
| --- | --- | --- | --- |
| matched | 40 | 0 | 17 |
| fragment | 0 | 0 | 0 |
| lookalike | 0 | 13 | 0 |
| false | 0 | 0 | 0 |

Malicious evidence coverage per attack phase:

- command_and_control: 0.086 (240/2804)
- credential_access: 0.818 (458/560)
- discovery: 0.000 (0/40)

Behavioural support (primary): 128 supported, 13 unsupported findings; 25 supported with legitimate context; 0 supported with unrelated evidence; 0 duplicate emissions.

Per detector (supported / detections): auth.failed_then_successful_login 0.755 (40/53); net.beacon_periodicity 1.000 (31/31); net.first_seen_destination_after_login 1.000 (57/57).

Unsupported findings by reason: the claimed core event is benign: 13.

Citation-share diagnostic (secondary, not used to score): 128 detections with at least half their citations from one malicious actor; 0 of those behaviourally unsupported; 0 supported without that share.

Trigger diagnostics (secondary, not used to score): recorded 141, proxy 0, recorded-vs-proxy disagreements 0; supported with a benign trigger 0; unsupported with a malicious trigger 0; trigger from another actor 0.

### insider_exfiltration

Sample sizes: 60 runs, 3 variant(s), 22385 events (860 malicious), 0 detections, 0 incidents, 60 malicious actor(s), 0 look-alike actor(s).

| Level | Precision | Recall | F1 |
| --- | --- | --- | --- |
| Detection (recall over actors) | undefined (zero denominator; 0/0) | 0.000 (0/60), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply) | not computed (different units) |
| Event | undefined (zero denominator; 0/0) | 0.000 (0/860) | undefined |
| Incident | undefined (zero denominator; 0/0) | 0.000 (0/60), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply) | undefined |

Detection precision = behaviourally supported detections / detections (§7). Actor recall = malicious actors with at least one supported detection / malicious actors. No detection F1 is formed from them: they count different units. Event precision and recall are over the predicted-positive set P = every cited event. Incident precision and recall use the one-to-one matching (§7.3).

- Run-level recall (runs with malicious actors in which every one was detected; the run is the independent unit): 0.000 (0/60), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
- Malicious evidence coverage (essential evidence of supported detections / malicious events): 0.000 (0/860).
- Citation composition of P (0 events): 0 essential, 0 legitimate context, 0 unrelated (in supported detections), 0 cited only by unsupported findings; 0 malicious events cited but not essential.

- Incidents: 0 matched, 0 fragment, 0 look-alike, 0 false.
- Grouping purity: undefined (zero denominator; 0/0); completeness: undefined (zero denominator; 0/0).
- Look-alike actors with a detection: undefined (zero denominator; 0/0); with a malicious verdict: undefined (zero denominator; 0/0).
- Hypothesis top-1 on matched malicious incidents: undefined (zero denominator; 0/0) (no template for 0).
- Between-variant spread of actor recall: 0.000 to 0.000 over 3 variants.

Verdict confusion (rows: incident class; columns: verdict):

| Class | malicious | benign | undetermined |
| --- | --- | --- | --- |
| matched | 0 | 0 | 0 |
| fragment | 0 | 0 | 0 |
| lookalike | 0 | 0 | 0 |
| false | 0 | 0 | 0 |

Malicious evidence coverage per attack phase:

- collection: 0.000 (0/440)
- exfiltration: 0.000 (0/420)

Behavioural support (primary): 0 supported, 0 unsupported findings; 0 supported with legitimate context; 0 supported with unrelated evidence; 0 duplicate emissions.

Per detector (supported / detections): no detections.

Unsupported findings by reason: none.

Citation-share diagnostic (secondary, not used to score): 0 detections with at least half their citations from one malicious actor; 0 of those behaviourally unsupported; 0 supported without that share.

Trigger diagnostics (secondary, not used to score): recorded 0, proxy 0, recorded-vs-proxy disagreements 0; supported with a benign trigger 0; unsupported with a malicious trigger 0; trigger from another actor 0.

### mixed_activity

Sample sizes: 60 runs, 3 variant(s), 29943 events (5215 malicious), 338 detections, 116 incidents, 120 malicious actor(s), 80 look-alike actor(s).

| Level | Precision | Recall | F1 |
| --- | --- | --- | --- |
| Detection (recall over actors) | 0.822 (278/338) | 0.833 (100/120), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply) | not computed (different units) |
| Event | 0.834 (1880/2255) | 0.360 (1880/5215) | 0.503 |
| Incident | 0.664 (77/116) | 0.642 (77/120), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply) | 0.653 |

Detection precision = behaviourally supported detections / detections (§7). Actor recall = malicious actors with at least one supported detection / malicious actors. No detection F1 is formed from them: they count different units. Event precision and recall are over the predicted-positive set P = every cited event. Incident precision and recall use the one-to-one matching (§7.3).

- Run-level recall (runs with malicious actors in which every one was detected; the run is the independent unit): 0.667 (40/60), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
- Malicious evidence coverage (essential evidence of supported detections / malicious events): 0.360 (1880/5215).
- Citation composition of P (2255 events): 1880 essential, 35 legitimate context, 0 unrelated (in supported detections), 340 cited only by unsupported findings; 0 malicious events cited but not essential.

- Incidents: 77 matched, 0 fragment, 39 look-alike, 0 false.
- Grouping purity: 0.615 (208/338); completeness: 0.993 (276/278).
- Look-alike actors with a detection: 0.750 (60/80), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply); with a malicious verdict: 0.013 (1/80), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
- Hypothesis top-1 on matched malicious incidents: 0.667 (40/60) (no template for 17).
- Between-variant spread of actor recall: 0.667 to 1.000 over 3 variants.

Verdict confusion (rows: incident class; columns: verdict):

| Class | malicious | benign | undetermined |
| --- | --- | --- | --- |
| matched | 40 | 20 | 17 |
| fragment | 0 | 0 | 0 |
| lookalike | 0 | 19 | 20 |
| false | 0 | 0 | 0 |

Malicious evidence coverage per attack phase:

- collection: 0.000 (0/120)
- command_and_control: 0.169 (600/3555)
- credential_access: 1.000 (1280/1280)
- discovery: 0.000 (0/80)
- exfiltration: 0.000 (0/180)

Behavioural support (primary): 278 supported, 60 unsupported findings; 35 supported with legitimate context; 0 supported with unrelated evidence; 0 duplicate emissions.

Per detector (supported / detections): auth.failed_then_successful_login 0.667 (80/120); net.beacon_periodicity 0.833 (100/120); net.first_seen_destination_after_login 1.000 (98/98).

Unsupported findings by reason: the claimed core event is benign: 60.

Citation-share diagnostic (secondary, not used to score): 278 detections with at least half their citations from one malicious actor; 0 of those behaviourally unsupported; 0 supported without that share.

Trigger diagnostics (secondary, not used to score): recorded 338, proxy 0, recorded-vs-proxy disagreements 0; supported with a benign trigger 0; unsupported with a malicious trigger 0; trigger from another actor 0.

### payroll_export

Sample sizes: 60 runs, 3 variant(s), 23348 events (0 malicious), 0 detections, 0 incidents, 0 malicious actor(s), 60 look-alike actor(s).

| Level | Precision | Recall | F1 |
| --- | --- | --- | --- |
| Detection (recall over actors) | undefined (zero denominator; 0/0) | undefined (zero denominator; 0/0) | not computed (different units) |
| Event | undefined (zero denominator; 0/0) | undefined (zero denominator; 0/0) | undefined |
| Incident | undefined (zero denominator; 0/0) | undefined (zero denominator; 0/0) | undefined |

Detection precision = behaviourally supported detections / detections (§7). Actor recall = malicious actors with at least one supported detection / malicious actors. No detection F1 is formed from them: they count different units. Event precision and recall are over the predicted-positive set P = every cited event. Incident precision and recall use the one-to-one matching (§7.3).

- Run-level recall (runs with malicious actors in which every one was detected; the run is the independent unit): undefined (zero denominator; 0/0).
- Malicious evidence coverage (essential evidence of supported detections / malicious events): undefined (zero denominator; 0/0).
- Citation composition of P (0 events): 0 essential, 0 legitimate context, 0 unrelated (in supported detections), 0 cited only by unsupported findings; 0 malicious events cited but not essential.

- Incidents: 0 matched, 0 fragment, 0 look-alike, 0 false.
- Grouping purity: undefined (zero denominator; 0/0); completeness: undefined (zero denominator; 0/0).
- Look-alike actors with a detection: 0.000 (0/60), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply); with a malicious verdict: 0.000 (0/60), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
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

### software_updater

Sample sizes: 60 runs, 3 variant(s), 21000 events (0 malicious), 60 detections, 60 incidents, 0 malicious actor(s), 60 look-alike actor(s).

| Level | Precision | Recall | F1 |
| --- | --- | --- | --- |
| Detection (recall over actors) | 0.000 (0/60) | undefined (zero denominator; 0/0) | not computed (different units) |
| Event | 0.000 (0/360) | undefined (zero denominator; 0/0) | undefined |
| Incident | 0.000 (0/60) | undefined (zero denominator; 0/0) | undefined |

Detection precision = behaviourally supported detections / detections (§7). Actor recall = malicious actors with at least one supported detection / malicious actors. No detection F1 is formed from them: they count different units. Event precision and recall are over the predicted-positive set P = every cited event. Incident precision and recall use the one-to-one matching (§7.3).

- Run-level recall (runs with malicious actors in which every one was detected; the run is the independent unit): undefined (zero denominator; 0/0).
- Malicious evidence coverage (essential evidence of supported detections / malicious events): undefined (zero denominator; 0/0).
- Citation composition of P (360 events): 0 essential, 0 legitimate context, 0 unrelated (in supported detections), 360 cited only by unsupported findings; 0 malicious events cited but not essential.

- Incidents: 0 matched, 0 fragment, 60 look-alike, 0 false.
- Grouping purity: 0.000 (0/60); completeness: undefined (zero denominator; 0/0).
- Look-alike actors with a detection: 1.000 (60/60), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply); with a malicious verdict: 0.000 (0/60), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
- Hypothesis top-1 on matched malicious incidents: undefined (zero denominator; 0/0) (no template for 0).
- Between-variant spread of actor recall: undefined (fewer than 2 variants with malicious actors).

Verdict confusion (rows: incident class; columns: verdict):

| Class | malicious | benign | undetermined |
| --- | --- | --- | --- |
| matched | 0 | 0 | 0 |
| fragment | 0 | 0 | 0 |
| lookalike | 0 | 0 | 60 |
| false | 0 | 0 | 0 |

Behavioural support (primary): 0 supported, 60 unsupported findings; 0 supported with legitimate context; 0 supported with unrelated evidence; 0 duplicate emissions.

Per detector (supported / detections): net.beacon_periodicity 0.000 (0/60).

Unsupported findings by reason: the claimed core event is benign: 60.

Citation-share diagnostic (secondary, not used to score): 0 detections with at least half their citations from one malicious actor; 0 of those behaviourally unsupported; 0 supported without that share.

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

- Run-level recall (runs with malicious actors in which every one was detected; the run is the independent unit): undefined (zero denominator; 0/0).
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

- Run-level recall (runs with malicious actors in which every one was detected; the run is the independent unit): undefined (zero denominator; 0/0).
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

- Run-level recall (runs with malicious actors in which every one was detected; the run is the independent unit): 1.000 (20/20), 95% wilson [0.839, 1.000].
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

### dev-bg-02

Sample sizes: 20 runs, 1 variant(s), 17314 events (0 malicious), 0 detections, 0 incidents, 0 malicious actor(s), 0 look-alike actor(s).

| Level | Precision | Recall | F1 |
| --- | --- | --- | --- |
| Detection (recall over actors) | undefined (zero denominator; 0/0) | undefined (zero denominator; 0/0) | not computed (different units) |
| Event | undefined (zero denominator; 0/0) | undefined (zero denominator; 0/0) | undefined |
| Incident | undefined (zero denominator; 0/0) | undefined (zero denominator; 0/0) | undefined |

Detection precision = behaviourally supported detections / detections (§7). Actor recall = malicious actors with at least one supported detection / malicious actors. No detection F1 is formed from them: they count different units. Event precision and recall are over the predicted-positive set P = every cited event. Incident precision and recall use the one-to-one matching (§7.3).

- Run-level recall (runs with malicious actors in which every one was detected; the run is the independent unit): undefined (zero denominator; 0/0).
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

### dev-bg-03

Sample sizes: 20 runs, 1 variant(s), 3131 events (0 malicious), 0 detections, 0 incidents, 0 malicious actor(s), 0 look-alike actor(s).

| Level | Precision | Recall | F1 |
| --- | --- | --- | --- |
| Detection (recall over actors) | undefined (zero denominator; 0/0) | undefined (zero denominator; 0/0) | not computed (different units) |
| Event | undefined (zero denominator; 0/0) | undefined (zero denominator; 0/0) | undefined |
| Incident | undefined (zero denominator; 0/0) | undefined (zero denominator; 0/0) | undefined |

Detection precision = behaviourally supported detections / detections (§7). Actor recall = malicious actors with at least one supported detection / malicious actors. No detection F1 is formed from them: they count different units. Event precision and recall are over the predicted-positive set P = every cited event. Incident precision and recall use the one-to-one matching (§7.3).

- Run-level recall (runs with malicious actors in which every one was detected; the run is the independent unit): undefined (zero denominator; 0/0).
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

### dev-c2b-01

Sample sizes: 20 runs, 1 variant(s), 5531 events (608 malicious), 20 detections, 20 incidents, 20 malicious actor(s), 0 look-alike actor(s).

| Level | Precision | Recall | F1 |
| --- | --- | --- | --- |
| Detection (recall over actors) | 1.000 (20/20) | 1.000 (20/20), 95% wilson [0.839, 1.000] | not computed (different units) |
| Event | 1.000 (120/120) | 0.197 (120/608) | 0.330 |
| Incident | 1.000 (20/20) | 1.000 (20/20), 95% wilson [0.839, 1.000] | 1.000 |

Detection precision = behaviourally supported detections / detections (§7). Actor recall = malicious actors with at least one supported detection / malicious actors. No detection F1 is formed from them: they count different units. Event precision and recall are over the predicted-positive set P = every cited event. Incident precision and recall use the one-to-one matching (§7.3).

- Run-level recall (runs with malicious actors in which every one was detected; the run is the independent unit): 1.000 (20/20), 95% wilson [0.839, 1.000].
- Malicious evidence coverage (essential evidence of supported detections / malicious events): 0.197 (120/608).
- Citation composition of P (120 events): 120 essential, 0 legitimate context, 0 unrelated (in supported detections), 0 cited only by unsupported findings; 0 malicious events cited but not essential.

- Incidents: 20 matched, 0 fragment, 0 look-alike, 0 false.
- Grouping purity: 1.000 (20/20); completeness: 1.000 (20/20).
- Look-alike actors with a detection: undefined (zero denominator; 0/0); with a malicious verdict: undefined (zero denominator; 0/0).
- Hypothesis top-1 on matched malicious incidents: undefined (zero denominator; 0/0) (no template for 20).
- Between-variant spread of actor recall: undefined (fewer than 2 variants with malicious actors).

Verdict confusion (rows: incident class; columns: verdict):

| Class | malicious | benign | undetermined |
| --- | --- | --- | --- |
| matched | 0 | 0 | 20 |
| fragment | 0 | 0 | 0 |
| lookalike | 0 | 0 | 0 |
| false | 0 | 0 | 0 |

Malicious evidence coverage per attack phase:

- command_and_control: 0.197 (120/608)

Behavioural support (primary): 20 supported, 0 unsupported findings; 0 supported with legitimate context; 0 supported with unrelated evidence; 0 duplicate emissions.

Per detector (supported / detections): net.beacon_periodicity 1.000 (20/20).

Unsupported findings by reason: none.

Citation-share diagnostic (secondary, not used to score): 20 detections with at least half their citations from one malicious actor; 0 of those behaviourally unsupported; 0 supported without that share.

Trigger diagnostics (secondary, not used to score): recorded 20, proxy 0, recorded-vs-proxy disagreements 0; supported with a benign trigger 0; unsupported with a malicious trigger 0; trigger from another actor 0.

### dev-c2b-02

Sample sizes: 20 runs, 1 variant(s), 12454 events (1612 malicious), 37 detections, 20 incidents, 20 malicious actor(s), 0 look-alike actor(s).

| Level | Precision | Recall | F1 |
| --- | --- | --- | --- |
| Detection (recall over actors) | 1.000 (37/37) | 1.000 (20/20), 95% wilson [0.839, 1.000] | not computed (different units) |
| Event | 0.876 (120/137) | 0.074 (120/1612) | 0.137 |
| Incident | 1.000 (20/20) | 1.000 (20/20), 95% wilson [0.839, 1.000] | 1.000 |

Detection precision = behaviourally supported detections / detections (§7). Actor recall = malicious actors with at least one supported detection / malicious actors. No detection F1 is formed from them: they count different units. Event precision and recall are over the predicted-positive set P = every cited event. Incident precision and recall use the one-to-one matching (§7.3).

- Run-level recall (runs with malicious actors in which every one was detected; the run is the independent unit): 1.000 (20/20), 95% wilson [0.839, 1.000].
- Malicious evidence coverage (essential evidence of supported detections / malicious events): 0.074 (120/1612).
- Citation composition of P (137 events): 120 essential, 17 legitimate context, 0 unrelated (in supported detections), 0 cited only by unsupported findings; 0 malicious events cited but not essential.

- Incidents: 20 matched, 0 fragment, 0 look-alike, 0 false.
- Grouping purity: 1.000 (37/37); completeness: 1.000 (37/37).
- Look-alike actors with a detection: undefined (zero denominator; 0/0); with a malicious verdict: undefined (zero denominator; 0/0).
- Hypothesis top-1 on matched malicious incidents: undefined (zero denominator; 0/0) (no template for 20).
- Between-variant spread of actor recall: undefined (fewer than 2 variants with malicious actors).

Verdict confusion (rows: incident class; columns: verdict):

| Class | malicious | benign | undetermined |
| --- | --- | --- | --- |
| matched | 0 | 0 | 20 |
| fragment | 0 | 0 | 0 |
| lookalike | 0 | 0 | 0 |
| false | 0 | 0 | 0 |

Malicious evidence coverage per attack phase:

- command_and_control: 0.074 (120/1612)

Behavioural support (primary): 37 supported, 0 unsupported findings; 17 supported with legitimate context; 0 supported with unrelated evidence; 0 duplicate emissions.

Per detector (supported / detections): net.beacon_periodicity 1.000 (20/20); net.first_seen_destination_after_login 1.000 (17/17).

Unsupported findings by reason: none.

Citation-share diagnostic (secondary, not used to score): 37 detections with at least half their citations from one malicious actor; 0 of those behaviourally unsupported; 0 supported without that share.

Trigger diagnostics (secondary, not used to score): recorded 37, proxy 0, recorded-vs-proxy disagreements 0; supported with a benign trigger 0; unsupported with a malicious trigger 0; trigger from another actor 0.

### dev-c2b-03

Sample sizes: 20 runs, 1 variant(s), 2997 events (380 malicious), 20 detections, 20 incidents, 20 malicious actor(s), 0 look-alike actor(s).

| Level | Precision | Recall | F1 |
| --- | --- | --- | --- |
| Detection (recall over actors) | 1.000 (20/20) | 1.000 (20/20), 95% wilson [0.839, 1.000] | not computed (different units) |
| Event | 1.000 (120/120) | 0.316 (120/380) | 0.480 |
| Incident | 1.000 (20/20) | 1.000 (20/20), 95% wilson [0.839, 1.000] | 1.000 |

Detection precision = behaviourally supported detections / detections (§7). Actor recall = malicious actors with at least one supported detection / malicious actors. No detection F1 is formed from them: they count different units. Event precision and recall are over the predicted-positive set P = every cited event. Incident precision and recall use the one-to-one matching (§7.3).

- Run-level recall (runs with malicious actors in which every one was detected; the run is the independent unit): 1.000 (20/20), 95% wilson [0.839, 1.000].
- Malicious evidence coverage (essential evidence of supported detections / malicious events): 0.316 (120/380).
- Citation composition of P (120 events): 120 essential, 0 legitimate context, 0 unrelated (in supported detections), 0 cited only by unsupported findings; 0 malicious events cited but not essential.

- Incidents: 20 matched, 0 fragment, 0 look-alike, 0 false.
- Grouping purity: 1.000 (20/20); completeness: 1.000 (20/20).
- Look-alike actors with a detection: undefined (zero denominator; 0/0); with a malicious verdict: undefined (zero denominator; 0/0).
- Hypothesis top-1 on matched malicious incidents: undefined (zero denominator; 0/0) (no template for 20).
- Between-variant spread of actor recall: undefined (fewer than 2 variants with malicious actors).

Verdict confusion (rows: incident class; columns: verdict):

| Class | malicious | benign | undetermined |
| --- | --- | --- | --- |
| matched | 0 | 0 | 20 |
| fragment | 0 | 0 | 0 |
| lookalike | 0 | 0 | 0 |
| false | 0 | 0 | 0 |

Malicious evidence coverage per attack phase:

- command_and_control: 0.316 (120/380)

Behavioural support (primary): 20 supported, 0 unsupported findings; 0 supported with legitimate context; 0 supported with unrelated evidence; 0 duplicate emissions.

Per detector (supported / detections): net.beacon_periodicity 1.000 (20/20).

Unsupported findings by reason: none.

Citation-share diagnostic (secondary, not used to score): 20 detections with at least half their citations from one malicious actor; 0 of those behaviourally unsupported; 0 supported without that share.

Trigger diagnostics (secondary, not used to score): recorded 20, proxy 0, recorded-vs-proxy disagreements 0; supported with a benign trigger 0; unsupported with a malicious trigger 0; trigger from another actor 0.

### dev-cbf-02

Sample sizes: 20 runs, 1 variant(s), 16237 events (1742 malicious), 60 detections, 20 incidents, 20 malicious actor(s), 0 look-alike actor(s).

| Level | Precision | Recall | F1 |
| --- | --- | --- | --- |
| Detection (recall over actors) | 1.000 (60/60) | 1.000 (20/20), 95% wilson [0.839, 1.000] | not computed (different units) |
| Event | 0.994 (640/644) | 0.367 (640/1742) | 0.536 |
| Incident | 1.000 (20/20) | 1.000 (20/20), 95% wilson [0.839, 1.000] | 1.000 |

Detection precision = behaviourally supported detections / detections (§7). Actor recall = malicious actors with at least one supported detection / malicious actors. No detection F1 is formed from them: they count different units. Event precision and recall are over the predicted-positive set P = every cited event. Incident precision and recall use the one-to-one matching (§7.3).

- Run-level recall (runs with malicious actors in which every one was detected; the run is the independent unit): 1.000 (20/20), 95% wilson [0.839, 1.000].
- Malicious evidence coverage (essential evidence of supported detections / malicious events): 0.367 (640/1742).
- Citation composition of P (644 events): 640 essential, 4 legitimate context, 0 unrelated (in supported detections), 0 cited only by unsupported findings; 0 malicious events cited but not essential.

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

- command_and_control: 0.100 (120/1202)
- credential_access: 1.000 (520/520)
- discovery: 0.000 (0/20)

Behavioural support (primary): 60 supported, 0 unsupported findings; 4 supported with legitimate context; 0 supported with unrelated evidence; 0 duplicate emissions.

Per detector (supported / detections): auth.failed_then_successful_login 1.000 (20/20); net.beacon_periodicity 1.000 (20/20); net.first_seen_destination_after_login 1.000 (20/20).

Unsupported findings by reason: none.

Citation-share diagnostic (secondary, not used to score): 60 detections with at least half their citations from one malicious actor; 0 of those behaviourally unsupported; 0 supported without that share.

Trigger diagnostics (secondary, not used to score): recorded 60, proxy 0, recorded-vs-proxy disagreements 0; supported with a benign trigger 0; unsupported with a malicious trigger 0; trigger from another actor 0.

### dev-cbf-03

Sample sizes: 20 runs, 1 variant(s), 2645 events (538 malicious), 60 detections, 20 incidents, 20 malicious actor(s), 0 look-alike actor(s).

| Level | Precision | Recall | F1 |
| --- | --- | --- | --- |
| Detection (recall over actors) | 1.000 (60/60) | 1.000 (20/20), 95% wilson [0.839, 1.000] | not computed (different units) |
| Event | 0.992 (260/262) | 0.483 (260/538) | 0.650 |
| Incident | 1.000 (20/20) | 1.000 (20/20), 95% wilson [0.839, 1.000] | 1.000 |

Detection precision = behaviourally supported detections / detections (§7). Actor recall = malicious actors with at least one supported detection / malicious actors. No detection F1 is formed from them: they count different units. Event precision and recall are over the predicted-positive set P = every cited event. Incident precision and recall use the one-to-one matching (§7.3).

- Run-level recall (runs with malicious actors in which every one was detected; the run is the independent unit): 1.000 (20/20), 95% wilson [0.839, 1.000].
- Malicious evidence coverage (essential evidence of supported detections / malicious events): 0.483 (260/538).
- Citation composition of P (262 events): 260 essential, 2 legitimate context, 0 unrelated (in supported detections), 0 cited only by unsupported findings; 0 malicious events cited but not essential.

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

- command_and_control: 0.317 (120/378)
- credential_access: 1.000 (140/140)
- discovery: 0.000 (0/20)

Behavioural support (primary): 60 supported, 0 unsupported findings; 2 supported with legitimate context; 0 supported with unrelated evidence; 0 duplicate emissions.

Per detector (supported / detections): auth.failed_then_successful_login 1.000 (20/20); net.beacon_periodicity 1.000 (20/20); net.first_seen_destination_after_login 1.000 (20/20).

Unsupported findings by reason: none.

Citation-share diagnostic (secondary, not used to score): 60 detections with at least half their citations from one malicious actor; 0 of those behaviourally unsupported; 0 supported without that share.

Trigger diagnostics (secondary, not used to score): recorded 60, proxy 0, recorded-vs-proxy disagreements 0; supported with a benign trigger 0; unsupported with a malicious trigger 0; trigger from another actor 0.

### dev-dly-01

Sample sizes: 20 runs, 1 variant(s), 5708 events (785 malicious), 60 detections, 20 incidents, 20 malicious actor(s), 0 look-alike actor(s).

| Level | Precision | Recall | F1 |
| --- | --- | --- | --- |
| Detection (recall over actors) | 1.000 (60/60) | 1.000 (20/20), 95% wilson [0.839, 1.000] | not computed (different units) |
| Event | 0.992 (366/369) | 0.466 (366/785) | 0.634 |
| Incident | 1.000 (20/20) | 1.000 (20/20), 95% wilson [0.839, 1.000] | 1.000 |

Detection precision = behaviourally supported detections / detections (§7). Actor recall = malicious actors with at least one supported detection / malicious actors. No detection F1 is formed from them: they count different units. Event precision and recall are over the predicted-positive set P = every cited event. Incident precision and recall use the one-to-one matching (§7.3).

- Run-level recall (runs with malicious actors in which every one was detected; the run is the independent unit): 1.000 (20/20), 95% wilson [0.839, 1.000].
- Malicious evidence coverage (essential evidence of supported detections / malicious events): 0.466 (366/785).
- Citation composition of P (369 events): 366 essential, 3 legitimate context, 0 unrelated (in supported detections), 0 cited only by unsupported findings; 0 malicious events cited but not essential.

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
- credential_access: 0.820 (246/300)
- discovery: 0.000 (0/20)

Behavioural support (primary): 60 supported, 0 unsupported findings; 3 supported with legitimate context; 0 supported with unrelated evidence; 0 duplicate emissions.

Per detector (supported / detections): auth.failed_then_successful_login 1.000 (20/20); net.beacon_periodicity 1.000 (20/20); net.first_seen_destination_after_login 1.000 (20/20).

Unsupported findings by reason: none.

Citation-share diagnostic (secondary, not used to score): 60 detections with at least half their citations from one malicious actor; 0 of those behaviourally unsupported; 0 supported without that share.

Trigger diagnostics (secondary, not used to score): recorded 60, proxy 0, recorded-vs-proxy disagreements 0; supported with a benign trigger 0; unsupported with a malicious trigger 0; trigger from another actor 0.

### dev-dly-02

Sample sizes: 20 runs, 1 variant(s), 12454 events (1612 malicious), 17 detections, 17 incidents, 20 malicious actor(s), 0 look-alike actor(s).

| Level | Precision | Recall | F1 |
| --- | --- | --- | --- |
| Detection (recall over actors) | 1.000 (17/17) | 0.850 (17/20), 95% wilson [0.640, 0.948] | not computed (different units) |
| Event | 0.500 (17/34) | 0.011 (17/1612) | 0.021 |
| Incident | 1.000 (17/17) | 0.850 (17/20), 95% wilson [0.640, 0.948] | 0.919 |

Detection precision = behaviourally supported detections / detections (§7). Actor recall = malicious actors with at least one supported detection / malicious actors. No detection F1 is formed from them: they count different units. Event precision and recall are over the predicted-positive set P = every cited event. Incident precision and recall use the one-to-one matching (§7.3).

- Run-level recall (runs with malicious actors in which every one was detected; the run is the independent unit): 0.850 (17/20), 95% wilson [0.640, 0.948].
- Malicious evidence coverage (essential evidence of supported detections / malicious events): 0.011 (17/1612).
- Citation composition of P (34 events): 17 essential, 17 legitimate context, 0 unrelated (in supported detections), 0 cited only by unsupported findings; 0 malicious events cited but not essential.

- Incidents: 17 matched, 0 fragment, 0 look-alike, 0 false.
- Grouping purity: 1.000 (17/17); completeness: 1.000 (17/17).
- Look-alike actors with a detection: undefined (zero denominator; 0/0); with a malicious verdict: undefined (zero denominator; 0/0).
- Hypothesis top-1 on matched malicious incidents: undefined (zero denominator; 0/0) (no template for 17).
- Between-variant spread of actor recall: undefined (fewer than 2 variants with malicious actors).

Verdict confusion (rows: incident class; columns: verdict):

| Class | malicious | benign | undetermined |
| --- | --- | --- | --- |
| matched | 0 | 0 | 17 |
| fragment | 0 | 0 | 0 |
| lookalike | 0 | 0 | 0 |
| false | 0 | 0 | 0 |

Malicious evidence coverage per attack phase:

- command_and_control: 0.011 (17/1612)

Behavioural support (primary): 17 supported, 0 unsupported findings; 17 supported with legitimate context; 0 supported with unrelated evidence; 0 duplicate emissions.

Per detector (supported / detections): net.first_seen_destination_after_login 1.000 (17/17).

Unsupported findings by reason: none.

Citation-share diagnostic (secondary, not used to score): 17 detections with at least half their citations from one malicious actor; 0 of those behaviourally unsupported; 0 supported without that share.

Trigger diagnostics (secondary, not used to score): recorded 17, proxy 0, recorded-vs-proxy disagreements 0; supported with a benign trigger 0; unsupported with a malicious trigger 0; trigger from another actor 0.

### dev-dly-03

Sample sizes: 20 runs, 1 variant(s), 3194 events (1007 malicious), 64 detections, 33 incidents, 20 malicious actor(s), 20 look-alike actor(s).

| Level | Precision | Recall | F1 |
| --- | --- | --- | --- |
| Detection (recall over actors) | 0.797 (51/64) | 1.000 (20/20), 95% wilson [0.839, 1.000] | not computed (different units) |
| Event | 0.847 (315/372) | 0.313 (315/1007) | 0.457 |
| Incident | 0.606 (20/33) | 1.000 (20/20), 95% wilson [0.839, 1.000] | 0.755 |

Detection precision = behaviourally supported detections / detections (§7). Actor recall = malicious actors with at least one supported detection / malicious actors. No detection F1 is formed from them: they count different units. Event precision and recall are over the predicted-positive set P = every cited event. Incident precision and recall use the one-to-one matching (§7.3).

- Run-level recall (runs with malicious actors in which every one was detected; the run is the independent unit): 1.000 (20/20), 95% wilson [0.839, 1.000].
- Malicious evidence coverage (essential evidence of supported detections / malicious events): 0.313 (315/1007).
- Citation composition of P (372 events): 315 essential, 5 legitimate context, 0 unrelated (in supported detections), 52 cited only by unsupported findings; 0 malicious events cited but not essential.

- Incidents: 20 matched, 0 fragment, 13 look-alike, 0 false.
- Grouping purity: 0.797 (51/64); completeness: 1.000 (51/51).
- Look-alike actors with a detection: 0.650 (13/20), 95% wilson [0.433, 0.819]; with a malicious verdict: 0.000 (0/20), 95% wilson [0.000, 0.161].
- Hypothesis top-1 on matched malicious incidents: 1.000 (20/20) (no template for 0).
- Between-variant spread of actor recall: undefined (fewer than 2 variants with malicious actors).

Verdict confusion (rows: incident class; columns: verdict):

| Class | malicious | benign | undetermined |
| --- | --- | --- | --- |
| matched | 20 | 0 | 0 |
| fragment | 0 | 0 | 0 |
| lookalike | 0 | 13 | 0 |
| false | 0 | 0 | 0 |

Malicious evidence coverage per attack phase:

- command_and_control: 0.142 (103/727)
- credential_access: 0.815 (212/260)
- discovery: 0.000 (0/20)

Behavioural support (primary): 51 supported, 13 unsupported findings; 5 supported with legitimate context; 0 supported with unrelated evidence; 0 duplicate emissions.

Per detector (supported / detections): auth.failed_then_successful_login 0.606 (20/33); net.beacon_periodicity 1.000 (11/11); net.first_seen_destination_after_login 1.000 (20/20).

Unsupported findings by reason: the claimed core event is benign: 13.

Citation-share diagnostic (secondary, not used to score): 51 detections with at least half their citations from one malicious actor; 0 of those behaviourally unsupported; 0 supported without that share.

Trigger diagnostics (secondary, not used to score): recorded 64, proxy 0, recorded-vs-proxy disagreements 0; supported with a benign trigger 0; unsupported with a malicious trigger 0; trigger from another actor 0.

### dev-ins-01

Sample sizes: 20 runs, 1 variant(s), 5163 events (240 malicious), 0 detections, 0 incidents, 20 malicious actor(s), 0 look-alike actor(s).

| Level | Precision | Recall | F1 |
| --- | --- | --- | --- |
| Detection (recall over actors) | undefined (zero denominator; 0/0) | 0.000 (0/20), 95% wilson [0.000, 0.161] | not computed (different units) |
| Event | undefined (zero denominator; 0/0) | 0.000 (0/240) | undefined |
| Incident | undefined (zero denominator; 0/0) | 0.000 (0/20), 95% wilson [0.000, 0.161] | undefined |

Detection precision = behaviourally supported detections / detections (§7). Actor recall = malicious actors with at least one supported detection / malicious actors. No detection F1 is formed from them: they count different units. Event precision and recall are over the predicted-positive set P = every cited event. Incident precision and recall use the one-to-one matching (§7.3).

- Run-level recall (runs with malicious actors in which every one was detected; the run is the independent unit): 0.000 (0/20), 95% wilson [0.000, 0.161].
- Malicious evidence coverage (essential evidence of supported detections / malicious events): 0.000 (0/240).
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

Malicious evidence coverage per attack phase:

- collection: 0.000 (0/120)
- exfiltration: 0.000 (0/120)

Behavioural support (primary): 0 supported, 0 unsupported findings; 0 supported with legitimate context; 0 supported with unrelated evidence; 0 duplicate emissions.

Per detector (supported / detections): no detections.

Unsupported findings by reason: none.

Citation-share diagnostic (secondary, not used to score): 0 detections with at least half their citations from one malicious actor; 0 of those behaviourally unsupported; 0 supported without that share.

Trigger diagnostics (secondary, not used to score): recorded 0, proxy 0, recorded-vs-proxy disagreements 0; supported with a benign trigger 0; unsupported with a malicious trigger 0; trigger from another actor 0.

### dev-ins-02

Sample sizes: 20 runs, 1 variant(s), 14915 events (420 malicious), 0 detections, 0 incidents, 20 malicious actor(s), 0 look-alike actor(s).

| Level | Precision | Recall | F1 |
| --- | --- | --- | --- |
| Detection (recall over actors) | undefined (zero denominator; 0/0) | 0.000 (0/20), 95% wilson [0.000, 0.161] | not computed (different units) |
| Event | undefined (zero denominator; 0/0) | 0.000 (0/420) | undefined |
| Incident | undefined (zero denominator; 0/0) | 0.000 (0/20), 95% wilson [0.000, 0.161] | undefined |

Detection precision = behaviourally supported detections / detections (§7). Actor recall = malicious actors with at least one supported detection / malicious actors. No detection F1 is formed from them: they count different units. Event precision and recall are over the predicted-positive set P = every cited event. Incident precision and recall use the one-to-one matching (§7.3).

- Run-level recall (runs with malicious actors in which every one was detected; the run is the independent unit): 0.000 (0/20), 95% wilson [0.000, 0.161].
- Malicious evidence coverage (essential evidence of supported detections / malicious events): 0.000 (0/420).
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

Malicious evidence coverage per attack phase:

- collection: 0.000 (0/240)
- exfiltration: 0.000 (0/180)

Behavioural support (primary): 0 supported, 0 unsupported findings; 0 supported with legitimate context; 0 supported with unrelated evidence; 0 duplicate emissions.

Per detector (supported / detections): no detections.

Unsupported findings by reason: none.

Citation-share diagnostic (secondary, not used to score): 0 detections with at least half their citations from one malicious actor; 0 of those behaviourally unsupported; 0 supported without that share.

Trigger diagnostics (secondary, not used to score): recorded 0, proxy 0, recorded-vs-proxy disagreements 0; supported with a benign trigger 0; unsupported with a malicious trigger 0; trigger from another actor 0.

### dev-ins-03

Sample sizes: 20 runs, 1 variant(s), 2307 events (200 malicious), 0 detections, 0 incidents, 20 malicious actor(s), 0 look-alike actor(s).

| Level | Precision | Recall | F1 |
| --- | --- | --- | --- |
| Detection (recall over actors) | undefined (zero denominator; 0/0) | 0.000 (0/20), 95% wilson [0.000, 0.161] | not computed (different units) |
| Event | undefined (zero denominator; 0/0) | 0.000 (0/200) | undefined |
| Incident | undefined (zero denominator; 0/0) | 0.000 (0/20), 95% wilson [0.000, 0.161] | undefined |

Detection precision = behaviourally supported detections / detections (§7). Actor recall = malicious actors with at least one supported detection / malicious actors. No detection F1 is formed from them: they count different units. Event precision and recall are over the predicted-positive set P = every cited event. Incident precision and recall use the one-to-one matching (§7.3).

- Run-level recall (runs with malicious actors in which every one was detected; the run is the independent unit): 0.000 (0/20), 95% wilson [0.000, 0.161].
- Malicious evidence coverage (essential evidence of supported detections / malicious events): 0.000 (0/200).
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

Malicious evidence coverage per attack phase:

- collection: 0.000 (0/80)
- exfiltration: 0.000 (0/120)

Behavioural support (primary): 0 supported, 0 unsupported findings; 0 supported with legitimate context; 0 supported with unrelated evidence; 0 duplicate emissions.

Per detector (supported / detections): no detections.

Unsupported findings by reason: none.

Citation-share diagnostic (secondary, not used to score): 0 detections with at least half their citations from one malicious actor; 0 of those behaviourally unsupported; 0 supported without that share.

Trigger diagnostics (secondary, not used to score): recorded 0, proxy 0, recorded-vs-proxy disagreements 0; supported with a benign trigger 0; unsupported with a malicious trigger 0; trigger from another actor 0.

### dev-mix-01

Sample sizes: 20 runs, 1 variant(s), 7328 events (865 malicious), 100 detections, 59 incidents, 20 malicious actor(s), 40 look-alike actor(s).

| Level | Precision | Recall | F1 |
| --- | --- | --- | --- |
| Detection (recall over actors) | 0.600 (60/100) | 1.000 (20/20), 95% wilson [0.839, 1.000] | not computed (different units) |
| Event | 0.674 (420/623) | 0.486 (420/865) | 0.565 |
| Incident | 0.339 (20/59) | 1.000 (20/20), 95% wilson [0.839, 1.000] | 0.506 |

Detection precision = behaviourally supported detections / detections (§7). Actor recall = malicious actors with at least one supported detection / malicious actors. No detection F1 is formed from them: they count different units. Event precision and recall are over the predicted-positive set P = every cited event. Incident precision and recall use the one-to-one matching (§7.3).

- Run-level recall (runs with malicious actors in which every one was detected; the run is the independent unit): 1.000 (20/20), 95% wilson [0.839, 1.000].
- Malicious evidence coverage (essential evidence of supported detections / malicious events): 0.486 (420/865).
- Citation composition of P (623 events): 420 essential, 3 legitimate context, 0 unrelated (in supported detections), 200 cited only by unsupported findings; 0 malicious events cited but not essential.

- Incidents: 20 matched, 0 fragment, 39 look-alike, 0 false.
- Grouping purity: 0.600 (60/100); completeness: 1.000 (60/60).
- Look-alike actors with a detection: 1.000 (40/40), no interval (units are clustered: 20 run(s) contribute more than one; an independent-unit Wilson interval does not apply); with a malicious verdict: 0.025 (1/40), no interval (units are clustered: 20 run(s) contribute more than one; an independent-unit Wilson interval does not apply).
- Hypothesis top-1 on matched malicious incidents: 1.000 (20/20) (no template for 0).
- Between-variant spread of actor recall: undefined (fewer than 2 variants with malicious actors).

Verdict confusion (rows: incident class; columns: verdict):

| Class | malicious | benign | undetermined |
| --- | --- | --- | --- |
| matched | 20 | 0 | 0 |
| fragment | 0 | 0 | 0 |
| lookalike | 0 | 19 | 20 |
| false | 0 | 0 | 0 |

Malicious evidence coverage per attack phase:

- command_and_control: 0.220 (120/545)
- credential_access: 1.000 (300/300)
- discovery: 0.000 (0/20)

Behavioural support (primary): 60 supported, 40 unsupported findings; 3 supported with legitimate context; 0 supported with unrelated evidence; 0 duplicate emissions.

Per detector (supported / detections): auth.failed_then_successful_login 0.500 (20/40); net.beacon_periodicity 0.500 (20/40); net.first_seen_destination_after_login 1.000 (20/20).

Unsupported findings by reason: the claimed core event is benign: 40.

Citation-share diagnostic (secondary, not used to score): 60 detections with at least half their citations from one malicious actor; 0 of those behaviourally unsupported; 0 supported without that share.

Trigger diagnostics (secondary, not used to score): recorded 100, proxy 0, recorded-vs-proxy disagreements 0; supported with a benign trigger 0; unsupported with a malicious trigger 0; trigger from another actor 0.

### dev-mix-02

Sample sizes: 20 runs, 1 variant(s), 18418 events (2400 malicious), 98 detections, 37 incidents, 60 malicious actor(s), 20 look-alike actor(s).

| Level | Precision | Recall | F1 |
| --- | --- | --- | --- |
| Detection (recall over actors) | 1.000 (98/98) | 0.667 (40/60), no interval (units are clustered: 20 run(s) contribute more than one; an independent-unit Wilson interval does not apply) | not computed (different units) |
| Event | 0.960 (620/646) | 0.258 (620/2400) | 0.407 |
| Incident | 1.000 (37/37) | 0.617 (37/60), no interval (units are clustered: 20 run(s) contribute more than one; an independent-unit Wilson interval does not apply) | 0.763 |

Detection precision = behaviourally supported detections / detections (§7). Actor recall = malicious actors with at least one supported detection / malicious actors. No detection F1 is formed from them: they count different units. Event precision and recall are over the predicted-positive set P = every cited event. Incident precision and recall use the one-to-one matching (§7.3).

- Run-level recall (runs with malicious actors in which every one was detected; the run is the independent unit): 0.000 (0/20), 95% wilson [0.000, 0.161].
- Malicious evidence coverage (essential evidence of supported detections / malicious events): 0.258 (620/2400).
- Citation composition of P (646 events): 620 essential, 26 legitimate context, 0 unrelated (in supported detections), 0 cited only by unsupported findings; 0 malicious events cited but not essential.

- Incidents: 37 matched, 0 fragment, 0 look-alike, 0 false.
- Grouping purity: 0.898 (88/98); completeness: 0.980 (96/98).
- Look-alike actors with a detection: 0.000 (0/20), 95% wilson [0.000, 0.161]; with a malicious verdict: 0.000 (0/20), 95% wilson [0.000, 0.161].
- Hypothesis top-1 on matched malicious incidents: 1.000 (20/20) (no template for 17).
- Between-variant spread of actor recall: undefined (fewer than 2 variants with malicious actors).

Verdict confusion (rows: incident class; columns: verdict):

| Class | malicious | benign | undetermined |
| --- | --- | --- | --- |
| matched | 20 | 0 | 17 |
| fragment | 0 | 0 | 0 |
| lookalike | 0 | 0 | 0 |
| false | 0 | 0 | 0 |

Malicious evidence coverage per attack phase:

- collection: 0.000 (0/120)
- command_and_control: 0.141 (240/1700)
- credential_access: 1.000 (380/380)
- discovery: 0.000 (0/20)
- exfiltration: 0.000 (0/180)

Behavioural support (primary): 98 supported, 0 unsupported findings; 26 supported with legitimate context; 0 supported with unrelated evidence; 0 duplicate emissions.

Per detector (supported / detections): auth.failed_then_successful_login 1.000 (20/20); net.beacon_periodicity 1.000 (40/40); net.first_seen_destination_after_login 1.000 (38/38).

Unsupported findings by reason: none.

Citation-share diagnostic (secondary, not used to score): 98 detections with at least half their citations from one malicious actor; 0 of those behaviourally unsupported; 0 supported without that share.

Trigger diagnostics (secondary, not used to score): recorded 98, proxy 0, recorded-vs-proxy disagreements 0; supported with a benign trigger 0; unsupported with a malicious trigger 0; trigger from another actor 0.

### dev-mix-03

Sample sizes: 20 runs, 1 variant(s), 4197 events (1950 malicious), 140 detections, 20 incidents, 40 malicious actor(s), 20 look-alike actor(s).

| Level | Precision | Recall | F1 |
| --- | --- | --- | --- |
| Detection (recall over actors) | 0.857 (120/140) | 1.000 (40/40), no interval (units are clustered: 20 run(s) contribute more than one; an independent-unit Wilson interval does not apply) | not computed (different units) |
| Event | 0.852 (840/986) | 0.431 (840/1950) | 0.572 |
| Incident | 1.000 (20/20) | 0.500 (20/40), no interval (units are clustered: 20 run(s) contribute more than one; an independent-unit Wilson interval does not apply) | 0.667 |

Detection precision = behaviourally supported detections / detections (§7). Actor recall = malicious actors with at least one supported detection / malicious actors. No detection F1 is formed from them: they count different units. Event precision and recall are over the predicted-positive set P = every cited event. Incident precision and recall use the one-to-one matching (§7.3).

- Run-level recall (runs with malicious actors in which every one was detected; the run is the independent unit): 1.000 (20/20), 95% wilson [0.839, 1.000].
- Malicious evidence coverage (essential evidence of supported detections / malicious events): 0.431 (840/1950).
- Citation composition of P (986 events): 840 essential, 6 legitimate context, 0 unrelated (in supported detections), 140 cited only by unsupported findings; 0 malicious events cited but not essential.

- Incidents: 20 matched, 0 fragment, 0 look-alike, 0 false.
- Grouping purity: 0.429 (60/140); completeness: 1.000 (120/120).
- Look-alike actors with a detection: 1.000 (20/20), 95% wilson [0.839, 1.000]; with a malicious verdict: 0.000 (0/20), 95% wilson [0.000, 0.161].
- Hypothesis top-1 on matched malicious incidents: 0.000 (0/20) (no template for 0).
- Between-variant spread of actor recall: undefined (fewer than 2 variants with malicious actors).

Verdict confusion (rows: incident class; columns: verdict):

| Class | malicious | benign | undetermined |
| --- | --- | --- | --- |
| matched | 0 | 20 | 0 |
| fragment | 0 | 0 | 0 |
| lookalike | 0 | 0 | 0 |
| false | 0 | 0 | 0 |

Malicious evidence coverage per attack phase:

- command_and_control: 0.183 (240/1310)
- credential_access: 1.000 (600/600)
- discovery: 0.000 (0/40)

Behavioural support (primary): 120 supported, 20 unsupported findings; 6 supported with legitimate context; 0 supported with unrelated evidence; 0 duplicate emissions.

Per detector (supported / detections): auth.failed_then_successful_login 0.667 (40/60); net.beacon_periodicity 1.000 (40/40); net.first_seen_destination_after_login 1.000 (40/40).

Unsupported findings by reason: the claimed core event is benign: 20.

Citation-share diagnostic (secondary, not used to score): 120 detections with at least half their citations from one malicious actor; 0 of those behaviourally unsupported; 0 supported without that share.

Trigger diagnostics (secondary, not used to score): recorded 140, proxy 0, recorded-vs-proxy disagreements 0; supported with a benign trigger 0; unsupported with a malicious trigger 0; trigger from another actor 0.

### dev-pay-01

Sample sizes: 20 runs, 1 variant(s), 4983 events (0 malicious), 0 detections, 0 incidents, 0 malicious actor(s), 20 look-alike actor(s).

| Level | Precision | Recall | F1 |
| --- | --- | --- | --- |
| Detection (recall over actors) | undefined (zero denominator; 0/0) | undefined (zero denominator; 0/0) | not computed (different units) |
| Event | undefined (zero denominator; 0/0) | undefined (zero denominator; 0/0) | undefined |
| Incident | undefined (zero denominator; 0/0) | undefined (zero denominator; 0/0) | undefined |

Detection precision = behaviourally supported detections / detections (§7). Actor recall = malicious actors with at least one supported detection / malicious actors. No detection F1 is formed from them: they count different units. Event precision and recall are over the predicted-positive set P = every cited event. Incident precision and recall use the one-to-one matching (§7.3).

- Run-level recall (runs with malicious actors in which every one was detected; the run is the independent unit): undefined (zero denominator; 0/0).
- Malicious evidence coverage (essential evidence of supported detections / malicious events): undefined (zero denominator; 0/0).
- Citation composition of P (0 events): 0 essential, 0 legitimate context, 0 unrelated (in supported detections), 0 cited only by unsupported findings; 0 malicious events cited but not essential.

- Incidents: 0 matched, 0 fragment, 0 look-alike, 0 false.
- Grouping purity: undefined (zero denominator; 0/0); completeness: undefined (zero denominator; 0/0).
- Look-alike actors with a detection: 0.000 (0/20), 95% wilson [0.000, 0.161]; with a malicious verdict: 0.000 (0/20), 95% wilson [0.000, 0.161].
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

### dev-pay-02

Sample sizes: 20 runs, 1 variant(s), 16138 events (0 malicious), 0 detections, 0 incidents, 0 malicious actor(s), 20 look-alike actor(s).

| Level | Precision | Recall | F1 |
| --- | --- | --- | --- |
| Detection (recall over actors) | undefined (zero denominator; 0/0) | undefined (zero denominator; 0/0) | not computed (different units) |
| Event | undefined (zero denominator; 0/0) | undefined (zero denominator; 0/0) | undefined |
| Incident | undefined (zero denominator; 0/0) | undefined (zero denominator; 0/0) | undefined |

Detection precision = behaviourally supported detections / detections (§7). Actor recall = malicious actors with at least one supported detection / malicious actors. No detection F1 is formed from them: they count different units. Event precision and recall are over the predicted-positive set P = every cited event. Incident precision and recall use the one-to-one matching (§7.3).

- Run-level recall (runs with malicious actors in which every one was detected; the run is the independent unit): undefined (zero denominator; 0/0).
- Malicious evidence coverage (essential evidence of supported detections / malicious events): undefined (zero denominator; 0/0).
- Citation composition of P (0 events): 0 essential, 0 legitimate context, 0 unrelated (in supported detections), 0 cited only by unsupported findings; 0 malicious events cited but not essential.

- Incidents: 0 matched, 0 fragment, 0 look-alike, 0 false.
- Grouping purity: undefined (zero denominator; 0/0); completeness: undefined (zero denominator; 0/0).
- Look-alike actors with a detection: 0.000 (0/20), 95% wilson [0.000, 0.161]; with a malicious verdict: 0.000 (0/20), 95% wilson [0.000, 0.161].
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

### dev-pay-03

Sample sizes: 20 runs, 1 variant(s), 2227 events (0 malicious), 0 detections, 0 incidents, 0 malicious actor(s), 20 look-alike actor(s).

| Level | Precision | Recall | F1 |
| --- | --- | --- | --- |
| Detection (recall over actors) | undefined (zero denominator; 0/0) | undefined (zero denominator; 0/0) | not computed (different units) |
| Event | undefined (zero denominator; 0/0) | undefined (zero denominator; 0/0) | undefined |
| Incident | undefined (zero denominator; 0/0) | undefined (zero denominator; 0/0) | undefined |

Detection precision = behaviourally supported detections / detections (§7). Actor recall = malicious actors with at least one supported detection / malicious actors. No detection F1 is formed from them: they count different units. Event precision and recall are over the predicted-positive set P = every cited event. Incident precision and recall use the one-to-one matching (§7.3).

- Run-level recall (runs with malicious actors in which every one was detected; the run is the independent unit): undefined (zero denominator; 0/0).
- Malicious evidence coverage (essential evidence of supported detections / malicious events): undefined (zero denominator; 0/0).
- Citation composition of P (0 events): 0 essential, 0 legitimate context, 0 unrelated (in supported detections), 0 cited only by unsupported findings; 0 malicious events cited but not essential.

- Incidents: 0 matched, 0 fragment, 0 look-alike, 0 false.
- Grouping purity: undefined (zero denominator; 0/0); completeness: undefined (zero denominator; 0/0).
- Look-alike actors with a detection: 0.000 (0/20), 95% wilson [0.000, 0.161]; with a malicious verdict: 0.000 (0/20), 95% wilson [0.000, 0.161].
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

### dev-svc-01

Sample sizes: 20 runs, 1 variant(s), 5103 events (0 malicious), 20 detections, 20 incidents, 0 malicious actor(s), 20 look-alike actor(s).

| Level | Precision | Recall | F1 |
| --- | --- | --- | --- |
| Detection (recall over actors) | 0.000 (0/20) | undefined (zero denominator; 0/0) | not computed (different units) |
| Event | 0.000 (0/180) | undefined (zero denominator; 0/0) | undefined |
| Incident | 0.000 (0/20) | undefined (zero denominator; 0/0) | undefined |

Detection precision = behaviourally supported detections / detections (§7). Actor recall = malicious actors with at least one supported detection / malicious actors. No detection F1 is formed from them: they count different units. Event precision and recall are over the predicted-positive set P = every cited event. Incident precision and recall use the one-to-one matching (§7.3).

- Run-level recall (runs with malicious actors in which every one was detected; the run is the independent unit): undefined (zero denominator; 0/0).
- Malicious evidence coverage (essential evidence of supported detections / malicious events): undefined (zero denominator; 0/0).
- Citation composition of P (180 events): 0 essential, 0 legitimate context, 0 unrelated (in supported detections), 180 cited only by unsupported findings; 0 malicious events cited but not essential.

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

### dev-svc-02

Sample sizes: 20 runs, 1 variant(s), 9299 events (0 malicious), 0 detections, 0 incidents, 0 malicious actor(s), 20 look-alike actor(s).

| Level | Precision | Recall | F1 |
| --- | --- | --- | --- |
| Detection (recall over actors) | undefined (zero denominator; 0/0) | undefined (zero denominator; 0/0) | not computed (different units) |
| Event | undefined (zero denominator; 0/0) | undefined (zero denominator; 0/0) | undefined |
| Incident | undefined (zero denominator; 0/0) | undefined (zero denominator; 0/0) | undefined |

Detection precision = behaviourally supported detections / detections (§7). Actor recall = malicious actors with at least one supported detection / malicious actors. No detection F1 is formed from them: they count different units. Event precision and recall are over the predicted-positive set P = every cited event. Incident precision and recall use the one-to-one matching (§7.3).

- Run-level recall (runs with malicious actors in which every one was detected; the run is the independent unit): undefined (zero denominator; 0/0).
- Malicious evidence coverage (essential evidence of supported detections / malicious events): undefined (zero denominator; 0/0).
- Citation composition of P (0 events): 0 essential, 0 legitimate context, 0 unrelated (in supported detections), 0 cited only by unsupported findings; 0 malicious events cited but not essential.

- Incidents: 0 matched, 0 fragment, 0 look-alike, 0 false.
- Grouping purity: undefined (zero denominator; 0/0); completeness: undefined (zero denominator; 0/0).
- Look-alike actors with a detection: 0.000 (0/20), 95% wilson [0.000, 0.161]; with a malicious verdict: 0.000 (0/20), 95% wilson [0.000, 0.161].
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

### dev-svc-03

Sample sizes: 20 runs, 1 variant(s), 1699 events (0 malicious), 20 detections, 20 incidents, 0 malicious actor(s), 20 look-alike actor(s).

| Level | Precision | Recall | F1 |
| --- | --- | --- | --- |
| Detection (recall over actors) | 0.000 (0/20) | undefined (zero denominator; 0/0) | not computed (different units) |
| Event | 0.000 (0/100) | undefined (zero denominator; 0/0) | undefined |
| Incident | 0.000 (0/20) | undefined (zero denominator; 0/0) | undefined |

Detection precision = behaviourally supported detections / detections (§7). Actor recall = malicious actors with at least one supported detection / malicious actors. No detection F1 is formed from them: they count different units. Event precision and recall are over the predicted-positive set P = every cited event. Incident precision and recall use the one-to-one matching (§7.3).

- Run-level recall (runs with malicious actors in which every one was detected; the run is the independent unit): undefined (zero denominator; 0/0).
- Malicious evidence coverage (essential evidence of supported detections / malicious events): undefined (zero denominator; 0/0).
- Citation composition of P (100 events): 0 essential, 0 legitimate context, 0 unrelated (in supported detections), 100 cited only by unsupported findings; 0 malicious events cited but not essential.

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

### dev-typo-02

Sample sizes: 20 runs, 1 variant(s), 13115 events (0 malicious), 0 detections, 0 incidents, 0 malicious actor(s), 20 look-alike actor(s).

| Level | Precision | Recall | F1 |
| --- | --- | --- | --- |
| Detection (recall over actors) | undefined (zero denominator; 0/0) | undefined (zero denominator; 0/0) | not computed (different units) |
| Event | undefined (zero denominator; 0/0) | undefined (zero denominator; 0/0) | undefined |
| Incident | undefined (zero denominator; 0/0) | undefined (zero denominator; 0/0) | undefined |

Detection precision = behaviourally supported detections / detections (§7). Actor recall = malicious actors with at least one supported detection / malicious actors. No detection F1 is formed from them: they count different units. Event precision and recall are over the predicted-positive set P = every cited event. Incident precision and recall use the one-to-one matching (§7.3).

- Run-level recall (runs with malicious actors in which every one was detected; the run is the independent unit): undefined (zero denominator; 0/0).
- Malicious evidence coverage (essential evidence of supported detections / malicious events): undefined (zero denominator; 0/0).
- Citation composition of P (0 events): 0 essential, 0 legitimate context, 0 unrelated (in supported detections), 0 cited only by unsupported findings; 0 malicious events cited but not essential.

- Incidents: 0 matched, 0 fragment, 0 look-alike, 0 false.
- Grouping purity: undefined (zero denominator; 0/0); completeness: undefined (zero denominator; 0/0).
- Look-alike actors with a detection: 0.000 (0/20), 95% wilson [0.000, 0.161]; with a malicious verdict: 0.000 (0/20), 95% wilson [0.000, 0.161].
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

### dev-typo-03

Sample sizes: 20 runs, 1 variant(s), 1472 events (0 malicious), 20 detections, 20 incidents, 0 malicious actor(s), 20 look-alike actor(s).

| Level | Precision | Recall | F1 |
| --- | --- | --- | --- |
| Detection (recall over actors) | 0.000 (0/20) | undefined (zero denominator; 0/0) | not computed (different units) |
| Event | 0.000 (0/120) | undefined (zero denominator; 0/0) | undefined |
| Incident | 0.000 (0/20) | undefined (zero denominator; 0/0) | undefined |

Detection precision = behaviourally supported detections / detections (§7). Actor recall = malicious actors with at least one supported detection / malicious actors. No detection F1 is formed from them: they count different units. Event precision and recall are over the predicted-positive set P = every cited event. Incident precision and recall use the one-to-one matching (§7.3).

- Run-level recall (runs with malicious actors in which every one was detected; the run is the independent unit): undefined (zero denominator; 0/0).
- Malicious evidence coverage (essential evidence of supported detections / malicious events): undefined (zero denominator; 0/0).
- Citation composition of P (120 events): 0 essential, 0 legitimate context, 0 unrelated (in supported detections), 120 cited only by unsupported findings; 0 malicious events cited but not essential.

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

### dev-upd-01

Sample sizes: 20 runs, 1 variant(s), 5630 events (0 malicious), 20 detections, 20 incidents, 0 malicious actor(s), 20 look-alike actor(s).

| Level | Precision | Recall | F1 |
| --- | --- | --- | --- |
| Detection (recall over actors) | 0.000 (0/20) | undefined (zero denominator; 0/0) | not computed (different units) |
| Event | 0.000 (0/120) | undefined (zero denominator; 0/0) | undefined |
| Incident | 0.000 (0/20) | undefined (zero denominator; 0/0) | undefined |

Detection precision = behaviourally supported detections / detections (§7). Actor recall = malicious actors with at least one supported detection / malicious actors. No detection F1 is formed from them: they count different units. Event precision and recall are over the predicted-positive set P = every cited event. Incident precision and recall use the one-to-one matching (§7.3).

- Run-level recall (runs with malicious actors in which every one was detected; the run is the independent unit): undefined (zero denominator; 0/0).
- Malicious evidence coverage (essential evidence of supported detections / malicious events): undefined (zero denominator; 0/0).
- Citation composition of P (120 events): 0 essential, 0 legitimate context, 0 unrelated (in supported detections), 120 cited only by unsupported findings; 0 malicious events cited but not essential.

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
| lookalike | 0 | 0 | 20 |
| false | 0 | 0 | 0 |

Behavioural support (primary): 0 supported, 20 unsupported findings; 0 supported with legitimate context; 0 supported with unrelated evidence; 0 duplicate emissions.

Per detector (supported / detections): net.beacon_periodicity 0.000 (0/20).

Unsupported findings by reason: the claimed core event is benign: 20.

Citation-share diagnostic (secondary, not used to score): 0 detections with at least half their citations from one malicious actor; 0 of those behaviourally unsupported; 0 supported without that share.

Trigger diagnostics (secondary, not used to score): recorded 20, proxy 0, recorded-vs-proxy disagreements 0; supported with a benign trigger 0; unsupported with a malicious trigger 0; trigger from another actor 0.

### dev-upd-02

Sample sizes: 20 runs, 1 variant(s), 12353 events (0 malicious), 20 detections, 20 incidents, 0 malicious actor(s), 20 look-alike actor(s).

| Level | Precision | Recall | F1 |
| --- | --- | --- | --- |
| Detection (recall over actors) | 0.000 (0/20) | undefined (zero denominator; 0/0) | not computed (different units) |
| Event | 0.000 (0/120) | undefined (zero denominator; 0/0) | undefined |
| Incident | 0.000 (0/20) | undefined (zero denominator; 0/0) | undefined |

Detection precision = behaviourally supported detections / detections (§7). Actor recall = malicious actors with at least one supported detection / malicious actors. No detection F1 is formed from them: they count different units. Event precision and recall are over the predicted-positive set P = every cited event. Incident precision and recall use the one-to-one matching (§7.3).

- Run-level recall (runs with malicious actors in which every one was detected; the run is the independent unit): undefined (zero denominator; 0/0).
- Malicious evidence coverage (essential evidence of supported detections / malicious events): undefined (zero denominator; 0/0).
- Citation composition of P (120 events): 0 essential, 0 legitimate context, 0 unrelated (in supported detections), 120 cited only by unsupported findings; 0 malicious events cited but not essential.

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
| lookalike | 0 | 0 | 20 |
| false | 0 | 0 | 0 |

Behavioural support (primary): 0 supported, 20 unsupported findings; 0 supported with legitimate context; 0 supported with unrelated evidence; 0 duplicate emissions.

Per detector (supported / detections): net.beacon_periodicity 0.000 (0/20).

Unsupported findings by reason: the claimed core event is benign: 20.

Citation-share diagnostic (secondary, not used to score): 0 detections with at least half their citations from one malicious actor; 0 of those behaviourally unsupported; 0 supported without that share.

Trigger diagnostics (secondary, not used to score): recorded 20, proxy 0, recorded-vs-proxy disagreements 0; supported with a benign trigger 0; unsupported with a malicious trigger 0; trigger from another actor 0.

### dev-upd-03

Sample sizes: 20 runs, 1 variant(s), 3017 events (0 malicious), 20 detections, 20 incidents, 0 malicious actor(s), 20 look-alike actor(s).

| Level | Precision | Recall | F1 |
| --- | --- | --- | --- |
| Detection (recall over actors) | 0.000 (0/20) | undefined (zero denominator; 0/0) | not computed (different units) |
| Event | 0.000 (0/120) | undefined (zero denominator; 0/0) | undefined |
| Incident | 0.000 (0/20) | undefined (zero denominator; 0/0) | undefined |

Detection precision = behaviourally supported detections / detections (§7). Actor recall = malicious actors with at least one supported detection / malicious actors. No detection F1 is formed from them: they count different units. Event precision and recall are over the predicted-positive set P = every cited event. Incident precision and recall use the one-to-one matching (§7.3).

- Run-level recall (runs with malicious actors in which every one was detected; the run is the independent unit): undefined (zero denominator; 0/0).
- Malicious evidence coverage (essential evidence of supported detections / malicious events): undefined (zero denominator; 0/0).
- Citation composition of P (120 events): 0 essential, 0 legitimate context, 0 unrelated (in supported detections), 120 cited only by unsupported findings; 0 malicious events cited but not essential.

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
| lookalike | 0 | 0 | 20 |
| false | 0 | 0 | 0 |

Behavioural support (primary): 0 supported, 20 unsupported findings; 0 supported with legitimate context; 0 supported with unrelated evidence; 0 duplicate emissions.

Per detector (supported / detections): net.beacon_periodicity 0.000 (0/20).

Unsupported findings by reason: the claimed core event is benign: 20.

Citation-share diagnostic (secondary, not used to score): 0 detections with at least half their citations from one malicious actor; 0 of those behaviourally unsupported; 0 supported without that share.

Trigger diagnostics (secondary, not used to score): recorded 20, proxy 0, recorded-vs-proxy disagreements 0; supported with a benign trigger 0; unsupported with a malicious trigger 0; trigger from another actor 0.

## Missed and merged attacks

- Missed (no supported detection): dev-ins-01/seed-1/actor-0
- Missed (no supported detection): dev-ins-01/seed-2/actor-0
- Missed (no supported detection): dev-ins-01/seed-3/actor-0
- Missed (no supported detection): dev-ins-01/seed-4/actor-0
- Missed (no supported detection): dev-ins-01/seed-5/actor-0
- Missed (no supported detection): dev-ins-01/seed-6/actor-0
- Missed (no supported detection): dev-ins-01/seed-7/actor-0
- Missed (no supported detection): dev-ins-01/seed-8/actor-0
- Missed (no supported detection): dev-ins-01/seed-9/actor-0
- Missed (no supported detection): dev-ins-01/seed-10/actor-0
- Missed (no supported detection): dev-ins-01/seed-11/actor-0
- Missed (no supported detection): dev-ins-01/seed-12/actor-0
- Missed (no supported detection): dev-ins-01/seed-13/actor-0
- Missed (no supported detection): dev-ins-01/seed-14/actor-0
- Missed (no supported detection): dev-ins-01/seed-15/actor-0
- Missed (no supported detection): dev-ins-01/seed-16/actor-0
- Missed (no supported detection): dev-ins-01/seed-17/actor-0
- Missed (no supported detection): dev-ins-01/seed-18/actor-0
- Missed (no supported detection): dev-ins-01/seed-19/actor-0
- Missed (no supported detection): dev-ins-01/seed-20/actor-0
- Missed (no supported detection): dev-ins-02/seed-1/actor-0
- Missed (no supported detection): dev-ins-02/seed-2/actor-0
- Missed (no supported detection): dev-ins-02/seed-3/actor-0
- Missed (no supported detection): dev-ins-02/seed-4/actor-0
- Missed (no supported detection): dev-ins-02/seed-5/actor-0
- Missed (no supported detection): dev-ins-02/seed-6/actor-0
- Missed (no supported detection): dev-ins-02/seed-7/actor-0
- Missed (no supported detection): dev-ins-02/seed-8/actor-0
- Missed (no supported detection): dev-ins-02/seed-9/actor-0
- Missed (no supported detection): dev-ins-02/seed-10/actor-0
- Missed (no supported detection): dev-ins-02/seed-11/actor-0
- Missed (no supported detection): dev-ins-02/seed-12/actor-0
- Missed (no supported detection): dev-ins-02/seed-13/actor-0
- Missed (no supported detection): dev-ins-02/seed-14/actor-0
- Missed (no supported detection): dev-ins-02/seed-15/actor-0
- Missed (no supported detection): dev-ins-02/seed-16/actor-0
- Missed (no supported detection): dev-ins-02/seed-17/actor-0
- Missed (no supported detection): dev-ins-02/seed-18/actor-0
- Missed (no supported detection): dev-ins-02/seed-19/actor-0
- Missed (no supported detection): dev-ins-02/seed-20/actor-0
- Missed (no supported detection): dev-ins-03/seed-1/actor-0
- Missed (no supported detection): dev-ins-03/seed-2/actor-0
- Missed (no supported detection): dev-ins-03/seed-3/actor-0
- Missed (no supported detection): dev-ins-03/seed-4/actor-0
- Missed (no supported detection): dev-ins-03/seed-5/actor-0
- Missed (no supported detection): dev-ins-03/seed-6/actor-0
- Missed (no supported detection): dev-ins-03/seed-7/actor-0
- Missed (no supported detection): dev-ins-03/seed-8/actor-0
- Missed (no supported detection): dev-ins-03/seed-9/actor-0
- Missed (no supported detection): dev-ins-03/seed-10/actor-0
- Missed (no supported detection): dev-ins-03/seed-11/actor-0
- Missed (no supported detection): dev-ins-03/seed-12/actor-0
- Missed (no supported detection): dev-ins-03/seed-13/actor-0
- Missed (no supported detection): dev-ins-03/seed-14/actor-0
- Missed (no supported detection): dev-ins-03/seed-15/actor-0
- Missed (no supported detection): dev-ins-03/seed-16/actor-0
- Missed (no supported detection): dev-ins-03/seed-17/actor-0
- Missed (no supported detection): dev-ins-03/seed-18/actor-0
- Missed (no supported detection): dev-ins-03/seed-19/actor-0
- Missed (no supported detection): dev-ins-03/seed-20/actor-0
- Missed (no supported detection): dev-mix-02/seed-1/actor-2
- Missed (no supported detection): dev-mix-02/seed-2/actor-2
- Missed (no supported detection): dev-mix-02/seed-3/actor-2
- Missed (no supported detection): dev-mix-02/seed-4/actor-2
- Missed (no supported detection): dev-mix-02/seed-5/actor-2
- Missed (no supported detection): dev-mix-02/seed-6/actor-2
- Missed (no supported detection): dev-mix-02/seed-7/actor-2
- Missed (no supported detection): dev-mix-02/seed-8/actor-2
- Missed (no supported detection): dev-mix-02/seed-9/actor-2
- Missed (no supported detection): dev-mix-02/seed-10/actor-2
- Missed (no supported detection): dev-mix-02/seed-11/actor-2
- Missed (no supported detection): dev-mix-02/seed-12/actor-2
- Missed (no supported detection): dev-mix-02/seed-13/actor-2
- Missed (no supported detection): dev-mix-02/seed-14/actor-2
- Missed (no supported detection): dev-mix-02/seed-15/actor-2
- Missed (no supported detection): dev-mix-02/seed-16/actor-2
- Missed (no supported detection): dev-mix-02/seed-17/actor-2
- Missed (no supported detection): dev-mix-02/seed-18/actor-2
- Missed (no supported detection): dev-mix-02/seed-19/actor-2
- Missed (no supported detection): dev-mix-02/seed-20/actor-2
- Missed (no supported detection): dev-dly-02/seed-2/actor-0
- Missed (no supported detection): dev-dly-02/seed-9/actor-0
- Missed (no supported detection): dev-dly-02/seed-20/actor-0
- Merged (detected, unmatched): dev-mix-02/seed-2/actor-1
- Merged (detected, unmatched): dev-mix-02/seed-7/actor-1
- Merged (detected, unmatched): dev-mix-02/seed-10/actor-1
- Merged (detected, unmatched): dev-mix-03/seed-1/actor-0
- Merged (detected, unmatched): dev-mix-03/seed-2/actor-0
- Merged (detected, unmatched): dev-mix-03/seed-3/actor-0
- Merged (detected, unmatched): dev-mix-03/seed-4/actor-0
- Merged (detected, unmatched): dev-mix-03/seed-5/actor-0
- Merged (detected, unmatched): dev-mix-03/seed-6/actor-0
- Merged (detected, unmatched): dev-mix-03/seed-7/actor-0
- Merged (detected, unmatched): dev-mix-03/seed-8/actor-0
- Merged (detected, unmatched): dev-mix-03/seed-9/actor-0
- Merged (detected, unmatched): dev-mix-03/seed-10/actor-0
- Merged (detected, unmatched): dev-mix-03/seed-11/actor-0
- Merged (detected, unmatched): dev-mix-03/seed-12/actor-0
- Merged (detected, unmatched): dev-mix-03/seed-13/actor-0
- Merged (detected, unmatched): dev-mix-03/seed-14/actor-0
- Merged (detected, unmatched): dev-mix-03/seed-15/actor-0
- Merged (detected, unmatched): dev-mix-03/seed-16/actor-0
- Merged (detected, unmatched): dev-mix-03/seed-17/actor-0
- Merged (detected, unmatched): dev-mix-03/seed-18/actor-0
- Merged (detected, unmatched): dev-mix-03/seed-19/actor-0
- Merged (detected, unmatched): dev-mix-03/seed-20/actor-0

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
