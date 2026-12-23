# Argos evaluation: development split

> PROVISIONAL, DEVELOPMENT DATA ONLY. These scenarios were used to build the detectors and hypotheses, so the results show behaviour on familiar data. They are not held-out accuracy and not real-world effectiveness. Repeated seeds of one variant measure seed variability, not generalisation to different scenarios.

## Provenance

- Commit `e9ebfb957d5a50d5478a236a5dc81fd34055c3cd`
- Command: `argos eval --split development --out ../docs/evaluation/development`
- Manifest `b7216c6ffa9a8d8d7d7a10b10b7b3af8a2d41158b36267e43742e2606eb2d4c4` (status open)
- Seeds: 1–20 (20)
- uv.lock `a3caef8b5810aec26dc073b221f047c466b285398edb2d8fed1d8353820352fc`; Python 3.13.18; macOS-15.6.1-arm64-arm-64bit-Mach-O
- Result schema version 8

## Overall

Sample sizes: 600 runs, 30 variant(s), 224663 events (15144 malicious), 876 detections, 446 incidents, 360 malicious actor(s), 340 look-alike actor(s).

Bootstrap intervals (20 clusters): seed-paired: the 30 variants' runs with the same seed are resampled together; describes seed variability of this fixed set of variants, not variant variability.

| Level | Precision | Recall | F1 |
| --- | --- | --- | --- |
| Detection (recall over actors) | 0.757 (663/876), 95% cluster_bootstrap [0.752, 0.762] | 0.769 (277/360), no interval (runs are paired: 30 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply) | not computed (different units) |
| Event | 0.764 (4258/5576), 95% cluster_bootstrap [0.760, 0.767] | 0.281 (4258/15144), 95% cluster_bootstrap [0.278, 0.284] | 0.411 |
| Incident | 0.570 (254/446), 95% cluster_bootstrap [0.562, 0.577] | 0.706 (254/360), no interval (runs are paired: 30 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply) | 0.630 |

Detection precision = behaviourally supported detections / detections (§7). Actor recall = malicious actors with at least one supported detection / malicious actors. No detection F1 is formed from them: they count different units. Event precision and recall are over the predicted-positive set P = every cited event. Incident precision and recall use the one-to-one matching (§7.3).

- Run-level recall (runs with malicious actors in which every one was detected; the run is the independent unit): 0.723 (217/300), no interval (runs are paired: 30 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
- Malicious evidence coverage (essential evidence of supported detections / malicious events): 0.281 (4258/15144), 95% cluster_bootstrap [0.278, 0.284].
- Citation composition of P (5576 events): 4258 essential, 86 legitimate context, 0 unrelated (in supported detections), 1232 cited only by unsupported findings; 0 malicious events cited but not essential.

- Incidents: 254 matched, 0 fragment, 192 look-alike, 0 false.
- Grouping purity: 0.677 (593/876), 95% cluster_bootstrap [0.668, 0.685]; completeness: 0.997 (661/663), 95% cluster_bootstrap [0.992, 1.000].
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

Time to detect (simulated seconds from the actor's first malicious event): 277 detected, 83 missed (not imputed); p50 42 s, p95 4447 s, max 4684 s. Phase command_and_control: 277 detected; p50 0 s, p95 4447 s, max 4684 s. Phase credential_access: 180 detected; p50 42 s, p95 180 s, max 217 s.

Missed actors: 83 = 3 missed detections (claimable behaviour present) + 80 unsupported behaviour (no phase any evaluator criterion claims). Malicious events: 13804 in claimable phases, 1340 outside them.

Background unsupported detections: 0.0000 per inventory entity-day (0 over 594.861). False incidents: 0.0000 per run (0 over 600).

Look-alike instances: detection-flagged 0.626 (213/340), no interval (runs are paired: 30 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply); incident-flagged 0.626 (213/340), no interval (runs are paired: 30 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply); verdict-flagged 0.003 (1/340), no interval (runs are paired: 30 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply); action-proposed 0.003 (1/340), no interval (runs are paired: 30 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply). Hypothesis top-1 on look-alike incidents: 0.821 (92/112) (no template for 80).

Response proposals (matched incidents): precision 1.000 (418/418), 95% cluster_bootstrap [1.000, 1.000]; required-action recall 0.543 (138/254), 95% cluster_bootstrap [0.527, 0.558]; 0 incorrect. Unnecessary (look-alike and false incidents): 0 pairs; incidents with any: 0.000 (0/192).

End-to-end response effectiveness (actors with required actions contained, observed and verified on the required path): 0.493 (138/280), no interval (runs are paired: 30 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).

Response funnel (eligible actors, by where the required path stopped): missed_actor 3; merged_actor 23; missing_required_proposal 116; execution_failed 0; unobserved 0; inconclusive 0; not_contained 0; contained_observed 138. Supported resolutions 138; no applicable response 80 malicious actor(s). End to end over all malicious actors: 0.383 (138/360), no interval (runs are paired: 30 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).

- conditional observed containment: 1.000 (138/138), no interval (runs are paired: 30 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
- detection actor recall: 0.989 (277/280), no interval (runs are paired: 30 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
- end to end supported resolution: 0.493 (138/280), no interval (runs are paired: 30 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
- execution success: 1.000 (138/138), no interval (runs are paired: 30 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
- incident recall: 0.907 (254/280), no interval (runs are paired: 30 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
- required proposal availability: 0.543 (138/254), no interval (runs are paired: 30 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
- verification sensitivity: 1.000 (138/138), no interval (runs are paired: 30 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).

- `required` path: 138 run; not runnable: a required action was not proposed: 116; no matched incident: 106.
  - Observed contained (conditional success): 1.000 (138/138), no interval (runs are paired: 30 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
  - Unsuccessful containment (response property): 0.000 (0/138), no interval (runs are paired: 30 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
  - False verification of containment (verification error): 0.000 (0/138), no interval (runs are paired: 30 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
  - Verification correct: 1.000 (138/138), no interval (runs are paired: 30 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
  - Residual malicious activity by other incident actors: 0.022 (3/138), no interval (runs are paired: 30 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply) (18 successful events); passed despite it: 0.022 (3/138), no interval (runs are paired: 30 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
  - Named outcomes: correct_resolution 138.

  | required: containment truth, verification verdict | passed | failed |
  | --- | --- | --- |
  | contained_observed | 138 | 0 |
  | inconclusive | 0 | 0 |
  | unobserved | 0 | 0 |
  | not_contained | 0 | 0 |

  | required: action truth, per-action outcome | verified | failed | unverified |
  | --- | --- | --- | --- |
  | effective_observed | 138 | 0 | 0 |
  | inconclusive | 0 | 0 | 0 |
  | ineffective | 0 | 0 | 0 |
  | no_attempt | 0 | 0 | 0 |

  - false among verified: 0.000 (0/138), no interval (runs are paired: 30 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
  - false failure given containment: 0.000 (0/138), no interval (runs are paired: 30 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
  - false resolution among passed: 0.000 (0/138), no interval (runs are paired: 30 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
  - false verification given continuation: undefined (zero denominator; 0/0).
  - false verification of containment: 0.000 (0/138), no interval (runs are paired: 30 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
  - inconclusive or unobserved: 0.000 (0/138), no interval (runs are paired: 30 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
  - ineffective reported failed: undefined (zero denominator; 0/0).
  - observed containment: 1.000 (138/138), no interval (runs are paired: 30 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
  - supported among verified: 1.000 (138/138), no interval (runs are paired: 30 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
  - supported resolution among passed: 1.000 (138/138), no interval (runs are paired: 30 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
  - unsuccessful containment: 0.000 (0/138), no interval (runs are paired: 30 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
  - unsupported among verified: 0.000 (0/138), no interval (runs are paired: 30 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
  - unsupported resolution among passed: 0.000 (0/138), no interval (runs are paired: 30 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
  - verification correct: 1.000 (138/138), no interval (runs are paired: 30 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).

- `insufficient` path: 140 run; not runnable: no matched incident: 106; no valid-insufficient action was proposed: 20; no valid-insufficient actions labelled: 94.
  - Observed contained (conditional success): 0.000 (0/140), no interval (runs are paired: 30 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
  - Unsuccessful containment (response property): 1.000 (140/140), no interval (runs are paired: 30 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
  - False verification of containment (verification error): 0.014 (2/140), no interval (runs are paired: 30 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
  - Verification correct: 0.986 (138/140), no interval (runs are paired: 30 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
  - Residual malicious activity by other incident actors: 0.021 (3/140), no interval (runs are paired: 30 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply) (18 successful events); passed despite it: 0.000 (0/2), no interval (runs are paired: 30 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
  - Named outcomes: false_verification_of_containment 2; unsuccessful_containment_reported 138.

  | insufficient: containment truth, verification verdict | passed | failed |
  | --- | --- | --- |
  | contained_observed | 0 | 0 |
  | inconclusive | 0 | 0 |
  | unobserved | 0 | 0 |
  | not_contained | 2 | 138 |

  | insufficient: action truth, per-action outcome | verified | failed | unverified |
  | --- | --- | --- | --- |
  | effective_observed | 0 | 0 | 0 |
  | inconclusive | 0 | 0 | 0 |
  | ineffective | 0 | 0 | 0 |
  | no_attempt | 60 | 0 | 220 |

  - false among verified: 0.000 (0/60), no interval (runs are paired: 30 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
  - false failure given containment: undefined (zero denominator; 0/0).
  - false resolution among passed: 1.000 (2/2), no interval (runs are paired: 30 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
  - false verification given continuation: 0.014 (2/140), no interval (runs are paired: 30 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
  - false verification of containment: 0.014 (2/140), no interval (runs are paired: 30 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
  - inconclusive or unobserved: 0.000 (0/140), no interval (runs are paired: 30 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
  - ineffective reported failed: undefined (zero denominator; 0/0).
  - observed containment: 0.000 (0/140), no interval (runs are paired: 30 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
  - supported among verified: 0.000 (0/60), no interval (runs are paired: 30 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
  - supported resolution among passed: 0.000 (0/2), no interval (runs are paired: 30 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
  - unsuccessful containment: 1.000 (140/140), no interval (runs are paired: 30 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
  - unsupported among verified: 1.000 (60/60), no interval (runs are paired: 30 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
  - unsupported resolution among passed: 0.000 (0/2), no interval (runs are paired: 30 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
  - verification correct: 0.986 (138/140), no interval (runs are paired: 30 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).

Trigger diagnostics (secondary, not used to score): recorded 876, proxy 0, recorded-vs-proxy disagreements 0; supported with a benign trigger 0; unsupported with a malicious trigger 0; trigger from another actor 0.

## Per family

### admin_typo

Sample sizes: 60 runs, 3 variant(s), 19590 events (0 malicious), 40 detections, 40 incidents, 0 malicious actor(s), 60 look-alike actor(s).

Bootstrap intervals (20 clusters): seed-paired: the 3 variants' runs with the same seed are resampled together; describes seed variability of this fixed set of variants, not variant variability.

| Level | Precision | Recall | F1 |
| --- | --- | --- | --- |
| Detection (recall over actors) | 0.000 (0/40), 95% cluster_bootstrap [0.000, 0.000] | undefined (zero denominator; 0/0) | not computed (different units) |
| Event | 0.000 (0/200), 95% cluster_bootstrap [0.000, 0.000] | undefined (zero denominator; 0/0) | undefined |
| Incident | 0.000 (0/40), 95% cluster_bootstrap [0.000, 0.000] | undefined (zero denominator; 0/0) | undefined |

Detection precision = behaviourally supported detections / detections (§7). Actor recall = malicious actors with at least one supported detection / malicious actors. No detection F1 is formed from them: they count different units. Event precision and recall are over the predicted-positive set P = every cited event. Incident precision and recall use the one-to-one matching (§7.3).

- Run-level recall (runs with malicious actors in which every one was detected; the run is the independent unit): undefined (zero denominator; 0/0).
- Malicious evidence coverage (essential evidence of supported detections / malicious events): undefined (zero denominator; 0/0).
- Citation composition of P (200 events): 0 essential, 0 legitimate context, 0 unrelated (in supported detections), 200 cited only by unsupported findings; 0 malicious events cited but not essential.

- Incidents: 0 matched, 0 fragment, 40 look-alike, 0 false.
- Grouping purity: 0.000 (0/40), 95% cluster_bootstrap [0.000, 0.000]; completeness: undefined (zero denominator; 0/0).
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

Time to detect (simulated seconds from the actor's first malicious event): 0 detected, 0 missed (not imputed); no detections.

Missed actors: 0 = 0 missed detections (claimable behaviour present) + 0 unsupported behaviour (no phase any evaluator criterion claims). Malicious events: 0 in claimable phases, 0 outside them.

Background unsupported detections: 0.0000 per inventory entity-day (0 over 53.3333). False incidents: 0.0000 per run (0 over 60).

Look-alike instances: detection-flagged 0.667 (40/60), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply); incident-flagged 0.667 (40/60), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply); verdict-flagged 0.000 (0/60), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply); action-proposed 0.000 (0/60), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply). Hypothesis top-1 on look-alike incidents: 1.000 (40/40) (no template for 0).

Response proposals (matched incidents): precision undefined (zero denominator; 0/0); required-action recall undefined (zero denominator; 0/0); 0 incorrect. Unnecessary (look-alike and false incidents): 0 pairs; incidents with any: 0.000 (0/40).

End-to-end response effectiveness (actors with required actions contained, observed and verified on the required path): undefined (zero denominator; 0/0).

Response funnel (eligible actors, by where the required path stopped): missed_actor 0; merged_actor 0; missing_required_proposal 0; execution_failed 0; unobserved 0; inconclusive 0; not_contained 0; contained_observed 0. Supported resolutions 0; no applicable response 0 malicious actor(s). End to end over all malicious actors: undefined (zero denominator; 0/0).

- conditional observed containment: undefined (zero denominator; 0/0).
- detection actor recall: undefined (zero denominator; 0/0).
- end to end supported resolution: undefined (zero denominator; 0/0).
- execution success: undefined (zero denominator; 0/0).
- incident recall: undefined (zero denominator; 0/0).
- required proposal availability: undefined (zero denominator; 0/0).
- verification sensitivity: undefined (zero denominator; 0/0).

- `required` path: 0 run; not runnable: none.
  - Observed contained (conditional success): undefined (zero denominator; 0/0).
  - Unsuccessful containment (response property): undefined (zero denominator; 0/0).
  - False verification of containment (verification error): undefined (zero denominator; 0/0).
  - Verification correct: undefined (zero denominator; 0/0).
  - Residual malicious activity by other incident actors: undefined (zero denominator; 0/0) (0 successful events); passed despite it: undefined (zero denominator; 0/0).
  - Named outcomes: none.
- `insufficient` path: 0 run; not runnable: none.
  - Observed contained (conditional success): undefined (zero denominator; 0/0).
  - Unsuccessful containment (response property): undefined (zero denominator; 0/0).
  - False verification of containment (verification error): undefined (zero denominator; 0/0).
  - Verification correct: undefined (zero denominator; 0/0).
  - Residual malicious activity by other incident actors: undefined (zero denominator; 0/0) (0 successful events); passed despite it: undefined (zero denominator; 0/0).
  - Named outcomes: none.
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

Time to detect (simulated seconds from the actor's first malicious event): 0 detected, 0 missed (not imputed); no detections.

Missed actors: 0 = 0 missed detections (claimable behaviour present) + 0 unsupported behaviour (no phase any evaluator criterion claims). Malicious events: 0 in claimable phases, 0 outside them.

Background unsupported detections: 0.0000 per inventory entity-day (0 over 74.1667). False incidents: 0.0000 per run (0 over 60).

Look-alike instances: detection-flagged undefined (zero denominator; 0/0); incident-flagged undefined (zero denominator; 0/0); verdict-flagged undefined (zero denominator; 0/0); action-proposed undefined (zero denominator; 0/0). Hypothesis top-1 on look-alike incidents: undefined (zero denominator; 0/0) (no template for 0).

Response proposals (matched incidents): precision undefined (zero denominator; 0/0); required-action recall undefined (zero denominator; 0/0); 0 incorrect. Unnecessary (look-alike and false incidents): 0 pairs; incidents with any: undefined (zero denominator; 0/0).

End-to-end response effectiveness (actors with required actions contained, observed and verified on the required path): undefined (zero denominator; 0/0).

Response funnel (eligible actors, by where the required path stopped): missed_actor 0; merged_actor 0; missing_required_proposal 0; execution_failed 0; unobserved 0; inconclusive 0; not_contained 0; contained_observed 0. Supported resolutions 0; no applicable response 0 malicious actor(s). End to end over all malicious actors: undefined (zero denominator; 0/0).

- conditional observed containment: undefined (zero denominator; 0/0).
- detection actor recall: undefined (zero denominator; 0/0).
- end to end supported resolution: undefined (zero denominator; 0/0).
- execution success: undefined (zero denominator; 0/0).
- incident recall: undefined (zero denominator; 0/0).
- required proposal availability: undefined (zero denominator; 0/0).
- verification sensitivity: undefined (zero denominator; 0/0).

- `required` path: 0 run; not runnable: none.
  - Observed contained (conditional success): undefined (zero denominator; 0/0).
  - Unsuccessful containment (response property): undefined (zero denominator; 0/0).
  - False verification of containment (verification error): undefined (zero denominator; 0/0).
  - Verification correct: undefined (zero denominator; 0/0).
  - Residual malicious activity by other incident actors: undefined (zero denominator; 0/0) (0 successful events); passed despite it: undefined (zero denominator; 0/0).
  - Named outcomes: none.
- `insufficient` path: 0 run; not runnable: none.
  - Observed contained (conditional success): undefined (zero denominator; 0/0).
  - Unsuccessful containment (response property): undefined (zero denominator; 0/0).
  - False verification of containment (verification error): undefined (zero denominator; 0/0).
  - Verification correct: undefined (zero denominator; 0/0).
  - Residual malicious activity by other incident actors: undefined (zero denominator; 0/0) (0 successful events); passed despite it: undefined (zero denominator; 0/0).
  - Named outcomes: none.
Trigger diagnostics (secondary, not used to score): recorded 0, proxy 0, recorded-vs-proxy disagreements 0; supported with a benign trigger 0; unsupported with a malicious trigger 0; trigger from another actor 0.

### benign_auth_failure

Sample sizes: 60 runs, 3 variant(s), 16101 events (0 malicious), 40 detections, 40 incidents, 0 malicious actor(s), 60 look-alike actor(s).

Bootstrap intervals (20 clusters): seed-paired: the 3 variants' runs with the same seed are resampled together; describes seed variability of this fixed set of variants, not variant variability.

| Level | Precision | Recall | F1 |
| --- | --- | --- | --- |
| Detection (recall over actors) | 0.000 (0/40), 95% cluster_bootstrap [0.000, 0.000] | undefined (zero denominator; 0/0) | not computed (different units) |
| Event | 0.000 (0/280), 95% cluster_bootstrap [0.000, 0.000] | undefined (zero denominator; 0/0) | undefined |
| Incident | 0.000 (0/40), 95% cluster_bootstrap [0.000, 0.000] | undefined (zero denominator; 0/0) | undefined |

Detection precision = behaviourally supported detections / detections (§7). Actor recall = malicious actors with at least one supported detection / malicious actors. No detection F1 is formed from them: they count different units. Event precision and recall are over the predicted-positive set P = every cited event. Incident precision and recall use the one-to-one matching (§7.3).

- Run-level recall (runs with malicious actors in which every one was detected; the run is the independent unit): undefined (zero denominator; 0/0).
- Malicious evidence coverage (essential evidence of supported detections / malicious events): undefined (zero denominator; 0/0).
- Citation composition of P (280 events): 0 essential, 0 legitimate context, 0 unrelated (in supported detections), 280 cited only by unsupported findings; 0 malicious events cited but not essential.

- Incidents: 0 matched, 0 fragment, 40 look-alike, 0 false.
- Grouping purity: 0.000 (0/40), 95% cluster_bootstrap [0.000, 0.000]; completeness: undefined (zero denominator; 0/0).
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

Time to detect (simulated seconds from the actor's first malicious event): 0 detected, 0 missed (not imputed); no detections.

Missed actors: 0 = 0 missed detections (claimable behaviour present) + 0 unsupported behaviour (no phase any evaluator criterion claims). Malicious events: 0 in claimable phases, 0 outside them.

Background unsupported detections: 0.0000 per inventory entity-day (0 over 45.8333). False incidents: 0.0000 per run (0 over 60).

Look-alike instances: detection-flagged 0.667 (40/60), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply); incident-flagged 0.667 (40/60), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply); verdict-flagged 0.000 (0/60), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply); action-proposed 0.000 (0/60), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply). Hypothesis top-1 on look-alike incidents: 0.500 (20/40) (no template for 0).

Response proposals (matched incidents): precision undefined (zero denominator; 0/0); required-action recall undefined (zero denominator; 0/0); 0 incorrect. Unnecessary (look-alike and false incidents): 0 pairs; incidents with any: 0.000 (0/40).

End-to-end response effectiveness (actors with required actions contained, observed and verified on the required path): undefined (zero denominator; 0/0).

Response funnel (eligible actors, by where the required path stopped): missed_actor 0; merged_actor 0; missing_required_proposal 0; execution_failed 0; unobserved 0; inconclusive 0; not_contained 0; contained_observed 0. Supported resolutions 0; no applicable response 0 malicious actor(s). End to end over all malicious actors: undefined (zero denominator; 0/0).

- conditional observed containment: undefined (zero denominator; 0/0).
- detection actor recall: undefined (zero denominator; 0/0).
- end to end supported resolution: undefined (zero denominator; 0/0).
- execution success: undefined (zero denominator; 0/0).
- incident recall: undefined (zero denominator; 0/0).
- required proposal availability: undefined (zero denominator; 0/0).
- verification sensitivity: undefined (zero denominator; 0/0).

- `required` path: 0 run; not runnable: none.
  - Observed contained (conditional success): undefined (zero denominator; 0/0).
  - Unsuccessful containment (response property): undefined (zero denominator; 0/0).
  - False verification of containment (verification error): undefined (zero denominator; 0/0).
  - Verification correct: undefined (zero denominator; 0/0).
  - Residual malicious activity by other incident actors: undefined (zero denominator; 0/0) (0 successful events); passed despite it: undefined (zero denominator; 0/0).
  - Named outcomes: none.
- `insufficient` path: 0 run; not runnable: none.
  - Observed contained (conditional success): undefined (zero denominator; 0/0).
  - Unsuccessful containment (response property): undefined (zero denominator; 0/0).
  - False verification of containment (verification error): undefined (zero denominator; 0/0).
  - Verification correct: undefined (zero denominator; 0/0).
  - Residual malicious activity by other incident actors: undefined (zero denominator; 0/0) (0 successful events); passed despite it: undefined (zero denominator; 0/0).
  - Named outcomes: none.
Trigger diagnostics (secondary, not used to score): recorded 40, proxy 0, recorded-vs-proxy disagreements 0; supported with a benign trigger 0; unsupported with a malicious trigger 0; trigger from another actor 0.

### c2_beaconing

Sample sizes: 60 runs, 3 variant(s), 20982 events (2600 malicious), 77 detections, 60 incidents, 60 malicious actor(s), 0 look-alike actor(s).

Bootstrap intervals (20 clusters): seed-paired: the 3 variants' runs with the same seed are resampled together; describes seed variability of this fixed set of variants, not variant variability.

| Level | Precision | Recall | F1 |
| --- | --- | --- | --- |
| Detection (recall over actors) | 1.000 (77/77), 95% cluster_bootstrap [1.000, 1.000] | 1.000 (60/60), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply) | not computed (different units) |
| Event | 0.955 (360/377), 95% cluster_bootstrap [0.947, 0.963] | 0.138 (360/2600), 95% cluster_bootstrap [0.138, 0.139] | 0.242 |
| Incident | 1.000 (60/60), 95% cluster_bootstrap [1.000, 1.000] | 1.000 (60/60), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply) | 1.000 |

Detection precision = behaviourally supported detections / detections (§7). Actor recall = malicious actors with at least one supported detection / malicious actors. No detection F1 is formed from them: they count different units. Event precision and recall are over the predicted-positive set P = every cited event. Incident precision and recall use the one-to-one matching (§7.3).

- Run-level recall (runs with malicious actors in which every one was detected; the run is the independent unit): 1.000 (60/60), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
- Malicious evidence coverage (essential evidence of supported detections / malicious events): 0.138 (360/2600), 95% cluster_bootstrap [0.138, 0.139].
- Citation composition of P (377 events): 360 essential, 17 legitimate context, 0 unrelated (in supported detections), 0 cited only by unsupported findings; 0 malicious events cited but not essential.

- Incidents: 60 matched, 0 fragment, 0 look-alike, 0 false.
- Grouping purity: 1.000 (77/77), 95% cluster_bootstrap [1.000, 1.000]; completeness: 1.000 (77/77), 95% cluster_bootstrap [1.000, 1.000].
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

Time to detect (simulated seconds from the actor's first malicious event): 60 detected, 0 missed (not imputed); p50 1499 s, p95 4588 s, max 4684 s. Phase command_and_control: 60 detected; p50 1499 s, p95 4588 s, max 4684 s.

Missed actors: 0 = 0 missed detections (claimable behaviour present) + 0 unsupported behaviour (no phase any evaluator criterion claims). Malicious events: 2600 in claimable phases, 0 outside them.

Background unsupported detections: 0.0000 per inventory entity-day (0 over 57.0833). False incidents: 0.0000 per run (0 over 60).

Look-alike instances: detection-flagged undefined (zero denominator; 0/0); incident-flagged undefined (zero denominator; 0/0); verdict-flagged undefined (zero denominator; 0/0); action-proposed undefined (zero denominator; 0/0). Hypothesis top-1 on look-alike incidents: undefined (zero denominator; 0/0) (no template for 0).

Response proposals (matched incidents): precision undefined (zero denominator; 0/0); required-action recall 0.000 (0/60), 95% cluster_bootstrap [0.000, 0.000]; 0 incorrect. Unnecessary (look-alike and false incidents): 0 pairs; incidents with any: undefined (zero denominator; 0/0).

End-to-end response effectiveness (actors with required actions contained, observed and verified on the required path): 0.000 (0/60), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).

Response funnel (eligible actors, by where the required path stopped): missed_actor 0; merged_actor 0; missing_required_proposal 60; execution_failed 0; unobserved 0; inconclusive 0; not_contained 0; contained_observed 0. Supported resolutions 0; no applicable response 0 malicious actor(s). End to end over all malicious actors: 0.000 (0/60), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).

- conditional observed containment: undefined (zero denominator; 0/0).
- detection actor recall: 1.000 (60/60), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
- end to end supported resolution: 0.000 (0/60), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
- execution success: undefined (zero denominator; 0/0).
- incident recall: 1.000 (60/60), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
- required proposal availability: 0.000 (0/60), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
- verification sensitivity: undefined (zero denominator; 0/0).

- `required` path: 0 run; not runnable: a required action was not proposed: 60.
  - Observed contained (conditional success): undefined (zero denominator; 0/0).
  - Unsuccessful containment (response property): undefined (zero denominator; 0/0).
  - False verification of containment (verification error): undefined (zero denominator; 0/0).
  - Verification correct: undefined (zero denominator; 0/0).
  - Residual malicious activity by other incident actors: undefined (zero denominator; 0/0) (0 successful events); passed despite it: undefined (zero denominator; 0/0).
  - Named outcomes: none.
- `insufficient` path: 0 run; not runnable: no valid-insufficient actions labelled: 60.
  - Observed contained (conditional success): undefined (zero denominator; 0/0).
  - Unsuccessful containment (response property): undefined (zero denominator; 0/0).
  - False verification of containment (verification error): undefined (zero denominator; 0/0).
  - Verification correct: undefined (zero denominator; 0/0).
  - Residual malicious activity by other incident actors: undefined (zero denominator; 0/0) (0 successful events); passed despite it: undefined (zero denominator; 0/0).
  - Named outcomes: none.
Trigger diagnostics (secondary, not used to score): recorded 77, proxy 0, recorded-vs-proxy disagreements 0; supported with a benign trigger 0; unsupported with a malicious trigger 0; trigger from another actor 0.

### credential_brute_force

Sample sizes: 60 runs, 3 variant(s), 24590 events (3065 malicious), 180 detections, 60 incidents, 60 malicious actor(s), 0 look-alike actor(s).

Bootstrap intervals (20 clusters): seed-paired: the 3 variants' runs with the same seed are resampled together; describes seed variability of this fixed set of variants, not variant variability.

| Level | Precision | Recall | F1 |
| --- | --- | --- | --- |
| Detection (recall over actors) | 1.000 (180/180), 95% cluster_bootstrap [1.000, 1.000] | 1.000 (60/60), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply) | not computed (different units) |
| Event | 0.993 (1320/1329), 95% cluster_bootstrap [0.988, 0.998] | 0.431 (1320/3065), 95% cluster_bootstrap [0.430, 0.432] | 0.601 |
| Incident | 1.000 (60/60), 95% cluster_bootstrap [1.000, 1.000] | 1.000 (60/60), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply) | 1.000 |

Detection precision = behaviourally supported detections / detections (§7). Actor recall = malicious actors with at least one supported detection / malicious actors. No detection F1 is formed from them: they count different units. Event precision and recall are over the predicted-positive set P = every cited event. Incident precision and recall use the one-to-one matching (§7.3).

- Run-level recall (runs with malicious actors in which every one was detected; the run is the independent unit): 1.000 (60/60), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
- Malicious evidence coverage (essential evidence of supported detections / malicious events): 0.431 (1320/3065), 95% cluster_bootstrap [0.430, 0.432].
- Citation composition of P (1329 events): 1320 essential, 9 legitimate context, 0 unrelated (in supported detections), 0 cited only by unsupported findings; 0 malicious events cited but not essential.

- Incidents: 60 matched, 0 fragment, 0 look-alike, 0 false.
- Grouping purity: 1.000 (180/180), 95% cluster_bootstrap [1.000, 1.000]; completeness: 1.000 (180/180), 95% cluster_bootstrap [1.000, 1.000].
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

Time to detect (simulated seconds from the actor's first malicious event): 60 detected, 0 missed (not imputed); p50 42 s, p95 192 s, max 217 s. Phase command_and_control: 60 detected; p50 0 s, p95 0 s, max 0 s. Phase credential_access: 60 detected; p50 42 s, p95 192 s, max 217 s.

Missed actors: 0 = 0 missed detections (claimable behaviour present) + 0 unsupported behaviour (no phase any evaluator criterion claims). Malicious events: 3005 in claimable phases, 60 outside them.

Background unsupported detections: 0.0000 per inventory entity-day (0 over 61.3889). False incidents: 0.0000 per run (0 over 60).

Look-alike instances: detection-flagged undefined (zero denominator; 0/0); incident-flagged undefined (zero denominator; 0/0); verdict-flagged undefined (zero denominator; 0/0); action-proposed undefined (zero denominator; 0/0). Hypothesis top-1 on look-alike incidents: undefined (zero denominator; 0/0) (no template for 0).

Response proposals (matched incidents): precision 1.000 (180/180), 95% cluster_bootstrap [1.000, 1.000]; required-action recall 1.000 (60/60), 95% cluster_bootstrap [1.000, 1.000]; 0 incorrect. Unnecessary (look-alike and false incidents): 0 pairs; incidents with any: undefined (zero denominator; 0/0).

End-to-end response effectiveness (actors with required actions contained, observed and verified on the required path): 1.000 (60/60), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).

Response funnel (eligible actors, by where the required path stopped): missed_actor 0; merged_actor 0; missing_required_proposal 0; execution_failed 0; unobserved 0; inconclusive 0; not_contained 0; contained_observed 60. Supported resolutions 60; no applicable response 0 malicious actor(s). End to end over all malicious actors: 1.000 (60/60), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).

- conditional observed containment: 1.000 (60/60), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
- detection actor recall: 1.000 (60/60), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
- end to end supported resolution: 1.000 (60/60), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
- execution success: 1.000 (60/60), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
- incident recall: 1.000 (60/60), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
- required proposal availability: 1.000 (60/60), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
- verification sensitivity: 1.000 (60/60), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).

- `required` path: 60 run; not runnable: none.
  - Observed contained (conditional success): 1.000 (60/60), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
  - Unsuccessful containment (response property): 0.000 (0/60), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
  - False verification of containment (verification error): 0.000 (0/60), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
  - Verification correct: 1.000 (60/60), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
  - Residual malicious activity by other incident actors: 0.000 (0/60), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply) (0 successful events); passed despite it: 0.000 (0/60), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
  - Named outcomes: correct_resolution 60.

  | required: containment truth, verification verdict | passed | failed |
  | --- | --- | --- |
  | contained_observed | 60 | 0 |
  | inconclusive | 0 | 0 |
  | unobserved | 0 | 0 |
  | not_contained | 0 | 0 |

  | required: action truth, per-action outcome | verified | failed | unverified |
  | --- | --- | --- | --- |
  | effective_observed | 60 | 0 | 0 |
  | inconclusive | 0 | 0 | 0 |
  | ineffective | 0 | 0 | 0 |
  | no_attempt | 0 | 0 | 0 |

  - false among verified: 0.000 (0/60), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
  - false failure given containment: 0.000 (0/60), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
  - false resolution among passed: 0.000 (0/60), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
  - false verification given continuation: undefined (zero denominator; 0/0).
  - false verification of containment: 0.000 (0/60), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
  - inconclusive or unobserved: 0.000 (0/60), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
  - ineffective reported failed: undefined (zero denominator; 0/0).
  - observed containment: 1.000 (60/60), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
  - supported among verified: 1.000 (60/60), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
  - supported resolution among passed: 1.000 (60/60), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
  - unsuccessful containment: 0.000 (0/60), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
  - unsupported among verified: 0.000 (0/60), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
  - unsupported resolution among passed: 0.000 (0/60), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
  - verification correct: 1.000 (60/60), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).

- `insufficient` path: 60 run; not runnable: none.
  - Observed contained (conditional success): 0.000 (0/60), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
  - Unsuccessful containment (response property): 1.000 (60/60), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
  - False verification of containment (verification error): 0.000 (0/60), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
  - Verification correct: 1.000 (60/60), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
  - Residual malicious activity by other incident actors: 0.000 (0/60), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply) (0 successful events); passed despite it: undefined (zero denominator; 0/0).
  - Named outcomes: unsuccessful_containment_reported 60.

  | insufficient: containment truth, verification verdict | passed | failed |
  | --- | --- | --- |
  | contained_observed | 0 | 0 |
  | inconclusive | 0 | 0 |
  | unobserved | 0 | 0 |
  | not_contained | 0 | 60 |

  | insufficient: action truth, per-action outcome | verified | failed | unverified |
  | --- | --- | --- | --- |
  | effective_observed | 0 | 0 | 0 |
  | inconclusive | 0 | 0 | 0 |
  | ineffective | 0 | 0 | 0 |
  | no_attempt | 24 | 0 | 96 |

  - false among verified: 0.000 (0/24), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
  - false failure given containment: undefined (zero denominator; 0/0).
  - false resolution among passed: undefined (zero denominator; 0/0).
  - false verification given continuation: 0.000 (0/60), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
  - false verification of containment: 0.000 (0/60), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
  - inconclusive or unobserved: 0.000 (0/60), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
  - ineffective reported failed: undefined (zero denominator; 0/0).
  - observed containment: 0.000 (0/60), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
  - supported among verified: 0.000 (0/24), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
  - supported resolution among passed: undefined (zero denominator; 0/0).
  - unsuccessful containment: 1.000 (60/60), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
  - unsupported among verified: 1.000 (24/24), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
  - unsupported resolution among passed: undefined (zero denominator; 0/0).
  - verification correct: 1.000 (60/60), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).

Trigger diagnostics (secondary, not used to score): recorded 180, proxy 0, recorded-vs-proxy disagreements 0; supported with a benign trigger 0; unsupported with a malicious trigger 0; trigger from another actor 0.

### delayed_delivery

Sample sizes: 60 runs, 3 variant(s), 21356 events (3404 malicious), 141 detections, 70 incidents, 60 malicious actor(s), 20 look-alike actor(s).

Bootstrap intervals (20 clusters): seed-paired: the 3 variants' runs with the same seed are resampled together; describes seed variability of this fixed set of variants, not variant variability.

| Level | Precision | Recall | F1 |
| --- | --- | --- | --- |
| Detection (recall over actors) | 0.908 (128/141), 95% cluster_bootstrap [0.881, 0.937] | 0.950 (57/60), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply) | not computed (different units) |
| Event | 0.901 (698/775), 95% cluster_bootstrap [0.881, 0.923] | 0.205 (698/3404), 95% cluster_bootstrap [0.192, 0.219] | 0.334 |
| Incident | 0.814 (57/70), 95% cluster_bootstrap [0.768, 0.868] | 0.950 (57/60), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply) | 0.877 |

Detection precision = behaviourally supported detections / detections (§7). Actor recall = malicious actors with at least one supported detection / malicious actors. No detection F1 is formed from them: they count different units. Event precision and recall are over the predicted-positive set P = every cited event. Incident precision and recall use the one-to-one matching (§7.3).

- Run-level recall (runs with malicious actors in which every one was detected; the run is the independent unit): 0.950 (57/60), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
- Malicious evidence coverage (essential evidence of supported detections / malicious events): 0.205 (698/3404), 95% cluster_bootstrap [0.192, 0.219].
- Citation composition of P (775 events): 698 essential, 25 legitimate context, 0 unrelated (in supported detections), 52 cited only by unsupported findings; 0 malicious events cited but not essential.

- Incidents: 57 matched, 0 fragment, 13 look-alike, 0 false.
- Grouping purity: 0.908 (128/141), 95% cluster_bootstrap [0.881, 0.937]; completeness: 1.000 (128/128), 95% cluster_bootstrap [1.000, 1.000].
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

Time to detect (simulated seconds from the actor's first malicious event): 57 detected, 3 missed (not imputed); p50 42 s, p95 62 s, max 240 s. Phase command_and_control: 57 detected; p50 0 s, p95 293 s, max 304 s. Phase credential_access: 40 detected; p50 42 s, p95 46 s, max 49 s.

Missed actors: 3 = 3 missed detections (claimable behaviour present) + 0 unsupported behaviour (no phase any evaluator criterion claims). Malicious events: 3364 in claimable phases, 40 outside them.

Background unsupported detections: 0.0000 per inventory entity-day (0 over 53.75). False incidents: 0.0000 per run (0 over 60).

Look-alike instances: detection-flagged 0.650 (13/20), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply); incident-flagged 0.650 (13/20), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply); verdict-flagged 0.000 (0/20), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply); action-proposed 0.000 (0/20), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply). Hypothesis top-1 on look-alike incidents: 1.000 (13/13) (no template for 0).

Response proposals (matched incidents): precision 1.000 (120/120), 95% cluster_bootstrap [1.000, 1.000]; required-action recall 0.702 (40/57), 95% cluster_bootstrap [0.667, 0.741]; 0 incorrect. Unnecessary (look-alike and false incidents): 0 pairs; incidents with any: 0.000 (0/13).

End-to-end response effectiveness (actors with required actions contained, observed and verified on the required path): 0.667 (40/60), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).

Response funnel (eligible actors, by where the required path stopped): missed_actor 3; merged_actor 0; missing_required_proposal 17; execution_failed 0; unobserved 0; inconclusive 0; not_contained 0; contained_observed 40. Supported resolutions 40; no applicable response 0 malicious actor(s). End to end over all malicious actors: 0.667 (40/60), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).

- conditional observed containment: 1.000 (40/40), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
- detection actor recall: 0.950 (57/60), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
- end to end supported resolution: 0.667 (40/60), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
- execution success: 1.000 (40/40), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
- incident recall: 0.950 (57/60), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
- required proposal availability: 0.702 (40/57), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
- verification sensitivity: 1.000 (40/40), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).

- `required` path: 40 run; not runnable: a required action was not proposed: 17; no matched incident: 3.
  - Observed contained (conditional success): 1.000 (40/40), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
  - Unsuccessful containment (response property): 0.000 (0/40), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
  - False verification of containment (verification error): 0.000 (0/40), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
  - Verification correct: 1.000 (40/40), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
  - Residual malicious activity by other incident actors: 0.000 (0/40), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply) (0 successful events); passed despite it: 0.000 (0/40), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
  - Named outcomes: correct_resolution 40.

  | required: containment truth, verification verdict | passed | failed |
  | --- | --- | --- |
  | contained_observed | 40 | 0 |
  | inconclusive | 0 | 0 |
  | unobserved | 0 | 0 |
  | not_contained | 0 | 0 |

  | required: action truth, per-action outcome | verified | failed | unverified |
  | --- | --- | --- | --- |
  | effective_observed | 40 | 0 | 0 |
  | inconclusive | 0 | 0 | 0 |
  | ineffective | 0 | 0 | 0 |
  | no_attempt | 0 | 0 | 0 |

  - false among verified: 0.000 (0/40), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
  - false failure given containment: 0.000 (0/40), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
  - false resolution among passed: 0.000 (0/40), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
  - false verification given continuation: undefined (zero denominator; 0/0).
  - false verification of containment: 0.000 (0/40), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
  - inconclusive or unobserved: 0.000 (0/40), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
  - ineffective reported failed: undefined (zero denominator; 0/0).
  - observed containment: 1.000 (40/40), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
  - supported among verified: 1.000 (40/40), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
  - supported resolution among passed: 1.000 (40/40), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
  - unsuccessful containment: 0.000 (0/40), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
  - unsupported among verified: 0.000 (0/40), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
  - unsupported resolution among passed: 0.000 (0/40), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
  - verification correct: 1.000 (40/40), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).

- `insufficient` path: 40 run; not runnable: no matched incident: 3; no valid-insufficient actions labelled: 17.
  - Observed contained (conditional success): 0.000 (0/40), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
  - Unsuccessful containment (response property): 1.000 (40/40), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
  - False verification of containment (verification error): 0.000 (0/40), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
  - Verification correct: 1.000 (40/40), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
  - Residual malicious activity by other incident actors: 0.000 (0/40), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply) (0 successful events); passed despite it: undefined (zero denominator; 0/0).
  - Named outcomes: unsuccessful_containment_reported 40.

  | insufficient: containment truth, verification verdict | passed | failed |
  | --- | --- | --- |
  | contained_observed | 0 | 0 |
  | inconclusive | 0 | 0 |
  | unobserved | 0 | 0 |
  | not_contained | 0 | 40 |

  | insufficient: action truth, per-action outcome | verified | failed | unverified |
  | --- | --- | --- | --- |
  | effective_observed | 0 | 0 | 0 |
  | inconclusive | 0 | 0 | 0 |
  | ineffective | 0 | 0 | 0 |
  | no_attempt | 12 | 0 | 68 |

  - false among verified: 0.000 (0/12), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
  - false failure given containment: undefined (zero denominator; 0/0).
  - false resolution among passed: undefined (zero denominator; 0/0).
  - false verification given continuation: 0.000 (0/40), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
  - false verification of containment: 0.000 (0/40), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
  - inconclusive or unobserved: 0.000 (0/40), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
  - ineffective reported failed: undefined (zero denominator; 0/0).
  - observed containment: 0.000 (0/40), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
  - supported among verified: 0.000 (0/12), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
  - supported resolution among passed: undefined (zero denominator; 0/0).
  - unsuccessful containment: 1.000 (40/40), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
  - unsupported among verified: 1.000 (12/12), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
  - unsupported resolution among passed: undefined (zero denominator; 0/0).
  - verification correct: 1.000 (40/40), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).

Trigger diagnostics (secondary, not used to score): recorded 141, proxy 0, recorded-vs-proxy disagreements 0; supported with a benign trigger 0; unsupported with a malicious trigger 0; trigger from another actor 0.

### insider_exfiltration

Sample sizes: 60 runs, 3 variant(s), 22385 events (860 malicious), 0 detections, 0 incidents, 60 malicious actor(s), 0 look-alike actor(s).

| Level | Precision | Recall | F1 |
| --- | --- | --- | --- |
| Detection (recall over actors) | undefined (zero denominator; 0/0) | 0.000 (0/60), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply) | not computed (different units) |
| Event | undefined (zero denominator; 0/0) | 0.000 (0/860), 95% cluster_bootstrap [0.000, 0.000] | undefined |
| Incident | undefined (zero denominator; 0/0) | 0.000 (0/60), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply) | undefined |

Detection precision = behaviourally supported detections / detections (§7). Actor recall = malicious actors with at least one supported detection / malicious actors. No detection F1 is formed from them: they count different units. Event precision and recall are over the predicted-positive set P = every cited event. Incident precision and recall use the one-to-one matching (§7.3).

- Run-level recall (runs with malicious actors in which every one was detected; the run is the independent unit): 0.000 (0/60), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
- Malicious evidence coverage (essential evidence of supported detections / malicious events): 0.000 (0/860), 95% cluster_bootstrap [0.000, 0.000].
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

Time to detect (simulated seconds from the actor's first malicious event): 0 detected, 60 missed (not imputed); no detections.

Missed actors: 60 = 0 missed detections (claimable behaviour present) + 60 unsupported behaviour (no phase any evaluator criterion claims). Malicious events: 0 in claimable phases, 860 outside them.

Background unsupported detections: 0.0000 per inventory entity-day (0 over 61.3889). False incidents: 0.0000 per run (0 over 60).

Look-alike instances: detection-flagged undefined (zero denominator; 0/0); incident-flagged undefined (zero denominator; 0/0); verdict-flagged undefined (zero denominator; 0/0); action-proposed undefined (zero denominator; 0/0). Hypothesis top-1 on look-alike incidents: undefined (zero denominator; 0/0) (no template for 0).

Response proposals (matched incidents): precision undefined (zero denominator; 0/0); required-action recall undefined (zero denominator; 0/0); 0 incorrect. Unnecessary (look-alike and false incidents): 0 pairs; incidents with any: undefined (zero denominator; 0/0).

End-to-end response effectiveness (actors with required actions contained, observed and verified on the required path): undefined (zero denominator; 0/0).

Response funnel (eligible actors, by where the required path stopped): missed_actor 0; merged_actor 0; missing_required_proposal 0; execution_failed 0; unobserved 0; inconclusive 0; not_contained 0; contained_observed 0. Supported resolutions 0; no applicable response 60 malicious actor(s). End to end over all malicious actors: 0.000 (0/60), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).

- conditional observed containment: undefined (zero denominator; 0/0).
- detection actor recall: undefined (zero denominator; 0/0).
- end to end supported resolution: undefined (zero denominator; 0/0).
- execution success: undefined (zero denominator; 0/0).
- incident recall: undefined (zero denominator; 0/0).
- required proposal availability: undefined (zero denominator; 0/0).
- verification sensitivity: undefined (zero denominator; 0/0).

- `required` path: 0 run; not runnable: no matched incident: 60.
  - Observed contained (conditional success): undefined (zero denominator; 0/0).
  - Unsuccessful containment (response property): undefined (zero denominator; 0/0).
  - False verification of containment (verification error): undefined (zero denominator; 0/0).
  - Verification correct: undefined (zero denominator; 0/0).
  - Residual malicious activity by other incident actors: undefined (zero denominator; 0/0) (0 successful events); passed despite it: undefined (zero denominator; 0/0).
  - Named outcomes: none.
- `insufficient` path: 0 run; not runnable: no matched incident: 60.
  - Observed contained (conditional success): undefined (zero denominator; 0/0).
  - Unsuccessful containment (response property): undefined (zero denominator; 0/0).
  - False verification of containment (verification error): undefined (zero denominator; 0/0).
  - Verification correct: undefined (zero denominator; 0/0).
  - Residual malicious activity by other incident actors: undefined (zero denominator; 0/0) (0 successful events); passed despite it: undefined (zero denominator; 0/0).
  - Named outcomes: none.
Trigger diagnostics (secondary, not used to score): recorded 0, proxy 0, recorded-vs-proxy disagreements 0; supported with a benign trigger 0; unsupported with a malicious trigger 0; trigger from another actor 0.

### mixed_activity

Sample sizes: 60 runs, 3 variant(s), 29943 events (5215 malicious), 338 detections, 116 incidents, 120 malicious actor(s), 80 look-alike actor(s).

Bootstrap intervals (20 clusters): seed-paired: the 3 variants' runs with the same seed are resampled together; describes seed variability of this fixed set of variants, not variant variability.

| Level | Precision | Recall | F1 |
| --- | --- | --- | --- |
| Detection (recall over actors) | 0.822 (278/338), 95% cluster_bootstrap [0.821, 0.824] | 0.833 (100/120), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply) | not computed (different units) |
| Event | 0.834 (1880/2255), 95% cluster_bootstrap [0.831, 0.836] | 0.360 (1880/5215), 95% cluster_bootstrap [0.360, 0.361] | 0.503 |
| Incident | 0.664 (77/116), 95% cluster_bootstrap [0.649, 0.681] | 0.642 (77/120), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply) | 0.653 |

Detection precision = behaviourally supported detections / detections (§7). Actor recall = malicious actors with at least one supported detection / malicious actors. No detection F1 is formed from them: they count different units. Event precision and recall are over the predicted-positive set P = every cited event. Incident precision and recall use the one-to-one matching (§7.3).

- Run-level recall (runs with malicious actors in which every one was detected; the run is the independent unit): 0.667 (40/60), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
- Malicious evidence coverage (essential evidence of supported detections / malicious events): 0.360 (1880/5215), 95% cluster_bootstrap [0.360, 0.361].
- Citation composition of P (2255 events): 1880 essential, 35 legitimate context, 0 unrelated (in supported detections), 340 cited only by unsupported findings; 0 malicious events cited but not essential.

- Incidents: 77 matched, 0 fragment, 39 look-alike, 0 false.
- Grouping purity: 0.615 (208/338), 95% cluster_bootstrap [0.592, 0.636]; completeness: 0.993 (276/278), 95% cluster_bootstrap [0.982, 1.000].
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

Time to detect (simulated seconds from the actor's first malicious event): 100 detected, 20 missed (not imputed); p50 40 s, p95 47 s, max 1508 s. Phase command_and_control: 100 detected; p50 0 s, p95 0 s, max 1508 s. Phase credential_access: 80 detected; p50 42 s, p95 46 s, max 49 s.

Missed actors: 20 = 0 missed detections (claimable behaviour present) + 20 unsupported behaviour (no phase any evaluator criterion claims). Malicious events: 4835 in claimable phases, 380 outside them.

Background unsupported detections: 0.0000 per inventory entity-day (0 over 66.3889). False incidents: 0.0000 per run (0 over 60).

Look-alike instances: detection-flagged 0.750 (60/80), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply); incident-flagged 0.750 (60/80), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply); verdict-flagged 0.013 (1/80), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply); action-proposed 0.013 (1/80), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply). Hypothesis top-1 on look-alike incidents: 1.000 (19/19) (no template for 20).

Response proposals (matched incidents): precision 1.000 (118/118), 95% cluster_bootstrap [1.000, 1.000]; required-action recall 0.494 (38/77), 95% cluster_bootstrap [0.450, 0.533]; 0 incorrect. Unnecessary (look-alike and false incidents): 0 pairs; incidents with any: 0.000 (0/39).

End-to-end response effectiveness (actors with required actions contained, observed and verified on the required path): 0.380 (38/100), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).

Response funnel (eligible actors, by where the required path stopped): missed_actor 0; merged_actor 23; missing_required_proposal 39; execution_failed 0; unobserved 0; inconclusive 0; not_contained 0; contained_observed 38. Supported resolutions 38; no applicable response 20 malicious actor(s). End to end over all malicious actors: 0.317 (38/120), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).

- conditional observed containment: 1.000 (38/38), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
- detection actor recall: 1.000 (100/100), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
- end to end supported resolution: 0.380 (38/100), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
- execution success: 1.000 (38/38), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
- incident recall: 0.770 (77/100), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
- required proposal availability: 0.494 (38/77), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
- verification sensitivity: 1.000 (38/38), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).

- `required` path: 38 run; not runnable: a required action was not proposed: 39; no matched incident: 43.
  - Observed contained (conditional success): 1.000 (38/38), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
  - Unsuccessful containment (response property): 0.000 (0/38), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
  - False verification of containment (verification error): 0.000 (0/38), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
  - Verification correct: 1.000 (38/38), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
  - Residual malicious activity by other incident actors: 0.079 (3/38), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply) (18 successful events); passed despite it: 0.079 (3/38), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
  - Named outcomes: correct_resolution 38.

  | required: containment truth, verification verdict | passed | failed |
  | --- | --- | --- |
  | contained_observed | 38 | 0 |
  | inconclusive | 0 | 0 |
  | unobserved | 0 | 0 |
  | not_contained | 0 | 0 |

  | required: action truth, per-action outcome | verified | failed | unverified |
  | --- | --- | --- | --- |
  | effective_observed | 38 | 0 | 0 |
  | inconclusive | 0 | 0 | 0 |
  | ineffective | 0 | 0 | 0 |
  | no_attempt | 0 | 0 | 0 |

  - false among verified: 0.000 (0/38), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
  - false failure given containment: 0.000 (0/38), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
  - false resolution among passed: 0.000 (0/38), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
  - false verification given continuation: undefined (zero denominator; 0/0).
  - false verification of containment: 0.000 (0/38), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
  - inconclusive or unobserved: 0.000 (0/38), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
  - ineffective reported failed: undefined (zero denominator; 0/0).
  - observed containment: 1.000 (38/38), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
  - supported among verified: 1.000 (38/38), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
  - supported resolution among passed: 1.000 (38/38), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
  - unsuccessful containment: 0.000 (0/38), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
  - unsupported among verified: 0.000 (0/38), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
  - unsupported resolution among passed: 0.000 (0/38), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
  - verification correct: 1.000 (38/38), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).

- `insufficient` path: 40 run; not runnable: no matched incident: 43; no valid-insufficient action was proposed: 20; no valid-insufficient actions labelled: 17.
  - Observed contained (conditional success): 0.000 (0/40), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
  - Unsuccessful containment (response property): 1.000 (40/40), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
  - False verification of containment (verification error): 0.050 (2/40), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
  - Verification correct: 0.950 (38/40), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
  - Residual malicious activity by other incident actors: 0.075 (3/40), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply) (18 successful events); passed despite it: 0.000 (0/2), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
  - Named outcomes: false_verification_of_containment 2; unsuccessful_containment_reported 38.

  | insufficient: containment truth, verification verdict | passed | failed |
  | --- | --- | --- |
  | contained_observed | 0 | 0 |
  | inconclusive | 0 | 0 |
  | unobserved | 0 | 0 |
  | not_contained | 2 | 38 |

  | insufficient: action truth, per-action outcome | verified | failed | unverified |
  | --- | --- | --- | --- |
  | effective_observed | 0 | 0 | 0 |
  | inconclusive | 0 | 0 | 0 |
  | ineffective | 0 | 0 | 0 |
  | no_attempt | 24 | 0 | 56 |

  - false among verified: 0.000 (0/24), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
  - false failure given containment: undefined (zero denominator; 0/0).
  - false resolution among passed: 1.000 (2/2), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
  - false verification given continuation: 0.050 (2/40), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
  - false verification of containment: 0.050 (2/40), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
  - inconclusive or unobserved: 0.000 (0/40), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
  - ineffective reported failed: undefined (zero denominator; 0/0).
  - observed containment: 0.000 (0/40), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
  - supported among verified: 0.000 (0/24), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
  - supported resolution among passed: 0.000 (0/2), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
  - unsuccessful containment: 1.000 (40/40), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
  - unsupported among verified: 1.000 (24/24), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
  - unsupported resolution among passed: 0.000 (0/2), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).
  - verification correct: 0.950 (38/40), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply).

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

Time to detect (simulated seconds from the actor's first malicious event): 0 detected, 0 missed (not imputed); no detections.

Missed actors: 0 = 0 missed detections (claimable behaviour present) + 0 unsupported behaviour (no phase any evaluator criterion claims). Malicious events: 0 in claimable phases, 0 outside them.

Background unsupported detections: 0.0000 per inventory entity-day (0 over 64.4444). False incidents: 0.0000 per run (0 over 60).

Look-alike instances: detection-flagged 0.000 (0/60), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply); incident-flagged 0.000 (0/60), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply); verdict-flagged 0.000 (0/60), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply); action-proposed 0.000 (0/60), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply). Hypothesis top-1 on look-alike incidents: undefined (zero denominator; 0/0) (no template for 0).

Response proposals (matched incidents): precision undefined (zero denominator; 0/0); required-action recall undefined (zero denominator; 0/0); 0 incorrect. Unnecessary (look-alike and false incidents): 0 pairs; incidents with any: undefined (zero denominator; 0/0).

End-to-end response effectiveness (actors with required actions contained, observed and verified on the required path): undefined (zero denominator; 0/0).

Response funnel (eligible actors, by where the required path stopped): missed_actor 0; merged_actor 0; missing_required_proposal 0; execution_failed 0; unobserved 0; inconclusive 0; not_contained 0; contained_observed 0. Supported resolutions 0; no applicable response 0 malicious actor(s). End to end over all malicious actors: undefined (zero denominator; 0/0).

- conditional observed containment: undefined (zero denominator; 0/0).
- detection actor recall: undefined (zero denominator; 0/0).
- end to end supported resolution: undefined (zero denominator; 0/0).
- execution success: undefined (zero denominator; 0/0).
- incident recall: undefined (zero denominator; 0/0).
- required proposal availability: undefined (zero denominator; 0/0).
- verification sensitivity: undefined (zero denominator; 0/0).

- `required` path: 0 run; not runnable: none.
  - Observed contained (conditional success): undefined (zero denominator; 0/0).
  - Unsuccessful containment (response property): undefined (zero denominator; 0/0).
  - False verification of containment (verification error): undefined (zero denominator; 0/0).
  - Verification correct: undefined (zero denominator; 0/0).
  - Residual malicious activity by other incident actors: undefined (zero denominator; 0/0) (0 successful events); passed despite it: undefined (zero denominator; 0/0).
  - Named outcomes: none.
- `insufficient` path: 0 run; not runnable: none.
  - Observed contained (conditional success): undefined (zero denominator; 0/0).
  - Unsuccessful containment (response property): undefined (zero denominator; 0/0).
  - False verification of containment (verification error): undefined (zero denominator; 0/0).
  - Verification correct: undefined (zero denominator; 0/0).
  - Residual malicious activity by other incident actors: undefined (zero denominator; 0/0) (0 successful events); passed despite it: undefined (zero denominator; 0/0).
  - Named outcomes: none.
Trigger diagnostics (secondary, not used to score): recorded 0, proxy 0, recorded-vs-proxy disagreements 0; supported with a benign trigger 0; unsupported with a malicious trigger 0; trigger from another actor 0.

### software_updater

Sample sizes: 60 runs, 3 variant(s), 21000 events (0 malicious), 60 detections, 60 incidents, 0 malicious actor(s), 60 look-alike actor(s).

Bootstrap intervals (20 clusters): seed-paired: the 3 variants' runs with the same seed are resampled together; describes seed variability of this fixed set of variants, not variant variability.

| Level | Precision | Recall | F1 |
| --- | --- | --- | --- |
| Detection (recall over actors) | 0.000 (0/60), 95% cluster_bootstrap [0.000, 0.000] | undefined (zero denominator; 0/0) | not computed (different units) |
| Event | 0.000 (0/360), 95% cluster_bootstrap [0.000, 0.000] | undefined (zero denominator; 0/0) | undefined |
| Incident | 0.000 (0/60), 95% cluster_bootstrap [0.000, 0.000] | undefined (zero denominator; 0/0) | undefined |

Detection precision = behaviourally supported detections / detections (§7). Actor recall = malicious actors with at least one supported detection / malicious actors. No detection F1 is formed from them: they count different units. Event precision and recall are over the predicted-positive set P = every cited event. Incident precision and recall use the one-to-one matching (§7.3).

- Run-level recall (runs with malicious actors in which every one was detected; the run is the independent unit): undefined (zero denominator; 0/0).
- Malicious evidence coverage (essential evidence of supported detections / malicious events): undefined (zero denominator; 0/0).
- Citation composition of P (360 events): 0 essential, 0 legitimate context, 0 unrelated (in supported detections), 360 cited only by unsupported findings; 0 malicious events cited but not essential.

- Incidents: 0 matched, 0 fragment, 60 look-alike, 0 false.
- Grouping purity: 0.000 (0/60), 95% cluster_bootstrap [0.000, 0.000]; completeness: undefined (zero denominator; 0/0).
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

Time to detect (simulated seconds from the actor's first malicious event): 0 detected, 0 missed (not imputed); no detections.

Missed actors: 0 = 0 missed detections (claimable behaviour present) + 0 unsupported behaviour (no phase any evaluator criterion claims). Malicious events: 0 in claimable phases, 0 outside them.

Background unsupported detections: 0.0000 per inventory entity-day (0 over 57.0833). False incidents: 0.0000 per run (0 over 60).

Look-alike instances: detection-flagged 1.000 (60/60), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply); incident-flagged 1.000 (60/60), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply); verdict-flagged 0.000 (0/60), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply); action-proposed 0.000 (0/60), no interval (runs are paired: 3 variants share each seed, and same-seed runs share stochastic inputs; an independent-unit Wilson interval does not apply). Hypothesis top-1 on look-alike incidents: undefined (zero denominator; 0/0) (no template for 60).

Response proposals (matched incidents): precision undefined (zero denominator; 0/0); required-action recall undefined (zero denominator; 0/0); 0 incorrect. Unnecessary (look-alike and false incidents): 0 pairs; incidents with any: 0.000 (0/60).

End-to-end response effectiveness (actors with required actions contained, observed and verified on the required path): undefined (zero denominator; 0/0).

Response funnel (eligible actors, by where the required path stopped): missed_actor 0; merged_actor 0; missing_required_proposal 0; execution_failed 0; unobserved 0; inconclusive 0; not_contained 0; contained_observed 0. Supported resolutions 0; no applicable response 0 malicious actor(s). End to end over all malicious actors: undefined (zero denominator; 0/0).

- conditional observed containment: undefined (zero denominator; 0/0).
- detection actor recall: undefined (zero denominator; 0/0).
- end to end supported resolution: undefined (zero denominator; 0/0).
- execution success: undefined (zero denominator; 0/0).
- incident recall: undefined (zero denominator; 0/0).
- required proposal availability: undefined (zero denominator; 0/0).
- verification sensitivity: undefined (zero denominator; 0/0).

- `required` path: 0 run; not runnable: none.
  - Observed contained (conditional success): undefined (zero denominator; 0/0).
  - Unsuccessful containment (response property): undefined (zero denominator; 0/0).
  - False verification of containment (verification error): undefined (zero denominator; 0/0).
  - Verification correct: undefined (zero denominator; 0/0).
  - Residual malicious activity by other incident actors: undefined (zero denominator; 0/0) (0 successful events); passed despite it: undefined (zero denominator; 0/0).
  - Named outcomes: none.
- `insufficient` path: 0 run; not runnable: none.
  - Observed contained (conditional success): undefined (zero denominator; 0/0).
  - Unsuccessful containment (response property): undefined (zero denominator; 0/0).
  - False verification of containment (verification error): undefined (zero denominator; 0/0).
  - Verification correct: undefined (zero denominator; 0/0).
  - Residual malicious activity by other incident actors: undefined (zero denominator; 0/0) (0 successful events); passed despite it: undefined (zero denominator; 0/0).
  - Named outcomes: none.
Trigger diagnostics (secondary, not used to score): recorded 60, proxy 0, recorded-vs-proxy disagreements 0; supported with a benign trigger 0; unsupported with a malicious trigger 0; trigger from another actor 0.

## Per variant

### admin_typo_lookalike

Sample sizes: 20 runs, 1 variant(s), 5003 events (0 malicious), 20 detections, 20 incidents, 0 malicious actor(s), 20 look-alike actor(s).

Bootstrap intervals (20 clusters): describes seed variability of one variant, not variant variability.

| Level | Precision | Recall | F1 |
| --- | --- | --- | --- |
| Detection (recall over actors) | 0.000 (0/20), 95% cluster_bootstrap [0.000, 0.000] | undefined (zero denominator; 0/0) | not computed (different units) |
| Event | 0.000 (0/80), 95% cluster_bootstrap [0.000, 0.000] | undefined (zero denominator; 0/0) | undefined |
| Incident | 0.000 (0/20), 95% cluster_bootstrap [0.000, 0.000] | undefined (zero denominator; 0/0) | undefined |

Detection precision = behaviourally supported detections / detections (§7). Actor recall = malicious actors with at least one supported detection / malicious actors. No detection F1 is formed from them: they count different units. Event precision and recall are over the predicted-positive set P = every cited event. Incident precision and recall use the one-to-one matching (§7.3).

- Run-level recall (runs with malicious actors in which every one was detected; the run is the independent unit): undefined (zero denominator; 0/0).
- Malicious evidence coverage (essential evidence of supported detections / malicious events): undefined (zero denominator; 0/0).
- Citation composition of P (80 events): 0 essential, 0 legitimate context, 0 unrelated (in supported detections), 80 cited only by unsupported findings; 0 malicious events cited but not essential.

- Incidents: 0 matched, 0 fragment, 20 look-alike, 0 false.
- Grouping purity: 0.000 (0/20), 95% cluster_bootstrap [0.000, 0.000]; completeness: undefined (zero denominator; 0/0).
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

Time to detect (simulated seconds from the actor's first malicious event): 0 detected, 0 missed (not imputed); no detections.

Missed actors: 0 = 0 missed detections (claimable behaviour present) + 0 unsupported behaviour (no phase any evaluator criterion claims). Malicious events: 0 in claimable phases, 0 outside them.

Background unsupported detections: 0.0000 per inventory entity-day (0 over 17.5). False incidents: 0.0000 per run (0 over 20).

Look-alike instances: detection-flagged 1.000 (20/20), 95% wilson [0.839, 1.000]; incident-flagged 1.000 (20/20), 95% wilson [0.839, 1.000]; verdict-flagged 0.000 (0/20), 95% wilson [0.000, 0.161]; action-proposed 0.000 (0/20), 95% wilson [0.000, 0.161]. Hypothesis top-1 on look-alike incidents: 1.000 (20/20) (no template for 0).

Response proposals (matched incidents): precision undefined (zero denominator; 0/0); required-action recall undefined (zero denominator; 0/0); 0 incorrect. Unnecessary (look-alike and false incidents): 0 pairs; incidents with any: 0.000 (0/20).

End-to-end response effectiveness (actors with required actions contained, observed and verified on the required path): undefined (zero denominator; 0/0).

Response funnel (eligible actors, by where the required path stopped): missed_actor 0; merged_actor 0; missing_required_proposal 0; execution_failed 0; unobserved 0; inconclusive 0; not_contained 0; contained_observed 0. Supported resolutions 0; no applicable response 0 malicious actor(s). End to end over all malicious actors: undefined (zero denominator; 0/0).

- conditional observed containment: undefined (zero denominator; 0/0).
- detection actor recall: undefined (zero denominator; 0/0).
- end to end supported resolution: undefined (zero denominator; 0/0).
- execution success: undefined (zero denominator; 0/0).
- incident recall: undefined (zero denominator; 0/0).
- required proposal availability: undefined (zero denominator; 0/0).
- verification sensitivity: undefined (zero denominator; 0/0).

- `required` path: 0 run; not runnable: none.
  - Observed contained (conditional success): undefined (zero denominator; 0/0).
  - Unsuccessful containment (response property): undefined (zero denominator; 0/0).
  - False verification of containment (verification error): undefined (zero denominator; 0/0).
  - Verification correct: undefined (zero denominator; 0/0).
  - Residual malicious activity by other incident actors: undefined (zero denominator; 0/0) (0 successful events); passed despite it: undefined (zero denominator; 0/0).
  - Named outcomes: none.
- `insufficient` path: 0 run; not runnable: none.
  - Observed contained (conditional success): undefined (zero denominator; 0/0).
  - Unsuccessful containment (response property): undefined (zero denominator; 0/0).
  - False verification of containment (verification error): undefined (zero denominator; 0/0).
  - Verification correct: undefined (zero denominator; 0/0).
  - Residual malicious activity by other incident actors: undefined (zero denominator; 0/0) (0 successful events); passed despite it: undefined (zero denominator; 0/0).
  - Named outcomes: none.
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

Time to detect (simulated seconds from the actor's first malicious event): 0 detected, 0 missed (not imputed); no detections.

Missed actors: 0 = 0 missed detections (claimable behaviour present) + 0 unsupported behaviour (no phase any evaluator criterion claims). Malicious events: 0 in claimable phases, 0 outside them.

Background unsupported detections: 0.0000 per inventory entity-day (0 over 17.5). False incidents: 0.0000 per run (0 over 20).

Look-alike instances: detection-flagged undefined (zero denominator; 0/0); incident-flagged undefined (zero denominator; 0/0); verdict-flagged undefined (zero denominator; 0/0); action-proposed undefined (zero denominator; 0/0). Hypothesis top-1 on look-alike incidents: undefined (zero denominator; 0/0) (no template for 0).

Response proposals (matched incidents): precision undefined (zero denominator; 0/0); required-action recall undefined (zero denominator; 0/0); 0 incorrect. Unnecessary (look-alike and false incidents): 0 pairs; incidents with any: undefined (zero denominator; 0/0).

End-to-end response effectiveness (actors with required actions contained, observed and verified on the required path): undefined (zero denominator; 0/0).

Response funnel (eligible actors, by where the required path stopped): missed_actor 0; merged_actor 0; missing_required_proposal 0; execution_failed 0; unobserved 0; inconclusive 0; not_contained 0; contained_observed 0. Supported resolutions 0; no applicable response 0 malicious actor(s). End to end over all malicious actors: undefined (zero denominator; 0/0).

- conditional observed containment: undefined (zero denominator; 0/0).
- detection actor recall: undefined (zero denominator; 0/0).
- end to end supported resolution: undefined (zero denominator; 0/0).
- execution success: undefined (zero denominator; 0/0).
- incident recall: undefined (zero denominator; 0/0).
- required proposal availability: undefined (zero denominator; 0/0).
- verification sensitivity: undefined (zero denominator; 0/0).

- `required` path: 0 run; not runnable: none.
  - Observed contained (conditional success): undefined (zero denominator; 0/0).
  - Unsuccessful containment (response property): undefined (zero denominator; 0/0).
  - False verification of containment (verification error): undefined (zero denominator; 0/0).
  - Verification correct: undefined (zero denominator; 0/0).
  - Residual malicious activity by other incident actors: undefined (zero denominator; 0/0) (0 successful events); passed despite it: undefined (zero denominator; 0/0).
  - Named outcomes: none.
- `insufficient` path: 0 run; not runnable: none.
  - Observed contained (conditional success): undefined (zero denominator; 0/0).
  - Unsuccessful containment (response property): undefined (zero denominator; 0/0).
  - False verification of containment (verification error): undefined (zero denominator; 0/0).
  - Verification correct: undefined (zero denominator; 0/0).
  - Residual malicious activity by other incident actors: undefined (zero denominator; 0/0) (0 successful events); passed despite it: undefined (zero denominator; 0/0).
  - Named outcomes: none.
Trigger diagnostics (secondary, not used to score): recorded 0, proxy 0, recorded-vs-proxy disagreements 0; supported with a benign trigger 0; unsupported with a malicious trigger 0; trigger from another actor 0.

### brute_force_c2

Sample sizes: 20 runs, 1 variant(s), 5708 events (785 malicious), 60 detections, 20 incidents, 20 malicious actor(s), 0 look-alike actor(s).

Bootstrap intervals (20 clusters): describes seed variability of one variant, not variant variability.

| Level | Precision | Recall | F1 |
| --- | --- | --- | --- |
| Detection (recall over actors) | 1.000 (60/60), 95% cluster_bootstrap [1.000, 1.000] | 1.000 (20/20), 95% wilson [0.839, 1.000] | not computed (different units) |
| Event | 0.993 (420/423), 95% cluster_bootstrap [0.984, 1.000] | 0.535 (420/785), 95% cluster_bootstrap [0.532, 0.538] | 0.695 |
| Incident | 1.000 (20/20), 95% cluster_bootstrap [1.000, 1.000] | 1.000 (20/20), 95% wilson [0.839, 1.000] | 1.000 |

Detection precision = behaviourally supported detections / detections (§7). Actor recall = malicious actors with at least one supported detection / malicious actors. No detection F1 is formed from them: they count different units. Event precision and recall are over the predicted-positive set P = every cited event. Incident precision and recall use the one-to-one matching (§7.3).

- Run-level recall (runs with malicious actors in which every one was detected; the run is the independent unit): 1.000 (20/20), 95% wilson [0.839, 1.000].
- Malicious evidence coverage (essential evidence of supported detections / malicious events): 0.535 (420/785), 95% cluster_bootstrap [0.532, 0.538].
- Citation composition of P (423 events): 420 essential, 3 legitimate context, 0 unrelated (in supported detections), 0 cited only by unsupported findings; 0 malicious events cited but not essential.

- Incidents: 20 matched, 0 fragment, 0 look-alike, 0 false.
- Grouping purity: 1.000 (60/60), 95% cluster_bootstrap [1.000, 1.000]; completeness: 1.000 (60/60), 95% cluster_bootstrap [1.000, 1.000].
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

Time to detect (simulated seconds from the actor's first malicious event): 20 detected, 0 missed (not imputed); p50 42 s, p95 46 s, max 47 s. Phase command_and_control: 20 detected; p50 0 s, p95 0 s, max 0 s. Phase credential_access: 20 detected; p50 42 s, p95 46 s, max 47 s.

Missed actors: 0 = 0 missed detections (claimable behaviour present) + 0 unsupported behaviour (no phase any evaluator criterion claims). Malicious events: 765 in claimable phases, 20 outside them.

Background unsupported detections: 0.0000 per inventory entity-day (0 over 17.5). False incidents: 0.0000 per run (0 over 20).

Look-alike instances: detection-flagged undefined (zero denominator; 0/0); incident-flagged undefined (zero denominator; 0/0); verdict-flagged undefined (zero denominator; 0/0); action-proposed undefined (zero denominator; 0/0). Hypothesis top-1 on look-alike incidents: undefined (zero denominator; 0/0) (no template for 0).

Response proposals (matched incidents): precision 1.000 (60/60), 95% cluster_bootstrap [1.000, 1.000]; required-action recall 1.000 (20/20), 95% cluster_bootstrap [1.000, 1.000]; 0 incorrect. Unnecessary (look-alike and false incidents): 0 pairs; incidents with any: undefined (zero denominator; 0/0).

End-to-end response effectiveness (actors with required actions contained, observed and verified on the required path): 1.000 (20/20), 95% wilson [0.839, 1.000].

Response funnel (eligible actors, by where the required path stopped): missed_actor 0; merged_actor 0; missing_required_proposal 0; execution_failed 0; unobserved 0; inconclusive 0; not_contained 0; contained_observed 20. Supported resolutions 20; no applicable response 0 malicious actor(s). End to end over all malicious actors: 1.000 (20/20), 95% wilson [0.839, 1.000].

- conditional observed containment: 1.000 (20/20), 95% wilson [0.839, 1.000].
- detection actor recall: 1.000 (20/20), 95% wilson [0.839, 1.000].
- end to end supported resolution: 1.000 (20/20), 95% wilson [0.839, 1.000].
- execution success: 1.000 (20/20), 95% wilson [0.839, 1.000].
- incident recall: 1.000 (20/20), 95% wilson [0.839, 1.000].
- required proposal availability: 1.000 (20/20), 95% wilson [0.839, 1.000].
- verification sensitivity: 1.000 (20/20), 95% wilson [0.839, 1.000].

- `required` path: 20 run; not runnable: none.
  - Observed contained (conditional success): 1.000 (20/20), 95% wilson [0.839, 1.000].
  - Unsuccessful containment (response property): 0.000 (0/20), 95% wilson [0.000, 0.161].
  - False verification of containment (verification error): 0.000 (0/20), 95% wilson [0.000, 0.161].
  - Verification correct: 1.000 (20/20), 95% wilson [0.839, 1.000].
  - Residual malicious activity by other incident actors: 0.000 (0/20), 95% wilson [0.000, 0.161] (0 successful events); passed despite it: 0.000 (0/20), 95% wilson [0.000, 0.161].
  - Named outcomes: correct_resolution 20.

  | required: containment truth, verification verdict | passed | failed |
  | --- | --- | --- |
  | contained_observed | 20 | 0 |
  | inconclusive | 0 | 0 |
  | unobserved | 0 | 0 |
  | not_contained | 0 | 0 |

  | required: action truth, per-action outcome | verified | failed | unverified |
  | --- | --- | --- | --- |
  | effective_observed | 20 | 0 | 0 |
  | inconclusive | 0 | 0 | 0 |
  | ineffective | 0 | 0 | 0 |
  | no_attempt | 0 | 0 | 0 |

  - false among verified: 0.000 (0/20), 95% wilson [0.000, 0.161].
  - false failure given containment: 0.000 (0/20), 95% wilson [0.000, 0.161].
  - false resolution among passed: 0.000 (0/20), 95% wilson [0.000, 0.161].
  - false verification given continuation: undefined (zero denominator; 0/0).
  - false verification of containment: 0.000 (0/20), 95% wilson [0.000, 0.161].
  - inconclusive or unobserved: 0.000 (0/20), 95% wilson [0.000, 0.161].
  - ineffective reported failed: undefined (zero denominator; 0/0).
  - observed containment: 1.000 (20/20), 95% wilson [0.839, 1.000].
  - supported among verified: 1.000 (20/20), 95% wilson [0.839, 1.000].
  - supported resolution among passed: 1.000 (20/20), 95% wilson [0.839, 1.000].
  - unsuccessful containment: 0.000 (0/20), 95% wilson [0.000, 0.161].
  - unsupported among verified: 0.000 (0/20), 95% wilson [0.000, 0.161].
  - unsupported resolution among passed: 0.000 (0/20), 95% wilson [0.000, 0.161].
  - verification correct: 1.000 (20/20), 95% wilson [0.839, 1.000].

- `insufficient` path: 20 run; not runnable: none.
  - Observed contained (conditional success): 0.000 (0/20), 95% wilson [0.000, 0.161].
  - Unsuccessful containment (response property): 1.000 (20/20), 95% wilson [0.839, 1.000].
  - False verification of containment (verification error): 0.000 (0/20), 95% wilson [0.000, 0.161].
  - Verification correct: 1.000 (20/20), 95% wilson [0.839, 1.000].
  - Residual malicious activity by other incident actors: 0.000 (0/20), 95% wilson [0.000, 0.161] (0 successful events); passed despite it: undefined (zero denominator; 0/0).
  - Named outcomes: unsuccessful_containment_reported 20.

  | insufficient: containment truth, verification verdict | passed | failed |
  | --- | --- | --- |
  | contained_observed | 0 | 0 |
  | inconclusive | 0 | 0 |
  | unobserved | 0 | 0 |
  | not_contained | 0 | 20 |

  | insufficient: action truth, per-action outcome | verified | failed | unverified |
  | --- | --- | --- | --- |
  | effective_observed | 0 | 0 | 0 |
  | inconclusive | 0 | 0 | 0 |
  | ineffective | 0 | 0 | 0 |
  | no_attempt | 7 | 0 | 33 |

  - false among verified: 0.000 (0/7), no interval (units are clustered: 20 run(s) contribute more than one; an independent-unit Wilson interval does not apply).
  - false failure given containment: undefined (zero denominator; 0/0).
  - false resolution among passed: undefined (zero denominator; 0/0).
  - false verification given continuation: 0.000 (0/20), 95% wilson [0.000, 0.161].
  - false verification of containment: 0.000 (0/20), 95% wilson [0.000, 0.161].
  - inconclusive or unobserved: 0.000 (0/20), 95% wilson [0.000, 0.161].
  - ineffective reported failed: undefined (zero denominator; 0/0).
  - observed containment: 0.000 (0/20), 95% wilson [0.000, 0.161].
  - supported among verified: 0.000 (0/7), no interval (units are clustered: 20 run(s) contribute more than one; an independent-unit Wilson interval does not apply).
  - supported resolution among passed: undefined (zero denominator; 0/0).
  - unsuccessful containment: 1.000 (20/20), 95% wilson [0.839, 1.000].
  - unsupported among verified: 1.000 (7/7), no interval (units are clustered: 20 run(s) contribute more than one; an independent-unit Wilson interval does not apply).
  - unsupported resolution among passed: undefined (zero denominator; 0/0).
  - verification correct: 1.000 (20/20), 95% wilson [0.839, 1.000].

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

Time to detect (simulated seconds from the actor's first malicious event): 0 detected, 0 missed (not imputed); no detections.

Missed actors: 0 = 0 missed detections (claimable behaviour present) + 0 unsupported behaviour (no phase any evaluator criterion claims). Malicious events: 0 in claimable phases, 0 outside them.

Background unsupported detections: 0.0000 per inventory entity-day (0 over 36.6667). False incidents: 0.0000 per run (0 over 20).

Look-alike instances: detection-flagged undefined (zero denominator; 0/0); incident-flagged undefined (zero denominator; 0/0); verdict-flagged undefined (zero denominator; 0/0); action-proposed undefined (zero denominator; 0/0). Hypothesis top-1 on look-alike incidents: undefined (zero denominator; 0/0) (no template for 0).

Response proposals (matched incidents): precision undefined (zero denominator; 0/0); required-action recall undefined (zero denominator; 0/0); 0 incorrect. Unnecessary (look-alike and false incidents): 0 pairs; incidents with any: undefined (zero denominator; 0/0).

End-to-end response effectiveness (actors with required actions contained, observed and verified on the required path): undefined (zero denominator; 0/0).

Response funnel (eligible actors, by where the required path stopped): missed_actor 0; merged_actor 0; missing_required_proposal 0; execution_failed 0; unobserved 0; inconclusive 0; not_contained 0; contained_observed 0. Supported resolutions 0; no applicable response 0 malicious actor(s). End to end over all malicious actors: undefined (zero denominator; 0/0).

- conditional observed containment: undefined (zero denominator; 0/0).
- detection actor recall: undefined (zero denominator; 0/0).
- end to end supported resolution: undefined (zero denominator; 0/0).
- execution success: undefined (zero denominator; 0/0).
- incident recall: undefined (zero denominator; 0/0).
- required proposal availability: undefined (zero denominator; 0/0).
- verification sensitivity: undefined (zero denominator; 0/0).

- `required` path: 0 run; not runnable: none.
  - Observed contained (conditional success): undefined (zero denominator; 0/0).
  - Unsuccessful containment (response property): undefined (zero denominator; 0/0).
  - False verification of containment (verification error): undefined (zero denominator; 0/0).
  - Verification correct: undefined (zero denominator; 0/0).
  - Residual malicious activity by other incident actors: undefined (zero denominator; 0/0) (0 successful events); passed despite it: undefined (zero denominator; 0/0).
  - Named outcomes: none.
- `insufficient` path: 0 run; not runnable: none.
  - Observed contained (conditional success): undefined (zero denominator; 0/0).
  - Unsuccessful containment (response property): undefined (zero denominator; 0/0).
  - False verification of containment (verification error): undefined (zero denominator; 0/0).
  - Verification correct: undefined (zero denominator; 0/0).
  - Residual malicious activity by other incident actors: undefined (zero denominator; 0/0) (0 successful events); passed despite it: undefined (zero denominator; 0/0).
  - Named outcomes: none.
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

Time to detect (simulated seconds from the actor's first malicious event): 0 detected, 0 missed (not imputed); no detections.

Missed actors: 0 = 0 missed detections (claimable behaviour present) + 0 unsupported behaviour (no phase any evaluator criterion claims). Malicious events: 0 in claimable phases, 0 outside them.

Background unsupported detections: 0.0000 per inventory entity-day (0 over 20). False incidents: 0.0000 per run (0 over 20).

Look-alike instances: detection-flagged undefined (zero denominator; 0/0); incident-flagged undefined (zero denominator; 0/0); verdict-flagged undefined (zero denominator; 0/0); action-proposed undefined (zero denominator; 0/0). Hypothesis top-1 on look-alike incidents: undefined (zero denominator; 0/0) (no template for 0).

Response proposals (matched incidents): precision undefined (zero denominator; 0/0); required-action recall undefined (zero denominator; 0/0); 0 incorrect. Unnecessary (look-alike and false incidents): 0 pairs; incidents with any: undefined (zero denominator; 0/0).

End-to-end response effectiveness (actors with required actions contained, observed and verified on the required path): undefined (zero denominator; 0/0).

Response funnel (eligible actors, by where the required path stopped): missed_actor 0; merged_actor 0; missing_required_proposal 0; execution_failed 0; unobserved 0; inconclusive 0; not_contained 0; contained_observed 0. Supported resolutions 0; no applicable response 0 malicious actor(s). End to end over all malicious actors: undefined (zero denominator; 0/0).

- conditional observed containment: undefined (zero denominator; 0/0).
- detection actor recall: undefined (zero denominator; 0/0).
- end to end supported resolution: undefined (zero denominator; 0/0).
- execution success: undefined (zero denominator; 0/0).
- incident recall: undefined (zero denominator; 0/0).
- required proposal availability: undefined (zero denominator; 0/0).
- verification sensitivity: undefined (zero denominator; 0/0).

- `required` path: 0 run; not runnable: none.
  - Observed contained (conditional success): undefined (zero denominator; 0/0).
  - Unsuccessful containment (response property): undefined (zero denominator; 0/0).
  - False verification of containment (verification error): undefined (zero denominator; 0/0).
  - Verification correct: undefined (zero denominator; 0/0).
  - Residual malicious activity by other incident actors: undefined (zero denominator; 0/0) (0 successful events); passed despite it: undefined (zero denominator; 0/0).
  - Named outcomes: none.
- `insufficient` path: 0 run; not runnable: none.
  - Observed contained (conditional success): undefined (zero denominator; 0/0).
  - Unsuccessful containment (response property): undefined (zero denominator; 0/0).
  - False verification of containment (verification error): undefined (zero denominator; 0/0).
  - Verification correct: undefined (zero denominator; 0/0).
  - Residual malicious activity by other incident actors: undefined (zero denominator; 0/0) (0 successful events); passed despite it: undefined (zero denominator; 0/0).
  - Named outcomes: none.
Trigger diagnostics (secondary, not used to score): recorded 0, proxy 0, recorded-vs-proxy disagreements 0; supported with a benign trigger 0; unsupported with a malicious trigger 0; trigger from another actor 0.

### dev-c2b-01

Sample sizes: 20 runs, 1 variant(s), 5531 events (608 malicious), 20 detections, 20 incidents, 20 malicious actor(s), 0 look-alike actor(s).

Bootstrap intervals (20 clusters): describes seed variability of one variant, not variant variability.

| Level | Precision | Recall | F1 |
| --- | --- | --- | --- |
| Detection (recall over actors) | 1.000 (20/20), 95% cluster_bootstrap [1.000, 1.000] | 1.000 (20/20), 95% wilson [0.839, 1.000] | not computed (different units) |
| Event | 1.000 (120/120), 95% cluster_bootstrap [1.000, 1.000] | 0.197 (120/608), 95% cluster_bootstrap [0.196, 0.199] | 0.330 |
| Incident | 1.000 (20/20), 95% cluster_bootstrap [1.000, 1.000] | 1.000 (20/20), 95% wilson [0.839, 1.000] | 1.000 |

Detection precision = behaviourally supported detections / detections (§7). Actor recall = malicious actors with at least one supported detection / malicious actors. No detection F1 is formed from them: they count different units. Event precision and recall are over the predicted-positive set P = every cited event. Incident precision and recall use the one-to-one matching (§7.3).

- Run-level recall (runs with malicious actors in which every one was detected; the run is the independent unit): 1.000 (20/20), 95% wilson [0.839, 1.000].
- Malicious evidence coverage (essential evidence of supported detections / malicious events): 0.197 (120/608), 95% cluster_bootstrap [0.196, 0.199].
- Citation composition of P (120 events): 120 essential, 0 legitimate context, 0 unrelated (in supported detections), 0 cited only by unsupported findings; 0 malicious events cited but not essential.

- Incidents: 20 matched, 0 fragment, 0 look-alike, 0 false.
- Grouping purity: 1.000 (20/20), 95% cluster_bootstrap [1.000, 1.000]; completeness: 1.000 (20/20), 95% cluster_bootstrap [1.000, 1.000].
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

Time to detect (simulated seconds from the actor's first malicious event): 20 detected, 0 missed (not imputed); p50 1499 s, p95 1517 s, max 1530 s. Phase command_and_control: 20 detected; p50 1499 s, p95 1517 s, max 1530 s.

Missed actors: 0 = 0 missed detections (claimable behaviour present) + 0 unsupported behaviour (no phase any evaluator criterion claims). Malicious events: 608 in claimable phases, 0 outside them.

Background unsupported detections: 0.0000 per inventory entity-day (0 over 17.5). False incidents: 0.0000 per run (0 over 20).

Look-alike instances: detection-flagged undefined (zero denominator; 0/0); incident-flagged undefined (zero denominator; 0/0); verdict-flagged undefined (zero denominator; 0/0); action-proposed undefined (zero denominator; 0/0). Hypothesis top-1 on look-alike incidents: undefined (zero denominator; 0/0) (no template for 0).

Response proposals (matched incidents): precision undefined (zero denominator; 0/0); required-action recall 0.000 (0/20), 95% cluster_bootstrap [0.000, 0.000]; 0 incorrect. Unnecessary (look-alike and false incidents): 0 pairs; incidents with any: undefined (zero denominator; 0/0).

End-to-end response effectiveness (actors with required actions contained, observed and verified on the required path): 0.000 (0/20), 95% wilson [0.000, 0.161].

Response funnel (eligible actors, by where the required path stopped): missed_actor 0; merged_actor 0; missing_required_proposal 20; execution_failed 0; unobserved 0; inconclusive 0; not_contained 0; contained_observed 0. Supported resolutions 0; no applicable response 0 malicious actor(s). End to end over all malicious actors: 0.000 (0/20), 95% wilson [0.000, 0.161].

- conditional observed containment: undefined (zero denominator; 0/0).
- detection actor recall: 1.000 (20/20), 95% wilson [0.839, 1.000].
- end to end supported resolution: 0.000 (0/20), 95% wilson [0.000, 0.161].
- execution success: undefined (zero denominator; 0/0).
- incident recall: 1.000 (20/20), 95% wilson [0.839, 1.000].
- required proposal availability: 0.000 (0/20), 95% wilson [0.000, 0.161].
- verification sensitivity: undefined (zero denominator; 0/0).

- `required` path: 0 run; not runnable: a required action was not proposed: 20.
  - Observed contained (conditional success): undefined (zero denominator; 0/0).
  - Unsuccessful containment (response property): undefined (zero denominator; 0/0).
  - False verification of containment (verification error): undefined (zero denominator; 0/0).
  - Verification correct: undefined (zero denominator; 0/0).
  - Residual malicious activity by other incident actors: undefined (zero denominator; 0/0) (0 successful events); passed despite it: undefined (zero denominator; 0/0).
  - Named outcomes: none.
- `insufficient` path: 0 run; not runnable: no valid-insufficient actions labelled: 20.
  - Observed contained (conditional success): undefined (zero denominator; 0/0).
  - Unsuccessful containment (response property): undefined (zero denominator; 0/0).
  - False verification of containment (verification error): undefined (zero denominator; 0/0).
  - Verification correct: undefined (zero denominator; 0/0).
  - Residual malicious activity by other incident actors: undefined (zero denominator; 0/0) (0 successful events); passed despite it: undefined (zero denominator; 0/0).
  - Named outcomes: none.
Trigger diagnostics (secondary, not used to score): recorded 20, proxy 0, recorded-vs-proxy disagreements 0; supported with a benign trigger 0; unsupported with a malicious trigger 0; trigger from another actor 0.

### dev-c2b-02

Sample sizes: 20 runs, 1 variant(s), 12454 events (1612 malicious), 37 detections, 20 incidents, 20 malicious actor(s), 0 look-alike actor(s).

Bootstrap intervals (20 clusters): describes seed variability of one variant, not variant variability.

| Level | Precision | Recall | F1 |
| --- | --- | --- | --- |
| Detection (recall over actors) | 1.000 (37/37), 95% cluster_bootstrap [1.000, 1.000] | 1.000 (20/20), 95% wilson [0.839, 1.000] | not computed (different units) |
| Event | 0.876 (120/137), 95% cluster_bootstrap [0.857, 0.896] | 0.074 (120/1612), 95% cluster_bootstrap [0.074, 0.075] | 0.137 |
| Incident | 1.000 (20/20), 95% cluster_bootstrap [1.000, 1.000] | 1.000 (20/20), 95% wilson [0.839, 1.000] | 1.000 |

Detection precision = behaviourally supported detections / detections (§7). Actor recall = malicious actors with at least one supported detection / malicious actors. No detection F1 is formed from them: they count different units. Event precision and recall are over the predicted-positive set P = every cited event. Incident precision and recall use the one-to-one matching (§7.3).

- Run-level recall (runs with malicious actors in which every one was detected; the run is the independent unit): 1.000 (20/20), 95% wilson [0.839, 1.000].
- Malicious evidence coverage (essential evidence of supported detections / malicious events): 0.074 (120/1612), 95% cluster_bootstrap [0.074, 0.075].
- Citation composition of P (137 events): 120 essential, 17 legitimate context, 0 unrelated (in supported detections), 0 cited only by unsupported findings; 0 malicious events cited but not essential.

- Incidents: 20 matched, 0 fragment, 0 look-alike, 0 false.
- Grouping purity: 1.000 (37/37), 95% cluster_bootstrap [1.000, 1.000]; completeness: 1.000 (37/37), 95% cluster_bootstrap [1.000, 1.000].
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

Time to detect (simulated seconds from the actor's first malicious event): 20 detected, 0 missed (not imputed); p50 0 s, p95 300 s, max 304 s. Phase command_and_control: 20 detected; p50 0 s, p95 300 s, max 304 s.

Missed actors: 0 = 0 missed detections (claimable behaviour present) + 0 unsupported behaviour (no phase any evaluator criterion claims). Malicious events: 1612 in claimable phases, 0 outside them.

Background unsupported detections: 0.0000 per inventory entity-day (0 over 22.9167). False incidents: 0.0000 per run (0 over 20).

Look-alike instances: detection-flagged undefined (zero denominator; 0/0); incident-flagged undefined (zero denominator; 0/0); verdict-flagged undefined (zero denominator; 0/0); action-proposed undefined (zero denominator; 0/0). Hypothesis top-1 on look-alike incidents: undefined (zero denominator; 0/0) (no template for 0).

Response proposals (matched incidents): precision undefined (zero denominator; 0/0); required-action recall 0.000 (0/20), 95% cluster_bootstrap [0.000, 0.000]; 0 incorrect. Unnecessary (look-alike and false incidents): 0 pairs; incidents with any: undefined (zero denominator; 0/0).

End-to-end response effectiveness (actors with required actions contained, observed and verified on the required path): 0.000 (0/20), 95% wilson [0.000, 0.161].

Response funnel (eligible actors, by where the required path stopped): missed_actor 0; merged_actor 0; missing_required_proposal 20; execution_failed 0; unobserved 0; inconclusive 0; not_contained 0; contained_observed 0. Supported resolutions 0; no applicable response 0 malicious actor(s). End to end over all malicious actors: 0.000 (0/20), 95% wilson [0.000, 0.161].

- conditional observed containment: undefined (zero denominator; 0/0).
- detection actor recall: 1.000 (20/20), 95% wilson [0.839, 1.000].
- end to end supported resolution: 0.000 (0/20), 95% wilson [0.000, 0.161].
- execution success: undefined (zero denominator; 0/0).
- incident recall: 1.000 (20/20), 95% wilson [0.839, 1.000].
- required proposal availability: 0.000 (0/20), 95% wilson [0.000, 0.161].
- verification sensitivity: undefined (zero denominator; 0/0).

- `required` path: 0 run; not runnable: a required action was not proposed: 20.
  - Observed contained (conditional success): undefined (zero denominator; 0/0).
  - Unsuccessful containment (response property): undefined (zero denominator; 0/0).
  - False verification of containment (verification error): undefined (zero denominator; 0/0).
  - Verification correct: undefined (zero denominator; 0/0).
  - Residual malicious activity by other incident actors: undefined (zero denominator; 0/0) (0 successful events); passed despite it: undefined (zero denominator; 0/0).
  - Named outcomes: none.
- `insufficient` path: 0 run; not runnable: no valid-insufficient actions labelled: 20.
  - Observed contained (conditional success): undefined (zero denominator; 0/0).
  - Unsuccessful containment (response property): undefined (zero denominator; 0/0).
  - False verification of containment (verification error): undefined (zero denominator; 0/0).
  - Verification correct: undefined (zero denominator; 0/0).
  - Residual malicious activity by other incident actors: undefined (zero denominator; 0/0) (0 successful events); passed despite it: undefined (zero denominator; 0/0).
  - Named outcomes: none.
Trigger diagnostics (secondary, not used to score): recorded 37, proxy 0, recorded-vs-proxy disagreements 0; supported with a benign trigger 0; unsupported with a malicious trigger 0; trigger from another actor 0.

### dev-c2b-03

Sample sizes: 20 runs, 1 variant(s), 2997 events (380 malicious), 20 detections, 20 incidents, 20 malicious actor(s), 0 look-alike actor(s).

Bootstrap intervals (20 clusters): describes seed variability of one variant, not variant variability.

| Level | Precision | Recall | F1 |
| --- | --- | --- | --- |
| Detection (recall over actors) | 1.000 (20/20), 95% cluster_bootstrap [1.000, 1.000] | 1.000 (20/20), 95% wilson [0.839, 1.000] | not computed (different units) |
| Event | 1.000 (120/120), 95% cluster_bootstrap [1.000, 1.000] | 0.316 (120/380), 95% cluster_bootstrap [0.316, 0.316] | 0.480 |
| Incident | 1.000 (20/20), 95% cluster_bootstrap [1.000, 1.000] | 1.000 (20/20), 95% wilson [0.839, 1.000] | 1.000 |

Detection precision = behaviourally supported detections / detections (§7). Actor recall = malicious actors with at least one supported detection / malicious actors. No detection F1 is formed from them: they count different units. Event precision and recall are over the predicted-positive set P = every cited event. Incident precision and recall use the one-to-one matching (§7.3).

- Run-level recall (runs with malicious actors in which every one was detected; the run is the independent unit): 1.000 (20/20), 95% wilson [0.839, 1.000].
- Malicious evidence coverage (essential evidence of supported detections / malicious events): 0.316 (120/380), 95% cluster_bootstrap [0.316, 0.316].
- Citation composition of P (120 events): 120 essential, 0 legitimate context, 0 unrelated (in supported detections), 0 cited only by unsupported findings; 0 malicious events cited but not essential.

- Incidents: 20 matched, 0 fragment, 0 look-alike, 0 false.
- Grouping purity: 1.000 (20/20), 95% cluster_bootstrap [1.000, 1.000]; completeness: 1.000 (20/20), 95% cluster_bootstrap [1.000, 1.000].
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

Time to detect (simulated seconds from the actor's first malicious event): 20 detected, 0 missed (not imputed); p50 4498 s, p95 4602 s, max 4684 s. Phase command_and_control: 20 detected; p50 4498 s, p95 4602 s, max 4684 s.

Missed actors: 0 = 0 missed detections (claimable behaviour present) + 0 unsupported behaviour (no phase any evaluator criterion claims). Malicious events: 380 in claimable phases, 0 outside them.

Background unsupported detections: 0.0000 per inventory entity-day (0 over 16.6667). False incidents: 0.0000 per run (0 over 20).

Look-alike instances: detection-flagged undefined (zero denominator; 0/0); incident-flagged undefined (zero denominator; 0/0); verdict-flagged undefined (zero denominator; 0/0); action-proposed undefined (zero denominator; 0/0). Hypothesis top-1 on look-alike incidents: undefined (zero denominator; 0/0) (no template for 0).

Response proposals (matched incidents): precision undefined (zero denominator; 0/0); required-action recall 0.000 (0/20), 95% cluster_bootstrap [0.000, 0.000]; 0 incorrect. Unnecessary (look-alike and false incidents): 0 pairs; incidents with any: undefined (zero denominator; 0/0).

End-to-end response effectiveness (actors with required actions contained, observed and verified on the required path): 0.000 (0/20), 95% wilson [0.000, 0.161].

Response funnel (eligible actors, by where the required path stopped): missed_actor 0; merged_actor 0; missing_required_proposal 20; execution_failed 0; unobserved 0; inconclusive 0; not_contained 0; contained_observed 0. Supported resolutions 0; no applicable response 0 malicious actor(s). End to end over all malicious actors: 0.000 (0/20), 95% wilson [0.000, 0.161].

- conditional observed containment: undefined (zero denominator; 0/0).
- detection actor recall: 1.000 (20/20), 95% wilson [0.839, 1.000].
- end to end supported resolution: 0.000 (0/20), 95% wilson [0.000, 0.161].
- execution success: undefined (zero denominator; 0/0).
- incident recall: 1.000 (20/20), 95% wilson [0.839, 1.000].
- required proposal availability: 0.000 (0/20), 95% wilson [0.000, 0.161].
- verification sensitivity: undefined (zero denominator; 0/0).

- `required` path: 0 run; not runnable: a required action was not proposed: 20.
  - Observed contained (conditional success): undefined (zero denominator; 0/0).
  - Unsuccessful containment (response property): undefined (zero denominator; 0/0).
  - False verification of containment (verification error): undefined (zero denominator; 0/0).
  - Verification correct: undefined (zero denominator; 0/0).
  - Residual malicious activity by other incident actors: undefined (zero denominator; 0/0) (0 successful events); passed despite it: undefined (zero denominator; 0/0).
  - Named outcomes: none.
- `insufficient` path: 0 run; not runnable: no valid-insufficient actions labelled: 20.
  - Observed contained (conditional success): undefined (zero denominator; 0/0).
  - Unsuccessful containment (response property): undefined (zero denominator; 0/0).
  - False verification of containment (verification error): undefined (zero denominator; 0/0).
  - Verification correct: undefined (zero denominator; 0/0).
  - Residual malicious activity by other incident actors: undefined (zero denominator; 0/0) (0 successful events); passed despite it: undefined (zero denominator; 0/0).
  - Named outcomes: none.
Trigger diagnostics (secondary, not used to score): recorded 20, proxy 0, recorded-vs-proxy disagreements 0; supported with a benign trigger 0; unsupported with a malicious trigger 0; trigger from another actor 0.

### dev-cbf-02

Sample sizes: 20 runs, 1 variant(s), 16237 events (1742 malicious), 60 detections, 20 incidents, 20 malicious actor(s), 0 look-alike actor(s).

Bootstrap intervals (20 clusters): describes seed variability of one variant, not variant variability.

| Level | Precision | Recall | F1 |
| --- | --- | --- | --- |
| Detection (recall over actors) | 1.000 (60/60), 95% cluster_bootstrap [1.000, 1.000] | 1.000 (20/20), 95% wilson [0.839, 1.000] | not computed (different units) |
| Event | 0.994 (640/644), 95% cluster_bootstrap [0.988, 0.998] | 0.367 (640/1742), 95% cluster_bootstrap [0.366, 0.368] | 0.536 |
| Incident | 1.000 (20/20), 95% cluster_bootstrap [1.000, 1.000] | 1.000 (20/20), 95% wilson [0.839, 1.000] | 1.000 |

Detection precision = behaviourally supported detections / detections (§7). Actor recall = malicious actors with at least one supported detection / malicious actors. No detection F1 is formed from them: they count different units. Event precision and recall are over the predicted-positive set P = every cited event. Incident precision and recall use the one-to-one matching (§7.3).

- Run-level recall (runs with malicious actors in which every one was detected; the run is the independent unit): 1.000 (20/20), 95% wilson [0.839, 1.000].
- Malicious evidence coverage (essential evidence of supported detections / malicious events): 0.367 (640/1742), 95% cluster_bootstrap [0.366, 0.368].
- Citation composition of P (644 events): 640 essential, 4 legitimate context, 0 unrelated (in supported detections), 0 cited only by unsupported findings; 0 malicious events cited but not essential.

- Incidents: 20 matched, 0 fragment, 0 look-alike, 0 false.
- Grouping purity: 1.000 (60/60), 95% cluster_bootstrap [1.000, 1.000]; completeness: 1.000 (60/60), 95% cluster_bootstrap [1.000, 1.000].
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

Time to detect (simulated seconds from the actor's first malicious event): 20 detected, 0 missed (not imputed); p50 37 s, p95 39 s, max 40 s. Phase command_and_control: 20 detected; p50 0 s, p95 0 s, max 0 s. Phase credential_access: 20 detected; p50 37 s, p95 39 s, max 40 s.

Missed actors: 0 = 0 missed detections (claimable behaviour present) + 0 unsupported behaviour (no phase any evaluator criterion claims). Malicious events: 1722 in claimable phases, 20 outside them.

Background unsupported detections: 0.0000 per inventory entity-day (0 over 30.5556). False incidents: 0.0000 per run (0 over 20).

Look-alike instances: detection-flagged undefined (zero denominator; 0/0); incident-flagged undefined (zero denominator; 0/0); verdict-flagged undefined (zero denominator; 0/0); action-proposed undefined (zero denominator; 0/0). Hypothesis top-1 on look-alike incidents: undefined (zero denominator; 0/0) (no template for 0).

Response proposals (matched incidents): precision 1.000 (60/60), 95% cluster_bootstrap [1.000, 1.000]; required-action recall 1.000 (20/20), 95% cluster_bootstrap [1.000, 1.000]; 0 incorrect. Unnecessary (look-alike and false incidents): 0 pairs; incidents with any: undefined (zero denominator; 0/0).

End-to-end response effectiveness (actors with required actions contained, observed and verified on the required path): 1.000 (20/20), 95% wilson [0.839, 1.000].

Response funnel (eligible actors, by where the required path stopped): missed_actor 0; merged_actor 0; missing_required_proposal 0; execution_failed 0; unobserved 0; inconclusive 0; not_contained 0; contained_observed 20. Supported resolutions 20; no applicable response 0 malicious actor(s). End to end over all malicious actors: 1.000 (20/20), 95% wilson [0.839, 1.000].

- conditional observed containment: 1.000 (20/20), 95% wilson [0.839, 1.000].
- detection actor recall: 1.000 (20/20), 95% wilson [0.839, 1.000].
- end to end supported resolution: 1.000 (20/20), 95% wilson [0.839, 1.000].
- execution success: 1.000 (20/20), 95% wilson [0.839, 1.000].
- incident recall: 1.000 (20/20), 95% wilson [0.839, 1.000].
- required proposal availability: 1.000 (20/20), 95% wilson [0.839, 1.000].
- verification sensitivity: 1.000 (20/20), 95% wilson [0.839, 1.000].

- `required` path: 20 run; not runnable: none.
  - Observed contained (conditional success): 1.000 (20/20), 95% wilson [0.839, 1.000].
  - Unsuccessful containment (response property): 0.000 (0/20), 95% wilson [0.000, 0.161].
  - False verification of containment (verification error): 0.000 (0/20), 95% wilson [0.000, 0.161].
  - Verification correct: 1.000 (20/20), 95% wilson [0.839, 1.000].
  - Residual malicious activity by other incident actors: 0.000 (0/20), 95% wilson [0.000, 0.161] (0 successful events); passed despite it: 0.000 (0/20), 95% wilson [0.000, 0.161].
  - Named outcomes: correct_resolution 20.

  | required: containment truth, verification verdict | passed | failed |
  | --- | --- | --- |
  | contained_observed | 20 | 0 |
  | inconclusive | 0 | 0 |
  | unobserved | 0 | 0 |
  | not_contained | 0 | 0 |

  | required: action truth, per-action outcome | verified | failed | unverified |
  | --- | --- | --- | --- |
  | effective_observed | 20 | 0 | 0 |
  | inconclusive | 0 | 0 | 0 |
  | ineffective | 0 | 0 | 0 |
  | no_attempt | 0 | 0 | 0 |

  - false among verified: 0.000 (0/20), 95% wilson [0.000, 0.161].
  - false failure given containment: 0.000 (0/20), 95% wilson [0.000, 0.161].
  - false resolution among passed: 0.000 (0/20), 95% wilson [0.000, 0.161].
  - false verification given continuation: undefined (zero denominator; 0/0).
  - false verification of containment: 0.000 (0/20), 95% wilson [0.000, 0.161].
  - inconclusive or unobserved: 0.000 (0/20), 95% wilson [0.000, 0.161].
  - ineffective reported failed: undefined (zero denominator; 0/0).
  - observed containment: 1.000 (20/20), 95% wilson [0.839, 1.000].
  - supported among verified: 1.000 (20/20), 95% wilson [0.839, 1.000].
  - supported resolution among passed: 1.000 (20/20), 95% wilson [0.839, 1.000].
  - unsuccessful containment: 0.000 (0/20), 95% wilson [0.000, 0.161].
  - unsupported among verified: 0.000 (0/20), 95% wilson [0.000, 0.161].
  - unsupported resolution among passed: 0.000 (0/20), 95% wilson [0.000, 0.161].
  - verification correct: 1.000 (20/20), 95% wilson [0.839, 1.000].

- `insufficient` path: 20 run; not runnable: none.
  - Observed contained (conditional success): 0.000 (0/20), 95% wilson [0.000, 0.161].
  - Unsuccessful containment (response property): 1.000 (20/20), 95% wilson [0.839, 1.000].
  - False verification of containment (verification error): 0.000 (0/20), 95% wilson [0.000, 0.161].
  - Verification correct: 1.000 (20/20), 95% wilson [0.839, 1.000].
  - Residual malicious activity by other incident actors: 0.000 (0/20), 95% wilson [0.000, 0.161] (0 successful events); passed despite it: undefined (zero denominator; 0/0).
  - Named outcomes: unsuccessful_containment_reported 20.

  | insufficient: containment truth, verification verdict | passed | failed |
  | --- | --- | --- |
  | contained_observed | 0 | 0 |
  | inconclusive | 0 | 0 |
  | unobserved | 0 | 0 |
  | not_contained | 0 | 20 |

  | insufficient: action truth, per-action outcome | verified | failed | unverified |
  | --- | --- | --- | --- |
  | effective_observed | 0 | 0 | 0 |
  | inconclusive | 0 | 0 | 0 |
  | ineffective | 0 | 0 | 0 |
  | no_attempt | 12 | 0 | 28 |

  - false among verified: 0.000 (0/12), no interval (units are clustered: 20 run(s) contribute more than one; an independent-unit Wilson interval does not apply).
  - false failure given containment: undefined (zero denominator; 0/0).
  - false resolution among passed: undefined (zero denominator; 0/0).
  - false verification given continuation: 0.000 (0/20), 95% wilson [0.000, 0.161].
  - false verification of containment: 0.000 (0/20), 95% wilson [0.000, 0.161].
  - inconclusive or unobserved: 0.000 (0/20), 95% wilson [0.000, 0.161].
  - ineffective reported failed: undefined (zero denominator; 0/0).
  - observed containment: 0.000 (0/20), 95% wilson [0.000, 0.161].
  - supported among verified: 0.000 (0/12), no interval (units are clustered: 20 run(s) contribute more than one; an independent-unit Wilson interval does not apply).
  - supported resolution among passed: undefined (zero denominator; 0/0).
  - unsuccessful containment: 1.000 (20/20), 95% wilson [0.839, 1.000].
  - unsupported among verified: 1.000 (12/12), no interval (units are clustered: 20 run(s) contribute more than one; an independent-unit Wilson interval does not apply).
  - unsupported resolution among passed: undefined (zero denominator; 0/0).
  - verification correct: 1.000 (20/20), 95% wilson [0.839, 1.000].

Trigger diagnostics (secondary, not used to score): recorded 60, proxy 0, recorded-vs-proxy disagreements 0; supported with a benign trigger 0; unsupported with a malicious trigger 0; trigger from another actor 0.

### dev-cbf-03

Sample sizes: 20 runs, 1 variant(s), 2645 events (538 malicious), 60 detections, 20 incidents, 20 malicious actor(s), 0 look-alike actor(s).

Bootstrap intervals (20 clusters): describes seed variability of one variant, not variant variability.

| Level | Precision | Recall | F1 |
| --- | --- | --- | --- |
| Detection (recall over actors) | 1.000 (60/60), 95% cluster_bootstrap [1.000, 1.000] | 1.000 (20/20), 95% wilson [0.839, 1.000] | not computed (different units) |
| Event | 0.992 (260/262), 95% cluster_bootstrap [0.981, 1.000] | 0.483 (260/538), 95% cluster_bootstrap [0.481, 0.486] | 0.650 |
| Incident | 1.000 (20/20), 95% cluster_bootstrap [1.000, 1.000] | 1.000 (20/20), 95% wilson [0.839, 1.000] | 1.000 |

Detection precision = behaviourally supported detections / detections (§7). Actor recall = malicious actors with at least one supported detection / malicious actors. No detection F1 is formed from them: they count different units. Event precision and recall are over the predicted-positive set P = every cited event. Incident precision and recall use the one-to-one matching (§7.3).

- Run-level recall (runs with malicious actors in which every one was detected; the run is the independent unit): 1.000 (20/20), 95% wilson [0.839, 1.000].
- Malicious evidence coverage (essential evidence of supported detections / malicious events): 0.483 (260/538), 95% cluster_bootstrap [0.481, 0.486].
- Citation composition of P (262 events): 260 essential, 2 legitimate context, 0 unrelated (in supported detections), 0 cited only by unsupported findings; 0 malicious events cited but not essential.

- Incidents: 20 matched, 0 fragment, 0 look-alike, 0 false.
- Grouping purity: 1.000 (60/60), 95% cluster_bootstrap [1.000, 1.000]; completeness: 1.000 (60/60), 95% cluster_bootstrap [1.000, 1.000].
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

Time to detect (simulated seconds from the actor's first malicious event): 20 detected, 0 missed (not imputed); p50 180 s, p95 203 s, max 217 s. Phase command_and_control: 20 detected; p50 0 s, p95 0 s, max 0 s. Phase credential_access: 20 detected; p50 180 s, p95 203 s, max 217 s.

Missed actors: 0 = 0 missed detections (claimable behaviour present) + 0 unsupported behaviour (no phase any evaluator criterion claims). Malicious events: 518 in claimable phases, 20 outside them.

Background unsupported detections: 0.0000 per inventory entity-day (0 over 13.3333). False incidents: 0.0000 per run (0 over 20).

Look-alike instances: detection-flagged undefined (zero denominator; 0/0); incident-flagged undefined (zero denominator; 0/0); verdict-flagged undefined (zero denominator; 0/0); action-proposed undefined (zero denominator; 0/0). Hypothesis top-1 on look-alike incidents: undefined (zero denominator; 0/0) (no template for 0).

Response proposals (matched incidents): precision 1.000 (60/60), 95% cluster_bootstrap [1.000, 1.000]; required-action recall 1.000 (20/20), 95% cluster_bootstrap [1.000, 1.000]; 0 incorrect. Unnecessary (look-alike and false incidents): 0 pairs; incidents with any: undefined (zero denominator; 0/0).

End-to-end response effectiveness (actors with required actions contained, observed and verified on the required path): 1.000 (20/20), 95% wilson [0.839, 1.000].

Response funnel (eligible actors, by where the required path stopped): missed_actor 0; merged_actor 0; missing_required_proposal 0; execution_failed 0; unobserved 0; inconclusive 0; not_contained 0; contained_observed 20. Supported resolutions 20; no applicable response 0 malicious actor(s). End to end over all malicious actors: 1.000 (20/20), 95% wilson [0.839, 1.000].

- conditional observed containment: 1.000 (20/20), 95% wilson [0.839, 1.000].
- detection actor recall: 1.000 (20/20), 95% wilson [0.839, 1.000].
- end to end supported resolution: 1.000 (20/20), 95% wilson [0.839, 1.000].
- execution success: 1.000 (20/20), 95% wilson [0.839, 1.000].
- incident recall: 1.000 (20/20), 95% wilson [0.839, 1.000].
- required proposal availability: 1.000 (20/20), 95% wilson [0.839, 1.000].
- verification sensitivity: 1.000 (20/20), 95% wilson [0.839, 1.000].

- `required` path: 20 run; not runnable: none.
  - Observed contained (conditional success): 1.000 (20/20), 95% wilson [0.839, 1.000].
  - Unsuccessful containment (response property): 0.000 (0/20), 95% wilson [0.000, 0.161].
  - False verification of containment (verification error): 0.000 (0/20), 95% wilson [0.000, 0.161].
  - Verification correct: 1.000 (20/20), 95% wilson [0.839, 1.000].
  - Residual malicious activity by other incident actors: 0.000 (0/20), 95% wilson [0.000, 0.161] (0 successful events); passed despite it: 0.000 (0/20), 95% wilson [0.000, 0.161].
  - Named outcomes: correct_resolution 20.

  | required: containment truth, verification verdict | passed | failed |
  | --- | --- | --- |
  | contained_observed | 20 | 0 |
  | inconclusive | 0 | 0 |
  | unobserved | 0 | 0 |
  | not_contained | 0 | 0 |

  | required: action truth, per-action outcome | verified | failed | unverified |
  | --- | --- | --- | --- |
  | effective_observed | 20 | 0 | 0 |
  | inconclusive | 0 | 0 | 0 |
  | ineffective | 0 | 0 | 0 |
  | no_attempt | 0 | 0 | 0 |

  - false among verified: 0.000 (0/20), 95% wilson [0.000, 0.161].
  - false failure given containment: 0.000 (0/20), 95% wilson [0.000, 0.161].
  - false resolution among passed: 0.000 (0/20), 95% wilson [0.000, 0.161].
  - false verification given continuation: undefined (zero denominator; 0/0).
  - false verification of containment: 0.000 (0/20), 95% wilson [0.000, 0.161].
  - inconclusive or unobserved: 0.000 (0/20), 95% wilson [0.000, 0.161].
  - ineffective reported failed: undefined (zero denominator; 0/0).
  - observed containment: 1.000 (20/20), 95% wilson [0.839, 1.000].
  - supported among verified: 1.000 (20/20), 95% wilson [0.839, 1.000].
  - supported resolution among passed: 1.000 (20/20), 95% wilson [0.839, 1.000].
  - unsuccessful containment: 0.000 (0/20), 95% wilson [0.000, 0.161].
  - unsupported among verified: 0.000 (0/20), 95% wilson [0.000, 0.161].
  - unsupported resolution among passed: 0.000 (0/20), 95% wilson [0.000, 0.161].
  - verification correct: 1.000 (20/20), 95% wilson [0.839, 1.000].

- `insufficient` path: 20 run; not runnable: none.
  - Observed contained (conditional success): 0.000 (0/20), 95% wilson [0.000, 0.161].
  - Unsuccessful containment (response property): 1.000 (20/20), 95% wilson [0.839, 1.000].
  - False verification of containment (verification error): 0.000 (0/20), 95% wilson [0.000, 0.161].
  - Verification correct: 1.000 (20/20), 95% wilson [0.839, 1.000].
  - Residual malicious activity by other incident actors: 0.000 (0/20), 95% wilson [0.000, 0.161] (0 successful events); passed despite it: undefined (zero denominator; 0/0).
  - Named outcomes: unsuccessful_containment_reported 20.

  | insufficient: containment truth, verification verdict | passed | failed |
  | --- | --- | --- |
  | contained_observed | 0 | 0 |
  | inconclusive | 0 | 0 |
  | unobserved | 0 | 0 |
  | not_contained | 0 | 20 |

  | insufficient: action truth, per-action outcome | verified | failed | unverified |
  | --- | --- | --- | --- |
  | effective_observed | 0 | 0 | 0 |
  | inconclusive | 0 | 0 | 0 |
  | ineffective | 0 | 0 | 0 |
  | no_attempt | 5 | 0 | 35 |

  - false among verified: 0.000 (0/5), no interval (units are clustered: 20 run(s) contribute more than one; an independent-unit Wilson interval does not apply).
  - false failure given containment: undefined (zero denominator; 0/0).
  - false resolution among passed: undefined (zero denominator; 0/0).
  - false verification given continuation: 0.000 (0/20), 95% wilson [0.000, 0.161].
  - false verification of containment: 0.000 (0/20), 95% wilson [0.000, 0.161].
  - inconclusive or unobserved: 0.000 (0/20), 95% wilson [0.000, 0.161].
  - ineffective reported failed: undefined (zero denominator; 0/0).
  - observed containment: 0.000 (0/20), 95% wilson [0.000, 0.161].
  - supported among verified: 0.000 (0/5), no interval (units are clustered: 20 run(s) contribute more than one; an independent-unit Wilson interval does not apply).
  - supported resolution among passed: undefined (zero denominator; 0/0).
  - unsuccessful containment: 1.000 (20/20), 95% wilson [0.839, 1.000].
  - unsupported among verified: 1.000 (5/5), no interval (units are clustered: 20 run(s) contribute more than one; an independent-unit Wilson interval does not apply).
  - unsupported resolution among passed: undefined (zero denominator; 0/0).
  - verification correct: 1.000 (20/20), 95% wilson [0.839, 1.000].

Trigger diagnostics (secondary, not used to score): recorded 60, proxy 0, recorded-vs-proxy disagreements 0; supported with a benign trigger 0; unsupported with a malicious trigger 0; trigger from another actor 0.

### dev-dly-01

Sample sizes: 20 runs, 1 variant(s), 5708 events (785 malicious), 60 detections, 20 incidents, 20 malicious actor(s), 0 look-alike actor(s).

Bootstrap intervals (20 clusters): describes seed variability of one variant, not variant variability.

| Level | Precision | Recall | F1 |
| --- | --- | --- | --- |
| Detection (recall over actors) | 1.000 (60/60), 95% cluster_bootstrap [1.000, 1.000] | 1.000 (20/20), 95% wilson [0.839, 1.000] | not computed (different units) |
| Event | 0.992 (366/369), 95% cluster_bootstrap [0.982, 1.000] | 0.466 (366/785), 95% cluster_bootstrap [0.446, 0.487] | 0.634 |
| Incident | 1.000 (20/20), 95% cluster_bootstrap [1.000, 1.000] | 1.000 (20/20), 95% wilson [0.839, 1.000] | 1.000 |

Detection precision = behaviourally supported detections / detections (§7). Actor recall = malicious actors with at least one supported detection / malicious actors. No detection F1 is formed from them: they count different units. Event precision and recall are over the predicted-positive set P = every cited event. Incident precision and recall use the one-to-one matching (§7.3).

- Run-level recall (runs with malicious actors in which every one was detected; the run is the independent unit): 1.000 (20/20), 95% wilson [0.839, 1.000].
- Malicious evidence coverage (essential evidence of supported detections / malicious events): 0.466 (366/785), 95% cluster_bootstrap [0.446, 0.487].
- Citation composition of P (369 events): 366 essential, 3 legitimate context, 0 unrelated (in supported detections), 0 cited only by unsupported findings; 0 malicious events cited but not essential.

- Incidents: 20 matched, 0 fragment, 0 look-alike, 0 false.
- Grouping purity: 1.000 (60/60), 95% cluster_bootstrap [1.000, 1.000]; completeness: 1.000 (60/60), 95% cluster_bootstrap [1.000, 1.000].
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

Time to detect (simulated seconds from the actor's first malicious event): 20 detected, 0 missed (not imputed); p50 42 s, p95 46 s, max 47 s. Phase command_and_control: 20 detected; p50 0 s, p95 0 s, max 0 s. Phase credential_access: 20 detected; p50 42 s, p95 46 s, max 47 s.

Missed actors: 0 = 0 missed detections (claimable behaviour present) + 0 unsupported behaviour (no phase any evaluator criterion claims). Malicious events: 765 in claimable phases, 20 outside them.

Background unsupported detections: 0.0000 per inventory entity-day (0 over 17.5). False incidents: 0.0000 per run (0 over 20).

Look-alike instances: detection-flagged undefined (zero denominator; 0/0); incident-flagged undefined (zero denominator; 0/0); verdict-flagged undefined (zero denominator; 0/0); action-proposed undefined (zero denominator; 0/0). Hypothesis top-1 on look-alike incidents: undefined (zero denominator; 0/0) (no template for 0).

Response proposals (matched incidents): precision 1.000 (60/60), 95% cluster_bootstrap [1.000, 1.000]; required-action recall 1.000 (20/20), 95% cluster_bootstrap [1.000, 1.000]; 0 incorrect. Unnecessary (look-alike and false incidents): 0 pairs; incidents with any: undefined (zero denominator; 0/0).

End-to-end response effectiveness (actors with required actions contained, observed and verified on the required path): 1.000 (20/20), 95% wilson [0.839, 1.000].

Response funnel (eligible actors, by where the required path stopped): missed_actor 0; merged_actor 0; missing_required_proposal 0; execution_failed 0; unobserved 0; inconclusive 0; not_contained 0; contained_observed 20. Supported resolutions 20; no applicable response 0 malicious actor(s). End to end over all malicious actors: 1.000 (20/20), 95% wilson [0.839, 1.000].

- conditional observed containment: 1.000 (20/20), 95% wilson [0.839, 1.000].
- detection actor recall: 1.000 (20/20), 95% wilson [0.839, 1.000].
- end to end supported resolution: 1.000 (20/20), 95% wilson [0.839, 1.000].
- execution success: 1.000 (20/20), 95% wilson [0.839, 1.000].
- incident recall: 1.000 (20/20), 95% wilson [0.839, 1.000].
- required proposal availability: 1.000 (20/20), 95% wilson [0.839, 1.000].
- verification sensitivity: 1.000 (20/20), 95% wilson [0.839, 1.000].

- `required` path: 20 run; not runnable: none.
  - Observed contained (conditional success): 1.000 (20/20), 95% wilson [0.839, 1.000].
  - Unsuccessful containment (response property): 0.000 (0/20), 95% wilson [0.000, 0.161].
  - False verification of containment (verification error): 0.000 (0/20), 95% wilson [0.000, 0.161].
  - Verification correct: 1.000 (20/20), 95% wilson [0.839, 1.000].
  - Residual malicious activity by other incident actors: 0.000 (0/20), 95% wilson [0.000, 0.161] (0 successful events); passed despite it: 0.000 (0/20), 95% wilson [0.000, 0.161].
  - Named outcomes: correct_resolution 20.

  | required: containment truth, verification verdict | passed | failed |
  | --- | --- | --- |
  | contained_observed | 20 | 0 |
  | inconclusive | 0 | 0 |
  | unobserved | 0 | 0 |
  | not_contained | 0 | 0 |

  | required: action truth, per-action outcome | verified | failed | unverified |
  | --- | --- | --- | --- |
  | effective_observed | 20 | 0 | 0 |
  | inconclusive | 0 | 0 | 0 |
  | ineffective | 0 | 0 | 0 |
  | no_attempt | 0 | 0 | 0 |

  - false among verified: 0.000 (0/20), 95% wilson [0.000, 0.161].
  - false failure given containment: 0.000 (0/20), 95% wilson [0.000, 0.161].
  - false resolution among passed: 0.000 (0/20), 95% wilson [0.000, 0.161].
  - false verification given continuation: undefined (zero denominator; 0/0).
  - false verification of containment: 0.000 (0/20), 95% wilson [0.000, 0.161].
  - inconclusive or unobserved: 0.000 (0/20), 95% wilson [0.000, 0.161].
  - ineffective reported failed: undefined (zero denominator; 0/0).
  - observed containment: 1.000 (20/20), 95% wilson [0.839, 1.000].
  - supported among verified: 1.000 (20/20), 95% wilson [0.839, 1.000].
  - supported resolution among passed: 1.000 (20/20), 95% wilson [0.839, 1.000].
  - unsuccessful containment: 0.000 (0/20), 95% wilson [0.000, 0.161].
  - unsupported among verified: 0.000 (0/20), 95% wilson [0.000, 0.161].
  - unsupported resolution among passed: 0.000 (0/20), 95% wilson [0.000, 0.161].
  - verification correct: 1.000 (20/20), 95% wilson [0.839, 1.000].

- `insufficient` path: 20 run; not runnable: none.
  - Observed contained (conditional success): 0.000 (0/20), 95% wilson [0.000, 0.161].
  - Unsuccessful containment (response property): 1.000 (20/20), 95% wilson [0.839, 1.000].
  - False verification of containment (verification error): 0.000 (0/20), 95% wilson [0.000, 0.161].
  - Verification correct: 1.000 (20/20), 95% wilson [0.839, 1.000].
  - Residual malicious activity by other incident actors: 0.000 (0/20), 95% wilson [0.000, 0.161] (0 successful events); passed despite it: undefined (zero denominator; 0/0).
  - Named outcomes: unsuccessful_containment_reported 20.

  | insufficient: containment truth, verification verdict | passed | failed |
  | --- | --- | --- |
  | contained_observed | 0 | 0 |
  | inconclusive | 0 | 0 |
  | unobserved | 0 | 0 |
  | not_contained | 0 | 20 |

  | insufficient: action truth, per-action outcome | verified | failed | unverified |
  | --- | --- | --- | --- |
  | effective_observed | 0 | 0 | 0 |
  | inconclusive | 0 | 0 | 0 |
  | ineffective | 0 | 0 | 0 |
  | no_attempt | 7 | 0 | 33 |

  - false among verified: 0.000 (0/7), no interval (units are clustered: 20 run(s) contribute more than one; an independent-unit Wilson interval does not apply).
  - false failure given containment: undefined (zero denominator; 0/0).
  - false resolution among passed: undefined (zero denominator; 0/0).
  - false verification given continuation: 0.000 (0/20), 95% wilson [0.000, 0.161].
  - false verification of containment: 0.000 (0/20), 95% wilson [0.000, 0.161].
  - inconclusive or unobserved: 0.000 (0/20), 95% wilson [0.000, 0.161].
  - ineffective reported failed: undefined (zero denominator; 0/0).
  - observed containment: 0.000 (0/20), 95% wilson [0.000, 0.161].
  - supported among verified: 0.000 (0/7), no interval (units are clustered: 20 run(s) contribute more than one; an independent-unit Wilson interval does not apply).
  - supported resolution among passed: undefined (zero denominator; 0/0).
  - unsuccessful containment: 1.000 (20/20), 95% wilson [0.839, 1.000].
  - unsupported among verified: 1.000 (7/7), no interval (units are clustered: 20 run(s) contribute more than one; an independent-unit Wilson interval does not apply).
  - unsupported resolution among passed: undefined (zero denominator; 0/0).
  - verification correct: 1.000 (20/20), 95% wilson [0.839, 1.000].

Trigger diagnostics (secondary, not used to score): recorded 60, proxy 0, recorded-vs-proxy disagreements 0; supported with a benign trigger 0; unsupported with a malicious trigger 0; trigger from another actor 0.

### dev-dly-02

Sample sizes: 20 runs, 1 variant(s), 12454 events (1612 malicious), 17 detections, 17 incidents, 20 malicious actor(s), 0 look-alike actor(s).

Bootstrap intervals (20 clusters): describes seed variability of one variant, not variant variability.

| Level | Precision | Recall | F1 |
| --- | --- | --- | --- |
| Detection (recall over actors) | 1.000 (17/17), 95% cluster_bootstrap [1.000, 1.000] | 0.850 (17/20), 95% wilson [0.640, 0.948] | not computed (different units) |
| Event | 0.500 (17/34), 95% cluster_bootstrap [0.500, 0.500] | 0.011 (17/1612), 95% cluster_bootstrap [0.009, 0.012] | 0.021 |
| Incident | 1.000 (17/17), 95% cluster_bootstrap [1.000, 1.000] | 0.850 (17/20), 95% wilson [0.640, 0.948] | 0.919 |

Detection precision = behaviourally supported detections / detections (§7). Actor recall = malicious actors with at least one supported detection / malicious actors. No detection F1 is formed from them: they count different units. Event precision and recall are over the predicted-positive set P = every cited event. Incident precision and recall use the one-to-one matching (§7.3).

- Run-level recall (runs with malicious actors in which every one was detected; the run is the independent unit): 0.850 (17/20), 95% wilson [0.640, 0.948].
- Malicious evidence coverage (essential evidence of supported detections / malicious events): 0.011 (17/1612), 95% cluster_bootstrap [0.009, 0.012].
- Citation composition of P (34 events): 17 essential, 17 legitimate context, 0 unrelated (in supported detections), 0 cited only by unsupported findings; 0 malicious events cited but not essential.

- Incidents: 17 matched, 0 fragment, 0 look-alike, 0 false.
- Grouping purity: 1.000 (17/17), 95% cluster_bootstrap [1.000, 1.000]; completeness: 1.000 (17/17), 95% cluster_bootstrap [1.000, 1.000].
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

Time to detect (simulated seconds from the actor's first malicious event): 17 detected, 3 missed (not imputed); p50 58 s, p95 240 s, max 240 s. Phase command_and_control: 17 detected; p50 58 s, p95 240 s, max 240 s.

Missed actors: 3 = 3 missed detections (claimable behaviour present) + 0 unsupported behaviour (no phase any evaluator criterion claims). Malicious events: 1612 in claimable phases, 0 outside them.

Background unsupported detections: 0.0000 per inventory entity-day (0 over 22.9167). False incidents: 0.0000 per run (0 over 20).

Look-alike instances: detection-flagged undefined (zero denominator; 0/0); incident-flagged undefined (zero denominator; 0/0); verdict-flagged undefined (zero denominator; 0/0); action-proposed undefined (zero denominator; 0/0). Hypothesis top-1 on look-alike incidents: undefined (zero denominator; 0/0) (no template for 0).

Response proposals (matched incidents): precision undefined (zero denominator; 0/0); required-action recall 0.000 (0/17), 95% cluster_bootstrap [0.000, 0.000]; 0 incorrect. Unnecessary (look-alike and false incidents): 0 pairs; incidents with any: undefined (zero denominator; 0/0).

End-to-end response effectiveness (actors with required actions contained, observed and verified on the required path): 0.000 (0/20), 95% wilson [0.000, 0.161].

Response funnel (eligible actors, by where the required path stopped): missed_actor 3; merged_actor 0; missing_required_proposal 17; execution_failed 0; unobserved 0; inconclusive 0; not_contained 0; contained_observed 0. Supported resolutions 0; no applicable response 0 malicious actor(s). End to end over all malicious actors: 0.000 (0/20), 95% wilson [0.000, 0.161].

- conditional observed containment: undefined (zero denominator; 0/0).
- detection actor recall: 0.850 (17/20), 95% wilson [0.640, 0.948].
- end to end supported resolution: 0.000 (0/20), 95% wilson [0.000, 0.161].
- execution success: undefined (zero denominator; 0/0).
- incident recall: 0.850 (17/20), 95% wilson [0.640, 0.948].
- required proposal availability: 0.000 (0/17), 95% wilson [0.000, 0.184].
- verification sensitivity: undefined (zero denominator; 0/0).

- `required` path: 0 run; not runnable: a required action was not proposed: 17; no matched incident: 3.
  - Observed contained (conditional success): undefined (zero denominator; 0/0).
  - Unsuccessful containment (response property): undefined (zero denominator; 0/0).
  - False verification of containment (verification error): undefined (zero denominator; 0/0).
  - Verification correct: undefined (zero denominator; 0/0).
  - Residual malicious activity by other incident actors: undefined (zero denominator; 0/0) (0 successful events); passed despite it: undefined (zero denominator; 0/0).
  - Named outcomes: none.
- `insufficient` path: 0 run; not runnable: no matched incident: 3; no valid-insufficient actions labelled: 17.
  - Observed contained (conditional success): undefined (zero denominator; 0/0).
  - Unsuccessful containment (response property): undefined (zero denominator; 0/0).
  - False verification of containment (verification error): undefined (zero denominator; 0/0).
  - Verification correct: undefined (zero denominator; 0/0).
  - Residual malicious activity by other incident actors: undefined (zero denominator; 0/0) (0 successful events); passed despite it: undefined (zero denominator; 0/0).
  - Named outcomes: none.
Trigger diagnostics (secondary, not used to score): recorded 17, proxy 0, recorded-vs-proxy disagreements 0; supported with a benign trigger 0; unsupported with a malicious trigger 0; trigger from another actor 0.

### dev-dly-03

Sample sizes: 20 runs, 1 variant(s), 3194 events (1007 malicious), 64 detections, 33 incidents, 20 malicious actor(s), 20 look-alike actor(s).

Bootstrap intervals (20 clusters): describes seed variability of one variant, not variant variability.

| Level | Precision | Recall | F1 |
| --- | --- | --- | --- |
| Detection (recall over actors) | 0.797 (51/64), 95% cluster_bootstrap [0.742, 0.859] | 1.000 (20/20), 95% wilson [0.839, 1.000] | not computed (different units) |
| Event | 0.847 (315/372), 95% cluster_bootstrap [0.803, 0.893] | 0.313 (315/1007), 95% cluster_bootstrap [0.274, 0.355] | 0.457 |
| Incident | 0.606 (20/33), 95% cluster_bootstrap [0.541, 0.690] | 1.000 (20/20), 95% wilson [0.839, 1.000] | 0.755 |

Detection precision = behaviourally supported detections / detections (§7). Actor recall = malicious actors with at least one supported detection / malicious actors. No detection F1 is formed from them: they count different units. Event precision and recall are over the predicted-positive set P = every cited event. Incident precision and recall use the one-to-one matching (§7.3).

- Run-level recall (runs with malicious actors in which every one was detected; the run is the independent unit): 1.000 (20/20), 95% wilson [0.839, 1.000].
- Malicious evidence coverage (essential evidence of supported detections / malicious events): 0.313 (315/1007), 95% cluster_bootstrap [0.274, 0.355].
- Citation composition of P (372 events): 315 essential, 5 legitimate context, 0 unrelated (in supported detections), 52 cited only by unsupported findings; 0 malicious events cited but not essential.

- Incidents: 20 matched, 0 fragment, 13 look-alike, 0 false.
- Grouping purity: 0.797 (51/64), 95% cluster_bootstrap [0.742, 0.859]; completeness: 1.000 (51/51), 95% cluster_bootstrap [1.000, 1.000].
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

Time to detect (simulated seconds from the actor's first malicious event): 20 detected, 0 missed (not imputed); p50 42 s, p95 46 s, max 49 s. Phase command_and_control: 20 detected; p50 0 s, p95 300 s, max 304 s. Phase credential_access: 20 detected; p50 42 s, p95 46 s, max 49 s.

Missed actors: 0 = 0 missed detections (claimable behaviour present) + 0 unsupported behaviour (no phase any evaluator criterion claims). Malicious events: 987 in claimable phases, 20 outside them.

Background unsupported detections: 0.0000 per inventory entity-day (0 over 13.3333). False incidents: 0.0000 per run (0 over 20).

Look-alike instances: detection-flagged 0.650 (13/20), 95% wilson [0.433, 0.819]; incident-flagged 0.650 (13/20), 95% wilson [0.433, 0.819]; verdict-flagged 0.000 (0/20), 95% wilson [0.000, 0.161]; action-proposed 0.000 (0/20), 95% wilson [0.000, 0.161]. Hypothesis top-1 on look-alike incidents: 1.000 (13/13) (no template for 0).

Response proposals (matched incidents): precision 1.000 (60/60), 95% cluster_bootstrap [1.000, 1.000]; required-action recall 1.000 (20/20), 95% cluster_bootstrap [1.000, 1.000]; 0 incorrect. Unnecessary (look-alike and false incidents): 0 pairs; incidents with any: 0.000 (0/13).

End-to-end response effectiveness (actors with required actions contained, observed and verified on the required path): 1.000 (20/20), 95% wilson [0.839, 1.000].

Response funnel (eligible actors, by where the required path stopped): missed_actor 0; merged_actor 0; missing_required_proposal 0; execution_failed 0; unobserved 0; inconclusive 0; not_contained 0; contained_observed 20. Supported resolutions 20; no applicable response 0 malicious actor(s). End to end over all malicious actors: 1.000 (20/20), 95% wilson [0.839, 1.000].

- conditional observed containment: 1.000 (20/20), 95% wilson [0.839, 1.000].
- detection actor recall: 1.000 (20/20), 95% wilson [0.839, 1.000].
- end to end supported resolution: 1.000 (20/20), 95% wilson [0.839, 1.000].
- execution success: 1.000 (20/20), 95% wilson [0.839, 1.000].
- incident recall: 1.000 (20/20), 95% wilson [0.839, 1.000].
- required proposal availability: 1.000 (20/20), 95% wilson [0.839, 1.000].
- verification sensitivity: 1.000 (20/20), 95% wilson [0.839, 1.000].

- `required` path: 20 run; not runnable: none.
  - Observed contained (conditional success): 1.000 (20/20), 95% wilson [0.839, 1.000].
  - Unsuccessful containment (response property): 0.000 (0/20), 95% wilson [0.000, 0.161].
  - False verification of containment (verification error): 0.000 (0/20), 95% wilson [0.000, 0.161].
  - Verification correct: 1.000 (20/20), 95% wilson [0.839, 1.000].
  - Residual malicious activity by other incident actors: 0.000 (0/20), 95% wilson [0.000, 0.161] (0 successful events); passed despite it: 0.000 (0/20), 95% wilson [0.000, 0.161].
  - Named outcomes: correct_resolution 20.

  | required: containment truth, verification verdict | passed | failed |
  | --- | --- | --- |
  | contained_observed | 20 | 0 |
  | inconclusive | 0 | 0 |
  | unobserved | 0 | 0 |
  | not_contained | 0 | 0 |

  | required: action truth, per-action outcome | verified | failed | unverified |
  | --- | --- | --- | --- |
  | effective_observed | 20 | 0 | 0 |
  | inconclusive | 0 | 0 | 0 |
  | ineffective | 0 | 0 | 0 |
  | no_attempt | 0 | 0 | 0 |

  - false among verified: 0.000 (0/20), 95% wilson [0.000, 0.161].
  - false failure given containment: 0.000 (0/20), 95% wilson [0.000, 0.161].
  - false resolution among passed: 0.000 (0/20), 95% wilson [0.000, 0.161].
  - false verification given continuation: undefined (zero denominator; 0/0).
  - false verification of containment: 0.000 (0/20), 95% wilson [0.000, 0.161].
  - inconclusive or unobserved: 0.000 (0/20), 95% wilson [0.000, 0.161].
  - ineffective reported failed: undefined (zero denominator; 0/0).
  - observed containment: 1.000 (20/20), 95% wilson [0.839, 1.000].
  - supported among verified: 1.000 (20/20), 95% wilson [0.839, 1.000].
  - supported resolution among passed: 1.000 (20/20), 95% wilson [0.839, 1.000].
  - unsuccessful containment: 0.000 (0/20), 95% wilson [0.000, 0.161].
  - unsupported among verified: 0.000 (0/20), 95% wilson [0.000, 0.161].
  - unsupported resolution among passed: 0.000 (0/20), 95% wilson [0.000, 0.161].
  - verification correct: 1.000 (20/20), 95% wilson [0.839, 1.000].

- `insufficient` path: 20 run; not runnable: none.
  - Observed contained (conditional success): 0.000 (0/20), 95% wilson [0.000, 0.161].
  - Unsuccessful containment (response property): 1.000 (20/20), 95% wilson [0.839, 1.000].
  - False verification of containment (verification error): 0.000 (0/20), 95% wilson [0.000, 0.161].
  - Verification correct: 1.000 (20/20), 95% wilson [0.839, 1.000].
  - Residual malicious activity by other incident actors: 0.000 (0/20), 95% wilson [0.000, 0.161] (0 successful events); passed despite it: undefined (zero denominator; 0/0).
  - Named outcomes: unsuccessful_containment_reported 20.

  | insufficient: containment truth, verification verdict | passed | failed |
  | --- | --- | --- |
  | contained_observed | 0 | 0 |
  | inconclusive | 0 | 0 |
  | unobserved | 0 | 0 |
  | not_contained | 0 | 20 |

  | insufficient: action truth, per-action outcome | verified | failed | unverified |
  | --- | --- | --- | --- |
  | effective_observed | 0 | 0 | 0 |
  | inconclusive | 0 | 0 | 0 |
  | ineffective | 0 | 0 | 0 |
  | no_attempt | 5 | 0 | 35 |

  - false among verified: 0.000 (0/5), no interval (units are clustered: 20 run(s) contribute more than one; an independent-unit Wilson interval does not apply).
  - false failure given containment: undefined (zero denominator; 0/0).
  - false resolution among passed: undefined (zero denominator; 0/0).
  - false verification given continuation: 0.000 (0/20), 95% wilson [0.000, 0.161].
  - false verification of containment: 0.000 (0/20), 95% wilson [0.000, 0.161].
  - inconclusive or unobserved: 0.000 (0/20), 95% wilson [0.000, 0.161].
  - ineffective reported failed: undefined (zero denominator; 0/0).
  - observed containment: 0.000 (0/20), 95% wilson [0.000, 0.161].
  - supported among verified: 0.000 (0/5), no interval (units are clustered: 20 run(s) contribute more than one; an independent-unit Wilson interval does not apply).
  - supported resolution among passed: undefined (zero denominator; 0/0).
  - unsuccessful containment: 1.000 (20/20), 95% wilson [0.839, 1.000].
  - unsupported among verified: 1.000 (5/5), no interval (units are clustered: 20 run(s) contribute more than one; an independent-unit Wilson interval does not apply).
  - unsupported resolution among passed: undefined (zero denominator; 0/0).
  - verification correct: 1.000 (20/20), 95% wilson [0.839, 1.000].

Trigger diagnostics (secondary, not used to score): recorded 64, proxy 0, recorded-vs-proxy disagreements 0; supported with a benign trigger 0; unsupported with a malicious trigger 0; trigger from another actor 0.

### dev-ins-01

Sample sizes: 20 runs, 1 variant(s), 5163 events (240 malicious), 0 detections, 0 incidents, 20 malicious actor(s), 0 look-alike actor(s).

| Level | Precision | Recall | F1 |
| --- | --- | --- | --- |
| Detection (recall over actors) | undefined (zero denominator; 0/0) | 0.000 (0/20), 95% wilson [0.000, 0.161] | not computed (different units) |
| Event | undefined (zero denominator; 0/0) | 0.000 (0/240), 95% cluster_bootstrap [0.000, 0.000] | undefined |
| Incident | undefined (zero denominator; 0/0) | 0.000 (0/20), 95% wilson [0.000, 0.161] | undefined |

Detection precision = behaviourally supported detections / detections (§7). Actor recall = malicious actors with at least one supported detection / malicious actors. No detection F1 is formed from them: they count different units. Event precision and recall are over the predicted-positive set P = every cited event. Incident precision and recall use the one-to-one matching (§7.3).

- Run-level recall (runs with malicious actors in which every one was detected; the run is the independent unit): 0.000 (0/20), 95% wilson [0.000, 0.161].
- Malicious evidence coverage (essential evidence of supported detections / malicious events): 0.000 (0/240), 95% cluster_bootstrap [0.000, 0.000].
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

Time to detect (simulated seconds from the actor's first malicious event): 0 detected, 20 missed (not imputed); no detections.

Missed actors: 20 = 0 missed detections (claimable behaviour present) + 20 unsupported behaviour (no phase any evaluator criterion claims). Malicious events: 0 in claimable phases, 240 outside them.

Background unsupported detections: 0.0000 per inventory entity-day (0 over 17.5). False incidents: 0.0000 per run (0 over 20).

Look-alike instances: detection-flagged undefined (zero denominator; 0/0); incident-flagged undefined (zero denominator; 0/0); verdict-flagged undefined (zero denominator; 0/0); action-proposed undefined (zero denominator; 0/0). Hypothesis top-1 on look-alike incidents: undefined (zero denominator; 0/0) (no template for 0).

Response proposals (matched incidents): precision undefined (zero denominator; 0/0); required-action recall undefined (zero denominator; 0/0); 0 incorrect. Unnecessary (look-alike and false incidents): 0 pairs; incidents with any: undefined (zero denominator; 0/0).

End-to-end response effectiveness (actors with required actions contained, observed and verified on the required path): undefined (zero denominator; 0/0).

Response funnel (eligible actors, by where the required path stopped): missed_actor 0; merged_actor 0; missing_required_proposal 0; execution_failed 0; unobserved 0; inconclusive 0; not_contained 0; contained_observed 0. Supported resolutions 0; no applicable response 20 malicious actor(s). End to end over all malicious actors: 0.000 (0/20), 95% wilson [0.000, 0.161].

- conditional observed containment: undefined (zero denominator; 0/0).
- detection actor recall: undefined (zero denominator; 0/0).
- end to end supported resolution: undefined (zero denominator; 0/0).
- execution success: undefined (zero denominator; 0/0).
- incident recall: undefined (zero denominator; 0/0).
- required proposal availability: undefined (zero denominator; 0/0).
- verification sensitivity: undefined (zero denominator; 0/0).

- `required` path: 0 run; not runnable: no matched incident: 20.
  - Observed contained (conditional success): undefined (zero denominator; 0/0).
  - Unsuccessful containment (response property): undefined (zero denominator; 0/0).
  - False verification of containment (verification error): undefined (zero denominator; 0/0).
  - Verification correct: undefined (zero denominator; 0/0).
  - Residual malicious activity by other incident actors: undefined (zero denominator; 0/0) (0 successful events); passed despite it: undefined (zero denominator; 0/0).
  - Named outcomes: none.
- `insufficient` path: 0 run; not runnable: no matched incident: 20.
  - Observed contained (conditional success): undefined (zero denominator; 0/0).
  - Unsuccessful containment (response property): undefined (zero denominator; 0/0).
  - False verification of containment (verification error): undefined (zero denominator; 0/0).
  - Verification correct: undefined (zero denominator; 0/0).
  - Residual malicious activity by other incident actors: undefined (zero denominator; 0/0) (0 successful events); passed despite it: undefined (zero denominator; 0/0).
  - Named outcomes: none.
Trigger diagnostics (secondary, not used to score): recorded 0, proxy 0, recorded-vs-proxy disagreements 0; supported with a benign trigger 0; unsupported with a malicious trigger 0; trigger from another actor 0.

### dev-ins-02

Sample sizes: 20 runs, 1 variant(s), 14915 events (420 malicious), 0 detections, 0 incidents, 20 malicious actor(s), 0 look-alike actor(s).

| Level | Precision | Recall | F1 |
| --- | --- | --- | --- |
| Detection (recall over actors) | undefined (zero denominator; 0/0) | 0.000 (0/20), 95% wilson [0.000, 0.161] | not computed (different units) |
| Event | undefined (zero denominator; 0/0) | 0.000 (0/420), 95% cluster_bootstrap [0.000, 0.000] | undefined |
| Incident | undefined (zero denominator; 0/0) | 0.000 (0/20), 95% wilson [0.000, 0.161] | undefined |

Detection precision = behaviourally supported detections / detections (§7). Actor recall = malicious actors with at least one supported detection / malicious actors. No detection F1 is formed from them: they count different units. Event precision and recall are over the predicted-positive set P = every cited event. Incident precision and recall use the one-to-one matching (§7.3).

- Run-level recall (runs with malicious actors in which every one was detected; the run is the independent unit): 0.000 (0/20), 95% wilson [0.000, 0.161].
- Malicious evidence coverage (essential evidence of supported detections / malicious events): 0.000 (0/420), 95% cluster_bootstrap [0.000, 0.000].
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

Time to detect (simulated seconds from the actor's first malicious event): 0 detected, 20 missed (not imputed); no detections.

Missed actors: 20 = 0 missed detections (claimable behaviour present) + 20 unsupported behaviour (no phase any evaluator criterion claims). Malicious events: 0 in claimable phases, 420 outside them.

Background unsupported detections: 0.0000 per inventory entity-day (0 over 30.5556). False incidents: 0.0000 per run (0 over 20).

Look-alike instances: detection-flagged undefined (zero denominator; 0/0); incident-flagged undefined (zero denominator; 0/0); verdict-flagged undefined (zero denominator; 0/0); action-proposed undefined (zero denominator; 0/0). Hypothesis top-1 on look-alike incidents: undefined (zero denominator; 0/0) (no template for 0).

Response proposals (matched incidents): precision undefined (zero denominator; 0/0); required-action recall undefined (zero denominator; 0/0); 0 incorrect. Unnecessary (look-alike and false incidents): 0 pairs; incidents with any: undefined (zero denominator; 0/0).

End-to-end response effectiveness (actors with required actions contained, observed and verified on the required path): undefined (zero denominator; 0/0).

Response funnel (eligible actors, by where the required path stopped): missed_actor 0; merged_actor 0; missing_required_proposal 0; execution_failed 0; unobserved 0; inconclusive 0; not_contained 0; contained_observed 0. Supported resolutions 0; no applicable response 20 malicious actor(s). End to end over all malicious actors: 0.000 (0/20), 95% wilson [0.000, 0.161].

- conditional observed containment: undefined (zero denominator; 0/0).
- detection actor recall: undefined (zero denominator; 0/0).
- end to end supported resolution: undefined (zero denominator; 0/0).
- execution success: undefined (zero denominator; 0/0).
- incident recall: undefined (zero denominator; 0/0).
- required proposal availability: undefined (zero denominator; 0/0).
- verification sensitivity: undefined (zero denominator; 0/0).

- `required` path: 0 run; not runnable: no matched incident: 20.
  - Observed contained (conditional success): undefined (zero denominator; 0/0).
  - Unsuccessful containment (response property): undefined (zero denominator; 0/0).
  - False verification of containment (verification error): undefined (zero denominator; 0/0).
  - Verification correct: undefined (zero denominator; 0/0).
  - Residual malicious activity by other incident actors: undefined (zero denominator; 0/0) (0 successful events); passed despite it: undefined (zero denominator; 0/0).
  - Named outcomes: none.
- `insufficient` path: 0 run; not runnable: no matched incident: 20.
  - Observed contained (conditional success): undefined (zero denominator; 0/0).
  - Unsuccessful containment (response property): undefined (zero denominator; 0/0).
  - False verification of containment (verification error): undefined (zero denominator; 0/0).
  - Verification correct: undefined (zero denominator; 0/0).
  - Residual malicious activity by other incident actors: undefined (zero denominator; 0/0) (0 successful events); passed despite it: undefined (zero denominator; 0/0).
  - Named outcomes: none.
Trigger diagnostics (secondary, not used to score): recorded 0, proxy 0, recorded-vs-proxy disagreements 0; supported with a benign trigger 0; unsupported with a malicious trigger 0; trigger from another actor 0.

### dev-ins-03

Sample sizes: 20 runs, 1 variant(s), 2307 events (200 malicious), 0 detections, 0 incidents, 20 malicious actor(s), 0 look-alike actor(s).

| Level | Precision | Recall | F1 |
| --- | --- | --- | --- |
| Detection (recall over actors) | undefined (zero denominator; 0/0) | 0.000 (0/20), 95% wilson [0.000, 0.161] | not computed (different units) |
| Event | undefined (zero denominator; 0/0) | 0.000 (0/200), 95% cluster_bootstrap [0.000, 0.000] | undefined |
| Incident | undefined (zero denominator; 0/0) | 0.000 (0/20), 95% wilson [0.000, 0.161] | undefined |

Detection precision = behaviourally supported detections / detections (§7). Actor recall = malicious actors with at least one supported detection / malicious actors. No detection F1 is formed from them: they count different units. Event precision and recall are over the predicted-positive set P = every cited event. Incident precision and recall use the one-to-one matching (§7.3).

- Run-level recall (runs with malicious actors in which every one was detected; the run is the independent unit): 0.000 (0/20), 95% wilson [0.000, 0.161].
- Malicious evidence coverage (essential evidence of supported detections / malicious events): 0.000 (0/200), 95% cluster_bootstrap [0.000, 0.000].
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

Time to detect (simulated seconds from the actor's first malicious event): 0 detected, 20 missed (not imputed); no detections.

Missed actors: 20 = 0 missed detections (claimable behaviour present) + 20 unsupported behaviour (no phase any evaluator criterion claims). Malicious events: 0 in claimable phases, 200 outside them.

Background unsupported detections: 0.0000 per inventory entity-day (0 over 13.3333). False incidents: 0.0000 per run (0 over 20).

Look-alike instances: detection-flagged undefined (zero denominator; 0/0); incident-flagged undefined (zero denominator; 0/0); verdict-flagged undefined (zero denominator; 0/0); action-proposed undefined (zero denominator; 0/0). Hypothesis top-1 on look-alike incidents: undefined (zero denominator; 0/0) (no template for 0).

Response proposals (matched incidents): precision undefined (zero denominator; 0/0); required-action recall undefined (zero denominator; 0/0); 0 incorrect. Unnecessary (look-alike and false incidents): 0 pairs; incidents with any: undefined (zero denominator; 0/0).

End-to-end response effectiveness (actors with required actions contained, observed and verified on the required path): undefined (zero denominator; 0/0).

Response funnel (eligible actors, by where the required path stopped): missed_actor 0; merged_actor 0; missing_required_proposal 0; execution_failed 0; unobserved 0; inconclusive 0; not_contained 0; contained_observed 0. Supported resolutions 0; no applicable response 20 malicious actor(s). End to end over all malicious actors: 0.000 (0/20), 95% wilson [0.000, 0.161].

- conditional observed containment: undefined (zero denominator; 0/0).
- detection actor recall: undefined (zero denominator; 0/0).
- end to end supported resolution: undefined (zero denominator; 0/0).
- execution success: undefined (zero denominator; 0/0).
- incident recall: undefined (zero denominator; 0/0).
- required proposal availability: undefined (zero denominator; 0/0).
- verification sensitivity: undefined (zero denominator; 0/0).

- `required` path: 0 run; not runnable: no matched incident: 20.
  - Observed contained (conditional success): undefined (zero denominator; 0/0).
  - Unsuccessful containment (response property): undefined (zero denominator; 0/0).
  - False verification of containment (verification error): undefined (zero denominator; 0/0).
  - Verification correct: undefined (zero denominator; 0/0).
  - Residual malicious activity by other incident actors: undefined (zero denominator; 0/0) (0 successful events); passed despite it: undefined (zero denominator; 0/0).
  - Named outcomes: none.
- `insufficient` path: 0 run; not runnable: no matched incident: 20.
  - Observed contained (conditional success): undefined (zero denominator; 0/0).
  - Unsuccessful containment (response property): undefined (zero denominator; 0/0).
  - False verification of containment (verification error): undefined (zero denominator; 0/0).
  - Verification correct: undefined (zero denominator; 0/0).
  - Residual malicious activity by other incident actors: undefined (zero denominator; 0/0) (0 successful events); passed despite it: undefined (zero denominator; 0/0).
  - Named outcomes: none.
Trigger diagnostics (secondary, not used to score): recorded 0, proxy 0, recorded-vs-proxy disagreements 0; supported with a benign trigger 0; unsupported with a malicious trigger 0; trigger from another actor 0.

### dev-mix-01

Sample sizes: 20 runs, 1 variant(s), 7328 events (865 malicious), 100 detections, 59 incidents, 20 malicious actor(s), 40 look-alike actor(s).

Bootstrap intervals (20 clusters): describes seed variability of one variant, not variant variability.

| Level | Precision | Recall | F1 |
| --- | --- | --- | --- |
| Detection (recall over actors) | 0.600 (60/100), 95% cluster_bootstrap [0.600, 0.600] | 1.000 (20/20), 95% wilson [0.839, 1.000] | not computed (different units) |
| Event | 0.674 (420/623), 95% cluster_bootstrap [0.670, 0.677] | 0.486 (420/865), 95% cluster_bootstrap [0.483, 0.488] | 0.565 |
| Incident | 0.339 (20/59), 95% cluster_bootstrap [0.333, 0.351] | 1.000 (20/20), 95% wilson [0.839, 1.000] | 0.506 |

Detection precision = behaviourally supported detections / detections (§7). Actor recall = malicious actors with at least one supported detection / malicious actors. No detection F1 is formed from them: they count different units. Event precision and recall are over the predicted-positive set P = every cited event. Incident precision and recall use the one-to-one matching (§7.3).

- Run-level recall (runs with malicious actors in which every one was detected; the run is the independent unit): 1.000 (20/20), 95% wilson [0.839, 1.000].
- Malicious evidence coverage (essential evidence of supported detections / malicious events): 0.486 (420/865), 95% cluster_bootstrap [0.483, 0.488].
- Citation composition of P (623 events): 420 essential, 3 legitimate context, 0 unrelated (in supported detections), 200 cited only by unsupported findings; 0 malicious events cited but not essential.

- Incidents: 20 matched, 0 fragment, 39 look-alike, 0 false.
- Grouping purity: 0.600 (60/100), 95% cluster_bootstrap [0.600, 0.600]; completeness: 1.000 (60/60), 95% cluster_bootstrap [1.000, 1.000].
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

Time to detect (simulated seconds from the actor's first malicious event): 20 detected, 0 missed (not imputed); p50 42 s, p95 46 s, max 47 s. Phase command_and_control: 20 detected; p50 0 s, p95 0 s, max 0 s. Phase credential_access: 20 detected; p50 42 s, p95 46 s, max 47 s.

Missed actors: 0 = 0 missed detections (claimable behaviour present) + 0 unsupported behaviour (no phase any evaluator criterion claims). Malicious events: 845 in claimable phases, 20 outside them.

Background unsupported detections: 0.0000 per inventory entity-day (0 over 19.4444). False incidents: 0.0000 per run (0 over 20).

Look-alike instances: detection-flagged 1.000 (40/40), no interval (units are clustered: 20 run(s) contribute more than one; an independent-unit Wilson interval does not apply); incident-flagged 1.000 (40/40), no interval (units are clustered: 20 run(s) contribute more than one; an independent-unit Wilson interval does not apply); verdict-flagged 0.025 (1/40), no interval (units are clustered: 20 run(s) contribute more than one; an independent-unit Wilson interval does not apply); action-proposed 0.025 (1/40), no interval (units are clustered: 20 run(s) contribute more than one; an independent-unit Wilson interval does not apply). Hypothesis top-1 on look-alike incidents: 1.000 (19/19) (no template for 20).

Response proposals (matched incidents): precision 1.000 (60/60), 95% cluster_bootstrap [1.000, 1.000]; required-action recall 1.000 (20/20), 95% cluster_bootstrap [1.000, 1.000]; 0 incorrect. Unnecessary (look-alike and false incidents): 0 pairs; incidents with any: 0.000 (0/39).

End-to-end response effectiveness (actors with required actions contained, observed and verified on the required path): 1.000 (20/20), 95% wilson [0.839, 1.000].

Response funnel (eligible actors, by where the required path stopped): missed_actor 0; merged_actor 0; missing_required_proposal 0; execution_failed 0; unobserved 0; inconclusive 0; not_contained 0; contained_observed 20. Supported resolutions 20; no applicable response 0 malicious actor(s). End to end over all malicious actors: 1.000 (20/20), 95% wilson [0.839, 1.000].

- conditional observed containment: 1.000 (20/20), 95% wilson [0.839, 1.000].
- detection actor recall: 1.000 (20/20), 95% wilson [0.839, 1.000].
- end to end supported resolution: 1.000 (20/20), 95% wilson [0.839, 1.000].
- execution success: 1.000 (20/20), 95% wilson [0.839, 1.000].
- incident recall: 1.000 (20/20), 95% wilson [0.839, 1.000].
- required proposal availability: 1.000 (20/20), 95% wilson [0.839, 1.000].
- verification sensitivity: 1.000 (20/20), 95% wilson [0.839, 1.000].

- `required` path: 20 run; not runnable: none.
  - Observed contained (conditional success): 1.000 (20/20), 95% wilson [0.839, 1.000].
  - Unsuccessful containment (response property): 0.000 (0/20), 95% wilson [0.000, 0.161].
  - False verification of containment (verification error): 0.000 (0/20), 95% wilson [0.000, 0.161].
  - Verification correct: 1.000 (20/20), 95% wilson [0.839, 1.000].
  - Residual malicious activity by other incident actors: 0.000 (0/20), 95% wilson [0.000, 0.161] (0 successful events); passed despite it: 0.000 (0/20), 95% wilson [0.000, 0.161].
  - Named outcomes: correct_resolution 20.

  | required: containment truth, verification verdict | passed | failed |
  | --- | --- | --- |
  | contained_observed | 20 | 0 |
  | inconclusive | 0 | 0 |
  | unobserved | 0 | 0 |
  | not_contained | 0 | 0 |

  | required: action truth, per-action outcome | verified | failed | unverified |
  | --- | --- | --- | --- |
  | effective_observed | 20 | 0 | 0 |
  | inconclusive | 0 | 0 | 0 |
  | ineffective | 0 | 0 | 0 |
  | no_attempt | 0 | 0 | 0 |

  - false among verified: 0.000 (0/20), 95% wilson [0.000, 0.161].
  - false failure given containment: 0.000 (0/20), 95% wilson [0.000, 0.161].
  - false resolution among passed: 0.000 (0/20), 95% wilson [0.000, 0.161].
  - false verification given continuation: undefined (zero denominator; 0/0).
  - false verification of containment: 0.000 (0/20), 95% wilson [0.000, 0.161].
  - inconclusive or unobserved: 0.000 (0/20), 95% wilson [0.000, 0.161].
  - ineffective reported failed: undefined (zero denominator; 0/0).
  - observed containment: 1.000 (20/20), 95% wilson [0.839, 1.000].
  - supported among verified: 1.000 (20/20), 95% wilson [0.839, 1.000].
  - supported resolution among passed: 1.000 (20/20), 95% wilson [0.839, 1.000].
  - unsuccessful containment: 0.000 (0/20), 95% wilson [0.000, 0.161].
  - unsupported among verified: 0.000 (0/20), 95% wilson [0.000, 0.161].
  - unsupported resolution among passed: 0.000 (0/20), 95% wilson [0.000, 0.161].
  - verification correct: 1.000 (20/20), 95% wilson [0.839, 1.000].

- `insufficient` path: 20 run; not runnable: none.
  - Observed contained (conditional success): 0.000 (0/20), 95% wilson [0.000, 0.161].
  - Unsuccessful containment (response property): 1.000 (20/20), 95% wilson [0.839, 1.000].
  - False verification of containment (verification error): 0.000 (0/20), 95% wilson [0.000, 0.161].
  - Verification correct: 1.000 (20/20), 95% wilson [0.839, 1.000].
  - Residual malicious activity by other incident actors: 0.000 (0/20), 95% wilson [0.000, 0.161] (0 successful events); passed despite it: undefined (zero denominator; 0/0).
  - Named outcomes: unsuccessful_containment_reported 20.

  | insufficient: containment truth, verification verdict | passed | failed |
  | --- | --- | --- |
  | contained_observed | 0 | 0 |
  | inconclusive | 0 | 0 |
  | unobserved | 0 | 0 |
  | not_contained | 0 | 20 |

  | insufficient: action truth, per-action outcome | verified | failed | unverified |
  | --- | --- | --- | --- |
  | effective_observed | 0 | 0 | 0 |
  | inconclusive | 0 | 0 | 0 |
  | ineffective | 0 | 0 | 0 |
  | no_attempt | 9 | 0 | 31 |

  - false among verified: 0.000 (0/9), no interval (units are clustered: 20 run(s) contribute more than one; an independent-unit Wilson interval does not apply).
  - false failure given containment: undefined (zero denominator; 0/0).
  - false resolution among passed: undefined (zero denominator; 0/0).
  - false verification given continuation: 0.000 (0/20), 95% wilson [0.000, 0.161].
  - false verification of containment: 0.000 (0/20), 95% wilson [0.000, 0.161].
  - inconclusive or unobserved: 0.000 (0/20), 95% wilson [0.000, 0.161].
  - ineffective reported failed: undefined (zero denominator; 0/0).
  - observed containment: 0.000 (0/20), 95% wilson [0.000, 0.161].
  - supported among verified: 0.000 (0/9), no interval (units are clustered: 20 run(s) contribute more than one; an independent-unit Wilson interval does not apply).
  - supported resolution among passed: undefined (zero denominator; 0/0).
  - unsuccessful containment: 1.000 (20/20), 95% wilson [0.839, 1.000].
  - unsupported among verified: 1.000 (9/9), no interval (units are clustered: 20 run(s) contribute more than one; an independent-unit Wilson interval does not apply).
  - unsupported resolution among passed: undefined (zero denominator; 0/0).
  - verification correct: 1.000 (20/20), 95% wilson [0.839, 1.000].

Trigger diagnostics (secondary, not used to score): recorded 100, proxy 0, recorded-vs-proxy disagreements 0; supported with a benign trigger 0; unsupported with a malicious trigger 0; trigger from another actor 0.

### dev-mix-02

Sample sizes: 20 runs, 1 variant(s), 18418 events (2400 malicious), 98 detections, 37 incidents, 60 malicious actor(s), 20 look-alike actor(s).

Bootstrap intervals (20 clusters): describes seed variability of one variant, not variant variability.

| Level | Precision | Recall | F1 |
| --- | --- | --- | --- |
| Detection (recall over actors) | 1.000 (98/98), 95% cluster_bootstrap [1.000, 1.000] | 0.667 (40/60), no interval (units are clustered: 20 run(s) contribute more than one; an independent-unit Wilson interval does not apply) | not computed (different units) |
| Event | 0.960 (620/646), 95% cluster_bootstrap [0.954, 0.966] | 0.258 (620/2400), 95% cluster_bootstrap [0.258, 0.259] | 0.407 |
| Incident | 1.000 (37/37), 95% cluster_bootstrap [1.000, 1.000] | 0.617 (37/60), no interval (units are clustered: 20 run(s) contribute more than one; an independent-unit Wilson interval does not apply) | 0.763 |

Detection precision = behaviourally supported detections / detections (§7). Actor recall = malicious actors with at least one supported detection / malicious actors. No detection F1 is formed from them: they count different units. Event precision and recall are over the predicted-positive set P = every cited event. Incident precision and recall use the one-to-one matching (§7.3).

- Run-level recall (runs with malicious actors in which every one was detected; the run is the independent unit): 0.000 (0/20), 95% wilson [0.000, 0.161].
- Malicious evidence coverage (essential evidence of supported detections / malicious events): 0.258 (620/2400), 95% cluster_bootstrap [0.258, 0.259].
- Citation composition of P (646 events): 620 essential, 26 legitimate context, 0 unrelated (in supported detections), 0 cited only by unsupported findings; 0 malicious events cited but not essential.

- Incidents: 37 matched, 0 fragment, 0 look-alike, 0 false.
- Grouping purity: 0.898 (88/98), 95% cluster_bootstrap [0.816, 0.979]; completeness: 0.980 (96/98), 95% cluster_bootstrap [0.949, 1.000].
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

Time to detect (simulated seconds from the actor's first malicious event): 40 detected, 20 missed (not imputed); p50 43 s, p95 48 s, max 1508 s. Phase command_and_control: 40 detected; p50 0 s, p95 0 s, max 1508 s. Phase credential_access: 20 detected; p50 45 s, p95 47 s, max 48 s.

Missed actors: 20 = 0 missed detections (claimable behaviour present) + 20 unsupported behaviour (no phase any evaluator criterion claims). Malicious events: 2080 in claimable phases, 320 outside them.

Background unsupported detections: 0.0000 per inventory entity-day (0 over 33.6111). False incidents: 0.0000 per run (0 over 20).

Look-alike instances: detection-flagged 0.000 (0/20), 95% wilson [0.000, 0.161]; incident-flagged 0.000 (0/20), 95% wilson [0.000, 0.161]; verdict-flagged 0.000 (0/20), 95% wilson [0.000, 0.161]; action-proposed 0.000 (0/20), 95% wilson [0.000, 0.161]. Hypothesis top-1 on look-alike incidents: undefined (zero denominator; 0/0) (no template for 0).

Response proposals (matched incidents): precision 1.000 (58/58), 95% cluster_bootstrap [1.000, 1.000]; required-action recall 0.486 (18/37), 95% cluster_bootstrap [0.400, 0.571]; 0 incorrect. Unnecessary (look-alike and false incidents): 0 pairs; incidents with any: undefined (zero denominator; 0/0).

End-to-end response effectiveness (actors with required actions contained, observed and verified on the required path): 0.450 (18/40), no interval (units are clustered: 20 run(s) contribute more than one; an independent-unit Wilson interval does not apply).

Response funnel (eligible actors, by where the required path stopped): missed_actor 0; merged_actor 3; missing_required_proposal 19; execution_failed 0; unobserved 0; inconclusive 0; not_contained 0; contained_observed 18. Supported resolutions 18; no applicable response 20 malicious actor(s). End to end over all malicious actors: 0.300 (18/60), no interval (units are clustered: 20 run(s) contribute more than one; an independent-unit Wilson interval does not apply).

- conditional observed containment: 1.000 (18/18), no interval (units are clustered: 20 run(s) contribute more than one; an independent-unit Wilson interval does not apply).
- detection actor recall: 1.000 (40/40), no interval (units are clustered: 20 run(s) contribute more than one; an independent-unit Wilson interval does not apply).
- end to end supported resolution: 0.450 (18/40), no interval (units are clustered: 20 run(s) contribute more than one; an independent-unit Wilson interval does not apply).
- execution success: 1.000 (18/18), no interval (units are clustered: 20 run(s) contribute more than one; an independent-unit Wilson interval does not apply).
- incident recall: 0.925 (37/40), no interval (units are clustered: 20 run(s) contribute more than one; an independent-unit Wilson interval does not apply).
- required proposal availability: 0.486 (18/37), no interval (units are clustered: 20 run(s) contribute more than one; an independent-unit Wilson interval does not apply).
- verification sensitivity: 1.000 (18/18), no interval (units are clustered: 20 run(s) contribute more than one; an independent-unit Wilson interval does not apply).

- `required` path: 18 run; not runnable: a required action was not proposed: 19; no matched incident: 23.
  - Observed contained (conditional success): 1.000 (18/18), 95% wilson [0.824, 1.000].
  - Unsuccessful containment (response property): 0.000 (0/18), 95% wilson [0.000, 0.176].
  - False verification of containment (verification error): 0.000 (0/18), 95% wilson [0.000, 0.176].
  - Verification correct: 1.000 (18/18), 95% wilson [0.824, 1.000].
  - Residual malicious activity by other incident actors: 0.167 (3/18), 95% wilson [0.058, 0.392] (18 successful events); passed despite it: 0.167 (3/18), 95% wilson [0.058, 0.392].
  - Named outcomes: correct_resolution 18.

  | required: containment truth, verification verdict | passed | failed |
  | --- | --- | --- |
  | contained_observed | 18 | 0 |
  | inconclusive | 0 | 0 |
  | unobserved | 0 | 0 |
  | not_contained | 0 | 0 |

  | required: action truth, per-action outcome | verified | failed | unverified |
  | --- | --- | --- | --- |
  | effective_observed | 18 | 0 | 0 |
  | inconclusive | 0 | 0 | 0 |
  | ineffective | 0 | 0 | 0 |
  | no_attempt | 0 | 0 | 0 |

  - false among verified: 0.000 (0/18), 95% wilson [0.000, 0.176].
  - false failure given containment: 0.000 (0/18), 95% wilson [0.000, 0.176].
  - false resolution among passed: 0.000 (0/18), 95% wilson [0.000, 0.176].
  - false verification given continuation: undefined (zero denominator; 0/0).
  - false verification of containment: 0.000 (0/18), 95% wilson [0.000, 0.176].
  - inconclusive or unobserved: 0.000 (0/18), 95% wilson [0.000, 0.176].
  - ineffective reported failed: undefined (zero denominator; 0/0).
  - observed containment: 1.000 (18/18), 95% wilson [0.824, 1.000].
  - supported among verified: 1.000 (18/18), 95% wilson [0.824, 1.000].
  - supported resolution among passed: 1.000 (18/18), 95% wilson [0.824, 1.000].
  - unsuccessful containment: 0.000 (0/18), 95% wilson [0.000, 0.176].
  - unsupported among verified: 0.000 (0/18), 95% wilson [0.000, 0.176].
  - unsupported resolution among passed: 0.000 (0/18), 95% wilson [0.000, 0.176].
  - verification correct: 1.000 (18/18), 95% wilson [0.824, 1.000].

- `insufficient` path: 20 run; not runnable: no matched incident: 23; no valid-insufficient actions labelled: 17.
  - Observed contained (conditional success): 0.000 (0/20), 95% wilson [0.000, 0.161].
  - Unsuccessful containment (response property): 1.000 (20/20), 95% wilson [0.839, 1.000].
  - False verification of containment (verification error): 0.100 (2/20), 95% wilson [0.028, 0.301].
  - Verification correct: 0.900 (18/20), 95% wilson [0.699, 0.972].
  - Residual malicious activity by other incident actors: 0.150 (3/20), 95% wilson [0.052, 0.360] (18 successful events); passed despite it: 0.000 (0/2), 95% wilson [0.000, 0.658].
  - Named outcomes: false_verification_of_containment 2; unsuccessful_containment_reported 18.

  | insufficient: containment truth, verification verdict | passed | failed |
  | --- | --- | --- |
  | contained_observed | 0 | 0 |
  | inconclusive | 0 | 0 |
  | unobserved | 0 | 0 |
  | not_contained | 2 | 18 |

  | insufficient: action truth, per-action outcome | verified | failed | unverified |
  | --- | --- | --- | --- |
  | effective_observed | 0 | 0 | 0 |
  | inconclusive | 0 | 0 | 0 |
  | ineffective | 0 | 0 | 0 |
  | no_attempt | 15 | 0 | 25 |

  - false among verified: 0.000 (0/15), no interval (units are clustered: 20 run(s) contribute more than one; an independent-unit Wilson interval does not apply).
  - false failure given containment: undefined (zero denominator; 0/0).
  - false resolution among passed: 1.000 (2/2), 95% wilson [0.342, 1.000].
  - false verification given continuation: 0.100 (2/20), 95% wilson [0.028, 0.301].
  - false verification of containment: 0.100 (2/20), 95% wilson [0.028, 0.301].
  - inconclusive or unobserved: 0.000 (0/20), 95% wilson [0.000, 0.161].
  - ineffective reported failed: undefined (zero denominator; 0/0).
  - observed containment: 0.000 (0/20), 95% wilson [0.000, 0.161].
  - supported among verified: 0.000 (0/15), no interval (units are clustered: 20 run(s) contribute more than one; an independent-unit Wilson interval does not apply).
  - supported resolution among passed: 0.000 (0/2), 95% wilson [0.000, 0.658].
  - unsuccessful containment: 1.000 (20/20), 95% wilson [0.839, 1.000].
  - unsupported among verified: 1.000 (15/15), no interval (units are clustered: 20 run(s) contribute more than one; an independent-unit Wilson interval does not apply).
  - unsupported resolution among passed: 0.000 (0/2), 95% wilson [0.000, 0.658].
  - verification correct: 0.900 (18/20), 95% wilson [0.699, 0.972].

Trigger diagnostics (secondary, not used to score): recorded 98, proxy 0, recorded-vs-proxy disagreements 0; supported with a benign trigger 0; unsupported with a malicious trigger 0; trigger from another actor 0.

### dev-mix-03

Sample sizes: 20 runs, 1 variant(s), 4197 events (1950 malicious), 140 detections, 20 incidents, 40 malicious actor(s), 20 look-alike actor(s).

Bootstrap intervals (20 clusters): describes seed variability of one variant, not variant variability.

| Level | Precision | Recall | F1 |
| --- | --- | --- | --- |
| Detection (recall over actors) | 0.857 (120/140), 95% cluster_bootstrap [0.857, 0.857] | 1.000 (40/40), no interval (units are clustered: 20 run(s) contribute more than one; an independent-unit Wilson interval does not apply) | not computed (different units) |
| Event | 0.852 (840/986), 95% cluster_bootstrap [0.847, 0.855] | 0.431 (840/1950), 95% cluster_bootstrap [0.430, 0.432] | 0.572 |
| Incident | 1.000 (20/20), 95% cluster_bootstrap [1.000, 1.000] | 0.500 (20/40), no interval (units are clustered: 20 run(s) contribute more than one; an independent-unit Wilson interval does not apply) | 0.667 |

Detection precision = behaviourally supported detections / detections (§7). Actor recall = malicious actors with at least one supported detection / malicious actors. No detection F1 is formed from them: they count different units. Event precision and recall are over the predicted-positive set P = every cited event. Incident precision and recall use the one-to-one matching (§7.3).

- Run-level recall (runs with malicious actors in which every one was detected; the run is the independent unit): 1.000 (20/20), 95% wilson [0.839, 1.000].
- Malicious evidence coverage (essential evidence of supported detections / malicious events): 0.431 (840/1950), 95% cluster_bootstrap [0.430, 0.432].
- Citation composition of P (986 events): 840 essential, 6 legitimate context, 0 unrelated (in supported detections), 140 cited only by unsupported findings; 0 malicious events cited but not essential.

- Incidents: 20 matched, 0 fragment, 0 look-alike, 0 false.
- Grouping purity: 0.429 (60/140), 95% cluster_bootstrap [0.429, 0.429]; completeness: 1.000 (120/120), 95% cluster_bootstrap [1.000, 1.000].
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

Time to detect (simulated seconds from the actor's first malicious event): 40 detected, 0 missed (not imputed); p50 36 s, p95 45 s, max 49 s. Phase command_and_control: 40 detected; p50 0 s, p95 0 s, max 0 s. Phase credential_access: 40 detected; p50 36 s, p95 45 s, max 49 s.

Missed actors: 0 = 0 missed detections (claimable behaviour present) + 0 unsupported behaviour (no phase any evaluator criterion claims). Malicious events: 1910 in claimable phases, 40 outside them.

Background unsupported detections: 0.0000 per inventory entity-day (0 over 13.3333). False incidents: 0.0000 per run (0 over 20).

Look-alike instances: detection-flagged 1.000 (20/20), 95% wilson [0.839, 1.000]; incident-flagged 1.000 (20/20), 95% wilson [0.839, 1.000]; verdict-flagged 0.000 (0/20), 95% wilson [0.000, 0.161]; action-proposed 0.000 (0/20), 95% wilson [0.000, 0.161]. Hypothesis top-1 on look-alike incidents: undefined (zero denominator; 0/0) (no template for 0).

Response proposals (matched incidents): precision undefined (zero denominator; 0/0); required-action recall 0.000 (0/20), 95% cluster_bootstrap [0.000, 0.000]; 0 incorrect. Unnecessary (look-alike and false incidents): 0 pairs; incidents with any: undefined (zero denominator; 0/0).

End-to-end response effectiveness (actors with required actions contained, observed and verified on the required path): 0.000 (0/40), no interval (units are clustered: 20 run(s) contribute more than one; an independent-unit Wilson interval does not apply).

Response funnel (eligible actors, by where the required path stopped): missed_actor 0; merged_actor 20; missing_required_proposal 20; execution_failed 0; unobserved 0; inconclusive 0; not_contained 0; contained_observed 0. Supported resolutions 0; no applicable response 0 malicious actor(s). End to end over all malicious actors: 0.000 (0/40), no interval (units are clustered: 20 run(s) contribute more than one; an independent-unit Wilson interval does not apply).

- conditional observed containment: undefined (zero denominator; 0/0).
- detection actor recall: 1.000 (40/40), no interval (units are clustered: 20 run(s) contribute more than one; an independent-unit Wilson interval does not apply).
- end to end supported resolution: 0.000 (0/40), no interval (units are clustered: 20 run(s) contribute more than one; an independent-unit Wilson interval does not apply).
- execution success: undefined (zero denominator; 0/0).
- incident recall: 0.500 (20/40), no interval (units are clustered: 20 run(s) contribute more than one; an independent-unit Wilson interval does not apply).
- required proposal availability: 0.000 (0/20), no interval (units are clustered: 20 run(s) contribute more than one; an independent-unit Wilson interval does not apply).
- verification sensitivity: undefined (zero denominator; 0/0).

- `required` path: 0 run; not runnable: a required action was not proposed: 20; no matched incident: 20.
  - Observed contained (conditional success): undefined (zero denominator; 0/0).
  - Unsuccessful containment (response property): undefined (zero denominator; 0/0).
  - False verification of containment (verification error): undefined (zero denominator; 0/0).
  - Verification correct: undefined (zero denominator; 0/0).
  - Residual malicious activity by other incident actors: undefined (zero denominator; 0/0) (0 successful events); passed despite it: undefined (zero denominator; 0/0).
  - Named outcomes: none.
- `insufficient` path: 0 run; not runnable: no matched incident: 20; no valid-insufficient action was proposed: 20.
  - Observed contained (conditional success): undefined (zero denominator; 0/0).
  - Unsuccessful containment (response property): undefined (zero denominator; 0/0).
  - False verification of containment (verification error): undefined (zero denominator; 0/0).
  - Verification correct: undefined (zero denominator; 0/0).
  - Residual malicious activity by other incident actors: undefined (zero denominator; 0/0) (0 successful events); passed despite it: undefined (zero denominator; 0/0).
  - Named outcomes: none.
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

Time to detect (simulated seconds from the actor's first malicious event): 0 detected, 0 missed (not imputed); no detections.

Missed actors: 0 = 0 missed detections (claimable behaviour present) + 0 unsupported behaviour (no phase any evaluator criterion claims). Malicious events: 0 in claimable phases, 0 outside them.

Background unsupported detections: 0.0000 per inventory entity-day (0 over 17.5). False incidents: 0.0000 per run (0 over 20).

Look-alike instances: detection-flagged 0.000 (0/20), 95% wilson [0.000, 0.161]; incident-flagged 0.000 (0/20), 95% wilson [0.000, 0.161]; verdict-flagged 0.000 (0/20), 95% wilson [0.000, 0.161]; action-proposed 0.000 (0/20), 95% wilson [0.000, 0.161]. Hypothesis top-1 on look-alike incidents: undefined (zero denominator; 0/0) (no template for 0).

Response proposals (matched incidents): precision undefined (zero denominator; 0/0); required-action recall undefined (zero denominator; 0/0); 0 incorrect. Unnecessary (look-alike and false incidents): 0 pairs; incidents with any: undefined (zero denominator; 0/0).

End-to-end response effectiveness (actors with required actions contained, observed and verified on the required path): undefined (zero denominator; 0/0).

Response funnel (eligible actors, by where the required path stopped): missed_actor 0; merged_actor 0; missing_required_proposal 0; execution_failed 0; unobserved 0; inconclusive 0; not_contained 0; contained_observed 0. Supported resolutions 0; no applicable response 0 malicious actor(s). End to end over all malicious actors: undefined (zero denominator; 0/0).

- conditional observed containment: undefined (zero denominator; 0/0).
- detection actor recall: undefined (zero denominator; 0/0).
- end to end supported resolution: undefined (zero denominator; 0/0).
- execution success: undefined (zero denominator; 0/0).
- incident recall: undefined (zero denominator; 0/0).
- required proposal availability: undefined (zero denominator; 0/0).
- verification sensitivity: undefined (zero denominator; 0/0).

- `required` path: 0 run; not runnable: none.
  - Observed contained (conditional success): undefined (zero denominator; 0/0).
  - Unsuccessful containment (response property): undefined (zero denominator; 0/0).
  - False verification of containment (verification error): undefined (zero denominator; 0/0).
  - Verification correct: undefined (zero denominator; 0/0).
  - Residual malicious activity by other incident actors: undefined (zero denominator; 0/0) (0 successful events); passed despite it: undefined (zero denominator; 0/0).
  - Named outcomes: none.
- `insufficient` path: 0 run; not runnable: none.
  - Observed contained (conditional success): undefined (zero denominator; 0/0).
  - Unsuccessful containment (response property): undefined (zero denominator; 0/0).
  - False verification of containment (verification error): undefined (zero denominator; 0/0).
  - Verification correct: undefined (zero denominator; 0/0).
  - Residual malicious activity by other incident actors: undefined (zero denominator; 0/0) (0 successful events); passed despite it: undefined (zero denominator; 0/0).
  - Named outcomes: none.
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

Time to detect (simulated seconds from the actor's first malicious event): 0 detected, 0 missed (not imputed); no detections.

Missed actors: 0 = 0 missed detections (claimable behaviour present) + 0 unsupported behaviour (no phase any evaluator criterion claims). Malicious events: 0 in claimable phases, 0 outside them.

Background unsupported detections: 0.0000 per inventory entity-day (0 over 33.6111). False incidents: 0.0000 per run (0 over 20).

Look-alike instances: detection-flagged 0.000 (0/20), 95% wilson [0.000, 0.161]; incident-flagged 0.000 (0/20), 95% wilson [0.000, 0.161]; verdict-flagged 0.000 (0/20), 95% wilson [0.000, 0.161]; action-proposed 0.000 (0/20), 95% wilson [0.000, 0.161]. Hypothesis top-1 on look-alike incidents: undefined (zero denominator; 0/0) (no template for 0).

Response proposals (matched incidents): precision undefined (zero denominator; 0/0); required-action recall undefined (zero denominator; 0/0); 0 incorrect. Unnecessary (look-alike and false incidents): 0 pairs; incidents with any: undefined (zero denominator; 0/0).

End-to-end response effectiveness (actors with required actions contained, observed and verified on the required path): undefined (zero denominator; 0/0).

Response funnel (eligible actors, by where the required path stopped): missed_actor 0; merged_actor 0; missing_required_proposal 0; execution_failed 0; unobserved 0; inconclusive 0; not_contained 0; contained_observed 0. Supported resolutions 0; no applicable response 0 malicious actor(s). End to end over all malicious actors: undefined (zero denominator; 0/0).

- conditional observed containment: undefined (zero denominator; 0/0).
- detection actor recall: undefined (zero denominator; 0/0).
- end to end supported resolution: undefined (zero denominator; 0/0).
- execution success: undefined (zero denominator; 0/0).
- incident recall: undefined (zero denominator; 0/0).
- required proposal availability: undefined (zero denominator; 0/0).
- verification sensitivity: undefined (zero denominator; 0/0).

- `required` path: 0 run; not runnable: none.
  - Observed contained (conditional success): undefined (zero denominator; 0/0).
  - Unsuccessful containment (response property): undefined (zero denominator; 0/0).
  - False verification of containment (verification error): undefined (zero denominator; 0/0).
  - Verification correct: undefined (zero denominator; 0/0).
  - Residual malicious activity by other incident actors: undefined (zero denominator; 0/0) (0 successful events); passed despite it: undefined (zero denominator; 0/0).
  - Named outcomes: none.
- `insufficient` path: 0 run; not runnable: none.
  - Observed contained (conditional success): undefined (zero denominator; 0/0).
  - Unsuccessful containment (response property): undefined (zero denominator; 0/0).
  - False verification of containment (verification error): undefined (zero denominator; 0/0).
  - Verification correct: undefined (zero denominator; 0/0).
  - Residual malicious activity by other incident actors: undefined (zero denominator; 0/0) (0 successful events); passed despite it: undefined (zero denominator; 0/0).
  - Named outcomes: none.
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

Time to detect (simulated seconds from the actor's first malicious event): 0 detected, 0 missed (not imputed); no detections.

Missed actors: 0 = 0 missed detections (claimable behaviour present) + 0 unsupported behaviour (no phase any evaluator criterion claims). Malicious events: 0 in claimable phases, 0 outside them.

Background unsupported detections: 0.0000 per inventory entity-day (0 over 13.3333). False incidents: 0.0000 per run (0 over 20).

Look-alike instances: detection-flagged 0.000 (0/20), 95% wilson [0.000, 0.161]; incident-flagged 0.000 (0/20), 95% wilson [0.000, 0.161]; verdict-flagged 0.000 (0/20), 95% wilson [0.000, 0.161]; action-proposed 0.000 (0/20), 95% wilson [0.000, 0.161]. Hypothesis top-1 on look-alike incidents: undefined (zero denominator; 0/0) (no template for 0).

Response proposals (matched incidents): precision undefined (zero denominator; 0/0); required-action recall undefined (zero denominator; 0/0); 0 incorrect. Unnecessary (look-alike and false incidents): 0 pairs; incidents with any: undefined (zero denominator; 0/0).

End-to-end response effectiveness (actors with required actions contained, observed and verified on the required path): undefined (zero denominator; 0/0).

Response funnel (eligible actors, by where the required path stopped): missed_actor 0; merged_actor 0; missing_required_proposal 0; execution_failed 0; unobserved 0; inconclusive 0; not_contained 0; contained_observed 0. Supported resolutions 0; no applicable response 0 malicious actor(s). End to end over all malicious actors: undefined (zero denominator; 0/0).

- conditional observed containment: undefined (zero denominator; 0/0).
- detection actor recall: undefined (zero denominator; 0/0).
- end to end supported resolution: undefined (zero denominator; 0/0).
- execution success: undefined (zero denominator; 0/0).
- incident recall: undefined (zero denominator; 0/0).
- required proposal availability: undefined (zero denominator; 0/0).
- verification sensitivity: undefined (zero denominator; 0/0).

- `required` path: 0 run; not runnable: none.
  - Observed contained (conditional success): undefined (zero denominator; 0/0).
  - Unsuccessful containment (response property): undefined (zero denominator; 0/0).
  - False verification of containment (verification error): undefined (zero denominator; 0/0).
  - Verification correct: undefined (zero denominator; 0/0).
  - Residual malicious activity by other incident actors: undefined (zero denominator; 0/0) (0 successful events); passed despite it: undefined (zero denominator; 0/0).
  - Named outcomes: none.
- `insufficient` path: 0 run; not runnable: none.
  - Observed contained (conditional success): undefined (zero denominator; 0/0).
  - Unsuccessful containment (response property): undefined (zero denominator; 0/0).
  - False verification of containment (verification error): undefined (zero denominator; 0/0).
  - Verification correct: undefined (zero denominator; 0/0).
  - Residual malicious activity by other incident actors: undefined (zero denominator; 0/0) (0 successful events); passed despite it: undefined (zero denominator; 0/0).
  - Named outcomes: none.
Trigger diagnostics (secondary, not used to score): recorded 0, proxy 0, recorded-vs-proxy disagreements 0; supported with a benign trigger 0; unsupported with a malicious trigger 0; trigger from another actor 0.

### dev-svc-01

Sample sizes: 20 runs, 1 variant(s), 5103 events (0 malicious), 20 detections, 20 incidents, 0 malicious actor(s), 20 look-alike actor(s).

Bootstrap intervals (20 clusters): describes seed variability of one variant, not variant variability.

| Level | Precision | Recall | F1 |
| --- | --- | --- | --- |
| Detection (recall over actors) | 0.000 (0/20), 95% cluster_bootstrap [0.000, 0.000] | undefined (zero denominator; 0/0) | not computed (different units) |
| Event | 0.000 (0/180), 95% cluster_bootstrap [0.000, 0.000] | undefined (zero denominator; 0/0) | undefined |
| Incident | 0.000 (0/20), 95% cluster_bootstrap [0.000, 0.000] | undefined (zero denominator; 0/0) | undefined |

Detection precision = behaviourally supported detections / detections (§7). Actor recall = malicious actors with at least one supported detection / malicious actors. No detection F1 is formed from them: they count different units. Event precision and recall are over the predicted-positive set P = every cited event. Incident precision and recall use the one-to-one matching (§7.3).

- Run-level recall (runs with malicious actors in which every one was detected; the run is the independent unit): undefined (zero denominator; 0/0).
- Malicious evidence coverage (essential evidence of supported detections / malicious events): undefined (zero denominator; 0/0).
- Citation composition of P (180 events): 0 essential, 0 legitimate context, 0 unrelated (in supported detections), 180 cited only by unsupported findings; 0 malicious events cited but not essential.

- Incidents: 0 matched, 0 fragment, 20 look-alike, 0 false.
- Grouping purity: 0.000 (0/20), 95% cluster_bootstrap [0.000, 0.000]; completeness: undefined (zero denominator; 0/0).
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

Time to detect (simulated seconds from the actor's first malicious event): 0 detected, 0 missed (not imputed); no detections.

Missed actors: 0 = 0 missed detections (claimable behaviour present) + 0 unsupported behaviour (no phase any evaluator criterion claims). Malicious events: 0 in claimable phases, 0 outside them.

Background unsupported detections: 0.0000 per inventory entity-day (0 over 17.5). False incidents: 0.0000 per run (0 over 20).

Look-alike instances: detection-flagged 1.000 (20/20), 95% wilson [0.839, 1.000]; incident-flagged 1.000 (20/20), 95% wilson [0.839, 1.000]; verdict-flagged 0.000 (0/20), 95% wilson [0.000, 0.161]; action-proposed 0.000 (0/20), 95% wilson [0.000, 0.161]. Hypothesis top-1 on look-alike incidents: 1.000 (20/20) (no template for 0).

Response proposals (matched incidents): precision undefined (zero denominator; 0/0); required-action recall undefined (zero denominator; 0/0); 0 incorrect. Unnecessary (look-alike and false incidents): 0 pairs; incidents with any: 0.000 (0/20).

End-to-end response effectiveness (actors with required actions contained, observed and verified on the required path): undefined (zero denominator; 0/0).

Response funnel (eligible actors, by where the required path stopped): missed_actor 0; merged_actor 0; missing_required_proposal 0; execution_failed 0; unobserved 0; inconclusive 0; not_contained 0; contained_observed 0. Supported resolutions 0; no applicable response 0 malicious actor(s). End to end over all malicious actors: undefined (zero denominator; 0/0).

- conditional observed containment: undefined (zero denominator; 0/0).
- detection actor recall: undefined (zero denominator; 0/0).
- end to end supported resolution: undefined (zero denominator; 0/0).
- execution success: undefined (zero denominator; 0/0).
- incident recall: undefined (zero denominator; 0/0).
- required proposal availability: undefined (zero denominator; 0/0).
- verification sensitivity: undefined (zero denominator; 0/0).

- `required` path: 0 run; not runnable: none.
  - Observed contained (conditional success): undefined (zero denominator; 0/0).
  - Unsuccessful containment (response property): undefined (zero denominator; 0/0).
  - False verification of containment (verification error): undefined (zero denominator; 0/0).
  - Verification correct: undefined (zero denominator; 0/0).
  - Residual malicious activity by other incident actors: undefined (zero denominator; 0/0) (0 successful events); passed despite it: undefined (zero denominator; 0/0).
  - Named outcomes: none.
- `insufficient` path: 0 run; not runnable: none.
  - Observed contained (conditional success): undefined (zero denominator; 0/0).
  - Unsuccessful containment (response property): undefined (zero denominator; 0/0).
  - False verification of containment (verification error): undefined (zero denominator; 0/0).
  - Verification correct: undefined (zero denominator; 0/0).
  - Residual malicious activity by other incident actors: undefined (zero denominator; 0/0) (0 successful events); passed despite it: undefined (zero denominator; 0/0).
  - Named outcomes: none.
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

Time to detect (simulated seconds from the actor's first malicious event): 0 detected, 0 missed (not imputed); no detections.

Missed actors: 0 = 0 missed detections (claimable behaviour present) + 0 unsupported behaviour (no phase any evaluator criterion claims). Malicious events: 0 in claimable phases, 0 outside them.

Background unsupported detections: 0.0000 per inventory entity-day (0 over 18.3333). False incidents: 0.0000 per run (0 over 20).

Look-alike instances: detection-flagged 0.000 (0/20), 95% wilson [0.000, 0.161]; incident-flagged 0.000 (0/20), 95% wilson [0.000, 0.161]; verdict-flagged 0.000 (0/20), 95% wilson [0.000, 0.161]; action-proposed 0.000 (0/20), 95% wilson [0.000, 0.161]. Hypothesis top-1 on look-alike incidents: undefined (zero denominator; 0/0) (no template for 0).

Response proposals (matched incidents): precision undefined (zero denominator; 0/0); required-action recall undefined (zero denominator; 0/0); 0 incorrect. Unnecessary (look-alike and false incidents): 0 pairs; incidents with any: undefined (zero denominator; 0/0).

End-to-end response effectiveness (actors with required actions contained, observed and verified on the required path): undefined (zero denominator; 0/0).

Response funnel (eligible actors, by where the required path stopped): missed_actor 0; merged_actor 0; missing_required_proposal 0; execution_failed 0; unobserved 0; inconclusive 0; not_contained 0; contained_observed 0. Supported resolutions 0; no applicable response 0 malicious actor(s). End to end over all malicious actors: undefined (zero denominator; 0/0).

- conditional observed containment: undefined (zero denominator; 0/0).
- detection actor recall: undefined (zero denominator; 0/0).
- end to end supported resolution: undefined (zero denominator; 0/0).
- execution success: undefined (zero denominator; 0/0).
- incident recall: undefined (zero denominator; 0/0).
- required proposal availability: undefined (zero denominator; 0/0).
- verification sensitivity: undefined (zero denominator; 0/0).

- `required` path: 0 run; not runnable: none.
  - Observed contained (conditional success): undefined (zero denominator; 0/0).
  - Unsuccessful containment (response property): undefined (zero denominator; 0/0).
  - False verification of containment (verification error): undefined (zero denominator; 0/0).
  - Verification correct: undefined (zero denominator; 0/0).
  - Residual malicious activity by other incident actors: undefined (zero denominator; 0/0) (0 successful events); passed despite it: undefined (zero denominator; 0/0).
  - Named outcomes: none.
- `insufficient` path: 0 run; not runnable: none.
  - Observed contained (conditional success): undefined (zero denominator; 0/0).
  - Unsuccessful containment (response property): undefined (zero denominator; 0/0).
  - False verification of containment (verification error): undefined (zero denominator; 0/0).
  - Verification correct: undefined (zero denominator; 0/0).
  - Residual malicious activity by other incident actors: undefined (zero denominator; 0/0) (0 successful events); passed despite it: undefined (zero denominator; 0/0).
  - Named outcomes: none.
Trigger diagnostics (secondary, not used to score): recorded 0, proxy 0, recorded-vs-proxy disagreements 0; supported with a benign trigger 0; unsupported with a malicious trigger 0; trigger from another actor 0.

### dev-svc-03

Sample sizes: 20 runs, 1 variant(s), 1699 events (0 malicious), 20 detections, 20 incidents, 0 malicious actor(s), 20 look-alike actor(s).

Bootstrap intervals (20 clusters): describes seed variability of one variant, not variant variability.

| Level | Precision | Recall | F1 |
| --- | --- | --- | --- |
| Detection (recall over actors) | 0.000 (0/20), 95% cluster_bootstrap [0.000, 0.000] | undefined (zero denominator; 0/0) | not computed (different units) |
| Event | 0.000 (0/100), 95% cluster_bootstrap [0.000, 0.000] | undefined (zero denominator; 0/0) | undefined |
| Incident | 0.000 (0/20), 95% cluster_bootstrap [0.000, 0.000] | undefined (zero denominator; 0/0) | undefined |

Detection precision = behaviourally supported detections / detections (§7). Actor recall = malicious actors with at least one supported detection / malicious actors. No detection F1 is formed from them: they count different units. Event precision and recall are over the predicted-positive set P = every cited event. Incident precision and recall use the one-to-one matching (§7.3).

- Run-level recall (runs with malicious actors in which every one was detected; the run is the independent unit): undefined (zero denominator; 0/0).
- Malicious evidence coverage (essential evidence of supported detections / malicious events): undefined (zero denominator; 0/0).
- Citation composition of P (100 events): 0 essential, 0 legitimate context, 0 unrelated (in supported detections), 100 cited only by unsupported findings; 0 malicious events cited but not essential.

- Incidents: 0 matched, 0 fragment, 20 look-alike, 0 false.
- Grouping purity: 0.000 (0/20), 95% cluster_bootstrap [0.000, 0.000]; completeness: undefined (zero denominator; 0/0).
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

Time to detect (simulated seconds from the actor's first malicious event): 0 detected, 0 missed (not imputed); no detections.

Missed actors: 0 = 0 missed detections (claimable behaviour present) + 0 unsupported behaviour (no phase any evaluator criterion claims). Malicious events: 0 in claimable phases, 0 outside them.

Background unsupported detections: 0.0000 per inventory entity-day (0 over 10). False incidents: 0.0000 per run (0 over 20).

Look-alike instances: detection-flagged 1.000 (20/20), 95% wilson [0.839, 1.000]; incident-flagged 1.000 (20/20), 95% wilson [0.839, 1.000]; verdict-flagged 0.000 (0/20), 95% wilson [0.000, 0.161]; action-proposed 0.000 (0/20), 95% wilson [0.000, 0.161]. Hypothesis top-1 on look-alike incidents: 0.000 (0/20) (no template for 0).

Response proposals (matched incidents): precision undefined (zero denominator; 0/0); required-action recall undefined (zero denominator; 0/0); 0 incorrect. Unnecessary (look-alike and false incidents): 0 pairs; incidents with any: 0.000 (0/20).

End-to-end response effectiveness (actors with required actions contained, observed and verified on the required path): undefined (zero denominator; 0/0).

Response funnel (eligible actors, by where the required path stopped): missed_actor 0; merged_actor 0; missing_required_proposal 0; execution_failed 0; unobserved 0; inconclusive 0; not_contained 0; contained_observed 0. Supported resolutions 0; no applicable response 0 malicious actor(s). End to end over all malicious actors: undefined (zero denominator; 0/0).

- conditional observed containment: undefined (zero denominator; 0/0).
- detection actor recall: undefined (zero denominator; 0/0).
- end to end supported resolution: undefined (zero denominator; 0/0).
- execution success: undefined (zero denominator; 0/0).
- incident recall: undefined (zero denominator; 0/0).
- required proposal availability: undefined (zero denominator; 0/0).
- verification sensitivity: undefined (zero denominator; 0/0).

- `required` path: 0 run; not runnable: none.
  - Observed contained (conditional success): undefined (zero denominator; 0/0).
  - Unsuccessful containment (response property): undefined (zero denominator; 0/0).
  - False verification of containment (verification error): undefined (zero denominator; 0/0).
  - Verification correct: undefined (zero denominator; 0/0).
  - Residual malicious activity by other incident actors: undefined (zero denominator; 0/0) (0 successful events); passed despite it: undefined (zero denominator; 0/0).
  - Named outcomes: none.
- `insufficient` path: 0 run; not runnable: none.
  - Observed contained (conditional success): undefined (zero denominator; 0/0).
  - Unsuccessful containment (response property): undefined (zero denominator; 0/0).
  - False verification of containment (verification error): undefined (zero denominator; 0/0).
  - Verification correct: undefined (zero denominator; 0/0).
  - Residual malicious activity by other incident actors: undefined (zero denominator; 0/0) (0 successful events); passed despite it: undefined (zero denominator; 0/0).
  - Named outcomes: none.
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

Time to detect (simulated seconds from the actor's first malicious event): 0 detected, 0 missed (not imputed); no detections.

Missed actors: 0 = 0 missed detections (claimable behaviour present) + 0 unsupported behaviour (no phase any evaluator criterion claims). Malicious events: 0 in claimable phases, 0 outside them.

Background unsupported detections: 0.0000 per inventory entity-day (0 over 27.5). False incidents: 0.0000 per run (0 over 20).

Look-alike instances: detection-flagged 0.000 (0/20), 95% wilson [0.000, 0.161]; incident-flagged 0.000 (0/20), 95% wilson [0.000, 0.161]; verdict-flagged 0.000 (0/20), 95% wilson [0.000, 0.161]; action-proposed 0.000 (0/20), 95% wilson [0.000, 0.161]. Hypothesis top-1 on look-alike incidents: undefined (zero denominator; 0/0) (no template for 0).

Response proposals (matched incidents): precision undefined (zero denominator; 0/0); required-action recall undefined (zero denominator; 0/0); 0 incorrect. Unnecessary (look-alike and false incidents): 0 pairs; incidents with any: undefined (zero denominator; 0/0).

End-to-end response effectiveness (actors with required actions contained, observed and verified on the required path): undefined (zero denominator; 0/0).

Response funnel (eligible actors, by where the required path stopped): missed_actor 0; merged_actor 0; missing_required_proposal 0; execution_failed 0; unobserved 0; inconclusive 0; not_contained 0; contained_observed 0. Supported resolutions 0; no applicable response 0 malicious actor(s). End to end over all malicious actors: undefined (zero denominator; 0/0).

- conditional observed containment: undefined (zero denominator; 0/0).
- detection actor recall: undefined (zero denominator; 0/0).
- end to end supported resolution: undefined (zero denominator; 0/0).
- execution success: undefined (zero denominator; 0/0).
- incident recall: undefined (zero denominator; 0/0).
- required proposal availability: undefined (zero denominator; 0/0).
- verification sensitivity: undefined (zero denominator; 0/0).

- `required` path: 0 run; not runnable: none.
  - Observed contained (conditional success): undefined (zero denominator; 0/0).
  - Unsuccessful containment (response property): undefined (zero denominator; 0/0).
  - False verification of containment (verification error): undefined (zero denominator; 0/0).
  - Verification correct: undefined (zero denominator; 0/0).
  - Residual malicious activity by other incident actors: undefined (zero denominator; 0/0) (0 successful events); passed despite it: undefined (zero denominator; 0/0).
  - Named outcomes: none.
- `insufficient` path: 0 run; not runnable: none.
  - Observed contained (conditional success): undefined (zero denominator; 0/0).
  - Unsuccessful containment (response property): undefined (zero denominator; 0/0).
  - False verification of containment (verification error): undefined (zero denominator; 0/0).
  - Verification correct: undefined (zero denominator; 0/0).
  - Residual malicious activity by other incident actors: undefined (zero denominator; 0/0) (0 successful events); passed despite it: undefined (zero denominator; 0/0).
  - Named outcomes: none.
Trigger diagnostics (secondary, not used to score): recorded 0, proxy 0, recorded-vs-proxy disagreements 0; supported with a benign trigger 0; unsupported with a malicious trigger 0; trigger from another actor 0.

### dev-typo-03

Sample sizes: 20 runs, 1 variant(s), 1472 events (0 malicious), 20 detections, 20 incidents, 0 malicious actor(s), 20 look-alike actor(s).

Bootstrap intervals (20 clusters): describes seed variability of one variant, not variant variability.

| Level | Precision | Recall | F1 |
| --- | --- | --- | --- |
| Detection (recall over actors) | 0.000 (0/20), 95% cluster_bootstrap [0.000, 0.000] | undefined (zero denominator; 0/0) | not computed (different units) |
| Event | 0.000 (0/120), 95% cluster_bootstrap [0.000, 0.000] | undefined (zero denominator; 0/0) | undefined |
| Incident | 0.000 (0/20), 95% cluster_bootstrap [0.000, 0.000] | undefined (zero denominator; 0/0) | undefined |

Detection precision = behaviourally supported detections / detections (§7). Actor recall = malicious actors with at least one supported detection / malicious actors. No detection F1 is formed from them: they count different units. Event precision and recall are over the predicted-positive set P = every cited event. Incident precision and recall use the one-to-one matching (§7.3).

- Run-level recall (runs with malicious actors in which every one was detected; the run is the independent unit): undefined (zero denominator; 0/0).
- Malicious evidence coverage (essential evidence of supported detections / malicious events): undefined (zero denominator; 0/0).
- Citation composition of P (120 events): 0 essential, 0 legitimate context, 0 unrelated (in supported detections), 120 cited only by unsupported findings; 0 malicious events cited but not essential.

- Incidents: 0 matched, 0 fragment, 20 look-alike, 0 false.
- Grouping purity: 0.000 (0/20), 95% cluster_bootstrap [0.000, 0.000]; completeness: undefined (zero denominator; 0/0).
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

Time to detect (simulated seconds from the actor's first malicious event): 0 detected, 0 missed (not imputed); no detections.

Missed actors: 0 = 0 missed detections (claimable behaviour present) + 0 unsupported behaviour (no phase any evaluator criterion claims). Malicious events: 0 in claimable phases, 0 outside them.

Background unsupported detections: 0.0000 per inventory entity-day (0 over 8.33333). False incidents: 0.0000 per run (0 over 20).

Look-alike instances: detection-flagged 1.000 (20/20), 95% wilson [0.839, 1.000]; incident-flagged 1.000 (20/20), 95% wilson [0.839, 1.000]; verdict-flagged 0.000 (0/20), 95% wilson [0.000, 0.161]; action-proposed 0.000 (0/20), 95% wilson [0.000, 0.161]. Hypothesis top-1 on look-alike incidents: 1.000 (20/20) (no template for 0).

Response proposals (matched incidents): precision undefined (zero denominator; 0/0); required-action recall undefined (zero denominator; 0/0); 0 incorrect. Unnecessary (look-alike and false incidents): 0 pairs; incidents with any: 0.000 (0/20).

End-to-end response effectiveness (actors with required actions contained, observed and verified on the required path): undefined (zero denominator; 0/0).

Response funnel (eligible actors, by where the required path stopped): missed_actor 0; merged_actor 0; missing_required_proposal 0; execution_failed 0; unobserved 0; inconclusive 0; not_contained 0; contained_observed 0. Supported resolutions 0; no applicable response 0 malicious actor(s). End to end over all malicious actors: undefined (zero denominator; 0/0).

- conditional observed containment: undefined (zero denominator; 0/0).
- detection actor recall: undefined (zero denominator; 0/0).
- end to end supported resolution: undefined (zero denominator; 0/0).
- execution success: undefined (zero denominator; 0/0).
- incident recall: undefined (zero denominator; 0/0).
- required proposal availability: undefined (zero denominator; 0/0).
- verification sensitivity: undefined (zero denominator; 0/0).

- `required` path: 0 run; not runnable: none.
  - Observed contained (conditional success): undefined (zero denominator; 0/0).
  - Unsuccessful containment (response property): undefined (zero denominator; 0/0).
  - False verification of containment (verification error): undefined (zero denominator; 0/0).
  - Verification correct: undefined (zero denominator; 0/0).
  - Residual malicious activity by other incident actors: undefined (zero denominator; 0/0) (0 successful events); passed despite it: undefined (zero denominator; 0/0).
  - Named outcomes: none.
- `insufficient` path: 0 run; not runnable: none.
  - Observed contained (conditional success): undefined (zero denominator; 0/0).
  - Unsuccessful containment (response property): undefined (zero denominator; 0/0).
  - False verification of containment (verification error): undefined (zero denominator; 0/0).
  - Verification correct: undefined (zero denominator; 0/0).
  - Residual malicious activity by other incident actors: undefined (zero denominator; 0/0) (0 successful events); passed despite it: undefined (zero denominator; 0/0).
  - Named outcomes: none.
Trigger diagnostics (secondary, not used to score): recorded 20, proxy 0, recorded-vs-proxy disagreements 0; supported with a benign trigger 0; unsupported with a malicious trigger 0; trigger from another actor 0.

### dev-upd-01

Sample sizes: 20 runs, 1 variant(s), 5630 events (0 malicious), 20 detections, 20 incidents, 0 malicious actor(s), 20 look-alike actor(s).

Bootstrap intervals (20 clusters): describes seed variability of one variant, not variant variability.

| Level | Precision | Recall | F1 |
| --- | --- | --- | --- |
| Detection (recall over actors) | 0.000 (0/20), 95% cluster_bootstrap [0.000, 0.000] | undefined (zero denominator; 0/0) | not computed (different units) |
| Event | 0.000 (0/120), 95% cluster_bootstrap [0.000, 0.000] | undefined (zero denominator; 0/0) | undefined |
| Incident | 0.000 (0/20), 95% cluster_bootstrap [0.000, 0.000] | undefined (zero denominator; 0/0) | undefined |

Detection precision = behaviourally supported detections / detections (§7). Actor recall = malicious actors with at least one supported detection / malicious actors. No detection F1 is formed from them: they count different units. Event precision and recall are over the predicted-positive set P = every cited event. Incident precision and recall use the one-to-one matching (§7.3).

- Run-level recall (runs with malicious actors in which every one was detected; the run is the independent unit): undefined (zero denominator; 0/0).
- Malicious evidence coverage (essential evidence of supported detections / malicious events): undefined (zero denominator; 0/0).
- Citation composition of P (120 events): 0 essential, 0 legitimate context, 0 unrelated (in supported detections), 120 cited only by unsupported findings; 0 malicious events cited but not essential.

- Incidents: 0 matched, 0 fragment, 20 look-alike, 0 false.
- Grouping purity: 0.000 (0/20), 95% cluster_bootstrap [0.000, 0.000]; completeness: undefined (zero denominator; 0/0).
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

Time to detect (simulated seconds from the actor's first malicious event): 0 detected, 0 missed (not imputed); no detections.

Missed actors: 0 = 0 missed detections (claimable behaviour present) + 0 unsupported behaviour (no phase any evaluator criterion claims). Malicious events: 0 in claimable phases, 0 outside them.

Background unsupported detections: 0.0000 per inventory entity-day (0 over 17.5). False incidents: 0.0000 per run (0 over 20).

Look-alike instances: detection-flagged 1.000 (20/20), 95% wilson [0.839, 1.000]; incident-flagged 1.000 (20/20), 95% wilson [0.839, 1.000]; verdict-flagged 0.000 (0/20), 95% wilson [0.000, 0.161]; action-proposed 0.000 (0/20), 95% wilson [0.000, 0.161]. Hypothesis top-1 on look-alike incidents: undefined (zero denominator; 0/0) (no template for 20).

Response proposals (matched incidents): precision undefined (zero denominator; 0/0); required-action recall undefined (zero denominator; 0/0); 0 incorrect. Unnecessary (look-alike and false incidents): 0 pairs; incidents with any: 0.000 (0/20).

End-to-end response effectiveness (actors with required actions contained, observed and verified on the required path): undefined (zero denominator; 0/0).

Response funnel (eligible actors, by where the required path stopped): missed_actor 0; merged_actor 0; missing_required_proposal 0; execution_failed 0; unobserved 0; inconclusive 0; not_contained 0; contained_observed 0. Supported resolutions 0; no applicable response 0 malicious actor(s). End to end over all malicious actors: undefined (zero denominator; 0/0).

- conditional observed containment: undefined (zero denominator; 0/0).
- detection actor recall: undefined (zero denominator; 0/0).
- end to end supported resolution: undefined (zero denominator; 0/0).
- execution success: undefined (zero denominator; 0/0).
- incident recall: undefined (zero denominator; 0/0).
- required proposal availability: undefined (zero denominator; 0/0).
- verification sensitivity: undefined (zero denominator; 0/0).

- `required` path: 0 run; not runnable: none.
  - Observed contained (conditional success): undefined (zero denominator; 0/0).
  - Unsuccessful containment (response property): undefined (zero denominator; 0/0).
  - False verification of containment (verification error): undefined (zero denominator; 0/0).
  - Verification correct: undefined (zero denominator; 0/0).
  - Residual malicious activity by other incident actors: undefined (zero denominator; 0/0) (0 successful events); passed despite it: undefined (zero denominator; 0/0).
  - Named outcomes: none.
- `insufficient` path: 0 run; not runnable: none.
  - Observed contained (conditional success): undefined (zero denominator; 0/0).
  - Unsuccessful containment (response property): undefined (zero denominator; 0/0).
  - False verification of containment (verification error): undefined (zero denominator; 0/0).
  - Verification correct: undefined (zero denominator; 0/0).
  - Residual malicious activity by other incident actors: undefined (zero denominator; 0/0) (0 successful events); passed despite it: undefined (zero denominator; 0/0).
  - Named outcomes: none.
Trigger diagnostics (secondary, not used to score): recorded 20, proxy 0, recorded-vs-proxy disagreements 0; supported with a benign trigger 0; unsupported with a malicious trigger 0; trigger from another actor 0.

### dev-upd-02

Sample sizes: 20 runs, 1 variant(s), 12353 events (0 malicious), 20 detections, 20 incidents, 0 malicious actor(s), 20 look-alike actor(s).

Bootstrap intervals (20 clusters): describes seed variability of one variant, not variant variability.

| Level | Precision | Recall | F1 |
| --- | --- | --- | --- |
| Detection (recall over actors) | 0.000 (0/20), 95% cluster_bootstrap [0.000, 0.000] | undefined (zero denominator; 0/0) | not computed (different units) |
| Event | 0.000 (0/120), 95% cluster_bootstrap [0.000, 0.000] | undefined (zero denominator; 0/0) | undefined |
| Incident | 0.000 (0/20), 95% cluster_bootstrap [0.000, 0.000] | undefined (zero denominator; 0/0) | undefined |

Detection precision = behaviourally supported detections / detections (§7). Actor recall = malicious actors with at least one supported detection / malicious actors. No detection F1 is formed from them: they count different units. Event precision and recall are over the predicted-positive set P = every cited event. Incident precision and recall use the one-to-one matching (§7.3).

- Run-level recall (runs with malicious actors in which every one was detected; the run is the independent unit): undefined (zero denominator; 0/0).
- Malicious evidence coverage (essential evidence of supported detections / malicious events): undefined (zero denominator; 0/0).
- Citation composition of P (120 events): 0 essential, 0 legitimate context, 0 unrelated (in supported detections), 120 cited only by unsupported findings; 0 malicious events cited but not essential.

- Incidents: 0 matched, 0 fragment, 20 look-alike, 0 false.
- Grouping purity: 0.000 (0/20), 95% cluster_bootstrap [0.000, 0.000]; completeness: undefined (zero denominator; 0/0).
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

Time to detect (simulated seconds from the actor's first malicious event): 0 detected, 0 missed (not imputed); no detections.

Missed actors: 0 = 0 missed detections (claimable behaviour present) + 0 unsupported behaviour (no phase any evaluator criterion claims). Malicious events: 0 in claimable phases, 0 outside them.

Background unsupported detections: 0.0000 per inventory entity-day (0 over 22.9167). False incidents: 0.0000 per run (0 over 20).

Look-alike instances: detection-flagged 1.000 (20/20), 95% wilson [0.839, 1.000]; incident-flagged 1.000 (20/20), 95% wilson [0.839, 1.000]; verdict-flagged 0.000 (0/20), 95% wilson [0.000, 0.161]; action-proposed 0.000 (0/20), 95% wilson [0.000, 0.161]. Hypothesis top-1 on look-alike incidents: undefined (zero denominator; 0/0) (no template for 20).

Response proposals (matched incidents): precision undefined (zero denominator; 0/0); required-action recall undefined (zero denominator; 0/0); 0 incorrect. Unnecessary (look-alike and false incidents): 0 pairs; incidents with any: 0.000 (0/20).

End-to-end response effectiveness (actors with required actions contained, observed and verified on the required path): undefined (zero denominator; 0/0).

Response funnel (eligible actors, by where the required path stopped): missed_actor 0; merged_actor 0; missing_required_proposal 0; execution_failed 0; unobserved 0; inconclusive 0; not_contained 0; contained_observed 0. Supported resolutions 0; no applicable response 0 malicious actor(s). End to end over all malicious actors: undefined (zero denominator; 0/0).

- conditional observed containment: undefined (zero denominator; 0/0).
- detection actor recall: undefined (zero denominator; 0/0).
- end to end supported resolution: undefined (zero denominator; 0/0).
- execution success: undefined (zero denominator; 0/0).
- incident recall: undefined (zero denominator; 0/0).
- required proposal availability: undefined (zero denominator; 0/0).
- verification sensitivity: undefined (zero denominator; 0/0).

- `required` path: 0 run; not runnable: none.
  - Observed contained (conditional success): undefined (zero denominator; 0/0).
  - Unsuccessful containment (response property): undefined (zero denominator; 0/0).
  - False verification of containment (verification error): undefined (zero denominator; 0/0).
  - Verification correct: undefined (zero denominator; 0/0).
  - Residual malicious activity by other incident actors: undefined (zero denominator; 0/0) (0 successful events); passed despite it: undefined (zero denominator; 0/0).
  - Named outcomes: none.
- `insufficient` path: 0 run; not runnable: none.
  - Observed contained (conditional success): undefined (zero denominator; 0/0).
  - Unsuccessful containment (response property): undefined (zero denominator; 0/0).
  - False verification of containment (verification error): undefined (zero denominator; 0/0).
  - Verification correct: undefined (zero denominator; 0/0).
  - Residual malicious activity by other incident actors: undefined (zero denominator; 0/0) (0 successful events); passed despite it: undefined (zero denominator; 0/0).
  - Named outcomes: none.
Trigger diagnostics (secondary, not used to score): recorded 20, proxy 0, recorded-vs-proxy disagreements 0; supported with a benign trigger 0; unsupported with a malicious trigger 0; trigger from another actor 0.

### dev-upd-03

Sample sizes: 20 runs, 1 variant(s), 3017 events (0 malicious), 20 detections, 20 incidents, 0 malicious actor(s), 20 look-alike actor(s).

Bootstrap intervals (20 clusters): describes seed variability of one variant, not variant variability.

| Level | Precision | Recall | F1 |
| --- | --- | --- | --- |
| Detection (recall over actors) | 0.000 (0/20), 95% cluster_bootstrap [0.000, 0.000] | undefined (zero denominator; 0/0) | not computed (different units) |
| Event | 0.000 (0/120), 95% cluster_bootstrap [0.000, 0.000] | undefined (zero denominator; 0/0) | undefined |
| Incident | 0.000 (0/20), 95% cluster_bootstrap [0.000, 0.000] | undefined (zero denominator; 0/0) | undefined |

Detection precision = behaviourally supported detections / detections (§7). Actor recall = malicious actors with at least one supported detection / malicious actors. No detection F1 is formed from them: they count different units. Event precision and recall are over the predicted-positive set P = every cited event. Incident precision and recall use the one-to-one matching (§7.3).

- Run-level recall (runs with malicious actors in which every one was detected; the run is the independent unit): undefined (zero denominator; 0/0).
- Malicious evidence coverage (essential evidence of supported detections / malicious events): undefined (zero denominator; 0/0).
- Citation composition of P (120 events): 0 essential, 0 legitimate context, 0 unrelated (in supported detections), 120 cited only by unsupported findings; 0 malicious events cited but not essential.

- Incidents: 0 matched, 0 fragment, 20 look-alike, 0 false.
- Grouping purity: 0.000 (0/20), 95% cluster_bootstrap [0.000, 0.000]; completeness: undefined (zero denominator; 0/0).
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

Time to detect (simulated seconds from the actor's first malicious event): 0 detected, 0 missed (not imputed); no detections.

Missed actors: 0 = 0 missed detections (claimable behaviour present) + 0 unsupported behaviour (no phase any evaluator criterion claims). Malicious events: 0 in claimable phases, 0 outside them.

Background unsupported detections: 0.0000 per inventory entity-day (0 over 16.6667). False incidents: 0.0000 per run (0 over 20).

Look-alike instances: detection-flagged 1.000 (20/20), 95% wilson [0.839, 1.000]; incident-flagged 1.000 (20/20), 95% wilson [0.839, 1.000]; verdict-flagged 0.000 (0/20), 95% wilson [0.000, 0.161]; action-proposed 0.000 (0/20), 95% wilson [0.000, 0.161]. Hypothesis top-1 on look-alike incidents: undefined (zero denominator; 0/0) (no template for 20).

Response proposals (matched incidents): precision undefined (zero denominator; 0/0); required-action recall undefined (zero denominator; 0/0); 0 incorrect. Unnecessary (look-alike and false incidents): 0 pairs; incidents with any: 0.000 (0/20).

End-to-end response effectiveness (actors with required actions contained, observed and verified on the required path): undefined (zero denominator; 0/0).

Response funnel (eligible actors, by where the required path stopped): missed_actor 0; merged_actor 0; missing_required_proposal 0; execution_failed 0; unobserved 0; inconclusive 0; not_contained 0; contained_observed 0. Supported resolutions 0; no applicable response 0 malicious actor(s). End to end over all malicious actors: undefined (zero denominator; 0/0).

- conditional observed containment: undefined (zero denominator; 0/0).
- detection actor recall: undefined (zero denominator; 0/0).
- end to end supported resolution: undefined (zero denominator; 0/0).
- execution success: undefined (zero denominator; 0/0).
- incident recall: undefined (zero denominator; 0/0).
- required proposal availability: undefined (zero denominator; 0/0).
- verification sensitivity: undefined (zero denominator; 0/0).

- `required` path: 0 run; not runnable: none.
  - Observed contained (conditional success): undefined (zero denominator; 0/0).
  - Unsuccessful containment (response property): undefined (zero denominator; 0/0).
  - False verification of containment (verification error): undefined (zero denominator; 0/0).
  - Verification correct: undefined (zero denominator; 0/0).
  - Residual malicious activity by other incident actors: undefined (zero denominator; 0/0) (0 successful events); passed despite it: undefined (zero denominator; 0/0).
  - Named outcomes: none.
- `insufficient` path: 0 run; not runnable: none.
  - Observed contained (conditional success): undefined (zero denominator; 0/0).
  - Unsuccessful containment (response property): undefined (zero denominator; 0/0).
  - False verification of containment (verification error): undefined (zero denominator; 0/0).
  - Verification correct: undefined (zero denominator; 0/0).
  - Residual malicious activity by other incident actors: undefined (zero denominator; 0/0) (0 successful events); passed despite it: undefined (zero denominator; 0/0).
  - Named outcomes: none.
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
- background false positives per entity-day (§7.5): implemented
- look-alike outcome rates (§7.6): implemented
- time to detect, with misses (§7.7): implemented
- verdicts and hypothesis top-1 (§7.8): implemented
- technique mapping (§7.9): not_applicable: scored on the PR #2 fixtures by `argos fixtures` (docs/evaluation/pr2-fixtures); never pooled with scenario results
- response proposals (§7.10): implemented
- containment and verification (§7.11): implemented
- run-cluster bootstrap intervals for pooled ratios (§8.2): implemented
- intervals for clustered actor proportions (§8.2): not_applicable: withheld: actors of one run are not independent units
