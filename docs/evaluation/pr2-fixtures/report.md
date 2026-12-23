# Argos evaluation: PR #2 technique-mapping fixtures

> Synthetic timestamps make these cases parseable. They cannot validate temporal detection quality: spacing, ordering windows and periodicity in these cases are artefacts of the transformation.

> Labels are the technique sets PR #2 expected from the v1 keyword mapper's view of each text, unchanged. Techniques without a Phase 1 detector (e.g. T1003.008, T1005, T1052, T1041) and cases below Phase 1 thresholds are reported as misses, not removed.

- Source: `origin/upgrade/detection-benchmark@3fad28b87fcdcd31ea21630ce6f489c36b62c88c` (files copied byte for byte; hashes checked).
- System under test: argos_api.analyze.run_batch (Phase 1 batch pipeline); predicted set = union of technique_id over every technique candidate of each detection in a case.
- Transformation for the second input: `synthetic-timestamp-v1`.
- Result schema version 1.

Original and transformed inputs are reported separately and never pooled. An undefined ratio is undefined, not 0 (PR #2 reported 0.0).

| Input | Cases parsed | TP | FP | FN | Micro precision | Micro recall | Micro F1 | Exact match |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| original | 3/22 | 3 | 2 | 17 | 0.600 (3/5) | 0.150 (3/20) | 0.240 | 0.409 (9/22) |
| transformed | 22/22 | 4 | 2 | 16 | 0.667 (4/6) | 0.200 (4/20) | 0.308 | 0.455 (10/22) |

## Per case: original

| Case | Events parsed | Expected | Predicted | FP | FN | Exact |
| --- | --- | --- | --- | --- | --- | --- |
| original-brute-force | 6 | T1003.008, T1041, T1078, T1110 | T1071, T1078, T1110, T1571 | T1071, T1571 | T1003.008, T1041 | no |
| original-insider | 6 | T1005, T1052 | – | – | T1005, T1052 | no |
| original-beacon | 6 | T1071 | T1071 | – | – | yes |
| normal-login | 0 | – | – | – | – | yes |
| ssh-block | 0 | – | – | – | – | yes |
| different-accounts | 0 | T1110 | – | – | T1110 | no |
| different-sources | 0 | T1110 | – | – | T1110 | no |
| same-account-source | 0 | T1078, T1110 | – | – | T1078, T1110 | no |
| success-before-failure | 0 | T1110 | – | – | T1110 | no |
| missing-identity | 0 | T1110 | – | – | T1110 | no |
| unrelated-port | 0 | – | – | – | – | yes |
| long-port-prefix | 0 | – | – | – | – | yes |
| same-outbound-port | 0 | T1041 | – | – | T1041 | no |
| usb-mounted | 0 | – | – | – | – | yes |
| usb-transfer | 0 | T1052 | – | – | T1052 | no |
| usb-ejected | 0 | – | – | – | – | yes |
| beacon-hostname | 0 | – | – | – | – | yes |
| explicit-beacon-alert | 0 | T1071 | – | – | T1071 | no |
| clean-dns | 0 | – | – | – | – | yes |
| file-download | 0 | T1005 | – | – | T1005 | no |
| password-file | 0 | T1003.008 | – | – | T1003.008 | no |
| case-insensitive | 0 | T1078, T1110 | – | – | T1078, T1110 | no |

## Per case: transformed

| Case | Events parsed | Expected | Predicted | FP | FN | Exact |
| --- | --- | --- | --- | --- | --- | --- |
| original-brute-force | 6 | T1003.008, T1041, T1078, T1110 | T1071, T1078, T1110, T1571 | T1071, T1571 | T1003.008, T1041 | no |
| original-insider | 6 | T1005, T1052 | – | – | T1005, T1052 | no |
| original-beacon | 6 | T1071 | T1071 | – | – | yes |
| normal-login | 1 | – | – | – | – | yes |
| ssh-block | 1 | – | – | – | – | yes |
| different-accounts | 2 | T1110 | – | – | T1110 | no |
| different-sources | 2 | T1110 | – | – | T1110 | no |
| same-account-source | 2 | T1078, T1110 | – | – | T1078, T1110 | no |
| success-before-failure | 2 | T1110 | – | – | T1110 | no |
| missing-identity | 2 | T1110 | – | – | T1110 | no |
| unrelated-port | 2 | – | – | – | – | yes |
| long-port-prefix | 1 | – | – | – | – | yes |
| same-outbound-port | 1 | T1041 | – | – | T1041 | no |
| usb-mounted | 1 | – | – | – | – | yes |
| usb-transfer | 1 | T1052 | – | – | T1052 | no |
| usb-ejected | 1 | – | – | – | – | yes |
| beacon-hostname | 1 | – | – | – | – | yes |
| explicit-beacon-alert | 1 | T1071 | T1071 | – | – | yes |
| clean-dns | 1 | – | – | – | – | yes |
| file-download | 1 | T1005 | – | – | T1005 | no |
| password-file | 1 | T1003.008 | – | – | T1003.008 | no |
| case-insensitive | 2 | T1078, T1110 | – | – | T1078, T1110 | no |
