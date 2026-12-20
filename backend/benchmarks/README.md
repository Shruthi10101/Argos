# Detection regression benchmark

Run from `backend/`:

```sh
python -m benchmarks.evaluate_detection --strict
python -m benchmarks.evaluate_detection --output detection-results.json
```

The corpus includes the three original sample incidents and 19 additional synthetic
scenarios, including mismatched user identities, reversed event order, unrelated
network events, benign device activity, and explicit alert types. Labels describe
expected **heuristic candidates** in this application, not independently confirmed
ATT&CK techniques. In particular, a port number or a failed login alone does not
establish that a technique was actually performed.

| Metric | Original mapper | Correlated mapper |
| --- | ---: | ---: |
| Exact matches | 13/22 | 22/22 |
| False-positive technique predictions | 9 | 0 |
| False-negative technique predictions | 0 | 0 |
| Micro precision | 69.0% | 100% |
| Micro recall | 100% | 100% |
| Micro F1 | 81.6% | 100% |

Metrics are measured locally on the same corpus. The additional cases were used
to develop the correlation rules; there is no independent holdout set. Do not
generalize these results to real SOC traffic or end-to-end AI accuracy. Latency
reported by the CLI is mapper-only and is sensitive to the machine and run.
The original mapper was the version on main before this change.

The evaluation uses per-case sets of candidate IDs. Precision, recall, and F1
aggregate technique predictions across all cases; exact match requires the
entire candidate set to match. The regression test makes future behavior
changes visible. No LLM calls, credentials, or external services are involved.

Current limitations: the mapper supports a narrow synthetic log format; account
correlation assumes chronological input and requires matching user and source
IP fields. It does not establish that a login actually involved compromise.
Future work should test independent, independently labeled log sets and evaluate
the LLM-generated recommendations separately.

## Processing throughput

```sh
python -m benchmarks.measure_throughput --iterations 250
```

The local reference run processed 90,000 generated events in 1,000 sequential
payloads across the four sizes, after warmup. The timing window measures
triage and candidate mapping only; it excludes HTTP, LLM calls, network,
storage, and generation of the workload.

| Events/payload | Runs | p50 (ms) | p95 (ms) | Events/sec |
| ---: | ---: | ---: | ---: | ---: |
| 10 | 250 | 0.0697 | 0.0980 | 133,844 |
| 50 | 250 | 0.2906 | 0.4568 | 152,692 |
| 100 | 250 | 0.5581 | 0.7738 | 167,739 |
| 200 | 250 | 1.1312 | 1.3804 | 169,089 |

Reference environment: Python 3.12.16, Linux x86-64. This is a local synthetic
CPU benchmark, not a production service capacity or distributed load test.
Rerun on the deployment host to obtain host-specific numbers.

## Live pipeline metrics (opt-in)

After installing the backend dependencies and configuring an OpenAI key:

```sh
python -m benchmarks.evaluate_pipeline --live --repetitions 3 --output live-metrics.json
```

This runs the original three synthetic fixtures through actual AI calls; it
makes potentially billable API requests. It records validation success, exact
candidate mapping, report completeness, successful-run p50/p95 latency, and
p95 for each stage. No log content, generated reports, or provider error text
is saved. Report completeness measures presence, not factual quality.

Live numbers have not yet been measured; the reference throughput results
above do not include LLM processing.
