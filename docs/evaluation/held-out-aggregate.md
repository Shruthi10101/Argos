# Gate C held-out baseline and deterministic reproduction

Argos detected **331 of 480 malicious actors (69.0%)** and matched 271 to distinct
incidents (56.5%). Of the 360 actors with an applicable simulated response, 156
reached observed containment and passed verification (43.3%).

The first evaluation used independently authored synthetic scenarios. A single
post-exposure replay reproduced every scored result, including per-variant
counts and uncertainty intervals. Both runs cover the same 600 simulation
units. The replay adds no independent observations.

## Comparison with development

Each split contains 30 variants across 10 families, with 20 seeds per variant.
The held-out split contains 182,964 events, including 22,598 malicious events.
It has more malicious actors (480 versus 360) and more benign look-alikes
(680 versus 340). Differences reflect the populations as well as the
behaviours exercised. These are synthetic measurements and do not establish
real-world effectiveness.

| Metric | [Development](development/report.md) | First held-out baseline |
| --- | ---: | ---: |
| Behaviourally supported detections | 663/876 (75.7%) | 721/1,221 (59.0%) |
| Malicious actors detected | 277/360 (76.9%) | 331/480 (69.0%) |
| Malicious runs with every attacker detected | 217/300 (72.3%) | 191/300 (63.7%) |
| Event precision | 4,258/5,576 (76.4%) | 3,211/6,207 (51.7%) |
| Event recall | 4,258/15,144 (28.1%) | 3,211/22,598 (14.2%) |
| Incident precision | 254/446 (57.0%) | 271/530 (51.1%) |
| Incident recall | 254/360 (70.6%) | 271/480 (56.5%) |
| Grouping purity | 593/876 (67.7%) | 623/1,221 (51.0%) |
| Top-ranked hypothesis correct on applicable matched incidents | 140/160 (87.5%) | 176/180 (97.8%) |
| Benign look-alikes associated with a malicious verdict | 1/340 (0.3%) | 78/680 (11.5%) |
| Supported resolution among response-eligible actors | 138/280 (49.3%) | 156/360 (43.3%) |
| Supported resolution among all malicious actors | 138/360 (38.3%) | 156/480 (32.5%) |

Detection precision counts findings. Actor recall counts distinct malicious
actor instances. They cannot be combined into a detection F1. Held-out event
F1 was 0.223 and incident F1 was 0.537.

The 95% bootstrap intervals were 58.5–59.6% for detection precision and
49.9–52.2% for incident precision. The bootstrap resampled 20 seed clusters
2,000 times, keeping runs that share a seed together. The intervals describe
seed variability for these fixed variants. They do not quantify variation
across unfamiliar scenario libraries.

## Where investigations lost coverage

Of 149 missed actors, 120 exhibited behaviour outside current detector
coverage and 29 exhibited supported behaviour. A further 60 detected actors
were merged into other investigations, leaving 271 distinct matches.
The 530 incidents comprised those 271 matches, 256 look-alike incidents,
three false incidents and no fragments.

The hypothesis score excludes 91 matched incidents without an applicable
template. A benign actor can share an incident with a malicious actor.
The 78 look-alike verdict associations therefore do not count distinct
benign incidents or executed actions.

## Simulated response and verification

Of 360 eligible actors, 29 were missed, 60 were merged and 95 lacked a
required proposal. All 176 remaining required paths executed and showed
containment of the focal actor. Verification passed for 156. In the other
20 paths, a different malicious actor in the incident continued to succeed.
The verifier withheld resolution in all 20. This distinction matters when
interpreting actor-level verification failures.

On the separate insufficient-control paths, all 176 focal actors continued
malicious activity and verification rejected all 176 resolutions. At action
level, **85 of 352 controls** were marked verified without a relevant
malicious attempt. The remaining 267 were unverified. The [known release
defects](../ROADMAP.md) remain open, including those that did not recur here.

## Reproduction record

- Frozen implementation `efd95ebec9faf4ea905ee593b0ec70fdf27b4250`
- Result schema v8, Python 3.13.18, complete sealed seed set on both runs
- Dataset identity `a51a83f79332615346a370f751ee9d04497974f5abeb29a7605b0697b84e65f3`
- SHA-256 of the common result excluding provenance
  `3f5514b2b52679e2f5fb3a22ac9ec88254188abf66744002f63c656ca739a44b`

Following the [evaluation methodology](../EVALUATION.md), `argos compare`
validated both results and reported agreement apart from provenance.
The comparison digest uses the parsed JSON with only the top-level
`provenance` removed, serialized with Python's `json.dumps` using sorted keys,
compact separators and UTF-8. The private journal retains a separate digest
for each complete result, including provenance.

The library is exposed for model-selection purposes. Future runs on it are
post-exposure measurements. The inputs, labels, case-level outputs and
exposure records remain private. Independent replay requires authorized
access to those artifacts.
