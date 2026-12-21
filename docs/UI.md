# Argos interface

## API boundaries

The log-analysis example in the design shows a separate verdict badge. The existing
`/analyze` contract supplies verdicts inside `triage_summary`, potentially for several incidents.
The UI renders that summary directly. It does not parse prose or infer a verdict from risk.
The investigation workspace uses the structured incident verdict. The incident index searches
titles and IDs because the summary endpoint does not supply entity keys.

All decisions affect the simulator only. An approver name is self-declared. One simulation is
shared by the process. Every decision, verification and proposal carries its original generation.
