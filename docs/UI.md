# Argos interface

## API boundaries

The log-analysis example in the design shows a separate verdict badge. The existing
`/analyze` contract supplies verdicts inside `triage_summary`, potentially for several incidents.
The UI renders that summary directly. It does not parse prose or infer a verdict from risk.
The investigation workspace uses the structured incident verdict. The incident index searches
titles and IDs because the summary endpoint does not supply entity keys.

All decisions affect the simulator only. An approver name is self-declared. One simulation is
shared by the process. Every decision, verification and proposal carries its original generation.

## Investigating a simulation

The [landing page](../screenshots/ui/landing-1440.png) uses a prerecorded
`brute_force_c2` example with seed 7. Its static recording and preview are independent
of the active simulation. Newsreader, IBM Plex Sans and IBM Plex Mono ship with the build.

Use **Launch workspace** to reach [Incidents](../screenshots/ui/incidents-1440.png).
Open **Simulation** to start a run. The workspace uses hash routes so browser history
works on a static host. **Audit** shows the current run's records. The incident's own
Audit tab scopes the records to that investigation. **Log analysis** is separate.
Leave the optional provider disabled for deterministic local analysis.

In [Investigation](../screenshots/ui/ledger-1440.png), choose an event or a hypothesis
citation. Tab and Enter work on event buttons. Move between citations in the inspector,
review the original line, relationships or JSON, and press Escape to dismiss.
Network provides the React Flow view. List offers searchable events without relying on
spatial navigation, including events without entity edges.

The ledger uses graph edges for entity lanes and detection event IDs for brackets.
Spacing compresses long gaps. Use timestamps for elapsed time. Consecutive repeats
with matching event fields and detector citations can share a column. The ledger
renders up to 36 groups per page. List and Timeline show 40 rows per page and Audit
shows 50. These limits apply to rendering. The API still sends the full incident and
React Flow uses the full graph.

## Compact layouts and response

At [1280 × 800](../screenshots/ui/inspector-1280.png), the inspector scrolls independently
within the viewport. The hypotheses panel can be collapsed to free space for the
ledger. On phones, switch between [hypotheses](../screenshots/ui/hypotheses-390.png)
and the [vertical ledger](../screenshots/ui/ledger-390.png). Evidence opens in a dialog.

Open Response to [review a decision](../screenshots/ui/approval-1280.png).
[Rejecting a proposal](../screenshots/ui/decision-390.png) preserves the decision.
Reconsideration creates a separate proposal requiring its own approval. Verify after
execution. A failed check reopens the incident. Even after [resolution](../screenshots/ui/resolution-1280.png),
an individual action can remain unverified if its effect was never observed.
If another client replaces the simulation, refresh and review the new run before deciding.

## Reproducing the screenshots

Follow the [browser test instructions](../README.md) with a dedicated local API.
The tests replace the active simulation. Run the browser command from `frontend/`
with `ARGOS_E2E_SHOTS=../screenshots/ui npm run e2e` to save the three viewport sizes.
The pagination test expands a captured event in the browser only. It measures
rendering bounds and does not represent simulator output or detector accuracy.
