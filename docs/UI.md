# Argos interface

## API boundaries

The log-analysis example in the design shows a separate verdict badge. The existing
`/analyze` contract supplies verdicts inside `triage_summary`, potentially for several incidents.
The UI renders that summary directly. It does not parse prose or infer a verdict from risk.
The investigation workspace uses the structured incident verdict. The incident index searches
titles and IDs because the summary endpoint does not supply entity keys.

The incident detail lists events cited by verification, but the incident graph
(`/api/incidents/{id}/graph`) projects only the incident's own event IDs. For seed 7 after both
verifications, the detail holds 33 events and the graph 21. Verification evidence therefore has no
entity edges and cannot be placed on a ledger lifeline. The ledger states how many events this
affects and points to List and Response, which show them. The UI does not infer the missing edges
from event fields. Closing the gap needs the graph projection to include verification events, which
is a backend change outside this phase.

## Consistent views and late commands

The workspace (`frontend/src/investigation/useWorkspace.ts`) reads the simulation, incident list,
audit trail, incident detail and graph as separate requests. Two sets of invariants keep the
screen honest.

### Snapshot consistency

One load attempt reads, in order:

1. the simulation;
2. the audit trail;
3. the simulation again, the list, the detail and the graph, in parallel;
4. the audit trail again;
5. the simulation again.

An attempt is published only if all of these hold:

- **Generation:** the first and last simulation reads, the simulation read in step 3, the detail
  and the graph all carry one generation. Generation IDs are never reused, so this rules out a
  replacement during the attempt. Otherwise the view reports that the simulation was replaced,
  as before.
- **No change:** the highest audit sequence is the same in steps 2 and 4. Every investigation
  command, and every change to the simulation's clock, event count or incidents, appends an
  audit record while holding the server lock. Reads append nothing, and each generation starts a
  new sequence. `backend/tests/phase1/test_audit_watermark.py` pins this contract without
  changing it. Everything read between steps 2 and 4, including the published simulation clock,
  therefore describes one state.
- **Agreement:** the list matches the simulation's incident IDs; the list, detail and graph
  report one investigation state; the graph's proposed actions match the detail's action IDs and
  statuses; and the detail's audit records match the trail.

A failed check retries, up to three attempts. If another client keeps changing the investigation,
the view says so and offers **Try again**. It never shows mixed data.

### Request ownership

- **Newest request wins:** every load, and every simulation start, takes a new request token.
  Only the newest token may publish data or change the page's state. A navigation, refresh,
  retry or reconciling load supersedes older loads.
- **A command belongs to a view:** an approval, rejection, proposal or verification belongs to the
  incident in the route and the generation on screen when it was sent. It is live only while
  both still match. Starting a simulation ends every view. Leaving an incident, including for
  the landing page, and returning to the same generation makes its commands live again.
- **Ownership lasts for the document:** `App` owns the workspace above the switch between the
  landing page and the workspace. Request tokens, the displayed view and waiting commands survive
  landing-page navigation. On the landing page nothing loads and no incident is routed, so no
  command is live. Returning shows the last snapshot while the route's own load runs.
- **Completion never supersedes:** a live command's success, or a refusal because its simulation
  was replaced, requests reconciliation rather than starting a load directly:
  - With nothing loading, it reloads its own view, expecting its own generation. If that
    generation was replaced meanwhile, the view reports it.
  - With a load in flight, it waits for that load. Afterwards it reloads only if that load began
    before the completion and still shows the command's incident and generation. A newer
    generation on screen, or a newer load, makes the completion obsolete.
- **Obsolete completions do nothing:** no load, no message and no token.
- **Busy until settled:** the command's buttons stay busy until the reconciling load finishes.

### Limitations

- **Request cost:** each attempt makes eight requests: three simulation reads, two audit reads,
  the list, the detail and the graph. Each load also reads the scenario list once.
- **The audit contract:** a future backend command that changes an investigation or the
  simulation's metadata without writing an audit record would escape the change check. The
  backend tests above are the guard.
- **Refused for other reasons:** a command refused for another reason shows its error message
  but does not reload. Use **Refresh**.
- **Full page reloads:** a command still in flight when the browser document is reloaded is not
  reconciled. The new document loads whatever the backend holds at that moment; use **Refresh**
  if the command lands later.
- **Changes after publication:** the view is coherent when published. Later changes by other
  clients appear on the next refresh or command. Nothing polls.

All decisions affect the simulator only. An approver name is self-declared. One simulation is
shared by the process. Every decision, verification and proposal carries its original generation.

## Investigating a simulation

The [landing page](../screenshots/ui/landing-1440.png) uses a prerecorded
`brute_force_c2` example with seed 7, marked "Prerecorded simulation · not live". Its static recording and preview are independent
of the active simulation. Newsreader, IBM Plex Sans and IBM Plex Mono ship with the build.

Use **Launch workspace** to reach [Incidents](../screenshots/ui/incidents-1440.png).
Open **Simulation** to start a run. The workspace uses hash routes so browser history
works on a static host. **Audit** shows the current run's records. The incident's own
Audit tab scopes the records to that investigation. **Log analysis** is separate.
Leave the optional provider disabled for deterministic local analysis.

In [Investigation](../screenshots/ui/ledger-1440.png), choose an event or a hypothesis
citation. Tab and Enter work on event buttons. Move between citations in the inspector,
review the original line, relationships or JSON, and press Escape to dismiss.
Network provides the React Flow view. Enter or Space on a focused node acts like a click. List offers searchable events without relying on
spatial navigation, including events without entity edges.

Selecting evidence dims events and detection brackets that do not cite it, and highlights
the hypothesis checks that do. Bracket labels are the backend detection titles, with the rule score.
The response column lists every action that targets an entity, newest first, so a rejected or
reopened proposal stays visible beside its replacement.

The ledger uses graph edges for entity lanes and detection event IDs for brackets.
Spacing compresses long gaps. Use timestamps for elapsed time. Consecutive repeats
with matching event fields and detector citations can share a column. The ledger
renders up to 36 groups per page. List and Timeline show 40 rows per page and Audit
shows 50. These limits apply to rendering. The API still sends the full incident and
React Flow uses the full graph.

## Compact layouts and response

At [1280 × 800](../screenshots/ui/inspector-1280.png), the inspector scrolls independently
within the viewport. When the inspector opens, the hypotheses panel folds to a rail only if the
evidence view would otherwise drop below its minimum width. The check uses measured widths, not
the window size, so short MacBook Air windows ([1440 × 760](../screenshots/ui/inspector-1440x760.png),
[1280 × 720](../screenshots/ui/inspector-1280x720.png)) keep the whole ledger, including the response
column, beside the inspector. The rail shows how many hypothesis checks cite the selected event.
Choosing to show or hide the panel overrides the automatic fold. On phones, switch between [hypotheses](../screenshots/ui/hypotheses-390.png)
and the [vertical ledger](../screenshots/ui/ledger-390.png). Evidence opens in a
[dialog](../screenshots/ui/inspector-390.png) with one close control.

Open Response to [review a decision](../screenshots/ui/approval-1280.png).
[Rejecting a proposal](../screenshots/ui/decision-390.png) preserves the decision.
Reconsideration creates a separate proposal requiring its own approval. Verify after
execution. A failed check reopens the incident. Even after [resolution](../screenshots/ui/resolution-1280.png),
an individual action can remain unverified if its effect was never observed.
If another client replaces the simulation, refresh and review the new run before deciding.

## Reproducing the screenshots

Follow the [browser test instructions](../README.md) with a dedicated local API.
The tests replace the active simulation. Run the browser command from `frontend/`
with `ARGOS_E2E_SHOTS=../screenshots/ui npm run e2e` to save the viewport sizes
(1440, 1280 and 390 wide, plus the 1440 × 760 and 1280 × 720 MacBook Air windows).
Set `ARGOS_E2E_ONLY` to a pattern to run only matching scenarios.
The pagination test expands a captured event in the browser only. It measures
rendering bounds and does not represent simulator output or detector accuracy.
