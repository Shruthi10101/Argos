import { useState } from "react";
import { ArrowRight, CirclePlay } from "lucide-react";
import { shortId, type Schemas } from "../api/client";
import { clock, human, jump } from "./format";
import { Scores, State, type Sim, type Summary, type Detail } from "./shared";
export function Overview({
  sim,
  list,
  detail,
  select,
}: {
  sim: Sim;
  list: Summary[];
  detail?: Detail;
  select: (id: string) => void;
}) {
  const [filter, choose] = useState("All"),
    [q, search] = useState("");
  const groups: Record<string, Summary[]> = {
    All: list,
    "Needs decision": list.filter((i) => i.pending_actions > 0),
    Verifying: list.filter((i) => ["verifying", "executing"].includes(i.investigation_state)),
    Resolved: list.filter((i) => i.status === "resolved"),
    "Closed benign": list.filter((i) => i.status === "closed_benign"),
  };
  const rows = groups[filter].filter((i) =>
    (i.title + " " + i.incident_id).toLowerCase().includes(q.toLowerCase()),
  );
  const selected = rows.find((i) => i.incident_id === detail?.incident.incident_id);
  return (
    <section className="page">
      <div className="row">
        <div>
          <h1>Incidents</h1>
          <p>From the current simulation · {sim.title}</p>
        </div>
        <div className="tools">
          <input
            aria-label="Filter incidents"
            placeholder="Filter by title or ID"
            value={q}
            onChange={(e) => search(e.target.value)}
          />
          <a className="btn" href="#/simulation">
            <CirclePlay size={15} />
            New simulation
          </a>
        </div>
      </div>
      <div className="totals">
        {[
          [sim.event_count, "simulated events processed"],
          [list.reduce((n, i) => n + i.detection_count, 0), "detections across incidents"],
          [list.length, list.length === 1 ? "incident" : "incidents"],
          [list.reduce((n, i) => n + i.pending_actions, 0), "proposed actions awaiting you"],
        ].map(([n, label]) => (
          <div key={label}>
            <b>{n}</b> {label}
          </div>
        ))}
      </div>
      <div className="tools filters">
        {Object.entries(groups).map(([k, v]) => (
          <button key={k} aria-pressed={k === filter} onClick={() => choose(k)}>
            {k} {v.length}
          </button>
        ))}
      </div>
      <div className="summary grid-title">
        <span>Incident</span>
        <span>Verdict</span>
        <span>State</span>
        <span>Top score</span>
        <span>Evidence</span>
        <span>Last seen</span>
      </div>
      {rows.map((i) => (
        <button
          key={i.incident_id}
          className="summary"
          aria-pressed={selected === i}
          onClick={() =>
            matchMedia("(max-width:760px)").matches
              ? (location.hash = jump(i.incident_id))
              : select(i.incident_id)
          }
          onDoubleClick={() => (location.hash = jump(i.incident_id))}
        >
          <strong>{i.title}</strong>
          <State value={i.verdict ?? "undetermined"} />
          <span>{i.pending_actions ? i.pending_actions + " to decide" : human(i.investigation_state)}</span>
          <code>{i.top_score?.toFixed(2)}</code>
          <code>
            {i.detection_count} det · {i.event_count} events
          </code>
          <time>{clock(i.last_seen)}Z</time>
        </button>
      ))}
      {!rows.length && (
        <div className="center">
          <h2>No matching incidents</h2>
          <button
            onClick={() => {
              choose("All");
              search("");
            }}
          >
            Clear filters
          </button>
        </div>
      )}
      {selected && detail && (
        <div className="split selected">
          <div>
            <small>Selected incident</small>
            <h2 className="editorial">{selected.title}</h2>
            <code>
              {shortId(selected.incident_id)} · {clock(selected.first_seen)}–{clock(selected.last_seen)}Z
            </code>
            <div className="tools">
              <a className="primary" href={jump(selected.incident_id)}>
                Open investigation <ArrowRight size={15} />
              </a>
              <a className="btn" href={jump(selected.incident_id, "response")}>
                Review response
              </a>
            </div>
          </div>
          <div>
            <small>Competing hypotheses · rule-derived</small>
            <Scores detail={detail} />
          </div>
        </div>
      )}
      <p>
        Scenario {sim.scenario_id} · Seed {sim.seed} · Run {sim.run_id} · {clock(sim.start)}–{clock(sim.now)}{" "}
        UTC
      </p>
    </section>
  );
}
export function Simulation({
  sim,
  scenarios,
  run,
}: {
  sim: Sim | null;
  scenarios: Schemas["ScenarioOut"][];
  run: (s: string, n: number | null) => void;
}) {
  const [scenario, set] = useState("brute_force_c2"),
    [seed, number] = useState("");
  const choice = scenarios.find((s) => s.scenario_id === scenario);
  return (
    <section className="page split">
      <form
        onSubmit={(e) => {
          e.preventDefault();
          run(scenario, seed === "" ? null : Number(seed));
        }}
      >
        <h1>Run a simulation</h1>
        <p>
          Generate a deterministic stream of synthetic security events, then investigate what Argos finds.
        </p>
        <small>Scenario</small>
        {scenarios.map((s) => (
          <label className="choice" key={s.scenario_id}>
            <input
              type="radio"
              name="scenario"
              checked={scenario === s.scenario_id}
              onChange={() => set(s.scenario_id)}
            />
            <span>
              <strong>{s.title}</strong>
              <p>{s.description}</p>
            </span>
            <code>
              {s.malicious_actors ? "attack present" : "no attack"}
              <br />
              {s.duration_minutes} sim. min
            </code>
          </label>
        ))}
        <label>
          <small>Seed</small>
          <input
            type="number"
            min={0}
            max={2147483647}
            placeholder={"seed (default " + choice?.default_seed + ")"}
            value={seed}
            onChange={(e) => number(e.target.value)}
          />
        </label>{" "}
        <span className="muted">Same scenario and seed give the same events.</span>
        <div className="tools">
          <button className="primary" disabled={!choice}>
            <CirclePlay size={16} /> Run simulation
          </button>
          {sim && (
            <span className="wait">
              Replaces the current run for everyone. Open pages will refuse stale commands.
            </span>
          )}
        </div>
      </form>
      <div>
        <small>Current run</small>
        {sim ? (
          <dl>
            {Object.entries({
              Scenario: sim.scenario_id,
              Seed: sim.seed,
              Run: sim.run_id,
              Generation: shortId(sim.generation_id),
              Events: sim.event_count,
              Window: clock(sim.start) + "–" + clock(sim.now) + " UTC",
            }).map(([k, v]) => (
              <div key={k}>
                <dt>{k}</dt>
                <dd>{v}</dd>
              </div>
            ))}
          </dl>
        ) : (
          <p>No simulation running</p>
        )}
        <p>
          Run IDs repeat with the same scenario and seed. Generation IDs change every run to protect decisions
          on open pages.
        </p>
        <p>
          Only the simulator knows which actors were scripted as malicious. Detection and investigation never
          see those labels.
        </p>
      </div>
    </section>
  );
}
