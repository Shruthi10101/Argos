import { useCallback, useEffect, useRef, useState } from "react";
import { Play, RefreshCw } from "lucide-react";
import { api, ApiError, type Schemas } from "../api/client";
import { IncidentView } from "./IncidentView";
import "./dashboard.css";

type Loaded = { detail: Schemas["IncidentDetail"]; graph: Schemas["GraphOut"] };

// Everything shown for an incident must come from one simulation run (generation) and one
// incident. Each load gets a sequence number; a response that arrives after a newer load started
// is dropped, so a slow reply can never overwrite what the analyst is now looking at.
export function Dashboard() {
  const [scenarios, setScenarios] = useState<Schemas["ScenarioOut"][]>([]);
  const [scenarioId, setScenarioId] = useState("brute_force_c2");
  const [seed, setSeed] = useState("");
  const [simulation, setSimulation] = useState<Schemas["SimulationOut"] | null>(null);
  const [incidents, setIncidents] = useState<Schemas["IncidentSummary"][]>([]);
  const [selected, setSelected] = useState<string | null>(null);
  const [loaded, setLoaded] = useState<Loaded | null>(null);
  const [approver, setApprover] = useState("");
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [running, setRunning] = useState(false);
  const sequence = useRef(0);

  // Reload the simulation metadata, the incident list and the selected incident together.
  const reload = useCallback(async (keep: string | null): Promise<void> => {
    const token = ++sequence.current;
    const current = () => token === sequence.current;
    let sim: Schemas["SimulationOut"] | null;
    try {
      sim = await api.currentSimulation();
    } catch (err) {
      if (!(err instanceof ApiError && err.status === 404)) throw err;
      sim = null; // no simulation started yet
    }
    const list = sim ? await api.incidents() : [];
    if (!current()) return;
    setSimulation(sim);
    setIncidents(list);
    const target = keep && list.some((i) => i.incident_id === keep) ? keep : (list[0]?.incident_id ?? null);
    setSelected(target);
    if (!sim || !target) {
      setLoaded(null);
      return;
    }
    const [detail, graph] = await Promise.all([api.incident(target), api.graph(target)]);
    if (!current()) return;
    // A different run replaced the simulation between our requests: show nothing stale, retry.
    if (detail.generation_id !== sim.generation_id || graph.generation_id !== sim.generation_id) {
      setLoaded(null);
      void reload(null);
      return;
    }
    setLoaded({ detail, graph });
  }, []);

  const selectIncident = useCallback(
    (incidentId: string) => {
      setSelected(incidentId);
      setMessage(null);
      setLoaded((prev) => (prev?.detail.incident.incident_id === incidentId ? prev : null));
      void reload(incidentId).catch(() => setError("Cannot load the incident"));
    },
    [reload],
  );

  useEffect(() => {
    api
      .scenarios()
      .then(setScenarios)
      .catch(() => setError("Cannot reach the Argos API. Is the backend running?"));
    void reload(null).catch(() => undefined);
  }, [reload]);

  const runScenario = async () => {
    setRunning(true);
    setError(null);
    setMessage(null);
    try {
      const parsed = seed.trim() === "" ? null : Number(seed);
      if (parsed !== null && (!Number.isInteger(parsed) || parsed < 0)) throw new ApiError(422, "Seed must be a non-negative integer");
      sequence.current++; // invalidate loads still in flight for the previous run
      setLoaded(null);
      setSelected(null);
      await api.runSimulation({ scenario_id: scenarioId, seed: parsed });
      await reload(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Simulation failed");
    } finally {
      setRunning(false);
    }
  };

  const onChanged = async (text: string | null) => {
    setMessage(text);
    await reload(selected).catch(() => setError("Cannot refresh the investigation"));
  };

  const scenario = scenarios.find((s) => s.scenario_id === scenarioId);
  const detail = loaded?.detail ?? null;

  return (
    <div className="dashboard">
      <aside className="sidebar">
        <div className="panel-block">
          <h3>Simulation</h3>
          <select value={scenarioId} onChange={(e) => setScenarioId(e.target.value)}>
            {scenarios.map((s) => (
              <option key={s.scenario_id} value={s.scenario_id}>
                {s.title}
              </option>
            ))}
          </select>
          {scenario && <p className="hint">{scenario.description}</p>}
          <input
            placeholder={`seed (default ${scenario?.default_seed ?? 7})`}
            value={seed}
            inputMode="numeric"
            onChange={(e) => setSeed(e.target.value)}
          />
          <button className="primary-button" onClick={runScenario} disabled={running || scenarios.length === 0}>
            <Play size={16} /> {running ? "Simulating…" : "Run scenario"}
          </button>
          {simulation && (
            <div className="sim-info small" data-testid="sim-info">
              <div>
                <span>scenario</span> {simulation.scenario_id}
              </div>
              <div>
                <span>run</span> {simulation.run_id} (seed {simulation.seed})
              </div>
              <div>
                <span>events</span> {simulation.event_count}
              </div>
              <div>
                <span>simulated now</span> {simulation.now.slice(0, 19).replace("T", " ")} UTC
              </div>
            </div>
          )}
        </div>

        <div className="panel-block">
          <div className="row-between">
            <h3>Incidents ({incidents.length})</h3>
            <button
              className="icon-button"
              title="Refresh"
              onClick={() => void reload(selected).catch(() => setError("Cannot refresh"))}
            >
              <RefreshCw size={14} />
            </button>
          </div>
          {simulation && incidents.length === 0 && <p className="muted">No detections: nothing to investigate.</p>}
          {incidents.map((i) => (
            <button
              key={i.incident_id}
              className={`incident-item ${i.incident_id === selected ? "selected" : ""}`}
              onClick={() => selectIncident(i.incident_id)}
            >
              <strong>{i.title}</strong>
              <span className="small muted">{i.top_hypothesis}</span>
              <span className="badges">
                <span className={`pill status-${i.status}`}>{i.status.replace("_", " ")}</span>
                {i.verdict && <span className={`pill ${i.verdict}`}>{i.verdict}</span>}
                {i.pending_actions > 0 && <span className="pill">{i.pending_actions} pending</span>}
              </span>
            </button>
          ))}
        </div>
      </aside>

      <section className="main">
        <div className="toolbar">
          <label>
            Approver
            <input placeholder="your name" value={approver} onChange={(e) => setApprover(e.target.value)} />
          </label>
          {message && <span className="message">{message}</span>}
          {error && <span className="error">{error}</span>}
        </div>
        {!simulation && !error && (
          <div className="empty">
            <h2>Run a scenario to start</h2>
            <p className="muted">
              The deterministic simulator generates background activity and, depending on the scenario, an
              attack or a benign look-alike. Detection and investigation never see the simulator's
              ground-truth labels.
            </p>
          </div>
        )}
        {loaded && detail && (
          // Keyed by run and incident: switching either discards selection and focus state.
          <IncidentView
            key={`${detail.generation_id}:${detail.incident.incident_id}`}
            detail={detail}
            graph={loaded.graph}
            approver={approver}
            onChanged={onChanged}
          />
        )}
      </section>
    </div>
  );
}
