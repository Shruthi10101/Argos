import { useCallback, useEffect, useRef, useState } from "react";
import { api, ApiError, type Schemas } from "../api/client";
import { jump } from "./format";
import { type Sim, type Summary, type Detail, type Graph } from "./shared";
type Audit = Schemas["AuditRecord"][];
type Snapshot = {
  sim: Sim | null;
  list: Summary[];
  audit: Audit;
  detail?: Detail;
  graph?: Graph;
};
export type Status = "loading" | "ready" | "stale" | "unsettled" | "error";
/** Bound completions of a command started from one view; obsolete ones do nothing. */
export type Command = {
  current: () => boolean;
  reload: () => Promise<void>;
  stale: () => void;
};
const empty: Snapshot = { sim: null, list: [], audit: [] };
// Attempts before giving up on a snapshot that other clients keep changing.
export const ATTEMPTS = 3;
// Every command that changes an investigation appends an audit record while holding the server
// lock, and the sequence only grows within a generation (backend/tests/phase1/
// test_audit_watermark.py). An unchanged highest sequence across the reads means no change.
const mark = (records: Audit) => records.reduce((m, r) => Math.max(m, r.sequence), 0);
/** Cross-check the separately read parts of one incident. */
function agrees(list: Summary[], audit: Audit, detail?: Detail, graph?: Graph) {
  if (!detail || !graph) return !detail && !graph;
  const id = detail.incident.incident_id,
    state = detail.incident.investigation_state;
  if (list.find((i) => i.incident_id === id)?.investigation_state !== state) return false;
  const nodes = new Map(graph.nodes.map((n) => [n.node_id, n]));
  if (nodes.get(id)?.properties.investigation_state !== state) return false;
  const proposed = graph.edges.filter((e) => e.source === id && e.kind === "PROPOSED_ACTION");
  if (proposed.length !== detail.actions.length) return false;
  const actions = new Set(proposed.map((e) => e.target));
  if (
    detail.actions.some(
      (a) => !actions.has(a.action_id) || nodes.get(a.action_id)?.properties.status !== a.status,
    )
  )
    return false;
  const own = audit.filter((r) => r.incident_id === id);
  return own.length === detail.audit.length && own.every((r, i) => r.sequence === detail.audit[i].sequence);
}
type Read = { kind: "snapshot"; snapshot: Snapshot } | { kind: "stale" } | { kind: "changed" };
async function current() {
  return api.currentSimulation().catch((e) => {
    if (e instanceof ApiError && e.status === 404) return null;
    throw e;
  });
}
/**
 * One attempt at a coherent snapshot. Generation fencing: every part must come from the
 * simulation read first. Same-generation changes: the reads sit between two audit reads, and the
 * snapshot is kept only if the audit did not move and the parts agree with each other.
 */
async function read(target?: string, expected?: string): Promise<Read> {
  const sim = await current();
  if (!sim) return target ? { kind: "stale" } : { kind: "snapshot", snapshot: empty };
  if (expected && expected !== sim.generation_id) return { kind: "stale" };
  const before = await api.audit();
  const [list, detail, graph] = target
    ? await Promise.all([api.incidents(), api.incident(target), api.graph(target)])
    : await api.incidents().then(async (list) => {
        const first = list[0]?.incident_id;
        return [list, ...(first ? await Promise.all([api.incident(first), api.graph(first)]) : [])] as const;
      });
  const after = await api.audit();
  const end = await current();
  if (
    end?.generation_id !== sim.generation_id ||
    [detail, graph].some((x) => x && x.generation_id !== sim.generation_id)
  )
    return { kind: "stale" };
  if (target && !list.some((i) => i.incident_id === target)) return { kind: "stale" };
  if (mark(before) !== mark(after) || !agrees(list, after, detail, graph)) return { kind: "changed" };
  return { kind: "snapshot", snapshot: { sim, list, audit: after, detail, graph } };
}
export function useWorkspace(id?: string) {
  const [data, set] = useState(empty);
  const [status, show] = useState<Status>("loading");
  const [scenarios, options] = useState<Schemas["ScenarioOut"][]>([]);
  const [running, setRunning] = useState(false);
  // Request sequence: only the newest load may publish.
  const seq = useRef(0);
  // View lifecycle: bumped when the route target changes or a simulation starts.
  const epoch = useRef(0);
  // What the user is looking at now, for binding command completions.
  const shown = useRef<{ id?: string; generation?: string }>({});
  const reload = useCallback(async (target?: string, expected?: string) => {
    const token = ++seq.current;
    try {
      const choices = await api.scenarios();
      if (token !== seq.current) return;
      options(choices);
      for (let attempt = 1; ; attempt++) {
        const result = await read(target, expected);
        if (token !== seq.current) return;
        if (result.kind === "snapshot") {
          const { sim, detail } = result.snapshot;
          shown.current = { id: detail?.incident.incident_id, generation: sim?.generation_id };
          set(result.snapshot);
          show("ready");
          return;
        }
        if (result.kind === "stale" || attempt >= ATTEMPTS) {
          shown.current = {};
          show(result.kind === "stale" ? "stale" : "unsettled");
          return;
        }
      }
    } catch (e) {
      if (token !== seq.current) return;
      shown.current = {};
      show(e instanceof ApiError && e.status === 404 ? "stale" : "error");
    }
  }, []);
  useEffect(() => {
    const requests = seq;
    epoch.current++;
    void reload(id);
    return () => {
      requests.current++;
    };
  }, [id, reload]);
  const run = async (scenario_id: string, seed: number | null) => {
    const token = ++seq.current;
    epoch.current++;
    shown.current = {};
    setRunning(true);
    try {
      const next = await api.runSimulation({ scenario_id, seed });
      if (token !== seq.current) return;
      set(empty);
      show("loading");
      if (!next.incident_ids.length) {
        location.hash = "#/incidents";
        await reload();
      } else location.hash = jump(next.incident_ids[0]);
    } catch {
      if (token === seq.current) show("error");
    } finally {
      setRunning(false);
    }
  };
  // Bind a command to the view that started it: the incident, its generation and the view's
  // lifecycle. A completion after the user has moved on neither reloads nor warns.
  const command = useCallback(
    (target: string, generation: string): Command => {
      const origin = epoch.current;
      const live = () =>
        origin === epoch.current && shown.current.id === target && shown.current.generation === generation;
      return {
        current: live,
        reload: async () => {
          if (live()) await reload(target, generation);
        },
        stale: () => {
          if (!live()) return;
          seq.current++;
          shown.current = {};
          show("stale");
        },
      };
    },
    [reload],
  );
  return { data, status, scenarios, running, run, reload, command };
}
