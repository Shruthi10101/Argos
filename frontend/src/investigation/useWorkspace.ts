import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { api, ApiError, type Schemas } from "../api/client";
import { jump } from "./format";
import { type Sim, type Summary, type Detail, type Graph } from "./shared";
import { liveHeld, onLiveResume, useLive, type LiveEvent } from "./useLive";
type Audit = Schemas["AuditRecord"][];
type Snapshot = {
  sim: Sim | null;
  list: Summary[];
  audit: Audit;
  detail?: Detail;
  graph?: Graph;
};
export type Status = "loading" | "ready" | "stale" | "unsettled" | "unavailable" | "error";
/** A command bound to the view that issued it (see "Request ownership" in docs/UI.md). */
export type Command = {
  /** Whether the issuing view (route incident and displayed generation) is still on screen. */
  live: () => boolean;
  /**
   * Call when the command completed or was refused because its simulation was replaced. Never
   * supersedes a load: reloads the issuing view if nothing is loading, otherwise waits for the
   * load in flight and reloads after it only if that load still shows the issuing view.
   */
  settle: () => Promise<void>;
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
  const own = audit.filter((r) => r.incident_id === id);
  if (own.length !== detail.audit.length || own.some((r, i) => r.sequence !== detail.audit[i].sequence))
    return false;
  // A distributed deployment's graph store is eventually consistent; while the server says the
  // projection is behind, the graph cannot agree yet and the view says so instead.
  if (!graph.consistent) return true;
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
  return true;
}
type Read = { kind: "snapshot"; snapshot: Snapshot } | { kind: "stale" } | { kind: "changed" };
async function current() {
  return api.currentSimulation().catch((e) => {
    if (e instanceof ApiError && e.status === 404) return null;
    throw e;
  });
}
/**
 * One attempt at a coherent snapshot.
 *
 * Generation bracket: simulation reads open and close the attempt. Generation IDs are never
 * reused, so equal generations at both ends mean no replacement happened in between.
 * Change bracket: two audit reads inside it. Every investigation command and every change to the
 * simulation's clock, event count or incidents appends an audit record under the server lock
 * (backend/tests/phase1/test_audit_watermark.py), so an unchanged highest sequence means the
 * reads between the two audit reads, including the simulation metadata that is published, saw
 * one state.
 */
async function read(target?: string, expected?: string): Promise<Read> {
  const sim = await current();
  if (!sim) return target ? { kind: "stale" } : { kind: "snapshot", snapshot: empty };
  if (expected && expected !== sim.generation_id) return { kind: "stale" };
  const before = await api.audit();
  const parts = target
    ? Promise.all([api.incidents(), api.incident(target), api.graph(target)])
    : api.incidents().then(async (list) => {
        const first = list[0]?.incident_id;
        return [list, ...(first ? await Promise.all([api.incident(first), api.graph(first)]) : [])] as const;
      });
  const [meta, [list, detail, graph]] = await Promise.all([current(), parts]);
  const after = await api.audit();
  const end = await current();
  const generation = sim.generation_id;
  if (
    meta?.generation_id !== generation ||
    end?.generation_id !== generation ||
    [detail, graph].some((x) => x && x.generation_id !== generation)
  )
    return { kind: "stale" };
  if (target && !list.some((i) => i.incident_id === target)) return { kind: "stale" };
  const ids = new Set(meta.incident_ids);
  if (
    mark(before) !== mark(after) ||
    ids.size !== list.length ||
    list.some((i) => !ids.has(i.incident_id)) ||
    !agrees(list, after, detail, graph)
  )
    return { kind: "changed" };
  return { kind: "snapshot", snapshot: { sim: meta, list, audit: after, detail, graph } };
}
type Pending = { target: string; generation: string; after: number; done: (() => void)[] };
export type Workspace = ReturnType<typeof useWorkspace>;
/**
 * The workspace for this browser document. App calls it above the switch between the landing page
 * and the workspace, so command ownership and request tokens survive leaving the workspace. While
 * `open` is false nothing loads and no incident is routed, so no command is live.
 */
export function useWorkspace(id: string | undefined, open: boolean) {
  const [data, set] = useState(empty);
  const [status, show] = useState<Status>("loading");
  const [scenarios, options] = useState<Schemas["ScenarioOut"][]>([]);
  const [running, setRunning] = useState(false);
  // Request ownership (docs/UI.md). Only the newest request may publish or change status.
  const seq = useRef(0);
  // The load in flight, if any: its token.
  const loading = useRef<number | null>(null);
  // The incident in the route and the incident and generation on screen.
  const route = useRef(id);
  const shown = useRef<{ id?: string; generation?: string }>({});
  // A command that completed while a load was in flight, waiting for that load to finish.
  const pending = useRef<Pending | null>(null);
  // A live update arrived while a load was in flight: reload once more after it.
  const dirty = useRef(false);
  // A simulation run by this tab is in flight; its own navigation loads the new view.
  const busy = useRef(false);
  // The view ended in a state that waits for the user: "This simulation was replaced" (a live
  // reload would load the replacement under the same route) or "The investigation changed while
  // loading" (under constant change, live reloads would retry without end). Live updates leave
  // it alone until the user reloads or navigates.
  const halted = useRef(false);
  const flow = useMemo(() => {
    const owns = (target: string, generation: string) =>
      route.current === target && shown.current.id === target && shown.current.generation === generation;
    const release = (p: Pending | null) => p?.done.forEach((f) => f());
    async function reload(target?: string, expected?: string): Promise<void> {
      const token = ++seq.current;
      loading.current = token;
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
            halted.current = false;
            show("ready");
            return;
          }
          if (result.kind === "stale" || attempt >= ATTEMPTS) {
            shown.current = {};
            halted.current = true;
            show(result.kind === "stale" ? "stale" : "unsettled");
            return;
          }
        }
      } catch (e) {
        if (token !== seq.current) return;
        shown.current = {};
        halted.current = e instanceof ApiError && e.status === 404;
        show(
          e instanceof ApiError && e.status === 404
            ? "stale"
            : e instanceof ApiError && e.status === 503
              ? "unavailable"
              : "error",
        );
      } finally {
        if (loading.current === token) loading.current = null;
        // The newest load decides a deferred command: reload after it only if this load began
        // before the command completed and still shows the command's view.
        const p = pending.current;
        if (p && token === seq.current) {
          pending.current = null;
          if (p.after === token && owns(p.target, p.generation)) {
            dirty.current = false; // this reload also covers the live update
            void reload(p.target, p.generation).finally(() => release(p));
          } else release(p);
        }
        if (dirty.current && token === seq.current && loading.current === null) {
          dirty.current = false;
          refresh();
        }
      }
    }
    /**
     * Something changed on the server (a live update): reload what the route shows. Never
     * supersedes a load in flight or a run of this tab; an incident route keeps its displayed
     * generation, so a run replaced elsewhere shows "This simulation was replaced" exactly as a
     * manual refresh would.
     */
    function refresh() {
      if (busy.current || halted.current) return;
      if (loading.current !== null || liveHeld()) {
        dirty.current = true;
        return;
      }
      const target = route.current;
      void reload(target, target ? shown.current.generation : undefined);
    }
    function settle(target: string, generation: string): Promise<void> {
      if (!owns(target, generation)) return Promise.resolve();
      if (loading.current === null) return reload(target, generation);
      return new Promise((resolve) => {
        const p = pending.current;
        if (p && p.target === target && p.generation === generation) {
          p.after = loading.current!;
          p.done.push(resolve);
        } else {
          release(p);
          pending.current = { target, generation, after: loading.current!, done: [resolve] };
        }
      });
    }
    // Starting a simulation ends every view: no command may reconcile into the new one.
    function leave() {
      const token = ++seq.current;
      shown.current = {};
      release(pending.current);
      pending.current = null;
      return token;
    }
    return { reload, settle, owns, leave, refresh };
  }, []);
  const { reload } = flow;
  useEffect(() => {
    if (!open) {
      route.current = undefined;
      return;
    }
    const requests = seq;
    route.current = id;
    void reload(id);
    return () => {
      requests.current++;
    };
  }, [open, id, reload]);
  // Live updates: the active generation as the stream reports it, to ignore late updates from a
  // run that has since been replaced.
  const active = useRef<string | null>(null);
  const onLive = useCallback(
    (event: LiveEvent) => {
      if (event.type === "connected") {
        const changed = event.generation !== (shown.current.generation ?? event.generation);
        active.current = event.generation;
        // After a reconnect, reconcile with a fresh snapshot (the stream also replays what was
        // missed). On first connect only a run replaced in the meantime needs a reload.
        if (event.reconnect || changed) flow.refresh();
      } else if (event.type === "resync") {
        active.current = event.generation;
        flow.refresh();
      } else {
        const { kind, generation_id } = event.update;
        if (kind === "simulation") active.current = generation_id;
        else if (generation_id !== active.current) return;
        flow.refresh();
      }
    },
    [flow],
  );
  const connection = useLive(open, onLive);
  // A dialog closed: apply the live reload it held back, unless a load is already running
  // (that load's completion applies it).
  useEffect(
    () =>
      onLiveResume(() => {
        if (dirty.current && loading.current === null) {
          dirty.current = false;
          flow.refresh();
        }
      }),
    [flow],
  );
  const run = async (scenario_id: string, seed: number | null) => {
    const token = flow.leave();
    busy.current = true;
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
      busy.current = false;
      setRunning(false);
    }
  };
  const command = useCallback(
    (target: string, generation: string): Command => ({
      live: () => flow.owns(target, generation),
      settle: () => flow.settle(target, generation),
    }),
    [flow],
  );
  return { data, status, scenarios, running, run, reload, command, connection };
}
