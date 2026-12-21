import { useCallback, useEffect, useRef, useState } from "react";
import { api, ApiError, type Schemas } from "../api/client";
import { jump } from "./format";
import { type Sim, type Summary, type Detail, type Graph } from "./shared";
type Snapshot = {
  sim: Sim | null;
  list: Summary[];
  audit: Schemas["AuditRecord"][];
  detail?: Detail;
  graph?: Graph;
};
const empty: Snapshot = { sim: null, list: [], audit: [] };
export function useWorkspace(id?: string) {
  const [data, set] = useState(empty);
  const [status, show] = useState<"loading" | "ready" | "stale" | "error">("loading");
  const [scenarios, options] = useState<Schemas["ScenarioOut"][]>([]);
  const [running, setRunning] = useState(false);
  const seq = useRef(0);
  // Publish a single snapshot. List and audit responses have no generation, so bracket
  // the reads with simulation metadata and discard late or mixed-generation loads.
  const reload = useCallback(async (target?: string, expected?: string) => {
    const token = ++seq.current;
    try {
      const sim = await api.currentSimulation().catch((e) => {
        if (e instanceof ApiError && e.status === 404) return null;
        throw e;
      });
      const [list, audit, choices] = await Promise.all([
        sim ? api.incidents() : [],
        sim ? api.audit() : [],
        api.scenarios(),
      ]);
      if (token !== seq.current) return;
      options(choices);
      if (!sim) {
        set(empty);
        show(target ? "stale" : "ready");
        return;
      }
      const selected = target ?? list[0]?.incident_id;
      if (
        (expected && expected !== sim.generation_id) ||
        (target && !list.some((i) => i.incident_id === target))
      ) {
        show("stale");
        return;
      }
      const [detail, graph] = selected
        ? await Promise.all([api.incident(selected), api.graph(selected)])
        : [];
      const end = await api.currentSimulation();
      if (token !== seq.current) return;
      if ([end, detail, graph].some((x) => x && x.generation_id !== sim.generation_id)) {
        show("stale");
        return;
      }
      set({ sim, list, audit, detail, graph });
      show("ready");
    } catch (e) {
      if (token === seq.current) show(e instanceof ApiError && e.status === 404 ? "stale" : "error");
    }
  }, []);
  useEffect(() => {
    const requests = seq;
    void reload(id);
    return () => {
      requests.current++;
    };
  }, [id, reload]);
  const run = async (scenario_id: string, seed: number | null) => {
    const token = ++seq.current;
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
  return {
    data,
    status,
    scenarios,
    running,
    run,
    reload,
    stale: () => {
      seq.current++;
      show("stale");
    },
  };
}
