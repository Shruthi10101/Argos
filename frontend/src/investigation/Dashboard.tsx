import { useState } from "react";
import {
  AlignLeft,
  CirclePlay,
  FileText,
  History,
  PanelLeft,
  Menu,
  User,
  RefreshCw,
  ChevronRight,
  ArrowLeft,
} from "lucide-react";
import { shortId } from "../api/client";
import { AnalyzePage } from "../analyze/AnalyzePage";
import type { Workspace } from "./useWorkspace";
import { Overview, Simulation } from "./Overview";
import { Audit } from "./Audit";
import { IncidentView } from "./IncidentView";
import { clock, useMobile } from "./format";
import { Modal } from "./shared";
import "./dashboard.css";
const links = [
  ["incidents", "Incidents", AlignLeft],
  ["simulation", "Simulation", CirclePlay],
  ["logs", "Log analysis", FileText],
  ["audit", "Audit trail", History],
] as const;
export function Dashboard({ route, workspace }: { route: string[]; workspace: Workspace }) {
  const [page, key, tab] = route,
    id = page === "incident" ? key : undefined;
  const {
    data: { sim, list, detail, graph, audit },
    status,
    running,
    scenarios,
    run,
    reload,
    command,
    connection,
  } = workspace;
  const [rail, toggle] = useState<boolean | null>(null),
    [menu, open] = useState(false),
    [name, rename] = useState(""),
    [edit, editing] = useState(false);
  const mobile = useMobile(),
    collapsed = rail ?? page !== "incidents";
  const active = id ? "incidents" : page;
  const nav = (
    <>
      <a href="#" className="brand" aria-label="Argos home">
        <span className="mark" />
        {(!collapsed || mobile) && "Argos"}
      </a>
      {links.map(([path, label, Icon]) => (
        <a
          key={path}
          aria-label={label}
          href={"#/" + path}
          aria-current={active === path ? "page" : undefined}
          onClick={() => open(false)}
        >
          <Icon size={18} />
          {collapsed && !mobile ? (
            <span className="tip">{label}</span>
          ) : (
            <>
              {label} {path === "incidents" ? list.length : null}
            </>
          )}
        </a>
      ))}
      {!mobile && (
        <button
          aria-label={collapsed ? "Expand navigation" : "Collapse navigation"}
          onClick={() => toggle(!collapsed)}
        >
          <PanelLeft size={18} />
          {!collapsed && "Collapse"}
        </button>
      )}
    </>
  );
  const home = () => {
    location.hash = "#/incidents";
    void reload();
  };
  const simulation = (
    <a className="primary" href="#/simulation">
      <CirclePlay size={16} /> Run a simulation
    </a>
  );
  return (
    <main className="desk">
      {mobile ? (
        menu && (
          <Modal title="Navigation" close={() => open(false)}>
            <nav>{nav}</nav>
          </Modal>
        )
      ) : (
        <nav className={collapsed ? "rail" : ""}>{nav}</nav>
      )}
      <div className="body">
        <header className="bar">
          {mobile && (
            <button aria-label="Navigation" onClick={() => open(true)}>
              <Menu size={19} />
            </button>
          )}
          {id ? (
            <>
              <a href="#/incidents" aria-label="Back to incidents">
                {mobile ? <ArrowLeft size={17} /> : "Incidents"}
              </a>
              <ChevronRight size={12} />
              <b>{shortId(id)}</b>
            </>
          ) : (
            <b>{links.find((l) => l[0] === active)?.[1]}</b>
          )}
          <span className="spacer" />
          {sim && page !== "logs" && status === "ready" && (
            <code className="sim-info">
              {sim.scenario_id} · seed {sim.seed}　 sim. clock {clock(sim.now)}Z
            </code>
          )}
          <span className="stamp">Simulated</span>
          <span
            className="live"
            data-state={connection}
            role="status"
            title={
              connection === "live"
                ? "Live: the view reloads when the investigation changes"
                : connection === "offline"
                  ? "Live updates unavailable; retrying. Use Refresh to reload."
                  : "Connecting to live updates…"
            }
          >
            <i aria-hidden="true" />
            {!mobile &&
              (connection === "live"
                ? "Live"
                : connection === "offline"
                  ? "Live off"
                  : connection === "reconnecting"
                    ? "Reconnecting"
                    : "Connecting")}
          </span>
          <button disabled={running} aria-label="Refresh" onClick={() => void reload(id)}>
            <RefreshCw size={15} />
          </button>
          <button className="btn" aria-label="Set approver" onClick={() => editing(true)}>
            <User size={15} />
            <span>{name || "Set approver"} · self-declared</span>
          </button>
        </header>
        {edit && (
          <Modal title="Self-declared approver" close={() => editing(false)}>
            <form
              onSubmit={(e) => {
                e.preventDefault();
                rename(String(new FormData(e.currentTarget).get("name")).trim());
                editing(false);
              }}
            >
              <p>This name is recorded with your decisions. It is not authenticated.</p>
              <label>
                Approver <input name="name" placeholder="your name" maxLength={100} defaultValue={name} />
              </label>{" "}
              <button className="primary">Save</button>
            </form>
          </Modal>
        )}
        {page === "logs" ? (
          <AnalyzePage />
        ) : running || status === "loading" ? (
          <div className="center" role="status">
            <h2>{running ? "Generating simulated events…" : "Loading workspace…"}</h2>
          </div>
        ) : status === "error" ? (
          <div className="center" role="alert">
            <h2>Can’t reach the Argos API</h2>
            <p>Check that the backend is running and refresh the workspace.</p>
            <button className="primary" onClick={() => void reload(id)}>
              Try again
            </button>
          </div>
        ) : status === "unavailable" ? (
          <div className="center" role="alert">
            <h2>Argos is temporarily unavailable</h2>
            <p>
              A service behind the API (database, message broker or graph store) is not answering. A command
              you sent may still complete. The view reloads when live updates reconnect.
            </p>
            <button className="primary" onClick={() => void reload(id)}>
              Try again
            </button>
          </div>
        ) : status === "unsettled" ? (
          <div className="center" role="alert">
            <h2>The investigation changed while loading</h2>
            <p>
              Another client kept changing it, so Argos could not assemble a consistent view. Nothing was
              decided. Load it again to see the current state.
            </p>
            <button className="primary" onClick={() => void reload(id)}>
              Try again
            </button>
          </div>
        ) : status === "stale" ? (
          <div className="center" role="alert">
            <h2>This simulation was replaced</h2>
            <p>The previous view is out of date. Commands for the old generation are refused.</p>
            <button className="primary" onClick={home}>
              Go to current incidents
            </button>
          </div>
        ) : page === "simulation" ? (
          <Simulation sim={sim} scenarios={scenarios} run={run} />
        ) : page === "audit" ? (
          <Audit records={audit} />
        ) : !sim || !list.length ? (
          <div className="center">
            <AlignLeft size={32} />
            <h2>{!sim ? "No simulation running" : "No incidents in this run"}</h2>
            <p>
              {sim
                ? sim.event_count + " simulated events processed. No detections: nothing to investigate."
                : "Pick a scenario to generate synthetic events and investigate what Argos finds."}
            </p>
            {simulation}
          </div>
        ) : id ? (
          detail && graph && id === detail.incident.incident_id ? (
            <IncidentView
              key={detail.generation_id + id}
              detail={detail}
              graph={graph}
              tab={tab}
              name={name}
              rename={rename}
              command={command(id, detail.generation_id)}
            />
          ) : (
            <div className="center">Loading incident…</div>
          )
        ) : (
          <Overview sim={sim} list={list} detail={detail} select={(i) => void reload(i)} />
        )}
      </div>
    </main>
  );
}
