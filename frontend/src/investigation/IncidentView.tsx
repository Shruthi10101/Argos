import { useState, useRef, useEffect, lazy, Suspense, type ReactNode } from "react";
import { Maximize, Minimize, PanelLeft, X } from "lucide-react";
import { shortId } from "../api/client";
import { Ledger } from "./Ledger";
import { Inspector, Hypotheses, EvidenceList } from "./Evidence";
import { Response, type Commands } from "./Response";
import { Audit } from "./Audit";
import { Timeline } from "./Timeline";
import { clock, human, jump, useMobile } from "./format";
import { State, type Detail, type Graph } from "./shared";
const Network = lazy(() => import("./EvidenceGraph").then((x) => ({ default: x.EvidenceGraph })));
function InspectorPanel({
  mobile,
  wide,
  close,
  children,
}: {
  mobile: boolean;
  wide: boolean;
  close: () => void;
  children: ReactNode;
}) {
  const ref = useRef<HTMLDialogElement>(null);
  useEffect(() => {
    const dialog = ref.current;
    if (!mobile || !dialog) return;
    dialog.showModal();
    return () => dialog.close();
  }, [mobile]);
  return mobile ? (
    <dialog ref={ref} className="side" aria-label="Evidence" onCancel={close}>
      {children}
    </dialog>
  ) : (
    <div className={"side " + (wide ? "expanded" : "")}>{children}</div>
  );
}
function Lifecycle({ d }: { d: Detail }) {
  const state = d.incident.investigation_state;
  const closed = ["closed_benign", "resolved"].includes(state);
  const stages = [
    "Detected",
    "Assessed",
    "Your decision",
    "Executing",
    "Verifying",
    closed ? human(state) : "Resolved",
  ];
  const active = closed
    ? 5
    : state === "executing"
      ? 3
      : state === "verifying"
        ? 4
        : state === "awaiting_approval"
          ? 2
          : 1;
  const cycles = d.audit.filter(
    (x) => x.after === "reopened" && x.operation === "investigation.transition",
  ).length;
  return (
    <div className="life" aria-label="Investigation lifecycle">
      {state === "closed_benign" ? (
        <State value={state} />
      ) : (
        stages.map((s, i) => (
          <span
            key={s}
            className={i === active ? "active" : i < active ? "done" : ""}
            data-step={i + 1}
            aria-current={i === active ? "step" : undefined}
          >
            {s}
          </span>
        ))
      )}
      {cycles > 0 && <b className="bad">Reopened × {cycles}</b>}
    </div>
  );
}
export function IncidentView({
  detail: d,
  graph: g,
  tab,
  ...commands
}: Commands & { detail: Detail; graph: Graph; tab: string }) {
  const mobile = useMobile(),
    id = d.incident.incident_id;
  const [mode, view] = useState("Ledger"),
    [collapsed, fold] = useState<boolean | null>(null),
    [full, zoom] = useState(false),
    [wide, expand] = useState(false);
  const [ids, select] = useState<string[]>([]);
  const origin = useRef<HTMLElement | null>(null);
  const [n, index] = useState(0);
  const focus = ids[n];
  const main = tab === "investigation" || tab === "evidence";
  const inspect = (values: string[]) => {
    if (!values.length) return;
    if (!focus) origin.current = document.activeElement as HTMLElement;
    select(values);
    index(0);
  };
  const close = () => {
    select([]);
    expand(false);
    origin.current?.focus({ preventScroll: true });
  };
  useEffect(() => {
    select([]);
    zoom(false);
    expand(false);
  }, [tab]);
  const folded = collapsed ?? (!!focus && window.innerWidth < 1400);
  const pending = d.actions.filter((x) => x.status === "proposed").length;
  const canAct = ["executing", "awaiting_approval"].includes(d.incident.investigation_state);
  const respond = () => {
    location.hash = jump(id, "response");
  };
  const graphView = tab === "evidence" || (!mobile && main);
  return (
    <section
      className={"incident " + (full ? "full" : "")}
      onKeyDown={(e) => {
        if (e.key === "Escape") {
          if (focus) close();
          else zoom(false);
        }
      }}
    >
      <header className="incident-head">
        <div className="row">
          <div className="badges">
            <State value={d.verdict ?? "undetermined"} /> <span className="muted">rule-derived</span>
          </div>
          <h1 className="editorial">{d.incident.title}</h1>
        </div>
        <div className="row">
          <code>
            {clock(d.incident.first_seen)}–{clock(d.incident.last_seen)}Z sim.　{d.detections.length}{" "}
            detections · {d.incident.event_ids.length} events　{shortId(id)}
          </code>
          <Lifecycle d={d} />
        </div>
      </header>
      <div className="views">
        <nav className="tabs">
          {(mobile
            ? ["investigation", "evidence", "response", "timeline", "audit"]
            : ["investigation", "timeline", "response", "audit"]
          ).map((k) => (
            <a
              key={k}
              aria-current={
                tab === k || (!mobile && tab === "evidence" && k === "investigation") ? "page" : undefined
              }
              href={jump(id, k)}
            >
              {k === "investigation" && mobile ? "Hypotheses" : k}
              {k === "response" && canAct && pending > 0 && <b className="wait"> {pending}</b>}
            </a>
          ))}
        </nav>
        {graphView && (
          <div className="tools">
            <div className="segment">
              {["Ledger", "Network", "List"].map((k) => (
                <button key={k} aria-pressed={mode === k} onClick={() => view(k)}>
                  {k}
                </button>
              ))}
            </div>
            {!mobile && (
              <>
                <button
                  className="icon"
                  aria-label={full ? "Exit focus mode" : "Focus evidence"}
                  onClick={() => zoom(!full)}
                >
                  {full ? <Minimize size={15} /> : <Maximize size={15} />}
                </button>
                <button
                  className="icon"
                  aria-pressed={!folded}
                  aria-label="Toggle hypotheses"
                  onClick={() => fold(!folded)}
                >
                  <PanelLeft size={15} />
                </button>
              </>
            )}
          </div>
        )}
      </div>
      <div className="panels">
        {main &&
          (!mobile || tab !== "evidence") &&
          (folded && !mobile ? (
            <button className="fold" aria-label="Show hypotheses" onClick={() => fold(false)}>
              <PanelLeft size={16} /> Hypotheses · {d.hypotheses.length}
            </button>
          ) : (
            <Hypotheses d={d} focus={focus} inspect={inspect} />
          ))}
        {graphView && (
          <div className="visual">
            {mode === "Ledger" ? (
              <Ledger d={d} g={g} mobile={mobile} focus={focus} inspect={inspect} respond={respond} />
            ) : mode === "List" ? (
              <EvidenceList d={d} inspect={inspect} focus={focus} />
            ) : (
              <Suspense fallback="Loading network…">
                <Network graph={g} focusedEvent={focus ?? null} onFocusEvent={(x) => inspect([x])} />
              </Suspense>
            )}
            {!mobile && (
              <div className="row prompt">
                <span>
                  {canAct && pending
                    ? pending + " proposed actions awaiting a decision. "
                    : human(d.incident.investigation_state) + ". "}
                  Actions affect only the simulation.
                </span>
                <button className="primary" onClick={respond}>
                  Review response →
                </button>
              </div>
            )}
          </div>
        )}
        {tab === "response" && <Response d={d} inspect={inspect} {...commands} />}
        {tab === "timeline" && <Timeline d={d} inspect={inspect} />}
        {tab === "audit" && <Audit records={d.audit} />}
        {focus && (
          <InspectorPanel mobile={mobile} wide={wide} close={close}>
            {ids.length > 1 && (
              <div className="row groupstep">
                <button disabled={!n} aria-label="Previous citation" onClick={() => index(n - 1)}>
                  ←
                </button>{" "}
                Citation {n + 1} / {ids.length}
                <button
                  disabled={n === ids.length - 1}
                  aria-label="Next citation"
                  onClick={() => index(n + 1)}
                >
                  →
                </button>
                <button aria-label="Dismiss citations" onClick={close}>
                  <X size={14} />
                </button>
              </div>
            )}
            <Inspector
              d={d}
              g={g}
              ids={[focus]}
              close={close}
              select={(i) => inspect([d.events[i].event_id])}
              wide={wide}
              expand={() => expand(!wide)}
            />
          </InspectorPanel>
        )}
      </div>
    </section>
  );
}
