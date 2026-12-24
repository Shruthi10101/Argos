import {
  useState,
  useRef,
  useEffect,
  useLayoutEffect,
  lazy,
  Suspense,
  type ReactNode,
  type RefObject,
} from "react";
import { Maximize, Minimize, PanelLeft } from "lucide-react";
import { shortId } from "../api/client";
import { Ledger } from "./Ledger";
import { Inspector, Hypotheses, EvidenceList } from "./Evidence";
import { Response, type Commands } from "./Response";
import { Audit } from "./Audit";
import { Timeline } from "./Timeline";
import { clock, human, jump, sentence, useMobile } from "./format";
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
// Width below which the network and list views stop being readable.
const MIN_VIEW = 520;
// Room for a vertical scrollbar in the ledger, which takes layout space (dashboard.css).
const GUTTER = 12;
/**
 * Fold the hypotheses panel only when the inspector would otherwise squeeze the evidence view
 * below its own minimum width. Measured, not guessed from the window size: a 1440px MacBook Air
 * with a short window and a 1600px desktop need different answers.
 */
function useTight(panels: RefObject<HTMLDivElement | null>, active: boolean, mode: string) {
  const [tight, setTight] = useState(false);
  const hypWidth = useRef(0);
  useLayoutEffect(() => {
    const el = panels.current;
    if (!active || !el) {
      setTight(false);
      return;
    }
    const check = () => {
      const hyp = el.querySelector<HTMLElement>(":scope > .hyp");
      if (hyp) hypWidth.current = hyp.offsetWidth;
      const side = el.querySelector<HTMLElement>(":scope > .side");
      if (!side) return;
      const beside = getComputedStyle(side).position === "absolute" ? 0 : side.offsetWidth;
      const matrix = el.querySelector<HTMLElement>(".matrix[data-min]");
      const need = mode === "Ledger" && matrix ? Number(matrix.dataset.min) : MIN_VIEW;
      setTight(el.clientWidth - hypWidth.current - beside < need + GUTTER);
    };
    check();
    const resized = new ResizeObserver(check);
    resized.observe(el);
    // A ledger page with longer gaps needs more width; re-check when its minimum changes.
    const paged = new MutationObserver(check);
    paged.observe(el, { subtree: true, childList: true, attributeFilter: ["data-min"] });
    return () => {
      resized.disconnect();
      paged.disconnect();
    };
  }, [panels, active, mode]);
  return tight;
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
    closed ? sentence(human(state)) : "Resolved",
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
            className={
              closed && i === active ? "done final" : i < active ? "done" : i === active ? "active" : ""
            }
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
  const panels = useRef<HTMLDivElement>(null);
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
  const tight = useTight(panels, !!focus && !mobile && !wide, mode);
  const folded = collapsed ?? tight;
  const citing = focus
    ? d.hypotheses.flatMap((h) => h.predicates).filter((p) => p.event_ids.includes(focus)).length
    : 0;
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
      <div className="panels" ref={panels}>
        {main &&
          (!mobile || tab !== "evidence") &&
          (folded && !mobile ? (
            <button
              className="fold"
              aria-label={"Show hypotheses" + (citing ? ", " + citing + " checks cite this event" : "")}
              onClick={() => fold(false)}
            >
              <PanelLeft size={16} /> Hypotheses · {d.hypotheses.length}
              {citing > 0 && <b> · {citing} cite this event</b>}
            </button>
          ) : (
            <Hypotheses d={d} focus={focus} inspect={inspect} />
          ))}
        {graphView && (
          <div className="visual">
            {!g.consistent && (
              <p className="graph-lag" role="status">
                Evidence graph catching up: it does not yet show the latest change and updates automatically.
              </p>
            )}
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
                    : sentence(human(d.incident.investigation_state)) + ". "}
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
